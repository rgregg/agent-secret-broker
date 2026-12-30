"""Fake App Attest, for tests and the local stack only: a throwaway root CA, and attestations and assertions in
Apple's format signed by it. A relay trusts these only with RELAY_DEV_MODE=1 and RELAY_DEV_APPATTEST_ROOT_FILE, which
the config refuses next to Apple's APNs hosts.
"""

import datetime
import hashlib

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
AAGUID = {"development": b"appattestdevelop", "production": b"appattest" + b"\x00" * 7}


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer, ca, not_before, days, extensions=(), path_length=None, key_usage=True):
    """Shaped like Apple's: basicConstraints, and keyCertSign on CAs (`key_usage=False` leaves it out)."""
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(not_before)
         .not_valid_after(not_before + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length if ca else None), critical=True))
    if key_usage:
        b = b.add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                                          key_cert_sign=ca, crl_sign=ca, encipher_only=False,
                                          decipher_only=False), critical=True)
    for ext in extensions:
        b = b.add_extension(ext, critical=False)
    return b.sign(signer, hashes.SHA256())


class FakeAppAttest:
    def __init__(self, now=None):
        self.now = now or datetime.datetime.now(datetime.timezone.utc)
        start = self.now - datetime.timedelta(days=1)
        self.root_key = ec.generate_private_key(ec.SECP384R1())
        self.root = _cert(_name("Fake App Attestation Root CA"), _name("Fake App Attestation Root CA"),
                          self.root_key.public_key(), self.root_key, True, start, 3650)
        self.ca_key = ec.generate_private_key(ec.SECP384R1())
        self.ca = _cert(_name("Fake App Attestation CA 1"), self.root.subject, self.ca_key.public_key(),
                        self.root_key, True, start, 3650, path_length=0)

    def make_ca(self, name, issuer=None, **kw):
        """Another CA certificate (cert, key) under `issuer` (cert, key; default the fake intermediate)."""
        cert, key = issuer or (self.ca, self.ca_key)
        sub_key = ec.generate_private_key(ec.SECP384R1())
        return _cert(_name(name), cert.subject, sub_key.public_key(), key, True,
                     self.now - datetime.timedelta(days=1), 365, **kw), sub_key

    def root_pem(self):
        return self.root.public_bytes(serialization.Encoding.PEM)

    def save(self, directory):
        """Write the CA (test material only) as PEM files, for devtools/fake_device.py."""
        def key_pem(k):
            return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
        for name, data in (("root.pem", self.root_pem()), ("root.key", key_pem(self.root_key)),
                           ("ca.pem", self.ca.public_bytes(serialization.Encoding.PEM)),
                           ("ca.key", key_pem(self.ca_key))):
            with open(f"{directory}/{name}", "wb") as f:
                f.write(data)

    @classmethod
    def load(cls, directory):
        self = cls.__new__(cls)
        self.now = datetime.datetime.now(datetime.timezone.utc)

        def read(name):
            with open(f"{directory}/{name}", "rb") as f:
                return f.read()
        self.root = x509.load_pem_x509_certificate(read("root.pem"))
        self.root_key = serialization.load_pem_private_key(read("root.key"), None)
        self.ca = x509.load_pem_x509_certificate(read("ca.pem"))
        self.ca_key = serialization.load_pem_private_key(read("ca.key"), None)
        return self

    def new_device(self, app_id, environment="development"):
        return FakeDevice(self, app_id, environment)


class FakeDevice:
    """One install: an App Attest key and its counter."""

    def __init__(self, ca, app_id, environment):
        self.ca, self.app_id, self.environment = ca, app_id, environment
        self.key = ec.generate_private_key(ec.SECP256R1())
        point = self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                   serialization.PublicFormat.UncompressedPoint)
        self.key_id = hashlib.sha256(point).digest()
        self.counter = 0

    def attestation(self, client_data_hash, *, aaguid=None, counter=0, app_id=None, key_id=None, nonce=None,
                    expired=False, flags=0x40, leaf_ca=False, intermediate=None, sub_ca=None):
        """An attestation object; the keyword arguments make one wrong thing for tests. `intermediate` replaces
        the CA certificate (cert, key); `sub_ca` (cert, key) is put between it and the leaf."""
        rp = hashlib.sha256((app_id or self.app_id).encode()).digest()
        cred = key_id or self.key_id
        auth = (rp + bytes([flags]) + counter.to_bytes(4, "big") + (aaguid or AAGUID[self.environment]) +
                len(cred).to_bytes(2, "big") + cred + b"\xa0")
        nonce = nonce or hashlib.sha256(auth + client_data_hash).digest()
        ext = x509.UnrecognizedExtension(NONCE_OID, b"\x30\x24\xa1\x22\x04\x20" + nonce)
        start = self.ca.now - (datetime.timedelta(days=30) if expired else datetime.timedelta(hours=1))
        ca, ca_key = intermediate or (self.ca.ca, self.ca.ca_key)
        issuer, issuer_key = sub_ca or (ca, ca_key)
        leaf = _cert(_name(cred.hex()), issuer.subject, self.key.public_key(), issuer_key, leaf_ca, start, 3,
                     extensions=[ext])
        chain = [leaf] + ([sub_ca[0]] if sub_ca else []) + [ca]
        x5c = [c.public_bytes(serialization.Encoding.DER) for c in chain]
        return cbor2.dumps({"fmt": "apple-appattest", "attStmt": {"x5c": x5c, "receipt": b""}, "authData": auth})

    def assertion(self, client_data, *, counter=None, app_id=None, key=None):
        if counter is None:
            self.counter += 1
            counter = self.counter
        rp = hashlib.sha256((app_id or self.app_id).encode()).digest()
        auth = rp + b"\x40" + counter.to_bytes(4, "big")
        nonce = hashlib.sha256(auth + hashlib.sha256(client_data).digest()).digest()
        sig = (key or self.key).sign(nonce, ec.ECDSA(hashes.SHA256()))
        return cbor2.dumps({"signature": sig, "authenticatorData": auth})
