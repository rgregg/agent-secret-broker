"""Apple App Attest: verifying an install's attestation once, and its assertions on every later call.

Follows Apple's "Validating apps that connect to your server". Checked against real device output (an iOS 14.4
attestation and assertion, tests/fixtures/appattest_ios14_4.json). Errors are fixed labels (AttestError.reason),
never text built from the input.
"""

import hashlib
from dataclasses import dataclass

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

NONCE_OID = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
AAGUIDS = {b"appattestdevelop": "development", b"appattest" + b"\x00" * 7: "production"}
# App Attest's environment, and the APNs environment a token from that build has.
APNS_ENV = {"development": "sandbox", "production": "production"}
MAX_ATTESTATION = 16 * 1024
MAX_ASSERTION = 1024


class AttestError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class AttestedKey:
    key_id: bytes        # SHA-256 of the public key (what DCAppAttestService calls the key id, base64-decoded)
    public_key: bytes    # DER SubjectPublicKeyInfo
    app_id: str          # TEAMID.bundle.id
    environment: str     # development | production
    counter: int


def load_roots(paths):
    roots = []
    for p in paths:
        with open(p, "rb") as f:
            roots.append(x509.load_pem_x509_certificate(f.read()))
    return roots


def _cbor_map(raw, limit):
    if not isinstance(raw, (bytes, bytearray)) or not 0 < len(raw) <= limit:
        raise AttestError("malformed")
    try:
        obj = cbor2.loads(bytes(raw))
    except Exception:   # noqa: BLE001 -- any decoder failure is the same refusal
        raise AttestError("malformed") from None
    if not isinstance(obj, dict):
        raise AttestError("malformed")
    return obj


def _der_len(buf, i):
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    n = first & 0x7F
    if not 1 <= n <= 2 or i + n > len(buf):
        raise AttestError("malformed")
    return int.from_bytes(buf[i:i + n], "big"), i + n


def _nonce_from_extension(der):
    """The extension is SEQUENCE { [1] EXPLICIT OCTET STRING nonce }."""
    try:
        if der[0] != 0x30:
            raise AttestError("malformed")
        n, i = _der_len(der, 1)
        if i + n != len(der) or der[i] != 0xA1:
            raise AttestError("malformed")
        n, i = _der_len(der, i + 1)
        if der[i] != 0x04:
            raise AttestError("malformed")
        n, i = _der_len(der, i + 1)
        if n != 32 or i + n > len(der):
            raise AttestError("malformed")
        return der[i:i + n]
    except IndexError:
        raise AttestError("malformed") from None


def _verify_chain(certs, roots, now):
    """certs = [leaf, intermediate, ...] up to one of `roots`, each valid at `now` (a timezone-aware datetime)."""
    chain = list(certs)
    for cert in chain:
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            raise AttestError("certificate_expired")
    for child, parent in zip(chain, chain[1:], strict=False):
        try:
            bc = parent.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            raise AttestError("chain_invalid") from None
        if not bc.ca:
            raise AttestError("chain_invalid")
        try:
            child.verify_directly_issued_by(parent)
        except (ValueError, TypeError, InvalidSignature):
            raise AttestError("chain_invalid") from None
    top = chain[-1]
    for root in roots:
        if not root.not_valid_before_utc <= now <= root.not_valid_after_utc:
            continue
        try:
            top.verify_directly_issued_by(root)
            return
        except (ValueError, TypeError, InvalidSignature):
            continue
    raise AttestError("chain_invalid")


def _auth_data(auth, app_ids):
    if not isinstance(auth, (bytes, bytearray)) or len(auth) < 37:
        raise AttestError("malformed")
    auth = bytes(auth)
    rp = auth[:32]
    app_id = next((a for a in app_ids if hashlib.sha256(a.encode()).digest() == rp), None)
    if app_id is None:
        raise AttestError("wrong_app")
    return auth, app_id, int.from_bytes(auth[33:37], "big")


def verify_attestation(attestation, client_data_hash, key_id, app_ids, roots, now):
    """Verify an attestation object (bytes) for `key_id` (bytes) over `client_data_hash` (SHA-256 of the
    challenge). Returns an AttestedKey."""
    obj = _cbor_map(attestation, MAX_ATTESTATION)
    stmt, auth = obj.get("attStmt"), obj.get("authData")
    if obj.get("fmt") != "apple-appattest" or not isinstance(stmt, dict):
        raise AttestError("malformed")
    x5c = stmt.get("x5c")
    if not isinstance(x5c, list) or not 2 <= len(x5c) <= 4 or not all(isinstance(c, bytes) for c in x5c):
        raise AttestError("malformed")
    try:
        certs = [x509.load_der_x509_certificate(c) for c in x5c]
    except ValueError:
        raise AttestError("malformed") from None
    # 1. The chain up to Apple's App Attest root.
    _verify_chain(certs, roots, now)
    leaf = certs[0]
    auth, app_id, counter = _auth_data(auth, app_ids)
    # 2-4. nonce = SHA256(authData || clientDataHash) is in the leaf's extension.
    nonce = hashlib.sha256(auth + bytes(client_data_hash)).digest()
    try:
        ext = leaf.extensions.get_extension_for_oid(NONCE_OID).value
    except x509.ExtensionNotFound:
        raise AttestError("nonce_mismatch") from None
    if _nonce_from_extension(getattr(ext, "value", b"")) != nonce:
        raise AttestError("nonce_mismatch")
    # 5. The key id is the SHA-256 of the leaf's public key.
    pub = leaf.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise AttestError("malformed")
    point = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    if hashlib.sha256(point).digest() != key_id:
        raise AttestError("key_mismatch")
    # 7. A new key's counter is 0. 8. The AAGUID says development or production.
    if counter != 0:
        raise AttestError("counter_invalid")
    if len(auth) < 55:
        raise AttestError("malformed")
    environment = AAGUIDS.get(auth[37:53])
    if environment is None:
        raise AttestError("aaguid_invalid")
    # 9. The credential id is the key id.
    n = int.from_bytes(auth[53:55], "big")
    if auth[55:55 + n] != key_id:
        raise AttestError("key_mismatch")
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return AttestedKey(key_id=bytes(key_id), public_key=der, app_id=app_id, environment=environment, counter=0)


def verify_assertion(assertion, client_data, public_key_der, app_id, prev_counter):
    """Verify an assertion (bytes) over `client_data` (the bytes whose SHA-256 the app passed as clientDataHash)
    with the stored key. Returns the new counter, which must be stored only if it is still above the old one."""
    obj = _cbor_map(assertion, MAX_ASSERTION)
    sig, auth = obj.get("signature"), obj.get("authenticatorData")
    if not isinstance(sig, bytes) or not isinstance(auth, bytes):
        raise AttestError("malformed")
    nonce = hashlib.sha256(auth + hashlib.sha256(client_data).digest()).digest()
    pub = serialization.load_der_public_key(public_key_der)
    try:
        # The device signs the nonce with ECDSA-SHA256, so the digest checked is SHA256(nonce) (the real-device
        # fixture fails with the nonce as a prehashed digest).
        pub.verify(sig, nonce, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AttestError("signature_invalid") from None
    auth, got_app, counter = _auth_data(auth, [app_id])
    if got_app != app_id:
        raise AttestError("wrong_app")
    if counter <= prev_counter:
        raise AttestError("counter_replayed")
    return counter
