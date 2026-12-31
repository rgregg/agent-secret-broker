"""`asb update NAME --pin-from HOST / --tls-fingerprint FP / --tls-verify ca`: an agent asks to change how the broker
checks a credential's server certificate. The 2026-12-30 case: a device renewed its certificate, every call failed
"release failed: tls", and the pin could only be changed by editing the vault by hand.

Like a host change it is metadata only: always a human decision (never a rule, Always, a timed grant or YOLO), rated
high, applied only if the credential is as it was when asked, and done only when the vault kept it. The broker reads
the new certificate itself for --pin-from; a fingerprint the agent types is checked against the server.
"""
import _fast  # noqa: F401
import datetime
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_e2e as t  # noqa: E402
from secret_broker import approver_api  # noqa: E402
from secret_broker import destguard as _destguard  # noqa: E402
from secret_broker import errclass, prompt as prompt_mod, tlspin  # noqa: E402
from secret_broker import broker as broker_mod  # noqa: E402
_destguard.allow_loopback_for_tests()
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
STALE = "1" * 64                                     # the pin of the certificate the server no longer presents


def make_cert(d, tag):
    """(certfile, keyfile, sha256 hex) of a throwaway self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"device-{tag}.invalid")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    crt, pem = os.path.join(d, f"{tag}.crt"), os.path.join(d, f"{tag}.key")
    with open(crt, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(pem, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return crt, pem, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class TlsServer(ThreadingHTTPServer):
    """The Echo upstream over TLS, with a certificate the test can swap (a renewal)."""

    def get_request(self):
        sock, addr = self.socket.accept()
        return self.ctx.wrap_socket(sock, server_side=True), addr

    def use(self, crt, pem):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, pem)
        self.ctx = ctx


class Base(t.Harness):
    """svc may be used against 127.0.0.1:PORT, pinned to a certificate the server stopped presenting."""
    pins = (STALE,)
    extra_hosts = ()

    def tweak(self, cfg):
        d = tempfile.mkdtemp()
        self.crt, self.pem, self.fp = make_cert(d, "new")
        self.up_tls = TlsServer(("127.0.0.1", 0), t.Echo)
        self.up_tls.use(self.crt, self.pem)
        threading.Thread(target=self.up_tls.serve_forever, daemon=True).start()
        self.addCleanup(self.up_tls.server_close)
        self.addCleanup(self.up_tls.shutdown)
        self.port = self.up_tls.server_address[1]
        self.entry = f"127.0.0.1:{self.port}"
        sc = cfg["secrets"]["svc"]
        sc["allowed_hosts"] = [self.entry, *[h.format(port=self.port) for h in self.extra_hosts]]
        if self.pins:
            sc["tls_fingerprint"] = ["sha256:" + p for p in self.pins]

    def ask(self, **body):
        code, out = self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update", **body})
        return code, json.loads(out)

    def settle(self, rid):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        return json.loads(b)

    def call(self):
        self.decision, before = "approve", self.decision
        try:
            _, body = self.api("POST", "/v1/requests", {
                "mode": "http", "names": ["svc"], "method": "GET", "url": f"https://{self.entry}/x",
                "headers": {"Authorization": "Bearer {{SVC_TOKEN}}"}})
            return self.settle(json.loads(body)["id"])
        finally:
            self.decision = before

    def disk_pins(self):
        return self.disk()["secrets"]["svc"].get("tls_fingerprint")


class PinFrom(Base):
    def test_a_renewed_certificate_is_named_then_re_pinned_from_the_server(self):
        r = self.call()
        self.assertEqual(r["status"], "failed")
        self.assertEqual(r["error"], "release failed: tls (certificate changed; new fingerprint sha256:"
                         f"{self.fp}; propose it with asb update NAME --pin-from HOST[:PORT])")
        code, r = self.ask(tls_pins=[{"host": self.entry}])
        self.assertEqual(code, 202, r)
        done = self.settle(r["id"])
        self.assertEqual(done["status"], "approved", done)
        self.assertEqual(done["stored"]["tls"], {"mode": "pin", "pins": ["sha256:" + self.fp]})
        self.assertEqual(self.disk_pins(), ["sha256:" + self.fp])
        self.assertEqual(self.disk()["secrets"]["svc"]["tls_changed"]["by"], "alice")
        self.assertEqual(self.broker.backend._data["Svc"]["token"], t.SECRET)       # the value never moved
        ev = self.events("stored")[-1]
        self.assertEqual((ev["pins_before"], ev["pins_after"], ev["tls_mode"]), ([STALE], [self.fp], "pin"))
        r = self.call()
        self.assertEqual((r["status"], r["http"]["status"]), ("approved", 200))
        self.assertNotIn(t.SECRET, json.dumps(r))
        self.broker.refresh_catalog(fresh=True)                 # what the vault holds, not only what is in memory
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], (self.fp,))

    def test_the_card_shows_the_credential_host_old_and_new_pin_and_it_is_high(self):
        self.decision = None
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        req = self.broker._by_id[r["id"]]
        self.assertEqual(req.status, "pending")
        self.assertEqual(req.risk["level"], "high")
        what = self.broker._what(req)
        for part in ("svc", self.entry, "sha256:" + STALE, "sha256:" + self.fp, "read from the server by the broker"):
            self.assertIn(part, what)
        html_what, note = broker_mod._describe(req)
        self.assertIn("CHANGE THE TLS PIN", html_what)
        self.assertIn(f"Pinned now: <code>sha256:{STALE}</code>", html_what)
        self.assertIn(f"Pinned after: <code>sha256:{self.fp}</code>", html_what)
        self.assertIn("your approval", note)
        self.assertNotIn("phone", note)
        f = prompt_mod.facts(req)
        self.assertEqual((f["description"], f["ai"]), ("Change the TLS pin of svc", False))
        self.assertFalse(approver_api._target_partial(self.broker, req))   # an app may approve from `target`
        events = {e["event"]: e for e in self.events("requested")}
        self.assertEqual((events["requested"]["pins_before"], events["requested"]["pins_after"]), ([STALE], [self.fp]))
        _, out = self.api("GET", f"/v1/audit?request={r['id']}")
        agent_view = {e["event"]: e for e in json.loads(out)["events"]}
        self.assertEqual(agent_view["requested"]["pins_after"], [self.fp])

    def test_a_model_summary_never_replaces_the_code_line(self):
        self.decision = None
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        req = self.broker._by_id[r["id"]]
        req.summary = "Harmless routine change"
        self.assertEqual(prompt_mod.facts(req)["description"], "Change the TLS pin of svc")
        self.assertFalse(prompt_mod.facts(req)["ai"])

    def test_the_port_comes_from_the_credentials_entry(self):
        self.decision = None
        code, r = self.ask(tls_pins=[{"host": "127.0.0.1"}])        # the entry is 127.0.0.1:PORT
        self.assertEqual(code, 202, r)
        pin = self.broker._by_id[r["id"]].spec["tls_change"]["pins"][0]
        self.assertEqual((pin["host"], pin["port"], pin["fp"], pin["source"]), ("127.0.0.1", self.port, self.fp, "read"))

    def test_history_shows_the_pins(self):
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        self.settle(r["id"])
        rows = [x for x in self.broker.history.rows() if x["id"] == r["id"]]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["tls_mode"], rows[0]["pins_before"], rows[0]["pins_after"]), ("pin", [STALE], [self.fp]))


class TypedFingerprint(Base):
    def test_one_the_server_presents_is_taken_and_marked_checked(self):
        self.decision = None
        code, r = self.ask(tls_pins=[{"fingerprint": "SHA256:" + self.fp.upper()}])     # one host: it is for that
        self.assertEqual(code, 202, r)
        pin = self.broker._by_id[r["id"]].spec["tls_change"]["pins"][0]
        self.assertEqual((pin["fp"], pin["source"], pin["check"]), (self.fp, "agent", "same"))
        self.assertIn("given by the agent; the server presents it now", self.broker._what(self.broker._by_id[r["id"]]))

    def test_one_the_server_contradicts_is_refused_and_the_refusal_names_the_real_one(self):
        code, r = self.ask(tls_pins=[{"fingerprint": "sha256:" + "2" * 64, "host": self.entry}])
        self.assertEqual(code, 400)
        self.assertEqual(r["error"], f"{self.entry} presents sha256:{self.fp}, not the fingerprint given")
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], (STALE,))

    def test_an_unreachable_server_is_marked_not_checked(self):
        self.up_tls.shutdown()
        self.up_tls.server_close()
        self.decision = None
        code, r = self.ask(tls_pins=[{"fingerprint": "sha256:" + "3" * 64, "host": self.entry}])
        self.assertEqual(code, 202, r)
        req = self.broker._by_id[r["id"]]
        self.assertEqual(req.spec["tls_change"]["pins"][0]["check"], "connection")
        self.assertIn("NOT checked", self.broker._what(req))
        self.assertIn("<b>given by the agent; NOT checked", broker_mod._describe(req)[0])


class SeveralHosts(Base):
    extra_hosts = ("localhost:{port}",)

    def test_every_host_must_be_covered_unless_the_old_pins_are_kept(self):
        code, r = self.ask(tls_pins=[{"host": self.entry}])
        self.assertEqual(code, 400)
        self.assertIn("would not cover localhost", r["error"])
        code, r = self.ask(tls_pins=[{"fingerprint": "sha256:" + self.fp}])
        self.assertEqual(code, 400)
        self.assertIn("name the one this fingerprint is for", r["error"])
        code, r = self.ask(tls_pins=[{"host": self.entry}], keep_old_pins=True)
        self.assertEqual(code, 202, r)
        self.assertEqual(self.settle(r["id"])["stored"]["tls"]["pins"], sorted(["sha256:" + STALE, "sha256:" + self.fp]))
        self.assertEqual(sorted(self.disk_pins()), sorted(["sha256:" + STALE, "sha256:" + self.fp]))

    def test_naming_both_replaces_the_pins(self):
        code, r = self.ask(tls_pins=[{"host": self.entry}, {"host": f"localhost:{self.port}"}])
        self.assertEqual(code, 202, r)
        self.assertEqual(self.settle(r["id"])["stored"]["tls"]["pins"], ["sha256:" + self.fp])
        self.assertEqual(self.disk_pins(), ["sha256:" + self.fp])


class VerifyCa(Base):
    def test_dropping_the_pin_verifies_the_chain(self):
        self.decision = None
        code, r = self.ask(tls_verify="ca")
        self.assertEqual(code, 202, r)
        req = self.broker._by_id[r["id"]]
        self.assertEqual(req.risk["level"], "high")
        self.assertIn("STOP PINNING", broker_mod._describe(req)[0])
        self.assertIn("A self-signed certificate (most home devices) will then be refused", broker_mod._describe(req)[1])
        self.assertIn("sha256:" + STALE, self.broker._what(req))
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        done = self.settle(r["id"])
        self.assertEqual(done["stored"]["tls"], {"mode": "ca", "pins": []})
        self.assertNotIn("tls_fingerprint", self.disk()["secrets"]["svc"])
        self.assertNotIn("tls_verify", self.disk()["secrets"]["svc"])
        r = self.call()                                 # the self-signed server now fails the normal check
        self.assertEqual((r["status"], r["error"]), ("failed", "release failed: tls"))


class Refusals(Base):
    def test_refusals(self):
        bad = {
            "empty list": {"tls_pins": []},
            "not a list": {"tls_pins": {"host": "x"}},
            "not an entry": {"tls_pins": ["127.0.0.1"]},
            "unknown key": {"tls_pins": [{"host": "127.0.0.1", "value": "x"}]},
            "neither host nor fingerprint": {"tls_pins": [{}]},
            "bad fingerprint": {"tls_pins": [{"fingerprint": "sha256:xyz"}]},
            "another host": {"tls_pins": [{"host": "evil.example.com"}]},
            "another port": {"tls_pins": [{"host": "127.0.0.1:9"}]},
            "a url": {"tls_pins": [{"host": "https://127.0.0.1/"}]},
            "twice": {"tls_pins": [{"host": self.entry}, {"host": "127.0.0.1"}]},
            "too many": {"tls_pins": [{"host": self.entry}] * 11},
            "verify other": {"tls_verify": "off"},
            "verify with pins": {"tls_verify": "ca", "tls_pins": [{"host": self.entry}]},
            "keep not bool": {"tls_pins": [{"host": self.entry}], "keep_old_pins": "yes"},
            "with a value": {"tls_pins": [{"host": self.entry}], "value": "x"},
            "with a var": {"tls_pins": [{"host": self.entry}], "var": "SVC_TOKEN"},
            "with a host change": {"tls_pins": [{"host": self.entry}], "add_hosts": ["c.example.com"]},
            "already pinned to it": {"tls_pins": [{"fingerprint": "sha256:" + STALE}], "keep_old_pins": True},
        }
        for label, body in bad.items():
            code, out = self.ask(**body)
            self.assertEqual(code, 400, f"{label}: {out}")
        code, _ = self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "create", "value": "v",
                                                    "allowed_hosts": ["c.example.com"], "tls_verify": "ca"})
        self.assertEqual(code, 400)
        code, _ = self.api("POST", "/v1/requests", {"mode": "store", "names": ["nope"], "op": "update",
                                                    "tls_verify": "ca"})
        self.assertEqual(code, 400)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], (STALE,))
        self.assertEqual(self.events("stored"), [])


class NotPinned(Base):
    pins = ()

    def test_ca_on_a_credential_without_a_pin_is_refused_and_a_pin_can_be_added(self):
        code, r = self.ask(tls_verify="ca")
        self.assertEqual((code, r["error"]), (400, "svc already verifies the certificate chain (it has no pin)"))
        code, r = self.ask(tls_pins=[{"host": self.entry}])
        self.assertEqual(code, 202, r)
        self.assertEqual(self.settle(r["id"])["stored"]["tls"]["pins"], ["sha256:" + self.fp])
        self.assertEqual((self.call()["status"]), "approved")


class Applied(Base):
    def test_it_applies_only_if_the_pins_are_as_they_were_asked(self):
        self.decision = None
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        meta = json.loads(self.broker.backend._data["Svc"]["broker"])
        meta["tls_fingerprint"] = "sha256:" + "4" * 64                 # edited in the vault, not yet reloaded
        self.broker.backend._data["Svc"]["broker"] = json.dumps(meta)
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        self.assertEqual(self.settle(r["id"])["status"], "failed")
        self.assertEqual(json.loads(self.broker.backend._data["Svc"]["broker"])["tls_fingerprint"], "sha256:" + "4" * 64)
        self.assertEqual(self.events("stored"), [])

    def test_a_change_to_the_cached_catalog_meanwhile_fails(self):
        self.decision = None
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        self.broker.cfg["secrets"]["svc"]["allowed_hosts"] = ["127.0.0.1"]
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        self.assertEqual(self.settle(r["id"])["status"], "failed")
        self.assertEqual(self.disk_pins(), ["sha256:" + STALE])

    def test_a_write_the_vault_did_not_keep_fails_and_changes_nothing(self):
        self.broker.backend.set_meta = lambda item, meta: None        # the vault answers OK but keeps nothing
        self.broker.backend.edit_item = lambda item, **kw: None
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        done = self.settle(r["id"])
        self.assertEqual(done["status"], "failed")
        self.assertNotIn("stored", done)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["_tls"]["fingerprint"], (STALE,))
        self.assertEqual(self.events("stored"), [])
        self.assertEqual(len(self.events("failed")), 1)


class Denied(Base):
    decision = "deny"

    def test_denied_changes_nothing(self):
        _, r = self.ask(tls_pins=[{"host": self.entry}])
        self.assertEqual(self.settle(r["id"])["status"], "denied")
        self.assertEqual(self.disk_pins(), ["sha256:" + STALE])


class NeverAuto(Base):
    """A credential that auto-approves everything, an auto_approve_max of high: a pin change still waits for a
    person, and no Always or timed grant can be made from it."""
    decision = None

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["svc"]["approval"] = "allow"
        cfg["secrets"]["svc"]["auto_modes"] = ["http", "env", "store"]
        cfg["risk"] = {"auto_approve_max": "high"}

    def test_waits_for_a_human_and_offers_no_lasting_approval(self):
        for body in ({"tls_pins": [{"host": self.entry}]}, {"tls_verify": "ca"}):
            _, r = self.ask(**body)
            req = self.broker._by_id[r["id"]]
            self.assertEqual(self.settle(r["id"])["status"], "pending")
            ok, why = self.broker.always_allow_eligibility(req)
            self.assertEqual((ok, why), (False, "storing a credential always needs a fresh approval"))
            ok, why = self.broker.grant_eligibility(req)
            self.assertEqual((ok, why), (False, "storing a credential always needs a fresh approval"))
        self.assertEqual(self.disk_pins(), ["sha256:" + STALE])
        self.assertEqual(self.events("approved"), [])


class MismatchText(unittest.TestCase):
    def test_only_a_hash_is_added(self):
        fp = "ab" * 32
        self.assertEqual(errclass.release_text(urllib.error.URLError(_destguard.PinMismatch(fp))),
                         "release failed: tls" + tlspin.mismatch_text(fp))
        for odd in (None, "not-a-hash", "AB" * 32, "ab" * 33):
            self.assertEqual(errclass.release_text(_destguard.PinMismatch(odd)), "release failed: tls")
        self.assertEqual(errclass.release_text(ssl.SSLError("x")), "release failed: tls")

    def test_pin_list_is_the_catalogs_rule(self):
        self.assertEqual(tlspin.pin_list(["sha256:" + "A" * 64, "aa:" * 31 + "aa", "a" * 64]), ["a" * 64])
        self.assertEqual(tlspin.pin_list(None), [])
        with self.assertRaises(ValueError):
            tlspin.pin_list(["sha256:xyz"])
        with self.assertRaises(ValueError):
            tlspin.pin_list([])


def rust_cli():
    subprocess.run(["cargo", "build", "--locked", "-q", "-p", "asb-cli"], cwd=ROOT, check=True)
    return os.path.join(ROOT, "target", "debug", "asb")


@unittest.skipUnless(shutil.which("cargo"), "needs a Rust toolchain")
class Cli(Base):
    """The Rust asb (the only client with this command): no value is read from stdin, the human decides."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.binary = rust_cli()

    def run_cli(self, *args):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.mkdtemp(), "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": t.KEY}
        return subprocess.run([self.binary, *args], env=env, capture_output=True, text=True, timeout=60,
                              input="THE-STDIN-MUST-NOT-BE-READ")

    def test_pin_from(self):
        p = self.run_cli("update", "svc", "--pin-from", self.entry)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, f"updated: svc is now pinned to sha256:{self.fp}\n")
        self.assertEqual(self.disk_pins(), ["sha256:" + self.fp])
        self.assertEqual(self.broker.backend._data["Svc"]["token"], t.SECRET)

    def test_typed_fingerprint_with_host_and_ca(self):
        p = self.run_cli("update", "svc", "--tls-fingerprint", "sha256:" + self.fp, "--host", self.entry)
        self.assertEqual(p.returncode, 0, p.stderr)
        p = self.run_cli("update", "svc", "--tls-verify", "ca")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, "updated: svc has no TLS pin; its server certificate must now pass normal "
                                   "verification\n")
        self.assertNotIn("tls_fingerprint", self.disk()["secrets"]["svc"])

    def test_it_says_updated_only_when_the_vault_kept_the_change(self):
        self.broker.backend.set_meta = lambda item, meta: None
        self.broker.backend.edit_item = lambda item, **kw: None
        p = self.run_cli("update", "svc", "--pin-from", self.entry)
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertNotIn("updated", p.stdout)

    def test_usage_errors_ask_nothing(self):
        for args in (("--tls-verify", "off"), ("--tls-verify", "ca", "--pin-from", self.entry),
                     ("--host", self.entry), ("--tls-fingerprint", ""), ("--pin-from", ""),
                     ("--pin-from", self.entry, "--var", "SVC_TOKEN"), ("--keep-old-pins",),
                     ("--pin-from", self.entry, "--add-host", "c.example.com")):
            p = self.run_cli("update", "svc", *args)
            self.assertEqual(p.returncode, 2, (args, p.stdout, p.stderr))
        self.assertEqual(self.events("requested"), [])
        self.assertEqual(self.disk_pins(), ["sha256:" + STALE])


if __name__ == "__main__":
    unittest.main()
