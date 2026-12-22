"""The `apns` notify transport (secret_broker/apns.py) and its approver API routes: config, the provider token,
the device store, the payload and its buttons, Apple's error answers, receipts, the unconfirmed-push watchdog, the
HTTP/2 client against a local HTTP/2 server, and /v1/approver/devices and /receipt end to end."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import collections
import dataclasses
import datetime
import json
import os
import secrets
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from secret_broker import apns, audit_api, notify, presence  # noqa: E402
import test_e2e as t  # noqa: E402
from secret_broker.notify import NotifyError  # noqa: E402

TOKEN = "ab" * 32
TOKEN2 = "cd" * 32


def p8():
    key = ec.generate_private_key(ec.SECP256R1())
    return key, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()).decode()


_KEY, _PEM = p8()


def spec(**over):
    sp = {"type": "apns", "team_id": "TEAM123456", "key_id": "KEY1234567", "key_file": "/secrets/apns.p8",
          "topic": "com.ryangregg.asb-approver.ios"}
    sp.update(over)
    return sp


def cfg(**over):
    return apns.parse_config(spec(**over), "notify[0]", lambda p: _PEM)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class FakeApple:
    """Stands in for H2Sender: records each push and answers from `answers` (token -> (status, body)), else 200."""

    def __init__(self):
        self.calls, self.answers, self.raise_for = [], {}, set()
        self.queue = collections.defaultdict(list)     # token -> answers given once each, before `answers`
        self.during = None          # called with the call record while Apple "is answering"

    def __call__(self, host, path, headers, body):
        token = path.rsplit("/", 1)[-1]
        call = {"host": host, "path": path, "headers": dict(headers), "body": json.loads(body), "token": token}
        self.calls.append(call)
        if token in self.raise_for:
            raise OSError("down")
        if self.during is not None:
            self.during(call)
        status, data = self.queue[token].pop(0) if self.queue[token] else self.answers.get(token, (200, b""))
        return status, {}, data

    def alerts(self):
        return [c for c in self.calls if c["headers"]["apns-push-type"] == "alert"]


def note(rid="Rid_000000001", risk="high", actions=("deny", "approve"), names=("github-token",), expires=None):
    return notify.Notification(
        rid=rid, tag=f"secret-{rid[:8]}", title="Secret request [HIGH]", text="full text with secrets? never",
        names=list(names), risk=risk, url="https://secrets.example/approve/x", source="laptop",
        summary="a model summary", expires_at=expires or 1_800_000_300.0,
        actions=[notify.Action(a, notify.ACTION_LABELS[a]) for a in actions], action_token="SHARED-TOKEN")


class Config(unittest.TestCase):
    def test_valid(self):
        c = cfg()
        self.assertEqual((c["team_id"], c["key_id"], c["topic"], c["receipt_s"], c["resend_unconfirmed"]),
                         ("TEAM123456", "KEY1234567", "com.ryangregg.asb-approver.ios", 30, True))

    def test_refusals_name_the_field(self):
        bad = {"team_id": "short", "key_id": "lower12345", "topic": "nodots", "receipt_s": 1,
               "resend_unconfirmed": "yes", "nope": 1}
        for k, v in bad.items():
            with self.assertRaises(ValueError) as e:
                cfg(**{k: v})
            self.assertIn(f"notify[0].{k}", str(e.exception))
        with self.assertRaises(ValueError) as e:
            apns.parse_config(spec(), "notify[0]", lambda p: "not a key")
        self.assertIn("notify[0].key_file", str(e.exception))
        rsa_pem = __import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["x"]).generate_private_key(
            65537, 2048).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).decode()
        with self.assertRaises(ValueError):
            apns.parse_config(spec(), "notify[0]", lambda p: rsa_pem)

        def missing(p):
            raise FileNotFoundError(p)
        with self.assertRaises(ValueError) as e:
            apns.parse_config(spec(), "notify[0]", missing)
        self.assertIn("missing or unreadable", str(e.exception))

        def binary(p):                  # a DER key file read as text
            return b"\x30\x81\x87\xff".decode("utf-8")
        with self.assertRaises(ValueError) as e:
            apns.parse_config(spec(), "notify[0]", binary)
        self.assertIn("notify[0].key_file is not a PEM private key", str(e.exception))

    def test_build_needs_approver_api(self):
        store = apns.DeviceStore(os.path.join(tempfile.mkdtemp(), "d.json"))
        with self.assertRaises(ValueError) as e:
            notify.build({"notify": [spec()]}, lambda p: _PEM, apns_store=store)
        self.assertIn("approver_api", str(e.exception))
        n = notify.build({"notify": [spec()], "approver_api": {}}, lambda p: _PEM, apns_store=store)
        self.assertEqual(notify.transport_type(n), "apns")
        self.assertFalse(n.carries_token)

    def test_buttons_follow_the_app_banner_policy(self):
        store = apns.DeviceStore(os.path.join(tempfile.mkdtemp(), "d.json"))
        n = notify.build({"notify": [spec()], "approver_api": {"actions": {"approve_max_risk": "medium"}}},
                         lambda p: _PEM, apns_store=store)
        self.assertEqual(n.action_policy, {"approve_max_risk": "medium", "deny": True})
        own = notify.build({"notify": [spec(actions={"approve_max_risk": "low"})],
                            "approver_api": {"actions": {"approve_max_risk": "medium"}}}, lambda p: _PEM,
                           apns_store=store)
        self.assertEqual(own.action_policy["approve_max_risk"], "low")      # its own `actions` wins
        self.assertIsNone(notify.build({"notify": [spec()], "approver_api": {}}, lambda p: _PEM,
                                       apns_store=store).action_policy)

    def test_presence_holds_apns_like_webpush(self):
        self.assertIn("apns", presence.parse_config(None)["transports"])


class Provider(unittest.TestCase):
    def test_jwt_is_es256_signed_by_the_key(self):
        clock = Clock()
        pt = apns.ProviderToken("TEAM123456", "KEY1234567", _KEY, clock=clock)
        tok = pt.get()
        head, body, sig = tok.split(".")

        def dec(s):
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        self.assertEqual(json.loads(dec(head)), {"alg": "ES256", "kid": "KEY1234567"})
        self.assertEqual(json.loads(dec(body)), {"iss": "TEAM123456", "iat": int(clock.t)})
        raw = dec(sig)
        self.assertEqual(len(raw), 64)
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        _KEY.public_key().verify(der, f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))

    def test_cached_then_renewed(self):
        clock = Clock()
        pt = apns.ProviderToken("TEAM123456", "KEY1234567", _KEY, clock=clock)
        first = pt.get()
        clock.t += 49 * 60
        self.assertEqual(pt.get(), first)
        clock.t += 2 * 60
        second = pt.get()
        self.assertNotEqual(second, first)
        clock.t += 1
        pt.invalidate()
        self.assertNotEqual(pt.get(), second)


class Store(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "apns_devices.json")
        self.store = apns.DeviceStore(self.path)

    def test_add_update_remove_and_view_hides_token(self):
        did, created = self.store.add("alice", TOKEN.upper(), "sandbox", "Ryan’s iPhone\x07")
        self.assertTrue(created)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        again, created = self.store.add("alice", TOKEN, "production", "iPhone")
        self.assertEqual((again, created), (did, False))
        self.assertEqual(self.store.get(did)["environment"], "production")
        view = self.store.view("alice")
        self.assertEqual(len(view), 1)
        self.assertNotIn("token", view[0])
        self.assertNotIn(TOKEN, json.dumps(view))
        self.assertEqual(self.store.view("bob"), [])
        self.assertFalse(self.store.remove(did, "bob"))
        self.assertTrue(self.store.remove(did, "alice"))
        self.assertEqual(self.store.all(), [])

    def test_bad_values_and_cap(self):
        for tok, env in (("xyz", "production"), (TOKEN, "staging"), ("", "sandbox"), ("ab" * 101, "sandbox")):
            with self.assertRaises(ValueError):
                self.store.add("alice", tok, env, "x")
        for i in range(apns.MAX_DEVICES):
            self.store.add("alice", f"{i:064x}", "sandbox", "x")
        with self.assertRaises(ValueError) as e:
            self.store.add("alice", "f" * 64, "sandbox", "x")
        self.assertEqual(str(e.exception), "too_many")
        self.store.add("bob", "f" * 64, "sandbox", "x")         # the cap is per approver

    def test_names_are_cleaned(self):
        self.assertEqual(apns.clean_name("a‮b\nc"), "abc")
        self.assertEqual(apns.clean_name(""), "iPhone")
        self.assertEqual(len(apns.clean_name("x" * 500)), apns.NAME_MAX)

    def test_corrupt_file_is_empty(self):
        with open(self.path, "w") as f:
            f.write("{not json")
        self.assertEqual(self.store.all(), [])
        with open(self.path + ".corrupt") as f:        # kept aside, never overwritten by the next save
            self.assertEqual(f.read(), "{not json")


class Categories(unittest.TestCase):
    def test_mac_rules(self):
        c = apns.category_for_buttons
        self.assertEqual(c(["deny", "approve"]), "ASB_APPROVE_DENY")      # whatever the risk: no Face ID category
        self.assertEqual(c(["approve"]), "ASB_NONE")         # Approve only ever beside Deny
        self.assertEqual(c(["deny"]), "ASB_DENY")
        self.assertEqual(c([]), "ASB_NONE")
        self.assertEqual(c(["deny"], review=True), "ASB_REVIEW")
        self.assertEqual(c([], review=True), "ASB_REVIEW_ONLY")
        self.assertEqual(c(["deny"], entry=True), "ASB_ENTER_VALUE")
        self.assertEqual(c([], entry=True), "ASB_ENTER_VALUE_ONLY")
        self.assertEqual(c(["deny", "approve"], approvable=False), "ASB_DENY")
        self.assertNotIn("ASB_APPROVE_DENY_CONFIRM", apns.CATEGORIES.values())


class Transport(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = apns.DeviceStore(os.path.join(tempfile.mkdtemp(), "d.json"), clock=self.clock)
        self.apple = FakeApple()
        self.events = []
        self.t = apns.ApnsNotifier(self.store, cfg(), sender=self.apple, clock=self.clock, autostart=False)
        self.t._log = lambda ev, **f: self.events.append((ev, f))
        self.did, _ = self.store.add("alice", TOKEN, "production", "iPhone")

    def ev(self, name):
        return [f for e, f in self.events if e == name]

    def watch(self, did=None):
        """Arm the watchdog for a device, as its first receipt does."""
        self.store.update(did or self.did, lambda d: d.update(watched=True))

    def last_rc(self):
        return self.apple.alerts()[-1]["body"]["asb"]["rc"]

    def test_payload_and_headers(self):
        self.store.add("alice", TOKEN2, "sandbox", "Dev iPhone")
        self.t.send(note())
        self.assertEqual(len(self.apple.calls), 2)
        by_token = {c["token"]: c for c in self.apple.calls}
        prod, dev = by_token[TOKEN], by_token[TOKEN2]
        self.assertEqual((prod["host"], dev["host"]), ("api.push.apple.com", "api.sandbox.push.apple.com"))
        h = prod["headers"]
        self.assertEqual((h["apns-topic"], h["apns-push-type"], h["apns-priority"], h["apns-expiration"],
                          h["apns-collapse-id"]),
                         ("com.ryangregg.asb-approver.ios", "alert", "10", "1800000300", "secret-Rid_0000"))
        self.assertTrue(h["authorization"].startswith("bearer ey"))
        b = prod["body"]
        self.assertEqual(b["aps"], {"alert": {"title": "Secret request [HIGH]", "body": "github-token"},
                                    "category": "ASB_APPROVE_DENY", "interruption-level": "time-sensitive",
                                    "mutable-content": 1, "thread-id": "asb", "sound": "default"})
        self.assertEqual(set(b["asb"]), {"v", "id", "dev", "rc", "risk"})
        self.assertEqual((b["asb"]["id"], b["asb"]["dev"], b["asb"]["risk"]), ("Rid_000000001", self.did, "high"))
        # what crosses Apple: never the text, summary, URL, source or the shared action token
        raw = json.dumps(self.apple.calls)
        for secret in ("full text", "a model summary", "secrets.example", "laptop", "SHARED-TOKEN"):
            self.assertNotIn(secret, raw)
        # a fresh nonce per device
        self.assertNotEqual(prod["body"]["asb"]["rc"], dev["body"]["asb"]["rc"])
        self.assertEqual(self.store.get(self.did)["last_ok"], int(self.clock.t))

    def test_no_devices_or_all_failing_raises(self):
        self.store.remove(self.did)
        with self.assertRaises(NotifyError):
            self.t.send(note())
        self.store.add("alice", TOKEN, "production", "iPhone")
        self.apple.answers[TOKEN] = (500, b'{"reason":"InternalServerError"}')
        with self.assertRaises(NotifyError):
            self.t.send(note())
        self.assertEqual(self.ev("apns_send_failed")[-1]["status"], 500)
        self.assertEqual(self.ev("apns_send_failed")[-1]["reason"], "InternalServerError")
        self.assertEqual(self.store.all()[0]["last_error"], "HTTP 500 InternalServerError")

    def test_gone_device_is_dropped_and_audited(self):
        self.store.add("alice", TOKEN2, "production", "Old iPhone")
        gone_at = int((self.clock.t + 5) * 1000)
        self.apple.answers[TOKEN2] = (410, b'{"reason":"Unregistered","timestamp":%d}' % gone_at)
        self.t.send(note())         # the other device took it
        self.assertEqual([d["token"] for d in self.store.all()], [TOKEN])
        got = self.ev("apns_device_unregistered")
        self.assertEqual((got[0]["status"], got[0]["reason"]), (410, "Unregistered"))

    def test_only_a_stale_410_removes_a_device(self):
        """A device that registered again after Apple's timestamp stays; a wrong topic or environment (a config
        typo, BadDeviceToken) is audited and keeps every device."""
        self.store.add("alice", TOKEN2, "production", "iPhone")
        self.clock.t += 100
        self.store.add("alice", TOKEN2, "production", "iPhone")         # registered again since
        self.apple.answers[TOKEN2] = (410, b'{"reason":"Unregistered","timestamp":%d}'
                                      % int((self.clock.t - 50) * 1000))
        self.t.send(note())
        self.assertEqual(len(self.store.all()), 2)
        self.assertEqual(self.ev("apns_device_unregistered"), [])
        self.assertEqual(self.ev("apns_send_failed")[-1]["status"], 410)
        for reason in (b"BadDeviceToken", b"DeviceTokenNotForTopic"):
            self.apple.answers[TOKEN] = self.apple.answers[TOKEN2] = (400, b'{"reason":"%s"}' % reason)
            with self.assertRaises(NotifyError):
                self.t.send(note("Rid_000000002"))
            self.assertEqual(len(self.store.all()), 2)
            self.assertEqual(self.ev("apns_send_failed")[-1]["reason"], reason.decode())

    def test_odd_reason_text_is_not_logged(self):
        self.apple.answers[TOKEN] = (400, b'{"reason":"<script>alert(1)</script>"}')
        with self.assertRaises(NotifyError):
            self.t.send(note())
        self.assertIsNone(self.ev("apns_send_failed")[0]["reason"])

    def test_network_error_is_a_failed_send(self):
        self.apple.raise_for.add(TOKEN)
        with self.assertRaises(NotifyError):
            self.t.send(note())
        self.assertEqual(self.ev("apns_send_failed")[0]["reason"], "OSError")

    def test_expired_provider_token_is_renewed_and_the_push_retried(self):
        self.t.send(note())
        first = self.apple.calls[-1]["headers"]["authorization"]
        self.clock.t += 21 * 60                         # older than Apple's 20-minute renewal floor
        self.apple.queue[TOKEN].append((403, b'{"reason":"ExpiredProviderToken"}'))
        self.t.send(note("Rid_000000002"))              # no NotifyError: the retry went through
        a, b = self.apple.calls[-2:]
        self.assertEqual(a["headers"]["authorization"], first)
        self.assertNotEqual(b["headers"]["authorization"], first)
        self.assertEqual(b["body"]["asb"]["id"], "Rid_000000002")
        self.assertEqual(self.ev("apns_send_failed"), [])

    def test_a_fresh_token_refused_is_not_rebuilt_every_push(self):
        """A wrong key id makes Apple refuse every token: renewing at each push would only add
        TooManyProviderTokenUpdates. One try per push, and the token stays until it is old enough."""
        self.apple.answers[TOKEN] = (403, b'{"reason":"InvalidProviderToken"}')
        for i in range(3):
            with self.assertRaises(NotifyError):
                self.t.send(note(f"Rid_00000000{i}"))
        self.assertEqual(len(self.apple.calls), 3)
        self.assertEqual(len({c["headers"]["authorization"] for c in self.apple.calls}), 1)

    def test_receipt_matches_once(self):
        self.t.send(note())
        rc = self.apple.calls[0]["body"]["asb"]["rc"]
        self.assertFalse(self.t.receipt("Rid_000000001", self.did, "x" * 22, "shown"))
        self.assertFalse(self.t.receipt("Rid_000000001", self.did, rc, "loud"))
        self.assertFalse(self.t.receipt("Rid_000000002", self.did, rc, "shown"))
        self.clock.t += 1.5
        self.assertTrue(self.t.receipt("Rid_000000001", self.did, rc, "breaks_focus"))
        self.assertTrue(self.t.receipt("Rid_000000001", self.did, rc, "breaks_focus"))    # a repeat: still fine
        got = self.ev("apns_delivered")
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["alert"], got[0]["after_ms"], got[0]["attempt"]), ("breaks_focus", 1500, 1))
        self.assertEqual(self.store.get(self.did)["last_receipt"], int(self.clock.t))
        self.assertEqual(self.t.waiting(), [])

    def test_unconfirmed_is_audited_and_resent_once(self):
        self.watch()
        self.t.send(note())
        rc = self.apple.calls[0]["body"]["asb"]["rc"]
        self.clock.t += 29
        self.t.check()
        self.assertEqual(self.ev("apns_unconfirmed"), [])
        self.clock.t += 1
        self.t.check()
        self.assertEqual(self.ev("apns_unconfirmed"), [{"id": "Rid_000000001", "device": self.did, "attempt": 1,
                                                        "after_s": 30, "resent": True}])
        self.assertEqual(len(self.apple.alerts()), 2)
        self.assertEqual(self.apple.calls[1]["body"]["asb"]["rc"], rc)      # either push's receipt counts
        self.assertEqual(self.apple.calls[1]["headers"]["apns-collapse-id"], "secret-Rid_0000")    # replaces it
        self.clock.t += 30
        self.t.check()
        self.assertEqual(self.ev("apns_unconfirmed")[-1]["attempt"], 2)
        self.assertFalse(self.ev("apns_unconfirmed")[-1]["resent"])
        self.assertEqual(len(self.apple.alerts()), 2)
        self.assertEqual(self.t.waiting(), [])

    def test_receipt_after_resend_and_no_resend_option(self):
        self.watch()
        self.t.send(note())
        rc = self.apple.calls[0]["body"]["asb"]["rc"]
        self.clock.t += 31
        self.t.check()
        self.assertTrue(self.t.receipt("Rid_000000001", self.did, rc, "unknown"))
        self.assertEqual(self.ev("apns_delivered")[0]["attempt"], 2)
        t2 = apns.ApnsNotifier(self.store, cfg(resend_unconfirmed=False), sender=self.apple, clock=self.clock,
                               autostart=False)
        t2._log = self.t._log
        t2.send(note("Rid_000000002"))
        n_alerts = len(self.apple.alerts())
        self.clock.t += 31
        t2.check()
        self.assertEqual(len(self.apple.alerts()), n_alerts)
        self.assertFalse(self.ev("apns_unconfirmed")[-1]["resent"])

    def test_no_resend_for_an_expired_request(self):
        self.watch()
        self.t.send(note(expires=self.clock.t + 10))
        self.clock.t += 31
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), 1)
        self.assertFalse(self.ev("apns_unconfirmed")[0]["resent"])

    def test_resolved_stops_waiting_and_sends_a_silent_cleanup(self):
        n = note()
        self.t.send(n)
        self.t.resolved(n, "approved")
        self.assertEqual(self.t.waiting(), [])
        bg = self.apple.calls[-1]
        self.assertEqual((bg["headers"]["apns-push-type"], bg["headers"]["apns-priority"]), ("background", "5"))
        self.assertEqual(bg["body"], {"aps": {"content-available": 1},
                                      "asb": {"v": 1, "id": "Rid_000000001", "tag": "secret-Rid_0000",
                                              "resolved": "approved"}})
        count = len(self.apple.calls)
        self.t.resolved(n, "approved")          # once only
        self.t.resolved(note("Rid_never"), "denied")    # never sent: nothing
        self.assertEqual(len(self.apple.calls), count)

    def test_later_prompts_and_cleanups_carry_the_settled_ids(self):
        """iOS may drop the background push: the next prompt (read by the Notification Service Extension) and the
        next cleanup carry every recently settled id, newest first."""
        a, b, c = note("Rid_00000000a"), note("Rid_00000000b"), note("Rid_00000000c")
        self.t.send(a)
        self.assertNotIn("gone", self.apple.alerts()[-1]["body"]["asb"])
        self.t.send(b)
        self.t.resolved(a, "approved")
        self.assertNotIn("gone", self.apple.calls[-1]["body"]["asb"])   # its own id is the cleanup's `id`
        self.t.resolved(b, "expired")
        self.assertEqual(self.apple.calls[-1]["body"]["asb"]["gone"], ["Rid_00000000a"])
        self.t.resolved(note("Rid_never"), "denied")    # never pushed: not listed
        self.t.send(c)
        prompt = self.apple.alerts()[-1]["body"]
        self.assertEqual(prompt["asb"]["gone"], ["Rid_00000000b", "Rid_00000000a"])
        self.assertLess(len(json.dumps(prompt)), 4096)
        self.clock.t += apns.GONE_KEEP_S + 1            # a day later nothing is listed
        self.t.send(note("Rid_00000000d"))
        self.assertNotIn("gone", self.apple.alerts()[-1]["body"]["asb"])

    def test_the_settled_list_is_bounded_and_fits_a_push(self):
        for i in range(apns.GONE_MAX + 5):
            n = note(secrets.token_urlsafe(16))         # a real request id: 22 characters
            self.t.send(n)
            self.t.resolved(n, "denied")
        self.assertEqual(len(self.t.gone()), apns.GONE_MAX)
        long = dataclasses.replace(note(secrets.token_urlsafe(16), names=("x" * 64,) * 20), title="T" * 300)
        self.t.send(long)
        body = self.apple.alerts()[-1]["body"]
        self.assertEqual(len(body["asb"]["gone"]), apns.GONE_MAX)
        self.assertLess(len(json.dumps(body, separators=(",", ":")).encode()), 4096)

    # -- notices (S1) --
    def test_a_notice_is_not_a_prompt(self):
        """YOLO mode's and enrollment notices: their own text, no buttons, no receipt nonce, never resent."""
        self.watch()
        yolo = dataclasses.replace(note("yolo-on-1800000000", actions=(), names=()), title="YOLO mode is on",
                                   text="Every request is approved for 15 minutes.", prompt=False)
        self.t.send(yolo)
        (push,) = self.apple.alerts()
        self.assertEqual(push["body"], {"aps": {"alert": {"title": "YOLO mode is on",
                                                          "body": "Every request is approved for 15 minutes."},
                                                "category": "ASB_NONE", "interruption-level": "time-sensitive",
                                                "thread-id": "asb", "sound": "default"},
                                        "asb": {"v": 1, "notice": True}})
        self.assertEqual(self.t.waiting(), [])
        self.clock.t += 60
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), 1)
        self.assertEqual(self.ev("apns_unconfirmed"), [])
        self.t.resolved(yolo, "approved")
        self.assertEqual(len(self.apple.calls), 1)          # no cleanup for a notice

    def test_an_unknown_request_id_is_a_notice_once_attached(self):
        self.t.is_request = lambda rid: rid.startswith("Rid_")
        self.t.send(note("enroll-abcdef12", actions=(), names=("new-client",)))
        self.assertEqual(self.apple.alerts()[0]["body"]["asb"], {"v": 1, "notice": True})
        self.t.send(note())
        self.assertIn("rc", self.apple.alerts()[1]["body"]["asb"])

    # -- the receipt race (S3) --
    def test_a_receipt_faster_than_apple_counts(self):
        self.watch()
        got = []
        self.apple.during = lambda call: got.append(
            self.t.receipt(call["body"]["asb"]["id"], self.did, call["body"]["asb"]["rc"], "shown"))
        self.t.send(note())
        self.assertEqual(got, [True])
        self.clock.t += 31
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), 1)
        self.assertEqual(self.ev("apns_unconfirmed"), [])

    def test_a_failed_push_leaves_nothing_waiting(self):
        self.watch()
        self.apple.answers[TOKEN] = (500, b"")
        with self.assertRaises(NotifyError):
            self.t.send(note())
        self.assertEqual(self.t.waiting(), [])

    # -- off the tailnet (S2) --
    def test_a_device_that_never_sent_a_receipt_is_not_resent_to(self):
        self.t.send(note())
        self.clock.t += 31
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), 1)
        self.assertEqual(self.ev("apns_unconfirmed"), [])
        # a late receipt still counts, and arms the device
        self.assertTrue(self.t.receipt("Rid_000000001", self.did, self.last_rc(), "shown"))
        self.assertTrue(self.store.get(self.did)["watched"])

    def test_three_missed_prompts_in_a_row_stop_the_resends_until_a_receipt(self):
        self.watch()
        for i in range(1, 4):
            self.t.send(note(f"Rid_00000000{i}"))
            self.clock.t += 31
            self.t.check()
        firsts = [e for e in self.ev("apns_unconfirmed") if e["attempt"] == 1]
        self.assertEqual([e["resent"] for e in firsts], [True, True, False])
        self.assertEqual(self.ev("apns_watch_stopped"), [{"device": self.did, "missed_in_row": 3}])
        d = self.store.get(self.did)
        self.assertEqual((d["watched"], d["missed_in_row"]), (False, 3))
        self.assertIsNotNone(d["unconfirmed_since"])
        n_alerts = len(self.apple.alerts())
        self.t.send(note("Rid_000000004"))
        self.clock.t += 31
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), n_alerts + 1)      # sent once, not resent
        self.assertEqual(len(self.ev("apns_unconfirmed")), 3 + 2)      # the attempt-2 misses of prompts 1-2
        # the device is back (Tailscale on): its receipt arms it again
        self.assertTrue(self.t.receipt("Rid_000000004", self.did, self.last_rc(), "shown"))
        d = self.store.get(self.did)
        self.assertEqual((d["watched"], d["missed_in_row"], d["unconfirmed_since"]), (True, 0, None))
        self.assertIn("unconfirmed_since", self.ev("apns_delivered")[-1])

    # -- resend vs settle (S5) --
    def test_settled_before_the_check_is_not_resent(self):
        self.watch()
        n = note()
        self.t.send(n)
        self.t.resolved(n, "denied")
        self.clock.t += 31
        self.t.check()
        self.assertEqual(len(self.apple.alerts()), 1)

    def test_settling_during_the_resend_takes_it_back(self):
        self.watch()
        n = note()
        self.t.send(n)
        self.clock.t += 31

        def settle(call):
            if call["headers"]["apns-push-type"] == "alert":
                self.apple.during = None
                self.t.resolved(n, "approved")
        self.apple.during = settle
        self.t.check()
        kinds = [c["headers"]["apns-push-type"] for c in self.apple.calls]
        self.assertEqual(kinds, ["alert", "alert", "background", "background"])     # the last one after the resend
        self.assertEqual(self.apple.calls[-1]["body"]["asb"]["resolved"], "approved")


class H2Server:
    """A local TLS HTTP/2 server with a self-signed certificate, answering like APNs."""

    def __init__(self, status=200, body=b""):
        import h2.config
        import h2.connection
        import h2.events
        self.status, self.body, self.seen = status, body, []
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                .sign(key, hashes.SHA256()))
        d = tempfile.mkdtemp()
        self.cert_path, key_path = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        with open(self.cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(self.cert_path, key_path)
        sctx.set_alpn_protocols(["h2"])
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(4)
        self.port = self.lsock.getsockname()[1]
        self.accepted = 0
        outer = self

        def serve_one(sock):
            tls = sctx.wrap_socket(sock, server_side=True)
            conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,
                                                                               header_encoding="utf-8"))
            conn.initiate_connection()
            tls.sendall(conn.data_to_send())
            streams = {}
            while True:
                raw = tls.recv(65535)
                if not raw:
                    return
                for ev in conn.receive_data(raw):
                    if isinstance(ev, h2.events.RequestReceived):
                        streams[ev.stream_id] = {"headers": dict(ev.headers), "body": b""}
                    elif isinstance(ev, h2.events.DataReceived):
                        streams[ev.stream_id]["body"] += ev.data
                        conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        outer.seen.append(streams.pop(ev.stream_id))
                        conn.send_headers(ev.stream_id, [(":status", str(outer.status)),
                                                         ("apns-id", "x")], end_stream=not outer.body)
                        if outer.body:
                            conn.send_data(ev.stream_id, outer.body, end_stream=True)
                tls.sendall(conn.data_to_send())

        def accept():
            while True:
                try:
                    s, _ = self.lsock.accept()
                except OSError:
                    return
                self.accepted += 1
                threading.Thread(target=lambda: _quiet(serve_one, s), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()

    def close(self):
        self.lsock.close()


def _quiet(fn, *a):
    try:
        fn(*a)
    except (OSError, ssl.SSLError):
        pass


class H2(unittest.TestCase):
    def sender(self, srv):
        s = apns.H2Sender(timeout=5)
        ctx = ssl.create_default_context(cafile=srv.cert_path)
        ctx.set_alpn_protocols(["h2"])
        s._context = ctx            # trusts the local server, which answers under the name "localhost"
        s._address = lambda host: ("127.0.0.1", srv.port)
        return s

    def test_post_and_reuse(self):
        srv = H2Server()
        self.addCleanup(srv.close)
        s = self.sender(srv)
        body = json.dumps({"aps": {"alert": "x"}}).encode()
        status, hdrs, data = s("localhost", "/3/device/" + TOKEN, {"apns-topic": "a.b", "authorization": "bearer t"},
                               body)
        self.assertEqual((status, hdrs.get("apns-id"), data), (200, "x", b""))
        self.assertEqual(srv.seen[0]["headers"][":path"], "/3/device/" + TOKEN)
        self.assertEqual(srv.seen[0]["headers"]["apns-topic"], "a.b")
        self.assertEqual(srv.seen[0]["body"], body)
        s("localhost", "/3/device/" + TOKEN, {"apns-topic": "a.b"}, body)
        self.assertEqual((len(srv.seen), srv.accepted), (2, 1))        # one connection, reused

    def test_error_body(self):
        srv = H2Server(400, b'{"reason":"BadDeviceToken"}')
        self.addCleanup(srv.close)
        status, _, data = self.sender(srv)("localhost", "/3/device/x", {}, b"{}")
        self.assertEqual((status, json.loads(data)["reason"]), (400, "BadDeviceToken"))

    def test_a_dropped_idle_connection_is_retried_once(self):
        srv = H2Server()
        self.addCleanup(srv.close)
        s = self.sender(srv)
        s("localhost", "/3/device/x", {}, b"{}")
        s._conns["localhost"][0].close()        # the service closed it while idle
        status, _, _ = s("localhost", "/3/device/x", {}, b"{}")
        self.assertEqual((status, srv.accepted), (200, 2))

    def test_a_timeout_on_a_reused_connection_is_not_retried(self):
        """Apple may have taken the push before the answer timed out: sending it again could show it twice."""
        s = apns.H2Sender(timeout=5)
        calls = []

        def post(host, path, headers, body):
            calls.append(1)
            raise TimeoutError("read timed out")
        s._post = post
        s._conns["api.push.apple.com"] = (socket.socket(), None)       # a kept-open connection
        with self.assertRaises(TimeoutError):
            s("api.push.apple.com", "/3/device/x", {}, b"{}")
        self.assertEqual(len(calls), 1)

    def test_untrusted_certificate_refused(self):
        srv = H2Server()
        self.addCleanup(srv.close)
        s = apns.H2Sender(timeout=5)
        s._address = lambda host: ("127.0.0.1", srv.port)
        with self.assertRaises(ssl.SSLError):
            s("localhost", "/3/device/x", {}, b"{}")


class Audit(unittest.TestCase):
    def test_events_hidden_from_agents(self):
        for ev in ("apns_device_registered", "apns_device_removed", "apns_device_unregistered", "apns_send_failed",
                   "apns_delivered", "apns_unconfirmed"):
            self.assertIn(ev, audit_api.HIDDEN)


# -- end to end, through the approver API ----------------------------------------------------------------------
import test_approver_http as ah  # noqa: E402

P = ah.P


class ApiBase(ah.Base):
    def setUp(self):
        super().setUp()
        self.apple = FakeApple()
        self.store = apns.DeviceStore(os.path.join(tempfile.mkdtemp(), "apns_devices.json"))
        self.apns = apns.ApnsNotifier(self.store, cfg(), sender=self.apple, autostart=False)
        self.broker.notifier = notify.MultiNotifier([self.notifier, self.apns])

    def register(self, token=TOKEN, env="production", name="Ryan’s iPhone"):
        return self.app("POST", P + "/devices", {"token": token, "environment": env, "name": name})


class Devices(ApiBase):
    def test_config_says_apns_topic(self):
        got = self.app("GET", P + "/config", token=None)[2]
        self.assertEqual(got["apns_topic"], "com.ryangregg.asb-approver.ios")

    def test_register_list_remove(self):
        code, _, got = self.register()
        self.assertEqual(code, 200)
        did = got["id"]
        self.assertTrue(got["ok"])
        code, _, again = self.register(env="sandbox")
        self.assertEqual(again["id"], did)
        code, _, got = self.app("GET", P + "/devices")
        self.assertEqual(code, 200)
        self.assertEqual([(d["id"], d["environment"], d["name"]) for d in got["devices"]],
                         [(did, "sandbox", "Ryan’s iPhone")])
        self.assertNotIn(TOKEN, json.dumps(got))
        self.assertEqual(self.app("POST", P + "/devices/remove", {"id": did})[2], {"ok": True, "removed": True})
        self.assertEqual(self.app("POST", P + "/devices/remove", {"id": did})[2], {"ok": True, "removed": False})
        self.assertEqual(self.store.all(), [])
        regs = self.events("apns_device_registered")
        self.assertEqual([r["created"] for r in regs], [True, False])
        self.assertEqual(len(self.events("apns_device_removed")), 1)
        self.assertNotIn(TOKEN, self.audit_text())

    def test_needs_the_bearer_token(self):
        for method, path, body in (("GET", P + "/devices", None),
                                   ("POST", P + "/devices", {"token": TOKEN, "environment": "production"}),
                                   ("POST", P + "/devices/remove", {"id": "abcdefghijkl"})):
            self.assertEqual(self.app(method, path, body, token=None)[0], 401, path)
            self.assertEqual(self.app(method, path, body, token=None, headers={"X-Client-Key": ah.t.KEY})[0],
                             401, path)
        self.assertEqual(self.store.all(), [])

    def test_bad_bodies(self):
        for body in ({"token": "nothex", "environment": "production"}, {"token": TOKEN, "environment": "x"},
                     {"token": TOKEN}, {"token": TOKEN, "environment": "production", "extra": 1},
                     {"token": TOKEN, "environment": "production", "name": 5}, ["x"]):
            self.assertEqual(self.app("POST", P + "/devices", body)[0], 400, body)
        for body in ({"id": "short"}, {"id": "abcdefghijkl", "x": 1}, {}):
            self.assertEqual(self.app("POST", P + "/devices/remove", body)[0], 400, body)
        self.assertEqual(self.app("PUT", P + "/devices", {})[0], 405)
        self.assertEqual(self.app("GET", P + "/devices/remove")[0], 405)
        self.assertEqual(self.app("GET", P + "/receipt", token=None)[0], 405)

    def test_too_many(self):
        for i in range(apns.MAX_DEVICES):
            self.assertEqual(self.register(token=f"{i:064x}")[0], 200)
        code, _, got = self.register(token="f" * 64)
        self.assertEqual(code, 409)


class NoApns(ah.Base):
    def test_device_and_receipt_routes_404_without_apns(self):
        for method, path, body in (("GET", P + "/devices", None), ("POST", P + "/devices/remove", {"id": "x"}),
                                   ("POST", P + "/receipt", {}),
                                   ("POST", P + "/devices", {"token": TOKEN, "environment": "production"})):
            self.assertEqual(self.app(method, path, body)[0], 404, path)
        self.assertNotIn("apns_topic", self.app("GET", P + "/config", token=None)[2])


class Prompt(ApiBase):
    def test_prompt_receipt_and_decide(self):
        did = self.register()[2]["id"]
        rid = self.ask()
        self.broker.flush_notifications(10)
        pushes = self.apple.alerts()
        self.assertEqual(len(pushes), 1)
        asb = pushes[0]["body"]["asb"]
        self.assertEqual((asb["id"], asb["dev"]), (rid, did))
        # the iPhone's extension confirms it, with no bearer token
        receipt = {"id": rid, "device": did, "receipt": asb["rc"], "alert": "breaks_focus"}
        code, _, got = self.app("POST", P + "/receipt", receipt, token=None)
        self.assertEqual((code, got), (200, {"ok": True}))
        delivered = self.events("apns_delivered")
        self.assertEqual([(e["id"], e["device"], e["alert"]) for e in delivered], [(rid, did, "breaks_focus")])
        self.assertEqual(self.app("POST", P + "/receipt", dict(receipt, receipt="Z" * 22), token=None)[0], 404)
        # the agent's client key is never accepted there
        self.assertEqual(self.app("POST", P + "/receipt", receipt, token=None,
                                  headers={"X-Client-Key": ah.t.KEY})[0], 401)
        for bad in ({**receipt, "extra": 1}, {k: v for k, v in receipt.items() if k != "alert"},
                    {**receipt, "device": "../x"}, {**receipt, "id": 5}):
            self.assertEqual(self.app("POST", P + "/receipt", bad, token=None)[0], 400, bad)
        # the app approves through the API (its OIDC token), as the Mac app does
        code, _, got = self.app("POST", P + "/decide", {"id": rid, "decision": "approve", "device": "iphone"})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.broker.flush_notifications(10)
        cleanup = [c for c in self.apple.calls if c["headers"]["apns-push-type"] == "background"]
        self.assertEqual([c["body"]["asb"]["resolved"] for c in cleanup], ["approved"])
        self.assertEqual(self.apns.waiting(), [])

    def test_yolo_notice_is_not_an_approval_prompt(self):
        self.register()
        self.broker.yolo_enable(15, "alice", "dashboard")
        self.broker.flush_notifications(10)
        (push,) = self.apple.alerts()
        self.assertEqual(push["body"]["asb"], {"v": 1, "notice": True})
        self.assertEqual(push["body"]["aps"]["category"], "ASB_NONE")
        self.assertNotIn("mutable-content", push["body"]["aps"])
        self.assertNotIn("Waiting for your approval", json.dumps(push["body"]))
        self.assertEqual(self.apns.waiting(), [])

    def test_junk_receipts_never_block_a_real_one(self):
        """Misses are counted per peer and only misses: past the limit junk gets 429, a real receipt still 200."""
        did = self.register()[2]["id"]
        rid = self.ask()
        self.broker.flush_notifications(10)
        rc = self.apple.alerts()[0]["body"]["asb"]["rc"]
        junk = {"id": rid, "device": did, "receipt": "Z" * 22, "alert": "shown"}
        codes = [self.app("POST", P + "/receipt", junk, token=None)[0]
                 for _ in range(apns.RECEIPT_MISS_LIMIT_PER_MIN + 2)]
        self.assertEqual(set(codes[:apns.RECEIPT_MISS_LIMIT_PER_MIN]), {404})
        self.assertEqual(codes[-2:], [429, 429])
        self.assertEqual(len(self.events("apns_receipt_flood")), 1)
        real = dict(junk, receipt=rc)
        self.assertEqual(self.app("POST", P + "/receipt", real, token=None)[:3:2], (200, {"ok": True}))
        self.assertTrue(self.broker.app_unauth_ok("127.0.0.1"))      # the app's refused-token bucket is untouched

    def test_category_follows_the_mac_banner(self):
        self.register()
        self.ask()
        self.broker.flush_notifications(10)
        push = self.apple.alerts()[0]["body"]
        self.assertEqual(push["aps"]["category"], "ASB_APPROVE_DENY")       # the same at every risk level

    def test_unreachable_apple_still_leaves_the_request_pending_in_the_app(self):
        self.register()
        self.apple.raise_for.add(TOKEN)
        self.broker.notifier = notify.MultiNotifier([self.apns])        # the iPhone is the only real transport
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual([r["id"] for r in self.app("GET", P + "/pending")[2]["requests"]], [rid])
        self.assertEqual(self.events("notify_failed")[0]["transports"], ["apns"])
        self.assertEqual(self.events("apns_send_failed")[0]["reason"], "OSError")


class Held(ApiBase):
    ttl = 300

    def setUp(self):
        super().setUp()
        self.broker.notifier = notify.MultiNotifier([self.apns])
        self.broker._presence_autostart = False

    MAC = "ryans-mac.local:1"

    def test_a_mac_display_ack_holds_the_iphone_push(self):
        """The Mac app is present, long-polling and showing the banner: the iPhone stays quiet until it goes away."""
        self.register()
        self.assertEqual(self.app("POST", P + "/presence", {"active": True, "device": self.MAC})[0], 200)
        self.assertEqual(self.app("GET", P + "/pending?wait=0&api=3&device=" + urllib.parse.quote(self.MAC))[0], 200)
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(self.apple.alerts(), [])
        self.assertIn(rid, self.broker._held)
        code, _, got = self.app("POST", P + "/displayed", {"id": rid, "device": self.MAC, "alert": "breaks_focus"})
        self.assertEqual((code, got), (200, {"ok": True, "held": True}))
        self.app("POST", P + "/presence", {"active": False, "device": self.MAC})
        self.broker.presence_tick()
        self.assertEqual(len(self.apple.alerts()), 1)

    def test_without_a_display_ack_the_iphone_push_goes_after_ack_s(self):
        self.register()
        self.app("POST", P + "/presence", {"active": True, "device": self.MAC})
        self.app("GET", P + "/pending?wait=0&api=3&device=" + urllib.parse.quote(self.MAC))
        self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(self.apple.alerts(), [])
        self.broker.presence_clock = lambda: time.time() + 10
        self.broker.presence_tick()
        self.assertEqual(len(self.apple.alerts()), 1)


for _n in dir(ah.Base):            # reuse the helpers, not the inherited tests
    if _n.startswith("test"):
        for _cls in (ApiBase, NoApns):
            setattr(_cls, _n, None)

if __name__ == "__main__":
    unittest.main()


class GrantPrompt(ApiBase):
    """Design v2: "Allow N min" + Deny on the iPhone, only for an app that registered the `grant` feature."""

    def setUp(self):
        super().setUp()
        self.broker.summarizer = t._Stub("Reads things", "low")

    def push(self):
        self.ask()
        self.broker.flush_notifications(10)
        return self.apple.alerts()[-1]["body"]

    def register_with(self, features, token=TOKEN):
        return self.app("POST", P + "/devices", {"token": token, "environment": "production", "name": "x",
                                                 "features": features})

    def test_an_app_with_the_feature_gets_allow_n_min(self):
        self.assertEqual(self.register_with(["grant", "later-thing"])[0], 200)
        self.assertEqual(self.app("GET", P + "/devices")[2]["devices"][0]["features"], ["grant"])
        self.assertEqual(self.push()["aps"]["category"], "ASB_GRANT_DENY_30")       # 30 min with no history
        self.broker.grant_prefs.remember(self.broker.cfg.get("allowed_user"), 15)
        self.assertEqual(self.push()["aps"]["category"], "ASB_GRANT_DENY_15")      # the approver's last duration
        page = self.app("GET", P + "/pending?wait=0&api=3")[2]["requests"][-1]
        self.assertEqual(page["default_grant"], "grant:ceiling:15")                 # what the button sends

    def test_an_older_app_keeps_approve_and_deny(self):
        self.assertEqual(self.register()[0], 200)
        self.assertEqual(self.push()["aps"]["category"], "ASB_APPROVE_DENY")
        self.assertEqual(self.app("GET", P + "/devices")[2]["devices"][0]["features"], [])

    def test_each_device_gets_what_it_can_show(self):
        self.register_with(["grant"])
        self.register(token=TOKEN2)
        self.ask()
        self.broker.flush_notifications(10)
        got = sorted(a["body"]["aps"]["category"] for a in self.apple.alerts())
        self.assertEqual(got, ["ASB_APPROVE_DENY", "ASB_GRANT_DENY_30"])

    def test_no_grant_where_the_banner_may_not_approve(self):
        """approve_max_risk bounds "Allow N min" as it bounds Approve: a banner that may not approve gets Deny only."""
        self.register_with(["grant"])
        self.apns.action_policy = notify.parse_action_policy({"approve_max_risk": "low"}, "x")
        self.broker.summarizer = t._Stub("x", "medium")
        self.assertEqual(self.push()["aps"]["category"], "ASB_DENY")

    def test_no_grant_where_none_is_offered(self):
        self.register_with(["grant"])
        self.broker.grants_cfg = dict(self.broker.grants_cfg, enabled=False)
        self.assertEqual(self.push()["aps"]["category"], "ASB_APPROVE_DENY")

    def test_bad_features_are_refused(self):
        for bad in ("grant", [1], ["x"] * 17, {"grant": True}):
            self.assertEqual(self.register_with(bad)[0], 400, bad)

    def test_grant_category_bounds(self):
        self.assertEqual(apns.grant_category(60), "ASB_GRANT_DENY_60")
        self.assertIsNone(apns.grant_category(0))
        self.assertIsNone(apns.grant_category(61))
        self.assertEqual(apns.downgrade("ASB_GRANT_DENY_5", {"features": []}), "ASB_APPROVE_DENY")
        self.assertEqual(apns.downgrade("ASB_GRANT_DENY_5", {"features": ["grant"]}), "ASB_GRANT_DENY_5")
        self.assertEqual(apns.downgrade("ASB_DENY", {}), "ASB_DENY")
