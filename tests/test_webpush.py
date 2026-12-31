import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_e2e as t  # noqa: E402  (module import only: its tests are not re-collected)

from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # test stubs live on 127.0.0.1; no config key does this
from secret_broker import broker as broker_mod  # noqa: E402
from secret_broker import webpush  # noqa: E402
from secret_broker.notify import NotifyError  # noqa: E402

try:
    import pywebpush  # noqa: F401
    HAVE_LIB = True
except ImportError:
    HAVE_LIB = False

EP = "https://fcm.googleapis.com/fcm/send/abc123"
P256DH = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM"
AUTH = "tBHItJI5svbpez7KI4CCXg"


class Sender:
    def __init__(self, fail=None):
        self.calls, self.fail = [], fail or {}

    def __call__(self, sub, data, key_path, subject, ttl, urgency="high"):
        self.calls.append({"endpoint": sub["endpoint"], "data": data, "ttl": ttl, "urgency": urgency})
        err = self.fail.get(sub["endpoint"])
        if err is not None:
            raise webpush.PushError(err, "boom")


def make_store(sender=None, **kw):
    d = tempfile.mkdtemp()
    return webpush.PushStore(os.path.join(d, "webpush.json"), os.path.join(d, "vapid.pem"),
                             "https://secrets.example", sender=sender or Sender(), **kw)


class Store(unittest.TestCase):
    def test_add_dedupes_by_endpoint(self):
        s = make_store()
        a = s.add("alice", EP, P256DH, AUTH, "UA one")
        b = s.add("alice", EP, P256DH, AUTH, "UA two")
        self.assertEqual(a, b)
        self.assertEqual(len(s.devices()), 1)
        self.assertEqual(s.devices()[0]["agent"], "UA two")

    def test_endpoint_must_be_a_known_push_service(self):
        s = make_store()
        for bad in ("http://fcm.googleapis.com/x", "https://evil.example/x",
                    "https://fcm.googleapis.com.evil.example/x", "https://u:p@fcm.googleapis.com/x",
                    "https://fcm.googleapis.com:8443/x", "https://127.0.0.1/x", ""):
            with self.assertRaises(ValueError, msg=bad):
                s.add("alice", bad, P256DH, AUTH)
        with self.assertRaises(ValueError):
            s.add("alice", EP, "not base64!", AUTH)
        self.assertEqual(s.devices(), [])

    def test_extra_hosts_can_be_configured(self):
        with self.assertRaises(ValueError):                       # refused unless it is configured
            make_store().add("alice", "https://push.internal.example/x", P256DH, AUTH)
        s = make_store(extra_hosts=("push.internal.example",))
        s.add("alice", "https://push.internal.example/x", P256DH, AUTH)
        self.assertEqual(len(s.devices()), 1)

    def test_devices_never_expose_endpoint_or_keys(self):
        s = make_store()
        s.add("alice", EP, P256DH, AUTH)
        blob = json.dumps(s.devices())
        self.assertNotIn("fcm.googleapis.com", blob)
        self.assertNotIn(AUTH, blob)

    def test_file_is_private(self):
        s = make_store()
        s.add("alice", EP, P256DH, AUTH)
        self.assertEqual(os.stat(s._path).st_mode & 0o777, 0o600)

    def test_gone_subscription_is_removed_and_errors_recorded(self):
        sender = Sender({EP + "-gone": 410, EP + "-flaky": 503})
        s = make_store(sender)
        s.add("alice", EP, P256DH, AUTH)
        s.add("alice", EP + "-gone", P256DH, AUTH)
        s.add("alice", EP + "-flaky", P256DH, AUTH)
        ok, errors = s.send_all({"title": "t"})
        self.assertEqual(ok, 1)
        self.assertEqual(len(errors), 2)
        left = {d["id"]: d for d in s.devices()}
        self.assertEqual(len(left), 2)                      # the 410 one is gone
        self.assertEqual(sorted(bool(d["last_ok"]) for d in left.values()), [False, True])
        self.assertTrue(any(d["last_error"] == "HTTP 503" for d in left.values()))

    def test_remove(self):
        s = make_store()
        sid = s.add("alice", EP, P256DH, AUTH)
        self.assertTrue(s.remove(sid))
        self.assertFalse(s.remove(sid))

    @unittest.skipUnless(HAVE_LIB, "pywebpush not installed")
    def test_public_key_is_generated_once_and_private(self):
        s = make_store()
        key = s.public_key()
        self.assertEqual(len(base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))), 65)
        self.assertEqual(os.stat(s._vapid_path).st_mode & 0o777, 0o600)
        self.assertEqual(make_store.__name__, "make_store")
        again = webpush.PushStore(s._path, s._vapid_path, "https://x.example")
        self.assertEqual(again.public_key(), key)


class Contract(unittest.TestCase):
    def test_old_style_transports_still_work_alone_and_in_a_multi(self):
        from secret_broker import notify
        got = []

        class Old:
            def send(self, title, message, url, tag):
                got.append(("old", title))

        class New:
            def send(self, title, message, url, tag, names=None):
                got.append(("new", names))
        notify.adapt(Old()).send(t.N("t", "m", "u", "tag", names=["a"]))
        notify.MultiNotifier([Old(), New()]).send(t.N("t", "m", "u", "tag", names=["a", "b"]))
        self.assertEqual(got, [("old", "t"), ("old", "t"), ("new", ["a", "b"])])


class Notifier(unittest.TestCase):
    def test_payload_is_title_and_names_only(self):
        sender = Sender()
        s = make_store(sender)
        s.add("alice", EP, P256DH, AUTH)
        webpush.WebPushNotifier(s).send(t.N(
            "Secret request [LOW]", "svc from host\nGET https://x.example/p?token=SEKRIT",
            "https://secrets.example/a/NONCE123", "secret-abcd1234", names=["svc", "other"]))
        data = json.loads(sender.calls[0]["data"])
        receipt = data.pop("receipt")                  # the per-push receipt nonce: random, nothing else
        self.assertRegex(receipt, r"^[A-Za-z0-9_-]{24}$")
        self.assertEqual(data, {"title": "Secret request [LOW]", "body": "svc, other",
                                "tag": "secret-abcd1234"})
        blob = sender.calls[0]["data"]
        for leak in ("SEKRIT", "NONCE123", "secrets.example", "x.example"):
            self.assertNotIn(leak, blob)

    def test_a_request_with_no_names_says_it_waits_for_approval_not_a_secret(self):
        sender = Sender()
        s = make_store(sender)
        s.add("alice", EP, P256DH, AUTH)
        webpush.WebPushNotifier(s).send(t.N("Root command requested [HIGH]", "run as root: /usr/bin/id",
                                            "https://secrets.example/a/N", "secret-abcd1234", names=[]))
        data = json.loads(sender.calls[0]["data"])
        self.assertEqual(data["title"], "Root command requested [HIGH]")
        self.assertIn("Waiting for your approval", data["body"])
        self.assertNotIn("secret", data["body"].lower())
        self.assertNotIn("phone", data["body"].lower())
        self.assertNotIn("/usr/bin/id", sender.calls[0]["data"])     # still title and names only

    def test_no_devices_is_a_delivery_failure(self):
        with self.assertRaises(NotifyError):
            webpush.WebPushNotifier(make_store()).send(t.N("t", "m", "u", "tag", names=["a"]))

    def test_all_pushes_refused_is_a_delivery_failure(self):
        s = make_store(Sender({EP: 500}))
        s.add("alice", EP, P256DH, AUTH)
        with self.assertRaises(NotifyError):
            webpush.WebPushNotifier(s).send(t.N("t", "m", "u", "tag", names=["a"]))

    @unittest.skipUnless(HAVE_LIB, "pywebpush not installed")
    def test_real_encryption_roundtrip_with_library(self):
        """The library really can encrypt for a browser-shaped subscription."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from pywebpush import WebPusher
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
        sub = {"endpoint": EP, "keys": {"p256dh": b64(pub), "auth": b64(os.urandom(16))}}
        enc = WebPusher(sub).encode(b'{"title":"x"}', "aes128gcm")
        self.assertTrue(enc)


@unittest.skipUnless(HAVE_LIB, "pywebpush not installed")
class RealSend(unittest.TestCase):
    """The production sender: VAPID-signed, encrypted request to the push service."""

    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
        self.sub = {"endpoint": EP, "keys": {"p256dh": b64(pub), "auth": b64(os.urandom(16))}}
        d = tempfile.mkdtemp()
        self.store = webpush.PushStore(os.path.join(d, "s.json"), os.path.join(d, "k.pem"),
                                       "https://secrets.example")
        self.store.public_key()                                # creates the key file

    def run_send(self, status):
        from unittest import mock
        seen = {}

        class Resp:
            status_code = status
            ok = status < 400
            text = ""
            reason = "x"
            content = b""
            headers = {}

            def raise_for_status(self):
                import requests
                if status >= 400:
                    raise requests.HTTPError(response=self)

        def fake_post(url, data=None, headers=None, **kw):
            seen.update(url=url, data=data, headers=dict(headers or {}), kw=kw)
            return Resp()
        with mock.patch("requests.post", fake_post), mock.patch("requests.Session.post",
                                                               lambda self, *a, **k: fake_post(*a, **k)):
            err = None
            try:
                webpush._send_with_pywebpush({"endpoint": EP, "keys": self.sub["keys"]},
                                             '{"title":"x"}', self.store._vapid_path,
                                             "https://secrets.example", 120)
            except webpush.PushError as e:
                err = e
        return seen, err

    def test_request_is_signed_encrypted_and_has_ttl(self):
        seen, err = self.run_send(201)
        self.assertIsNone(err)
        self.assertEqual(seen["url"], EP)
        h = {k.lower(): v for k, v in seen["headers"].items()}
        self.assertTrue(h["authorization"].startswith("vapid "))
        self.assertEqual(str(h["ttl"]), "120")
        self.assertEqual(h["content-encoding"], "aes128gcm")
        self.assertNotIn(b"title", seen["data"])               # ciphertext, not the plaintext
        self.assertEqual(h["urgency"], "high")                  # the default: an approval prompt

    def test_urgency_header_follows_the_argument(self):
        from unittest import mock
        seen = {}

        def fake_post(url, data=None, headers=None, **kw):
            seen.update(headers={k.lower(): v for k, v in dict(headers or {}).items()})

            class R:
                status_code, ok, text, reason, content, headers = 201, True, "", "x", b"", {}
            return R()
        with mock.patch("requests.post", fake_post), mock.patch("requests.Session.post",
                                                               lambda self, *a, **k: fake_post(*a, **k)):
            webpush._send_with_pywebpush({"endpoint": EP, "keys": self.sub["keys"]}, '{"title":"x"}',
                                         self.store._vapid_path, "https://secrets.example", 120,
                                         urgency=webpush.URGENCY_INFO)
        self.assertEqual(seen["headers"]["urgency"], "normal")

    def test_gone_status_is_reported(self):
        _, err = self.run_send(410)
        self.assertIsNotNone(err)
        self.assertEqual(err.status, 410)


@unittest.skipUnless(HAVE_LIB, "pywebpush not installed")
class Listener(t.Dashboard):
    """Subscribe / revoke / test over the approval listener, behind CSRF."""

    def setUp(self):
        super().setUp()
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.broker.push = self.store

    def post(self, path, form, user="alice", csrf="ok"):
        form = dict(form)
        if csrf is not None:
            form["csrf"] = self.broker.csrf_token(user) if csrf == "ok" else csrf
        import urllib.request

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            r = urllib.request.build_opener(NoFollow).open(urllib.request.Request(
                self.abase + path, data=urllib.parse.urlencode(form).encode(),
                headers={"X-authentik-username": user}, method="POST"), timeout=10)
            return r.status, r.headers.get("Location"), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location"), e.read().decode()

    def sub_form(self, endpoint=EP):
        return {"endpoint": endpoint, "p256dh": P256DH, "auth": AUTH}

    def test_dashboard_offers_push_and_serves_the_service_worker(self):
        code, body = self.get("/settings")
        self.assertEqual(code, 200)
        self.assertIn("id=push-enable", body)
        self.assertIn("data-key='", body)
        import urllib.request
        r = urllib.request.urlopen(urllib.request.Request(
            self.abase + "/sw.js", headers={"X-authentik-username": "alice"}))
        js = r.read().decode()
        self.assertEqual(r.headers["Service-Worker-Allowed"], "/")
        self.assertIn("javascript", r.headers["Content-Type"])
        self.assertIn("showNotification", js)
        self.assertNotIn("nonce", js.lower())
        # a click must never do nothing: focus failure or no tab opens a window
        self.assertIn("notificationclick", js)
        self.assertGreaterEqual(js.count("openWindow"), 1)
        self.assertIn(".catch(", js)
        self.assertIn(f"SW_VERSION='{broker_mod.SW_VERSION}'", js)
        self.assertEqual(r.headers["X-SW-Version"], broker_mod.SW_VERSION)
        self.assertIn("no-cache", r.headers["Cache-Control"])
        self.assertNotIn("__SW_VERSION__", js)
        for needle in ("addEventListener('message'", "type==='version'", "type==='skip'",
                       "skipWaiting", "/push/event", "X-Requested-With", "notificationclose",
                       "pushsubscriptionchange", "click_navigate", "click_focus",
                       "click_openwindow", "click_outcome", "sw_install", "sw_activate",
                       "keepalive", "Q.length<20"):
            self.assertIn(needle, js)

    def test_worker_keeps_a_local_diagnostic_log_and_page_shows_it(self):
        js = broker_mod._SERVICE_WORKER
        for needle in ("indexedDB.open('asb-diag'", "d.type==='diag'", "type:'diaglog'"):
            self.assertIn(needle, js)
        code, body = self.get("/settings")
        for needle in ("id=sw-log", "id=sw-upd", "swautoupdate", "reg.update()", "diaglog"):
            self.assertIn(needle, body)

    def test_settings_shows_service_worker_status_block(self):
        code, body = self.get("/settings")
        self.assertEqual(code, 200)
        self.assertIn(f"id=sw-box data-expected='{broker_mod.SW_VERSION}'", body)
        for el in ("sw-status", "sw-expected", "sw-running", "sw-waiting", "sw-controlled",
                   "sw-reg", "sw-sub", "sw-caches", "sw-update", "sw-clear", "sw-recheck"):
            self.assertIn(f"id={el}", body)
        for label in ("Expected (server)", "Running (active worker)", "Waiting / installing",
                      "This tab is controlled by the worker", "Registration",
                      "Push subscription", "Update worker now", "Recheck"):
            self.assertIn(label, body)
        for js in ("sw_status", "Up to date", "Stale: running v", "No worker registered",
                   "not responding", "controllerchange", "type:'skip'"):
            self.assertIn(js, body)

    def test_sw_status_event_is_accepted_and_sanitized(self):
        self.assertEqual(self.ev({"kind": "sw_status", "v": "5", "state": "stale" * 20,
                                  "note": "expected v6", "title": "SEKRIT"}), 204)
        (r,) = self.events("client_event")
        self.assertEqual((r["kind"], r["v"], r["note"]), ("sw_status", "5", "expected v6"))
        self.assertEqual(len(r["state"]), 24)
        self.assertNotIn("title", r)

    def ev(self, body, user="alice", hdr=None, raw=None):
        import urllib.request
        h = {"X-authentik-username": user, "Content-Type": "application/json",
             "X-Requested-With": "asb", "Origin": self.broker.cfg["approve_base_url"].rstrip("/")}
        h.update(hdr or {})
        h = {k: v for k, v in h.items() if v is not None}
        data = raw if raw is not None else json.dumps(body).encode()
        try:
            return urllib.request.urlopen(urllib.request.Request(
                self.abase + "/push/event", data=data, headers=h, method="POST"), timeout=10).status
        except urllib.error.HTTPError as e:
            return e.code

    def test_client_event_requires_header_type_size_and_user(self):
        ok = {"kind": "push"}
        self.assertEqual(self.ev(ok, hdr={"X-Requested-With": None}), 403)
        self.assertEqual(self.ev(ok, hdr={"Content-Type": "text/plain"}), 403)
        self.assertEqual(self.ev(ok, hdr={"Content-Type": "application/x-www-form-urlencoded"}), 403)
        self.assertEqual(self.ev({"kind": "x", "note": "a" * 3000}), 413)
        self.assertEqual(self.ev(None, user="mallory"), 403)
        self.assertEqual(self.ev(None, raw=b"not json"), 400)
        self.assertEqual(self.ev(None, raw=b"[1]"), 400)
        self.assertEqual(self.ev({"note": "no kind"}), 400)
        self.assertEqual(self.events("client_event"), [])
        self.assertEqual(self.ev(ok, hdr={"Sec-Fetch-Site": "cross-site"}), 403)

    def test_client_event_is_sanitized_and_audited(self):
        code = self.ev({"kind": "notificationclick", "v": "5", "tag": "t" * 99, "action": "open",
                        "clients": 2, "ms": 1234, "ok": True, "visible": False, "state": "focused",
                        "err": "e" * 500, "note": "n" * 500, "queued": 3,
                        "client_paths": ["https://h/settings?token=SEKRIT#f", "/", "/a/b?x=1",
                                         "/4", "/5", "/6-dropped"],
                        "title": "SEKRIT-title", "body": "SEKRIT-body", "user": "evil",
                        "peer": "6.6.6.6", "url": "https://x/?token=SEKRIT"})
        self.assertEqual(code, 204)
        (r,) = self.events("client_event")
        self.assertEqual(r["user"], "alice")
        self.assertEqual(r["peer"], "127.0.0.1")
        self.assertEqual(len(r["tag"]), 40)
        self.assertEqual(len(r["err"]), 120)
        self.assertEqual(len(r["note"]), 80)
        self.assertEqual(r["client_paths"], ["/settings", "/", "/a/b", "/4", "/5"])
        self.assertEqual((r["clients"], r["ms"], r["ok"], r["visible"], r["queued"]),
                         (2, 1234, True, False, 3))
        for k in ("title", "body", "url"):
            self.assertNotIn(k, r)
        self.assertNotIn("SEKRIT", json.dumps(r))

    def test_client_event_rate_limit_drops_and_audits_once(self):
        lim = broker_mod._CE_LIMIT
        for _ in range(lim):
            self.assertEqual(self.ev({"kind": "visibility"}), 204)
        for _ in range(5):
            self.assertEqual(self.ev({"kind": "visibility"}), 204)
        self.assertEqual(len(self.events("client_event")), lim)
        (d,) = self.events("client_event_dropped")
        self.assertEqual((d["user"], d["dropped"], d["limit_per_min"]), ("alice", 1, lim))

    def test_service_worker_reports_every_step(self):
        import urllib.request
        js = urllib.request.urlopen(urllib.request.Request(
            self.abase + "/sw.js", headers={"X-authentik-username": "alice"})).read().decode()
        self.assertIn(f"SW_VERSION='{broker_mod.SW_VERSION}'", js)
        self.assertIn("/push/event", js)
        self.assertIn("X-Requested-With", js)
        for step in ("notificationclick", "notificationclose", "pushsubscriptionchange",
                     "click_navigate", "click_focus", "click_openwindow", "click_outcome",
                     "sw_install", "sw_activate", "'show'", "keepalive"):
            self.assertIn(step, js)
        # the dashboard page reports too, and the CSP lets it fetch same-origin
        import urllib.request as ur
        r = ur.urlopen(ur.Request(self.abase + "/settings", headers={"X-authentik-username": "alice"}))
        page, csp = r.read().decode(), r.headers["Content-Security-Policy"]
        self.assertIn("connect-src 'self'", csp)
        for k in ("page_load", "sw_registered", "sw_register_failed", "sw_message",
                  "poll_requested", "visibility"):
            self.assertIn(k, page)

    def test_subscribe_requires_the_csrf_token(self):
        code, _, _ = self.post("/push/subscribe", self.sub_form(), csrf=None)
        self.assertEqual(code, 403)
        self.assertEqual(self.store.devices(), [])
        code, _, body = self.post("/push/subscribe", self.sub_form())
        self.assertEqual(code, 200)
        self.assertEqual(len(self.store.devices()), 1)
        self.assertEqual(len(self.events("push_subscribed")), 1)

    def test_subscribe_refuses_an_unknown_push_host(self):
        code, _, _ = self.post("/push/subscribe", self.sub_form("https://evil.example/x"))
        self.assertEqual(code, 400)
        self.assertEqual(self.store.devices(), [])
        self.assertEqual(len(self.events("push_refused")), 1)

    def test_revoke_and_test_push(self):
        self.post("/push/subscribe", self.sub_form())
        sid = self.store.devices()[0]["id"]
        code, loc, _ = self.post("/push/test", {})
        self.assertEqual((code, loc), (303, "/settings?note=push_test_ok"))
        self.assertEqual(len(self.sender.calls), 1)
        code, loc, _ = self.post("/push/revoke", {"id": sid})
        self.assertEqual((code, loc), (303, "/settings?note=push_removed"))
        self.assertEqual(self.store.devices(), [])
        self.assertEqual(len(self.events("push_revoked")), 1)

    def test_a_request_pushes_names_only_through_the_real_pipeline(self):
        self.store.add("alice", EP, P256DH, AUTH)
        self.broker.notifier = webpush.WebPushNotifier(self.store)
        self.ask("/path-with-detail?token=SEKRIT")
        _fast.wait_until(lambda: self.sender.calls, 5, "the push to be sent")
        data = json.loads(self.sender.calls[0]["data"])
        # an enrolled client: the timed-grant action comes with its label
        self.assertEqual(sorted(data), ["actions", "body", "grant_label", "receipt", "rid", "tag", "title", "token"])
        # design v2: the prompt's facts (credential, risk / what, machine); never a query string or full URL
        self.assertEqual((data["title"], data["body"]), ("svc · Low risk", "AI: Reads things From test-agent."))
        self.assertNotIn("SEKRIT", self.sender.calls[0]["data"])
        self.assertNotIn("http://", self.sender.calls[0]["data"])


class ParseActions(unittest.TestCase):
    def test_defaults_and_valid(self):
        self.assertEqual(webpush.parse_actions(None), {"approve_max_risk": "high", "deny": True})
        self.assertEqual(webpush.parse_actions({}), {"approve_max_risk": "high", "deny": True})
        self.assertEqual(webpush.parse_actions({"actions": {"approve_max_risk": "low", "deny": False}}),
                         {"approve_max_risk": "low", "deny": False})

    def test_invalid_names_the_field(self):
        for bad, field in (({"approve_max_risk": "critical"}, "approve_max_risk"),
                           ({"approve_max_risk": 3}, "approve_max_risk"),
                           ({"deny": "yes"}, "deny"), ({"nope": 1}, "nope"), ("x", "actions")):
            with self.assertRaises(ValueError) as cm:
                webpush.parse_actions({"actions": bad})
            self.assertIn(field, str(cm.exception))

    def test_actions_per_risk_and_setting(self):
        def acts(mx, deny, risk):
            n = webpush.WebPushNotifier(make_store(), {"approve_max_risk": mx, "deny": deny})
            return n.actions_for(risk)
        for risk in ("low", "medium", "high", None):
            self.assertEqual(acts("high", True, risk), ["deny", "approve"])
            self.assertEqual(acts("none", True, risk), ["deny"])
        self.assertEqual(acts("low", True, "low"), ["deny", "approve"])
        self.assertEqual(acts("low", True, "medium"), ["deny"])
        self.assertEqual(acts("low", True, None), ["deny"])
        self.assertEqual(acts("medium", True, "medium"), ["deny", "approve"])
        self.assertEqual(acts("medium", True, "high"), ["deny"])
        self.assertEqual(acts("medium", False, "high"), [])
        self.assertEqual(acts("high", False, "high"), ["approve"])

    def test_context_is_only_passed_to_notifiers_that_take_it(self):
        from secret_broker import notify
        got = {}

        class Old:
            def send(self, title, message, url, tag):
                got["old"] = True

        class Names:
            def send(self, title, message, url, tag, names=None):
                got["names"] = names

        class New:
            def send(self, title, message, url, tag, names=None, context=None):
                got["ctx"] = context
        for n in (Old(), Names(), New()):
            notify.adapt(n).send(t.N("t", "m", "u", "g", names=["a"], token="tok"))
        self.assertEqual((got["old"], got["names"], got["ctx"]),
                         (True, ["a"], {"rid": "rid1", "risk": None, "action_token": "tok"}))


class PushDecide(t.Dashboard):
    """Approve / Deny buttons on the notification: POST /push/decide."""

    def setUp(self):
        super().setUp()
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.broker.push = self.store
        self.store.add("alice", EP, P256DH, AUTH)
        self.set_actions()

    def set_actions(self, **actions):
        self.broker.notifier = webpush.WebPushNotifier(
            self.store, webpush.parse_actions({"actions": actions}))

    def pushed(self, n=1):
        end = time.time() + 5
        while len(self.sender.calls) < n and time.time() < end:
            time.sleep(0.05)
        self.assertGreaterEqual(len(self.sender.calls), n)
        return json.loads(self.sender.calls[n - 1]["data"])

    def pd(self, body, user="alice", hdr=None, raw=None):
        import urllib.request
        h = {"X-authentik-username": user, "Content-Type": "application/json",
             "X-Requested-With": "asb", "Origin": self.broker.cfg["approve_base_url"].rstrip("/")}
        h.update(hdr or {})
        h = {k: v for k, v in h.items() if v is not None}
        data = raw if raw is not None else json.dumps(body).encode()
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                self.abase + "/push/decide", data=data, headers=h, method="POST"), timeout=10)
            return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def audit_text(self):
        return _fast.read_audit_text(self.audit)

    def test_payload_has_actions_rid_and_token_but_no_details(self):
        rid = self.ask("/path-with-detail?token=SEKRIT")
        d = self.pushed()
        self.assertEqual(sorted(d), ["actions", "body", "grant_label", "receipt", "rid", "tag", "title", "token"])
        self.assertEqual(d["actions"], ["deny", "grant", "approve"])   # an enrolled client: a timed grant (approve: for a SW before 17)
        self.assertEqual(d["rid"], rid)
        self.assertEqual(d["body"], "AI: Reads things From test-agent.")
        self.assertNotIn("SEKRIT", json.dumps(d))
        self.assertGreaterEqual(len(d["token"]), 22)       # 128 bits, base64url

    def test_config_controls_the_listed_actions(self):
        self.set_actions(approve_max_risk="none")
        self.ask()
        self.assertEqual(self.pushed(1)["actions"], ["deny"])
        self.set_actions(deny=False)
        self.ask("/y")
        self.assertEqual(self.pushed(2)["actions"], ["grant", "approve"])     # approve: for a service worker before 17

    def test_risk_ordering_gates_approve(self):
        self.set_actions(approve_max_risk="low")
        self.broker.summarizer = t._Stub("Reads things", "medium")
        self.ask()
        self.assertEqual(self.pushed(1)["actions"], ["deny"])
        self.broker.summarizer = t._Stub("Reads things", "low")
        self.ask("/y")
        self.assertEqual(self.pushed(2)["actions"], ["deny", "grant", "approve"])   # approve: for a service worker before 17

    def test_no_actions_means_no_token_in_the_payload(self):
        self.set_actions(approve_max_risk="none", deny=False)
        self.ask()
        d = self.pushed()
        self.assertEqual(sorted(d), ["body", "receipt", "tag", "title"])

    def test_approve_by_push_delivers_and_is_audited_as_push(self):
        rid = self.ask()
        d = self.pushed()
        code, body = self.pd({"rid": rid, "token": d["token"], "decision": "approve"}, user="alice")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body), {"ok": True, "decision": "approve"})
        self.assertEqual(self.result(rid)["status"], "approved")
        (dec,) = self.events("decided")
        self.assertEqual((dec["channel"], dec["approver"], dec["decision"]),
                         ("push", "alice", "approve"))
        self.assertFalse(dec["always_requested"])
        (ok,) = self.events("approved")
        self.assertEqual(ok["channel"], "push")

    def test_deny_by_push_denies(self):
        rid = self.ask()
        d = self.pushed()
        code, body = self.pd({"token": d["token"], "decision": "deny"})   # rid optional
        self.assertEqual((code, json.loads(body)), (200, {"ok": True, "decision": "deny"}))
        self.assertEqual(self.result(rid)["status"], "denied")
        (den,) = self.events("denied")
        self.assertEqual(den["channel"], "push")
        self.assertEqual(den["approver"], "alice")

    def test_no_always_allow_rule_is_ever_created(self):
        rid = self.ask()
        d = self.pushed()
        self.pd({"rid": rid, "token": d["token"], "decision": "approve", "always": True,
                 "decision_extra": "approve_always"})
        self.assertEqual(self.events("policy_change"), [])
        self.assertEqual(self.broker.cfg["secrets"]["svc"].get("approval", "prompt"), "prompt")
        self.assertFalse(self.events("decided")[0]["always_requested"])

    def test_replay_after_decision_is_410_and_changes_nothing(self):
        rid = self.ask()
        d = self.pushed()
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "deny"})[0], 200)
        before = self.audit_text()
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"})[0], 410)
        self.assertEqual(self.pd({"token": d["token"], "decision": "approve"})[0], 410)
        self.assertEqual(self.result(rid)["status"], "denied")
        self.assertEqual(len(self.events("decided")), 1)
        self.assertEqual(self.events("approved"), [])
        self.assertNotIn(d["token"], self.audit_text())
        self.assertEqual(before.count('"decided"'), self.audit_text().count('"decided"'))

    def test_dashboard_decision_kills_the_token(self):
        rid = self.ask()
        d = self.pushed()
        self.decide(rid, "deny")
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"})[0], 410)
        self.assertEqual(self.result(rid)["status"], "denied")

    def test_wrong_token_is_403_and_leaves_the_request_pending(self):
        rid = self.ask()
        d = self.pushed()
        self.assertEqual(self.pd({"rid": rid, "token": "x" * 22, "decision": "approve"})[0], 403)
        self.assertEqual(self.pd({"token": "x" * 22, "decision": "approve"})[0], 403)
        self.assertEqual(self.events("decided"), [])
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"})[0], 200)

    def test_token_is_bound_to_its_request(self):
        rid1 = self.ask("/a")
        d1 = self.pushed(1)
        rid2 = self.ask("/b")
        d2 = self.pushed(2)
        self.assertNotEqual(d1["token"], d2["token"])
        self.assertEqual(self.pd({"rid": rid2, "token": d1["token"], "decision": "approve"})[0], 403)
        self.assertEqual(self.pd({"rid": rid1, "token": d2["token"], "decision": "approve"})[0], 403)
        self.assertEqual(self.pd({"rid": rid1, "token": d1["token"], "decision": "deny"})[0], 200)
        self.assertEqual(self.result(rid1)["status"], "denied")
        self.assertEqual(self.broker._by_id[rid2].status, "pending")

    def test_unknown_request_and_bad_bodies(self):
        self.assertEqual(self.pd({"rid": "nope", "token": "x" * 22, "decision": "approve"})[0], 404)
        self.assertEqual(self.pd({"token": "x", "decision": "maybe"})[0], 400)
        self.assertEqual(self.pd({"decision": "approve"})[0], 400)
        self.assertEqual(self.pd(None, raw=b"not json")[0], 400)
        self.assertEqual(self.pd(None, raw=b"[1]")[0], 400)
        self.assertEqual(self.pd({"token": "a" * 3000, "decision": "deny"})[0], 413)

    def test_guard_headers_and_user_are_required(self):
        rid = self.ask()
        d = self.pushed()
        ok = {"rid": rid, "token": d["token"], "decision": "approve"}
        self.assertEqual(self.pd(ok, hdr={"X-Requested-With": None})[0], 403)
        self.assertEqual(self.pd(ok, hdr={"X-Requested-With": "x"})[0], 403)
        self.assertEqual(self.pd(ok, hdr={"Content-Type": "text/plain"})[0], 403)
        self.assertEqual(self.pd(ok, hdr={"Content-Type": "application/x-www-form-urlencoded"})[0], 403)
        self.assertEqual(self.pd(ok, hdr={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.pd(ok, user="mallory")[0], 403)
        self.assertEqual(self.events("decided"), [])
        self.assertEqual(self.pd(ok)[0], 200)

    def test_expired_request_is_410(self):
        rid = self.ask()
        d = self.pushed()
        self.broker._by_id[rid].expires = time.time() - 1
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"})[0], 410)
        self.assertEqual(self.events("decided"), [])
        self.assertEqual(self.broker._by_id[rid].status, "expired")

    def test_response_never_carries_request_details(self):
        rid = self.ask("/path-with-detail?token=SEKRIT")
        d = self.pushed()
        for body in ({"rid": rid, "token": "x" * 22, "decision": "approve"},
                     {"rid": rid, "token": d["token"], "decision": "approve"},
                     {"rid": rid, "token": d["token"], "decision": "approve"}):
            _, text = self.pd(body)
            self.assertNotIn("SEKRIT", text)
            self.assertNotIn("svc", text)
            self.assertNotIn(d["token"], text)

    def test_token_never_reaches_audit_or_history(self):
        rid = self.ask()
        d = self.pushed()
        self.pd({"rid": rid, "token": d["token"], "decision": "approve"})
        self.result(rid)
        self.assertNotIn(d["token"], self.audit_text())
        code, page = self.get("/")
        self.assertNotIn(d["token"], page)

    def test_service_worker_has_v8_decide_and_fallbacks(self):
        import urllib.request
        js = urllib.request.urlopen(urllib.request.Request(
            self.abase + "/sw.js", headers={"X-authentik-username": "alice"})).read().decode()
        self.assertEqual(broker_mod.SW_VERSION, "18")
        self.assertIn("SW_VERSION='18'", js)
        for needle in ("/push/decide", "X-Requested-With", "credentials:'same-origin'",
                       "redirect:'manual'", "action_click", "action_decide",
                       "Could not '+verb+' - tap to review", "'Approved'", "'Denied'",
                       "maxActions", "openWindow"):
            self.assertIn(needle, js)

    # -- worker simulation under node --------------------------------------
    NODE_HARNESS = r"""
const fs=require('fs');
const src=fs.readFileSync(process.argv[2],'utf8');
const scenario=process.argv[3], action=process.argv[4];
const listeners={}, shown=[], fetches=[], closed=[];
global.setTimeout=(f,ms)=>{return setImmediate(f);};
const reg={showNotification:(t,o)=>{shown.push({t,o});return Promise.resolve();},
  getNotifications:()=>Promise.resolve([{close(){closed.push(1);}}])};
global.self={addEventListener:(n,f)=>{listeners[n]=f;},registration:reg,
  clients:{matchAll:()=>Promise.resolve([]),claim:()=>Promise.resolve(),openWindow:(u)=>{fetches.push('open '+u);return Promise.resolve({});}},
  skipWaiting:()=>Promise.resolve(),Notification:{maxActions:2}};
if(process.env.UA)global.self.navigator={userAgent:process.env.UA};
global.Notification={maxActions:+(process.env.MAXA||2)};
global.fetch=(u,o)=>{
  fetches.push(u+' '+(o&&o.body||''));
  if(u==='/push/event')return Promise.resolve({status:204});
  if(scenario==='net')return Promise.reject(new TypeError('Failed to fetch'));
  if(scenario==='redirect')return Promise.resolve({status:0,type:'opaqueredirect'});
  return Promise.resolve({status:scenario==='gone'?410:200,type:'basic'});
};
new Function(src).call(global);
(async()=>{
  let p;
  listeners.push({data:{json:()=>(Object.assign({title:'Secret request [LOW]',body:'svc',tag:'secret-abc',
    actions:['deny','approve'],rid:'RID',token:'TOK'},JSON.parse(process.env.EXTRA||'{}')))},waitUntil:(x)=>{p=x;}});
  await p;
  const first=shown[0];
  shown.length=0;fetches.length=0;
  p=null;
  listeners.notificationclick({action,notification:{tag:'secret-abc',data:first.o.data,close(){}},waitUntil:(x)=>{p=x;}});
  await p;
  await new Promise(r=>setTimeout(r,10));
  console.log(JSON.stringify({first:{actions:first.o.actions.map(a=>a.action),titles:first.o.actions.map(a=>a.title),
    data:first.o.data,
    persist:first.o.requireInteraction},shown,
    fetches,closed:closed.length}));
})();
"""

    def run_worker(self, scenario, action, maxa=2, ua="", extra=None):
        import subprocess
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sw.js"), "w") as f:
            f.write(broker_mod._SERVICE_WORKER)
        with open(os.path.join(d, "h.js"), "w") as f:
            f.write(self.NODE_HARNESS)
        chk = subprocess.run([node, "--check", os.path.join(d, "sw.js")], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)
        r = subprocess.run([node, os.path.join(d, "h.js"), os.path.join(d, "sw.js"), scenario, action],
                           capture_output=True, text=True, timeout=30,
                           env={**os.environ, "MAXA": str(maxa), "UA": ua, "EXTRA": json.dumps(extra or {})})
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def decide_fetches(self, out):
        return [f for f in out["fetches"] if f.startswith("/push/decide")]

    def beacon_kinds(self, out):
        return [json.loads(f.split(" ", 1)[1]) for f in out["fetches"] if f.startswith("/push/event ")]

    def test_worker_renders_the_quick_prompt_and_caps_to_browser_max(self):
        out = self.run_worker("ok", "open")
        self.assertEqual(out["first"]["actions"], ["approve", "deny"])     # the main button, then Deny
        self.assertEqual(out["first"]["data"]["token"], "TOK")
        out1 = self.run_worker("ok", "open", maxa=1)
        self.assertEqual(out1["first"]["actions"], ["approve"])
        out3 = self.run_worker("ok", "open", maxa=3)
        self.assertEqual(out3["first"]["actions"], ["approve", "deny", "open"])     # then More options
        self.assertNotIn("title:'Review'", broker_mod._SERVICE_WORKER)

    def test_worker_shows_one_main_button_then_deny_then_more_options(self):
        def titles(extra, maxa=3):
            return self.run_worker("ok", "open", maxa=maxa, extra=extra)["first"]["titles"]
        # the broker sends approve beside grant for a worker before 17; this one shows the grant only
        out = self.run_worker("ok", "open", maxa=3, extra={"actions": ["deny", "grant", "approve"],
                                                           "grant_label": "Allow for 30 min"})
        self.assertEqual(out["first"]["actions"], ["grant", "deny", "open"])
        self.assertEqual(out["first"]["titles"], ["Allow for 30 min", "Deny", "More options"])
        self.assertEqual(titles({"actions": ["deny"]}), ["Deny", "More options"])
        self.assertEqual(titles({"actions": ["deny"], "entry": True}), ["Open to enter value", "Deny"])
        self.assertEqual(titles({"actions": [], "entry": True}), ["Open to enter value"])
        self.assertEqual(titles({}), ["Approve", "Deny", "More options"])

    MAC_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")
    MAC_SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                  "(KHTML, like Gecko) Version/27.0 Safari/605.1.15")
    WIN_CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")

    def test_worker_not_persistent_on_mac_chrome_only(self):
        # Chrome on macOS routes requireInteraction to its alerts helper, whose clicks were lost
        self.assertFalse(self.run_worker("ok", "open", ua=self.MAC_CHROME)["first"]["persist"])
        for ua in (self.MAC_SAFARI, self.WIN_CHROME, ""):
            self.assertTrue(self.run_worker("ok", "open", ua=ua)["first"]["persist"], ua)

    def test_worker_failed_decide_followup_not_persistent_on_mac_chrome(self):
        out = self.run_worker("net", "approve", ua=self.MAC_CHROME)
        (n,) = out["shown"]
        self.assertFalse(n["o"]["requireInteraction"])
        out = self.run_worker("net", "approve")
        (n,) = out["shown"]
        self.assertTrue(n["o"]["requireInteraction"])

    def test_sanitizer_keeps_seen_and_persist(self):
        ev = broker_mod.sanitize_client_event({"kind": "show", "seen": 0, "persist": False,
                                               "junk": "x"})
        self.assertEqual(ev, {"kind": "show", "seen": 0, "persist": False})
        ev = broker_mod.sanitize_client_event({"kind": "show", "seen": "1", "persist": "no"})
        self.assertEqual(ev, {"kind": "show"})

    PUSH_HARNESS = r"""
const fs=require('fs');
const src=fs.readFileSync(process.argv[2],'utf8');
const payload=JSON.parse(process.argv[3]);
const mode=process.argv[4]||'';
const listeners={}; let live=[]; const log=[]; const calls=[];
const held=[]; const manual=process.env.HOLD_MANUAL==='1';
global.setTimeout=(f,ms)=>{calls.push('timer');if(manual&&ms>=1000){held.push(f);return 0;}return setImmediate(f);};
const reg={
  showNotification:(t,o)=>{
    calls.push('show');
    if(mode==='reject-full'&&o&&o.actions)return Promise.reject(new TypeError('actions unsupported'));
    if(mode==='reject-all')return Promise.reject(new Error('boom'));
    live=live.filter(n=>!o.tag||n.tag!==o.tag);
    live.push({title:t,tag:o.tag,data:o.data,close(){live=live.filter(x=>x!==this);}});
    return Promise.resolve();},
  getNotifications:(f)=>{calls.push('get');return Promise.resolve(live.filter(n=>!f||!f.tag||n.tag===f.tag));}};
global.self={addEventListener:(n,f)=>{listeners[n]=f;},registration:reg,
  clients:{matchAll:()=>Promise.resolve([]),claim:()=>Promise.resolve()},
  skipWaiting:()=>Promise.resolve(),navigator:{userAgent:process.env.UA||''}};
global.Notification={maxActions:2};
global.fetch=()=>Promise.resolve({status:204});
new Function(src).call(global);
(async()=>{
  // a stale approval notification already on display
  live.push({title:'Secret request',tag:'secret-abc',data:{url:'/'},close(){live=live.filter(x=>x!==this);}});
  if(process.env.OLD_RESOLVED)live.push({title:'Denied: old',tag:'secret-old',data:{resolved:true},
    close(){live=live.filter(x=>x!==this);}});
  let p=null,threw=null;
  const data=mode==='nodata'?null:{json:()=>{if(mode==='badjson')throw new SyntaxError('x');return payload;}};
  try{listeners.push({data,waitUntil:(x)=>{p=x;}});}catch(e){threw=String(e);}
  let settled=false,pendingTimers=0,showsBeforeHold=0;
  if(manual&&p){
    p.then(()=>{settled=true;},()=>{settled=true;});
    for(let i=0;i<200;i++)await new Promise(r=>setImmediate(r));
    pendingTimers=held.length; showsBeforeHold=calls.filter(c=>c==='show').length;
    var settledBeforeRelease=settled;
    while(held.length)held.shift()();
  }
  await p;
  console.log(JSON.stringify({threw,live:live.map(n=>n.title),waited:p!==null,calls,settledBeforeRelease:manual?settledBeforeRelease:null,pendingTimers,showsBeforeHold}));
})();
"""

    def run_push(self, payload, ua="", mode="", old_resolved=False, manual=False):
        import subprocess
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sw.js"), "w") as f:
            f.write(broker_mod._SERVICE_WORKER)
        with open(os.path.join(d, "h.js"), "w") as f:
            f.write(self.PUSH_HARNESS)
        env = {**os.environ, "UA": ua}
        if old_resolved:
            env["OLD_RESOLVED"] = "1"
        if manual:
            env["HOLD_MANUAL"] = "1"
        r = subprocess.run([node, os.path.join(d, "h.js"), os.path.join(d, "sw.js"),
                            json.dumps(payload), mode], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    RESOLVED = {"type": "resolved", "tag": "secret-abc", "status": "denied", "name": "svc"}
    REQUEST = {"title": "Secret request [LOW]", "body": "svc", "tag": "secret-new",
               "actions": ["deny", "approve"], "rid": "R", "token": "T"}
    IOS_SAFARI = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
                  "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1")

    def test_resolved_push_on_chromium_leaves_a_notification_on_display(self):
        # Chrome adds its own "updated in the background" banner if nothing is visible
        # once the push event settles; so the replacement notice must not be closed
        for ua in (self.MAC_CHROME, self.WIN_CHROME):
            out = self.run_push(self.RESOLVED, ua=ua)
            self.assertEqual(out["live"], ["Denied: svc"], ua)

    def test_resolved_push_elsewhere_still_clears_the_stale_notification(self):
        for ua in (self.MAC_SAFARI, self.IOS_SAFARI, ""):
            out = self.run_push(self.RESOLVED, ua=ua)
            self.assertEqual(out["live"], [], ua)

    def test_chromium_request_push_sweeps_earlier_resolved_notices(self):
        out = self.run_push(self.REQUEST, ua=self.MAC_CHROME, old_resolved=True)
        self.assertIn("Secret request [LOW]", out["live"])
        self.assertNotIn("Denied: old", out["live"])

    def test_chromium_push_never_reads_the_displayed_list_once_it_has_shown(self):
        # Real Chrome 156 on macOS 27 (tools/e2e_push): getNotifications() right after (or alongside)
        # showNotification() makes Chrome drop the notification, so a click never reaches the worker.
        # Reads (the sweep of old "Approved" notices) must all come BEFORE the first show.
        for ua in (self.MAC_CHROME, self.WIN_CHROME):
            for payload in (self.REQUEST, self.RESOLVED):
                out = self.run_push(payload, ua=ua, old_resolved=True)
                calls = out["calls"]
                self.assertIn("show", calls, (ua, payload))
                self.assertNotIn("get", calls[calls.index("show"):], (ua, payload, calls))

    def test_chromium_push_is_held_open_after_the_show_with_a_plain_timer(self):
        # Chrome adds its own "updated in the background" banner if no notification is registered as
        # displayed when the push event settles; macOS's native path is not instant, so v15 holds the event.
        for ua in (self.MAC_CHROME, self.WIN_CHROME):
            for payload in (self.REQUEST, self.RESOLVED):
                out = self.run_push(payload, ua=ua, old_resolved=True, manual=True)
                calls = out["calls"]
                self.assertEqual(out["showsBeforeHold"], 1, (ua, payload, out))
                self.assertEqual(out["pendingTimers"], 1, (ua, payload, out))       # the hold, pending
                self.assertFalse(out["settledBeforeRelease"], (ua, payload, out))  # event not settled early
                # the hold starts only after the show, and nothing reads the list after the show
                self.assertGreater(calls.index("timer"), calls.index("show"), calls)
                self.assertNotIn("get", calls[calls.index("show"):], calls)

    def test_non_chromium_push_is_not_held(self):
        for ua in (self.MAC_SAFARI, self.IOS_SAFARI):
            out = self.run_push(self.REQUEST, ua=ua, manual=True)
            self.assertEqual(out["pendingTimers"], 0, ua)

    def test_fallback_show_is_also_held_on_chromium(self):
        out = self.run_push(self.REQUEST, ua=self.MAC_CHROME, mode="reject-full", manual=True)
        self.assertEqual(out["pendingTimers"], 1, out)
        self.assertFalse(out["settledBeforeRelease"], out)

    def test_request_push_shows_first_only_after_the_sweep_finished(self):
        # the sweep must be sequenced before the show, not run next to it
        out = self.run_push(self.REQUEST, ua=self.MAC_CHROME, old_resolved=True)
        self.assertEqual(out["calls"][:2], ["get", "show"])

    def test_push_always_ends_with_something_on_display(self):
        for mode, payload in (("badjson", self.REQUEST), ("nodata", self.REQUEST),
                              ("reject-full", self.REQUEST), ("", None), ("", "null")):
            for ua in (self.MAC_CHROME, self.MAC_SAFARI):
                out = self.run_push(payload, ua=ua, mode=mode)
                self.assertIsNone(out["threw"], (mode, payload))
                self.assertTrue(out["waited"], (mode, payload))
                self.assertTrue(any(t in ("Approval needed", "Secret request [LOW]") for t in out["live"]),
                                (mode, payload, out))

    def test_resolved_push_falls_back_when_the_full_notice_is_rejected(self):
        out = self.run_push(self.RESOLVED, ua=self.MAC_CHROME, mode="reject-all")
        self.assertIsNone(out["threw"])
        self.assertTrue(out["waited"])

    def test_worker_approve_success_shows_short_names_only_followup(self):
        out = self.run_worker("ok", "approve")
        (post,) = self.decide_fetches(out)
        self.assertEqual(json.loads(post.split(" ", 1)[1]),
                         {"rid": "RID", "token": "TOK", "decision": "approve"})
        (n,) = out["shown"]
        self.assertEqual(n["t"], "Approved: svc")
        self.assertEqual(n["o"]["tag"], "secret-abc")
        self.assertFalse(n["o"]["requireInteraction"])
        self.assertEqual(out["closed"], 1)                 # auto-closed
        kinds = [b["kind"] for b in self.beacon_kinds(out)]
        self.assertEqual(kinds, ["action_click", "action_decide"])
        dec = self.beacon_kinds(out)[1]
        self.assertTrue(dec["ok"])
        self.assertEqual(dec["note"], "http 200")
        self.assertNotIn("TOK", json.dumps(self.beacon_kinds(out)))

    def test_worker_deny_success(self):
        out = self.run_worker("ok", "deny")
        self.assertEqual(json.loads(self.decide_fetches(out)[0].split(" ", 1)[1])["decision"], "deny")
        self.assertEqual(out["shown"][0]["t"], "Denied: svc")

    def test_worker_410_shows_could_not_and_tap_opens_app(self):
        out = self.run_worker("gone", "approve")
        (n,) = out["shown"]
        self.assertEqual(n["t"], "Could not approve - tap to review")
        self.assertEqual(n["o"]["data"], {"url": "/"})
        self.assertEqual(out["closed"], 0)
        dec = self.beacon_kinds(out)[1]
        self.assertEqual((dec["kind"], dec["ok"], dec["note"]), ("action_decide", False, "http 410"))

    def test_worker_network_failure_and_sso_redirect(self):
        for scenario, note in (("net", "network"), ("redirect", "http 0 redirect")):
            out = self.run_worker(scenario, "deny")
            self.assertEqual(out["shown"][0]["t"], "Could not deny - tap to review")
            dec = self.beacon_kinds(out)[1]
            self.assertFalse(dec["ok"])
            self.assertEqual(dec["note"], note)

    def test_worker_review_click_does_not_decide(self):
        out = self.run_worker("ok", "open")
        self.assertEqual(self.decide_fetches(out), [])
        self.assertIn("open /", out["fetches"])


class ResolvedPush(t.Dashboard):
    """A settled request sends one names-only `resolved` push per subscription."""
    EP2 = "https://updates.push.services.mozilla.com/wpush/v2/second"

    def setUp(self):
        super().setUp()
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.broker.push = self.store
        self.store.add("alice", EP, P256DH, AUTH)
        self.store.add("alice", self.EP2, P256DH, AUTH)
        self.broker.notifier = webpush.WebPushNotifier(self.store)

    pd = PushDecide.pd

    def payloads(self):
        return [json.loads(c["data"]) for c in self.sender.calls]

    def wait_notified(self):
        _fast.wait_until(lambda: len(self.sender.calls) >= 2, 5, "both subscriptions to be pushed")

    def resolved_calls(self, want=0):
        def cur():
            return [c for c in self.sender.calls if json.loads(c["data"]).get("type") == "resolved"]
        if want:
            _fast.wait_until(lambda: len(cur()) >= want, 5, "the resolved pushes")
        _fast.quiesce(self.broker)  # every send in flight has finished: any (wrong) extra push has arrived
        return cur()

    def check_one_per_sub(self, status, rid):
        calls = self.resolved_calls(2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sorted(c["endpoint"] for c in calls), sorted([EP, self.EP2]))
        for c in calls:
            d = json.loads(c["data"])
            self.assertEqual(sorted(d), ["name", "status", "tag", "type"])
            self.assertEqual((d["type"], d["status"], d["name"], d["tag"]),
                             ("resolved", status, "svc", f"secret-{rid[:8]}"))
            for leak in (rid, "127.0.0.1", "SVC_TOKEN", "token", "rid", "http"):
                self.assertNotIn(leak, c["data"])

    def test_dashboard_approve(self):
        rid = self.ask()
        self.wait_notified()
        self.assertEqual(self.decide(rid, "approve")[0], 303)
        self.assertEqual(self.result(rid)["status"], "approved")
        self.check_one_per_sub("approved", rid)

    def test_dashboard_deny(self):
        rid = self.ask()
        self.wait_notified()
        self.assertEqual(self.decide(rid, "deny")[0], 303)
        self.check_one_per_sub("denied", rid)

    def test_push_decide(self):
        rid = self.ask()
        self.wait_notified()
        d = self.payloads()[0]
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "deny"})[0], 200)
        self.check_one_per_sub("denied", rid)

    def test_expiry(self):
        rid = self.ask()
        self.wait_notified()
        self.broker._by_id[rid].expires = time.time() - 1
        with self.broker._lock:
            self.broker._expire_locked()
        self.check_one_per_sub("expired", rid)

    def test_failed(self):
        rid = self.ask()
        self.wait_notified()
        self.broker._finish(self.broker._by_id[rid], "failed", error="release failed: SEKRIT")
        self.check_one_per_sub("failed", rid)
        self.assertNotIn("SEKRIT", json.dumps(self.payloads()))

    def test_prompts_are_high_urgency_and_settled_notices_normal(self):
        rid = self.ask()
        self.wait_notified()
        self.assertEqual({c["urgency"] for c in self.sender.calls}, {"high"})
        n = len(self.sender.calls)
        self.decide(rid, "deny")
        self.resolved_calls(2)
        self.assertEqual({c["urgency"] for c in self.sender.calls[n:]}, {"normal"})

    def test_a_resolved_push_is_sent_only_once(self):
        rid = self.ask()
        self.wait_notified()
        self.decide(rid, "deny")
        self.resolved_calls(2)
        self.broker.notifier.resolved(self.broker._by_id[rid].notification, "denied")
        self.assertEqual(len(self.resolved_calls()), 2)

    def test_never_notified_sends_nothing(self):
        n = t.N("t", "m", "u", "secret-never", names=["svc"])
        webpush.WebPushNotifier(self.store).resolved(n, "approved")
        self.assertEqual(self.sender.calls, [])

    def test_not_delivered_sends_nothing_later(self):
        self.sender.fail = {EP: 500, self.EP2: 500}
        n = t.N("t", "m", "u", "secret-x", names=["svc"])
        notifier = webpush.WebPushNotifier(self.store)
        with self.assertRaises(NotifyError):
            notifier.send(n)
        self.sender.calls.clear()
        notifier.resolved(n, "approved")
        self.assertEqual(self.sender.calls, [])

    def test_unknown_status_sends_nothing(self):
        n = t.N("t", "m", "u", "secret-y", names=["svc"])
        notifier = webpush.WebPushNotifier(self.store)
        notifier.send(n)
        self.sender.calls.clear()
        notifier.resolved(n, "pending")
        notifier.resolved(n, "<script>")
        self.assertEqual(self.sender.calls, [])

    def test_dead_subscription_is_pruned(self):
        rid = self.ask()
        self.wait_notified()
        self.sender.fail = {self.EP2: 410}
        self.decide(rid, "approve")
        self.resolved_calls(2)
        self.assertEqual(len(self.store.devices()), 1)

    def test_failing_transport_does_not_change_the_outcome(self):
        def sender(sub, data, *a):
            if json.loads(data).get("type") == "resolved":
                raise RuntimeError("SEKRIT")
        rid = self.ask()
        self.wait_notified()
        self.store._send = sender
        self.assertEqual(self.decide(rid, "approve")[0], 303)
        self.assertEqual(self.result(rid)["status"], "approved")
        _fast.quiesce(self.broker)
        with open(self.audit) as f:
            self.assertNotIn("SEKRIT", f.read())

    def test_slow_transport_does_not_block_the_settle_path(self):
        gate = threading.Event()                          # the resolved push blocks until the test opens the gate
        self.addCleanup(gate.set)

        def sender(sub, data, *a):
            if json.loads(data).get("type") == "resolved":
                gate.wait(10)
        rid = self.ask()
        self.wait_notified()
        self.store._send = sender
        t0 = time.time()
        self.assertEqual(self.decide(rid, "deny")[0], 303)
        self.assertLess(time.time() - t0, 2.5)
        self.assertEqual(self.result(rid)["status"], "denied")

    def test_transport_that_did_not_send_is_not_told(self):
        rid = self.ask()
        self.wait_notified()
        req = self.broker._by_id[rid]
        req._sent_to = []                   # as for a presence-held transport
        self.sender.calls.clear()
        self.broker._call_resolved(req, "denied")
        self.assertEqual(self.resolved_calls(), [])


class ResolvedWorker(unittest.TestCase):
    """The service worker side of a resolved push (source assertions and a node simulation)."""

    RESOLVED_HARNESS = r"""
const fs=require('fs');
const src=fs.readFileSync(process.argv[2],'utf8');
const old=process.argv[3]==='old', payload=JSON.parse(process.argv[4]);
const listeners={}, shown=[], closed=[], fetches=[];
let live=old?[{tag:payload.tag,close(){closed.push('old');}}]:[];
global.setTimeout=(f,ms)=>{return setImmediate(f);};
const reg={showNotification:(t,o)=>{shown.push({t,o,liveAtShow:live.length});
    live=[{tag:o.tag,close(){closed.push('new');live=[];}}];return Promise.resolve();},
  getNotifications:()=>Promise.resolve(live.slice())};
global.self={addEventListener:(n,f)=>{listeners[n]=f;},registration:reg,
  clients:{matchAll:()=>Promise.resolve([]),claim:()=>Promise.resolve()},skipWaiting:()=>Promise.resolve()};
global.fetch=(u,o)=>{fetches.push(u+' '+(o&&o.body||''));return Promise.resolve({status:204});};
new Function(src).call(global);
(async()=>{
  let p;
  listeners.push({data:{json:()=>payload},waitUntil:(x)=>{p=x;}});
  await p;
  console.log(JSON.stringify({shown,closed,fetches,left:live.length}));
})();
"""

    def run_resolved(self, old, payload):
        import subprocess
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sw.js"), "w") as f:
            f.write(broker_mod._SERVICE_WORKER)
        with open(os.path.join(d, "h.js"), "w") as f:
            f.write(self.RESOLVED_HARNESS)
        r = subprocess.run([node, os.path.join(d, "h.js"), os.path.join(d, "sw.js"),
                            "old" if old else "none", json.dumps(payload)],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    MAC_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")
    MAC_SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                  "(KHTML, like Gecko) Version/27.0 Safari/605.1.15")
    CLICK_HARNESS = r"""
const fs=require('fs');
const src=fs.readFileSync(process.argv[2],'utf8');
const mode=process.argv[3];
const listeners={}, order=[], shownOpts=[], rows=[]; let opened=false;
global.indexedDB={open(){const rq={};setImmediate(()=>{
  const st={add(v){rows.push(v);order.push('diag '+v.k);},openCursor(){const c={};setImmediate(()=>c.onsuccess&&c.onsuccess());return c;}};
  const tx={objectStore:()=>st};
  rq.result={createObjectStore(){},transaction:()=>{setImmediate(()=>setImmediate(()=>tx.oncomplete&&tx.oncomplete()));return tx;},close(){}};
  rq.onsuccess&&rq.onsuccess();});return rq;}};
global.setTimeout=(f)=>setImmediate(f);
const win={url:'https://b.example/settings',focus(){order.push('focus');return mode==='focusfail'?Promise.reject(new Error('nofocus')):Promise.resolve(this);},
  navigate(u){order.push('navigate '+u);return Promise.resolve(this);},postMessage(){}};
global.self={addEventListener:(n,f)=>{listeners[n]=f;},
  registration:{showNotification:(t,o)=>{shownOpts.push({t,o});return Promise.resolve();},getNotifications:()=>Promise.resolve([])},
  clients:{matchAll:()=>{if(mode==='matchthrow')throw new Error('boom');return Promise.resolve(mode==='openok'?(opened?[{url:'https://b.example/'}]:[]):mode==='nowin'||mode==='openreject'||mode==='opennull'?[]:[win]);},claim:()=>Promise.resolve(),
    openWindow:(u)=>{order.push('openWindow '+u);opened=true;return mode==='openreject'?Promise.reject(new Error('NotAllowedError')):Promise.resolve(mode==='opennull'?null:{url:u,focused:true,visibilityState:'visible'});}},
  skipWaiting:()=>Promise.resolve(),navigator:{userAgent:process.env.UA||''}};
global.Notification={maxActions:2};
global.fetch=(u,o)=>{order.push('fetch '+u+' '+(o&&o.body?JSON.parse(o.body).kind||'':''));return Promise.resolve({status:204});};
new Function(src).call(global);
(async()=>{
  let p=null;
  if(mode==='resolved'){
    listeners.push({data:{json:()=>({type:'resolved',tag:'t',status:'denied',name:'svc'})},waitUntil:(x)=>{p=x;}});
  }else if(mode==='close'){
    listeners.notificationclose({notification:{tag:'t'},waitUntil:(x)=>{p=x;}});
  }else{
    listeners.notificationclick({action:'',notification:{tag:'t',data:{url:'/'},close(){}},waitUntil:(x)=>{p=x;}});
  }
  await p;
  await new Promise(r=>setTimeout(r,5));
  console.log(JSON.stringify({order,shownOpts,rows}));
})();
"""

    def run_click(self, mode, ua="", full=False):
        import subprocess
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "sw.js"), "w") as f:
            f.write(broker_mod._SERVICE_WORKER)
        with open(os.path.join(d, "h.js"), "w") as f:
            f.write(self.CLICK_HARNESS)
        r = subprocess.run([node, os.path.join(d, "h.js"), os.path.join(d, "sw.js"), mode],
                           capture_output=True, text=True, timeout=30, env={**os.environ, "UA": ua})
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_open_window_is_verified_and_retried_then_tap_notice(self):
        # openWindow resolving (or a null) is not proof a tab exists: verify, retry once, then notify
        out = self.run_click("opennull", ua=self.MAC_CHROME)
        opens = [o for o in out["order"] if o.startswith("openWindow")]
        self.assertEqual(opens, ["openWindow /", "openWindow /?from=push"])
        self.assertEqual([n["t"] for n in out["shownOpts"]], ["Tap to open the broker"])

    def test_open_window_verified_once_a_window_exists(self):
        out = self.run_click("openok", ua=self.MAC_CHROME)
        self.assertEqual([o for o in out["order"] if o.startswith("openWindow")], ["openWindow /"])
        self.assertEqual(out["shownOpts"], [])
        self.assertIn("click_window", [r["k"] for r in out["rows"]])

    def test_click_writes_local_diag_rows(self):
        out = self.run_click("nowin", ua=self.MAC_CHROME)["order"]
        # the write is async (IndexedDB) so it lands after the synchronous openWindow call;
        # what matters is that the click row exists even if openWindow never settles
        self.assertIn("diag click_event", out)
        self.assertIn("diag click_open_call", out)

    def test_close_event_is_logged_locally(self):
        out = self.run_click("close", ua=self.MAC_CHROME)
        self.assertIn("close_event", [r["k"] for r in out["rows"]])
        self.assertIn("notificationclose", [r["k"] for r in out["rows"]])

    def test_click_exception_is_logged_and_still_opens_a_window(self):
        out = self.run_click("matchthrow", ua=self.MAC_CHROME)
        ks = [r["k"] for r in out["rows"]]
        self.assertIn("click_exception", ks)
        self.assertIn("openWindow /", out["order"])

    def test_notification_data_url_is_set(self):
        js = broker_mod._SERVICE_WORKER
        self.assertIn("var data={url:HOME_URL()", js)

    def test_click_with_no_window_opens_one_before_any_network_report(self):
        # Chrome rejects openWindow once the click's user activation lapses (~1 s), so it
        # must not wait behind a beacon round trip
        out = self.run_click("nowin", ua=self.MAC_CHROME)["order"]
        self.assertEqual(out[0], "openWindow /")
        self.assertTrue(any(o.startswith("fetch /push/event click_outcome") for o in out), out)

    def test_click_with_a_window_focuses_before_any_network_report(self):
        out = self.run_click("win", ua=self.MAC_CHROME)["order"]
        self.assertEqual(out[0], "focus")
        self.assertNotIn("openWindow /", out)
        self.assertEqual(out[1], "navigate /")

    def test_click_falls_back_to_open_window_when_focus_fails(self):
        out = self.run_click("focusfail")["order"]
        self.assertEqual(out[0], "focus")
        self.assertEqual(out[1], "openWindow /")

    def test_click_reports_a_rejected_open_window(self):
        out = self.run_click("openreject")["order"]
        self.assertEqual(out[0], "openWindow /")
        self.assertTrue(any(o.startswith("fetch /push/event click_openwindow") for o in out), out)

    def test_resolved_notice_is_audible_on_chromium_and_silent_elsewhere(self):
        # Chrome may not count a silent notification as the one the push owed the user
        (n,) = self.run_click("resolved", ua=self.MAC_CHROME)["shownOpts"]
        self.assertFalse(n["o"]["silent"])
        (n,) = self.run_click("resolved", ua=self.MAC_SAFARI)["shownOpts"]
        self.assertTrue(n["o"]["silent"])

    def test_version_bumped_and_old_version_gone(self):
        self.assertEqual(broker_mod.SW_VERSION, "18")
        self.assertIn("SW_VERSION='18'", broker_mod._SERVICE_WORKER)
        self.assertNotIn("SW_VERSION='9'", broker_mod._SERVICE_WORKER)

    def test_source_has_replace_then_close_logic(self):
        js = broker_mod._SERVICE_WORKER
        for needle in ("d.type==='resolved'", "getNotifications({tag:tag})", "renotify:false",
                       "silent:!CHROMIUM", "setTimeout(res,1000)", "n.close()",
                       "e.waitUntil(resolvedPush(d))"):
            self.assertIn(needle, js)
        for needle in ("notificationclose", "notificationclick", "/push/decide", "action_decide"):
            self.assertIn(needle, js)

    def test_resolved_replaces_then_closes_names_only(self):
        for status, word in (("approved", "Approved"), ("denied", "Denied"), ("expired", "Expired"),
                             ("failed", "Failed"), ("released", "Released")):
            out = self.run_resolved(True, {"type": "resolved", "tag": "secret-abc",
                                           "status": status, "name": "svc"})
            (n,) = out["shown"]
            self.assertEqual(n["t"], f"{word}: svc")
            o = n["o"]
            self.assertEqual((o["tag"], o["renotify"], o["silent"], o["requireInteraction"]),
                             ("secret-abc", False, True, False))
            self.assertNotIn("actions", o)
            self.assertEqual(n["liveAtShow"], 1)
            self.assertEqual(out["left"], 0)            # closed again, nothing lingers
            self.assertEqual(out["closed"], ["new"])

    def test_resolved_without_an_old_notification_still_shows_then_closes(self):
        out = self.run_resolved(False, {"type": "resolved", "tag": "secret-abc",
                                        "status": "denied", "name": "svc"})
        self.assertEqual(len(out["shown"]), 1)
        self.assertEqual(out["left"], 0)

    def test_unknown_status_is_plain_and_does_not_throw(self):
        out = self.run_resolved(True, {"type": "resolved", "tag": "secret-abc",
                                       "status": "constructor", "name": ""})
        self.assertEqual(out["shown"][0]["t"], "Closed")
        self.assertEqual(out["left"], 0)


if __name__ == "__main__":
    unittest.main()
