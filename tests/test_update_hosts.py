"""`asb update NAME --add-host / --remove-host`: an agent asks to change which hosts a credential may be used
against. It is a metadata-only update: always a human decision (never auto-approved, whatever the credential's
`approval` says), rated high, applied only if the credential is as it was when asked, and for a Login it also
keeps the vault item's websites in step.
"""
import _fast  # noqa: F401
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_e2e as t  # noqa: E402
from secret_broker import destguard as _destguard  # noqa: E402
from secret_broker.backends.base import LOGIN, merge_uri_hosts  # noqa: E402
from secret_broker.backends import BwServeBackend  # noqa: E402
from secret_broker.backends import bitwarden as bw_mod  # noqa: E402
from secret_broker.backends.memory import MemoryBackend  # noqa: E402
from secret_broker.broker import Broker, serve  # noqa: E402
_destguard.allow_loopback_for_tests()
CLI = os.environ.get("ASB_CLI") or os.path.join(os.path.dirname(__file__), "..", "client", "asb")


class Base(t.Harness):
    def tweak(self, cfg):
        cfg["secrets"]["svc"]["allowed_hosts"] = ["a.example.com", "b.example.com"]

    def ask(self, **body):
        code, out = self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update", **body})
        return code, json.loads(out)

    def settle(self, rid):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        return json.loads(b)


class Change(Base):
    def test_approved_change_updates_the_catalog_and_the_vault(self):
        code, r = self.ask(add_hosts=["C.example.com"], remove_hosts=["b.example.com"])
        self.assertEqual(code, 202)
        done = self.settle(r["id"])
        self.assertEqual(done["status"], "approved")
        self.assertEqual(done["stored"]["hosts"], ["a.example.com", "c.example.com"])
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "c.example.com"])
        self.assertEqual(self.disk()["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "c.example.com"])
        ev = self.events("stored")[-1]
        self.assertEqual((ev["hosts_added"], ev["hosts_removed"]), (["c.example.com"], ["b.example.com"]))
        self.assertEqual(self.broker.backend._data["Svc"]["token"], t.SECRET)       # the value never moved

    def test_a_vault_that_survives_a_restart_keeps_the_change(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        self.settle(r["id"])
        self.assertIn("c.example.com", self.disk()["secrets"]["svc"]["allowed_hosts"])

    def test_it_is_rated_high(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        self.settle(r["id"])
        self.assertEqual(self.broker._by_id[r["id"]].risk["level"], "high")

    def test_refusals(self):
        bad = {
            "empty change": {},
            "remove an unknown host": {"remove_hosts": ["z.example.com"]},
            "add one already there": {"add_hosts": ["a.example.com"]},
            "add and remove one": {"add_hosts": ["c.example.com"], "remove_hosts": ["c.example.com"]},
            "remove them all": {"remove_hosts": ["a.example.com", "b.example.com"]},
            "a value with a host change": {"add_hosts": ["c.example.com"], "value": "x"},
            "a variable with a host change": {"add_hosts": ["c.example.com"], "var": "SVC_TOKEN"},
            "not a host": {"add_hosts": ["http://evil.example.com/x"]},
            "a link-local host": {"add_hosts": ["169.254.169.254"]},
            "too many": {"add_hosts": [f"h{i}.example.com" for i in range(11)]},
            "not a list": {"add_hosts": "c.example.com"},
        }
        for label, body in bad.items():
            code, out = self.ask(**body)
            self.assertEqual(code, 400, f"{label}: {out}")
        code, _ = self.api("POST", "/v1/requests", {"mode": "store", "names": ["nope"], "op": "update",
                                                    "add_hosts": ["c.example.com"]})
        self.assertEqual(code, 400)
        code, _ = self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "create",
                                                    "value": "v", "allowed_hosts": ["c.example.com"],
                                                    "add_hosts": ["d.example.com"]})
        self.assertEqual(code, 400)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])

    def test_it_applies_only_if_the_credential_is_as_it_was_asked(self):
        self.decision = None
        _, r = self.ask(add_hosts=["c.example.com"])
        self.broker.cfg["secrets"]["svc"]["allowed_hosts"] = ["a.example.com"]     # changed under the request
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        done = self.settle(r["id"])
        self.assertEqual(done["status"], "failed")
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com"])


class Applied(Base):
    """An approved change is really applied: the vault holds it, a catalog reload keeps it, and the credential may
    then be used against the added host (and no longer against a removed one). The 2026-12-08 report: the client
    printed "updated", but `asb list` and `asb http` still had the old hosts."""

    def http(self, url, names=("svc",)):
        code, out = self.api("POST", "/v1/requests", {"mode": "http", "names": list(names), "method": "GET",
                                                      "url": url, "headers": {}})
        return code, json.loads(out)

    def listed(self):
        _, out = self.api("GET", "/v1/secrets")
        return {s["name"]: s["allowed_hosts"] for s in json.loads(out)["secrets"]}

    def test_add_then_remove_reaches_list_and_http_after_a_reload(self):
        self.decision = None                            # look at the http check only; nothing is sent
        self.assertEqual(self.http("https://c.example.com/x")[0], 403)
        self.decision = "approve"
        _, r = self.ask(add_hosts=["c.example.com"])
        self.assertEqual(self.settle(r["id"])["stored"]["hosts"], ["a.example.com", "b.example.com", "c.example.com"])
        self.broker.refresh_catalog(fresh=True)         # what the vault holds, not only what is in memory
        self.assertEqual(self.listed()["svc"], ["a.example.com", "b.example.com", "c.example.com"])
        self.decision = None
        self.assertEqual(self.http("https://c.example.com/x")[0], 202)
        self.decision = "approve"
        _, r = self.ask(remove_hosts=["c.example.com", "a.example.com"])
        self.assertEqual(self.settle(r["id"])["stored"]["hosts"], ["b.example.com"])
        self.broker.refresh_catalog(fresh=True)
        self.assertEqual(self.listed()["svc"], ["b.example.com"])
        self.decision = None
        self.assertEqual(self.http("https://c.example.com/x")[0], 403)
        self.assertEqual(self.http("https://a.example.com/x")[0], 403)

    def test_a_refresh_that_read_the_vault_before_the_write_does_not_undo_it(self):
        self.decision = None
        _, r = self.ask(add_hosts=["c.example.com"])
        real, applied = self.broker.backend.catalog, []

        def stale_read():
            rows = real()                               # a refresh reads the vault before the change is written ...
            if not applied:
                applied.append(1)
                self.broker.decide_via("dashboard", r["id"], "approve", "alice")
                self.broker._by_id[r["id"]].done.wait(10)       # ... and the approved change is applied meanwhile
            return rows
        self.broker.backend.catalog = stale_read
        self.broker.refresh_catalog()
        self.broker.backend.catalog = real
        self.assertEqual(self.settle(r["id"])["status"], "approved")
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"],
                         ["a.example.com", "b.example.com", "c.example.com"])

    def test_a_write_the_vault_did_not_keep_fails_and_changes_nothing(self):
        self.broker.backend.set_meta = lambda item, meta: None      # the vault answers OK but keeps nothing
        _, r = self.ask(add_hosts=["c.example.com"])
        done = self.settle(r["id"])
        self.assertEqual(done["status"], "failed")
        self.assertNotIn("stored", done)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])
        self.assertEqual(self.events("stored"), [])

    def test_a_change_made_in_the_vault_meanwhile_fails(self):
        self.decision = None
        _, r = self.ask(add_hosts=["c.example.com"])
        meta = json.loads(self.broker.backend._data["Svc"]["broker"])
        meta["allowed_hosts"] = ["a.example.com"]                   # edited in the vault, not yet reloaded
        self.broker.backend._data["Svc"]["broker"] = json.dumps(meta)
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        self.assertEqual(self.settle(r["id"])["status"], "failed")
        self.assertEqual(json.loads(self.broker.backend._data["Svc"]["broker"])["allowed_hosts"], ["a.example.com"])

    def test_the_agents_audit_shows_the_host_change(self):
        _, r = self.ask(add_hosts=["c.example.com"], remove_hosts=["b.example.com"])
        self.settle(r["id"])
        _, out = self.api("GET", f"/v1/audit?request={r['id']}")
        evs = {e["event"]: e for e in json.loads(out)["events"]}
        for ev in ("requested", "stored"):
            self.assertEqual((evs[ev]["hosts_added"], evs[ev]["hosts_removed"]), (["c.example.com"], ["b.example.com"]))


class SeveralCredentials(Base):
    """A call with several credentials needs every one of them to allow the host; the refusal says which do not."""

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["_vault"] = {"Other": {"token": "other-value"}}
        cfg["secrets"]["other"] = {"vars": {"OTHER_TOKEN": {"item": "Other", "field": "token"}},
                                   "allowed_hosts": ["b.example.com", "c.example.com"]}

    def http(self, host, names):
        self.decision = None
        code, out = self.api("POST", "/v1/requests", {"mode": "http", "names": names, "method": "GET",
                                                      "url": f"https://{host}/x", "headers": {}})
        return code, json.loads(out).get("error", "")

    def test_every_credential_must_allow_the_host_and_the_refusal_names_the_one_that_does_not(self):
        self.assertEqual(self.http("b.example.com", ["svc", "other"])[0], 202)
        code, err = self.http("c.example.com", ["svc", "other"])
        self.assertEqual(code, 403)
        self.assertIn("host c.example.com is not allowed for svc ", err)
        self.assertIn("every one of them", err)
        code, err = self.http("a.example.com", ["other", "svc"])
        self.assertIn("not allowed for other ", err)
        code, err = self.http("z.example.com", ["svc", "other"])
        self.assertIn("not allowed for svc,other ", err)
        code, err = self.http("z.example.com", ["svc"])
        self.assertEqual(err, "host z.example.com is not allowed for svc")


class BitwardenServe(Base):
    """The same change end to end through the Bitwarden backend (`bw serve`, the fake `bw`), approved on the approval
    page: a secure note whose value is its notes field, as `asb store` makes one (the audit shows `field=notes`)."""

    def setUp(self):
        super().setUp()
        for s in (self.c, self.a):
            s.shutdown()
            s.server_close()
        _fast.patch_mono(self, bw_mod)
        d = tempfile.mkdtemp()
        self.state = os.path.join(d, "state.json")
        bw = os.path.join(d, "bw")
        with open(bw, "w") as f:
            f.write(t.FAKE_BW)
        os.chmod(bw, 0o755)
        os.environ["FAKE_BW_STATE"] = self.state
        self.addCleanup(os.environ.pop, "FAKE_BW_STATE", None)
        pw = os.path.join(d, "pw")
        with open(pw, "w") as f:
            f.write("m")
        b = BwServeBackend("https://v.example", pw, bw=bw, idle_timeout=0, organization="Org", collection="Shared")
        self.addCleanup(b.close)
        b.put("svc", "notes", t.SECRET, create=True,
              meta={"name": "svc", "vars": {"SVC_TOKEN": {"field": "notes"}},
                    "allowed_hosts": ["a.example.com", "b.example.com"], "approval": "prompt"})
        self.broker = Broker({"approve_base_url": "https://secrets.example", "allowed_user": "alice",
                              "ttl_seconds": 30}, b, self.notifier, self.audit)
        self.c, self.a = serve(self.broker, ("127.0.0.1", 0), ("127.0.0.1", 0))   # clients.json keeps test-agent
        self.base = f"http://127.0.0.1:{self.c.server_address[1]}"
        self.abase = f"http://127.0.0.1:{self.a.server_address[1]}"

    def vault(self):
        with open(self.state) as f:
            item = next(i for i in json.load(f)["items"] if i["name"] == "svc")
        return item, json.loads(next(x["value"] for x in item["fields"] if x["name"] == "broker"))["allowed_hosts"]

    def test_add_and_remove(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        self.assertEqual(self.settle(r["id"])["stored"]["hosts"], ["a.example.com", "b.example.com", "c.example.com"])
        item, hosts = self.vault()
        self.assertEqual(hosts, ["a.example.com", "b.example.com", "c.example.com"])
        self.assertEqual(item["notes"], t.SECRET)                   # the value is not touched
        self.broker.refresh_catalog(fresh=True)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"],
                         ["a.example.com", "b.example.com", "c.example.com"])
        _, r = self.ask(remove_hosts=["a.example.com"])
        self.assertEqual(self.settle(r["id"])["stored"]["hosts"], ["b.example.com", "c.example.com"])
        self.assertEqual(self.vault()[1], ["b.example.com", "c.example.com"])
        self.broker.refresh_catalog(fresh=True)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["b.example.com", "c.example.com"])


class Cli(Base):
    """The real client/asb: no value is read from stdin, the human decides, the hosts change."""

    def run_cli(self, *args):
        env = {"PATH": os.environ["PATH"], "HOME": self.tmp, "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": t.KEY}
        return subprocess.run([CLI, *args], env=env, capture_output=True, text=True, timeout=60,
                              input="THE-STDIN-MUST-NOT-BE-READ")

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()

    def test_add_and_remove_hosts(self):
        r = self.run_cli("update", "svc", "--add-host", "c.example.com", "--remove-host", "b.example.com")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(),
                         "updated: svc may now be used against a.example.com, c.example.com")
        self.assertEqual(self.broker.backend._data["Svc"]["token"], t.SECRET)

    def test_it_says_updated_only_when_the_vault_kept_the_change(self):
        self.broker.backend.set_meta = lambda item, meta: None
        r = self.run_cli("update", "svc", "--add-host", "c.example.com")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertNotIn("updated", r.stdout)

    def test_usage_errors(self):
        for args in (("--add-host", ""), ("--add-host", "c.example.com", "--var", "SVC_TOKEN")):
            r = self.run_cli("update", "svc", *args)
            self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])


class Denied(Base):
    decision = "deny"

    def test_denied_changes_nothing(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        self.assertEqual(self.settle(r["id"])["status"], "denied")
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])
        self.assertEqual(self.disk()["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])


class NeverAuto(Base):
    """A credential that auto-approves everything, a store that auto-creates, an auto_approve rule for the
    secret: a host change still waits for a person."""
    decision = None

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["svc"]["approval"] = "allow"
        cfg["secrets"]["svc"]["auto_modes"] = ["http", "env", "store"]
        cfg["risk"] = {"auto_approve_max": "high"}

    def test_waits_for_a_human(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")
        self.assertEqual(self.settle(r["id"])["status"], "pending")
        self.assertEqual(self.broker.cfg["secrets"]["svc"]["allowed_hosts"], ["a.example.com", "b.example.com"])

    def test_the_always_button_is_not_offered(self):
        _, r = self.ask(add_hosts=["c.example.com"])
        ok, why = self.broker.always_allow_eligibility(self.broker._by_id[r["id"]])
        self.assertFalse(ok)
        self.assertIn("storing a credential", why)      # refused for being a store request, not for the setUp's approval=allow


class Websites(unittest.TestCase):
    def test_merge_adds_and_removes_by_host_and_keeps_the_rest(self):
        self.assertEqual(merge_uri_hosts(["https://a.com/login", "b.com:8443", "https://keep.me"],
                                         ["c.com", "a.com"], ["b.com:8443"]),
                         ["https://a.com/login", "https://keep.me", "https://c.com"])
        self.assertEqual(merge_uri_hosts(None, ["x.com"]), ["https://x.com"])
        self.assertEqual(merge_uri_hosts(["https://A.com"], None, ["a.com"]), [])

    def test_edit_item_changes_a_logins_websites_only(self):
        b = MemoryBackend()
        b.create_login("site", "u", "p", uri=["https://a.com", "https://keep.me"])
        b.put("note", "notes", "n", create=True)
        b.edit_item("site", add_hosts=["c.com"], remove_hosts=["a.com"])
        b.edit_item("note", add_hosts=["c.com"])
        self.assertEqual(b._items["site"].uris, ["https://keep.me", "https://c.com"])
        self.assertEqual(b._items["note"].uris, [])
        self.assertEqual(b._items["site"].kind, LOGIN)


if __name__ == "__main__":
    unittest.main()
