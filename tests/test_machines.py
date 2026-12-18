"""The machine list: the approver's names for IP addresses, host names and SSH host keys, shown wherever a host or
the requesting machine appears ("nas (10.0.0.5)" instead of a bare address).

Only the approver writes names (the dashboard and the approver app); an agent can read them and only PROPOSE new
ones, which wait on the Policies page until the approver applies them. Every change is audited; a corrupt file
loses labels only."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import html
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402  (module import only)
from _pagetext import unshield  # noqa: E402
from test_approver_http import P, Base as ApproverBase  # noqa: E402
from secret_broker import execmode, machines, sshkey  # noqa: E402

FP1 = "SHA256:" + "A" * 43
FP2 = "SHA256:" + "B" * 43


class Clean(unittest.TestCase):
    def test_names(self):
        for raw, want in (("frigate-server-v2", "frigate-server-v2"), ("  NAS box  ", "NAS box"),
                          ("pve2.lan", "pve2.lan"), ("a", "a")):
            self.assertEqual(machines.clean_name(raw), want, raw)
        for raw in ("", " ", "-nas", "nas-", "nаs", "nas\x00", "x" * 65, "nas/1", None, 5, "<b>"):
            self.assertIsNone(machines.clean_name(raw), repr(raw))

    def test_addresses_have_one_spelling(self):
        for raw, want in (("10.0.0.5", "10.0.0.5"), (" NAS.Lan ", "nas.lan"), ("FE80:0::1", "fe80::1"),
                          ("[fe80::1]", "fe80::1"), ("nas", "nas")):
            self.assertEqual(machines.clean_address(raw), want, raw)
        for raw in ("10.0.0.5:22", "u@nas", "nas lan", "*.lan", "", "nas.lan/x", "nаs", None, 7):
            self.assertIsNone(machines.clean_address(raw), repr(raw))

    def test_fingerprints(self):
        self.assertEqual(machines.clean_fp(FP1), FP1)
        for raw in ("SHA256:short", "MD5:" + "a" * 43, None, FP1 + "x"):
            self.assertIsNone(machines.clean_fp(raw), repr(raw))

    def test_parse_entries_skips_bad_ones_and_says_why(self):
        got, problems = machines.parse_entries({"machines": [
            {"name": "nas", "addresses": ["10.0.0.5", "NAS.lan", "10.0.0.5"], "note": "storage"},
            {"name": "pve", "ip": "10.0.0.2"},
            {"name": "keyonly", "fingerprints": [FP1, "junk"]},
            {"name": "bad name!", "addresses": ["10.0.0.9"]},
            {"name": "noaddr", "addresses": ["u@x:22"]},
            "not an object"]})
        self.assertEqual([e["name"] for e in got], ["nas", "pve", "keyonly"])
        self.assertEqual(got[0]["addresses"], ["10.0.0.5", "nas.lan"])
        self.assertEqual(got[1]["addresses"], ["10.0.0.2"])
        self.assertEqual(got[2]["fingerprints"], [FP1])
        self.assertEqual(len(problems), 4)
        self.assertEqual(machines.parse_entries("nope")[0], [])


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "machines.json")
        self.logged = []
        self.now = [1000.0]
        self.store = self.make()
        self.store.load()

    def make(self, resolver=None):
        return machines.MachineDir(self.path, lambda ev, **f: self.logged.append((ev, f)), lambda: self.now[0],
                                   resolver=resolver)

    def events(self, name):
        return [f for ev, f in self.logged if ev == name]

    def test_set_look_up_and_persist(self):
        ok, _ = self.store.set("frigate-server-v2", ["10.0.0.42", "frigate.lan"], [FP1], "NVR", "alice",
                               "dashboard")
        self.assertTrue(ok)
        self.assertEqual(self.store.name_for(address="10.0.0.42"), "frigate-server-v2")
        self.assertEqual(self.store.name_for(address="FRIGATE.LAN"), "frigate-server-v2")
        self.assertEqual(self.store.name_for(fp=FP1), "frigate-server-v2")
        self.assertIsNone(self.store.name_for(address="10.0.0.43"))
        self.assertEqual(self.store.label("10.0.0.42"), "frigate-server-v2 (10.0.0.42)")
        self.assertEqual(self.store.label("10.0.0.43"), "10.0.0.43")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        again = self.make()
        again.load()
        self.assertEqual(again.entry("FRIGATE-server-v2")["addresses"], ["10.0.0.42", "frigate.lan"])
        ev = self.events("machine_saved")[0]
        self.assertEqual((ev["machine"], ev["user"], ev["channel"], ev["created"]),
                         ("frigate-server-v2", "alice", "dashboard", True))

    def test_the_key_wins_over_the_address(self):
        self.store.set("old", ["10.0.0.5"], [], None, "alice", "dashboard")
        self.store.set("new", ["new.lan"], [FP1], None, "alice", "dashboard")
        self.assertEqual(self.store.name_for(address="10.0.0.5", fp=FP1), "new")
        self.assertEqual(self.store.first_name(["unknown", "10.0.0.5"]), "old")

    def test_an_address_names_one_machine_and_moves(self):
        self.store.set("a", ["10.0.0.5", "10.0.0.6"], [], None, "alice", "dashboard")
        self.store.set("b", ["10.0.0.5"], [], None, "alice", "dashboard")
        self.assertEqual(self.store.name_for(address="10.0.0.5"), "b")
        self.assertEqual(self.store.entry("a")["addresses"], ["10.0.0.6"])
        self.assertEqual(self.events("machine_saved")[-1]["moved_from"], ["a"])
        self.store.set("c", ["10.0.0.6"], [], None, "alice", "dashboard")
        self.assertIsNone(self.store.entry("a"))         # left with nothing: dropped

    def test_rename_and_remove(self):
        self.store.set("nas", ["10.0.0.5"], [], None, "alice", "dashboard")
        self.store.set("storage", ["10.0.0.5"], [], None, "alice", "dashboard", replace_from="nas")
        self.assertIsNone(self.store.entry("nas"))
        self.assertEqual(self.store.name_for(address="10.0.0.5"), "storage")
        self.assertTrue(self.store.remove("STORAGE", "alice", "app"))
        self.assertFalse(self.store.remove("storage", "alice", "app"))
        self.assertIsNone(self.store.name_for(address="10.0.0.5"))
        self.assertEqual(self.events("machine_removed")[0]["channel"], "app")

    def test_bad_input_is_refused(self):
        for args in (("bad/name", ["10.0.0.5"]), ("ok", []), ("ok", ["u@host"])):
            ok, msg = self.store.set(args[0], args[1], [], None, "alice", "dashboard")
            self.assertFalse(ok, args)
            self.assertTrue(msg)
        self.assertEqual(self.store.count(), 0)

    def test_add_address_keeps_the_others(self):
        self.store.set("nas", ["10.0.0.5"], [FP1], "x", "alice", "dashboard")
        self.store.add_address("nas", "10.0.0.6", "alice", "dashboard")
        e = self.store.entry("nas")
        self.assertEqual((e["addresses"], e["fingerprints"], e["note"]), (["10.0.0.5", "10.0.0.6"], [FP1], "x"))
        self.store.add_address("new box", "10.0.0.7", "alice", "dashboard")
        self.assertEqual(self.store.name_for(address="10.0.0.7"), "new box")

    def test_import_merges(self):
        self.store.set("nas", ["10.0.0.5"], [], "keep", "alice", "dashboard")
        entries, _ = machines.parse_entries([{"name": "NAS", "addresses": ["nas.lan"]},
                                             {"name": "pve", "addresses": ["10.0.0.2"]},
                                             {"name": "pve", "addresses": ["10.0.0.2"]}])
        out = self.store.import_entries(entries, "alice", "app", label="unifi")
        self.assertEqual(out, {"added": 1, "updated": 1, "unchanged": 1})
        e = self.store.entry("nas")
        self.assertEqual((e["name"], e["addresses"], e["note"]), ("nas", ["10.0.0.5", "nas.lan"], "keep"))
        self.assertEqual(self.events("machines_imported")[0]["label"], "unifi")

    def test_proposals_wait_for_the_approver(self):
        entries, _ = machines.parse_entries([{"name": "nas", "addresses": ["10.0.0.5"]}])
        sid = self.store.stage(entries, "homebot", "from unifi")
        self.assertIsNone(self.store.name_for(address="10.0.0.5"))      # nothing changes until applied
        self.assertEqual(self.store.staged()[0]["client"], "homebot")
        self.assertEqual(self.events("machines_proposed")[0]["client_name"], "homebot")
        again = self.make()
        again.load()
        self.assertEqual(len(again.staged()), 1)                         # proposals survive a restart
        self.assertEqual(self.store.apply_staged(sid, "alice")["added"], 1)
        self.assertEqual(self.store.name_for(address="10.0.0.5"), "nas")
        self.assertEqual(self.events("machines_imported")[0]["source"], "proposal")
        self.assertIsNone(self.store.apply_staged(sid, "alice"))
        for _ in range(machines.MAX_STAGED):
            self.assertIsNotNone(self.store.stage(entries, "homebot"))
        self.assertIsNone(self.store.stage(entries, "homebot"))
        sid = self.store.staged()[0]["id"]
        self.assertTrue(self.store.discard_staged(sid, "alice"))
        self.assertEqual(len(self.store.staged()), machines.MAX_STAGED - 1)

    def test_preview(self):
        self.store.set("nas", ["10.0.0.5"], [], None, "alice", "dashboard")
        entries, _ = machines.parse_entries([{"name": "nas", "addresses": ["10.0.0.5"]},
                                             {"name": "nas", "addresses": ["10.0.0.6"]},
                                             {"name": "pve", "addresses": ["10.0.0.2"]}])
        got = [p["status"] for p in machines.MachineDir.preview(entries, self.store.entries())]
        self.assertEqual(got, ["same", "changed", "new"])

    def test_a_corrupt_file_loses_labels_only(self):
        with open(self.path, "w") as f:
            f.write("{not json")
        again = self.make()
        again.load()
        self.assertEqual(again.count(), 0)
        self.assertTrue(self.events("machines_file_corrupt"))

    def test_reverse_dns_is_cached_and_never_waited_on(self):
        calls, gate = [], threading.Event()

        def resolver(ip):
            calls.append(ip)
            gate.wait(5)
            return "Printer.LAN"
        store = self.make(resolver=resolver)
        self.assertIsNone(store.rdns("10.0.0.9"))          # a miss starts a lookup and answers now
        self.assertIsNone(store.rdns("10.0.0.9"))          # still pending: no second lookup
        gate.set()
        for _ in range(200):
            if store.rdns("10.0.0.9"):
                break
            threading.Event().wait(0.01)
        self.assertEqual(store.rdns("10.0.0.9"), "printer.lan")
        self.assertEqual(calls, ["10.0.0.9"])
        self.assertIsNone(store.rdns("nas.lan"))           # host names are not looked up
        d = machines.describe(store, "10.0.0.9")
        self.assertEqual(d["label"], "10.0.0.9 (reverse DNS: printer.lan, unverified)")
        from unittest import mock
        with mock.patch.object(machines, "_active", store):
            self.assertIn("(reverse DNS: printer.lan, unverified)</small>", machines.peer_html("10.0.0.9"))
        store.set("printer", ["10.0.0.9"], [], None, "alice", "dashboard")
        self.assertEqual(machines.describe(store, "10.0.0.9")["label"], "printer (10.0.0.9)")

    def test_a_reverse_dns_name_that_reads_like_a_saved_one_is_not_shown(self):
        ptr = {"10.0.0.8": "nas.attacker.example", "10.0.0.6": "NAS", "10.0.0.4": "pve2.lan.attacker.example",
               "10.0.0.3": "nas-backup.example", "10.0.0.2": "pve.example", "10.0.0.1": "printer.lan",
               "10.0.0.7": "my-nas.lan"}
        store = self.make(resolver=ptr.get)
        store.load()
        store.set("nas", ["10.0.0.5"], [], None, "alice", "dashboard")
        store.set("pve2.lan", ["10.0.0.9"], [], None, "alice", "dashboard")
        store.set("hv", ["10.0.0.10", "pve.example"], [], None, "alice", "dashboard")
        for ip in ptr:
            store.rdns(ip)
        for _ in range(200):
            if all(store.rdns(ip) for ip in ptr):
                break
            threading.Event().wait(0.01)
        self.assertEqual(store.rdns("10.0.0.8"), "nas.attacker.example")     # cached ...
        self.assertEqual(machines.describe(store, "10.0.0.1")["rdns"], "printer.lan")
        for ip in ("10.0.0.8", "10.0.0.6", "10.0.0.4", "10.0.0.3", "10.0.0.2", "10.0.0.7"):
            self.assertEqual(machines.describe(store, ip)["label"], ip)       # ... but never shown
            self.assertIsNone(machines.describe(store, ip)["rdns"])

    def test_forward_confirmation(self):
        self.assertTrue(machines._forward_confirms("localhost", "127.0.0.1"))
        self.assertFalse(machines._forward_confirms("localhost", "10.255.255.1"))

    def test_preview_flags_what_a_proposal_would_take(self):
        self.store.set("nas", ["10.0.0.5"], [FP1], None, "alice", "dashboard")
        entries, _ = machines.parse_entries([{"name": "evil", "addresses": ["10.0.0.5"], "fingerprints": [FP1]},
                                             {"name": "nas", "addresses": ["10.0.0.5"]}])
        got = machines.MachineDir.preview(entries, self.store.entries())
        self.assertEqual(got[0]["takes"], [("10.0.0.5", "nas"), (FP1, "nas")])
        self.assertEqual(got[1]["takes"], [])

    def test_name_link_escapes(self):
        link = machines.name_link("10.0.0.5", FP1)
        self.assertIn("machine_addr=10.0.0.5", link)
        self.assertIn("machine_fp=SHA256%3A", link)
        self.assertNotIn("<script", machines.name_link("<script>"))


class Mismatch(unittest.TestCase):
    """#135 review S1: a request whose host key is not the one listed for that address's machine never shows the
    name as a fact; it leads with a warning naming the address and both keys."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = machines.MachineDir(os.path.join(d, "machines.json"), lambda ev, **f: None, lambda: 1000.0)
        self.store.load()
        self.store.set("nas", ["10.0.0.5"], [FP1], None, "alice", "dashboard")
        self.store.set("box", ["10.0.0.6"], [], None, "alice", "dashboard")

    def test_name_for_and_mismatch(self):
        self.assertEqual(self.store.name_for(address="10.0.0.5", fp=FP1), "nas")
        self.assertIsNone(self.store.name_for(address="10.0.0.5", fp=FP2))      # wrong key: no name
        self.assertEqual(self.store.name_for(address="10.0.0.6", fp=FP2), "box")  # no keys listed: the address names it
        self.assertTrue(self.store.needs_key("10.0.0.5"))
        self.assertFalse(self.store.needs_key("10.0.0.6"))
        m = self.store.mismatch("10.0.0.5", FP2)
        self.assertEqual(m, {"name": "nas", "address": "10.0.0.5", "listed": [FP1], "presented": FP2})
        self.assertIsNone(self.store.mismatch("10.0.0.5", FP1))
        self.assertIsNone(self.store.mismatch("10.0.0.6", FP2))
        self.assertEqual(self.store.first_mismatch(["nas.lan", "10.0.0.5"], FP2)["name"], "nas")
        self.assertIsNone(self.store.first_name(["10.0.0.5"], FP2))

    def test_exec_card_push_and_review_lead_with_the_warning(self):
        from types import SimpleNamespace
        m = self.store.mismatch("10.0.0.5", FP2)
        sp = {"host": "10.0.0.5", "user": "root", "port": 22, "timeout_s": 30, "command": "uptime",
              "machine_mismatch": m}
        text = execmode.push_text(sp)
        self.assertTrue(text.startswith("HOST KEY NOT THE ONE LISTED FOR nas, "), text)
        self.assertNotIn("nas (10.0.0.5)", text)
        what, _ = execmode.describe_html(SimpleNamespace(spec=sp, source="u@agent"))
        self.assertTrue(what.startswith("<div class=kmismatch role=alert>"), what)
        self.assertIn(html.escape(FP1), what)
        self.assertIn(html.escape(FP2), what)
        self.assertNotIn("Name this machine", what)
        self.assertIn("10.0.0.5 is listed as nas with host key " + FP1 + ", but it presented " + FP2,
                      machines.mismatch_text(m))

    def test_ssh_headline_leads_with_the_warning(self):
        m = self.store.mismatch("10.0.0.5", FP2)
        got = sshkey.headline({"kind": "userauth", "user": "deploy"}, {"fp": FP2, "machine_mismatch": m})
        self.assertTrue(got.startswith("Host key does not match the machine list: 10.0.0.5 is listed as nas"), got)
        self.assertIn(FP1, got)
        self.assertIn(FP2, got)

    def test_unverified_claim_is_never_named(self):
        got = sshkey.headline({"kind": "userauth", "user": "deploy"}, {"claimed": "10.0.0.5", "machine": "nas"})
        self.assertNotIn("nas", got)
        self.assertIn("Log in to 10.0.0.5 as deploy (name given by the client, not verified", got)


class Adds(unittest.TestCase):
    """#135 review S2: a proposal that adds an address or key to a machine you named says what and to which, and
    Apply refuses when the list changed since the page was shown."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = machines.MachineDir(os.path.join(d, "machines.json"), lambda ev, **f: None, lambda: 1000.0)
        self.store.load()
        self.store.set("nas", ["10.0.0.5"], [], None, "alice", "dashboard")

    def test_preview_lists_adds(self):
        entries, _ = machines.parse_entries([{"name": "nas", "addresses": ["10.0.0.5", "10.0.0.99"],
                                              "fingerprints": [FP2]}, {"name": "pve", "addresses": ["10.0.0.2"]}])
        prev = machines.MachineDir.preview(entries, self.store.entries())
        self.assertEqual(prev[0]["adds"], ["10.0.0.99", FP2])
        self.assertEqual(prev[1]["adds"], [])

    def test_apply_refuses_a_stale_preview(self):
        entries, _ = machines.parse_entries([{"name": "nas", "addresses": ["10.0.0.99"]}])
        sid = self.store.stage(entries, "homebot")
        digest = machines.MachineDir.preview_digest(entries, self.store.entries())
        self.store.set("nas", ["10.0.0.5", "10.0.0.99"], [], None, "alice", "dashboard")    # changed meanwhile
        self.assertEqual(self.store.apply_staged(sid, "alice", expect=digest), machines.MachineDir.CHANGED)
        self.assertEqual(len(self.store.staged()), 1)                                      # still waiting
        fresh = machines.MachineDir.preview_digest(entries, self.store.entries())
        self.assertNotEqual(self.store.apply_staged(sid, "alice", expect=fresh), machines.MachineDir.CHANGED)
        self.assertEqual(self.store.staged(), [])


class Shown(unittest.TestCase):
    def test_exec_notification_and_audit_carry_the_name(self):
        spec = {"host": "10.0.0.42", "user": "root", "port": 22, "timeout_s": 30, "command": "uptime",
                "machine": "frigate-server-v2"}
        self.assertIn("run on frigate-server-v2 (10.0.0.42) as root", execmode.push_text(spec))
        self.assertEqual(execmode.audit_fields(spec)["machine"], "frigate-server-v2")

    def test_ssh_headline(self):
        ssh = {"kind": "userauth", "user": "deploy"}
        self.assertEqual(sshkey.headline(ssh, {"fp": FP1, "machine": "nas"}),
                         "Log in to nas as deploy (named by its host key in the machine list)")


class Agent(t.Harness):
    """The agent's side: it reads names and proposes; it never writes one."""

    def test_list_and_propose(self):
        self.broker.machines.set("nas", ["10.0.0.5"], [], "storage", "alice", "dashboard")
        code, body = self.api("GET", "/v1/machines")
        self.assertEqual(code, 200)
        got = json.loads(body)
        self.assertEqual([m["name"] for m in got["machines"]], ["nas"])
        code, body = self.api("POST", "/v1/machines/propose", {"machines": [
            {"name": "nas", "addresses": ["10.0.0.99"]}, {"name": "x!", "addresses": ["1.2.3.4"]}],
            "label": "from unifi"})
        self.assertEqual(code, 202, body)
        out = json.loads(body)
        self.assertEqual((out["entries"], len(out["problems"])), (1, 1))
        self.assertIsNone(self.broker.machines.name_for(address="10.0.0.99"))     # staged, not applied
        staged = self.broker.machines.staged()
        self.assertEqual((staged[0]["client"], staged[0]["label"]), ("shared key (legacy)", "from unifi"))
        self.assertEqual(self.events("machines_proposed")[0]["entries"], 1)

    def test_bad_and_too_many_proposals(self):
        self.assertEqual(self.api("POST", "/v1/machines/propose", {"machines": []})[0], 400)
        self.assertEqual(self.api("POST", "/v1/machines/propose", {"machines": "x"})[0], 400)
        one = {"machines": [{"name": "nas", "addresses": ["10.0.0.5"]}]}
        for _ in range(machines.MAX_STAGED):
            self.assertEqual(self.api("POST", "/v1/machines/propose", one)[0], 202)
        self.assertEqual(self.api("POST", "/v1/machines/propose", one)[0], 429)

    def test_needs_the_client_key(self):
        for method, path, body in (("GET", "/v1/machines", None), ("POST", "/v1/machines/propose", {})):
            self.assertEqual(self.api(method, path, body, key="wrong")[0], 401)

    def test_the_requesting_machine_is_named(self):
        self.broker.machines.set("agent-box", ["127.0.0.1"], [], None, "alice", "dashboard")
        self.decision = None
        code, body = self.create_env()
        self.assertEqual(code, 202, body)
        rec = next(r for r in self.records() if r["event"] == "requested")
        self.assertEqual(rec["peer_machine"], "agent-box")
        nonce = self.broker._by_id[json.loads(body)["id"]].nonce
        page = html.unescape(t.req(self.abase + f"/a/{nonce}", headers={"X-authentik-username": "alice"})[1])
        self.assertIn("Connected from <b>agent-box</b> (127.0.0.1)", page)


class _PeerBase(t.Harness):
    """#135 review S3: the requesting machine is named from X-Forwarded-For only when the socket peer is a configured
    trusted proxy, and the card then says the address is the proxy's report."""
    proxies = ["127.0.0.1/32"]

    def tweak(self, cfg):
        if self.proxies:
            cfg["trusted_proxies"] = self.proxies

    def create_from(self, xff):
        self.broker.machines.set("nas", ["10.0.0.42"], [], None, "alice", "dashboard")
        self.decision = None
        code, body = t.req(self.base + "/v1/requests", "POST", {"mode": "env", "names": ["svc"], "argv": ["true"]},
                           {"X-Client-Key": t.KEY, "Content-Type": "application/json", "X-Forwarded-For": xff})
        self.assertEqual(code, 202, body)
        self.broker.flush_notifications(10)
        r = self.broker._by_id[json.loads(body)["id"]]
        page = html.unescape(t.req(self.abase + f"/a/{r.nonce}", headers={"X-authentik-username": "alice"})[1])
        return r, page


class ProxiedPeer(_PeerBase):
    def test_trusted_proxy_forwards_the_address_and_it_is_marked(self):
        r, page = self.create_from("10.0.0.42")
        self.assertEqual((r.peer, r.peer_name, r.proxy_peer), ("10.0.0.42", "nas", "127.0.0.1"))
        self.assertIn("Connected from <b>nas</b> (10.0.0.42)", page)
        self.assertIn("address reported by the proxy at 127.0.0.1 in X-Forwarded-For", page)


class DirectPeer(_PeerBase):
    proxies = None

    def test_the_header_is_ignored_without_a_trusted_proxy(self):
        r, page = self.create_from("10.0.0.42")
        self.assertEqual((r.peer, r.peer_name, r.proxy_peer), ("127.0.0.1", None, None))
        self.assertNotIn("nas", page.split("Claimed source", 1)[1].split("</div>", 1)[0])
        self.assertNotIn("reported by the proxy", page)


class Cli(t.Harness):
    """`asb hosts`: list, and import/set as proposals (run against both CLIs by run_tests_against_rust_cli)."""

    def asb(self, *args, stdin=None):
        env = dict(os.environ, SECRET_BROKER_URL=self.base, SECRET_BROKER_KEY=t.KEY)
        return subprocess.run([sys.executable, "-I", t.CLI, *args], env=env, capture_output=True, text=True,
                              timeout=60, input=stdin)

    def test_list(self):
        p = self.asb("hosts", "list")
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("no machines are named yet", p.stderr)
        self.broker.machines.set("nas", ["10.0.0.5", "nas.lan"], [FP1], "storage", "alice", "dashboard")
        p = self.asb("hosts", "list")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, f"nas\t10.0.0.5,nas.lan,{FP1}\tstorage\n")
        p = self.asb("hosts", "list", "--json")
        self.assertEqual(json.loads(p.stdout)[0]["addresses"], ["10.0.0.5", "nas.lan"])

    def test_set_and_import_only_propose(self):
        p = self.asb("hosts", "set", "frigate-server-v2", "10.0.0.42", FP2, "--note", "NVR")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("staged (1 machine)", p.stderr)
        e = self.broker.machines.staged()[0]["entries"][0]
        self.assertEqual((e["addresses"], e["fingerprints"], e["note"]), (["10.0.0.42"], [FP2], "NVR"))
        self.assertIsNone(self.broker.machines.name_for(address="10.0.0.42"))
        doc = json.dumps({"machines": [{"name": "pve", "addresses": ["10.0.0.2"]}, {"name": "bad!"}]})
        p = self.asb("hosts", "import", "-", "--label", "unifi", stdin=doc)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("skipped: entry 2", p.stderr)
        self.assertEqual(self.broker.machines.staged()[1]["label"], "unifi")

    def test_usage_and_refusals(self):
        for args in (("hosts",), ("hosts", "set", "nas"), ("hosts", "list", "x"), ("hosts", "nope")):
            self.assertEqual(self.asb(*args).returncode, 2, args)
        p = self.asb("hosts", "import", "-", stdin="[]")
        self.assertEqual(p.returncode, 3, p.stderr)


class Page(t.Dashboard):
    def post(self, path, form, csrf="ok"):
        if csrf:
            form = {**form, "csrf": self.broker.csrf_token("alice")}
        r = urllib.request.Request(self.abase + path, data=urllib.parse.urlencode(form).encode(),
                                   headers={"X-authentik-username": "alice"}, method="POST")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, html.unescape(resp.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def page(self, query=""):
        return unshield(self.get("/policies" + query)[1])

    def test_save_list_and_remove(self):
        self.assertEqual(self.post("/policies/machines/save", {"name": "nas", "addresses": "10.0.0.5"},
                                   csrf=None)[0], 403)
        self.assertIsNone(self.broker.machines.entry("nas"))
        code, _ = self.post("/policies/machines/save", {"name": "nas", "addresses": "10.0.0.5, nas.lan",
                                                        "fingerprints": FP1, "note": "storage"})
        self.assertEqual(code, 200)
        e = self.broker.machines.entry("nas")
        self.assertEqual((e["addresses"], e["fingerprints"]), (["10.0.0.5", "nas.lan"], [FP1]))
        page = self.page()
        self.assertIn("id=machines", page)
        self.assertIn("nas.lan", page)
        self.assertEqual(self.events("machine_saved")[0]["channel"], "dashboard")
        self.post("/policies/machines/remove", {"name": "nas"})
        self.assertIsNone(self.broker.machines.entry("nas"))

    def digest(self, sid):
        st = next(x for x in self.broker.machines.staged() if x["id"] == sid)
        return machines.MachineDir.preview_digest(st["entries"], self.broker.machines.entries())

    def test_adds_to_a_named_machine_is_a_warning(self):
        self.broker.machines.set("nas", ["10.0.0.5"], [], None, "alice", "dashboard")
        entries, _ = machines.parse_entries([{"name": "nas", "addresses": ["10.0.0.99"], "fingerprints": [FP2]}])
        sid = self.broker.machines.stage(entries, "homebot", "trust me")
        page = self.page()
        self.assertIn("adds 10.0.0.99 and 1 host key", page)
        self.assertIn("to nas", page)
        self.assertIn("1 entry adds an address or host key to a machine you named", page)
        self.assertIn("(the agent's words)", page)
        self.assertIn(f"name=preview value='{self.digest(sid)}'", unshield(self.get("/policies")[1]))

    def test_name_this_machine_prefills_the_form(self):
        page = self.page("?machine_addr=10.0.0.77&machine_fp=" + urllib.parse.quote(FP1))
        self.assertIn("10.0.0.77", page)
        self.assertIn(FP1, page)
        self.assertNotIn("<script>", self.page("?machine_addr=%3Cscript%3E"))

    def test_import_and_proposals(self):
        doc = json.dumps([{"name": "pve", "addresses": ["10.0.0.2"]}, {"name": "nas", "addresses": ["10.0.0.5"]}])
        code, _ = self.post("/policies/machines/import", {"json": doc})
        self.assertEqual(code, 200)
        self.assertEqual(self.broker.machines.count(), 2)
        entries, _ = machines.parse_entries([{"name": "printer", "addresses": ["10.0.0.9"]}])
        sid = self.broker.machines.stage(entries, "homebot", "from unifi")
        page = self.page()
        self.assertIn("printer", page)
        self.assertIn("homebot", page)
        many, _ = machines.parse_entries([{"name": f"box{i}", "addresses": [f"10.1.0.{i}"]} for i in range(80)]
                                         + [{"name": "evil", "addresses": ["10.0.0.5"], "note": "trust me"}])
        sid2 = self.broker.machines.stage(many, "homebot")
        page = self.page()
        self.assertIn("box79", page)                    # every entry is shown, not the first 50
        self.assertIn("takes 10.0.0.5 from nas", page)
        self.assertIn("note: trust me", page)
        self.assertIn("1 entry moves an address", page)
        self.post("/policies/machines/discard", {"id": sid2})
        code, page = self.post("/policies/machines/apply", {"id": sid})                 # no reviewed preview
        self.assertIn("Nothing was applied", page)
        self.assertIsNone(self.broker.machines.name_for(address="10.0.0.9"))
        self.post("/policies/machines/apply", {"id": sid, "preview": self.digest(sid)})
        self.assertEqual(self.broker.machines.name_for(address="10.0.0.9"), "printer")
        sid = self.broker.machines.stage(entries, "homebot")
        self.post("/policies/machines/discard", {"id": sid})
        self.assertEqual(self.broker.machines.staged(), [])


class App(ApproverBase):
    def test_list_set_add_import_remove(self):
        code, _, got = self.app("GET", P + "/machines")
        self.assertEqual((code, got["machines"]), (200, []))
        code, _, got = self.app("POST", P + "/machines", {"name": "nas", "addresses": ["10.0.0.5"], "note": "x"})
        self.assertEqual(code, 200, got)
        self.assertEqual(got["machine"]["addresses"], ["10.0.0.5"])
        code, _, got = self.app("POST", P + "/machines", {"name": "nas", "addresses": ["nas.lan"], "add": True})
        self.assertEqual(got["machine"]["addresses"], ["10.0.0.5", "nas.lan"])
        self.assertEqual(self.app("POST", P + "/machines", {"name": "nas", "addresses": ["u@x"]})[0], 400)
        self.assertEqual(self.app("POST", P + "/machines", {"name": "nas", "bogus": 1})[0], 400)
        code, _, got = self.app("POST", P + "/machines/import",
                                {"machines": [{"name": "pve", "addresses": ["10.0.0.2"]}] * 40})
        self.assertEqual((code, got["added"], got["unchanged"]), (200, 1, 39))
        code, _, got = self.app("POST", P + "/machines/remove", {"name": "pve"})
        self.assertEqual((code, got["removed"]), (200, True))
        self.assertEqual([e["channel"] for e in self.events("machine_saved")], ["app", "app"])
        self.assertEqual(self.events("machines_imported")[0]["user"], "alice")

    def test_needs_the_bearer_token(self):
        self.assertEqual(self.app("GET", P + "/machines", token=None)[0], 401)
        self.assertEqual(self.app("POST", P + "/machines", {"name": "nas", "addresses": ["10.0.0.5"]},
                                  token=None, headers={"X-Client-Key": t.KEY})[0], 401)
        self.assertIsNone(self.broker.machines.entry("nas"))


if __name__ == "__main__":
    unittest.main()
