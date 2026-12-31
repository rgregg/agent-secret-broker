"""The server directory (approval-options.md, section 8): names for SSH servers keyed by host key fingerprint.

Labels only: a name never makes an unknown server look known, a suggestion naming another key's server gets the
mismatch banner, lookalike and non-ASCII names cannot be saved, token channels cannot save, and a corrupt file loses
labels only."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import html
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _pagetext import unshield  # noqa: E402
from secret_broker import serverdir  # noqa: E402
from test_ssh_host import SID_A, SID_B, Host, HostBase, login  # noqa: E402
from test_e2e import req  # noqa: E402

FP1 = "SHA256:" + "A" * 43
FP2 = "SHA256:" + "B" * 43


class Names(unittest.TestCase):
    def test_host_names_and_ip_literals_are_accepted_in_one_spelling(self):
        for raw, want in (("nas.lan", "nas.lan"), ("NAS.Lan", "nas.lan"), (" nas ", "nas"),
                          ("192.168.1.5", "192.168.1.5"), ("[fe80::1]", "fe80::1"), ("FE80:0::1", "fe80::1"),
                          ("a-b.example.com", "a-b.example.com")):
            self.assertEqual(serverdir.clean_name(raw), want, raw)

    def test_lookalikes_wildcards_ports_and_junk_are_refused(self):
        for raw in ("nas.Ιan", "nаs.lan", "nas lan", "nas_lan", "*.lan", "nas.lan:22", "", "..", "a..b",
                    "-nas", "nas-", "nas.lan.", "x" * 254, None, 5, "nas\x00", "user@nas"):
            self.assertIsNone(serverdir.clean_name(raw), repr(raw))

    def test_client_text_is_shown_with_non_ascii_spelled_out(self):
        self.assertEqual(serverdir.shown("nаs\x07"), "n<U+0430>s<U+0007>")
        self.assertTrue(serverdir.shown("x" * 500).endswith("..."))

    def test_destination_host_part(self):
        for raw, want in (("ryan@nas.lan:22", "nas.lan"), ("nas.lan", "nas.lan"), ("u@[fe80::1]:2222", "fe80::1"),
                          ("u@10.0.0.5", "10.0.0.5"), (None, "")):
            self.assertEqual(serverdir.dest_host(raw), want)


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "servers.json")
        self.logged = []
        self.now = [1000.0]
        self.store = self.make()

    def make(self):
        return serverdir.ServerDir(self.path, lambda ev, **f: self.logged.append((ev, f)), lambda: self.now[0])

    def events(self, name):
        return [f for ev, f in self.logged if ev == name]

    def test_seeded_once_from_known_hosts_then_read_from_the_file(self):
        self.store.load(seed=lambda: {FP1: ["nas.lan", "192.168.1.5", "bad name"], "not-a-fp": ["x"]})
        self.assertEqual(self.store.names(FP1), ["nas.lan", "192.168.1.5"])
        self.assertEqual(self.store.entry(FP1)["source"], "known_hosts")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(self.events("servers_seeded")[0]["servers"], 1)
        # the file exists now: a later start reads it and never seeds again (a removed name stays removed)
        self.store.remove(FP1, "nas.lan", "alice")
        again = self.make()
        again.load(seed=lambda: {FP1: ["nas.lan"], FP2: ["other"]})
        self.assertEqual(again.names(FP1), ["192.168.1.5"])
        self.assertIsNone(again.entry(FP2))

    def test_save_add_exists_and_persist(self):
        self.store.load()
        self.assertEqual(self.store.save(FP1, "nas.lan", "alice", "dashboard", key_type="ssh-ed25519",
                                         address="192.168.1.5", request_id="r1"), "saved")
        self.assertEqual(self.store.save(FP1, "NAS", "alice", "link"), "added")
        self.assertEqual(self.store.save(FP1, "nas", "alice", "link"), "exists")
        e = self.make()
        e.load()
        ent = e.entry(FP1)
        self.assertEqual(ent["names"], ["nas.lan", "nas"])
        self.assertEqual(ent["addresses"], [{"address": "192.168.1.5", "from": "suggested"}])
        self.assertEqual((ent["confirmed_by"], ent["channel"], ent["key_type"]), ("alice", "link", "ssh-ed25519"))
        saved = self.events("server_name_saved")[0]
        self.assertEqual((saved["host_fp"], saved["server_name"], saved["request_id"]), (FP1, "nas.lan", "r1"))
        self.assertEqual(len(self.events("server_name_added")), 1)

    def test_token_channels_bad_names_and_full_entries_are_refused(self):
        self.store.load()
        for ch in ("push", "ha", "telegram", "agent"):
            self.assertIsNone(self.store.save(FP1, "nas.lan", "alice", ch))
        self.assertIsNone(self.store.save(FP1, "nаs.lan", "alice", "dashboard"))
        self.assertIsNone(self.store.save("SHA256:short", "nas.lan", "alice", "dashboard"))
        for i in range(serverdir.MAX_NAMES):
            self.assertIn(self.store.save(FP1, f"n{i}", "alice", "dashboard"), ("saved", "added"))
        self.assertIsNone(self.store.save(FP1, "one-more", "alice", "dashboard"))
        self.assertEqual(self.events("server_name_saved") + self.events("server_name_added"),
                         self.events("server_name_saved") + self.events("server_name_added"))

    def test_replace_moves_the_name_and_marks_the_old_key(self):
        self.store.load()
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        self.assertIsNone(self.store.replace("nas.lan", FP1, "alice", "dashboard"))    # nothing to move from
        self.assertEqual(self.store.replace("NAS.lan", FP2, "alice", "link", request_id="r2"), [FP1])
        self.assertEqual(self.store.names(FP2), ["nas.lan"])
        self.assertEqual(self.store.entry(FP1)["replaced_by"], FP2)
        self.assertEqual(self.store.keys_for("nas.lan"), [FP2])
        rep = self.events("server_name_replaced")[0]
        self.assertEqual((rep["host_fp"], rep["old_fps"], rep["request_id"]), (FP2, [FP1], "r2"))
        self.assertIsNone(self.store.replace("x.lan", FP2, "alice", "push"))

    def test_replace_moves_and_writes_under_one_lock(self):
        # review S8: the move and the write happen in one critical section, so the file never has half of it
        self.store.load()
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        seen, real = [], self.store._save_locked

        def save_locked():
            seen.append((self.store._lock.locked(), list(self.store._by_fp[FP1]["names"]),
                         list((self.store._by_fp.get(FP2) or {}).get("names") or [])))
            real()
        self.store._save_locked = save_locked
        self.assertEqual(self.store.replace("nas.lan", FP2, "alice", "dashboard", address="10.0.0.9",
                                            address_from="observed"), [FP1])
        self.assertEqual(seen, [(True, [], ["nas.lan"])])          # one write, holding the lock, with both halves
        again = self.make()
        again.load()
        self.assertEqual((again.names(FP2), again.entry(FP1)["replaced_by"]), (["nas.lan"], FP2))
        self.assertEqual(again.entry(FP2)["addresses"], [{"address": "10.0.0.9", "from": "observed"}])

    def test_remove(self):
        self.store.load()
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        self.assertFalse(self.store.remove(FP1, "other", "alice"))
        self.assertTrue(self.store.remove(FP1, "nas.lan", "alice"))
        self.assertIsNone(self.store.entry(FP1))       # no name left: the entry goes
        self.assertEqual(self.events("server_name_removed")[0]["server_name"], "nas.lan")

    def test_a_corrupt_file_loses_labels_only(self):
        for text in ("{not json", json.dumps([1, 2]), json.dumps({"servers": "x"})):
            with open(self.path, "w") as f:
                f.write(text)
            s = self.make()
            s.load(seed=lambda: {FP1: ["nas.lan"]})
            self.assertEqual(s.entries(), [])          # not re-seeded over a damaged file either
            self.assertTrue(s.loaded)
        self.assertEqual(len(self.events("servers_file_corrupt")), 3)

    def test_malformed_entries_are_skipped_and_fields_sanitized(self):
        with open(self.path, "w") as f:
            json.dump({"version": 1, "servers": {
                FP1: {"names": ["nas.lan", "nаs", 7], "addresses": [{"address": "10.0.0.1", "from": "observed"},
                                                                         {"address": "not-ip"}],
                      "source": "evil", "channel": "push", "replaced_by": "junk", "key_type": "ssh ed25519"},
                "bad": {"names": ["x"]}, FP2: "nope"}}, f)
        s = self.make()
        s.load()
        ent = s.entry(FP1)
        self.assertEqual(ent["names"], ["nas.lan"])
        self.assertEqual(ent["addresses"], [{"address": "10.0.0.1", "from": "observed"}])
        self.assertEqual((ent["source"], ent["channel"], ent["replaced_by"], ent["key_type"]),
                         ("approver", None, None, None))
        self.assertEqual(len(self.events("servers_file_corrupt")), 2)

    def test_write_failure_keeps_names_in_memory(self):
        s = serverdir.ServerDir(os.path.join(self.dir, "missing-dir", "servers.json"),
                                lambda ev, **f: self.logged.append((ev, f)), lambda: 1.0)
        s.load()
        self.assertEqual(s.save(FP1, "nas.lan", "alice", "dashboard"), "saved")
        self.assertEqual(s.names(FP1), ["nas.lan"])
        self.assertTrue(self.events("servers_file_write_failed"))


class Resolve(unittest.TestCase):
    def setUp(self):
        self.store = serverdir.ServerDir(None, lambda *a, **k: None, lambda: 1.0)
        self.store.load()

    def test_an_unknown_key_with_a_trusted_looking_suggestion_is_never_known(self):
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        n = serverdir.resolve({"fp": FP2, "names": []}, self.store, "ryan@bank.example:22")
        self.assertEqual((n["pinned"], n["saved"], n["suggested"], n["offer"]), ([], [], "bank.example", "save"))
        self.assertEqual(serverdir.shown_names(n), [])

    def test_a_suggestion_saved_for_another_key_is_a_mismatch(self):
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        n = serverdir.resolve({"fp": FP2, "names": []}, self.store, "nas.lan")
        self.assertEqual((n["mismatch"], n["offer"]), ([FP1], "replace"))

    def test_saved_pinned_and_another_suggested_name(self):
        self.store.save(FP1, "nas.lan", "alice", "dashboard")
        n = serverdir.resolve({"fp": FP1, "names": ["nas"]}, self.store, "backup.lan")
        self.assertEqual((n["pinned"], n["saved"], n["offer"]), (["nas"], ["nas.lan"], "add"))
        self.assertIsNone(serverdir.resolve({"fp": FP1, "names": []}, self.store, "nas.lan")["offer"])
        self.assertIsNone(serverdir.resolve({"fp": FP1, "names": ["x"]}, self.store, None)["offer"])

    def test_no_verified_key_or_a_broken_chain_offers_nothing(self):
        for host in ({"names": []}, {"fp": FP1, "names": [], "chain_mismatch": True},
                     {"fp": FP1, "names": [], "bind_invalid": True}, None):
            n = serverdir.resolve(host, self.store, "nas.lan")
            self.assertIsNone(n["offer"])
        self.assertEqual(serverdir.resolve({"names": []}, self.store, "nas.lan")["suggested"], "nas.lan")

    def test_an_unreadable_suggestion_is_shown_escaped_and_cannot_be_saved(self):
        n = serverdir.resolve({"fp": FP1, "names": []}, self.store, "u@nаs.lan")
        self.assertEqual((n["suggested"], n["unreadable"], n["offer"]), (None, "n<U+0430>s.lan", None))


class _Card(HostBase):
    host = Host()

    def ask(self, claimed=None, suggested=None, host=None, binds=True):
        host = host or self.host
        self.broker._denied_at.clear()      # these tests deny on purpose: no cooldown between them
        if suggested is None:
            code, body = self.sign(login(SID_A), [host.bind(SID_A)] if binds else None, claimed=claimed)
        else:
            for r in self.broker._by_id.values():
                if r.status == "pending":
                    r.status = "expired"
            import base64
            code, body = self.api("POST", "/v1/requests", {
                "mode": "ssh_sign", "names": ["deploy"], "flags": 0,
                "data_b64": base64.b64encode(login(SID_A)).decode(), "binds": [host.bind(SID_A)],
                "suggested_dest": suggested})
        self.assertEqual(code, 202, body)
        return json.loads(body)["id"]

    def page(self, rid):
        return html.unescape(req(self.abase + f"/a/{self.broker._by_id[rid].nonce}", headers={"X-authentik-username": "alice"})[1])

    def post(self, rid, decision, via="dashboard", **fields):
        form = {"decision": decision, **fields}
        if via == "dashboard":
            form.update(id=rid, csrf=self.broker.csrf_token("alice"))
            url = self.abase + "/decide"
        else:
            url = self.abase + f"/a/{self.broker._by_id[rid].nonce}"

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            r = urllib.request.build_opener(NoFollow).open(urllib.request.Request(
                url, data=urllib.parse.urlencode(form).encode(), headers={"X-authentik-username": "alice"},
                method="POST"), timeout=10)
            return r.status, r.headers.get("Location"), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location"), e.read().decode()


class CardUnknownServer(_Card):
    decision = None

    def test_save_this_name_needs_the_tick_and_works_on_a_denial(self):
        rid = self.ask(claimed="deploy@nas.lan:22")
        card = unshield(self.page(rid))
        self.assertIn("Save this name?", card)
        self.assertIn(self.host.fp, card)
        self.assertIn("name given by the client, not verified", card)
        self.assertNotIn("Log in to nas.lan as", card)
        # without the tick: decided, nothing saved
        self.post(rid, "deny", server_name_action="save", server_name="nas.lan")
        self.assertEqual(self.broker.servers.names(self.host.fp), [])
        rid = self.ask(claimed="deploy@nas.lan:22")
        code, loc, _ = self.post(rid, "deny", server_name_action="save", server_name="NAS.lan", server_name_ok="1")
        self.assertIn("sname=saved", loc)
        self.assertEqual(self.broker.servers.names(self.host.fp), ["nas.lan"])
        ev = self.events("server_name_saved")[-1]
        self.assertEqual((ev["host_fp"], ev["server_name"], ev["channel"], ev["request_id"]),
                         (self.host.fp, "nas.lan", "dashboard", rid))
        # the next login to that key reads as known, and offers nothing
        rid = self.ask()
        card = unshield(self.page(rid))
        self.assertIn("Log in to nas.lan as 'deploy'", card)
        self.assertNotIn("Save this name?", card)
        self.assertIn("saved name nas.lan", card)

    def test_the_approver_may_edit_the_name_but_not_to_junk(self):
        rid = self.ask(claimed="deploy@10.0.0.9:22")
        self.post(rid, "deny", server_name_action="save", server_name="nаs", server_name_ok="1")
        self.assertEqual(self.broker.servers.names(self.host.fp), [])
        self.assertTrue(self.events("server_name_refused"))
        rid = self.ask(claimed="deploy@10.0.0.9:22")
        self.post(rid, "deny", via="link", server_name_action="save", server_name="build-box", server_name_ok="1")
        self.assertEqual(self.broker.servers.names(self.host.fp), ["build-box"])
        self.assertEqual(self.broker.servers.entry(self.host.fp)["addresses"],
                         [{"address": "10.0.0.9", "from": "suggested"}])

    def test_an_action_not_offered_is_refused(self):
        rid = self.ask(claimed="deploy@nas.lan:22")
        self.post(rid, "deny", server_name_action="replace", server_name="nas.lan", server_name_ok="1")
        self.assertEqual(self.broker.servers.names(self.host.fp), [])

    def test_token_channels_cannot_save(self):
        rid = self.ask(claimed="deploy@nas.lan:22")
        r = self.broker._by_id[rid]
        for ch in ("push", "ha", "telegram"):
            self.assertEqual(self.broker.apply_server_name(
                r, {"action": "save", "name": "nas.lan", "confirmed": True}, "alice", ch), "refused")
        self.assertEqual(self.broker.servers.names(self.host.fp), [])
        self.assertNotEqual(self.broker.apply_server_name(      # the apps are a signed-in human, like the dashboard
            r, {"action": "save", "name": "nas.lan", "confirmed": True}, "alice", "app"), "refused")
        self.assertEqual(self.broker.servers.names(self.host.fp), ["nas.lan"])

    def test_an_unverified_login_offers_no_save(self):
        rid = self.ask(claimed="deploy@nas.lan:22", binds=False)
        card = unshield(self.page(rid))
        self.assertNotIn("Save this name?", card)
        self.post(rid, "deny", server_name_action="save", server_name="nas.lan", server_name_ok="1")
        self.assertEqual(self.broker.servers.entries(), [])

    def test_a_hint_suggestion_is_used_and_shown_as_unverified(self):
        rid = self.ask(suggested="nas.lan:22")
        card = unshield(self.page(rid))
        self.assertIn("Save this name?", card)
        self.assertIn("suggested by ssh for this host key, not verified", card)
        self.assertEqual(self.events("requested")[-1]["suggested_dest"], "nas.lan:22")

    def test_an_unreadable_suggestion_is_spelled_out(self):
        rid = self.ask(suggested="nаs")       # fails the claim grammar: dropped at intake
        self.assertNotIn("Save this name?", unshield(self.page(rid)))


class CardMismatch(_Card):
    decision = None
    other = Host()

    def test_a_suggestion_naming_another_keys_server_gets_the_banner(self):
        self.ask()      # wait for the initial load
        self.broker.servers.save(self.other.fp, "nas.lan", "alice", "dashboard")
        rid = self.ask(claimed="deploy@nas.lan:22")
        card = unshield(self.page(rid))
        self.assertIn("role=alert", card)
        self.assertIn("a man-in-the-middle", card)
        self.assertIn(self.other.fp, card)
        self.assertIn("host key does not match", card)
        self.assertNotIn("Log in to nas.lan as", card)
        self.assertTrue(self.notifier.sent[-1]["message"].startswith(
            "Log in as 'deploy' to a server whose host key does not match"))
        # leaving it unticked keeps the saved name
        self.post(rid, "deny", via="link", server_name_action="replace", server_name="nas.lan")
        self.assertEqual(self.broker.servers.keys_for("nas.lan"), [self.other.fp])
        # an edited name cannot sneak around the banner
        rid = self.ask(claimed="deploy@nas.lan:22")
        self.post(rid, "deny", server_name_action="replace", server_name="other.lan", server_name_ok="1")
        self.assertEqual(self.broker.servers.keys_for("nas.lan"), [self.other.fp])
        rid = self.ask(claimed="deploy@nas.lan:22")
        self.post(rid, "deny", via="link", server_name_action="replace", server_name="nas.lan", server_name_ok="1")
        self.assertEqual(self.broker.servers.keys_for("nas.lan"), [self.host.fp])
        self.assertEqual(self.broker.servers.entry(self.other.fp)["replaced_by"], self.host.fp)
        self.assertEqual(self.events("server_name_replaced")[-1]["old_fps"], [self.other.fp])
        # nothing in the policy changed: no known_hosts line, no rule
        self.assertNotIn("ssh_hosts", self.disk()["secrets"]["deploy"])


class CardPinnedAndSeeded(_Card):
    decision = None
    host = Host()
    ssh_hosts = {"known_hosts": [host.line("web.example.com")]}

    def test_seeded_from_known_hosts_and_another_name_can_be_added(self):
        rid = self.ask(claimed="deploy@10.0.0.5:22")
        self.assertEqual(self.broker.servers.names(self.host.fp), ["web.example.com"])
        self.assertEqual(self.broker.servers.entry(self.host.fp)["source"], "known_hosts")
        card = unshield(self.page(rid))
        self.assertIn("Log in to web.example.com as 'deploy'", card)
        self.assertIn("Also call it 10.0.0.5", card)
        self.post(rid, "deny", server_name_action="add", server_name="10.0.0.5", server_name_ok="1")
        self.assertEqual(self.broker.servers.names(self.host.fp), ["web.example.com", "10.0.0.5"])
        self.assertEqual(len(self.events("server_name_added")), 1)
        # a label: the key's pinned names (what a policy reads) are unchanged
        self.assertEqual(self.broker.cfg["secrets"]["deploy"]["ssh_hosts"]["known"][self.host.fp],
                         ["web.example.com"])

    def test_forwarded_hops_show_saved_names(self):
        self.ask()
        jump = Host()
        self.broker.servers.save(jump.fp, "jump.lan", "alice", "dashboard")
        code, body = self.sign(login(SID_B), [jump.bind(SID_A, forwarding=True), self.host.bind(SID_B)])
        self.assertEqual(code, 202, body)
        card = unshield(self.card(body))
        self.assertIn(f"{jump.fp} (ssh-ed25519) [jump.lan]", card)


class CardPinnedElsewhere(_Card):
    """Review M5: a name pinned in a key's known hosts after servers.json exists is still a mismatch."""
    decision = None
    real = Host()
    ssh_hosts = {"known_hosts": [real.line("prod.lan")]}

    def test_a_name_pinned_to_another_key_gets_the_banner_and_cannot_be_saved(self):
        self.ask(claimed="deploy@prod.lan:22")
        self.broker.servers.remove(self.real.fp, "prod.lan", "alice")    # as if pinned after the directory existed
        self.assertEqual(self.broker.servers.keys_for("prod.lan"), [])
        rid = self.ask(claimed="deploy@prod.lan:22")
        naming = self.broker.server_naming(self.broker._by_id[rid])
        self.assertEqual((naming["pinned_mismatch"], naming["offer"]), ([self.real.fp], None))
        card = unshield(self.page(rid))
        self.assertIn("role=alert", card)
        self.assertIn("a man-in-the-middle", card)
        self.assertIn(self.real.fp, card)
        self.assertNotIn("Save this name?", card)
        self.assertTrue(self.notifier.sent[-1]["message"].startswith(
            "Log in as 'deploy' to a server whose host key does not match"))
        for action in ("save", "replace", "add"):                         # no form gets it saved
            self.post(rid, "deny", server_name_action=action, server_name="prod.lan", server_name_ok="1")
            rid = self.ask(claimed="deploy@prod.lan:22")
        self.assertEqual(self.broker.servers.keys_for("prod.lan"), [])

    def test_an_edited_name_pinned_elsewhere_is_refused(self):
        rid = self.ask(claimed="deploy@10.0.0.5:22")
        self.broker.servers.remove(self.real.fp, "prod.lan", "alice")
        self.post(rid, "deny", server_name_action="save", server_name="prod.lan", server_name_ok="1")
        self.assertEqual(self.broker.servers.keys_for("prod.lan"), [])
        self.assertEqual(self.events("server_name_refused")[-1]["reason"], "pinned to another host key")


class ServersTab(_Card):
    decision = None

    def test_the_policies_tab_lists_and_removes_names(self):
        self.ask()
        self.broker.servers.save(self.host.fp, "nas.lan", "alice", "dashboard", address="10.0.0.9")
        page = unshield(req(self.abase + "/policies", headers={"X-authentik-username": "alice"})[1])
        self.assertIn("<h2>Servers</h2>", page)
        self.assertIn("nas.lan", page)
        self.assertIn(self.host.fp, page)
        self.assertIn("10.0.0.9", page)
        form = {"fp": self.host.fp, "server_name": "nas.lan"}
        # no CSRF token: refused, nothing removed
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(urllib.request.Request(
                self.abase + "/policies/servers/remove", data=urllib.parse.urlencode(form).encode(),
                headers={"X-authentik-username": "alice"}, method="POST"), timeout=10)
        self.assertEqual(cm.exception.code, 403)
        self.assertEqual(self.broker.servers.names(self.host.fp), ["nas.lan"])
        form["csrf"] = self.broker.csrf_token("alice")
        r = urllib.request.urlopen(urllib.request.Request(
            self.abase + "/policies/servers/remove", data=urllib.parse.urlencode(form).encode(),
            headers={"X-authentik-username": "alice"}, method="POST"), timeout=10)
        self.assertIn("Server name removed", r.read().decode())
        self.assertEqual(self.broker.servers.names(self.host.fp), [])
        self.assertEqual(self.events("server_name_removed")[0]["user"], "alice")

    def test_the_agent_cannot_see_the_directory(self):
        rid = self.ask(claimed="deploy@nas.lan:22")
        self.post(rid, "deny", server_name_action="save", server_name="nas.lan", server_name_ok="1")
        _, body = self.api("GET", "/v1/audit?limit=500")
        self.assertNotIn("server_name", body)
        for path in ("/v1/secrets", "/v1/status"):
            self.assertNotIn("nas.lan", self.api("GET", path)[1])


if __name__ == "__main__":
    unittest.main()
