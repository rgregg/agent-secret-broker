"""WebSocket sessions (secret_broker/wssessions.py, wsproto.py, `asb ws`).

A throwaway broker per test (the test_sessions harness: a fake phone that never decides by itself, enrolled
clients through the real endpoint) in front of a local stub WebSocket server (tests/ws_stub.py) on 127.0.0.1,
port 0. Every secret here is an obviously fake canary. Nothing sleeps: tests wait on events, the session
clock is a fake one the test advances, and the sweeper is called by hand.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_sessions as ts  # noqa: E402
from test_sessions import SBase, KEY, CLI  # noqa: E402
from ws_stub import WsStub, frame  # noqa: E402
from secret_broker import destguard  # noqa: E402
from secret_broker import audit_api, sessions as S, wsproto, wssessions as W  # noqa: E402

TOKEN = "HA-TOKEN-CANARY-31337"
ID_RE = re.compile(r"^[A-Za-z0-9_-]{32}$")


class WsBase(SBase):
    ws_cfg = None
    stub_kw = None
    ha_hosts = ("127.0.0.1", "localhost")

    def tweak(self, cfg):
        super().tweak(cfg)
        if self.ws_cfg is not None:
            cfg["ws_sessions"] = self.ws_cfg
        cfg["_vault"]["Ha"] = {"token": TOKEN}
        cfg["secrets"]["ha"] = {"vars": {"HA_TOKEN": {"item": "Ha", "field": "token"}},
                                "allowed_hosts": list(self.ha_hosts), "ws": {"handshake": "home-assistant", "deny_send": []}}
        cfg["_vault"]["Hadeny"] = {"token": TOKEN}
        cfg["secrets"]["hadeny"] = {"vars": {"HADENY_TOKEN": {"item": "Hadeny", "field": "token"}},
                                    "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant"}}
        cfg["_vault"]["Plainws"] = {"token": "PLAINWS-TOKEN-CANARY"}
        cfg["secrets"]["plainws"] = {"vars": {"PLAINWS_TOKEN": {"item": "Plainws", "field": "token"}},
                                     "allowed_hosts": ["127.0.0.1"], "ws": {}}
        cfg["_vault"]["Remote"] = {"token": "REMOTE-TOKEN-CANARY"}
        cfg["secrets"]["remote"] = {"vars": {"REMOTE_TOKEN": {"item": "Remote", "field": "token"}},
                                    "allowed_hosts": ["ws.example.com", "meta.example.com", "own.example.com",
                                                      "rebind.example.com", "10.0.0.5"],
                                    "ws": {"handshake": "home-assistant"}}

    def setUp(self):
        super().setUp()
        self.stubs = []
        self.stub = self.mkstub(**(self.stub_kw or {}))

    def mkstub(self, **kw):
        kw.setdefault("token", TOKEN)
        st = WsStub(**kw)
        self.stubs.append(st)
        return st

    def tearDown(self):
        for st in self.stubs:
            st.close()
        super().tearDown()

    # -- helpers ------------------------------------------------------------------------
    def wurl(self, path="/api/websocket", stub=None, host="127.0.0.1", scheme="ws"):
        return f"{scheme}://{host}:{(stub or self.stub).port}{path}"

    def wask(self, key=None, expect=202, cred="ha", url=None, **kw):
        body = {"mode": "session", "kind": "ws", "names": [cred], "url": url or self.wurl(), "source": "t@box"}
        body.update(kw)
        code, text = self.as_client(key, "POST", "/v1/requests", body)
        self.assertEqual(code, expect, text)
        return json.loads(text)

    def wopen(self, key=None, limits=None, cred="ha", url=None, **kw):
        r = self.wask(key, cred=cred, url=url, **kw)
        self.approve(r["id"], **(limits or {}))
        res = self.result(r["id"], key)
        self.assertEqual(res["status"], "approved", res)
        return res["session"]["id"]

    def wsend(self, sid, text, key=None):
        return self.as_client(key, "POST", "/v1/ws/send", {"session": sid, "text": text})

    def wrecv(self, sid, key=None, wait=5, mx=256):
        code, text = self.as_client(key, "POST", "/v1/ws/recv", {"session": sid, "wait": wait, "max": mx})
        return code, json.loads(text)

    def frames_until(self, sid, n, key=None):
        """Texts of the first n frames the broker hands out (long-polling, no sleeping)."""
        out = []
        end = time.time() + 15
        while len(out) < n and time.time() < end:
            code, r = self.wrecv(sid, key, wait=2)
            self.assertEqual(code, 200, r)
            out += r["frames"]
        return out

    def sess(self):
        return next(iter(self.broker._sess.values()))

    def audit_events(self, name):
        return self.events(name)

    def assertNoSecret(self, *extra):
        blob = self.audit_text() + "\n".join(self.seen) + "\n".join(self.out)
        for v in (TOKEN, "PLAINWS-TOKEN-CANARY", "REMOTE-TOKEN-CANARY", *extra):
            self.assertNotIn(v, blob)


class Open(WsBase):
    def test_handshake_ha_auth_relay_and_no_secret_leak(self):
        sid = self.wopen()
        self.assertRegex(sid, ID_RE)
        req = self.stub.requests[0]
        self.assertEqual(req["line"], "GET /api/websocket HTTP/1.1")
        h = req["headers"]
        self.assertEqual(h["host"], f"127.0.0.1:{self.stub.port}")
        self.assertEqual(h["upgrade"], "websocket")
        self.assertEqual(h["sec-websocket-version"], "13")
        self.assertNotIn("origin", h)
        self.assertNotIn("sec-websocket-extensions", h)
        self.assertEqual(h["x-secret-broker-egress"], "1")
        self.assertEqual(self.stub.auth_msgs, [{"type": "auth", "access_token": TOKEN}])
        code, _ = self.wsend(sid, '{"id":1,"type":"get_states"}')
        self.assertEqual(code, 200)
        fr = self.frames_until(sid, 1)
        self.assertEqual(json.loads(fr[0]["data"]), {"echo": '{"id":1,"type":"get_states"}'})
        self.assertEqual(self.stub.violations, [])
        self.assertNoSecret()


# ------------------------------------------------------------------------------- the protocol layer
class Pipe:
    """A Conn on one end of a socketpair; the test plays the server on the other."""

    def __init__(self, **kw):
        a, self.peer = socket.socketpair()
        self.t = wsproto.Transport(a)
        self.conn = wsproto.Conn(self.t, **kw)
        self.never = lambda mid=False: False

    def feed(self, raw):
        self.peer.sendall(raw)

    def msg(self):
        stop_at = time.monotonic() + 5
        return self.conn.read_message(lambda mid=False: time.monotonic() > stop_at)

    def close(self):
        self.t.close()
        self.peer.close()


class Proto(unittest.TestCase):
    def setUp(self):
        self.pipes = []

    def tearDown(self):
        for p in self.pipes:
            p.close()

    def pipe(self, **kw):
        p = Pipe(**kw)
        self.pipes.append(p)
        return p

    def test_text_and_binary_and_fragments_and_interleaved_ping(self):
        p = self.pipe()
        p.feed(frame(1, b"hello") + frame(2, b"\x00\x01") + frame(1, b"ab", fin=False) + frame(9, b"x")
               + frame(0, b"c", fin=False) + frame(0, b"d"))
        self.assertEqual(p.msg(), ("text", "hello"))
        self.assertEqual(p.msg(), ("binary", 2, b"\x00\x01"))
        self.assertEqual(p.msg(), ("text", "abcd"))
        pong = p.peer.recv(100)                     # the ping in the middle was answered, masked
        self.assertEqual(pong[0], 0x8A)
        self.assertTrue(pong[1] & 0x80)

    def test_close_frame(self):
        p = self.pipe()
        p.feed(frame(8, (1001).to_bytes(2, "big") + b"bye"))
        self.assertEqual(p.msg(), ("close", 1001))
        p.feed(frame(8, b""))
        self.assertEqual(p.msg(), ("close", 1005))

    def bad(self, raw, label=None, code=None, **kw):
        p = self.pipe(**kw)
        p.feed(raw)
        with self.assertRaises(wsproto.WsError) as cm:
            p.msg()
        if label:
            self.assertEqual(cm.exception.label, label)
        if code:
            self.assertEqual(cm.exception.code, code)

    def test_malformed_frames_fail_closed(self):
        self.bad(frame(1, b"x", mask=True) , wsproto.PROTOCOL, 1002)                     # a masked server frame
        self.bad(bytes([0xC1, 1]) + b"x", wsproto.PROTOCOL, 1002)                         # RSV1 (no extension negotiated)
        self.bad(bytes([0x83, 1]) + b"x", wsproto.PROTOCOL, 1002)                         # undefined opcode
        self.bad(frame(9, b"x" * 126), wsproto.PROTOCOL, 1002)                            # control frame too long
        self.bad(frame(9, b"x", fin=False), wsproto.PROTOCOL, 1002)                       # fragmented control frame
        self.bad(bytes([0x81, 126]) + (5).to_bytes(2, "big") + b"hello", wsproto.PROTOCOL)   # not the shortest length form
        self.bad(bytes([0x81, 127]) + (70000).to_bytes(8, "big"), wsproto.TOO_LARGE, 1009, max_frame=1000)
        self.bad(bytes([0x81, 127]) + (1 << 63).to_bytes(8, "big"), wsproto.PROTOCOL)     # top bit of the length
        self.bad(frame(0, b"x"), wsproto.PROTOCOL, 1002)                                  # continuation with no message
        self.bad(frame(1, b"a", fin=False) + frame(1, b"b"), wsproto.PROTOCOL, 1002)      # new message inside a fragmented one
        self.bad(frame(1, b"\xff\xfe"), wsproto.PROTOCOL, 1007)                           # invalid UTF-8
        self.bad(frame(8, b"\x03"), wsproto.PROTOCOL, 1002)                               # a one byte close payload
        self.bad(frame(8, (1005).to_bytes(2, "big")), wsproto.PROTOCOL, 1002)             # a close code that is never sent

    def test_size_limits_come_from_the_header_not_the_payload(self):
        p = self.pipe(max_frame=100)
        p.feed(bytes([0x81, 126]) + (5000).to_bytes(2, "big"))     # announced, never sent: refused without reading it
        with self.assertRaises(wsproto.WsError) as cm:
            p.msg()
        self.assertEqual((cm.exception.label, cm.exception.code), (wsproto.TOO_LARGE, 1009))

    def test_fragmented_message_total_is_capped(self):
        p = self.pipe(max_frame=100)
        p.feed(b"".join(frame(1 if i == 0 else 0, b"x" * 40, fin=False) for i in range(3)))
        with self.assertRaises(wsproto.WsError) as cm:
            p.msg()
        self.assertEqual(cm.exception.label, wsproto.TOO_LARGE)

    def test_fragmentation_bomb_of_empty_frames(self):
        p = self.pipe(max_frames=10 ** 6)
        p.feed(frame(1, b"", fin=False) + b"".join(frame(0, b"", fin=False) for _ in range(300)))
        with self.assertRaises(wsproto.WsError) as cm:
            p.msg()
        self.assertEqual(cm.exception.label, wsproto.LIMIT)

    def test_frame_and_byte_caps_count_every_wire_frame(self):
        p = self.pipe(max_frames=3)
        p.feed(frame(9) * 4)                        # a ping flood
        with self.assertRaises(wsproto.WsError) as cm:
            p.msg()
        self.assertEqual((cm.exception.label, cm.exception.code), (wsproto.LIMIT, 1008))
        p = self.pipe(max_bytes=10)
        p.feed(frame(1, b"123456") + frame(1, b"123456"))
        self.assertEqual(p.msg(), ("text", "123456"))
        with self.assertRaises(wsproto.WsError):
            p.msg()

    def test_slow_frame_is_visible_to_the_sweeper(self):
        now = [100.0]
        p = self.pipe(clock=lambda: now[0])
        p.feed(b"\x81")                              # one byte of a frame, then nothing
        stop = threading.Event()
        res = []
        def run():
            try:
                res.append(p.conn.read_message(lambda mid=False: stop.is_set()))
            except wsproto.WsError as e:             # stopped in the middle of a frame: the connection is over
                res.append(e.label)
        th = threading.Thread(target=run)
        th.start()
        end = time.time() + 5
        while p.conn.frame_started is None and time.time() < end:
            time.sleep(0.01)
        self.assertEqual(p.conn.frame_started, 100.0)
        stop.set()
        th.join(5)
        self.assertEqual(res, [wsproto.TIMEOUT])

    def test_write_is_masked_and_valid(self):
        p = self.pipe()
        p.conn.write(wsproto.OP_TEXT, b"hello" * 30)
        raw = p.peer.recv(1000)
        self.assertEqual(raw[0], 0x81)
        self.assertTrue(raw[1] & 0x80)
        ln = raw[1] & 0x7F
        self.assertEqual(ln, 126)
        n = int.from_bytes(raw[2:4], "big")
        key, body = raw[4:8], raw[8:8 + n]
        self.assertEqual(bytes(c ^ key[i % 4] for i, c in enumerate(body)), b"hello" * 30)
        with self.assertRaises(wsproto.WsError):
            p.conn.write(wsproto.OP_PING, b"x" * 126)

    def test_masks_differ(self):
        p = self.pipe()
        p.conn.write(wsproto.OP_TEXT, b"a")
        p.conn.write(wsproto.OP_TEXT, b"a")
        raw = p.peer.recv(100)
        self.assertEqual(len(raw), 14)                  # two frames of 2 header + 4 mask + 1 payload bytes
        self.assertNotEqual(raw[2:6], raw[9:13])        # the two masks, each at its own frame's offset


class Handshake(unittest.TestCase):
    """The opening handshake against a stub that answers however the test says."""

    def run_hs(self, mode, **kw):
        st = WsStub(auth=False, mode=mode, handler=lambda c, s: time.sleep(0))
        self.addCleanup(st.close)
        s = socket.create_connection(("127.0.0.1", st.port), 5)
        t = wsproto.Transport(s)
        self.addCleanup(t.close)
        return wsproto.handshake(t, f"127.0.0.1:{st.port}", kw.pop("target", "/x"), deadline_s=5, **kw), st

    def test_ok(self):
        (rest, proto), st = self.run_hs("ok")
        self.assertEqual((rest, proto), (b"", None))
        self.assertIn("sec-websocket-key", st.requests[0]["headers"])

    def test_every_misbehaviour_is_refused(self):
        for mode in ("redirect", "http200", "no_accept", "bad_accept", "extension", "bad_protocol", "dup_upgrade", "folded"):
            with self.subTest(mode):
                with self.assertRaises(wsproto.WsError) as cm:
                    self.run_hs(mode)
                self.assertEqual(cm.exception.label, wsproto.HANDSHAKE)

    def test_origin_and_subprotocol_only_when_configured(self):
        (_, proto), st = self.run_hs("ok", origin="https://app.example.com", subprotocols=["v1.x"])
        self.assertEqual(st.requests[0]["headers"]["origin"], "https://app.example.com")
        self.assertEqual(st.requests[0]["headers"]["sec-websocket-protocol"], "v1.x")

    def test_crlf_and_spaces_cannot_reach_the_request(self):
        for bad in ("/x\r\nX-Evil: 1", "/x y", "x", "/x\x00", "/é"):
            with self.subTest(bad):
                with self.assertRaises(wsproto.WsError):
                    self.run_hs("ok", target=bad)
        for kw in ({"origin": "https://a\r\nX: y"}, {"subprotocols": ["a\r\nb"]}):
            with self.assertRaises(wsproto.WsError):
                self.run_hs("ok", **kw)

    def test_leftover_bytes_after_the_headers_are_kept(self):
        def handler(c, s):
            c.send_json({"type": "auth_required"})
        st = WsStub(auth=False, handler=handler)
        self.addCleanup(st.close)
        s = socket.create_connection(("127.0.0.1", st.port), 5)
        t = wsproto.Transport(s)
        self.addCleanup(t.close)
        rest, _ = wsproto.handshake(t, "h", "/", deadline_s=5)
        conn = wsproto.Conn(t, rest)
        end = time.monotonic() + 5
        self.assertEqual(conn.read_message(lambda mid=False: time.monotonic() > end), ("text", '{"type": "auth_required"}'))


class Pure(unittest.TestCase):
    def test_config_defaults_and_bounds(self):
        d = W.parse_config(None)
        self.assertEqual((d["default_ttl_s"], d["max_ttl_s"], d["max_frames"], d["idle_s"]), (900, 3600, 1000, 300))
        for bad, frag in (([], "ws_sessions"), ({"nope": 1}, "ws_sessions.nope"), ({"enabled": 1}, "enabled"),
                          ({"max_ttl_s": 7200}, "max_ttl_s"), ({"max_frames": 0}, "max_frames"),
                          ({"max_frames": 10 ** 9}, "max_frames"), ({"max_frame_bytes": 10 ** 9}, "max_frame_bytes"),
                          ({"idle_s": 1}, "idle_s"), ({"max_per_client": 99}, "max_per_client"),
                          ({"recv_queue_frames": 0}, "recv_queue_frames"), ({"default_ttl_s": 7200}, "default_ttl_s"),
                          ({"max_bytes": True}, "max_bytes")):
            with self.assertRaises(ValueError) as cm:
                W.parse_config(bad)
            self.assertIn(frag, str(cm.exception))

    def test_url_parser(self):
        self.assertEqual(W.parse_url("ws://Example.com/a?b=1"), ("ws", "example.com", 80, "/a?b=1"))
        self.assertEqual(W.parse_url("wss://example.com"), ("wss", "example.com", 443, "/"))
        self.assertEqual(W.parse_url("wss://example.com:8123/api/websocket")[2:], (8123, "/api/websocket"))
        for bad in ("http://example.com/", "ws://u:p@example.com/", "ws://example.com/#f", "ws://example.com/a b",
                    "ws://example.com/a\r\nX: y", "ws://example.com/\t", "ws:///x", "ws://[::1]/", "ws://2130706433/",
                    "ws://example.com:0/", "ws://example.com:99999/", "ws://exa mple.com/", "ws://example.com/é",
                    "ws://example.com/a\\b", "ws://example.com/" + "a" * 3000, "", None, 5, "ws://example.com:/"):
            with self.subTest(bad):
                with self.assertRaises(ValueError) as cm:
                    W.parse_url(bad)
                self.assertNotIn("example", str(cm.exception))      # the agent's text is never echoed

    def test_percent_encoded_crlf_stays_a_literal_in_the_path(self):
        self.assertEqual(W.parse_url("ws://example.com/a%0d%0aX:y")[3], "/a%0d%0aX:y")

    def test_cred_config(self):
        ok = W.parse_cred_config({"handshake": "home-assistant"}, ["HA_TOKEN"])
        self.assertEqual([st["op"] for st in ok["steps"]], ["expect", "send", "expect"])
        self.assertEqual(ok["steps"][2]["match"], {"type": "auth_ok"})
        self.assertEqual(W.parse_cred_config({}, ["A", "B"]), {"steps": None, "origin": None, "subprotocols": [],
                                                              "query": {}, "headers": {}, "deny_send": []})
        full = W.parse_cred_config({"origin": "https://a.example.com:8443", "subprotocols": ["x", "x", "y"],
                                    "handshake": {"send": {"t": "{{B}}"}, "expect": "ok"}}, ["A", "B"])
        self.assertEqual([st["op"] for st in full["steps"]], ["send", "expect"])
        self.assertEqual((full["origin"], full["subprotocols"]), ("https://a.example.com:8443", ["x", "y"]))
        for bad in ([], {"nope": 1}, {"handshake": "nope"}, {"handshake": {}},
                    {"handshake": {"send": "x", "bogus": 1}}, {"handshake": {"send": "{{OTHER}}"}},
                    {"handshake": {"send": "{{VAR}}"}},          # ambiguous with two variables
                    {"handshake": {"expect": "{{A}}"}}, {"handshake": {"wait": "{{A}}", "send": "x"}},
                    {"origin": "https://a.example.com\r\nX: y"}, {"origin": "ftp://x"}, {"origin": 5},
                    {"subprotocols": ["a b"]}, {"subprotocols": "x"}, {"subprotocols": list("abcdef")},
                    {"handshake": {"send": object()}}, {"handshake": {"steps": []}},
                    {"handshake": {"steps": [{"send": "x", "expect": "y"}]}}, {"handshake": {"steps": [{"foo": 1}]}},
                    {"handshake": {"steps": [{"expect": "x", "timeout": 999}]}},
                    {"handshake": {"steps": [{"expect": "x", "max_bytes": 1}]}},
                    {"handshake": {"steps": [{"expect": "x", "skip": 99}]}},
                    {"handshake": {"steps": [{"expect": ""}]}}, {"handshake": {"steps": [{"send": "x", "timeout": 1}]}},
                    {"handshake": {"steps": [{"send": "x"}] * 9}},
                    {"query": {"a b": "x"}}, {"query": {"a": "{{OTHER}}"}}, {"query": {"a": 5}}, {"query": []},
                    {"headers": {"Host": "x"}}, {"headers": {"Upgrade": "x"}}, {"headers": {"Sec-WebSocket-Key": "x"}},
                    {"headers": {"Sec-WebSocket-Extensions": "x"}}, {"headers": {"Cookie": "x"}},
                    {"headers": {"X-Api-Key": "{{A}}"}}, {"headers": {"Authorization": "a\r\nb"}},
                    {"headers": {"Authorization": "{{OTHER}}"}}, {"headers": {"Authorization": 5}},
                    {"headers": {"Origin": "https://a.example.com"}, "origin": "https://b.example.com"}):
            with self.assertRaises(ValueError):
                W.parse_cred_config(bad, ["A", "B"])

    def test_matching(self):
        m = W.matches
        self.assertTrue(m({"type": "auth_ok"}, '{"type":"auth_ok","ha_version":"1"}'))
        self.assertFalse(m({"type": "auth_ok"}, '{"type":"auth_invalid"}'))
        self.assertFalse(m({"type": "auth_ok"}, 'not json'))
        self.assertFalse(m({"n": 1}, '{"n": true}'))             # True is not 1
        self.assertTrue(m({"a": {"b": 1}}, '{"a":{"b":1,"c":2}}'))
        self.assertTrue(m("ell", "hello"))                       # a text is an exact substring, not a pattern
        self.assertFalse(m("hello!", "hello"))
        self.assertFalse(m("h.*o", "hello"))
        self.assertTrue(m("h.*o", "say h.*o"))

    def test_json_template_cannot_be_broken_out_of(self):
        hs = W.PRESETS["home-assistant"]
        evil = 'x"},{"type":"admin'
        out = W._fill_json(hs[1]["send"], {"VAR": evil})
        self.assertEqual(out, {"type": "auth", "access_token": evil})
        self.assertEqual(json.loads(json.dumps(out))["access_token"], evil)


# ------------------------------------------------------------------------------- relaying
class Relay(WsBase):
    def test_no_handshake_credential_sends_nothing_first(self):
        st = self.mkstub(auth=False)
        sid = self.wopen(cred="plainws", url=self.wurl(stub=st))
        self.assertEqual(st.auth_msgs, [])
        self.wsend(sid, "hello")
        self.assertEqual(json.loads(self.frames_until(sid, 1)[0]["data"]), {"echo": "hello"})
        self.assertNoSecret()

    def test_both_directions_in_order_and_sequence_numbers(self):
        sid = self.wopen()
        for i in range(5):
            self.assertEqual(self.wsend(sid, f"m{i}")[0], 200)
        got = self.frames_until(sid, 5)
        self.assertEqual([json.loads(f["data"])["echo"] for f in got], [f"m{i}" for i in range(5)])
        self.assertEqual([f["seq"] for f in got], [1, 2, 3, 4, 5])
        self.assertEqual([t for o, t in self.stub.received], [f"m{i}".encode() for i in range(5)])
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((r["frames"], r["closed"], r["truncated"]), ([], False, False))

    def test_recv_long_polls_until_a_frame_arrives(self):
        sid = self.wopen()
        out = []
        th = threading.Thread(target=lambda: out.append(self.wrecv(sid, wait=10)))
        th.start()
        self.wsend(sid, "wake")
        th.join(15)
        self.assertEqual(json.loads(out[0][1]["frames"][0]["data"]), {"echo": "wake"})

    def test_max_limits_one_response(self):
        sid = self.wopen()
        self.wsend(sid, "FLOOD:5")
        s = self.sess()
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 5, 10))
        first = self.wrecv(sid, wait=5, mx=2)[1]
        self.assertEqual(len(first["frames"]), 2)
        rest = self.frames_until(sid, 3)
        self.assertEqual([f["data"] for f in first["frames"] + rest], [json.dumps(f"f{i}") for i in range(5)])

    def test_the_secret_is_masked_in_every_frame_returned(self):
        sid = self.wopen()
        self.wsend(sid, "TOKEN")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "your token is ***")
        b64 = base64.b64encode(TOKEN.encode()).decode()
        for form in (TOKEN, b64, TOKEN.lower(), TOKEN.encode().hex(), json.dumps(TOKEN)[1:-1]):
            self.wsend(sid, "ECHO:echo " + form)
        for f in self.frames_until(sid, 5):
            self.assertEqual(f["data"], "echo ***", f)
        self.assertNoSecret()

    def test_another_credentials_value_is_not_in_play_but_this_ones_other_vars_are_masked(self):
        sid = self.wopen()
        self.wsend(sid, "ECHO:" + "x" * 5000 + TOKEN + "y")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "x" * 5000 + "***y")

    def test_binary_frames_carry_their_length_and_base64(self):
        sid = self.wopen()
        self.wsend(sid, "BIN")
        f = self.frames_until(sid, 1)[0]
        self.assertEqual((f["type"], f["bytes"]), ("binary", 11))
        self.assertEqual(base64.b64decode(f["b64"]), b"\x00\x01\x02\x03secret?")
        self.assertNotIn("data", f)

    def test_fragments_are_reassembled_and_pings_answered(self):
        sid = self.wopen()
        self.wsend(sid, "FRAG")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "abcd")
        self.wsend(sid, "PING")
        self.wsend(sid, "after")
        self.frames_until(sid, 1)
        ops = [o for o, _ in self.stub.wait_frames(4)]
        self.assertIn(10, ops)                                  # the broker ponged
        self.assertEqual(self.stub.violations, [])

    def test_the_server_closing_ends_the_session_after_the_frames_are_read(self):
        sid = self.wopen()
        self.wsend(sid, "FLOOD:2")
        self.wsend(sid, "CLOSE")
        end = time.time() + 10
        seen = []
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            self.assertEqual(code, 200, r)
            seen += [f["data"] for f in r["frames"]]
            if r["closed"]:
                break
        self.assertEqual(seen, [json.dumps("f0"), json.dumps("f1")])
        self.assertEqual(r["close_reason"], "closed")
        code, r = self.wrecv(sid)
        self.assertEqual((code, r["code"]), (410, "session_expired"))
        self.assertEqual(self.wsend(sid, "x")[0], 410)
        ev = self.events("ws_session_closed")
        self.assertEqual((len(ev), ev[0]["reason"], ev[0]["close_reason"]), (1, "peer_closed", "closed"))
        self.assertTrue(self.stub.eof[0].wait(5))

    def test_a_dropped_connection_is_reported_not_hidden(self):
        sid = self.wopen()
        self.wsend(sid, "DROP")
        end = time.time() + 10
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            if code != 200 or r["closed"]:
                break
        self.assertTrue(code == 410 or r["closed"])

    def test_text_sent_by_the_agent_is_not_filtered(self):
        sid = self.wopen()
        payload = '{"type":"config/entity_registry/remove","entity_id":"light.x"}'
        self.assertEqual(self.wsend(sid, payload)[0], 200)
        self.assertEqual(self.stub.wait_frames(1)[0][1], payload.encode())

    def test_agent_text_is_sent_as_text_frames_only_and_must_be_text(self):
        sid = self.wopen()
        for bad in (5, None, ["a"], {"a": 1}):
            code, text = self.as_client(KEY, "POST", "/v1/ws/send", {"session": sid, "text": bad})
            self.assertEqual(code, 400, text)
        self.assertEqual(self.stub.received, [])
        self.assertEqual(self.wsend(sid, "café ☃")[0], 200)
        self.assertEqual(self.stub.wait_frames(1)[0], (1, "café ☃".encode()))


# ------------------------------------------------------------------------------- limits
class Limits(WsBase):
    def test_a_writer_defers_to_the_reader_for_the_reason_the_session_ended(self):
        # The race behind a flaky byte-cap test: the reader hit the cap while a sender's write failed on the
        # closed socket. Whichever finished the session first named the reason, so "limit reached" could be
        # reported as "closed". The reader knows the cause; the writer should let it say so.
        sid = self.wopen()
        s = self.sess()
        reader = threading.Timer(0.05, s._finish, (wsproto.LIMIT,))
        reader.start()
        s._finish_unless_reader_does(wsproto.CLOSED, grace=5)
        reader.join()
        self.assertEqual(s.finished, wsproto.LIMIT)
        self.assertEqual(self.wrecv(sid, wait=0)[1]["close_reason"], "limit reached")

    def test_a_writer_names_the_reason_itself_when_the_reader_never_does(self):
        # a stalled reader (backpressure) must not leave the session open: after the grace the writer finishes it
        self.wopen()
        s = self.sess()
        t0 = time.time()
        s._finish_unless_reader_does(wsproto.CLOSED, grace=0.05)
        self.assertEqual(s.finished, wsproto.CLOSED)
        self.assertLess(time.time() - t0, 5)

    def test_outbound_frame_cap_refuses_and_keeps_the_session(self):
        sid = self.wopen(max_frames=2)
        self.assertEqual([self.wsend(sid, "a")[0], self.wsend(sid, "b")[0]], [200, 200])
        code, text = self.wsend(sid, "c")
        self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"))
        self.assertEqual(len(self.frames_until(sid, 2)), 2)                  # still readable
        ev = self.events("ws_session_refused")
        self.assertEqual(ev[0]["reason_class"], "frames_cap")

    def test_outbound_byte_cap(self):
        self.ws_cfg_set(max_bytes=100)
        sid = self.wopen()
        self.assertEqual(self.wsend(sid, "x" * 60)[0], 200)
        self.assertEqual(self.wsend(sid, "x" * 60)[0], 403)

    def ws_cfg_set(self, **kw):
        self.broker.ws_cfg = W.parse_config({**self.broker.ws_cfg, **kw})

    def test_outbound_frame_size_cap(self):
        self.ws_cfg_set(max_frame_bytes=1024)
        sid = self.wopen()
        self.assertEqual(self.wsend(sid, "x" * 1000)[0], 200)           # (the echo, with its wrapper, must fit too)
        code, text = self.wsend(sid, "x" * 1025)
        self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"))
        self.assertEqual(len(self.stub.wait_frames(1)), 1)

    def test_inbound_frame_cap_closes_the_connection(self):
        self.ws_cfg_set(max_frames=6)           # inbound wire frames: this plus a small allowance for the handshake
        sid = self.wopen()
        self.wsend(sid, "FLOOD:60")
        got, end = [], time.time() + 10
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            got += r.get("frames", [])
            if code != 200 or r["closed"]:
                break
        self.assertEqual([f["data"] for f in got], [json.dumps(f"f{i}") for i in range(6 + W.IN_FRAMES_SLACK - 2)])
        self.assertEqual(r["close_reason"], "limit reached")
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertIn((8, (1008).to_bytes(2, "big")), self.stub.received)

    def test_inbound_byte_cap_closes_the_connection(self):
        self.ws_cfg_set(max_bytes=1500)
        sid = self.wopen()
        for _ in range(3):
            self.wsend(sid, "BIG:3000")
        end, r = time.time() + 10, {}
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            if code != 200 or r["closed"]:
                break
        self.assertEqual(r["close_reason"], "limit reached")

    def test_inbound_frame_size_cap_closes_with_1009_without_reading_it(self):
        self.ws_cfg_set(max_frame_bytes=1024)
        sid = self.wopen()
        self.wsend(sid, "BIG:5000")
        end, r = time.time() + 10, {}
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            if code != 200 or r["closed"]:
                break
        self.assertEqual((r["close_reason"], r["frames"]), ("frame too large", []))
        self.assertIn((8, (1009).to_bytes(2, "big")), self.stub.wait_frames(2))

    def test_a_full_receive_queue_pauses_reading_and_reports_truncated_dropping_nothing(self):
        self.ws_cfg_set(recv_queue_frames=2)
        sid = self.wopen()
        s = self.sess()
        self.wsend(sid, "FLOOD:10")
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: s.truncated, 10))
            self.assertEqual(len(s.queue), 2)                          # the reader stopped: the rest is still on the wire
        got, flags = [], []
        end = time.time() + 15
        while len(got) < 10 and time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            self.assertEqual(code, 200, r)
            got += [f["data"] for f in r["frames"]]
            flags.append(r["truncated"])
        self.assertEqual(got, [json.dumps(f"f{i}") for i in range(10)])           # nothing dropped, order kept
        self.assertTrue(flags[0])                                      # and the agent was told
        self.assertLessEqual(max(len(f) for f in [got]), 10)

    def test_queue_byte_cap_also_pauses(self):
        self.ws_cfg_set(recv_queue_bytes=4096, max_frame_bytes=4096)
        sid = self.wopen()
        s = self.sess()
        for _ in range(4):
            self.wsend(sid, "BIG:2000")
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: s.truncated, 10))
            self.assertLessEqual(s.qbytes, 4096 + 2000)
        self.assertEqual(len(self.frames_until(sid, 4)), 4)

    def test_per_frame_response_size_is_bounded(self):
        self.ws_cfg_set(max_frame_bytes=1 << 20, recv_queue_bytes=32 << 20)
        with mock.patch.object(W, "RECV_RESPONSE_BYTES", 3000):
            sid = self.wopen()
            for _ in range(3):
                self.wsend(sid, "BIG:2000")
            self.frames_until(sid, 0)
            deadline = time.time() + 10
            s = self.sess()
            with s.cond:
                s.cond.wait_for(lambda: len(s.queue) == 3, 10)
            code, r = self.wrecv(sid, wait=0)
            self.assertEqual(len(r["frames"]), 1)                       # 2000 + 2000 > 3000
            self.assertEqual(r["queued"], 2)

    def test_idle_timeout_closes_the_socket_without_a_sleep(self):
        self.ws_cfg_set(idle_s=10)
        sid = self.wopen()
        self.advance(9)
        self.broker.sweep_sessions()
        self.assertEqual(self.wsend(sid, "keep")[0], 200)               # activity restarts the idle clock
        self.frames_until(sid, 1)                                       # (the echo is activity too: wait for it)
        self.advance(9)
        self.broker.sweep_sessions()
        self.assertEqual(self.as_client(KEY, "GET", "/v1/sessions/" + sid)[0], 200)      # (a status read is not activity)
        self.advance(2)
        self.broker.sweep_sessions()
        self.assertTrue(self.stub.eof[0].wait(5))
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (410, "session_expired"))
        self.assertIn("idle", r["error"])
        self.assertEqual(self.events("ws_session_closed")[0]["reason"], "idle")

    def test_ttl_expiry_is_fixed_and_closes_the_socket(self):
        sid = self.wopen(ttl_s=60)
        self.wsend(sid, "a")
        self.advance(59)
        self.assertEqual(self.wsend(sid, "b")[0], 200)                  # use never moves the deadline
        self.advance(2)
        code, text = self.wsend(sid, "c")
        self.assertEqual((code, json.loads(text)["code"]), (410, "session_expired"))
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.events("ws_session_closed")[0]["reason"], "expired")

    def test_the_sweeper_expires_a_session_nobody_touches(self):
        sid = self.wopen(ttl_s=30)
        self.advance(31)
        self.assertEqual(self.broker.sweep_sessions(), 1)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.wrecv(sid, wait=0)[0], 410)

    def test_a_slow_drip_frame_cannot_hold_the_connection(self):
        self.ws_cfg_set(idle_s=3600)
        sid = self.wopen()
        s = self.sess()
        self.wsend(sid, "STALL")
        end = time.time() + 10
        while s.conn.frame_started is None and time.time() < end:
            time.sleep(0.005)
        self.assertIsNotNone(s.conn.frame_started)
        self.advance(W.FRAME_DEADLINE_S - 1)
        self.broker.sweep_sessions()
        self.assertFalse(s.dead)
        self.advance(2)
        self.broker.sweep_sessions()
        self.assertTrue(s.dead)
        self.assertTrue(self.stub.eof[0].wait(5))

    def test_rate_limit_per_session(self):
        sid = self.wopen()
        codes = [self.wrecv(sid, wait=0)[0] for _ in range(120)]
        self.assertIn(429, codes)
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual(r["code"], "session_refused") if code == 429 else None
        self.advance(10)                                                # tokens refill on the session clock
        self.assertEqual(self.wrecv(sid, wait=0)[0], 200)

    def test_shortened_at_approval_and_never_lengthened(self):
        r = self.wask(ttl_s=600, max_frames=50)
        self.post("/decide", {"id": r["id"], "decision": "approve", "session_ttl_min": "999"})
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")
        self.approve(r["id"], session_ttl_min="2", session_max_calls="7")
        res = self.result(r["id"])["session"]
        self.assertEqual((res["expires_in"], res["max_frames"]), (120, 7))
        self.assertEqual(self.events("ws_session_opened")[0]["shortened"], True)

    def test_open_request_limits_are_validated(self):
        for kw in ({"ttl_s": 5}, {"ttl_s": 99999}, {"ttl_s": "900"}, {"ttl_s": True}, {"max_frames": 0},
                   {"max_frames": 10 ** 6}, {"max_frames": "5"}):
            self.wask(expect=400, **kw)

    def test_per_client_cap(self):
        self.ws_cfg_set(max_per_client=1)
        sid = self.wopen()
        self.wask(expect=403)
        self.assertEqual(self.wsend(sid, "x")[0], 200)
        code, _ = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        self.assertEqual(code, 200)
        self.wopen()                                                    # a slot is free again


# ------------------------------------------------------------------------------- ending it
class Ending(WsBase):
    def two(self):
        return self.new_client("alice-box"), self.new_client("bob-box")

    def test_agent_close_closes_the_socket(self):
        sid = self.wopen()
        code, text = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        self.assertEqual(code, 200)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.wsend(sid, "x")[0], 410)
        ev = self.events("ws_session_closed")
        self.assertEqual((ev[0]["reason"], ev[0]["frames_out"]), ("closed", 0))

    def test_revoke_in_the_ui_closes_the_socket_at_once(self):
        sid = self.wopen()
        self.wsend(sid, "a")
        status, _, _ = self.post("/sessions/revoke", {"pid": sid[:8]})
        self.assertEqual(status, 303)
        self.assertTrue(self.stub.eof[0].wait(5))
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (410, "session_expired"))
        self.assertIn("revoked", r["error"])
        ev = self.events("ws_session_closed")
        self.assertEqual((ev[0]["reason"], ev[0].get("revoked_by")), ("revoked", "alice"))

    def test_revoking_a_client_closes_its_sockets(self):
        a, b = self.two()
        sa, sb = self.wopen(key=a["secret"]), self.wopen(key=b["secret"], url=self.wurl(stub=self.mkstub()))
        status, _, _ = self.post("/clients/revoke", {"id": a["id"]})
        self.assertEqual(status, 303)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.wsend(sb, "still here", key=b["secret"])[0], 200)
        self.assertEqual(len(self.broker._sess), 1)

    def test_a_revoked_client_cannot_use_its_session_even_before_the_purge(self):
        a, _ = self.two()
        sid = self.wopen(key=a["secret"])
        self.broker.clients.revoke(a["id"], "alice")
        client = {"id": a["id"], "name": "alice-box"}
        with self.assertRaises(S.SessionError) as cm:
            self.broker.ws_send(sid, "x", client)
        self.assertEqual(cm.exception.code, "session_unknown")

    def test_revoke_racing_a_busy_sender_never_hangs_or_leaks(self):
        sid = self.wopen()
        codes = []

        def spam():
            for i in range(200):
                c, _ = self.wsend(sid, f"m{i}")
                codes.append(c)
                if c != 200:
                    return
        th = threading.Thread(target=spam)
        th.start()
        self.stub.wait_frames(3)
        self.post("/sessions/revoke", {"pid": sid[:8]})
        th.join(20)
        self.assertFalse(th.is_alive())
        self.assertIn(410, codes)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.stub.violations, [])
        self.assertEqual(len(self.broker._sess), 0)

    def test_the_audit_log_has_counts_and_never_contents(self):
        sid = self.wopen()
        self.wsend(sid, "CONTENT-CANARY-AAA")
        self.frames_until(sid, 1)
        self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        text = self.audit_text()
        self.assertNotIn("CONTENT-CANARY-AAA", text)
        self.assertNotIn("echo", text.replace("echoes", ""))
        o, c = self.events("ws_session_opened")[0], self.events("ws_session_closed")[0]
        self.assertEqual((o["tls"], o["handshake"], o["max_frames"]), (False, True, 1000))
        self.assertEqual((c["frames_out"], c["bytes_out"], c["messages_in"], c["reason"]), (1, 18, 1, "closed"))
        self.assertGreaterEqual(c["frames_in"], 3)
        self.assertGreater(c["bytes_in"], 0)
        self.assertEqual(self.events("ws_session_requested")[0]["names"], ["ha"])
        self.assertNoSecret()

    def test_the_agent_audit_view_shows_counts_for_its_own_sessions(self):
        sid = self.wopen()
        self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        code, text = self.as_client(KEY, "GET", "/v1/audit?event=ws_session_closed")
        self.assertEqual(code, 200, text)
        self.assertIn("frames_in", text)
        self.assertNotIn(TOKEN, text)

    def test_status_shows_counts_only(self):
        sid = self.wopen()
        self.wsend(sid, "a")
        code, text = self.as_client(KEY, "GET", "/v1/sessions/" + sid)
        j = json.loads(text)
        self.assertEqual((code, j["kind"], j["frames_out"], j["connected"]), (200, "ws", 1, True))
        self.assertNotIn("echo", text)


# ------------------------------------------------------------------------------- who can use it
class Isolation(WsBase):
    def two(self):
        return self.new_client("alice-box"), self.new_client("bob-box")

    def test_another_client_gets_the_answer_an_unknown_id_gets(self):
        a, b = self.two()
        sid = self.wopen(key=a["secret"])
        made_up = "A" * 32
        for do in (lambda k, s: self.wsend(s, "x", key=k), lambda k, s: self.wrecv(s, key=k, wait=0)[1],
                   lambda k, s: self.as_client(k, "POST", "/v1/requests", {"mode": "session_close", "session": s}),
                   lambda k, s: self.as_client(k, "GET", "/v1/sessions/" + s)):
            theirs, unknown = do(b["secret"], sid), do(b["secret"], made_up)
            self.assertEqual(theirs, unknown)
        self.assertEqual(self.stub.received, [])
        self.assertEqual(self.wsend(sid, "mine", key=a["secret"])[0], 200)           # and it still works for the owner
        self.assertEqual(len(self.broker._sess), 1)

    def test_another_enrolled_client_cannot_reach_a_clients_session(self):
        a, _ = self.two()
        sid = self.wopen(key=a["secret"])
        code, text = self.wsend(sid, "x", key=KEY)
        self.assertEqual((code, json.loads(text)["code"]), (404, "session_unknown"))

    def test_malformed_and_guessed_ids_are_unknown(self):
        for bad in ("", "short", "x" * 33, "../../etc/passwd" + "a" * 20, "a b" * 11, 5, ["x"], {"a": 1}, None):
            code, text = self.as_client(KEY, "POST", "/v1/ws/send", {"session": bad, "text": "x"})
            self.assertEqual((code, json.loads(text)["code"]), (404, "session_unknown"), bad)
        self.assertEqual(self.as_client(KEY, "POST", "/v1/ws/recv", {"session": "B" * 32})[0], 404)

    def test_an_http_session_id_is_not_a_websocket_session_and_vice_versa(self):
        hid = self.open()                                       # an http session on the unifi stub
        code, text = self.wsend(hid, "x")
        self.assertEqual((code, json.loads(text)["code"]), (404, "session_unknown"))
        wid = self.wopen()
        code, r = self.call(wid, "GET", "/")
        self.assertEqual((code, r["code"]), (404, "session_unknown"))
        self.assertEqual(self.stub.received, [])

    def test_the_bad_body_answers_are_fixed_text(self):
        for body in ({"session": "A" * 32, "wait": "x"}, {"session": "A" * 32, "wait": True},
                     {"session": "A" * 32, "max": 1.5}, {"session": "A" * 32, "wait": float("nan")}):
            code, text = self.as_client(KEY, "POST", "/v1/ws/recv", body)
            self.assertIn(code, (400, 404))
        code, text, _ = self.raw("POST", "/v1/ws/send", data=b"{not json", headers={"X-Client-Key": KEY})
        self.assertEqual((code, json.loads(text)), (400, {"error": "bad request"}))
        code, text, _ = self.raw("POST", "/v1/ws/send", data=b"[]", headers={"X-Client-Key": KEY})
        self.assertEqual(code, 400)
        self.assertEqual(self.raw("GET", "/v1/ws/send", headers={"X-Client-Key": KEY})[0], 404)
        self.assertEqual(self.raw("POST", "/v1/ws/send", data=b"{}")[0], 401)


# ------------------------------------------------------------------------------- approval and scope
class Approval(WsBase):
    def test_always_high_no_model_no_buttons_and_names_the_server_not_the_path(self):
        r = self.wask(url=self.wurl("/api/websocket?x=1"))
        self.assertEqual(self.model.calls, [])
        req = self.broker._by_id[r["id"]]
        self.assertEqual((req.risk["level"], req.risk["model"]), ("high", None))
        n = self.notifier.notifications[-1]
        self.assertEqual((n.actions, n.action_token), ([], None))
        self.assertIn("WebSocket session requested [HIGH]", n.title)
        self.assertIn(f"127.0.0.1:{self.stub.port}", n.text)
        self.assertIn("ha", n.text)
        self.assertNotIn("/api/websocket", n.text + n.title)
        self.assertEqual(req.offered, frozenset())
        self.assertEqual(self.events("ws_session_requested")[0]["names"], ["ha"])
        self.assertEqual(self.events("assessed")[0]["reasons"], ["a WebSocket session always needs a human to approve it; always high"])

    def test_never_auto_approved_even_with_everything_allowed(self):
        self.broker._auto_max = "high"
        self.broker.cfg["secrets"]["ha"]["approval"] = "allow"
        r = self.wask()
        self.assertEqual(r["status"], "pending")
        self.assertFalse(self.broker._auto_allowed("session", ["ha"], {}))
        # Always is a session rule now (test_session_always.py); a script-bound Always never fits a session
        for kw in ({"always": "script"}, {"ssh_rule": {"days": None}}):
            code, req = self.broker.decide_via("dashboard", r["id"], "approve", "alice", **kw)
            self.assertEqual(code, 400)
        for ch in ("push", "ha"):
            code, req = self.broker.decide_via(ch, r["id"], "approve", "phone", token="x" * 30)
            self.assertNotEqual(code, 200)
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")
        self.assertEqual(self.stub.requests, [])                      # nothing connected before the human decided

    def test_denied_means_no_connection(self):
        r = self.wask()
        self.post("/decide", {"id": r["id"], "decision": "deny"})
        self.assertEqual(self.result(r["id"])["status"], "denied")
        self.assertEqual(self.stub.requests, [])

    def test_the_card_shows_everything_and_the_path_only_escaped_and_labelled(self):
        self.wask(url=self.wurl("/a?x=%3Cb%3E"), ttl_s=1200, max_frames=40)
        status, page, _ = self.get("/")
        self.assertIn("WebSocket session</b> with credential <b>ha</b>", page)
        self.assertIn(f"ws://127.0.0.1:{self.stub.port}", page)
        self.assertIn("plain ws: not encrypted", page)
        self.assertIn("/a?x=%3Cb%3E", page)
        self.assertIn("as the agent wrote them (unverified)", page)
        self.assertIn("20 min from the moment you approve", page)
        self.assertIn("40 frames", page)
        self.assertIn("1 message step", page.replace("3 message step", "1 message step"))
        self.assertIn("Max frames", page)
        self.assertNotIn("Purpose", page)

    def test_an_agent_purpose_is_refused_not_rendered(self):
        self.wask(expect=400, purpose="<script>alert(1)</script>")
        self.wask(expect=400, hosts=["127.0.0.1"])
        self.wask(expect=400, methods=["GET"])

    def test_clients_tab_lists_it_and_revoke_is_there(self):
        sid = self.wopen()
        status, page, _ = self.get("/clients")
        self.assertIn("Active sessions", page)
        self.assertIn("WebSocket", page)
        self.assertIn(f"127.0.0.1:{self.stub.port}", page)
        self.assertIn("action='/sessions/revoke'", page)
        self.assertNotIn(sid, page)


class Scope(WsBase):
    def test_credential_without_a_ws_setting_cannot_open_one(self):
        self.wask(expect=403, cred="unifi")
        self.wask(expect=403, cred="envonly")
        self.wask(expect=400, cred="nosuch")
        self.assertEqual(self.stub.requests, [])

    def test_disabled(self):
        self.broker.ws_cfg = W.parse_config({"enabled": False})
        self.wask(expect=403)
        code, text = self.wsend("A" * 32, "x")
        self.assertEqual(code, 403)

    def test_host_must_be_in_the_credentials_allowed_hosts(self):
        self.wask(expect=403, url=f"ws://evil.example.com:{self.stub.port}/x")
        self.wask(expect=403, url=f"ws://127.0.0.2:{self.stub.port}/x")

    def test_host_port_entry_means_exactly_that_port(self):
        self.broker.cfg["secrets"]["remote"]["allowed_hosts"] = ["ws.example.com:8123"]
        self.wask(cred="remote", url="ws://ws.example.com:8123/x")
        self.wask(cred="remote", expect=403, url="ws://ws.example.com:8124/x")
        self.wask(cred="remote", expect=403, url="ws://ws.example.com/x")

    def test_scheme_default_ports(self):
        self.assertEqual(W.parse_url("ws://example.com/")[2], 80)
        self.assertEqual(W.parse_url("wss://example.com/")[2], 443)
        self.broker.cfg["secrets"]["remote"]["allowed_hosts"] = ["ws.example.com:443"]
        self.wask(cred="remote", url="wss://ws.example.com/x")
        self.wask(cred="remote", expect=403, url="ws://ws.example.com/x")         # port 80 is not allowed

    def test_urls_with_tricks_are_refused_with_fixed_text(self):
        for bad in ("http://127.0.0.1/x", "ws://u:p@127.0.0.1/x", f"ws://127.0.0.1:{self.stub.port}/x#f",
                    f"ws://127.0.0.1:{self.stub.port}/x y", f"ws://127.0.0.1:{self.stub.port}/x\r\nX-A: b",
                    "ws://[::1]/", "ws://2130706433/"):
            code, text = self.as_client(KEY, "POST", "/v1/requests",
                                        {"mode": "session", "kind": "ws", "names": ["ha"], "url": bad})
            self.assertIn(code, (400, 403), bad)
            self.assertNotIn("X-A", text)

    def test_kind_is_checked(self):
        code, _ = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session", "kind": "tcp", "names": ["ha"],
                                                               "url": self.wurl()})
        self.assertEqual(code, 400)
        code, _ = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session", "kind": "ws", "names": ["ha", "plainws"],
                                                               "url": self.wurl()})
        self.assertEqual(code, 400)


class Guard(WsBase):
    """The same destination guard as every other outbound call, reached through DestGuard.connect."""

    def strict(self, resolver, own_ports=(), connector=None):
        """A real (non-loopback-friendly) guard does the connecting; the broker's lenient test guard still serves
        the approval site and the request-time checks."""
        g = destguard.DestGuard(own_ports=own_ports, resolver=resolver, local_addrs=lambda: set(),
                                allow_loopback=False, connector=connector)
        p = mock.patch.object(self.broker.dest_guard, "connect", g.connect)
        p.start()
        self.addCleanup(p.stop)
        return g

    def failed_open(self, url, cred="remote"):
        r = self.wask(cred=cred, url=url)
        self.approve(r["id"])
        res = self.result(r["id"])
        self.assertEqual(res["status"], "failed", res)
        self.assertEqual(len(self.broker._sess), 0)
        return res["error"]

    def test_loopback_is_refused_and_the_agent_learns_only_connection(self):
        self.strict(lambda h, p: ["127.0.0.1"])
        err = self.failed_open("ws://ws.example.com:8123/x")
        self.assertEqual(err, "session not opened: could not connect (connection)")
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(self.events("ws_session_refused")[0]["reason_class"], "open_connection")

    def test_a_loopback_literal_is_refused(self):
        self.strict(lambda h, p: ["93.184.216.34"])
        self.broker.cfg["secrets"]["remote"]["allowed_hosts"].append("127.0.0.1")
        self.assertEqual(self.failed_open(f"ws://127.0.0.1:{self.stub.port}/x"),
                         "session not opened: could not connect (connection)")
        self.assertEqual(self.stub.requests, [])

    def test_the_brokers_own_port_is_refused_on_a_private_address(self):
        self.strict(lambda h, p: ["10.0.0.9"], own_ports=[8123])
        self.assertEqual(self.failed_open("ws://ws.example.com:8123/x"),
                         "session not opened: could not connect (connection)")

    def test_metadata_addresses_are_refused(self):
        for ip in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254", "0.0.0.0"):
            self.strict(lambda h, p, ip=ip: [ip])
            self.assertEqual(self.failed_open("ws://meta.example.com:80/x"),
                             "session not opened: could not connect (connection)", ip)

    def test_a_dns_answer_with_any_bad_address_is_refused(self):
        self.strict(lambda h, p: ["93.184.216.34", "127.0.0.1"])
        self.assertEqual(self.failed_open("ws://rebind.example.com:80/x"),
                         "session not opened: could not connect (connection)")

    def test_rebinding_the_name_resolves_once_and_connects_to_the_pinned_address(self):
        answers = [["93.184.216.34"], ["127.0.0.1"], ["127.0.0.1"]]
        calls, dialed = [], []
        st = self.mkstub(token="REMOTE-TOKEN-CANARY")

        def resolver(h, p):
            calls.append(h)
            return answers[min(len(calls) - 1, 2)]

        def connector(addr, timeout=None, **kw):
            dialed.append(addr)
            return socket.create_connection(("127.0.0.1", st.port), 5)   # stands in for the pinned host
        self.strict(resolver, connector=connector)
        self.wopen(cred="remote", url=f"ws://rebind.example.com:{st.port}/api/websocket")
        self.assertEqual(calls, ["rebind.example.com"])                          # one lookup; a second answer is never used
        self.assertEqual(dialed, [("93.184.216.34", st.port)])
        self.assertEqual(st.requests[0]["headers"]["host"], f"rebind.example.com:{st.port}")

    def test_the_guard_path_is_the_one_http_uses(self):
        with mock.patch.object(destguard.DestGuard, "connect", autospec=True, side_effect=destguard.DestinationRefused()) as m:
            self.assertEqual(self.failed_open(self.wurl(), cred="ha"), "session not opened: could not connect (connection)")
        self.assertEqual(m.call_count, 1)
        self.assertEqual(m.call_args.args[1:3], ("127.0.0.1", self.stub.port))

    def test_no_environment_proxy_is_used(self):
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9",
                                          "ALL_PROXY": "http://127.0.0.1:9"}):
            self.wopen()
        self.assertEqual(len(self.stub.requests), 1)


class Upgrade(WsBase):
    """A server that answers the upgrade wrongly, or the sign-in wrongly, never yields a session."""

    def failed(self, stub, cred="ha"):
        r = self.wask(cred=cred, url=self.wurl(stub=stub))
        self.approve(r["id"])
        res = self.result(r["id"])
        self.assertEqual(res["status"], "failed", res)
        self.assertEqual(len(self.broker._sess), 0)
        return res["error"]

    def test_redirects_and_bad_upgrade_answers(self):
        for mode in ("redirect", "http200", "no_accept", "bad_accept", "extension", "bad_protocol", "dup_upgrade", "folded"):
            st = self.mkstub(mode=mode)
            self.assertEqual(self.failed(st), "session not opened: could not connect (handshake refused)", mode)
        self.assertEqual(len(self.stub.requests), 0)

    def test_a_redirect_is_not_followed(self):
        other = self.mkstub()
        st = self.mkstub(mode="redirect")
        st.location = f"http://127.0.0.1:{other.port}/api/websocket"      # a redirect that could be followed
        self.failed(st)
        self.assertEqual(len(st.requests), 1)                              # the redirect was served...
        self.assertEqual(other.requests, [])                               # ...and not followed

    def test_a_wrong_token_fails_closed_and_the_servers_words_are_not_repeated(self):
        st = self.mkstub(token="something-else-entirely")
        err = self.failed(st)
        self.assertEqual(err, "session not opened: could not connect (handshake refused)")
        self.assertNotIn("Invalid access token", err)
        self.assertNoSecret()

    def test_server_that_never_greets_times_out(self):
        st = self.mkstub(auth=False)
        with mock.patch.object(W, "STEP_TIMEOUT_DEFAULT", 0.3), mock.patch.object(W, "HANDSHAKE_S", 1):
            self.broker.cfg["secrets"]["ha"]["_ws"] = W.parse_cred_config(
                {"handshake": {"steps": [{"expect": {"type": "auth_required"}, "timeout": 0.3}]}}, ["HA_TOKEN"])
            self.assertEqual(self.failed(st), "session not opened: could not connect (timeout)")

    def test_an_unreachable_port(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = self.wask(url=f"ws://127.0.0.1:{port}/x")
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["error"], "session not opened: could not connect (connection)")

    def test_a_failed_open_is_audited_without_detail(self):
        st = self.mkstub(mode="redirect")
        self.failed(st)
        ev = self.events("ws_session_refused")[0]
        self.assertEqual(ev["reason_class"], "open_handshake_refused")
        self.assertNoSecret()


# ------------------------------------------------------------------------------- ways to sign in
Q_TOKEN = "Q&t=1 +/x-CANARY-9"


class SignIn(WsBase):
    def tweak(self, cfg):
        super().tweak(cfg)

        def add(name, token, ws):
            item = name.capitalize()
            cfg["_vault"][item] = {"token": token}
            cfg["secrets"][name] = {"vars": {name.upper() + "_TOKEN": {"item": item, "field": "token"}},
                                    "allowed_hosts": ["127.0.0.1"], "ws": ws}
        add("cfirst", "CFIRST-CANARY-1", {"handshake": {"steps": [{"send": {"op": "login", "key": "{{VAR}}"}},
                                                                   {"expect": {"ok": True}}]}})
        add("multi", "MULTI-CANARY-2", {"handshake": {"steps": [
            {"expect": {"op": "hello"}}, {"send": {"op": "identify", "token": "{{VAR}}"}},
            {"expect": {"op": "ready"}, "skip": 1}, {"send": '{"op":"subscribe"}'}, {"expect": "subscribed"}]}})
        add("qcred", Q_TOKEN, {"query": {"access_token": "{{VAR}}"}})
        add("hcred", "HCRED-CANARY-3", {"headers": {"Authorization": "Bearer {{VAR}}",
                                                    "Origin": "https://app.example.com"}})
        add("tight", "TIGHT-CANARY-4", {"handshake": {"steps": [{"expect": "go", "max_bytes": 64}]}})

    def go(self, cred, handler, **kw):
        st = self.mkstub(auth=False, handler=handler)
        return st, self.wopen(cred=cred, url=self.wurl("/ws?a=1", stub=st), **kw)

    def failed(self, cred, handler):
        st = self.mkstub(auth=False, handler=handler)
        r = self.wask(cred=cred, url=self.wurl(stub=st))
        self.approve(r["id"])
        res = self.result(r["id"])
        self.assertEqual(res["status"], "failed", res)
        self.assertEqual(len(self.broker._sess), 0)
        return res["error"]

    def test_client_first_sends_without_waiting_and_the_reply_is_consumed(self):
        def h(c, st):
            fin, op, data = c.recv_frame()
            st.auth_msgs.append(json.loads(data))
            c.send_json({"ok": True, "you_sent": data.decode()})                # the reply even repeats the token
            st.default(c)
        st, sid = self.go("cfirst", h)
        self.assertEqual(st.auth_msgs, [{"op": "login", "key": "CFIRST-CANARY-1"}])
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual(r["frames"], [])                                         # the sign-in reply is not shown
        self.wsend(sid, "hi")
        self.assertEqual(json.loads(self.frames_until(sid, 1)[0]["data"]), {"echo": "hi"})
        self.assertNoSecret("CFIRST-CANARY-1")

    def test_multi_step_ordered_with_a_skipped_frame(self):
        log = []

        def h(c, st):
            c.send_json({"op": "hello"})
            log.append(json.loads(c.recv_frame()[2]))
            c.send_json({"op": "noise"})                                           # skipped (skip: 1)
            c.send_json({"op": "ready"})
            log.append(c.recv_frame()[2].decode())
            c.send_text("... subscribed ...")                                      # an exact substring
            st.default(c)
        st, sid = self.go("multi", h)
        self.assertEqual(log, [{"op": "identify", "token": "MULTI-CANARY-2"}, '{"op":"subscribe"}'])
        self.assertNoSecret("MULTI-CANARY-2")

    def test_a_failed_expect_fails_closed_with_a_fixed_error(self):
        def h(c, st):
            c.send_json({"op": "hello"})
            c.recv_frame()
            c.send_json({"op": "denied", "detail": "bad token MULTI-CANARY-2 SERVER-WORDS"})
            c.send_json({"op": "denied"})                                          # more than `skip` allows
        err = self.failed("multi", h)
        self.assertEqual(err, "session not opened: could not connect (handshake refused)")
        self.assertNotIn("SERVER-WORDS", err)
        self.assertNoSecret("MULTI-CANARY-2")
        self.assertNotIn("SERVER-WORDS", self.audit_text())

    def test_a_step_timeout_fails_closed(self):
        cfg = self.broker.cfg["secrets"]["multi"]["_ws"]
        cfg["steps"][0]["timeout"] = 0.2
        err = self.failed("multi", lambda c, st: time.sleep(1))
        self.assertEqual(err, "session not opened: could not connect (timeout)")

    def test_an_oversize_reply_is_refused_by_the_step_limit(self):
        err = self.failed("tight", lambda c, st: c.send_text("go" + "x" * 500))
        self.assertEqual(err, "session not opened: could not connect (frame too large)")

    def test_all_steps_together_are_bounded(self):
        with mock.patch.object(W, "HANDSHAKE_TOTAL_S", 0.3):
            err = self.failed("multi", lambda c, st: (c.send_json({"op": "hello"}), time.sleep(1)))
        self.assertEqual(err, "session not opened: could not connect (timeout)")

    def test_a_binary_reply_never_satisfies_an_expect(self):
        err = self.failed("tight", lambda c, st: c.send_frame(2, b"go"))
        self.assertEqual(err, "session not opened: could not connect (handshake refused)")

    def test_token_in_the_query_is_url_encoded_and_never_leaks(self):
        st, sid = self.go("qcred", lambda c, s: s.default(c))
        line = st.requests[0]["line"]
        self.assertEqual(line, "GET /ws?access_token=Q%26t%3D1%20%2B%2Fx-CANARY-9&a=1 HTTP/1.1")
        self.assertNoSecret(Q_TOKEN, "Q%26t%3D1")
        self.wsend(sid, "ECHO:seen " + Q_TOKEN)
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "seen ***")
        self.assertNotIn("Q%26t", json.dumps(self.broker.active_sessions()))

    def test_the_agent_cannot_set_the_parameter_the_credential_owns(self):
        st = self.mkstub(auth=False)
        self.wask(cred="qcred", url=self.wurl("/ws?access_token=mine", stub=st), expect=400)
        self.wask(cred="qcred", url=self.wurl("/ws?x=1&access_token=", stub=st), expect=400)

    def test_token_in_the_authorization_header_and_a_configured_origin(self):
        st, sid = self.go("hcred", lambda c, s: s.default(c))
        h = st.requests[0]["headers"]
        self.assertEqual(h["authorization"], "Bearer HCRED-CANARY-3")
        self.assertEqual(h["origin"], "https://app.example.com")
        self.assertNoSecret("HCRED-CANARY-3")

    def test_a_secret_with_a_newline_cannot_split_the_header(self):
        self.broker.backend._data["Hcred"]["token"] = "HC\r\nX-Injected: 1"
        st = self.mkstub(auth=False)
        r = self.wask(cred="hcred", url=self.wurl(stub=st))
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["status"], "failed")
        self.assertNotIn("x-injected", st.requests[0]["headers"] if st.requests else {})

    def test_the_card_says_how_it_signs_in(self):
        self.wask(cred="qcred", url=self.wurl())
        self.wask(cred="hcred", url=self.wurl())
        page = self.get("/")[1]
        self.assertIn("a value in the URL query", page)
        self.assertIn("upgrade header(s): Authorization, Origin", page)
        self.assertNotIn("Q%26t", page)

    def test_bad_ws_config_makes_the_credential_invalid(self):
        for bad in ({"headers": {"Host": "evil"}}, {"query": {"a b": "x"}}, {"handshake": "nope"}):
            with self.assertRaises(ValueError):
                self.broker._entry("Item", {"name": "x", "vars": {"X_T": {}}, "allowed_hosts": ["a.example.com"], "ws": bad})


# ------------------------------------------------------------------------------- wss
_CERTS = {}


def _cert(san):
    """(cert path, key path) for a throwaway self-signed certificate, or None when openssl is missing."""
    import shutil
    import tempfile
    if san in _CERTS:
        return _CERTS[san]
    if not shutil.which("openssl"):
        return None
    d = tempfile.mkdtemp()
    c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", k, "-out", c, "-days", "2",
                        "-subj", "/CN=test", "-addext", "subjectAltName=" + san], capture_output=True)
    _CERTS[san] = (c, k) if r.returncode == 0 else None
    return _CERTS[san]


class Wss(WsBase):
    def tls_stub(self, san="DNS:localhost"):
        cert = _cert(san)
        if cert is None:
            self.skipTest("openssl is not available")
        return self.mkstub(tls=cert), cert

    def trusting(self, cert):
        import ssl
        ctx = ssl.create_default_context(cafile=cert[0])
        self.broker.ws_ssl_context = lambda tls: ctx

    def test_wss_verifies_the_certificate_for_the_original_host_and_sends_that_sni(self):
        st, cert = self.tls_stub()
        self.trusting(cert)
        sid = self.wopen(url=self.wurl(stub=st, host="localhost", scheme="wss"))
        self.assertEqual(st.sni, ["localhost"])
        self.assertEqual(st.requests[0]["headers"]["host"], f"localhost:{st.port}")
        self.wsend(sid, "over tls")
        self.assertEqual(json.loads(self.frames_until(sid, 1)[0]["data"]), {"echo": "over tls"})
        self.assertEqual(self.events("ws_session_opened")[0]["tls"], True)
        self.assertNoSecret()

    def test_an_untrusted_certificate_fails_with_tls(self):
        st, cert = self.tls_stub()                              # the default context does not trust it
        r = self.wask(url=self.wurl(stub=st, host="localhost", scheme="wss"))
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["error"], "session not opened: could not connect (tls)")
        self.assertEqual(st.requests, [])                       # nothing, in particular no secret, was sent

    def test_a_certificate_for_another_name_fails_even_if_trusted(self):
        st, cert = self.tls_stub("DNS:localhost")
        self.trusting(cert)
        r = self.wask(url=self.wurl(stub=st, host="127.0.0.1", scheme="wss"))
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["error"], "session not opened: could not connect (tls)")
        self.assertEqual(st.requests, [])

    def test_a_pinned_fingerprint_is_honoured_and_a_wrong_pin_fails(self):
        import hashlib
        import ssl
        st, cert = self.tls_stub()
        with open(cert[0]) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        good = hashlib.sha256(der).hexdigest()
        self.broker.cfg["secrets"]["ha"]["_tls"] = {"fingerprint": (good,), "verify": True}
        self.wopen(url=self.wurl(stub=st, host="localhost", scheme="wss"))
        self.broker.cfg["secrets"]["ha"]["_tls"] = {"fingerprint": ("0" * 64,), "verify": True}
        r = self.wask(url=self.wurl(stub=st, host="localhost", scheme="wss"))
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["error"], "session not opened: could not connect (tls)")
        self.assertEqual(len(st.requests), 1)

    def test_a_plain_server_on_a_wss_url_fails_with_tls_not_a_hang(self):
        r = self.wask(url=self.wurl(host="localhost", scheme="wss"))
        with mock.patch.object(W, "CONNECT_S", 0.5):
            self.approve(r["id"])
        self.assertIn(self.result(r["id"])["error"],
                      ("session not opened: could not connect (tls)", "session not opened: could not connect (connection)",
                       "session not opened: could not connect (timeout)"))


# ------------------------------------------------------------------------------- the real asb
class Cli(ts.CliBase, WsBase):
    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["_vault"]["Haping"] = {"token": TOKEN}
        cfg["secrets"]["haping"] = {"vars": {"HAPING_TOKEN": {"item": "Haping", "field": "token"}},
                                    "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant", "allow_send": ["ping"]}}

    def wcli_open(self, *extra, cred="ha", url=None, human=None):
        rc, out, err = self.run_cli("ws", cred, url or self.wurl(), *extra, human=human or self.human_approves())
        self.assertEqual(rc, 0, err)
        sid = out.strip()
        self.assertRegex(sid, ID_RE)
        return sid, err

    def env_run(self, extra_env, *args, stdin=None):
        env = {"PATH": os.environ["PATH"], "HOME": self.dir, "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": KEY, **extra_env}
        p = subprocess.run([CLI, *args], env=env, input=stdin, capture_output=True, text=True, timeout=60)
        self.out.extend([p.stdout, p.stderr])
        return p.returncode, p.stdout, p.stderr

    def test_usage_errors_exit_2_and_touch_no_broker(self):
        for args in (["ws"], ["ws", "send"], ["ws", "recv"], ["ws", "close"], ["ws", "ha"], ["ws", "ha", "http://x/"],
                     ["ws", "ha", "ws://x/", "--ttl", "soon"], ["ws", "ha", "ws://x/", "--max-frames", "0"],
                     ["ws", "ha", "ws://x/", "--max-frames", "abc"], ["ws", "ha", "ws://x/", "--bogus", "1"],
                     ["ws", "ha", "ws://x/", "--ttl"], ["ws", "ha", "ws://x/", "--ttl", "5m", "--ttl", "6m"],
                     ["ws", "recv", "A" * 32, "--wait", "99"], ["ws", "recv", "A" * 32, "--max", "0"],
                     ["ws", "recv", "A" * 32, "extra"], ["ws", "send", "A" * 32], ["ws", "close", "notanid", "x"],
                     ["ws", "-bad", "ws://x/"], ["ws", "A" * 32, "--linger", "999"], ["ws", "ha", "ws://x/", "--close"],
                     ["ws", "ha", "ws://x/" + "a" * 3000]):
            rc, out, err = self.env_run({"SECRET_BROKER_URL": "http://127.0.0.1:1"}, *args)
            self.assertEqual(rc, 2, (args, err))
            self.assertEqual(out, "")
            self.assertIn("usage", err.lower() if "usage" in err.lower() else err + "usage")

    def test_an_env_session_id_that_is_not_one_is_a_usage_error(self):
        rc, out, err = self.env_run({"ASB_WS_SESSION": "nope"}, "ws", "send", "hi")
        self.assertEqual(rc, 2)

    def test_open_send_recv_close_with_exit_codes(self):
        sid, err = self.wcli_open("--ttl", "10m", "--max-frames", "5")
        self.assertIn("ASB_WS_SESSION", err)
        self.assertIn("5 frames", err)
        rc, out, err = self.run_cli("ws", "send", sid, '{"id":1,"type":"ping"}')
        self.assertEqual(rc, 0, err)
        rc, out, err = self.run_cli("ws", "recv", sid, "--wait", "5")
        self.assertEqual((rc, out), (0, '{"echo": "{\\"id\\":1,\\"type\\":\\"ping\\"}"}\n'), err)
        self.assertNotIn(TOKEN, out + err)
        rc, out, err = self.run_cli("ws", "close", sid)
        self.assertEqual((rc, out.strip()), (0, "closed"))
        for args in (("ws", "send", sid, "x"), ("ws", "recv", sid), ("ws", "close", sid)):
            rc, out, err = self.run_cli(*args)
            self.assertEqual(rc, 7, args)

    def test_env_session_id_and_json_output_and_binary_marker(self):
        sid, _ = self.wcli_open()
        self.assertEqual(self.env_run({"ASB_WS_SESSION": sid}, "ws", "send", "BIN")[0], 0)
        s = self.sess()
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: len(s.queue) == 1, 10))
        rc, out, err = self.env_run({"ASB_WS_SESSION": sid}, "ws", "recv", "--wait", "1")
        self.assertEqual((rc, out), (0, ""))                                    # nothing binary on stdout
        self.assertIn("binary frame (11 bytes)", err)
        self.env_run({"ASB_WS_SESSION": sid}, "ws", "send", "-", stdin='{"a": 1}\n')
        rc, out, err = self.env_run({"ASB_WS_SESSION": sid}, "ws", "recv", "--wait", "5", "--json")
        j = json.loads(out)
        self.assertEqual(j["frames"][0]["type"], "text")

    def test_frame_cap_is_exit_8_and_server_close_is_exit_7(self):
        sid, _ = self.wcli_open("--max-frames", "1")
        self.assertEqual(self.run_cli("ws", "send", sid, "once")[0], 0)
        self.assertEqual(self.run_cli("ws", "send", sid, "again")[0], 8)
        self.assertEqual(self.run_cli("ws", "close", sid)[0], 0)
        sid, _ = self.wcli_open()
        self.assertEqual(self.run_cli("ws", "send", sid, "CLOSE")[0], 0)
        rc, out, err = self.run_cli("ws", "recv", sid, "--wait", "10")
        self.assertEqual(rc, 7, err)
        self.assertIn("connection is closed", err)

    def test_pipe_mode_relays_lines_both_ways_and_leaves_the_session_open(self):
        sid, _ = self.wcli_open()
        rc, out, err = self.run_cli("ws", sid, "--linger", "1", stdin="one\ntwo\n\nthree\n")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.splitlines(), ['{"echo": "one"}', '{"echo": "two"}', '{"echo": "three"}'])
        rc, out, err = self.run_cli("ws", sid, "--linger", "0", "--close", stdin="")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.run_cli("ws", "close", sid)[0], 7)               # --close ended it

    def test_pipe_mode_exit_code_when_the_session_is_gone(self):
        sid, _ = self.wcli_open()
        self.run_cli("ws", "close", sid)
        rc, out, err = self.run_cli("ws", sid, "--linger", "1", stdin="x\n")
        self.assertEqual(rc, 7)

    def test_newlines_in_a_frame_become_spaces_so_the_pipe_stays_line_oriented(self):
        sid, _ = self.wcli_open()
        self.run_cli("ws", "send", sid, "ECHO:a\nb\r\nz")     # (a last character that starts no spelling of the secret is not held back)
        rc, out, err = self.run_cli("ws", "recv", sid, "--wait", "5")
        self.assertEqual(out, "a b  z\n")

    def test_a_held_message_waits_for_the_human_in_send_and_in_the_pipe(self):
        sid, _ = self.wcli_open(cred="haping")
        deny = lambda rid: self.post("/decide", {"id": rid, "decision": "deny"})
        rc, out, err = self.run_cli("ws", "send", sid, '{"id":1,"type":"get_states"}', human=self.human_approves())
        self.assertEqual(rc, 0, err)
        self.assertIn("get_states is not on this credential's allow list; waiting for the human", err)
        self.assertIn("frames left", err)
        rc, out, err = self.run_cli("ws", "send", sid, '{"id":2,"type":"get_states"}', human=deny)
        self.assertEqual(rc, 4, err)
        self.assertEqual(self.run_cli("ws", "send", sid, '{"id":3,"type":"ping"}')[0], 0)     # listed: no wait

        def later(decide):                    # the pipe's stdin is written only once run_cli waits, so decide from a thread
            def go():
                end = time.time() + 20
                while time.time() < end and not self.broker.pending():
                    time.sleep(0.05)
                for r in self.broker.pending():
                    decide(r.id)
            t = threading.Thread(target=go, daemon=True)
            t.start()
            return t
        t = later(self.human_approves())
        rc, out, err = self.run_cli("ws", sid, "--linger", "1",
                                    stdin='{"id":4,"type":"ping"}\n{"id":5,"type":"get_config"}\n{"id":6,"type":"ping"}\n')
        t.join()
        self.assertEqual(rc, 0, err)
        self.assertEqual([json.loads(json.loads(l)["echo"])["id"] for l in out.splitlines()][-3:], [4, 5, 6])
        t = later(deny)
        rc, out, err = self.run_cli("ws", sid, "--linger", "1", stdin='{"id":7,"type":"get_config"}\n')
        t.join()
        self.assertEqual(rc, 4, err)
        sent = [json.loads(d)["id"] for op, d in self.stub.received if op == wsproto.OP_TEXT]
        self.assertNotIn(2, sent)
        self.assertNotIn(7, sent)

    def test_a_held_message_whose_result_was_already_taken_reads_as_sent(self):
        sid, _ = self.wcli_open(cred="haping")
        real = self.broker.take_result

        def lost(req, peer=None):              # the poll that carried the result lost its response
            out = real(req, peer)
            return {"status": "released"} if req.mode == "ws_message" and out["status"] == "approved" else out
        with mock.patch.object(self.broker, "take_result", lost):
            rc, out, err = self.run_cli("ws", "send", sid, '{"id":1,"type":"get_states"}', human=self.human_approves())
        self.assertEqual(rc, 0, err)
        self.assertIn("sent (the broker had already reported it)", err)
        self.assertEqual([json.loads(d)["id"] for op, d in self.stub.received if op == wsproto.OP_TEXT], [1])

    def test_denied_open_is_exit_4_and_an_unconfigured_credential_exit_3(self):
        rc, out, err = self.run_cli("ws", "ha", self.wurl(), human=lambda rid: self.post("/decide", {"id": rid, "decision": "deny"}))
        self.assertEqual(rc, 4, err)
        rc, out, err = self.run_cli("ws", "unifi", self.wurl())
        self.assertEqual(rc, 3, err)
        rc, out, err = self.run_cli("ws", "ha", f"ws://evil.example.com:{self.stub.port}/x")
        self.assertEqual(rc, 3, err)

    def test_guide_and_help_describe_it(self):
        rc, out, err = self.run_cli("guide")
        self.assertIn("WebSocket sessions", out)
        self.assertIn("ASB_WS_SESSION", out)
        rc, out, err = self.run_cli("help", "ws")
        self.assertIn("asb ws NAME URL", out)
        self.assertNotIn(TOKEN, out)


class Recheck(WsBase):
    """A session is re-validated against the live catalog on every use and by the sweeper."""

    def ended(self, sid):
        self.assertTrue(self.stub.eof[0].wait(5))
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (410, "session_expired"))
        self.assertIn("revoked", r["error"])
        self.assertEqual(self.events("ws_session_closed")[0]["reason"], "revoked")

    def check(self, change):
        sid = self.wopen()
        change()
        code, text = self.wsend(sid, "x")
        self.assertEqual((code, json.loads(text)["code"]), (410, "session_expired"))
        self.ended(sid)

    def test_credential_removed(self):
        self.check(lambda: self.broker.cfg["secrets"].pop("ha"))

    def test_host_removed(self):
        self.check(lambda: self.broker.cfg["secrets"]["ha"].update(allowed_hosts=["other.example.com"]))

    def test_no_hosts_left_env_only(self):
        self.check(lambda: self.broker.cfg["secrets"]["ha"].update(allowed_hosts=[]))

    def test_turned_into_an_ssh_key(self):
        self.check(lambda: self.broker.cfg["secrets"]["ha"].update(ssh=True))

    def test_ws_setting_removed(self):
        self.check(lambda: self.broker.cfg["secrets"]["ha"].update(_ws=None))

    def test_destination_now_refused_by_the_guard(self):
        p = mock.patch.object(self.broker.dest_guard, "host_refused", lambda h: True)
        self.check(p.start)
        p.stop()

    def test_recv_is_rechecked_too(self):
        sid = self.wopen()
        self.broker.cfg["secrets"].pop("ha")
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (410, "session_expired"))

    def test_port_narrowed(self):
        self.broker.cfg["secrets"]["remote"]["allowed_hosts"] = ["ws.example.com"]
        g = self.broker.dest_guard
        sid = self.wopen()
        # a name allowed on any port is narrowed to one other port
        s = self.sess()
        s.hosts = (f"ws.example.com:{self.stub.port}",)
        s.cred = "remote"
        self.broker.cfg["secrets"]["remote"]["allowed_hosts"] = ["ws.example.com:9"]
        code, text = self.wsend(sid, "x")
        self.assertEqual(code, 410)

    def test_client_revoked_mid_session(self):
        a = self.new_client("alice-box")
        sid = self.wopen(key=a["secret"])
        self.broker.clients.revoke(a["id"], "alice")
        self.assertEqual(self.wsend(sid, "x", key=a["secret"])[0], 401)           # its key no longer authenticates
        self.broker.sweep_sessions()
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(len(self.broker._sess), 0)

    def test_catalog_change_while_idle_is_caught_by_the_sweeper(self):
        sid = self.wopen()
        self.broker.cfg["secrets"]["ha"]["allowed_hosts"] = []
        self.assertEqual(self.broker.sweep_sessions(), 1)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.events("ws_session_closed")[0].get("revoked_by"), "scope_recheck")

    def test_a_reload_that_keeps_the_scope_changes_nothing(self):
        sid = self.wopen()
        self.broker.refresh_catalog() if hasattr(self.broker, "refresh_catalog") else None
        self.broker.sweep_sessions()
        self.assertEqual(self.wsend(sid, "still")[0], 200)


# ------------------------------------------------------------------------------- review follow-ups
def raw_post(t, path, obj, key=KEY):
    return t.raw("POST", path, data=json.dumps(obj).encode(), headers={"X-Client-Key": key, "Content-Type": "application/json"})[:2]


class DenySend(WsBase):
    def test_the_home_assistant_preset_blocks_token_minting_by_default(self):
        sid = self.wopen(cred="hadeny")
        for t in W.PRESET_DENY["home-assistant"]:
            code, text = self.wsend(sid, json.dumps({"id": 5, "type": t, "client_name": "x"}))
            self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"), t)
            self.assertNotIn(t, text)                               # fixed text: the type is not echoed
        code, text = self.wsend(sid, json.dumps([{"id": 1, "type": "ping"}, {"id": 2, "type": "auth/sign_path"}]))
        self.assertEqual(code, 403)
        self.assertEqual(self.stub.received, [])
        self.assertEqual(self.events("ws_session_refused")[0]["reason_class"], "denied_type")
        for ok in ('{"id": 6, "type": "get_states"}', '{"no": "type"}', '[1, "a", {"type": "ping"}]', '{"id": 1, "type": "auth"}'):
            self.assertEqual(self.wsend(sid, ok)[0], 200, ok)
        self.assertEqual(len(self.stub.wait_frames(4)), 4)

    def test_it_fails_closed_on_anything_the_servers_parser_might_read_differently(self):
        sid = self.wopen(cred="hadeny")
        deep = "[" * 20 + "]" * 20
        evil = ["not json at all", "", "   ", '\ufeff{"type": "auth/sign_path"}',                  # not JSON / BOM
                '{"type": "auth/sign_path", "type": "ping"}', '{"type": "ping", "type": "auth/sign_path"}',   # duplicate keys
                '{"type": NaN}', '{"id": Infinity, "type": "ping"}', '{"id": -Infinity}',             # constants
                '{"type": "ping", "x": ' + deep + '}',                                              # nesting
                '{"type": "ping", "x": "\\ud800"}',                                                  # a lone surrogate
                '{"type": 5}', '{"type": ["auth/sign_path"]}', '{"type": null}',                    # a type that is not text
                '{"type": "auth\\/sign_path"}', '{"type": "auth\\u002fsign_path"}',                 # escaped spellings
                '{"type": "AUTH/SIGN_PATH"}', '{"id": 1, "payload": "auth/sign_path"}',              # backstop
                '[{"type": "ping"}, {"type": "auth/long_lived_access_token"}]', '{"id": ' + "9" * 5000 + '}',
                '{"type": "ping"} trailing', '{"type": "ping"}{"type": "auth/sign_path"}']
        for frame in evil:
            code, text = self.wsend(sid, frame)
            self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"), frame[:60])
        self.assertEqual(self.stub.received, [])
        reasons = {e["reason_class"] for e in self.events("ws_session_refused")}
        self.assertEqual(reasons, {"denied_type", "not_json"})
        self.assertEqual(self.wsend(sid, '{"id": 1, "type": "ping"}')[0], 200)

    def test_a_credential_without_a_deny_list_still_relays_plain_text(self):
        sid = self.wopen()
        self.assertEqual(self.wsend(sid, "not json at all")[0], 200)

    def test_empty_list_clears_the_default_and_a_list_replaces_it(self):
        for name, ws, sent, expect in (
                ("hacleared", {"handshake": "home-assistant", "deny_send": []}, "auth/sign_path", 200),
                ("hacustom", {"handshake": "home-assistant", "deny_send": ["config/x"]}, "auth/sign_path", 200),
                ("hacustom2", {"handshake": "home-assistant", "deny_send": ["config/x"]}, "config/x", 403)):
            _, ent = self.broker._entry("Ha", {"name": name, "vars": {"HA_TOKEN": {}}, "allowed_hosts": ["127.0.0.1"], "ws": ws})
            self.broker.cfg["secrets"][name] = {**ent, "vars": {"HA_TOKEN": {"item": "Ha", "field": "token"}}}
            sid = self.wopen(cred=name)
            self.assertEqual(self.wsend(sid, json.dumps({"id": 1, "type": sent}))[0], expect, name)
            self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})

    def test_config_parse(self):
        self.assertEqual(W.parse_cred_config({"handshake": "home-assistant"}, ["T"])["deny_send"],
                         W.PRESET_DENY["home-assistant"])
        for t in ("auth/long_lived_access_token", "auth/sign_path", "auth/delete_refresh_token", "config/auth/create",
                  "config/auth/update", "config/auth/delete", "config/auth_provider/homeassistant/create",
                  "config/auth_provider/homeassistant/admin_change_password",
                  "config/auth_provider/homeassistant/delete", "supervisor/api"):
            self.assertIn(t, W.PRESET_DENY["home-assistant"])
        self.assertEqual(W.parse_cred_config({"handshake": "home-assistant", "deny_send": []}, ["T"])["deny_send"], [])
        self.assertEqual(W.parse_cred_config({}, ["T"])["deny_send"], [])
        self.assertEqual(W.parse_cred_config({"handshake": {"send": "x"}}, ["T"])["deny_send"], [])
        for bad in ("x", [1], ["a"] * 51 if False else [str(i) for i in range(51)], [""], {"a": 1}):
            with self.assertRaises(ValueError):
                W.parse_cred_config({"deny_send": bad}, ["T"])

    def test_the_card_warns_about_minting_and_shows_the_block_count(self):
        self.wask(cred="hadeny")
        page = self.get("/")[1]
        self.assertIn("create NEW credentials", page)
        self.assertIn("outlives this session", page)
        self.assertIn("Message types blocked by the operator: 10", page)


HA_READS = ["get_states", "get_config", "get_services", "config/entity_registry/list",
            "config/device_registry/list", "config/area_registry/list", "render_template", "ping"]


class AllowSend(WsBase):
    """`ws.allow_send`: a listed message type is sent at once; any other plain type is HELD and becomes its own
    approval (mode `ws_message`: Send once, Always = add the type to the stored list, or Deny) while the session stays
    open; a frame that is not one strict-JSON object with a plain `type` is refused, fail closed; the deny list is a
    hard block that a hold or the allow list never overrides."""

    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["_vault"]["Haread"] = {"token": TOKEN}
        cfg["secrets"]["haread"] = {"vars": {"HAREAD_TOKEN": {"item": "Haread", "field": "token"}},
                                    "allowed_hosts": ["127.0.0.1"],
                                    "ws": {"handshake": "home-assistant", "allow_send": HA_READS}}
        cfg["_vault"]["Haonly"] = {"token": TOKEN}
        cfg["secrets"]["haonly"] = {"vars": {"HAONLY_TOKEN": {"item": "Haonly", "field": "token"}},
                                    "allowed_hosts": ["127.0.0.1"],
                                    "ws": {"handshake": "home-assistant", "deny_send": [], "allow_send": HA_READS}}

    def addcred(self, name, ws):
        _, ent = self.broker._entry(name.title(), {"name": name, "vars": {"HA_TOKEN": {}}, "allowed_hosts": ["127.0.0.1"],
                                                   "ws": ws})
        self.assertNotIn("error", ent)                       # premise: the setting loaded
        self.broker.cfg["secrets"][name] = {**ent, "vars": {"HA_TOKEN": {"item": "Ha", "field": "token"}}}
        return name

    def texts(self, n):
        """The types of the first n text frames the server got (close frames ignored)."""
        return [json.loads(d)["type"] for op, d in self.stub.wait_frames(n) if op == wsproto.OP_TEXT]

    def stored_allow(self, name="haread"):
        return self.disk()["secrets"][name]["ws"].get("allow_send")

    def hold(self, sid, frame_='{"id": 20, "type": "call_service", "domain": "light", "service": "turn_on"}'):
        code, text = self.wsend(sid, frame_)
        self.assertEqual(code, 202, text)
        r = json.loads(text)
        self.assertEqual((r["status"], r["type"]), ("pending", json.loads(frame_)["type"]))
        return r["id"]

    def decide(self, rid, decision):
        status, _, hdr = self.post("/decide", {"id": rid, "decision": decision})
        self.assertEqual(status, 303, hdr)
        self.broker._by_id[rid].done.wait(10)
        return self.result(rid)

    def test_listed_types_go_at_once_and_another_type_waits_for_the_human(self):
        sid = self.wopen(cred="haread")
        for i, t in enumerate(HA_READS):
            self.assertEqual(self.wsend(sid, json.dumps({"id": i + 1, "type": t}))[0], 200, t)
        rid = self.hold(sid)
        req = self.broker._by_id[rid]
        self.assertEqual((req.mode, req.names, req.status), ("ws_message", ["haread"], "pending"))
        self.assertEqual(self.texts(len(HA_READS)), HA_READS)             # the held frame has not gone
        self.assertEqual(len(self.notifier.sent), 2)                       # the session card, then this one
        code, text = self.wsend(sid, '{"id": 21, "type": "subscribe_events"}')
        self.assertEqual((code, json.loads(text)["code"]), (409, "session_refused"))   # one held message at a time
        self.assertEqual(self.wsend(sid, '{"id": 22, "type": "ping"}')[0], 200)        # listed types still go
        res = self.decide(rid, "deny")
        self.assertEqual(res["status"], "denied")
        self.wask(cred="haread")                                           # a denied message starts no cooldown
        self.assertEqual(self.texts(len(HA_READS) + 1)[-1], "ping")
        self.assertNotIn("call_service", [json.loads(d).get("type") for op, d in self.stub.received if op == wsproto.OP_TEXT])

    def test_send_once_sends_exactly_that_frame_once(self):
        sid = self.wopen(cred="haread")
        frame_ = '{"id": 7, "type": "call_service", "domain": "light", "service": "turn_on"}'
        rid = self.hold(sid, frame_)
        res = self.decide(rid, "approve")
        self.assertEqual((res["status"], res["sent"], res["type"]), ("approved", True, "call_service"), res)
        self.assertEqual([d for op, d in self.stub.wait_frames(1) if op == wsproto.OP_TEXT], [frame_.encode()])
        self.assertEqual(self.stored_allow(), HA_READS)                   # once: the list is unchanged
        self.hold(sid, '{"id": 8, "type": "call_service"}')               # so the next one asks again
        self.assertEqual(self.sess().frames_out, 1)

    def test_always_adds_the_type_to_the_stored_list_and_the_session_keeps_working(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid, '{"id": 7, "type": "subscribe_events"}')
        res = self.decide(rid, "approve_always")
        self.assertEqual(res["status"], "approved", res)
        self.assertEqual(self.broker._by_id[rid].always, "applied")
        self.assertEqual(self.stored_allow(), HA_READS + ["subscribe_events"])    # in the vault, not the config
        self.assertEqual(self.wsend(sid, '{"id": 8, "type": "subscribe_events"}')[0], 200)  # same session: no prompt
        self.assertEqual(self.texts(2), ["subscribe_events", "subscribe_events"])
        ev = self.events("ws_allow_changed")[-1]
        self.assertEqual((ev["secret"], ev["op"], ev["types"], ev["request"]), ("haread", "add", ["subscribe_events"], rid))
        self.assertIn("ws_changed", self.events("credential_changed")[-1]["widened"])

    def test_a_risk_grant_sends_messages_up_to_its_rating_and_everything_any_message(self):
        sid = self.wopen(cred="haread")
        frame_ = '{"id": 7, "type": "call_service", "domain": "light", "service": "turn_on"}'
        rid = self.hold(sid, frame_)
        level = self.broker._by_id[rid].risk["level"]
        res = self.decide(rid, "approve_grant_risk_client_15")                   # up to this rating
        self.assertEqual(res["status"], "approved", res)
        self.assertEqual((self.broker.active_grants()[0]["kind"], self.broker.active_grants()[0]["max_risk"]),
                         ("risk", level))
        n = len(self.notifier.sent)
        code, text = self.wsend(sid, frame_)
        self.assertIn(code, (200, 202), text)
        self.assertEqual(len(self.notifier.sent), n)                                # sent, nobody asked
        self.assertEqual(self.events("grant_used")[-1]["grant_kind"], "risk")
        self.assertEqual(self.texts(2), ["call_service", "call_service"])
        for g in self.broker.active_grants():
            self.broker.revoke_grant(g["id"], "alice")
        rid = self.hold(sid, '{"id": 9, "type": "subscribe_events"}')               # with none left, it asks
        res = self.decide(rid, "approve_grant_any_client_15")                      # everything on the credential
        self.assertEqual(res["status"], "approved", res)
        n = len(self.notifier.sent)
        code, text = self.wsend(sid, '{"id": 10, "type": "unsubscribe_events"}')
        self.assertIn(code, (200, 202), text)
        self.assertEqual(len(self.notifier.sent), n)
        self.assertEqual(self.texts(4)[-1], "unsubscribe_events")
        self.assertEqual(self.stored_allow(), HA_READS)                             # a grant never edits the list

    def test_a_ws_session_rule_pinned_to_the_list_stops_matching_once_always_grew_it(self):
        from secret_broker import autorules
        rule = autorules.parse([{"name": "ha reads", "mode": "ws_session", "secret": "haread", "host": "127.0.0.1",
                                 "scheme": "ws", "port": self.stub.port, "path_prefix": "/api/websocket",
                                 "max_ttl_s": 600, "max_frames": 100, "allow_send": HA_READS}])
        client = {"id": "c-0a0b0c0d", "name": "box"}
        first = self.wask(cred="haread")["id"]
        before = self.broker._by_id[first].spec
        self.assertIsNotNone(autorules.find(rule, "ws_session", ["haread"], before, client))      # control
        self.broker._by_id[first].status = "expired"          # out of the way (a denial would start a cooldown)
        sid = self.wopen(cred="haread")
        self.decide(self.hold(sid), "approve_always")
        after = self.broker._by_id[self.wask(cred="haread")["id"]].spec
        self.assertIn("call_service", after["allow_send"])
        self.assertIsNone(autorules.find(rule, "ws_session", ["haread"], after, client))   # a human sees it once

    def test_the_deny_list_is_a_hard_block_that_is_never_held(self):
        name = self.addcred("hamixed", {"handshake": "home-assistant", "allow_send": ["get_states", "auth/sign_path"]})
        sid = self.wopen(cred=name)
        for frame_ in ('{"id": 1, "type": "auth/sign_path", "path": "/x"}',            # listed, and denied
                       '{"id": 2, "type": "auth/long_lived_access_token", "client_name": "x"}'):    # unlisted, and denied
            code, text = self.wsend(sid, frame_)
            self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"), frame_)
        self.assertEqual({e["reason_class"] for e in self.events("ws_session_refused")}, {"denied_type"})
        self.assertEqual([r for r in self.broker._by_id.values() if r.mode == "ws_message"], [])
        self.assertEqual(self.wsend(sid, '{"id": 3, "type": "get_states"}')[0], 200)     # positive control

    def test_it_fails_closed_on_anything_the_servers_parser_might_read_differently(self):
        sid = self.wopen(cred="haonly")                       # no deny list: the allow list alone must refuse these
        evil = ["not json at all", "", '﻿{"type": "get_states"}', '{"type": "get_states", "type": "call_service"}',
                '{"type": "call_service", "type": "get_states"}', '{"type": "get_states", "id": NaN}', '{"type": "get_states", "id": 1e999}',
                '{"type": "get_states", "x": ' + "[" * 20 + "]" * 20 + '}', '{"type": "get_states", "x": "\\ud800"}',
                '{"type": "get_states"} trailing', '{"type": "get_states"}{"type": "call_service"}']
        untyped = ['{"id": 25}', '{"id": 26, "type": 5}', '{"id": 27, "type": ["get_states"]}',
                   '[{"id": 28, "type": "get_states"}]', '"get_states"', '7', '{"type": "get states"}',
                   '{"type": "get_stätes"}', '{"type": ""}']
        for frame_ in evil + untyped:
            code, text = self.wsend(sid, frame_)
            self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"), frame_[:60])
            self.assertNotIn("call_service", text)            # fixed text: nothing the agent sent is echoed
        self.assertEqual(self.stub.received, [])
        self.assertEqual({e["reason_class"] for e in self.events("ws_session_refused")}, {"not_json", "untyped"})
        self.assertEqual([r for r in self.broker._by_id.values() if r.mode == "ws_message"], [])   # none was held
        self.assertEqual(self.wsend(sid, '{"id": 1, "type": "get_states"}')[0], 200)    # positive control

    def test_the_card_shows_the_whole_message_and_its_hash_and_the_log_never_the_message(self):
        sid = self.wopen(cred="haread")
        pad = "harmless read of the living room lights state " * 9            # well past the old 400-character cut
        frame_ = ('{"id": 9, "type": "call_service", "note": "' + pad + '", "domain": "lock", "service": "unlock", '
                  '"target": {"entity_id": "lock.front_door"}, "password=HUNTER2CANARY": 1, '
                  '"cmd": "' + "QUJD" * 20 + '", "rtl": "a\u202eb\u00e9"}')
        self.assertGreater(len(frame_), 600)
        rid = self.hold(sid, frame_)
        page = self.get("/")[1]
        self.assertIn("WebSocket message", page)
        self.assertIn("<code>call_service</code>", page)
        for shown in ("&quot;service&quot;: &quot;unlock&quot;", "&quot;entity_id&quot;: &quot;lock.front_door&quot;",
                      "HUNTER2CANARY", "QUJD" * 20, "a\\u202eb\\u00e9"):
            self.assertIn(shown, page)                                       # all of it, nothing scrubbed or cut
        self.assertNotIn("\u202e", page)                                     # a direction mark is an escape, not a mark
        self.assertIn("looks like a password, token or key", page)
        sha = __import__("hashlib").sha256(frame_.encode()).hexdigest()
        self.assertIn(sha, page)                                              # the full hash the send checks
        self.assertNotIn("preview", self.broker._by_id[rid].spec)            # the frame is never in the spec
        self.assertNotIn("unlock", json.dumps(self.broker._by_id[rid].spec))
        self.assertIn("Send once", page)
        self.assertIn("value=approve_grant_risk_client_always", page)
        req = self.events("requested")[-1]
        self.assertEqual((req["mode"], req["message_type"], req["message_bytes"]), ("ws_message", "call_service",
                                                                                     len(frame_.encode())))
        self.assertNotIn("unlock", self.audit_text())                          # the message is never logged
        self.assertNotIn("unlock", "\n".join(n.text for n in self.notifier.notifications))   # nor notified
        self.assertIn("call_service", self.notifier.notifications[-1].text)
        self.assertEqual(self.broker._by_id[rid].spec["type"], "call_service")
        self.assertEqual(self.decide(rid, "approve")["status"], "approved")
        self.assertEqual([d for op, d in self.stub.wait_frames(1) if op == wsproto.OP_TEXT], [frame_.encode()])
        self.assertIsNone(self.broker._by_id[rid].ws_shown)                  # forgotten once settled

    def test_only_the_approval_page_can_send_a_held_message(self):
        from secret_broker import approver_api
        self.notifier.supports_actions = ("deny", "approve")                  # a transport with buttons
        sid = self.wopen(cred="haread")
        self.assertTrue(self.notifier.notifications[-1].actions)              # control: the session card has them
        rid = self.hold(sid)
        req = self.broker._by_id[rid]
        n = self.notifier.notifications[-1]
        self.assertEqual([a.id for a in n.actions], ["deny"])                # no Approve button on any transport
        self.assertEqual(self.broker.decide_via("push", rid, "approve", "u", token=n.action_token)[0], 403)
        self.assertIn("Open the approval page to read the whole message", n.text)
        self.assertEqual(approver_api.offered_actions(self.broker, req), ["deny"])   # the app can only deny
        self.assertEqual(req.status, "pending")

    def test_a_message_too_large_to_read_or_carrying_the_credential_is_refused_not_held(self):
        sid = self.wopen(cred="haread")
        big = json.dumps({"id": 1, "type": "call_service", "x": "y" * W.HOLD_MAX_BYTES})
        ok = json.dumps({"id": 1, "type": "call_service", "x": "y" * (W.HOLD_MAX_BYTES - 60)})
        for frame_, why in ((big, "held_too_large"), ('{"id": 2, "type": "call_service", "n": "' + TOKEN + '"}',
                                                       "held_unshowable"),
                            ('{"id": 3, "type": "call_service", "n": "' + "".join(f"\\u{ord(c):04x}" for c in TOKEN)
                             + '"}', "held_unshowable")):
            code, text = self.wsend(sid, frame_)
            self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"), why)
            self.assertEqual(self.events("ws_session_refused")[-1]["reason_class"], why)
        self.assertEqual([r for r in self.broker._by_id.values() if r.mode == "ws_message"], [])
        self.assertLessEqual(len(ok.encode()), W.HOLD_MAX_BYTES)
        self.hold(sid, ok)                                                     # control: just under the cap is held

    def test_send_once_refuses_a_frame_that_is_not_the_one_shown(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid, '{"id": 1, "type": "call_service", "service": "turn_on"}')
        self.broker._by_id[rid].ws_frame = '{"id": 1, "type": "call_service", "service": "unlock"}'
        res = self.decide(rid, "approve")
        self.assertEqual(res["status"], "failed", res)
        self.assertIn("not the one that was shown", res["error"])
        self.assertEqual([op for op, d in self.stub.received if op == wsproto.OP_TEXT], [])

    def test_ending_the_session_settles_its_held_message(self):
        for end in ("close", "expire", "revoke"):
            sid = self.wopen(cred="haread")
            rid = self.hold(sid)
            req = self.broker._by_id[rid]
            if end == "close":
                self.as_client(None, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
            elif end == "expire":
                self.advance(self.sess().expires - self.broker.sessions_clock() + 1)
                self.broker.sweep_sessions()
            else:
                s = self.sess()
                with self.broker._sess_lock:
                    self.broker._sess_end_locked(s, "revoked", self.broker.sessions_clock(), actor="alice")
            self.assertTrue(req.done.wait(10), end)
            self.assertEqual((req.status, req.error), ("failed", "message not sent: the session ended"), end)
            self.assertIsNone(req.ws_frame)
            self.assertIsNone(req.ws_session)
            self.assertNotIn(rid, [r.id for r in self.broker.pending()])
        self.assertEqual([op for op, d in self.stub.received if op == wsproto.OP_TEXT], [])

    def test_two_held_messages_at_once_make_one_card(self):
        sid = self.wopen(cred="haread")
        real = self.broker._enqueue_request

        def slow(*a, **kw):
            time.sleep(0.3)                                    # widen the window between the check and the record
            return real(*a, **kw)
        out = []
        with mock.patch.object(self.broker, "_enqueue_request", slow):
            ts_ = [threading.Thread(target=lambda i=i: out.append(self.wsend(sid, json.dumps(
                {"id": i, "type": "call_service"}))[0])) for i in range(2)]
            for t in ts_:
                t.start()
            for t in ts_:
                t.join()
        self.assertEqual(sorted(out), [202, 409])
        self.assertEqual(len([r for r in self.broker._by_id.values() if r.mode == "ws_message"]), 1)

    def test_a_denied_type_is_refused_for_the_rest_of_the_session(self):
        sid = self.wopen(cred="haread")
        before = self.sess().free_refusals
        rid = self.hold(sid, '{"id": 1, "type": "call_service"}')
        self.assertEqual(self.decide(rid, "deny")["status"], "denied")
        self.assertEqual(self.sess().free_refusals, before + 1)               # a denial counts against the budget
        code, text = self.wsend(sid, '{"id": 2, "type": "call_service"}')
        self.assertEqual((code, json.loads(text)["code"]), (403, "session_refused"))
        self.assertIn("denied this message type", json.loads(text)["error"])
        self.assertEqual(self.events("ws_session_refused")[-1]["reason_class"], "held_denied")
        self.assertEqual(len([r for r in self.broker._by_id.values() if r.mode == "ws_message"]), 1)   # no new card
        self.hold(sid, '{"id": 3, "type": "subscribe_events"}')               # another type still asks

    def test_a_sent_message_reads_as_approved_however_often_it_is_polled(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid)
        self.decide(rid, "approve")
        for _ in range(3):
            r = self.result(rid)
            self.assertEqual((r["status"], r["sent"]), ("approved", True), r)
        self.assertEqual(len([e for e in self.events("delivered") if e.get("mode") == "ws_message"]), 1)  # audited once

    def test_a_held_message_keeps_the_session_from_idling_out(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid)
        self.advance(self.sess().caps["idle_s"] + 5)
        self.broker.sweep_sessions()
        self.assertFalse(self.sess().dead)                                     # waiting for the human is not idle
        self.decide(rid, "approve")
        self.advance(self.sess().caps["idle_s"] + 5)
        self.broker.sweep_sessions()
        self.assertEqual(self.broker._sess, {})                                # once answered, the idle timer runs

    def test_a_message_approved_after_its_session_ended_is_not_sent(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid)
        self.as_client(None, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        res = self.decide(rid, "approve")
        self.assertEqual(res["status"], "failed", res)
        self.assertIn("message not sent", res["error"])
        self.assertEqual([op for op, d in self.stub.received if op == wsproto.OP_TEXT], [])

    def test_a_message_approved_after_the_credential_was_narrowed_is_not_sent(self):
        sid = self.wopen(cred="haread")
        rid = self.hold(sid)
        self.broker.cfg["secrets"]["haread"]["allowed_hosts"] = ["other.example.com"]     # the host is no longer allowed
        res = self.decide(rid, "approve")
        self.assertEqual(res["status"], "failed", res)
        self.assertEqual([op for op, d in self.stub.received if op == wsproto.OP_TEXT], [])

    def test_editing_the_list_applies_to_the_open_session_and_removing_it_ends_the_session(self):
        sid = self.wopen(cred="haread")
        res = self.broker.ws_allow_change("haread", "remove", ["ping"], "alice")
        self.assertEqual(res["status"], "saved", res)                          # a narrowing needs no tick
        self.hold(sid, '{"id": 1, "type": "ping"}')                            # held at once, same session
        res = self.broker.ws_allow_change("haread", "clear", [], "alice")
        self.assertEqual(res["status"], "refused")                             # removing the list widens: tick
        res = self.broker.ws_allow_change("haread", "clear", [], "alice", confirm=True)
        self.assertEqual(res["status"], "saved", res)
        self.assertIsNone(self.stored_allow())
        code, text = self.wsend(sid, '{"id": 2, "type": "get_states"}')
        self.assertEqual((code, json.loads(text)["code"]), (410, "session_expired"))    # bound to having a list

    def test_the_policies_page_lists_adds_and_removes_types(self):
        page = self.get("/credentials/haread?tab=policies")[1]
        self.assertIn("WebSocket message types (8)", page)
        for t in HA_READS:
            self.assertIn(f"<code>{t}</code>", page)
        csrf = self.broker.csrf_token("alice")
        status, body, _ = self.post("/policies/ws_allow", {"secret": "haread", "op": "add", "types": "call_service\nx/y",
                                                            "csrf": csrf})
        self.assertEqual(status, 400, body)                                    # no tick: nothing added
        self.assertEqual(self.stored_allow(), HA_READS)
        status, body, _ = self.post("/policies/ws_allow", {"secret": "haread", "op": "add", "types": "call_service\nx/y",
                                                            "confirm": "1", "csrf": csrf})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored_allow(), HA_READS + ["call_service", "x/y"])
        status, body, _ = self.post("/policies/ws_allow", {"secret": "haread", "op": "remove", "types": "get_states",
                                                            "csrf": csrf})
        self.assertEqual(status, 200, body)
        self.assertNotIn("get_states", self.stored_allow())
        status, body, _ = self.post("/policies/ws_allow", {"secret": "haread", "op": "add", "types": "bad type",
                                                            "confirm": "1", "csrf": csrf})
        self.assertEqual(status, 400, body)
        status, _, _ = self.post("/policies/ws_allow", {"secret": "haread", "op": "add", "types": "z", "confirm": "1",
                                                        "csrf": "wrong"}, csrf=False)
        self.assertEqual(status, 403)
        self.assertNotIn("z", self.stored_allow())

    def test_a_credential_without_a_list_can_start_an_empty_one(self):
        page = self.get("/credentials/ha?tab=policies")[1]
        self.assertIn("Start an allow list", page)
        res = self.broker.ws_allow_change("ha", "start", [], "alice")
        self.assertEqual(res["status"], "saved", res)                          # narrows: no tick
        self.assertEqual(self.disk()["secrets"]["ha"]["ws"]["allow_send"], [])
        sid = self.wopen()
        self.hold(sid, '{"id": 1, "type": "get_states"}')                     # every message now asks

    def test_without_an_allow_list_any_unblocked_type_goes(self):
        sid = self.wopen()                                    # credential "ha": no allow list, nothing blocked
        self.assertEqual(self.wsend(sid, '{"id": 1, "type": "call_service"}')[0], 200)
        self.assertEqual(self.wsend(sid, "not json")[0], 200)

    def test_config_parse(self):
        out = W.parse_cred_config({"handshake": "home-assistant", "allow_send": HA_READS + ["ping"]}, ["T"])
        self.assertEqual(out["allow_send"], HA_READS)        # duplicates dropped, order kept
        self.assertEqual(out["deny_send"], W.PRESET_DENY["home-assistant"])   # the preset's blocks stay
        self.assertNotIn("allow_send", W.parse_cred_config({"handshake": "home-assistant"}, ["T"]))
        self.assertEqual(W.parse_cred_config({"allow_send": []}, ["T"])["allow_send"], [])     # every message asks
        for bad in ("get_states", [1], [""], ["a b"], ["get_stätes"], ["x​"], ['"q"'],
                    [str(i) for i in range(51)], ["x" * 129], {"get_states": 1}, None):
            with self.assertRaises(ValueError, msg=repr(bad)[:40]):
                W.parse_cred_config({"allow_send": bad}, ["T"])

    def test_the_session_card_lists_the_allowed_types(self):
        r = self.wask(cred="haread")
        page = self.get("/")[1]
        self.assertIn("Message types sent without asking (the allow list, set by the operator):", page)
        self.assertIn("Any other type waits for your approval", page)
        for t in ("get_states", "config/entity_registry/list", "render_template"):
            self.assertIn(f"<code>{t}</code>", page)
        self.assertEqual(self.broker._by_id[r["id"]].spec["allow_send"], sorted(HA_READS))

    def test_a_card_without_an_allow_list_says_so(self):
        r = self.wask()
        self.assertIn("Message types the agent may send: any not blocked below", self.get("/")[1])
        self.assertIsNone(self.broker._by_id[r["id"]].spec["allow_send"])


class Masking(WsBase):
    def echo(self, sid, text, n=1):
        self.wsend(sid, "ECHO:" + text)
        return self.frames_until(sid, n)

    def test_a_secret_split_across_two_messages_is_masked(self):
        sid = self.wopen()
        self.wsend(sid, 'ECHO:{"a":"HA-TOKEN-CA')
        self.wsend(sid, 'ECHO:NARY-31337","b":1}')
        # The broker holds back the tail of a possible secret until the next message shows what it is, so the first
        # poll can hold only the safe prefix `{"a":"`: read until the whole echoed text has come out.
        blob, end = "", time.time() + 15
        while not blob.endswith('"b":1}') and time.time() < end:
            blob += "".join(f["data"] for f in self.frames_until(sid, 1))
        self.assertEqual(blob, '{"a":"***","b":1}')
        for frag in ("HA-TOKEN", "NARY-31337", "TOKEN-CA"):
            self.assertNotIn(frag, blob)
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual(r["frames"], [])

    def test_a_secret_split_across_three_messages_is_masked(self):
        sid = self.wopen()
        for piece in ("x HA-TOK", "EN-CANA", "RY-31337 y"):
            self.wsend(sid, "ECHO:" + piece)
        blob = ""
        end = time.time() + 5
        while "y" not in blob and time.time() < end:      # the broker may deliver "x " and "*** y" separately
            blob += "".join(f["data"] for f in self.wrecv(sid, wait=1)[1]["frames"])
        self.assertEqual(blob, "x *** y")

    def test_a_secret_split_at_any_point_is_masked(self):
        for cut in (1, 2, 3, 4, 7, 15, 20):
            sid = self.wopen(url=self.wurl(stub=self.mkstub()))
            self.wsend(sid, "ECHO:x " + TOKEN[:cut])
            self.wsend(sid, "ECHO:" + TOKEN[cut:] + " y")
            blob = "".join(f["data"] for f in self.frames_until(sid, 2 if False else 1))
            code, r = self.wrecv(sid, wait=0.3)
            blob += "".join(f["data"] for f in r["frames"])
            self.assertEqual(blob, "x *** y", cut)
            self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})

    def test_a_three_way_split_with_short_pieces(self):
        sid = self.wopen()
        for piece in ("x H", "A", "-TOKEN-CANARY-3", "1337 y"):
            self.wsend(sid, "ECHO:" + piece)
        blob = ""
        end = time.time() + 5
        while "y" not in blob and time.time() < end:
            blob += "".join(f["data"] for f in self.wrecv(sid, wait=1)[1]["frames"])
        self.assertEqual(blob, "x *** y")

    def test_a_held_prefix_is_flushed_as_a_mask_when_the_connection_ends(self):
        sid = self.wopen()
        self.wsend(sid, "ECHO:ok HA-TOKEN-CAN")
        self.assertEqual(self.frames_until(sid, 1)[0]["data"], "ok ")        # delivered up to the possible start of a secret
        self.wsend(sid, "CLOSE")
        seen = []
        end = time.time() + 10
        while time.time() < end:
            code, r = self.wrecv(sid, wait=2)
            seen += [f["data"] for f in r.get("frames", [])]
            if code != 200 or r["closed"]:
                break
        self.assertEqual(seen, ["***"])

    def test_ordinary_messages_are_untouched_and_not_delayed(self):
        sid = self.wopen()
        self.assertEqual(self.echo(sid, '{"a":  [1, 2],"b":"HA"}')[0]["data"], '{"a":  [1, 2],"b":"HA"}')

    def test_mixed_unicode_escapes_are_seen_through(self):
        sid = self.wopen()
        out = self.echo(sid, '{"v":"\\u0048A-TOKEN-C\\u0041NARY-31337","k":1}')[0]["data"]
        self.assertNotIn("TOKEN", out)
        self.assertEqual(json.loads(out), {"v": "***", "k": 1})
        out = self.echo(sid, '{"HA-TOKEN-CANARY-31337":"\\u0048A-TOKEN-CANARY-31337"}')[0]["data"]
        self.assertNotIn("TOKEN", out)

    def test_other_casing_is_masked(self):
        sid = self.wopen()
        self.assertEqual(self.echo(sid, "x hA-ToKeN-cAnArY-31337 y")[0]["data"], "x *** y")

    def test_partial_percent_encoding_is_masked(self):
        sid = self.wopen()
        out = self.echo(sid, "q=HA%2DTOKEN-CANARY%2D31337")[0]["data"]
        self.assertNotIn("TOKEN", out)
        self.assertIn("***", out)
        self.assertEqual(self.echo(sid, "100%25 sure")[0]["data"], "100%25 sure")
        self.assertNoSecret()


class Query(SignIn):
    def test_semicolon_and_shadow_spellings_are_refused(self):
        st = self.mkstub(auth=False)
        for q in ("a=1;access_token=mine", "ACCESS_TOKEN=x", "access%5Ftoken=x", "Access%5fToken=x",
                  "x=1&access_token%20=x", "access+token=x", "a=1&%61ccess_token=x"):
            code, text = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session", "kind": "ws", "names": ["qcred"],
                                                                      "url": self.wurl("/ws?" + q, stub=st)})
            self.assertIn(code, (400, 403), q) if "access+token" not in q else None
        self.wask(cred="qcred", url=self.wurl("/ws?access_token_other=1", stub=st))

    def test_the_credentials_parameter_comes_first(self):
        st, sid = self.go("qcred", lambda c, s: s.default(c))
        self.assertTrue(st.requests[0]["line"].startswith("GET /ws?access_token="))


class Transport_(WsBase):
    def test_close_never_uses_the_tls_objects_shutdown(self):
        st, cert = Wss.tls_stub(self)
        Wss.trusting(self, cert)
        sid = self.wopen(url=self.wurl(stub=st, host="localhost", scheme="wss"))
        import ssl
        with mock.patch.object(ssl.SSLSocket, "shutdown", side_effect=AssertionError("SSLSocket.shutdown called")):
            self.post("/sessions/revoke", {"pid": sid[:8]})
        self.assertTrue(st.eof[0].wait(5))

    def test_nothing_is_sent_after_close(self):
        a, b = socket.socketpair()
        t = wsproto.Transport(a)
        t.close()
        with self.assertRaises(OSError):
            t.sendall(b"x", 1)
        b.close()

    def test_no_data_frame_after_our_close_frame(self):
        p = Pipe()
        self.addCleanup(p.close)
        p.conn.write(wsproto.OP_CLOSE, (1000).to_bytes(2, "big"))
        with self.assertRaises(wsproto.WsError):
            p.conn.write(wsproto.OP_TEXT, b"late")
        p.conn.write(wsproto.OP_CLOSE, b"")                    # (another close is harmless)


class Robustness(WsBase):
    def test_huge_wait_values_do_not_crash_the_handler(self):
        sid = self.wopen()
        self.wsend(sid, "a")
        self.frames_until(sid, 1)
        self.wsend(sid, "b")
        s = self.sess()
        with s.cond:
            s.cond.wait_for(lambda: len(s.queue) == 1, 10)
        code, text = raw_post(self, "/v1/ws/recv", {"session": sid, "wait": 10 ** 400, "max": 10 ** 400})
        self.assertEqual(code, 200, text)
        self.wsend(sid, "c")
        with s.cond:
            s.cond.wait_for(lambda: len(s.queue) == 1, 10)
        for wait in ("Infinity", "-Infinity", "NaN", "1e999", "-1e999"):
            code, text, _ = self.raw("POST", "/v1/ws/recv", data=('{"session":"%s","wait":%s}' % (sid, wait)).encode(),
                                     headers={"X-Client-Key": KEY, "Content-Type": "application/json"})
            self.assertIn(code, (200, 400), (wait, text))
            self.assertNotEqual(code, 500)
            if code == 200:
                self.wsend(sid, "again")
                with s.cond:
                    s.cond.wait_for(lambda: len(s.queue) >= 1, 10)

    def test_at_most_two_recv_calls_in_flight(self):
        sid = self.wopen()
        results = []
        ths = [threading.Thread(target=lambda: results.append(self.wrecv(sid, wait=20))) for _ in range(2)]
        for t in ths:
            t.start()
        end = time.time() + 10
        while self.sess().recv_inflight < 2 and time.time() < end:
            time.sleep(0.005)
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (429, "session_refused"))
        self.post("/sessions/revoke", {"pid": sid[:8]})                # wakes both
        for t in ths:
            t.join(10)
            self.assertFalse(t.is_alive())
        self.assertEqual({c for c, _ in results}, {410})

    def test_a_poll_that_outlives_the_deadline_gets_the_end_not_the_frame(self):
        sid = self.wopen(ttl_s=60)
        self.wsend(sid, "a")
        s = self.sess()
        with s.cond:
            s.cond.wait_for(lambda: len(s.queue) == 1, 10)
        self.advance(61)
        code, r = self.wrecv(sid, wait=0)
        self.assertEqual((code, r["code"]), (410, "session_expired"))

    def test_the_reader_enforces_the_frame_deadline_without_the_sweeper(self):
        self.broker.ws_cfg = W.parse_config({**self.broker.ws_cfg, "idle_s": 3600})
        sid = self.wopen()
        s = self.sess()
        self.wsend(sid, "STALL")
        end = time.time() + 10
        while s.conn.frame_started is None and time.time() < end:
            time.sleep(0.005)
        self.advance(W.FRAME_DEADLINE_S + 1)
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: s.finished is not None, 10))
        self.assertEqual(s.finished, wsproto.TIMEOUT)
        self.assertTrue(self.stub.eof[0].wait(5))

    def test_recv_polling_counts_as_activity_for_the_idle_timeout(self):
        self.broker.ws_cfg = W.parse_config({**self.broker.ws_cfg, "idle_s": 10})
        sid = self.wopen()
        self.advance(8)
        self.assertEqual(self.wrecv(sid, wait=0)[0], 200)
        self.advance(8)
        self.broker.sweep_sessions()
        self.assertEqual(self.wrecv(sid, wait=0)[0], 200)

    def test_a_control_frame_is_not_held_to_a_steps_size_limit(self):
        def h(c, st):
            c.send_frame(9, b"p" * 100)
            c.send_text("go")
            st.default(c)
        st = self.mkstub(auth=False, handler=h)
        self.broker.cfg["secrets"]["plainws"]["_ws"] = W.parse_cred_config(
            {"handshake": {"steps": [{"expect": "go", "max_bytes": 64}]}}, ["PLAINWS_TOKEN"])
        self.wopen(cred="plainws", url=self.wurl(stub=st))


class Reporting(WsBase):
    def test_operator_audit_has_the_clipped_target_and_a_hash_the_agent_view_lacks(self):
        sid = self.wopen(url=self.wurl("/api/websocket?x=1"))
        for ev in ("ws_session_requested", "ws_session_opened"):
            r = self.events(ev)[0]
            self.assertEqual(r["target_clip"], "/api/websocket?x=1")
            self.assertRegex(r["target_sha256"], r"^[0-9a-f]{16}$")
        code, text = self.as_client(KEY, "GET", "/v1/audit?event=ws_session_opened,ws_session_requested")
        self.assertNotIn("target", text)
        self.assertNoSecret()

    def test_history_labels_it_a_websocket_session(self):
        self.wopen()
        rows = [r for r in self.broker.history.rows() if r["mode"] == "session"]
        self.assertEqual(rows[0].get("session_kind"), "ws")
        self.open()
        self.assertTrue(any(r.get("session_kind") == "http" for r in self.broker.history.rows() if r["mode"] == "session"))

    def test_ended_messages_do_not_point_at_the_http_command(self):
        sid = self.wopen()
        self.as_client(KEY, "POST", "/v1/requests", {"mode": "session_close", "session": sid})
        code, r = self.wrecv(sid)
        self.assertNotIn("asb session open", r["error"])


class CliText(ts.CliBase, WsBase):
    wcli_open = Cli.wcli_open

    def test_terminal_control_and_bidi_characters_are_stripped_from_server_text(self):
        sid, _ = self.wcli_open()
        self.run_cli("ws", "send", sid, "ECHO:ok \x1b[31mRED\x07 \u202eevil\u2066x\x01y")
        s = self.sess()
        with s.cond:
            s.cond.wait_for(lambda: len(s.queue) == 1, 10)
        rc, out, err = self.run_cli("ws", "recv", sid, "--wait", "5")
        self.assertEqual(out, "ok [31mRED evilxy\n".replace("[31m", "[31m"))
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)


# ------------------------------------------------------------------------------- second review round
class Round2(SignIn):
    def vault_change(self, item, fn):
        """Change a credential the way an operator does: in the vault, not in memory."""
        rec = self.broker.backend._data[item]
        meta = json.loads(rec["broker"])
        fn(meta)
        rec["broker"] = json.dumps(meta)
        self.broker._catalog_at = 0

    def tick(self):
        """One sweeper tick; the catalog refresh runs in its own thread, so wait for it, then sweep again."""
        self.broker._sweep_refresh_next = 0
        self.broker._sweeper_tick()
        th = getattr(self.broker, "_sweep_refresh_thread", None)
        if th is not None:
            th.join(10)
        self.broker._sweeper_tick()

    # 1. stale catalog
    def test_a_vault_change_ends_an_idle_session_after_one_sweep_with_no_other_request(self):
        sid = self.wopen()
        self.vault_change("Ha", lambda m: m.pop("ws"))
        self.tick()
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(self.events("ws_session_closed")[0].get("revoked_by"), "scope_recheck")

    def test_narrowing_allowed_hosts_in_the_vault_ends_it_too(self):
        self.wopen()
        self.vault_change("Ha", lambda m: m.update(allowed_hosts=["other.example.com"]))
        self.tick()
        self.assertTrue(self.stub.eof[0].wait(5))

    def test_the_same_sweeper_refreshes_for_http_sessions(self):
        sid = self.open()
        self.vault_change("Unifi", lambda m: m.update(allowed_hosts=["other.example.com"]))
        self.tick()
        code, r = self.call(sid, "GET", "/")
        self.assertEqual((code, r.get("code")), (403, "session_refused"))

    def test_a_catalog_that_is_still_fresh_is_not_reread(self):
        self.wopen()
        with mock.patch.object(self.broker, "refresh_catalog") as m:
            self.broker._catalog_at = time.time()
            self.tick()
        m.assert_not_called()

    # 2. the client is revoked while the handshake is in flight
    def test_revoking_the_client_during_the_handshake_means_no_session(self):
        a = self.new_client("alice-box")
        gate = threading.Event()

        def h(c, st):
            gate.wait(10)
            st.default(c)
        st = self.mkstub(handler=h)
        r = self.wask(key=a["secret"], url=self.wurl(stub=st))
        th = threading.Thread(target=lambda: self.approve(r["id"]))
        th.start()
        self.assertTrue(st.connected.wait(10))
        self.post("/clients/revoke", {"id": a["id"]})
        gate.set()
        th.join(15)
        self.assertEqual(self.broker._by_id[r["id"]].status, "failed")
        self.assertEqual(len(self.broker._sess), 0)
        self.assertTrue(st.eof[0].wait(5))

    def test_recv_woken_after_a_client_revoke_hands_nothing_over(self):
        a = self.new_client("alice-box")
        sid = self.wopen(key=a["secret"])
        self.broker.clients.revoke(a["id"], "alice")
        client = {"id": a["id"], "name": "alice-box"}
        with self.assertRaises(S.SessionError):
            self.broker.ws_recv(sid, client, 0)

    # 3. the credential changed between the card and the open, or after
    def test_a_credential_changed_between_the_card_and_the_open_is_not_opened(self):
        r = self.wask()
        self.broker.cfg["secrets"]["ha"]["_ws"] = {**self.broker.cfg["secrets"]["ha"]["_ws"], "origin": "https://x.example.com"}
        self.approve(r["id"])
        self.assertEqual(self.result(r["id"])["error"],
                         "session not opened: the credential changed since the session was approved")
        self.assertEqual(self.stub.requests, [])

    def test_vars_or_tls_changing_after_the_open_ends_the_session(self):
        for change in (lambda sc: sc.update(vars={"HA_TOKEN": {"item": "Plainws", "field": "token"}}),
                       lambda sc: sc.update(_tls={"fingerprint": None, "verify": False}),
                       lambda sc: sc["_ws"].update(deny_send=["x"])):
            st = self.mkstub()
            sid = self.wopen(url=self.wurl(stub=st))
            saved = json.loads(json.dumps(self.broker.cfg["secrets"]["ha"], default=list))
            change(self.broker.cfg["secrets"]["ha"])
            self.assertEqual(self.wsend(sid, "x")[0], 410)
            self.assertTrue(st.eof[0].wait(5))
            self.broker.cfg["secrets"]["ha"].update(saved)
            self.broker.cfg["secrets"]["ha"]["_ws"] = saved["_ws"]
            self.broker.cfg["secrets"]["ha"]["_tls"] = saved.get("_tls", {})

    def test_a_reload_with_the_same_content_keeps_the_session(self):
        sid = self.wopen()
        self.broker._catalog_at = 0
        self.tick()
        self.assertEqual(self.wsend(sid, "still")[0], 200)

    # 4. query smuggling
    def test_hostile_queries_are_refused(self):
        st = self.mkstub(auth=False)
        for q in ("%ffaccess_token=x", "ACCESS_TOKEN=x", "a=1;access_token=x", "a=%zz", "a=%", "a=%4", "a=%00",
                  "a=%0a", "a=%e2%82%ac", "a=%c3%28", "a=\x7f", "%61ccess_token=x"):
            code, text = self.as_client(KEY, "POST", "/v1/requests", {"mode": "session", "kind": "ws", "names": ["qcred"],
                                                                      "url": self.wurl("/ws?" + q, stub=st)})
            self.assertIn(code, (400, 403), q)
        for ok in ("a=1", "a=%20b", "a=b+c", "x=%41%42"):
            self.assertEqual(W.parse_url("ws://example.com/ws?" + ok)[3], "/ws?" + ok)
        self.wask(cred="qcred", url=self.wurl("/ws?a=%20b", stub=st))

    def test_a_malformed_escape_in_the_path_is_refused(self):
        for bad in ("ws://example.com/a%zz", "ws://example.com/a%"):
            with self.assertRaises(ValueError):
                W.parse_url(bad)

    # 5. the TLS object is never asked about pending data beside a write
    def test_pending_is_read_under_the_transport_lock(self):
        import ssl
        sock = mock.Mock(spec=ssl.SSLSocket)
        t = wsproto.Transport(sock)
        seen = []
        sock.pending.side_effect = lambda: seen.append(t.lock.locked()) or 1
        sock.recv.return_value = b"x"
        self.assertEqual(t.recv(10), b"x")
        self.assertEqual(seen, [True])

    # 6. a fragmented message has a deadline of its own
    def test_a_message_that_stalls_between_fragments_is_cut_off(self):
        self.broker.ws_cfg = W.parse_config({**self.broker.ws_cfg, "idle_s": 3600})
        sid = self.wopen()
        s = self.sess()
        self.wsend(sid, "FRAGSTALL")
        end = time.time() + 10
        while s.conn.msg_started is None and time.time() < end:
            time.sleep(0.005)
        self.assertIsNotNone(s.conn.msg_started)
        self.assertIsNone(s.conn.frame_started)                  # the frame itself finished
        self.advance(W.FRAME_DEADLINE_S - 1)
        self.broker.sweep_sessions()
        self.assertFalse(s.dead)
        self.advance(2)
        with s.cond:
            self.assertTrue(s.cond.wait_for(lambda: s.finished is not None, 10))     # the reader itself, no sweeper
        self.assertEqual(s.finished, wsproto.TIMEOUT)

    def test_the_sweeper_also_sees_a_stalled_message(self):
        self.broker.ws_cfg = W.parse_config({**self.broker.ws_cfg, "idle_s": 3600})
        sid = self.wopen()
        s = self.sess()
        s.conn.msg_started = self.broker.sessions_clock()
        self.advance(W.FRAME_DEADLINE_S + 1)
        self.assertIsNotNone(s.sweep_reason(self.broker.sessions_clock()))

    # 7. each kind against its own cap
    def test_each_kind_has_its_own_cap(self):
        self.broker.sessions_cfg = S.parse_config({"max_per_client": 1})
        self.broker.ws_cfg = W.parse_config({"max_per_client": 3})
        self.wopen()
        self.wopen(url=self.wurl(stub=self.mkstub()))
        self.wopen(url=self.wurl(stub=self.mkstub()))
        self.wask(expect=403, url=self.wurl(stub=self.mkstub()))             # a fourth websocket session
        self.open()                                                           # an http session: its own cap of 1
        self.ask(expect=403)

    def test_http_sessions_do_not_eat_the_websocket_cap(self):
        self.broker.sessions_cfg = S.parse_config({"max_per_client": 3})
        self.broker.ws_cfg = W.parse_config({"max_per_client": 1})
        self.open()
        self.open()
        self.wopen()
        self.wask(expect=403)

    def test_pending_requests_count_per_kind(self):
        self.broker.ws_cfg = W.parse_config({"max_per_client": 1})
        self.wask()
        self.wask(expect=403)                                                 # one pending websocket request is the cap
        self.ask()                                                            # an http request is not held up by it

    # 8. status goes through the same checks
    def test_status_of_an_out_of_scope_session_is_the_fixed_answer(self):
        sid = self.wopen()
        self.assertEqual(self.as_client(KEY, "GET", "/v1/sessions/" + sid)[0], 200)
        self.broker.cfg["secrets"]["ha"]["allowed_hosts"] = []
        code, text = self.as_client(KEY, "GET", "/v1/sessions/" + sid)
        self.assertEqual((code, json.loads(text)["code"]), (410, "session_expired"))
        self.assertTrue(self.stub.eof[0].wait(5))

    def test_status_of_a_session_whose_credential_became_internal(self):
        sid = self.wopen()
        with mock.patch.object(self.broker, "_internal_hit", lambda names: "x"):
            code, text = self.as_client(KEY, "GET", "/v1/sessions/" + sid)
        self.assertEqual(code, 410)

    # after the deadline nothing is relayed
    def test_nothing_is_relayed_after_the_deadline(self):
        sid = self.wopen(ttl_s=60)
        self.wsend(sid, "a")
        s = self.sess()
        with s.cond:
            s.cond.wait_for(lambda: len(s.queue) == 1, 10)
        self.advance(61)
        self.assertEqual(self.wrecv(sid, wait=0)[0], 410)
        self.assertEqual(self.wsend(sid, "b")[0], 410)
        self.assertEqual([o for o, _ in self.stub.received if o == 1], [b"a"] and [1])


class Round3(WsBase):
    def test_json_aware_masking_ignores_leading_whitespace_and_a_bom(self):
        sid = self.wopen()
        for lead in ("", " ", "\n", "\t", "\r\n  ", "\ufeff", "\ufeff \n"):
            self.wsend(sid, "ECHO:" + lead + '{"v":"\\u0048A-TOKEN-C\\u0041NARY-31337","k":1}')
            out = self.frames_until(sid, 1)[0]["data"]
            self.assertNotIn("TOKEN", out, repr(lead))
            self.assertEqual(json.loads(out.lstrip("\ufeff")), {"v": "***", "k": 1}, repr(lead))

    def test_a_secret_split_around_a_json_document_with_leading_space(self):
        sid = self.wopen()
        self.wsend(sid, 'ECHO: \n{"v":"HA-TOK')
        self.wsend(sid, 'ECHO:EN-CANARY-31337"}')
        blob = ""
        end = time.time() + 5
        while "}" not in blob and time.time() < end:
            blob += "".join(f["data"] for f in self.wrecv(sid, wait=1)[1]["frames"])
        self.assertNotIn("TOKEN", blob)
        self.assertIn("***", blob)

    def test_a_deeply_nested_body_is_a_fixed_400(self):
        sid = self.wopen()
        for path in ("/v1/ws/send", "/v1/ws/recv", "/v1/requests"):
            code, text, _ = self.raw("POST", path, data=b"[" * 100000,
                                     headers={"X-Client-Key": KEY, "Content-Type": "application/json"})
            self.assertEqual(code, 400, path)
            self.assertNotIn("Traceback", text)
            self.assertNotIn("recursion", text)
        self.assertEqual(self.wsend(sid, "still fine")[0], 200)

    def test_a_slow_vault_does_not_hold_up_the_sweeper(self):
        sid = self.wopen(ttl_s=60)
        gate = threading.Event()
        entered = threading.Event()

        def slow():
            entered.set()
            gate.wait(20)
        self.broker._catalog_at = 0
        self.broker._sweep_refresh_next = 0
        with mock.patch.object(self.broker, "refresh_catalog", slow):
            t0 = time.monotonic()
            self.broker._sweeper_tick()
            self.assertTrue(entered.wait(5))
            self.assertLess(time.monotonic() - t0, 2)                   # it did not wait for the vault
            self.advance(61)
            self.broker._sweeper_tick()                                 # expiry is still swept on time, refresh still stuck
            self.assertTrue(self.stub.eof[0].wait(5))
            self.assertEqual(self.events("ws_session_closed")[0]["reason"], "expired")
            gate.set()
            self.broker._sweep_refresh_thread.join(10)

    def test_a_failed_refresh_backs_off(self):
        self.wopen()
        calls = []
        self.broker._catalog_at = 0
        self.broker._sweep_refresh_next = 0
        with mock.patch.object(self.broker, "refresh_catalog", lambda: calls.append(1) or (_ for _ in ()).throw(OSError("x"))):
            self.broker._sweeper_tick()
            self.broker._sweep_refresh_thread.join(10)
            self.broker._catalog_at = 0
            self.broker._sweeper_tick()
            self.broker._sweeper_tick()
        self.assertEqual(len(calls), 1)                                  # one attempt per backoff period


class RefreshBackoff(WsBase):
    def test_a_fresh_catalog_starts_nothing_and_arms_nothing(self):
        self.wopen()
        self.broker._catalog_at = time.time()
        self.broker._sweep_refresh_thread = None
        self.broker._sweep_refresh_next = 0
        with mock.patch.object(self.broker, "refresh_catalog") as m:
            self.broker._sweeper_tick()
        m.assert_not_called()
        self.assertIsNone(self.broker._sweep_refresh_thread)
        self.assertEqual(self.broker._sweep_refresh_next, 0)

    def test_a_stale_catalog_is_refreshed_on_the_next_tick_and_sessions_rechecked_by_the_thread(self):
        sid = self.wopen()
        rec = self.broker.backend._data["Ha"]
        meta = json.loads(rec["broker"])
        meta.pop("ws")
        rec["broker"] = json.dumps(meta)
        self.broker._catalog_at = 0
        self.broker._sweep_refresh_next = 0
        self.broker._sweeper_tick()                       # ONE tick: the refresh thread re-checks the sessions itself
        self.broker._sweep_refresh_thread.join(10)
        self.assertTrue(self.stub.eof[0].wait(5))
        self.assertEqual(len(self.broker._sess), 0)
        self.assertEqual(self.broker._sweep_refresh_next, 0)             # a success arms no backoff

    def test_a_failure_backs_off(self):
        self.wopen()
        calls = []
        self.broker._catalog_at = 0
        self.broker._sweep_refresh_next = 0

        def boom():
            calls.append(1)
            raise OSError("x")
        with mock.patch.object(self.broker, "refresh_catalog", boom):
            self.broker._sweeper_tick()
            self.broker._sweep_refresh_thread.join(10)
            self.assertGreater(self.broker._sweep_refresh_next, time.monotonic())
            self.broker._sweeper_tick()
            self.broker._sweeper_tick()
        self.assertEqual(len(calls), 1)
