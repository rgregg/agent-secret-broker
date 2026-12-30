"""The self-hosted quick start: `python -m secret_broker.quickstart` (setup, start, reset-password, config) and the
files deploy/quickstart/compose.yaml relies on."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secret_broker import quickstart as qs  # noqa: E402
from secret_broker.__main__ import build_backend  # noqa: E402
from secret_broker.localstore import FileKeySource, LocalStore  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
_ENV = ("ASB_HOST", "ASB_TLS", "ASB_HTTPS_PORT", "ASB_API_PORT", "ASB_ADMIN_USER", "ASB_RELAY_URL", "ASB_PROXY_IP",
        "BROKER_CONFIG")


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = {k: v for k, v in os.environ.items() if k not in _ENV}
        env["ASB_DATA_DIR"] = os.path.join(self.tmp.name, "data")
        env["ASB_PROXY_DIR"] = os.path.join(self.tmp.name, "proxy")
        p = mock.patch.dict(os.environ, env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.out = []

    def say(self, *a, **kw):
        self.out.append(" ".join(str(x) for x in a))

    def text(self):
        return "\n".join(self.out)

    def setup_once(self):
        self.assertEqual(qs.cmd_setup(None, out=self.say), 0)
        return qs.paths()


class Setup(Base):
    def test_makes_store_key_login_and_proxy_files_with_tight_modes(self):
        p = self.setup_once()
        for k in ("store", "key"):
            self.assertEqual(_mode(p[k]), 0o600, k)
        self.assertEqual(_mode(p["data"]), 0o700)
        for k in ("proxy_secret", "user", "hash", "tls"):
            self.assertEqual(_mode(p[k]), 0o600, k)
        self.assertEqual(_mode(p["auth"]), 0o700)
        self.assertEqual(qs._read(p["user"]), "admin")
        self.assertGreaterEqual(len(qs._read(p["proxy_secret"])), 64)
        # Caddy's {file.*} reads these as is: no trailing newline
        for k in ("user", "hash", "proxy_secret"):
            with open(p[k]) as f:
                self.assertFalse(f.read().endswith("\n"), k)

    def test_prints_password_and_recovery_key_once_and_the_hash_matches(self):
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        p = self.setup_once()
        pw = re.search(r"Password +(\S+)", self.text()).group(1)
        h = qs._read(p["hash"])
        self.assertTrue(h.startswith("$argon2id$v=19$m=47104,t=1,p=1$"))
        self.assertNotIn(pw, h)
        Argon2id.verify_phc_encoded(pw.encode(), h)         # raises on a mismatch
        self.assertRegex(self.text(), r"recovery key")
        self.assertIn("asb enroll --name", self.text())
        self.assertIn("--url https://localhost:8443", self.text())
        # the store opens with the generated key
        LocalStore(p["store"], FileKeySource(p["key"])).warm()

    def test_second_run_changes_nothing_and_prints_no_secret(self):
        p = self.setup_once()
        before = {k: open(p[k], "rb").read() for k in ("store", "key", "hash", "proxy_secret")}
        self.out = []
        self.setup_once()
        self.assertIn("Already set up", self.text())
        self.assertNotIn("Password", self.text())
        self.assertEqual(before, {k: open(p[k], "rb").read() for k in before})

    def test_refuses_a_half_present_store(self):
        p = self.setup_once()
        os.unlink(p["key"])
        with self.assertRaises(qs.SetupError):
            qs.cmd_setup(None, out=self.say)
        self.assertTrue(os.path.exists(p["store"]))      # never replaced

    def test_lost_proxy_volume_is_reported_and_reset_password_restores_it(self):
        p = self.setup_once()
        for k in ("user", "hash", "proxy_secret"):
            os.unlink(p[k])
        self.out = []
        self.setup_once()
        self.assertIn("reset-password", self.text())
        self.assertTrue(os.path.exists(p["proxy_secret"]))      # remade silently
        self.out = []
        self.assertEqual(qs.cmd_reset_password(None, out=self.say), 0)
        self.assertTrue(os.path.exists(p["hash"]))

    def test_reset_password_changes_the_hash_only(self):
        p = self.setup_once()
        h, sec = qs._read(p["hash"]), qs._read(p["proxy_secret"])
        qs.cmd_reset_password(None, out=self.say)
        self.assertNotEqual(qs._read(p["hash"]), h)
        self.assertEqual(qs._read(p["proxy_secret"]), sec)

    def test_reset_password_before_setup_fails(self):
        with self.assertRaises(qs.SetupError):
            qs.cmd_reset_password(None, out=self.say)

    def test_an_unwritable_proxy_dir_fails_before_the_store_is_made(self):
        p = qs.paths()
        os.makedirs(p["proxy"])
        os.chmod(p["proxy"], 0o500)
        self.addCleanup(os.chmod, p["proxy"], 0o700)
        if os.access(p["proxy"], os.W_OK):
            self.skipTest("running as root")
        with self.assertRaises(qs.SetupError):
            qs.cmd_setup(None, out=self.say)
        self.assertFalse(os.path.exists(p["store"]) or os.path.exists(p["key"]))    # the recovery key is not lost

    def test_a_bad_tls_choice_fails_before_the_store_is_made(self):
        os.environ["ASB_TLS"] = "letsencrypt"
        with self.assertRaises(qs.SetupError):
            qs.cmd_setup(None, out=self.say)
        self.assertFalse(qs.is_set_up())

    def test_admin_user_is_validated(self):
        os.environ["ASB_ADMIN_USER"] = "bad user"
        with self.assertRaises(qs.SetupError):
            qs.cmd_setup(None, out=self.say)


class Environment(Base):
    def test_urls(self):
        self.assertEqual(qs.approve_url(), "https://localhost")
        self.assertEqual(qs.api_url(), "https://localhost:8443")
        os.environ.update(ASB_HOST="ASB.Example.com", ASB_HTTPS_PORT="9443", ASB_API_PORT="443")
        self.assertEqual(qs.approve_url(), "https://asb.example.com:9443")
        self.assertEqual(qs.api_url(), "https://asb.example.com")

    def test_bad_host_or_port(self):
        for h in ("https://x", "x/y", "x:1", "-x", "a b", "[::1]"):
            os.environ["ASB_HOST"] = h
            with self.assertRaises(qs.SetupError, msg=h):
                qs.approve_url()
        os.environ["ASB_HOST"] = "x"
        for port in ("0", "65536", "http", "-1"):
            os.environ["ASB_HTTPS_PORT"] = port
            with self.assertRaises(qs.SetupError, msg=port):
                qs.approve_url()

    def test_internal_ca_choice(self):
        for h in ("localhost", "192.168.1.10", "nas", "asb.lan", "asb.local", "asb.home.arpa", "x.internal",
                  "broker.tail1234.ts.net"):
            os.environ["ASB_HOST"] = h
            self.assertTrue(qs.internal_ca(), h)
        for h in ("asb.example.com", "ts.net.example.com"):
            os.environ["ASB_HOST"] = h
            self.assertFalse(qs.internal_ca(), h)
        os.environ.update(ASB_HOST="asb.example.com", ASB_TLS="internal")
        self.assertTrue(qs.internal_ca())
        os.environ.update(ASB_HOST="nas", ASB_TLS="public")
        self.assertFalse(qs.internal_ca())
        os.environ["ASB_TLS"] = "letsencrypt"
        with self.assertRaises(qs.SetupError):
            qs.internal_ca()

    def test_tls_snippet_follows_the_host_on_every_start(self):
        p = self.setup_once()
        self.assertEqual(qs._read(p["tls"]), "tls internal")
        os.environ["ASB_HOST"] = "asb.example.com"
        qs.ensure_proxy_files(p)
        self.assertNotIn("tls internal", qs._read(p["tls"]))


class Config(Base):
    def test_config_is_valid_for_the_broker_and_holds_no_secret(self):
        p = self.setup_once()
        cfg = qs.build_config()
        self.assertEqual(cfg["backend"]["type"], "local")
        self.assertEqual(cfg["allowed_user"], "admin")
        self.assertEqual(cfg["identity_header"], "X-ASB-User")
        self.assertEqual(cfg["approval_proxy_secret_file"], p["proxy_secret"])
        self.assertEqual(cfg["notify"], [{"type": "webpush"}])
        text = json.dumps(cfg)
        for k in ("key", "proxy_secret", "hash"):
            self.assertNotIn(qs._read(p[k]), text, k)
        build_backend(cfg)          # the backend block validates

    def test_the_proxy_address_is_trusted_for_forwarded_for_and_as_the_only_approval_peer(self):
        self.setup_once()
        self.assertNotIn("trusted_proxies", qs.build_config())
        os.environ["ASB_PROXY_IP"] = "172.31.240.10"
        cfg = qs.build_config()
        for k in ("trusted_proxies", "approval_trusted_proxies", "approval_trusted_peers"):
            self.assertEqual(cfg[k], ["172.31.240.10/32"], k)
        self.assertIs(cfg["client_api_allow_direct"], True)
        from secret_broker.broker import parse_trusted_proxies
        parse_trusted_proxies(cfg)
        parse_trusted_proxies(cfg, "approval_trusted_proxies")
        for bad in ("nope", "127.0.0.1", "0.0.0.0", "fd00::10", "2001:db8::1", "::ffff:172.31.240.10"):
            os.environ["ASB_PROXY_IP"] = bad
            with self.assertRaises(qs.SetupError, msg=bad):
                qs.build_config()

    def test_overrides_file_then_broker_config_win(self):
        p = self.setup_once()
        with open(p["overrides"], "w") as f:
            json.dump({"ttl_seconds": 120, "allowed_user": "x"}, f)
        os.environ["BROKER_CONFIG"] = json.dumps({"allowed_user": "y"})
        cfg = qs.build_config()
        self.assertEqual(cfg["ttl_seconds"], 120)
        self.assertEqual(cfg["allowed_user"], "y")

    def test_bad_overrides_file(self):
        p = self.setup_once()
        for body in ("{", "[1]"):
            with open(p["overrides"], "w") as f:
                f.write(body)
            with self.assertRaises(qs.SetupError):
                qs.build_config()

    def test_relay_is_only_added_when_asked(self):
        self.setup_once()
        os.environ["ASB_RELAY_URL"] = "https://relay.agentsecretbroker.com"
        self.assertIn({"type": "relay", "url": "https://relay.agentsecretbroker.com"}, qs.build_config()["notify"])

    def test_start_before_setup_exits_78(self):
        with mock.patch.object(qs.os, "execve") as ex:
            self.assertEqual(qs.cmd_start(None), qs.NOT_SET_UP)
        ex.assert_not_called()

    def test_start_execs_the_broker_with_the_config(self):
        self.setup_once()
        with mock.patch.object(qs.os, "execve") as ex:
            qs.cmd_start(None)
        argv, env = ex.call_args[0][1], ex.call_args[0][2]
        self.assertEqual(argv[1:], ["-m", "secret_broker"])
        self.assertEqual(json.loads(env["BROKER_CONFIG"]), qs.build_config())

    def test_main_reports_setup_errors_with_exit_2(self):
        os.environ["ASB_HOST"] = "bad host"
        with mock.patch("sys.stderr"):
            self.assertEqual(qs.main(["config"]), 2)


class Files(unittest.TestCase):
    """The compose file and Dockerfile agree with the module."""

    def read(self, *p):
        with open(os.path.join(ROOT, *p)) as f:
            return f.read()

    def test_compose_wires_the_files_setup_makes(self):
        c = self.read("deploy", "quickstart", "compose.yaml")
        for f in ("/proxy/auth/admin.user", "/proxy/auth/admin.hash", "/proxy/auth/proxy_secret",
                  "/proxy/auth/tls.caddy"):
            self.assertIn(f, c)
        self.assertIn("header_up X-ASB-User {http.auth.user.id}", c)
        self.assertIn("header_up X-ASB-Proxy-Secret", c)
        self.assertIn('"secret_broker.quickstart"', c)
        self.assertNotRegex(c, r"[\"' ]8801:8801", "the approval port must never be published")
        self.assertIn('"127.0.0.1:8800:8800"', c)
        self.assertIn("header_up -Authorization", c)       # the password never reaches the broker

    def test_every_documented_setting_reaches_its_container(self):
        c = self.read("deploy", "quickstart", "compose.yaml")
        broker = c[c.index("  broker:"):c.index("  proxy:")]
        for var in ("ASB_HOST", "ASB_TLS", "ASB_HTTPS_PORT", "ASB_API_PORT", "ASB_RELAY_URL", "ASB_ADMIN_USER",
                    "ASB_PROXY_IP"):
            self.assertRegex(broker, rf"\n      {var}: \$\{{{var}", var)
        self.assertIn("${ASB_TLS:-auto}", c[c.index("  proxy:"):])  # a TLS change recreates the proxy
        doc = self.read("docs", "quickstart.md")
        for var in set(re.findall(r"`(ASB_[A-Z_]+)`", doc)) - {"ASB_DATA_DIR"}:
            self.assertIn("${" + var, c, var)

    def test_dockerfile_owns_data_and_pins_bw_per_arch(self):
        d = self.read("Dockerfile")
        self.assertIn("chown 65534:65534 /data /proxy", d)
        self.assertIn("HEALTHCHECK", d)
        self.assertRegex(d, r"BW_SHA256_AMD64=[0-9a-f]{64}")
        self.assertRegex(d, r"BW_SHA256_ARM64=[0-9a-f]{64}")

    def test_no_owner_specific_settings_in_the_quick_start(self):
        for text in (self.read("deploy", "quickstart", "compose.yaml"), self.read("secret_broker", "quickstart.py")):
            for word in ("authentik", "komodo", "ryangregg", "rgregg.", "tasktask"):
                self.assertNotIn(word, text.lower())


if __name__ == "__main__":
    unittest.main()
