"""Configuration from the environment, and the guards that keep development settings away from real APNs."""

import base64
import os
import unittest

from helpers import APP_ID, apns_key

from asb_relay.config import APPLE_HOSTS, Config, ConfigError


def env(**over):
    base = {"RELAY_DATABASE_URL": "sqlite:///tmp/x.db", "RELAY_APP_IDS": APP_ID, "RELAY_APNS_TEAM_ID": "ABCDE12345",
            "RELAY_APNS_KEY_ID": "KEY1234567", "RELAY_APNS_KEY": apns_key(),
            "RELAY_TOKEN_KEY": base64.b64encode(os.urandom(32)).decode()}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


class FromEnv(unittest.TestCase):
    def refused(self, **over):
        with self.assertRaises(ConfigError) as e:
            Config.from_env(env(**over))
        return str(e.exception)

    def test_defaults(self):
        cfg = Config.from_env(env(PORT="9999"))
        self.assertEqual((cfg.port, cfg.apns_urls, cfg.client_ip, cfg.dev_mode), (9999, APPLE_HOSTS, "peer", False))
        self.assertEqual(len(cfg.token_key), 32)

    def test_secrets_from_files(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".p8") as f:
            f.write(apns_key())
            f.flush()
            cfg = Config.from_env(env(RELAY_APNS_KEY=None, RELAY_APNS_KEY_FILE=f.name))
            self.assertIn("PRIVATE KEY", cfg.apns_key_pem)
        self.assertIn("RELAY_APNS_KEY", self.refused(RELAY_APNS_KEY=None))

    def test_token_key_must_be_32_bytes(self):
        self.assertIn("32 bytes", self.refused(RELAY_TOKEN_KEY=base64.b64encode(b"short").decode()))

    def test_required_values(self):
        self.assertIn("RELAY_DATABASE_URL", self.refused(RELAY_DATABASE_URL="mysql://x"))
        self.assertIn("RELAY_APP_IDS", self.refused(RELAY_APP_IDS="com.example.noteam"))
        self.assertIn("RELAY_CLIENT_IP", self.refused(RELAY_CLIENT_IP="header:bad header"))

    def test_test_root_needs_dev_mode(self):
        self.assertIn("RELAY_DEV_MODE", self.refused(RELAY_DEV_APPATTEST_ROOT_FILE="/tmp/root.pem"))
        self.assertIn("RELAY_DEV_MODE", self.refused(RELAY_APNS_CA_FILE="/tmp/ca.pem"))

    def test_dev_mode_refuses_apple_hosts(self):
        msg = self.refused(RELAY_DEV_MODE="1", RELAY_DEV_APPATTEST_ROOT_FILE="/tmp/root.pem")
        self.assertIn("fake APNs", msg)
        msg = self.refused(RELAY_DEV_MODE="1", RELAY_DEV_APPATTEST_ROOT_FILE="/tmp/root.pem",
                           RELAY_APNS_SANDBOX_URL="https://fake-apns:8443")
        self.assertIn("fake APNs", msg)      # production still points at Apple
        cfg = Config.from_env(env(RELAY_DEV_MODE="1", RELAY_DEV_APPATTEST_ROOT_FILE="/tmp/root.pem",
                                  RELAY_APNS_SANDBOX_URL="https://fake-apns:8443",
                                  RELAY_APNS_PRODUCTION_URL="https://fake-apns:8443"))
        self.assertEqual(cfg.attest_roots, ["/tmp/root.pem"])

    def test_apns_url_override_needs_dev_mode(self):
        fake = {"RELAY_APNS_PRODUCTION_URL": "https://fake-apns:8443", "RELAY_APNS_SANDBOX_URL": "https://fake-apns:8443"}
        self.assertIn("RELAY_DEV_MODE", self.refused(**fake))
        self.assertEqual(Config.from_env(env(RELAY_DEV_MODE="1", **fake)).apns_urls["sandbox"], "https://fake-apns:8443")

    def test_apns_urls_must_be_https_hosts(self):
        for bad in ("http://fake-apns:8443", "fake-apns:8443", "https://", "https://fake-apns/3/device"):
            self.assertIn("https://host", self.refused(RELAY_DEV_MODE="1", RELAY_APNS_SANDBOX_URL=bad), bad)

    def test_dev_mode_sees_through_apple_host_spellings(self):
        fake = "https://fake-apns:8443"
        for apple in ("https://API.push.apple.com", "https://api.push.apple.com:443", "https://api.push.apple.com.",
                      "https://api.sandbox.push.apple.com:2197/"):
            msg = self.refused(RELAY_DEV_MODE="1", RELAY_APNS_PRODUCTION_URL=apple, RELAY_APNS_SANDBOX_URL=fake)
            self.assertIn("fake APNs", msg, apple)


class AdminDatabaseUrl(unittest.TestCase):
    def test_admin_reads_the_url_from_a_file_and_refuses_none(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock

        from asb_relay import admin
        with tempfile.TemporaryDirectory() as tmp:
            url_file = os.path.join(tmp, "url")
            with open(url_file, "w") as f:
                f.write(f"sqlite:///{tmp}/relay.db\n")
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"RELAY_DATABASE_URL_FILE": url_file}, clear=True), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(admin.main(["stats"]), 0)
            self.assertIn("attested keys: 0", out.getvalue())
            err = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stderr(err):
                self.assertEqual(admin.main(["stats"]), 2)
            self.assertIn("RELAY_DATABASE_URL", err.getvalue())

    def test_relay_reads_the_url_from_a_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w") as f:
            f.write("sqlite:///tmp/from-file.db\n")
            f.flush()
            cfg = Config.from_env(env(RELAY_DATABASE_URL=None, RELAY_DATABASE_URL_FILE=f.name))
        self.assertEqual(cfg.database_url, "sqlite:///tmp/from-file.db")
