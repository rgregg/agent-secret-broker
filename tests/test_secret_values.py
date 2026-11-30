"""One rule for which values are secret: every credential variable except a username field and a variable
marked "secret": false, plus the proxy secret. The same list builds the masker on every response path."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_credential_editor as ce  # noqa: E402
import test_e2e as t  # noqa: E402
from secret_broker import crededitor  # noqa: E402
from secret_broker.broker import Broker  # noqa: E402

USER = "alice-login-name"
PASSWORD = "pw-secret-value-12"
LOGIN_VARS = {"X_USERNAME": {"item": "Svc", "field": "username"}, "X_PASSWORD": {"item": "Svc", "field": "password"}}


class Rule(ce.Base):
    def tweak(self, cfg):
        super().tweak(cfg)
        cfg["secrets"]["svc"]["vars"] = dict(LOGIN_VARS)
        cfg["_vault"] = {"Svc": {"username": USER, "password": PASSWORD}}

    def test_username_field_is_not_secret(self):
        env = {"X_USERNAME": USER, "X_PASSWORD": PASSWORD}
        got = self.broker.secret_values(["svc"], env)
        self.assertIn(PASSWORD, got)
        self.assertNotIn(USER, got)

    def test_secret_false_is_not_secret_and_bad_type_refused(self):
        meta = {"name": "svc", "allowed_hosts": ["127.0.0.1"],
                "vars": {"X_ID": {"field": "token", "secret": False}, "X_KEY": {"field": "token2"}}}
        sc = Broker._entry("Svc", meta)[1]
        self.assertEqual(sc["vars"]["X_ID"]["secret"], False)
        self.assertNotIn("secret", sc["vars"]["X_KEY"])
        self.broker.cfg["secrets"]["svc"] = sc
        got = self.broker.secret_values(["svc"], {"X_ID": "identifier-value-1", "X_KEY": "key-value-12345"})
        self.assertEqual(got, ["key-value-12345"])
        for bad in ("no", 0, None):
            meta["vars"]["X_ID"]["secret"] = bad
            with self.assertRaises(ValueError) as cm:
                Broker._entry("Svc", meta)
            self.assertTrue(str(cm.exception).startswith("X_ID: secret must be"))

    def test_a_credential_gone_from_the_catalog_is_masked_whole(self):
        # renamed or deleted between the vault read and the masker: fail closed, never unmasked
        env = {"X_USERNAME": USER, "X_PASSWORD": PASSWORD}
        del self.broker.cfg["secrets"]["svc"]
        got = self.broker.secret_values(["svc"], env)
        self.assertIn(PASSWORD, got)
        self.assertIn(USER, got)

    def test_a_variable_secret_under_any_credential_stays_masked(self):
        self.broker.cfg["secrets"]["other"] = {"vars": {"X_USERNAME": {"item": "O", "field": "token"}}}
        got = self.broker.secret_values(["svc", "other"], {"X_USERNAME": USER, "X_PASSWORD": PASSWORD})
        self.assertIn(USER, got)

    def test_proxy_secret_always_included(self):
        self.broker.dest_guard.mask_values = ("proxy-secret-value-1",)
        got = self.broker.secret_values(["svc"], {"X_USERNAME": USER})
        self.assertEqual(got, ["proxy-secret-value-1"])

    def test_clearing_secret_is_a_widening(self):
        old = {"vars": {"X_ID": {"field": "token"}, "X_U": {"field": "username"}}}
        new = {"vars": {"X_ID": {"field": "token", "secret": False}, "X_U": {"field": "username"}}}
        self.assertIn("secret_cleared", crededitor.widened(old, new))
        self.assertNotIn("secret_cleared", crededitor.widened(new, old))
        self.assertNotIn("secret_cleared", crededitor.widened(old, old))
        self.assertIn("secret_cleared", crededitor.WIDEN_TEXT)

    def test_one_predicate_for_the_broker_and_the_editor(self):
        from secret_broker import masking
        cases = {"token": ({"field": "token"}, True), "username": ({"field": "username"}, False),
                 "secret false": ({"field": "token", "secret": False}, False),
                 "secret true": ({"field": "token", "secret": True}, True), "malformed": ("token", True)}
        for name, (ref, want) in cases.items():
            self.assertIs(masking.var_is_secret(ref), want, name)
        meta = {"vars": {k.replace(" ", "_"): ref for k, (ref, _) in cases.items()}}
        self.assertEqual(crededitor._secret_vars(meta), {"token", "secret_true", "malformed"})


class Echo(t.Harness):
    def tweak(self, cfg):
        cfg["secrets"]["svc"]["vars"] = dict(LOGIN_VARS)
        cfg["_vault"] = {"Svc": {"username": USER, "password": PASSWORD}}

    def test_http_echo_of_username_is_not_masked_password_is(self):
        url = f"http://127.0.0.1:{self.up.server_address[1]}/x"
        code, body = self.api("POST", "/v1/requests", {
            "mode": "http", "names": ["svc"], "method": "POST", "url": url, "headers": {},
            "body": "u={{X_USERNAME}} p={{X_PASSWORD}}"})
        self.assertEqual(code, 202)
        rid = json.loads(body)["id"]
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        echoed = json.loads(json.loads(b)["http"]["body"])["text"]
        self.assertEqual(echoed, f"u={USER} p=***")


if __name__ == "__main__":
    unittest.main()
