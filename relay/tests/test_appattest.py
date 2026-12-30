"""App Attest verification against a real device's output, and against fakes that each break one rule."""

import base64
import datetime
import hashlib
import json
import os
import unittest

from helpers import APP_ID, HERE

from asb_relay import appattest
from asb_relay.config import APPLE_ROOT
from fakeattest import FakeAppAttest

UTC = datetime.timezone.utc


class RealDevice(unittest.TestCase):
    """An attestation and an assertion from an iPhone on iOS 14.4 (see the fixture's `source`)."""

    def setUp(self):
        with open(os.path.join(HERE, "fixtures", "appattest_ios14_4.json")) as f:
            self.f = json.load(f)
        self.roots = appattest.load_roots([APPLE_ROOT])
        self.app_id = f"{self.f['team_id']}.{self.f['bundle_id']}"
        self.when = datetime.datetime(2021, 1, 23, 12, 14, tzinfo=UTC)   # the leaf is valid for three days
        self.cdh = hashlib.sha256(base64.b64decode(self.f["attestation_client_data"])).digest()
        self.key_id = base64.b64decode(self.f["key_id"])
        self.att = base64.b64decode(self.f["attestation"])

    def verify(self, **over):
        kw = {"attestation": self.att, "client_data_hash": self.cdh, "key_id": self.key_id,
              "app_ids": [self.app_id], "roots": self.roots, "now": self.when, **over}
        return appattest.verify_attestation(**kw)

    def test_real_attestation_verifies(self):
        key = self.verify()
        self.assertEqual((key.app_id, key.environment, key.counter), (self.app_id, "development", 0))

    def test_real_assertion_verifies_with_the_attested_key(self):
        key = self.verify()
        counter = appattest.verify_assertion(base64.b64decode(self.f["assertion"]),
                                             base64.b64decode(self.f["assertion_client_data"]),
                                             key.public_key, key.app_id, 0)
        self.assertEqual(counter, self.f["assertion_counter"])

    def test_real_assertion_replayed_is_refused(self):
        key = self.verify()
        with self.assertRaises(appattest.AttestError) as e:
            appattest.verify_assertion(base64.b64decode(self.f["assertion"]),
                                       base64.b64decode(self.f["assertion_client_data"]),
                                       key.public_key, key.app_id, self.f["assertion_counter"])
        self.assertEqual(e.exception.reason, "counter_replayed")

    def test_real_assertion_over_other_client_data_is_refused(self):
        key = self.verify()
        with self.assertRaises(appattest.AttestError) as e:
            appattest.verify_assertion(base64.b64decode(self.f["assertion"]), b"other", key.public_key,
                                       key.app_id, 0)
        self.assertEqual(e.exception.reason, "signature_invalid")

    def test_other_client_data_hash_is_refused(self):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(client_data_hash=hashlib.sha256(b"another challenge").digest())
        self.assertEqual(e.exception.reason, "nonce_mismatch")

    def test_other_app_is_refused(self):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(app_ids=[APP_ID])
        self.assertEqual(e.exception.reason, "wrong_app")

    def test_other_key_id_is_refused(self):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(key_id=hashlib.sha256(b"x").digest())
        self.assertEqual(e.exception.reason, "key_mismatch")

    def test_outside_the_certificates_validity_is_refused(self):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(now=datetime.datetime(2021, 2, 1, tzinfo=UTC))
        self.assertEqual(e.exception.reason, "certificate_expired")

    def test_chain_to_another_root_is_refused(self):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(roots=[FakeAppAttest().root])
        self.assertEqual(e.exception.reason, "chain_invalid")

    def test_garbage_is_malformed(self):
        for junk in (b"", b"\xff" * 10, b"\xa0", os.urandom(appattest.MAX_ATTESTATION + 1)):
            with self.assertRaises(appattest.AttestError) as e:
                self.verify(attestation=junk)
            self.assertEqual(e.exception.reason, "malformed")


class FakeDevice(unittest.TestCase):
    def setUp(self):
        self.now = datetime.datetime.now(UTC)
        self.ca = FakeAppAttest(now=self.now)
        self.dev = self.ca.new_device(APP_ID, "production")
        self.cdh = hashlib.sha256(b"challenge").digest()

    def verify(self, att):
        return appattest.verify_attestation(att, self.cdh, self.dev.key_id, [APP_ID], [self.ca.root], self.now)

    def refused(self, att):
        with self.assertRaises(appattest.AttestError) as e:
            self.verify(att)
        return e.exception.reason

    def test_good_fake_verifies_as_production(self):
        self.assertEqual(self.verify(self.dev.attestation(self.cdh)).environment, "production")

    def test_each_broken_rule_is_refused(self):
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, aaguid=b"x" * 16)), "aaguid_invalid")
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, counter=1)), "counter_invalid")
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, app_id="ABCDE12345.com.example.other")),
                         "wrong_app")
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, key_id=b"k" * 32)), "key_mismatch")
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, nonce=b"n" * 32)), "nonce_mismatch")
        self.assertEqual(self.refused(self.dev.attestation(self.cdh, expired=True)), "certificate_expired")

    def test_a_chain_from_an_untrusted_ca_is_refused(self):
        other = FakeAppAttest(now=self.now).new_device(APP_ID, "production")
        other.key, other.key_id = self.dev.key, self.dev.key_id
        self.assertEqual(self.refused(other.attestation(self.cdh)), "chain_invalid")

    def test_assertion_signed_by_another_key_is_refused(self):
        key = self.verify(self.dev.attestation(self.cdh))
        stranger = self.ca.new_device(APP_ID, "production")
        with self.assertRaises(appattest.AttestError) as e:
            appattest.verify_assertion(self.dev.assertion(b"data", key=stranger.key), b"data", key.public_key,
                                       APP_ID, 0)
        self.assertEqual(e.exception.reason, "signature_invalid")
        self.assertEqual(appattest.verify_assertion(self.dev.assertion(b"data"), b"data", key.public_key, APP_ID, 0),
                         2)   # the device's counter went up for the forged one too
