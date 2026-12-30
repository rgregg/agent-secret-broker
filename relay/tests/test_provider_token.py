"""The APNs provider token is shared by every instance through the database, sealed under the relay secret."""

import asyncio
import os
import tempfile
import unittest

from helpers import Clock, apns_key, fresh_database

from asb_relay.apns import JWT_MAX_AGE_S, TOKEN_RENEW_MIN_S, SharedProviderToken, load_signing_key
from asb_relay.store import Store


class SharedToken(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.db = await fresh_database(self._tmp.name)
        self.store = Store(self.db, clock=self.clock)
        self.key, self.token_key = load_signing_key(apns_key()), os.urandom(32)

    async def asyncTearDown(self):
        await self.db.close()
        self._tmp.cleanup()

    def instance(self, token_key=None, key_id="KEY1234567"):
        return SharedProviderToken(self.store, "ABCDE12345", key_id, self.key, token_key or self.token_key,
                                   clock=self.clock)

    async def test_a_second_instance_and_a_restart_reuse_the_stored_token(self):
        a, b = self.instance(), self.instance()
        ta, _ = await a.get()
        tb, _ = await b.get()
        restarted = self.instance()
        tr, _ = await restarted.get()
        self.assertEqual((ta, tb, tr), (ta, ta, ta))
        self.assertEqual((a.minted, b.minted, restarted.minted), (1, 0, 0))

    async def test_renewed_at_50_minutes_by_one_instance(self):
        a, b = self.instance(), self.instance()
        first, _ = await a.get()
        await b.get()
        self.clock.advance(JWT_MAX_AGE_S)
        new_a, _ = await a.get()
        new_b, _ = await b.get()
        self.assertNotEqual(new_a, first)
        self.assertEqual(new_b, new_a)
        self.assertEqual(a.minted + b.minted, 2)

    async def test_concurrent_renewal_yields_one_token(self):
        instances = [self.instance() for _ in range(5)]
        tokens = await asyncio.gather(*(i.get() for i in instances))
        self.assertEqual(len({t for t, _ in tokens}), 1)
        self.assertEqual(sum(i.minted for i in instances), 1)

    async def test_database_holds_only_ciphertext(self):
        a = self.instance()
        token, _ = await a.get()
        _kid, _at, sealed = await self.store.get_provider_token()
        self.assertGreater(len(sealed), len(token))
        self.assertNotIn(token.encode(), sealed)
        self.assertNotIn(token.split(".")[2].encode(), sealed)
        # Without the relay secret the row is useless: another secret cannot read it (and makes its own).
        self.assertIsNone(a._unseal(_kid, _at, sealed[:-1] + bytes([sealed[-1] ^ 1])))
        self.assertEqual(self.instance(token_key=self.token_key)._unseal(_kid, _at, sealed), token)
        self.assertIsNone(self.instance(token_key=os.urandom(32))._unseal(_kid, _at, sealed))

    async def test_sealed_token_is_bound_to_its_issue_time(self):
        a = self.instance()
        token, at = await a.get()
        kid, _, sealed = await self.store.get_provider_token()
        self.assertEqual(a._unseal(kid, at, sealed), token)
        self.assertIsNone(a._unseal(kid, at + 600, sealed))

    async def test_refused_young_token_is_not_renewed(self):
        a = self.instance()
        token, at = await a.get()
        self.clock.advance(TOKEN_RENEW_MIN_S - 1)
        self.assertFalse(await a.renew(at))
        self.assertEqual((await a.get())[0], token)
        self.clock.advance(1)
        self.assertTrue(await a.renew(at))
        self.assertNotEqual((await a.get())[0], token)

    async def test_renew_after_another_instance_already_renewed_reuses_its_token(self):
        a, b = self.instance(), self.instance()
        _t, at = await a.get()
        await b.get()
        self.clock.advance(TOKEN_RENEW_MIN_S)
        self.assertTrue(await a.renew(at))
        new_a, _ = await a.get()
        self.assertTrue(await b.renew(at))
        self.assertEqual((await b.get())[0], new_a)
        self.assertEqual(a.minted + b.minted, 2)

    async def test_new_key_id_replaces_the_stored_token(self):
        old = self.instance()
        token, _ = await old.get()
        new = self.instance(key_id="NEWKEY1234")
        other, _ = await new.get()
        self.assertNotEqual(other, token)
        self.assertEqual((await self.store.get_provider_token())[0], "NEWKEY1234")
