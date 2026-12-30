"""The relay's API end to end: App Attest registration, handles, pushes and every refusal the plan lists."""

import base64
import hashlib
import json
import os

from helpers import APP_ID, RelayCase, client_data

from asb_relay import server


class ChallengeAndAttest(RelayCase):
    async def test_challenge_is_single_use(self):
        device = self.ca.new_device(APP_ID, "development")
        c = await self.challenge()
        att = base64.b64encode(device.attestation(hashlib.sha256(c.encode()).digest())).decode()
        body = {"key_id": base64.b64encode(device.key_id).decode(), "attestation": att, "challenge": c}
        r = await self.client.post("/v1/attest", json=body)
        self.assertEqual(r.status, 201)
        r = await self.client.post("/v1/attest", json=body)
        self.assertEqual((r.status, (await r.json())["error"]), (401, "challenge_invalid"))

    async def test_another_spelling_of_a_used_challenge_is_refused(self):
        abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        c = await self.challenge()
        alt = c[:-1] + abc[abc.index(c[-1]) ^ 1]          # flips one of the 2 unused bits in the last character
        self.assertEqual(base64.urlsafe_b64decode(alt + "=="), base64.urlsafe_b64decode(c + "=="))
        for spelling, status in ((c, 201), (alt, 401)):
            device = self.ca.new_device(APP_ID, "development")
            att = base64.b64encode(device.attestation(hashlib.sha256(spelling.encode()).digest())).decode()
            r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                           "attestation": att, "challenge": spelling})
            self.assertEqual(r.status, status, spelling)

    async def test_challenge_from_a_clock_too_far_ahead_is_refused(self):
        limit = self.relay.now() + server.CHALLENGE_TTL + server.CLOCK_SKEW_S
        for exp, status in ((limit, 201), (limit + 1, 401)):
            head = exp.to_bytes(8, "big") + os.urandom(16)
            c = base64.urlsafe_b64encode(head + self.relay._challenge_tag(head)).rstrip(b"=").decode()
            device = self.ca.new_device(APP_ID, "development")
            att = base64.b64encode(device.attestation(hashlib.sha256(c.encode()).digest())).decode()
            r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                           "attestation": att, "challenge": c})
            self.assertEqual(r.status, status, exp)

    async def test_getting_a_challenge_writes_nothing(self):
        for _ in range(5):
            await self.challenge()
        self.assertEqual(await self.db.fetchall("SELECT * FROM spent_challenges"), [])
        await self.attest()                                   # positive control: a used one is recorded
        self.assertEqual(len(await self.db.fetchall("SELECT * FROM spent_challenges")), 1)

    async def test_forged_or_foreign_challenge_is_refused(self):
        device = self.ca.new_device(APP_ID, "development")
        real = await self.challenge()
        raw = base64.urlsafe_b64decode(real + "==")
        forged = base64.urlsafe_b64encode(raw[:8] + os.urandom(16) + raw[24:]).rstrip(b"=").decode()
        other_relay = self.make_relay(self.cfg.__class__(**{**self.cfg.__dict__, "token_key": os.urandom(32)}))
        head = raw[:24]                                       # same expiry and nonce, another relay's key
        foreign = base64.urlsafe_b64encode(head + other_relay._challenge_tag(head)).rstrip(b"=").decode()
        await other_relay.apns.close()
        for c in (forged, foreign, "A" * 54):
            att = device.attestation(hashlib.sha256(c.encode()).digest())
            r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                           "attestation": base64.b64encode(att).decode(),
                                                           "challenge": c})
            self.assertEqual((r.status, (await r.json())["error"]), (401, "challenge_invalid"))

    async def test_challenge_expires_after_five_minutes(self):
        device = self.ca.new_device(APP_ID, "development")
        c = await self.challenge()
        self.clock.advance(server.CHALLENGE_TTL + 1)
        att = base64.b64encode(device.attestation(hashlib.sha256(c.encode()).digest())).decode()
        r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                       "attestation": att, "challenge": c})
        self.assertEqual((r.status, (await r.json())["error"]), (401, "challenge_invalid"))

    async def test_attestation_over_another_challenge_is_refused(self):
        device = self.ca.new_device(APP_ID, "development")
        c = await self.challenge()
        att = device.attestation(hashlib.sha256(b"some other challenge").digest())
        r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                       "attestation": base64.b64encode(att).decode(), "challenge": c})
        self.assertEqual((r.status, (await r.json())["error"]), (401, "attestation_invalid"))
        self.assertIsNone(await self.store.get_key(base64.b64encode(device.key_id).decode()))

    async def test_body_sent_in_small_chunks_is_read_whole(self):
        device = self.ca.new_device(APP_ID, "development")
        c = await self.challenge()
        att = device.attestation(hashlib.sha256(c.encode()).digest())
        raw = json.dumps({"key_id": base64.b64encode(device.key_id).decode(),
                          "attestation": base64.b64encode(att).decode(), "challenge": c}).encode()
        self.assertGreater(len(raw), 1000)

        async def chunks():
            for i in range(0, len(raw), 100):
                yield raw[i:i + 100]
        r = await self.client.post("/v1/attest", data=chunks(), headers={"content-type": "application/json"})
        self.assertEqual(r.status, 201, await r.text())

    async def test_oversized_body_is_refused(self):
        r = await self.client.post("/v1/attest", data=b"x" * (server.ATTEST_BODY_MAX + 1))
        self.assertEqual((r.status, (await r.json())["error"]), (413, "too_large"))

    async def test_a_key_attests_once(self):
        device = await self.attest()
        c = await self.challenge()
        att = device.attestation(hashlib.sha256(c.encode()).digest())
        r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                       "attestation": base64.b64encode(att).decode(), "challenge": c})
        self.assertEqual((r.status, (await r.json())["error"]), (409, "key_exists"))

    async def test_attestations_limited_per_ip(self):
        for _ in range(server.IP_ATTESTS[0]):
            await self.attest()
        r = await self.client.post("/v1/attest", json={})
        self.assertEqual((r.status, (await r.json())["error"]), (429, "rate_limited"))
        self.assertTrue(int(r.headers["retry-after"]) > 0)


class Register(RelayCase):
    async def test_register_returns_handle_and_stores_only_a_hash_of_the_secret(self):
        device, handle, secret, token = await self.register()
        self.assertEqual(len(handle), 22)
        self.assertEqual(len(base64.urlsafe_b64decode(secret + "=")), 32)
        row = await self.store.get_handle(handle)
        self.assertEqual((row["apns_token"], row["apns_env"], row["topic"]),
                         (token, "sandbox", "com.example.asb-approver"))
        self.assertEqual(row["secret_hash"], server.secret_hash(secret))
        dump = repr(await self.db.fetchall("SELECT * FROM handles"))
        self.assertIn(handle, dump)
        self.assertNotIn(secret, dump)

    async def test_development_key_cannot_register_a_production_token(self):
        device = await self.attest(environment="development")
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "production",
                                                         "app_version": "1.0"})
        self.assertEqual((r.status, (await r.json())["error"]), (400, "environment_mismatch"))

    async def test_production_key_registers_a_production_token(self):
        device = await self.attest(environment="production")
        _d, handle, _s, _t = await self.register(device, environment="production")
        self.assertEqual((await self.store.get_handle(handle))["apns_env"], "production")

    async def test_replayed_assertion_is_refused(self):
        device = await self.attest()
        body = json.dumps({"apns_token": "ab" * 32, "environment": "sandbox", "app_version": "1.0"}).encode()
        c = await self.challenge()
        assertion = device.assertion(client_data("POST", "/v1/register", c, body))
        r = await self.app_call("/v1/register", device, body, challenge=c, assertion=assertion)
        self.assertEqual(r.status, 201)
        # Same assertion (so same counter) over a new challenge: the signature no longer matches.
        r = await self.app_call("/v1/register", device, body, assertion=assertion)
        self.assertEqual((r.status, (await r.json())["error"]), (401, "assertion_invalid"))
        # A correctly signed assertion that reuses an old counter.
        c = await self.challenge()
        r = await self.app_call("/v1/register", device, body, challenge=c,
                                assertion=device.assertion(client_data("POST", "/v1/register", c, body), counter=1))
        self.assertEqual((r.status, (await r.json())["error"]), (401, "assertion_invalid"))

    async def test_assertion_for_one_endpoint_is_refused_by_the_others(self):
        device, handle, _s, _t = await self.register()
        body = json.dumps({"handle": handle, "apns_token": "cd" * 32, "environment": "sandbox",
                           "app_version": "1.1"}).encode()
        c = await self.challenge()
        refresh_assertion = device.assertion(client_data("POST", "/v1/refresh", c, body))
        # Replayed as is at unregister: refresh's fields are not unregister's.
        r = await self.app_call("/v1/unregister", device, body, challenge=c, assertion=refresh_assertion)
        self.assertEqual(r.status, 400)
        # A body that fits the other endpoint, under an assertion made for refresh: refused at unregister and
        # register alike, and nothing changes.
        c2 = await self.challenge()
        unreg = json.dumps({"handle": handle}).encode()
        r = await self.app_call("/v1/unregister", device, unreg, challenge=c2,
                                assertion=device.assertion(client_data("POST", "/v1/refresh", c2, unreg)))
        self.assertEqual((r.status, (await r.json())["error"]), (401, "assertion_invalid"))
        self.assertIsNotNone(await self.store.get_handle(handle))
        c3 = await self.challenge()
        reg = json.dumps({"apns_token": "cd" * 32, "environment": "sandbox", "app_version": "1.1"}).encode()
        r = await self.app_call("/v1/register", device, reg, challenge=c3,
                                assertion=device.assertion(client_data("POST", "/v1/refresh", c3, reg)))
        self.assertEqual((r.status, (await r.json())["error"]), (401, "assertion_invalid"))
        # The same body signed for its own endpoint works (positive control).
        r = await self.app_call("/v1/unregister", device, unreg)
        self.assertEqual(r.status, 200)

    async def test_unknown_body_fields_are_refused(self):
        device = await self.attest()
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "sandbox",
                                                         "app_version": "1.0", "handle": "A" * 22})
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_request"))

    async def test_assertion_binds_the_body(self):
        device = await self.attest()
        body = json.dumps({"apns_token": "ab" * 32, "environment": "sandbox", "app_version": "1.0"}).encode()
        c = await self.challenge()
        signed_for_other = device.assertion(client_data("POST", "/v1/register", c, body).replace(b"ab", b"cd"))
        r = await self.app_call("/v1/register", device, body, challenge=c, assertion=signed_for_other)
        self.assertEqual((r.status, (await r.json())["error"]), (401, "assertion_invalid"))

    async def test_another_key_cannot_touch_a_handle(self):
        _dev, handle, _s, _t = await self.register()
        other = await self.attest()
        r = await self.app_call("/v1/unregister", other, {"handle": handle})
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertIsNotNone(await self.store.get_handle(handle))

    async def test_new_handles_limited_per_key_and_oldest_dropped(self):
        device = await self.attest()
        handles = []
        for _ in range(server.KEY_NEW_HANDLES[0]):
            handles.append((await self.register(device))[1])
            self.clock.advance(1)
        self.assertEqual(len(await self.store.handles_of_key(base64.b64encode(device.key_id).decode())),
                         server.MAX_HANDLES_PER_KEY)
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "sandbox",
                                                         "app_version": "1.0"})
        self.assertEqual((r.status, (await r.json())["error"]), (429, "rate_limited"))
        self.clock.advance(86400)
        await self.register(device)
        live = [h["handle"] for h in await self.store.handles_of_key(base64.b64encode(device.key_id).decode())]
        self.assertEqual(len(live), server.MAX_HANDLES_PER_KEY)
        self.assertNotIn(handles[0], live)
        self.assertIn(handles[1], live)

    async def test_refresh_keeps_handle_and_secret_and_changes_token(self):
        device, handle, secret, token = await self.register()
        new = "cd" * 32
        r = await self.app_call("/v1/refresh", device, {"handle": handle, "apns_token": new,
                                                        "environment": "sandbox", "app_version": "1.1"})
        self.assertEqual(r.status, 200)
        r = await self.push(handle, secret)
        self.assertEqual(r.status, 200)
        self.assertEqual(self.fake.pushes[-1]["token"], new)

    async def test_refreshes_limited_per_handle(self):
        device, handle, _s, _t = await self.register()
        body = {"handle": handle, "apns_token": "cd" * 32, "environment": "sandbox", "app_version": "1.1"}
        for _ in range(server.HANDLE_REFRESHES[0]):
            self.assertEqual((await self.app_call("/v1/refresh", device, body)).status, 200)
        r = await self.app_call("/v1/refresh", device, body)
        self.assertEqual((r.status, (await r.json())["error"]), (429, "rate_limited"))

    async def test_another_key_cannot_use_up_a_handles_refreshes(self):
        device, handle, _s, _t = await self.register()
        other = await self.attest()
        body = {"handle": handle, "apns_token": "cd" * 32, "environment": "sandbox", "app_version": "1.1"}
        for _ in range(server.HANDLE_REFRESHES[0] + 2):
            r = await self.app_call("/v1/refresh", other, body)
            self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertEqual((await self.store.get_handle(handle))["apns_token"], _t)
        r = await self.app_call("/v1/refresh", device, body)
        self.assertEqual(r.status, 200)

    async def test_unregister_then_push_is_gone(self):
        device, handle, secret, _t = await self.register()
        r = await self.app_call("/v1/unregister", device, {"handle": handle})
        self.assertEqual(r.status, 200)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertEqual(self.fake.pushes, [])

    async def test_blocked_app_version_cannot_register(self):
        await self.store.block("app_version", "0.9")
        device = await self.attest()
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "sandbox",
                                                         "app_version": "0.9"})
        self.assertEqual((r.status, (await r.json())["error"]), (403, "app_version_blocked"))
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "sandbox",
                                                         "app_version": "1.0"})
        self.assertEqual(r.status, 201)

    async def test_blocked_key_cannot_register(self):
        device = await self.attest()
        await self.store.block("key", base64.b64encode(device.key_id).decode())
        r = await self.app_call("/v1/register", device, {"apns_token": "ab" * 32, "environment": "sandbox",
                                                         "app_version": "1.0"})
        self.assertEqual((r.status, (await r.json())["error"]), (403, "blocked"))


class Push(RelayCase):
    async def test_alert_push_has_only_fixed_text_and_the_ciphertext(self):
        _d, handle, secret, token = await self.register()
        ct = self.ct()
        r = await self.push(handle, secret, ct=ct, collapse="c0ffee", expires_at=int(self.clock()) + 120)
        self.assertEqual((r.status, await r.json()), (200, {"status": "sent"}))
        got = self.fake.pushes[-1]
        self.assertEqual(got["token"], token)
        self.assertEqual(got["payload"], {
            "aps": {"alert": {"title": "Approval request", "body": "Open ASB Approver to review it"},
                    "mutable-content": 1, "interruption-level": "time-sensitive", "thread-id": "asb",
                    "sound": "default", "category": "ASB_ENCRYPTED"}, "e": ct})
        self.assertEqual((got["push_type"], got["priority"], got["topic"], got["collapse"], got["expiration"]),
                         ("alert", "10", "com.example.asb-approver", "c0ffee", str(int(self.clock()) + 120)))

    async def test_clean_push_is_background(self):
        _d, handle, secret, _t = await self.register()
        ct = self.ct()
        r = await self.push(handle, secret, kind="clean", ct=ct)
        self.assertEqual(r.status, 200)
        got = self.fake.pushes[-1]
        self.assertEqual(got["payload"], {"aps": {"content-available": 1}, "e": ct})
        self.assertEqual((got["push_type"], got["priority"]), ("background", "5"))

    async def test_broker_cannot_put_text_in_the_clear(self):
        _d, handle, secret, _t = await self.register()
        r = await self.push(handle, secret, aps={"alert": "PHISH-CANARY"}, title="PHISH-CANARY")
        self.assertEqual(r.status, 200)
        self.assertNotIn("PHISH-CANARY", json.dumps(self.fake.pushes[-1]["payload"]))
        self.assertIn("Approval request", json.dumps(self.fake.pushes[-1]["payload"]))

    async def test_expiration_is_capped_at_an_hour_and_zero_stays_zero(self):
        _d, handle, secret, _t = await self.register()
        await self.push(handle, secret, expires_at=int(self.clock()) + 86400)
        self.assertEqual(self.fake.pushes[-1]["expiration"], str(int(self.clock()) + 3600))
        await self.push(handle, secret, expires_at=0)
        self.assertEqual(self.fake.pushes[-1]["expiration"], "0")
        r = await self.push(handle, secret, expires_at=int(self.clock()) - 1)
        self.assertEqual((r.status, (await r.json())["error"]), (400, "expired"))

    async def test_wrong_secret_is_403_and_unknown_handle_is_410(self):
        _d, handle, secret, _t = await self.register()
        r = await self.push(handle, secret[:-2] + "AA")
        self.assertEqual((r.status, (await r.json())["error"]), (403, "forbidden"))
        r = await self.push("A" * 22, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertEqual(self.fake.pushes, [])
        self.assertEqual((await self.push(handle, secret)).status, 200)

    async def test_guessing_blocks_the_ip(self):
        _d, handle, secret, _t = await self.register()
        for _ in range(server.IP_FAILURES[0]):
            r = await self.push(handle, "x" * 43)
            self.assertEqual(r.status, 403)
        r = await self.push(handle, secret)          # even the right secret, from that IP, for now
        self.assertEqual((r.status, (await r.json())["error"]), (429, "ip_blocked"))
        self.clock.advance(server.IP_FAILURES[1])
        self.assertEqual((await self.push(handle, secret)).status, 200)

    async def test_ciphertext_limits(self):
        _d, handle, secret, _t = await self.register()
        r = await self.push(handle, secret, ct="A" * (server.CT_MAX + 4))
        self.assertEqual((r.status, (await r.json())["error"]), (413, "too_large"))
        r = await self.push(handle, secret, ct=base64.b64encode(b"\x02" + os.urandom(100)).decode())
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_ciphertext"))
        r = await self.push(handle, secret, ct="not base64!")
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_request"))
        biggest = "A" * (server.CT_MAX - 4) + "AA=="
        biggest = base64.b64encode(b"\x01" + base64.b64decode(biggest)[1:]).decode()
        self.assertEqual(len(biggest), server.CT_MAX)
        r = await self.push(handle, secret, ct=biggest, collapse="x" * 64)
        self.assertEqual(r.status, 200)
        self.assertLessEqual(self.fake.pushes[-1]["size"], 4096)

    async def test_kind_and_collapse_are_checked(self):
        _d, handle, secret, _t = await self.register()
        r = await self.push(handle, secret, kind="notice")
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_kind"))
        r = await self.push(handle, secret, collapse="x" * 65)
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_collapse"))
        r = await self.push(handle, secret, collapse="caf\u00e9")
        self.assertEqual((r.status, (await r.json())["error"]), (400, "bad_collapse"))
        self.assertEqual(self.fake.pushes, [])

    async def test_per_handle_limit_counts_clean_as_half(self):
        _d, handle, secret, _t = await self.register()
        limit = server.HANDLE_PUSHES[0][0]
        for _ in range(limit - 1):
            self.assertEqual((await self.push(handle, secret)).status, 200)
        self.assertEqual((await self.push(handle, secret, kind="clean")).status, 200)
        self.assertEqual((await self.push(handle, secret, kind="clean")).status, 200)   # limit reached exactly
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (429, "rate_limited"))
        self.assertTrue(0 < int(r.headers["retry-after"]) <= 600)
        self.assertEqual(len(self.fake.pushes), limit + 1)

    async def test_unregistered_deletes_handle_unless_refreshed_since(self):
        device, handle, secret, _t = await self.register(token="dead" + "0" * 60)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertIsNone(await self.store.get_handle(handle))
        # Apple's timestamp predates the token change: keep the handle.
        device, handle, secret, _t = await self.register(token="dead" + "1" * 60)
        await self.store.db.execute("UPDATE handles SET token_changed = ? WHERE handle = ?",
                                    (int(self.clock()) + 10**6, handle))
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (503, "retry"))
        self.assertIsNotNone(await self.store.get_handle(handle))

    async def test_bad_device_token_keeps_the_handle(self):
        _d, handle, secret, _t = await self.register(token="baad" + "0" * 60)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, await r.json()), (502, {"error": "apns_rejected", "reason": "BadDeviceToken"}))
        self.assertIsNotNone(await self.store.get_handle(handle))

    async def test_apple_429_backs_off_that_handle_only(self):
        _d, slow, slow_secret, _t = await self.register(token="1111" + "0" * 60)
        _d, other, other_secret, _t = await self.register()
        r = await self.push(slow, slow_secret)
        self.assertEqual((r.status, r.headers["retry-after"]), (429, str(server.HANDLE_BACKOFF_DEFAULT)))
        sent = len(self.fake.pushes)
        r = await self.push(slow, slow_secret)
        self.assertEqual(r.status, 429)
        self.assertEqual((await self.push(other, other_secret)).status, 200)
        self.assertEqual(len(self.fake.pushes), sent + 1)

    async def test_too_many_provider_token_updates_backs_off_everyone_not_the_handle(self):
        _d, h, sec, _t = await self.register(token="2222" + "0" * 60)
        _d, other, other_secret, _t = await self.register()
        r = await self.push(h, sec)
        self.assertEqual((r.status, (await r.json())["error"]), (503, "apns_unavailable"))
        self.assertEqual(r.headers["retry-after"], str(server.TOKEN_UPDATES_BACKOFF))
        self.assertEqual((await self.store.get_handle(h))["backoff_until"], 0)
        self.assertTrue(any("TooManyProviderTokenUpdates" in line for line in self.logs))
        r = await self.push(other, other_secret)        # everyone waits: it is our key, not that device
        self.assertEqual((r.status, (await r.json())["error"]), (503, "apns_unavailable"))
        self.assertEqual(self.fake.pushes, [])

    async def test_apple_503_backs_off_every_instance(self):
        _d, h503, s503, _t = await self.register(token="5050" + "0" * 60)
        _d, handle, secret, _t = await self.register()
        r = await self.push(h503, s503)
        self.assertEqual((r.status, r.headers["retry-after"]), (503, "7"))
        # A second instance on the same database sees the back-off without asking Apple.
        from aiohttp.test_utils import TestClient, TestServer
        relay2 = self.make_relay(self.cfg)
        client2 = TestClient(TestServer(server.make_app(relay2)))
        await client2.start_server()
        try:
            r = await client2.post("/v1/push", json={"handle": handle, "kind": "alert", "ct": self.ct(),
                                                     "expires_at": int(self.clock()) + 60},
                                   headers={"authorization": f"Bearer {secret}"})
            self.assertEqual((r.status, (await r.json())["error"]), (503, "apns_unavailable"))
            self.assertEqual(self.fake.pushes, [])
            self.clock.advance(8)
            r = await client2.post("/v1/push", json={"handle": handle, "kind": "alert", "ct": self.ct(),
                                                     "expires_at": int(self.clock()) + 60},
                                   headers={"authorization": f"Bearer {secret}"})
            self.assertEqual(r.status, 200)
        finally:
            await client2.close()
            await relay2.apns.close()

    async def test_expired_provider_token_is_renewed_and_retried(self):
        _d, handle, secret, _t = await self.register(token="7777" + "0" * 60)
        await self.push("A" * 22, "x" * 43)           # nothing sent: no token yet
        r = await self.push(handle, secret)          # first token is fresh: Apple refused it, too soon to renew
        self.assertEqual((r.status, (await r.json())["error"]), (503, "apns_unavailable"))
        self.clock.advance(21 * 60)
        self.fake.expired_once.discard("7777" + "0" * 60)
        r = await self.push(handle, secret)
        self.assertEqual(r.status, 200)
        self.assertEqual(len(self.fake.tokens_seen), 2)

    async def test_stale_handle_is_gone_after_180_days(self):
        _d, handle, secret, _t = await self.register()
        self.clock.advance(server.HANDLE_MAX_AGE + 1)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))
        self.assertIsNone(await self.store.get_handle(handle))

    async def test_sweep_drops_stale_handles(self):
        _d, handle, _s, _t = await self.register()
        self.clock.advance(server.HANDLE_MAX_AGE + 1)
        self.assertEqual(await self.store.sweep(server.HANDLE_MAX_AGE), 1)
        self.assertIsNone(await self.store.get_handle(handle))

    async def test_kill_switch_is_403_and_keeps_the_handle(self):
        # Blocks can be lifted, so they must not tell the broker to drop the device (that is what 410 means).
        device, handle, secret, _t = await self.register(version="1.0 (1)")
        await self.store.block("handle", handle)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (403, "blocked"))
        self.assertIsNotNone(await self.store.get_handle(handle))
        await self.store.unblock("handle", handle)
        self.assertEqual((await self.push(handle, secret)).status, 200)
        await self.store.block("app_version", "1.0 (1)")
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (403, "blocked"))
        # The user updates the app: its refresh carries the new version, and the same handle works again.
        r = await self.app_call("/v1/refresh", device, {"handle": handle, "apns_token": _t, "environment": "sandbox",
                                                        "app_version": "1.0 (2)"})
        self.assertEqual(r.status, 200)
        self.assertEqual((await self.push(handle, secret)).status, 200)

    async def test_refresh_does_not_reveal_another_keys_handle_block(self):
        _d, handle, _s, _t = await self.register()
        await self.store.block("handle", handle)
        other = await self.attest()
        r = await self.app_call("/v1/refresh", other, {"handle": handle, "apns_token": "cd" * 32,
                                                       "environment": "sandbox", "app_version": "1.1"})
        self.assertEqual((r.status, (await r.json())["error"]), (410, "handle_gone"))   # same as no handle at all

    async def test_unregistered_for_an_old_token_never_deletes_a_refreshed_handle(self):
        device, handle, secret, old = await self.register(token="dead" + "2" * 60)
        new = "cd" * 32

        real_send = self.relay.apns.send

        async def send_then_refresh(*a, **kw):
            res = await real_send(*a, **kw)                          # Apple: 410 for the old token...
            await self.store.refresh_handle(handle, base64.b64encode(device.key_id).decode(), new, "1.0")
            return res                                               # ...answered after the app refreshed
        self.relay.apns.send = send_then_refresh
        self.clock.advance(5)
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (503, "retry"))
        self.assertEqual((await self.store.get_handle(handle))["apns_token"], new)

    async def test_blocked_network_from_config(self):
        import ipaddress
        _d, handle, secret, _t = await self.register()
        self.relay.cfg.blocked_networks = [ipaddress.ip_network("127.0.0.0/8")]
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (403, "blocked"))

    async def test_pushes_limited_per_ip(self):
        _d, handle, secret, _t = await self.register()
        self.relay.ips.hit("push", "127.0.0.1", server.IP_PUSHES[0], server.IP_PUSHES[1],
                           cost=server.IP_PUSHES[0])
        r = await self.push(handle, secret)
        self.assertEqual((r.status, (await r.json())["error"]), (429, "rate_limited"))

    async def test_old_broker_protocol_is_refused(self):
        _d, handle, secret, _t = await self.register()
        r = await self.client.post("/v1/push", json={"handle": handle, "kind": "alert", "ct": self.ct(),
                                                     "expires_at": 0},
                                   headers={"authorization": f"Bearer {secret}", "x-asb-relay-protocol": "0"})
        self.assertEqual((r.status, (await r.json())["error"]), (400, "protocol_unsupported"))


class NothingSensitiveIsLogged(RelayCase):
    async def test_logs_hold_no_secret_token_ciphertext_or_ip(self):
        device, handle, secret, token = await self.register()
        ct = self.ct()
        self.assertEqual((await self.push(handle, secret, ct=ct)).status, 200)
        self.assertEqual((await self.push(handle, "x" * 43)).status, 403)
        text = "\n".join(self.logs)
        # Positive control: the request log ran and names the routes and the handle.
        self.assertIn('"route":"/v1/push"', text)
        self.assertIn('"route":"/v1/register"', text)
        self.assertIn(handle, text)
        for needle in (secret, token, ct, ct[:40], "127.0.0.1", base64.b64encode(device.key_id).decode()):
            self.assertNotIn(needle, text)

    async def test_health(self):
        r = await self.client.get("/v1/health")
        body = await r.json()
        self.assertEqual((r.status, body["status"], body["min_broker_protocol"]), (200, "ok", 1))
        self.relay.stopping = True
        r = await self.client.get("/v1/health")
        self.assertEqual(r.status, 503)


class ClientIp(RelayCase):
    async def test_header_mode_uses_the_platform_header(self):
        from asb_relay.config import parse_client_ip
        self.relay._ip_mode = parse_client_ip("header:x-relay-client-ip")
        for _ in range(server.IP_FAILURES[0]):
            await self.client.post("/v1/push", json={}, headers={"x-relay-client-ip": "198.51.100.7",
                                                                 "authorization": "nope"})
        r = await self.client.get("/v1/challenge", headers={"x-relay-client-ip": "198.51.100.7"})
        self.assertEqual((r.status, (await r.json())["error"]), (429, "ip_blocked"))
        r = await self.client.get("/v1/challenge", headers={"x-relay-client-ip": "198.51.100.8"})
        self.assertEqual(r.status, 200)

    async def test_header_mode_distrusts_a_repeated_or_unparsable_header(self):
        from asb_relay.config import parse_client_ip
        self.relay._ip_mode = parse_client_ip("header:x-relay-client-ip")
        req = self.client.session.post
        url = self.client.make_url("/v1/push")
        r = await req(url, json={}, headers=[("x-relay-client-ip", "198.51.100.7"),
                                             ("x-relay-client-ip", "198.51.100.8")])
        self.assertEqual(r.status, 401)
        # The failure is charged to "unknown", not to the first address a client could put there.
        self.assertGreater(self.relay.ips.over("fail", "unknown", 1, server.IP_FAILURES[1]), 0)
        self.assertEqual(self.relay.ips.over("fail", "198.51.100.7", 1, server.IP_FAILURES[1]), 0)
        r = await req(url, json={}, headers={"x-relay-client-ip": "not-an-address"})
        self.assertEqual(r.status, 401)
        self.assertGreater(self.relay.ips.over("fail", "unknown", 2, server.IP_FAILURES[1]), 0)

    async def test_ipv4_mapped_client_hits_the_ipv4_block(self):
        import ipaddress
        from asb_relay.config import parse_client_ip
        self.relay._ip_mode = parse_client_ip("header:x-relay-client-ip")
        self.relay.cfg.blocked_networks = [ipaddress.ip_network("198.51.100.0/24")]
        r = await self.client.get("/v1/challenge", headers={"x-relay-client-ip": "::ffff:198.51.100.7"})
        self.assertEqual((r.status, (await r.json())["error"]), (403, "blocked"))
        r = await self.client.get("/v1/challenge", headers={"x-relay-client-ip": "::ffff:203.0.113.7"})
        self.assertEqual(r.status, 200)

    async def test_xff_lines_are_joined_before_counting_from_the_right(self):
        from asb_relay.config import parse_client_ip
        self.relay._ip_mode = parse_client_ip("xff:1")
        url = self.client.make_url("/v1/push")
        for i in range(server.IP_FAILURES[0]):
            # The platform appends its own line; a second client-sent line must not become "the last one".
            await self.client.session.post(url, json={}, headers=[("x-forwarded-for", f"10.0.0.{i}"),
                                                                  ("x-forwarded-for", "203.0.113.9")])
        r = await self.client.get("/v1/challenge", headers={"x-forwarded-for": "203.0.113.9"})
        self.assertEqual((r.status, (await r.json())["error"]), (429, "ip_blocked"))
        r = await self.client.get("/v1/challenge", headers={"x-forwarded-for": "10.0.0.1"})
        self.assertEqual(r.status, 200)

    async def test_xff_mode_takes_the_address_the_platform_appended(self):
        from asb_relay.config import parse_client_ip
        self.relay._ip_mode = parse_client_ip("xff:1")
        for i in range(server.IP_FAILURES[0]):
            # The client controls everything left of the last entry; changing it must not dodge the block.
            await self.client.post("/v1/push", json={}, headers={"x-forwarded-for": f"10.0.0.{i}, 203.0.113.9",
                                                                 "authorization": "nope"})
        r = await self.client.get("/v1/challenge", headers={"x-forwarded-for": "10.9.9.9, 203.0.113.9"})
        self.assertEqual((r.status, (await r.json())["error"]), (429, "ip_blocked"))
