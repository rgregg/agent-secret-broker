"""Operator commands (run inside the image, with the same RELAY_DATABASE_URL):

    python -m asb_relay.admin gen-token-key                 print a new RELAY_TOKEN_KEY (32 random bytes, base64)
    python -m asb_relay.admin block handle|key|app_version VALUE [NOTE]
    python -m asb_relay.admin unblock handle|key|app_version VALUE
    python -m asb_relay.admin blocks                        list the kill-switch entries
    python -m asb_relay.admin stats                         counts of keys and handles (no tokens)
    python -m asb_relay.admin sweep                         drop expired challenges, old counters, stale handles

IP blocks are not stored (the relay keeps no IP addresses in its database): set RELAY_BLOCKED_IPS instead.
"""

import asyncio
import base64
import os
import sys

from .config import ConfigError, database_url
from .server import HANDLE_MAX_AGE
from .store import BLOCK_KINDS, Store, open_database


async def _run(argv):
    db = await open_database(database_url(os.environ))
    store = Store(db)
    try:
        cmd = argv[0]
        if cmd == "block" and len(argv) >= 3 and argv[1] in BLOCK_KINDS:
            await store.block(argv[1], argv[2], " ".join(argv[3:]))
            print("blocked")
        elif cmd == "unblock" and len(argv) == 3 and argv[1] in BLOCK_KINDS:
            print("unblocked" if await store.unblock(argv[1], argv[2]) else "not blocked")
        elif cmd == "blocks":
            for kind, value, created, note in await store.blocks():
                print(f"{kind}\t{value}\t{created}\t{note}")
        elif cmd == "stats":
            keys = (await db.fetchone("SELECT COUNT(*) FROM attested_keys"))[0]
            rows = await db.fetchall("SELECT apns_env, COUNT(*) FROM handles GROUP BY apns_env ORDER BY apns_env")
            print(f"attested keys: {keys}")
            for env, n in rows:
                print(f"handles ({env}): {n}")
        elif cmd == "sweep":
            print(f"stale handles removed: {await store.sweep(HANDLE_MAX_AGE)}")
        else:
            print(__doc__, file=sys.stderr)
            return 2
        return 0
    finally:
        await db.close()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["gen-token-key"]:
        print(base64.b64encode(os.urandom(32)).decode())
        return 0
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        return asyncio.run(_run(argv))
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
