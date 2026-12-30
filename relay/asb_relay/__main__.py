"""python -m asb_relay: serve on $PORT until SIGTERM (then finish in-flight requests and close cleanly)."""

import asyncio
import json
import logging
import sys
import time

from aiohttp import web

from . import VERSION
from .apns import ApnsClient, SharedProviderToken, load_signing_key, quiet_libraries
from .config import Config, ConfigError
from .server import Relay, make_app
from .store import Store, open_database


def _utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class JsonFormatter(logging.Formatter):
    """One JSON object per line (Cloud Run and Cloudflare both parse these). Messages are fixed text from this
    code; exception tracebacks are left out, since their text can carry request data."""

    def format(self, record):
        msg = record.getMessage()
        if record.name == "asb_relay.access":
            try:
                return json.dumps({"severity": record.levelname, "time": _utc(record.created), **json.loads(msg)},
                                  separators=(",", ":"))
            except ValueError:
                pass
        return json.dumps({"severity": record.levelname, "logger": record.name, "message": msg,
                           "time": _utc(record.created)},
                          separators=(",", ":"))


def setup_logging(level):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    quiet_libraries()


async def build(cfg):
    db = await open_database(cfg.database_url)
    store = Store(db)
    provider = SharedProviderToken(store, cfg.team_id, cfg.key_id, load_signing_key(cfg.apns_key_pem), cfg.token_key)
    apns = ApnsClient(cfg.apns_urls, provider, ca_file=cfg.apns_ca_file)
    relay = Relay(cfg, store, apns)
    app = make_app(relay)

    async def on_startup(_app):
        relay.sweep_task = asyncio.create_task(relay.sweeper())

    async def on_shutdown(_app):
        relay.stopping = True

    async def on_cleanup(_app):
        task = getattr(relay, "sweep_task", None)
        if task:
            task.cancel()     # then wait, so a sweep mid-query is done before the pool closes
            await asyncio.gather(task, return_exceptions=True)
        await apns.close()
        await db.close()

    app.on_startup.append(on_startup)
    app.on_shutdown.append(on_shutdown)
    app.on_cleanup.append(on_cleanup)
    return app


def main():
    try:
        cfg = Config.from_env()
    except ConfigError as e:
        print(f"asb-relay: {e}", file=sys.stderr)
        return 2
    setup_logging(cfg.log_level)
    log = logging.getLogger("asb_relay")
    if cfg.dev_mode:
        log.warning("RELAY_DEV_MODE is on: development only, never with real APNs")
    log.info("asb-relay %s listening on port %d", VERSION, cfg.port)
    web.run_app(build(cfg), host=cfg.host, port=cfg.port, access_log=None, print=None,
                shutdown_timeout=cfg.shutdown_timeout, handle_signals=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
