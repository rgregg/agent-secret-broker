"""Builds the snapshot each read-only admin view is projected from (see admin_api.py).

`AdminMixin.admin_snapshot(view, params, client)` copies in-memory state only. It never calls `available()` (which can
start a vault refresh), `refresh_catalog()`, `machines.rdns()`, `Broker.pending()` or `ClientStore.pending()` (those
expire entries as they read), or any backend, and it never reads a file. What it returns may hold more than a view
shows: admin_api.project keeps only the fields VIEWS lists.
"""
import threading
import time

from . import admin_api
from . import clientver
from . import sshkey
from . import tlspin


def _hour(t):
    """An epoch time rounded down to the hour, ISO (None stays None)."""
    if not t:
        return None
    return time.strftime("%Y-%m-%dT%H:00:00Z", time.gmtime(int(t) // 3600 * 3600))


def _date(t):
    return time.strftime("%Y-%m-%d", time.gmtime(t)) if t else ""


class AdminMixin:
    """Mixed into Broker. Needs: clients, cfg, status, _internal_secrets, _audit."""

    def _init_admin(self):
        # The first sequence number this process writes, read BEFORE the rollup is published: a record logged
        # from here on is fed live (seq >= before), one logged earlier is read by the backfill (seq < before).
        path = getattr(self._audit, "_path", None)
        with getattr(self._audit, "_lock", threading.Lock()):
            before = getattr(self._audit, "_seq", 0)
        self.admin_limiter = admin_api.Limiter()
        self.admin_rollup = admin_api.Rollup()
        threading.Thread(target=self.admin_rollup.backfill, args=(path, before), daemon=True).start()

    def _admin_feed(self, event, fields):
        rollup = getattr(self, "admin_rollup", None)
        if rollup is not None and getattr(self._audit, "_path", None):
            try:
                rollup.feed(event, fields)
            except Exception:  # noqa: BLE001 -- counting must never break an audit write
                pass

    # -- the views -----------------------------------------------------------------------------------------
    def admin_snapshot(self, view, params, client):
        if view == "clients":
            return self._admin_clients(client)
        if view == "broker":
            return self._admin_broker()
        if view == "credentials":
            return self._admin_credentials(params.get("name"))
        if view == "failures":
            return self.admin_rollup.snapshot(params.get("days", admin_api.DEFAULT_DAYS), self._admin_live_names())
        raise KeyError(view)

    def _admin_clients(self, client):
        threshold = clientver.threshold(self.clients.cfg.get("min_version"))
        rows = []
        for c in self.clients.rows():               # copies, newest first; revoked rows included
            version = c.get("client_version") or ""
            kind = clientver.kind_of(c.get("client_kind")) if clientver.valid(version) else ""
            rows.append({"name": c["name"], "state": c["state"], "version": clientver.label(version), "kind": kind,
                         "outdated": clientver.judge(version, kind, threshold),
                         "last_seen": _hour(c.get("last_seen")), "last_source": c.get("last_source") or "",
                         "claim_unverified": c.get("claim") or "", "created": _date(c.get("created")),
                         "self": c["id"] == client["id"]})
        return {"threshold": threshold, "clients": rows}

    def _admin_broker(self):
        st = self.status()                          # in-memory only (see Broker.status)
        return {"version": st["version"], "build_time": st["build_time"], "started_at": st["started_at"],
                "uptime_s": st["uptime_s"], "latest_client_version": clientver.expected(
                    self.clients.cfg.get("min_version"), self.clients.cfg.get("update_notice", True)),
                "backend_type": st["backend"]["type"], "notify": st["notifiers"],
                "features": {k: (v.get("enabled") if isinstance(v, dict) else v)
                             for k, v in st["features"].items()},
                "client_list": st["features"].get("client_list", "ok")}

    def _admin_live_names(self):
        internal = self._internal_secrets()[0]
        return frozenset(n for n in self.cfg["secrets"] if n not in internal)

    def _admin_credentials(self, name=None):
        secrets_ = self.cfg["secrets"]              # replaced copy-on-write: an atomic reference, no lock needed
        internal = self._internal_secrets()[0]
        rows = []
        for n in sorted(secrets_):
            if n in internal or (name is not None and n != name):
                continue
            sc = secrets_[n]
            ssh = bool(sc.get("ssh"))
            fp = None
            if ssh:
                try:
                    fp = sshkey.fingerprint(sshkey.blob_from_line(str(sc.get("ssh_public_key") or "")))
                except Exception:  # noqa: BLE001 -- a bad stored key shows no fingerprint
                    fp = None
            tls = (sc.get("_tls") or {}).get("fingerprint")
            pins = sorted({tlspin.show(p) for p in (tls if isinstance(tls, (list, tuple)) else [tls] if tls else [])
                           if isinstance(p, str)})
            kind = "ssh" if ssh else "oauth2" if sc.get("_oauth2") else "websocket" if sc.get("_ws") else "http"
            rows.append({"name": n, "kind": kind, "vars": [] if ssh else sorted(sc.get("vars") or {}),
                         "allowed_hosts": list(sc.get("allowed_hosts") or []), "tls_pins": pins,
                         "ssh_fingerprint": fp})
        if name is not None and not rows:
            raise admin_api.Refused(404, "not_found", "no such credential")
        return {"credentials": rows}
