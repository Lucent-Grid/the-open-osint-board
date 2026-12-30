"""Shared analyst workspace (cases, reports, watchlist, …) on the server.

Clients keep a local copy and send per-item changes. Each item carries a
version; a change based on an old version is returned as a conflict so the
client can merge instead of overwriting a colleague's edit."""

import json
import re

from .db import now_iso

COLLECTIONS = ("actors", "campaigns", "cases", "reports", "customIOCs", "watchlist", "links")
ID_RE = re.compile(r"^[\w.-]{1,64}$")
# These end up inside HTML class names and labels in the UI
LABEL_KEYS = {"severity", "status", "tlp", "type"}
LABEL_RE = re.compile(r"[^\w :+./&()-]")
MAX_ITEM = 256 * 1024


class WorkspaceError(ValueError):
    pass


def clean(v, key="", depth=0):
    """Records are shared between users and the UI builds HTML from them, so
    defuse anything that could start a tag. '<' in ordinary text ('a < b') is kept."""
    if depth > 8:
        raise WorkspaceError("Record is nested too deeply")
    if isinstance(v, str):
        if key in LABEL_KEYS:
            return LABEL_RE.sub("", v)[:60]
        return re.sub(r"<(?=[A-Za-z/!?])", "\u2039", v)
    if isinstance(v, list):
        return [clean(x, key, depth + 1) for x in v]
    if isinstance(v, dict):
        return {clean(str(k))[:80]: clean(x, k, depth + 1) for k, x in v.items()}
    return v


def _check(coll, item):
    if coll not in COLLECTIONS:
        raise WorkspaceError(f"Unknown collection '{coll}'")
    if not isinstance(item, dict) or not ID_RE.match(str(item.get("id", ""))):
        raise WorkspaceError("Each record needs an id of letters, digits, _ . -")
    item = clean(item)
    text = json.dumps(item)
    if len(text) > MAX_ITEM:
        raise WorkspaceError("Record is too large")
    return text


class Workspace:
    def __init__(self, db):
        self.db = db

    def _rev(self, c):
        r = c.execute("SELECT COALESCE(MAX(rev),0)+1 FROM workspace_items").fetchone()[0]
        return r

    def _out(self, r):
        return {"collection": r["collection"], "id": r["item_id"], "version": r["version"], "seq": r["seq"],
                "deleted": bool(r["deleted"]), "data": None if r["deleted"] else json.loads(r["data"]),
                "updated_by": r["updated_by"], "updated_at": r["updated_at"]}

    def snapshot(self, since=0):
        rows = self.db.all("SELECT * FROM workspace_items WHERE rev>? ORDER BY seq", (since,))
        return {"initialized": self.db.get_setting("workspace_initialized") == "1",
                "rev": max([since] + [r["rev"] for r in rows]), "items": [self._out(r) for r in rows]}

    def put(self, c, coll, item, user, seed=0):
        """Insert or replace without a version check (server-side use)."""
        text, rev = _check(coll, item), self._rev(c)
        c.execute("INSERT INTO workspace_items(collection,item_id,data,rev,seq,seed,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(collection,item_id) DO UPDATE SET data=excluded.data, version=version+1, rev=excluded.rev, "
                  "seed=excluded.seed, deleted=0, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
                  (coll, item["id"], text, rev, rev, seed, user, now_iso()))

    def sync(self, changes, user):
        if not isinstance(changes, list) or len(changes) > 5000:
            raise WorkspaceError("changes must be a list")
        out = []
        with self.db.tx() as c:
            for ch in changes:
                coll, iid = str(ch.get("collection")), str(ch.get("id"))
                if coll not in COLLECTIONS:
                    raise WorkspaceError(f"Unknown collection '{coll}'")
                row = c.execute("SELECT * FROM workspace_items WHERE collection=? AND item_id=?", (coll, iid)).fetchone()
                have = row["version"] if row else 0
                if have != ch.get("base_version", 0):
                    out.append({"collection": coll, "id": iid, "conflict": True, "item": self._out(row) if row else None})
                    continue
                if ch.get("data") is None:
                    if row:
                        c.execute("UPDATE workspace_items SET deleted=1, data='{}', seed=0, version=version+1, rev=?, updated_by=?, updated_at=? "
                                  "WHERE collection=? AND item_id=?", (self._rev(c), user, now_iso(), coll, iid))
                else:
                    if str(ch["data"].get("id") if isinstance(ch["data"], dict) else "") != iid:
                        raise WorkspaceError("Record id does not match")
                    self.put(c, coll, ch["data"], user)
                row = c.execute("SELECT * FROM workspace_items WHERE collection=? AND item_id=?", (coll, iid)).fetchone()
                out.append({"collection": coll, "id": iid, "ok": True, "item": self._out(row) if row else None})
        return out

    def import_items(self, items, user):
        """First contact from a browser that still has localStorage data.
        Never overwrites real work: only untouched sample records are replaced,
        and samples are only accepted while the workspace is still empty."""
        if not isinstance(items, list) or len(items) > 5000:
            raise WorkspaceError("items must be a list")
        added = 0
        with self.db.tx() as c:
            r = c.execute("SELECT value FROM settings WHERE key='workspace_initialized'").fetchone()
            fresh = not r
            for it in items:
                coll, data, seed = str(it.get("collection")), it.get("data"), bool(it.get("seed"))
                if seed and not fresh:
                    continue
                _check(coll, data)
                row = c.execute("SELECT seed FROM workspace_items WHERE collection=? AND item_id=?", (coll, str(data["id"]))).fetchone()
                if row and not row["seed"]:
                    continue
                self.put(c, coll, data, user, int(seed))
                added += 0 if seed else 1
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('workspace_initialized','1')")
        return added
