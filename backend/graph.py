"""The knowledge graph: who uses what, and where it touches you.

MITRE ATT&CK's groups, malware, tools, campaigns, techniques and mitigations are
stored as STIX 2.1 objects with their relationships (library.db, public data).
Feeds are tied in through the malware names they report, CVEs through ATT&CK's
own text. Devices, cases and analyst links come from the private database and
are joined when somebody looks; they are never copied into the library."""

import json
import logging
import lzma
import re
import uuid

from library import INDICATOR_FEEDS, SEVERITIES
from netpulse.db import now_iso

log = logging.getLogger("toob.graph")

SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, attack_id TEXT DEFAULT '',
  aliases TEXT DEFAULT '[]', description TEXT DEFAULT '', source TEXT DEFAULT '',
  stix TEXT NOT NULL, added_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ent_type ON entities(type, name);
CREATE INDEX IF NOT EXISTS ix_ent_added ON entities(added_at, id);
CREATE TABLE IF NOT EXISTS relations (
  id TEXT PRIMARY KEY, src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL,
  description TEXT DEFAULT '', source TEXT DEFAULT '', modified TEXT DEFAULT '', added_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rel_src ON relations(src);
CREATE INDEX IF NOT EXISTS ix_rel_dst ON relations(dst);
CREATE INDEX IF NOT EXISTS ix_rel_added ON relations(added_at, id);
CREATE TABLE IF NOT EXISTS entity_names (name TEXT, entity_id TEXT, PRIMARY KEY (name, entity_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS labels (label TEXT PRIMARY KEY, entity_id TEXT);   -- malware name in a feed -> entity
CREATE INDEX IF NOT EXISTS ix_labels_entity ON labels(entity_id);
"""

KINDS = {"intrusion-set": "Threat group", "malware": "Malware", "tool": "Tool", "campaign": "Campaign",
         "attack-pattern": "Technique", "course-of-action": "Mitigation"}
MITRE_MARKING = "marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168"
LABEL_FEEDS = ("threatfox", "feodo", "malware_bazaar", "ssl_blacklist")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,8}")
LIMIT = 12


def oid(kind, value):
    """Stable STIX id: the same thing gets the same id in every export."""
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'toob:' + value)}"


def norm(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def label_name(label):
    """'win.cobalt_strike', 'Cobalt Strike C&C' -> 'Cobalt Strike'"""
    s = re.sub(r"^(win|elf|osx|apk|js|py|ps1|jar|vbs|php)\.", "", label.strip())
    return re.sub(r"\s*(C&C|C2|malware distribution|botnet).*$", "", s, flags=re.I).replace("_", " ").strip()


def _plain(text):
    text = re.sub(r"\(Citation: [^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return re.sub(r"</?code>", "", text).strip()


def parse(bundle):
    """ATT&CK bundle -> (entities, relations), current objects only."""
    ents, rels = {}, []
    for o in bundle.get("objects", []):
        if o.get("type") not in KINDS or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        desc = _plain(o.get("description"))
        aliases = [a for a in (o.get("aliases") or o.get("x_mitre_aliases") or []) if a != o["name"]]
        stix = {k: o[k] for k in ("type", "id", "created", "modified", "name", "kill_chain_phases", "is_family", "first_seen", "last_seen") if k in o}
        stix.update(spec_version="2.1", description=desc, external_references=[ref] if ref else [], object_marking_refs=[MITRE_MARKING])
        if aliases and o["type"] != "attack-pattern":
            stix["aliases"] = [o["name"], *aliases]
        if o["type"] in ("malware",):
            stix.setdefault("is_family", True)
        if o.get("x_mitre_platforms"):
            stix["x_mitre_platforms"] = o["x_mitre_platforms"]
        ents[o["id"]] = {"id": o["id"], "type": o["type"], "name": o["name"], "attack_id": ref.get("external_id", ""), "aliases": aliases,
                         "description": desc, "source": "MITRE ATT&CK", "stix": stix}
    for o in bundle.get("objects", []):
        if o.get("type") != "relationship" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        a, b = o.get("source_ref"), o.get("target_ref")
        if a not in ents or b not in ents or o["relationship_type"] == "revoked-by":
            continue
        desc = _plain(o.get("description"))
        rels.append({"id": o["id"], "src": a, "rel": o["relationship_type"], "dst": b, "description": desc, "source": "MITRE ATT&CK", "modified": o.get("modified", "")})
        for cve in set(CVE_RE.findall(desc)):
            _cve_rel(rels, ents[a], cve, desc, o.get("modified", ""))
    for e in ents.values():
        if e["type"] in ("intrusion-set", "malware", "tool", "campaign"):
            for cve in set(CVE_RE.findall(e["description"])):
                _cve_rel(rels, e, cve, "", e["stix"].get("modified", ""))
    return list(ents.values()), list({r["id"]: r for r in rels}.values())


def _cve_rel(rels, e, cve, desc, modified):
    if e["type"] in ("intrusion-set", "malware", "tool", "campaign"):
        rel = "exploits" if e["type"] == "malware" else "targets"
        rels.append({"id": oid("relationship", e["id"] + rel + cve), "src": e["id"], "rel": rel, "dst": cve, "description": desc,
                     "source": "MITRE ATT&CK", "modified": modified})


class Graph:
    def __init__(self, library, private_db=None):
        self.lib, self.db = library, library.db
        self.db._conn().executescript(SCHEMA)
        self.priv = private_db                  # toob_central.db: devices and workspace

    # ── Filling ─────────────────────────────────────────────────
    def count(self):
        return self.lib._count("SELECT COUNT(*) n FROM entities")

    def load(self, ents, rels):
        """Replace what came from ATT&CK, touching only rows that differ."""
        if len(ents) < 500:
            raise ValueError(f"only {len(ents)} ATT&CK objects")
        now = now_iso()
        with self.db.tx() as c:
            old = {r["id"]: r["stix"] for r in c.execute("SELECT id,stix FROM entities WHERE source='MITRE ATT&CK'")}
            new = set()
            for e in ents:
                new.add(e["id"])
                stix = json.dumps(e["stix"], separators=(",", ":"), sort_keys=True)
                if old.get(e["id"]) == stix:
                    continue
                c.execute("INSERT OR REPLACE INTO entities VALUES(?,?,?,?,?,?,?,?,?)", (e["id"], e["type"], e["name"], e["attack_id"],
                          json.dumps(e["aliases"]), e["description"], e["source"], stix, now))
                c.execute("DELETE FROM entity_names WHERE entity_id=?", (e["id"],))
                if e["type"] in ("intrusion-set", "malware", "tool", "campaign"):
                    c.executemany("INSERT OR IGNORE INTO entity_names VALUES(?,?)", [(n, e["id"]) for n in {norm(x) for x in [e["name"], *e["aliases"]]} if len(n) > 2])
            for i in old.keys() - new:
                c.execute("DELETE FROM entities WHERE id=?", (i,))
                c.execute("DELETE FROM entity_names WHERE entity_id=?", (i,))
            have = {r["id"]: (r["modified"], r["description"]) for r in c.execute("SELECT id,modified,description FROM relations WHERE source='MITRE ATT&CK'")}
            keep = set()
            for r in rels:
                keep.add(r["id"])
                if have.get(r["id"]) != (r["modified"], r["description"]):
                    c.execute("INSERT OR REPLACE INTO relations VALUES(?,?,?,?,?,?,?,?)",
                              (r["id"], r["src"], r["rel"], r["dst"], r["description"], r["source"], r["modified"], now))
            c.executemany("DELETE FROM relations WHERE id=?", [(i,) for i in have.keys() - keep])
            c.execute("DELETE FROM labels")
            c.execute("DELETE FROM entities WHERE source='Feeds'")
            c.execute("DELETE FROM entity_names WHERE entity_id NOT IN (SELECT id FROM entities)")
            self.lib.rev += 1
        self.map_labels()
        log.info(f"[graph] {len(ents)} objects, {len(rels)} relationships")

    def load_seed(self, seed_dir):
        f = seed_dir / "graph.json.xz"
        if self.count() or not f.exists():
            return
        d = json.loads(lzma.decompress(f.read_bytes()))
        self.load(d["entities"], d["relations"])

    def export_seed(self, folder):
        ents = [{**{k: r[k] for k in ("id", "type", "name", "attack_id", "description", "source")}, "aliases": json.loads(r["aliases"]), "stix": json.loads(r["stix"])}
                for r in self.db.all("SELECT * FROM entities WHERE source='MITRE ATT&CK' ORDER BY id")]
        rels = self.db.all("SELECT id,src,rel,dst,description,source,modified FROM relations WHERE source='MITRE ATT&CK' ORDER BY id")
        (folder / "graph.json.xz").write_bytes(lzma.compress(json.dumps({"entities": ents, "relations": rels}, separators=(",", ":")).encode(), preset=9))

    def map_labels(self):
        """Tie new malware names from the feeds to an entity. Families ATT&CK
        does not cover get an entity of their own."""
        new = [r["actor"] for r in self.db.all(
            f"SELECT DISTINCT actor FROM indicators WHERE feed IN ({','.join('?' * len(LABEL_FEEDS))}) AND actor<>'' AND actor NOT IN (SELECT label FROM labels)", LABEL_FEEDS)]
        if not new:
            return 0
        with self.db.tx() as c:
            for label in new:
                name = label_name(label)
                n = norm(name)
                if len(n) < 3 or n.startswith("unknown") or n in ("malware", "none", "generic"):
                    c.execute("INSERT OR IGNORE INTO labels VALUES(?,NULL)", (label,))
                    continue
                r = c.execute("SELECT e.id FROM entity_names x JOIN entities e ON e.id=x.entity_id WHERE x.name=? AND e.type IN ('malware','tool') "
                              "ORDER BY e.type LIMIT 1", (n,)).fetchone()
                eid = r["id"] if r else oid("malware", "malware:" + n)
                if not r:
                    now = now_iso()
                    t = now[:19] + ".000Z"
                    stix = {"type": "malware", "spec_version": "2.1", "id": eid, "created": t, "modified": t, "name": name, "is_family": True}
                    c.execute("INSERT OR IGNORE INTO entities VALUES(?,'malware',?,'','[]','',?,?,?)", (eid, name, "Feeds", json.dumps(stix), now))
                    c.execute("INSERT OR IGNORE INTO entity_names VALUES(?,?)", (n, eid))
                c.execute("INSERT OR IGNORE INTO labels VALUES(?,?)", (label, eid))
            self.lib.rev += 1
        return len(new)

    # ── Lookups ─────────────────────────────────────────────────
    @staticmethod
    def _node(r):
        return {"id": r["id"], "kind": r["type"], "label": r["name"], "sub": r["attack_id"] or r["source"]}

    def labels_of(self, ids):
        ids = list(ids)
        return [r["label"] for r in self.db.all(f"SELECT label FROM labels WHERE entity_id IN ({','.join('?' * len(ids))})", ids)] if ids else []

    def ioc_count(self, labels):
        if not labels:
            return 0
        q = ",".join("?" * len(labels))
        return self.lib._count(f"SELECT COUNT(DISTINCT value) n FROM indicators WHERE feed IN {LABEL_FEEDS} AND actor IN ({q})", labels)

    def find(self, name, types=("malware", "tool", "intrusion-set", "campaign")):
        r = self.db.one(f"SELECT e.* FROM entity_names x JOIN entities e ON e.id=x.entity_id WHERE x.name=? AND e.type IN ({','.join('?' * len(types))}) LIMIT 1", (norm(name), *types))
        return r

    def entity_for_label(self, label):
        r = self.db.one("SELECT e.* FROM labels l JOIN entities e ON e.id=l.entity_id WHERE l.label=?", (label or "",))
        return r and self._node(r)

    def entities(self, type_, q="", offset=0, size=50):
        """List with IOC, technique and software counts."""
        w, a = ["type=?"], [type_]
        if q:
            w.append("(name LIKE ? OR aliases LIKE ? OR attack_id LIKE ? OR id IN (SELECT entity_id FROM entity_names WHERE name=?))"); a += [f"%{q}%"] * 3 + [norm(q)]
        where = " AND ".join(w)
        uses = "(SELECT COUNT(*) FROM relations r JOIN entities t ON t.id=r.dst WHERE r.src=e.id AND r.rel='uses' AND t.type IN ({}))"
        rows = self.db.all(f"""SELECT e.*, {uses.format("'attack-pattern'")} techniques, {uses.format("'malware','tool'")} software,
                           (SELECT COUNT(*) FROM relations r WHERE r.src=e.id AND r.dst LIKE 'CVE-%') cves FROM entities e WHERE {where}
                           ORDER BY e.source='Feeds', e.name COLLATE NOCASE LIMIT ? OFFSET ?""", (*a, size, offset))
        out = []
        for r in rows:
            iocs = self.ioc_count(self.labels_of(self._software_ids(r["id"]) if type_ in ("intrusion-set", "campaign") else [r["id"]]))
            out.append({**self._node(r), "aliases": json.loads(r["aliases"]), "techniques": r["techniques"], "software": r["software"], "cves": r["cves"], "iocs": iocs,
                        "description": r["description"][:240], "source": r["source"]})
        return self.lib._count(f"SELECT COUNT(*) n FROM entities WHERE {where}", a), out

    def _software_ids(self, eid):
        return [r["dst"] for r in self.db.all("SELECT r.dst FROM relations r JOIN entities e ON e.id=r.dst WHERE r.src=? AND r.rel='uses' AND e.type IN ('malware','tool')", (eid,))]

    # ── One node and its neighbours ─────────────────────────────
    def node(self, nid, limit=LIMIT):
        """→ {"node", "detail", "groups": [{title, rel, dir, total, items}]} or None"""
        kind, _, key = nid.partition(":")
        if kind == "cve" or CVE_RE.fullmatch(nid):
            return self._cve(key or nid, limit)
        if kind in ("ioc", "device", "case", "actor", "camp") and key:
            return getattr(self, "_" + kind)(key, limit)
        return self._entity(nid, limit)

    def _links(self, nid, groups):
        """Links analysts drew by hand."""
        items = []
        for r in self._ws("links"):
            if nid in (r.get("src"), r.get("dst")):
                other = r["dst"] if r["src"] == nid else r["src"]
                items.append({"id": other, "kind": r.get("dst_kind" if r["src"] == nid else "src_kind", ""), "label": r.get("dst_label" if r["src"] == nid else "src_label", other),
                              "sub": r.get("note", ""), "link": r["id"], "rel": r.get("rel", "related-to")})
        if items:
            groups.append({"title": "Linked by your team", "rel": "related-to", "dir": "out", "total": len(items), "items": items[:50]})
        return groups

    def _ws(self, coll):
        """The team's own records. The samples TOOB ships with are left out: they are invented."""
        return [json.loads(r["data"]) for r in self.priv.all("SELECT data FROM workspace_items WHERE collection=? AND deleted=0 AND seed=0", (coll,))] if self.priv else []

    def _entity(self, eid, limit):
        r = self.db.one("SELECT * FROM entities WHERE id=?", (eid,))
        if not r:
            return None
        groups, titles = [], {
            ("uses", "out", "attack-pattern"): "Techniques used", ("uses", "out", "malware"): "Malware used", ("uses", "out", "tool"): "Tools used",
            ("uses", "in", "intrusion-set"): "Used by groups", ("uses", "in", "campaign"): "Used in campaigns", ("uses", "in", "malware"): "Malware that does this",
            ("uses", "in", "tool"): "Tools that do this", ("attributed-to", "in", "campaign"): "Campaigns", ("attributed-to", "out", "intrusion-set"): "Attributed to",
            ("mitigates", "in", "course-of-action"): "How to defend", ("mitigates", "out", "attack-pattern"): "Defends against",
            ("subtechnique-of", "out", "attack-pattern"): "Part of", ("subtechnique-of", "in", "attack-pattern"): "Sub-techniques"}
        for d, me, other in (("out", "src", "dst"), ("in", "dst", "src")):
            for g in self.db.all(f"SELECT r.rel, e.type, COUNT(*) n FROM relations r JOIN entities e ON e.id=r.{other} WHERE r.{me}=? GROUP BY 1,2", (eid,)):
                rows = self.db.all(f"SELECT e.*, r.description why FROM relations r JOIN entities e ON e.id=r.{other} WHERE r.{me}=? AND r.rel=? AND e.type=? ORDER BY e.name LIMIT ?",
                                   (eid, g["rel"], g["type"], limit))
                groups.append({"title": titles.get((g["rel"], d, g["type"]), f"{g['rel']} {KINDS[g['type']].lower()}"), "rel": g["rel"], "dir": d, "total": g["n"],
                               "items": [{**self._node(x), "why": x["why"]} for x in rows]})
        order = list(titles.values())
        groups.sort(key=lambda g: order.index(g["title"]) if g["title"] in order else 99)
        cves = self.db.all("SELECT r.dst, r.rel, r.description why FROM relations r WHERE r.src=? AND r.dst LIKE 'CVE-%' ORDER BY r.dst DESC", (eid,))
        if cves:
            groups.insert(0, {"title": "Exploits", "rel": cves[0]["rel"], "dir": "out", "total": len(cves), "items": [{**self._cve_node(x["dst"]), "why": x["why"]} for x in cves[:limit]]})
        hit = self._devices_with([x["dst"] for x in cves])
        if hit:
            groups.insert(0, {"title": "Your devices with a CVE this exploits", "rel": "targets", "dir": "out", "total": len(hit), "items": hit[:limit]})
        own = self.labels_of([eid])
        via = own if r["type"] in ("malware", "tool") else self.labels_of(self._software_ids(eid))
        n = self.ioc_count(via)
        if n:
            f = {"feeds": LABEL_FEEDS, "actors": via}
            items = [self._ioc_node(i) for i in self.lib.indicators(f, 0, limit)[1]]
            groups.append({"title": "Indicators" if own else "Indicators of the malware it uses", "rel": "indicates", "dir": "in", "total": n, "items": items, "labels": via[:200], "via": not own})
        if r["type"] == "intrusion-set":
            names = {norm(x) for x in [r["name"], *json.loads(r["aliases"])]}
            mine = [a for a in self._ws("actors") if self._actor_names(a) & names]
            if mine:
                groups.append({"title": "Your notes on this actor", "rel": "related-to", "dir": "in", "total": len(mine),
                               "items": [{"id": "actor:" + a["id"], "kind": "actor", "label": a.get("name", ""), "sub": "Your workspace"} for a in mine]})
        s = json.loads(r["stix"])
        ref = (s.get("external_references") or [{}])[0]
        return {"node": self._node(r), "groups": self._links(eid, groups), "detail": {
            "kind": KINDS[r["type"]], "aliases": json.loads(r["aliases"]), "description": r["description"], "source": r["source"], "url": ref.get("url", ""),
            "platforms": s.get("x_mitre_platforms", []), "tactics": [k["phase_name"].replace("-", " ") for k in s.get("kill_chain_phases", [])],
            "first": (s.get("first_seen") or "")[:10], "last": (s.get("last_seen") or "")[:10]}}

    @staticmethod
    def _actor_names(a):
        full = a.get("name", "")
        m = re.match(r"(.+?)\s*\((.+)\)$", full)
        return {n for n in (norm(x) for x in [full, *(m.groups() if m else ()), *(a.get("aliases") or [])] if isinstance(x, str)) if len(n) > 2}

    def _cve_node(self, cve):
        r = self.db.one("SELECT title, description, severity, exploited FROM cves WHERE id=?", (cve,))
        return {"id": "cve:" + cve, "kind": "cve", "label": cve, "sub": (r["title"] or r["description"][:90]) if r else "", "hot": bool(r and r["exploited"])}

    @staticmethod
    def _ioc_node(i):
        return {"id": "ioc:" + i["value"], "kind": "ioc", "label": i["value"], "sub": f"{i['type']}, {i['source']}"}

    def _devices_with(self, cves):
        if not (cves and self.priv):
            return []
        rows = self.priv.all("SELECT d.id, d.current_ip, d.hostname, GROUP_CONCAT(DISTINCT v.cve_id) cves FROM device_vulnerabilities v JOIN devices d ON d.id=v.device_id "
                             f"JOIN services s ON s.id=v.service_id WHERE v.status='Open' AND s.state='open' AND v.cve_id IN ({','.join('?' * len(cves))}) GROUP BY d.id", cves)
        return [{"id": f"device:{r['id']}", "kind": "device", "label": r["hostname"] or r["current_ip"] or f"Device {r['id']}", "sub": r["cves"].replace(",", ", "), "hot": True} for r in rows]

    def _cve(self, cve, limit):
        cve = cve.upper()
        d = self.lib.cve(cve)
        rels = self.db.all("SELECT e.*, r.description why FROM relations r JOIN entities e ON e.id=r.src WHERE r.dst=? ORDER BY e.type, e.name", (cve,))
        if not d and not rels:
            return None
        groups = []
        dev = self._devices_with([cve])
        if dev:
            groups.append({"title": "Your devices", "rel": "has", "dir": "in", "total": len(dev), "items": dev[:limit]})
        for t in ("intrusion-set", "campaign", "malware", "tool"):
            x = [r for r in rels if r["type"] == t]
            if x:
                groups.append({"title": {"intrusion-set": "Groups that exploit it", "campaign": "Used in campaigns", "malware": "Malware that exploits it", "tool": "Tools that exploit it"}[t],
                               "rel": "targets", "dir": "in", "total": len(x), "items": [{**self._node(r), "why": r["why"]} for r in x[:limit]]})
        cases = [c for c in self._ws("cases") if cve in json.dumps(c)]
        if cases:
            groups.append({"title": "Cases", "rel": "mentions", "dir": "in", "total": len(cases), "items": [self._case_node(c) for c in cases[:limit]]})
        return {"node": self._cve_node(cve), "groups": self._links("cve:" + cve, groups), "detail": {"kind": "CVE", "description": (d or {}).get("description", ""), "severity": (d or {}).get("severity", ""),
                "cvss": (d or {}).get("cvss"), "exploited": (d or {}).get("exploited", False), "source": "NVD"}}

    @staticmethod
    def _case_node(c):
        return {"id": "case:" + str(c["id"]), "kind": "case", "label": c.get("title", "Case"), "sub": c.get("status", "")}

    def _ioc(self, value, limit):
        rows = self.lib.reports(value)
        if not rows:
            return None
        i, groups = rows[0], []
        ents = {}
        for r in rows:
            e = self.entity_for_label(r["actor"])
            if e:
                ents[e["id"]] = e
        if ents:
            groups.append({"title": "Malware", "rel": "indicates", "dir": "out", "total": len(ents), "items": list(ents.values())})
            ids = list(ents)
            users = self.db.all(f"SELECT DISTINCT e.* FROM relations r JOIN entities e ON e.id=r.src WHERE r.rel='uses' AND e.type='intrusion-set' AND r.dst IN ({','.join('?' * len(ids))}) ORDER BY e.name", ids)
            if users:
                groups.append({"title": "Groups known to use this malware", "rel": "uses", "dir": "in", "total": len(users), "items": [self._node(r) for r in users[:limit]], "via": True})
        host = self.lib.host_of(value)
        if host:
            total, near = self.lib.indicators({"feeds": INDICATOR_FEEDS, "q": host}, 0, limit + 1)
            near = [n for n in near if n["value"] != value][:limit]
            if near:
                groups.append({"title": f"Also at {host}", "rel": "related-to", "dir": "out", "total": max(len(near), total - 1), "items": [self._ioc_node(n) for n in near]})
        cases = [c for c in self._ws("cases") if value in json.dumps(c, ensure_ascii=False)]
        if cases:
            groups.append({"title": "Cases", "rel": "mentions", "dir": "in", "total": len(cases), "items": [self._case_node(c) for c in cases[:limit]]})
        return {"node": {**self._ioc_node(i), "sub": i["type"]}, "groups": self._links("ioc:" + value, groups), "detail": {
            "kind": f"Indicator, {i['type']}", "description": "", "severity": max((r["severity"] for r in rows), key=SEVERITIES.index), "score": self.lib.score(rows),
            "reports": [{k: r[k] for k in ("source", "firstSeen", "lastSeen", "confidence", "actor", "active", "threat_type")} for r in rows],
            "source": ", ".join(dict.fromkeys(r["source"] for r in rows)), "ioc": i}}

    def _device(self, did, limit):
        d = self.priv and self.priv.one("SELECT * FROM devices WHERE id=?", (did,))
        if not d:
            return None
        rows = self.priv.all("SELECT v.cve_id, MAX(v.is_kev) k, MAX(v.cvss_score) s FROM device_vulnerabilities v JOIN services s ON s.id=v.service_id "
                             "WHERE v.device_id=? AND v.status='Open' AND s.state='open' GROUP BY v.cve_id ORDER BY k DESC, s DESC", (d["id"],))
        cves, groups = [r["cve_id"] for r in rows], []
        who = self.exposure(d["id"])
        if who:
            groups.append({"title": "Groups that exploit CVEs found here", "rel": "targets", "dir": "in", "total": len(who), "items": who[:limit], "via": True})
        if cves:
            groups.append({"title": "Open CVEs", "rel": "has", "dir": "out", "total": len(cves), "items": [self._cve_node(c) for c in cves[:limit]]})
        nid = f"device:{d['id']}"
        return {"node": {"id": nid, "kind": "device", "label": d["hostname"] or d["current_ip"] or nid, "sub": f"Risk {d['risk_score']}", "hot": d["risk_score"] >= 60},
                "groups": self._links(nid, groups), "detail": {"kind": "Your device", "description": " ".join(x for x in (d["vendor"], d["os_guess"], d["current_ip"]) if x), "source": "NetPulse", "device": d["id"]}}

    def exposure(self, did=None):
        """Groups ATT&CK says exploited a CVE that is open on your devices."""
        if not self.priv:
            return []
        open_ = {r["cve_id"] for r in self.priv.all("SELECT DISTINCT v.cve_id FROM device_vulnerabilities v JOIN services s ON s.id=v.service_id WHERE v.status='Open' AND s.state='open'"
                                                     + (" AND v.device_id=?" if did else ""), (did,) if did else ())}
        if not open_:
            return []
        out = {}
        for r in self.db.all("SELECT r.dst, e.* FROM relations r JOIN entities e ON e.id=r.src WHERE r.dst LIKE 'CVE-%' AND e.type='intrusion-set' ORDER BY e.name"):
            if r["dst"] in open_:
                out.setdefault(r["id"], {**self._node(r), "cves": []})["cves"].append(r["dst"])
        return [{**v, "sub": ", ".join(v["cves"])} for v in sorted(out.values(), key=lambda v: -len(v["cves"]))]

    def _case(self, cid, limit):
        c = next((c for c in self._ws("cases") if str(c.get("id")) == cid), None)
        if not c:
            return None
        text = json.dumps(c, ensure_ascii=False)
        iocs = [i for i in c.get("linkedIOCs") or [] if isinstance(i, dict) and i.get("value")]
        cves = sorted(set(CVE_RE.findall(text)), reverse=True)
        groups = []
        if iocs:
            groups.append({"title": "Indicators", "rel": "mentions", "dir": "out", "total": len(iocs), "items": [
                {"id": "ioc:" + i["value"], "kind": "ioc", "label": i["value"], "sub": i.get("type", "")} for i in iocs[:limit]]})
        if cves:
            groups.append({"title": "CVEs", "rel": "mentions", "dir": "out", "total": len(cves), "items": [self._cve_node(x) for x in cves[:limit]]})
        return {"node": self._case_node(c), "groups": self._links("case:" + cid, groups), "detail": {"kind": "Case", "description": str(c.get("description", ""))[:1500], "severity": c.get("severity", ""), "source": "Your workspace", "case": cid}}

    def _actor(self, aid, limit):
        a = next((a for a in self._ws("actors") if str(a.get("id")) == aid), None)
        if not a:
            return None
        names, groups = self._actor_names(a), []
        same = [r for r in self.db.all("SELECT DISTINCT e.*, x.name nm FROM entity_names x JOIN entities e ON e.id=x.entity_id WHERE e.type='intrusion-set'") if r["nm"] in names]
        same = list({r["id"]: r for r in same}.values())
        if same:
            groups.append({"title": "In MITRE ATT&CK", "rel": "related-to", "dir": "out", "total": len(same), "items": [self._node(r) for r in same]})
        camps = [c for c in self._ws("campaigns") if c.get("name") in (a.get("campaigns") or [])]
        if camps:
            groups.append({"title": "Campaigns", "rel": "attributed-to", "dir": "in", "total": len(camps), "items": [
                {"id": "camp:" + str(c["id"]), "kind": "camp", "label": c["name"], "sub": c.get("status", "")} for c in camps[:limit]]})
        return {"node": {"id": "actor:" + aid, "kind": "actor", "label": a.get("name", ""), "sub": a.get("origin", "")}, "groups": self._links("actor:" + aid, groups),
                "detail": {"kind": "Actor, your notes", "description": a.get("description", ""), "aliases": a.get("aliases") or [], "severity": a.get("severity", ""), "source": "Your workspace", "actor": aid}}

    def _camp(self, cid, limit):
        x = next((x for x in self._ws("campaigns") if str(x.get("id")) == cid), None)
        if not x:
            return None
        who = [a for a in self._ws("actors") if x.get("name") in (a.get("campaigns") or [])]
        groups = [{"title": "Actors", "rel": "attributed-to", "dir": "out", "total": len(who), "items": [
            {"id": "actor:" + str(a["id"]), "kind": "actor", "label": a.get("name", ""), "sub": a.get("origin", "")} for a in who[:limit]]}] if who else []
        return {"node": {"id": "camp:" + cid, "kind": "camp", "label": x.get("name", ""), "sub": x.get("status", "")}, "groups": self._links("camp:" + cid, groups),
                "detail": {"kind": "Campaign, your notes", "description": x.get("description", ""), "source": "Your workspace", "campaign": cid}}

    def search(self, q, limit=8):
        q = q.strip()
        if len(q) < 2:
            return []
        like, out = f"%{q}%", []
        for r in self.db.all("SELECT * FROM entities WHERE name LIKE ? OR aliases LIKE ? OR attack_id=? ORDER BY name<>? COLLATE NOCASE, name NOT LIKE ?, "
                             "CASE type WHEN 'intrusion-set' THEN 0 WHEN 'malware' THEN 1 WHEN 'campaign' THEN 2 WHEN 'tool' THEN 3 ELSE 4 END, LENGTH(name) LIMIT ?", (like, like, q.upper(), q, q + "%", limit)):
            out.append(self._node(r))
        if self.priv:
            for r in self.priv.all("SELECT * FROM devices WHERE current_ip LIKE ? OR hostname LIKE ? ORDER BY risk_score DESC LIMIT 4", (like, like)):
                out.append({"id": f"device:{r['id']}", "kind": "device", "label": r["hostname"] or r["current_ip"], "sub": r["current_ip"]})
            low = q.lower()
            out += [self._case_node(c) for c in self._ws("cases") if low in str(c.get("title", "")).lower()][:4]
            out += [{"id": "actor:" + str(a["id"]), "kind": "actor", "label": a.get("name", ""), "sub": "Your notes"} for a in self._ws("actors") if low in str(a.get("name", "")).lower()][:4]
        if re.match(r"cve-?\d", q, re.I):
            out += [{"id": "cve:" + v["cve_id"], "kind": "cve", "label": v["cve_id"], "sub": v["title"], "hot": v["exploited"]} for v in self.lib.cves({"q": q, "sort": "exploited"}, 0, 6)[1]]
        elif len(q) > 3:
            out += [self._ioc_node(i) for i in self.lib.indicators({"feeds": INDICATOR_FEEDS, "q": q}, 0, 5)[1]]
        return out

    # ── STIX ────────────────────────────────────────────────────
    def rel_stix(self, r):
        cve = r["dst"].startswith("CVE-")
        t = r["modified"] or r["added_at"][:19] + ".000Z"
        return {"type": "relationship", "spec_version": "2.1", "id": r["id"], "created": t, "modified": t, "relationship_type": r["rel"], "source_ref": r["src"],
                "target_ref": oid("vulnerability", r["dst"]) if cve else r["dst"], **({"description": r["description"]} if r["description"] else {}), "object_marking_refs": [MITRE_MARKING]}

    MARKING = {"type": "marking-definition", "spec_version": "2.1", "id": MITRE_MARKING, "created": "2017-06-01T00:00:00.000Z", "definition_type": "statement",
               "definition": {"statement": "Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation."}}

    def bundle(self, eid):
        """One entity with everything directly around it, for other tools."""
        rels = self.db.all("SELECT * FROM relations WHERE src=? OR dst=?", (eid, eid))
        ids = {eid} | {x for r in rels for x in (r["src"], r["dst"])}
        objs = [self.MARKING]
        for i in ids:
            if i.startswith("CVE-"):
                v = self.lib.cve(i)
                objs.append({"type": "vulnerability", "spec_version": "2.1", "id": oid("vulnerability", i), "created": ((v or {}).get("published") or "2020-01-01") + "T00:00:00.000Z",
                             "modified": ((v or {}).get("last_modified") or "2020-01-01") + "T00:00:00.000Z", "name": i, "description": (v or {}).get("description", ""),
                             "external_references": [{"source_name": "cve", "external_id": i}]})
            else:
                r = self.db.one("SELECT stix FROM entities WHERE id=?", (i,))
                if r:
                    objs.append(json.loads(r["stix"]))
        return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs + [self.rel_stix(r) for r in rels]}
