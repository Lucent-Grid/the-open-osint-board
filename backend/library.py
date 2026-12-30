"""TOOB's intelligence library (backend/data/library.db).

Everything the feeds deliver is stored here, so pages, search, exports and
device matching work from the full data set instead of the last download.

  cves         every published CVE, kept current through NVD's "changed since" query
  indicators   IOCs, malware samples, phishing links, IP blocklists, certificates
  techniques   MITRE ATT&CK

This file holds public threat data only. Devices, cases and accounts live in
toob_central.db / users.json and are never written here, which is what makes it
safe to export the library/ starter pack for GitHub."""

import json
import logging
import lzma
import re
import threading
import time
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from netpulse.db import CentralDB, now_iso

log = logging.getLogger("toob.library")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS feeds (
  name TEXT PRIMARY KEY, status TEXT DEFAULT 'pending', note TEXT DEFAULT '',
  ok_at TEXT, etag TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS daily (
  feed TEXT, day TEXT, added INTEGER DEFAULT 0, updated INTEGER DEFAULT 0, PRIMARY KEY (feed, day)
);
CREATE TABLE IF NOT EXISTS cves (
  num INTEGER PRIMARY KEY,               -- year and number, e.g. CVE-2024-3094 = 202400003094
  id TEXT NOT NULL UNIQUE,
  published TEXT DEFAULT '', modified TEXT DEFAULT '', status TEXT DEFAULT '',
  score REAL, severity INTEGER DEFAULT 0,        -- 0 unknown, 1 low ... 4 critical
  title TEXT DEFAULT '', description TEXT DEFAULT '', keywords TEXT DEFAULT '',
  vendor TEXT DEFAULT '', product TEXT DEFAULT '',
  exploited INTEGER DEFAULT 0, ransomware INTEGER DEFAULT 0, kev_added TEXT DEFAULT '',
  has_exploit INTEGER DEFAULT 0,
  detail BLOB                            -- zlib JSON: references, CWEs, affected versions
);
CREATE INDEX IF NOT EXISTS ix_cves_pub ON cves(published);
CREATE INDEX IF NOT EXISTS ix_cves_mod ON cves(modified);
CREATE INDEX IF NOT EXISTS ix_cves_score ON cves(score, published);
CREATE INDEX IF NOT EXISTS ix_cves_sev ON cves(severity, published);
CREATE INDEX IF NOT EXISTS ix_cves_product ON cves(product, vendor);
CREATE INDEX IF NOT EXISTS ix_cves_kev ON cves(kev_added) WHERE exploited=1;
CREATE TABLE IF NOT EXISTS kev (id TEXT PRIMARY KEY, data TEXT NOT NULL);

-- Which CVEs name which CPE product: how a scanned device finds its CVEs
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY, vendor TEXT NOT NULL, product TEXT NOT NULL, UNIQUE (vendor, product)
);
CREATE TABLE IF NOT EXISTS cve_products (
  product_id INTEGER, num INTEGER, PRIMARY KEY (product_id, num)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS indicators (
  id INTEGER PRIMARY KEY,
  feed TEXT NOT NULL, value TEXT NOT NULL,
  type TEXT DEFAULT '', severity INTEGER DEFAULT 0, actor TEXT DEFAULT '', words TEXT DEFAULT '',
  country TEXT DEFAULT '', first_seen TEXT DEFAULT '', last_seen TEXT DEFAULT '',
  active INTEGER DEFAULT 1,              -- 0 = the source no longer lists it
  added_at TEXT NOT NULL,                -- first time this library saw it
  appeared_at TEXT NOT NULL,             -- same, or when it came back after being dropped
  gone_at TEXT,
  data TEXT NOT NULL,                    -- the feed's own record
  UNIQUE (feed, value)
);
CREATE INDEX IF NOT EXISTS ix_ind_value ON indicators(value COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS ix_ind_seen ON indicators(feed, first_seen);
CREATE INDEX IF NOT EXISTS ix_ind_actor ON indicators(feed, actor);
CREATE INDEX IF NOT EXISTS ix_ind_changed ON indicators(COALESCE(gone_at, appeared_at), id);   -- for TAXII
CREATE TABLE IF NOT EXISTS techniques (id TEXT PRIMARY KEY, data TEXT NOT NULL);
"""

# Search indexes. detail=none keeps the CVE one small; trigram allows matching
# any part of a URL or hash. The IP lists stay out: they are searched by address.
FTS = {
    "cves_fts": ("cves", "num", ("title", "description", "keywords"), "tokenize='unicode61', detail=none", ""),
    "ind_fts": ("indicators", "id", ("value", "actor", "words"), "tokenize='trigram'",
                "{0}.feed NOT IN ('dshield','abuseipdb','blocklist_de','ipsum','cinsscore')"),
}

IP_FEEDS = ("dshield", "abuseipdb", "blocklist_de", "ipsum", "cinsscore")
SNAPSHOT = IP_FEEDS + ("feodo", "ssl_blacklist", "openphish")    # each download is the complete current list
# Lists, because feeds people add themselves (custom_1, custom_2 ...) join them
IOC_FEEDS = ["threatfox", "feodo", "urlhaus", "imported"]
INDICATOR_FEEDS = [*IOC_FEEDS, "malware_bazaar", "openphish", "ssl_blacklist", *IP_FEEDS]
FEED_NAMES = {"threatfox": "ThreatFox", "feodo": "Feodo Tracker", "urlhaus": "URLhaus", "malware_bazaar": "MalwareBazaar",
              "openphish": "OpenPhish", "ssl_blacklist": "SSL Blacklist", "dshield": "DShield/SANS", "abuseipdb": "AbuseIPDB",
              "blocklist_de": "blocklist.de", "ipsum": "IPsum", "cinsscore": "CINS Score", "imported": "Imported"}
KEEP_DROPPED_IPS = 90       # days an address stays searchable after leaving a blocklist
SEVERITIES = ["Unknown", "Low", "Medium", "High", "Critical"]


def sev(confidence):
    c = int(confidence or 0)
    return "Critical" if c >= 90 else "High" if c >= 70 else "Medium" if c >= 50 else "Low"


def rank(name):
    n = (name or "").capitalize()
    return SEVERITIES.index(n) if n in SEVERITIES else 0


def ioc_type(t):
    return {"ip:port": "IP", "domain": "Domain", "url": "URL", "md5_hash": "Hash-MD5", "sha256_hash": "Hash-SHA256",
            "sha1_hash": "Hash-SHA1", "email": "Email"}.get((t or "").lower(), t or "Unknown")


def add_feed(key, name):
    FEED_NAMES[key] = name
    for feeds in (IOC_FEEDS, INDICATOR_FEEDS):
        if key not in feeds:
            feeds.append(key)


def remove_feed(key):
    for feeds in (IOC_FEEDS, INDICATOR_FEEDS):
        if key in feeds:
            feeds.remove(key)


def quoted(feeds):
    """Feed keys for an IN (...) list. They are our own, never user text."""
    return "(" + ",".join(f"'{re.sub('[^a-z0-9_]', '', f)}'" for f in feeds) + ")"


def describe(feed, r):
    """One feed record in the shape the pages show."""
    def out(value, type_, severity, actor="", first="", last="", conf=80, notes="", tags=(), threat="", country=""):
        return {"type": type_, "value": str(value or "").strip(), "severity": severity, "actor": actor or "Unknown",
                "firstSeen": str(first or "")[:10], "lastSeen": str(last or first or "")[:10], "confidence": conf,
                "notes": notes, "tags": [t for t in tags if t], "source": FEED_NAMES[feed], "threat_type": threat,
                "country": country or ""}
    if feed == "imported" or feed.startswith("custom_"):
        return out(r.get("value"), r.get("type", "Other"), r.get("severity", "Medium"), r.get("actor"), r.get("first_seen"), r.get("last_seen"),
                   r.get("confidence", 60), r.get("notes", ""), r.get("tags") or [], r.get("threat_type", ""), r.get("country"))
    if feed == "threatfox":
        return out(r.get("ioc"), ioc_type(r.get("ioc_type")), sev(r.get("confidence", 75)), r.get("malware"), r.get("first_seen"),
                   r.get("last_seen"), r.get("confidence", 75), r.get("ioc_type_desc", ""), r.get("tags") or [], r.get("threat_type", ""))
    if feed == "feodo":
        m = r.get("malware", "")
        return out(f"{r.get('ip', '')}:{r.get('port', '')}", "IP", "High", m, r.get("first_seen"), r.get("last_online"), 90,
                   f"C2 — {m} / {r.get('country', '')}", ["C2", "Botnet", m], "botnet_cc", r.get("country"))
    if feed == "urlhaus":
        return out(r.get("url"), "URL", "High" if r.get("url_status") == "online" else "Medium", "", r.get("date_added"),
                   r.get("date_added"), 85, r.get("threat", ""), r.get("tags") or [], r.get("threat", ""))
    if feed == "malware_bazaar":
        return out(r.get("sha256"), "Hash-SHA256", "High", r.get("signature"), r.get("first_seen"), "", 90, r.get("file_name", ""),
                   r.get("tags") or [], "malware_sample")
    if feed == "openphish":
        return out(r.get("url"), "URL", "High", "", "", "", 85, "Phishing page", ["Phishing"], "phishing")
    if feed == "ssl_blacklist":
        return out(r.get("sha1"), "Hash-SHA1", "High", r.get("reason"), r.get("listed"), "", 90, "Malicious TLS certificate", ["SSL"], "botnet_cc")
    c = {"dshield": 85, "abuseipdb": r.get("confidence", 90), "blocklist_de": 80, "ipsum": 75, "cinsscore": 70}[feed]
    return out(r.get("ip"), "IP", sev(c), "", "", r.get("last_seen"), c, r.get("note", ""), [], r.get("type", ""), r.get("country"))


# ── CVE records ─────────────────────────────────────────────────
def cve_num(cve_id):
    m = re.fullmatch(r"CVE-(\d{4})-(\d{1,8})", (cve_id or "").strip().upper())
    return int(m[1]) * 10**8 + int(m[2]) if m else None


_BOUNDS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def _short(cpe):
    return re.sub(r"(:\*)+$", "", cpe[8:] if cpe.startswith("cpe:2.3:") else cpe)


def _vendor_config(affected):
    """NVD has not analysed many recent CVEs. Where the vendor's own entry
    names a CPE and versions, use that so devices can still be matched."""
    out = []
    for d in affected:
        for cpe in d.get("cpes") or []:
            if not cpe.startswith("cpe:2.3:"):
                continue
            f = re.split(r"(?<!\\):", cpe[8:])
            if len(f) < 4:
                continue
            for v in d.get("versions") or []:
                if v.get("status") != "affected":
                    continue
                low = str(v.get("version") or "")
                below, upto = str(v.get("lessThan") or ""), str(v.get("lessThanOrEqual") or "")
                number = r"\d[\w.\-+]*"
                if re.fullmatch(number, below) or re.fullmatch(number, upto):
                    b = [low if re.fullmatch(number, low) and low.strip("0.") else None, None, upto if not below else None, below or None]
                    out.append([1, _short("cpe:2.3:" + ":".join(f[:3])), *b])
                elif not below and not upto and re.fullmatch(number, low) and low.strip("0."):
                    out.append([1, ":".join(f[:3] + [low])])
    return [["V", [["O", 0, out]]]] if out else []


def slim(c):
    """An NVD API record reduced to what TOOB uses. The same form is stored in
    the database and in the library/ starter pack."""
    rec = {"i": c["id"], "p": c.get("published", "")[:19], "m": c.get("lastModified", "")[:19], "s": c.get("vulnStatus", "")}
    if rec["s"] == "Rejected":
        return rec
    rec["d"] = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "").strip()
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        ms = sorted(c.get("metrics", {}).get(k) or [], key=lambda m: m.get("type") != "Primary")
        if ms:
            d = ms[0].get("cvssData", {})
            rec["c"], rec["x"] = d.get("baseScore"), d.get("vectorString", "")
            rec["v"] = rank(d.get("baseSeverity") or ms[0].get("baseSeverity"))
            break
    cwe = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")})
    if cwe:
        rec["w"] = cwe
    refs = c.get("references", [])
    rec["r"] = list(dict.fromkeys(r["url"] for r in sorted(refs, key=lambda r: "Exploit" not in (r.get("tags") or []))))[:6]
    if any("Exploit" in (r.get("tags") or []) for r in refs):
        rec["e"] = 1
    cfg = []
    for conf in c.get("configurations", []):
        nodes = []
        for n in conf.get("nodes", []):
            ms = []
            for m in n.get("cpeMatch", []):
                row = [int(bool(m.get("vulnerable"))), _short(m["criteria"])] + [m.get(k) for k in _BOUNDS]
                while row[-1] is None:
                    row.pop()
                ms.append(row)
            nodes.append([n.get("operator", "OR")[:1], int(bool(n.get("negate"))), ms])
        cfg.append([(conf.get("operator") or "O")[:1], nodes])
    affected = [d for a in c.get("affected", []) for d in a.get("affectedData", [])]
    cfg = cfg or _vendor_config(affected)
    if cfg:
        rec["f"] = cfg
    else:
        names = {(d.get("vendor") or "", d.get("product") or "") for d in affected}
        names = sorted((v, p) for v, p in names if p and p.lower() != "n/a")[:20]
        if names:
            rec["n"] = names
    return rec


def cpe_names(rec):
    """Vulnerable (vendor, product) pairs in CPE spelling, most used first."""
    seen = {}
    for conf in rec.get("f", []):
        for n in conf[1]:
            for m in n[2]:
                if m[0] and not n[1]:
                    f = [re.sub(r"\\(.)", r"\1", x).lower() for x in re.split(r"(?<!\\):", m[1])]
                    if len(f) > 2:
                        seen[f[1], f[2]] = seen.get((f[1], f[2]), 0) + 1
    return sorted(seen, key=lambda k: -seen[k])


def expand(cfg):
    """Stored affected versions back into NVD's own structure."""
    out = []
    for op, nodes in cfg:
        out.append({"operator": "AND" if op == "A" else "OR", "vendorData": op == "V", "nodes": [
            {"operator": n[0], "negate": bool(n[1]), "cpeMatch": [
                {"vulnerable": bool(m[0]), "criteria": "cpe:2.3:" + m[1], **{k: v for k, v in zip(_BOUNDS, m[2:]) if v}} for m in n[2]]}
            for n in nodes]})
    return out


def _pretty(name):
    return name.replace("_", " ")


def day_ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")


class Library:
    def __init__(self, path, seed_dir=None, get_nvd_key=lambda: ""):
        self.db = CentralDB(path, SCHEMA, ())
        self.seed_dir = Path(seed_dir) if seed_dir else None
        self.get_nvd_key = get_nvd_key
        self.progress = None                # {"text", "done", "total"} while the library fills
        self.nvd_error = ""
        self.rev = 0                        # changes whenever stored data changes
        self._counts, self._summary = {}, None
        self._nvd_lock, self._nvd_last = threading.Lock(), 0.0
        self._sync_lock = threading.Lock()
        self.fts = {}
        for name, (table, key, cols, opts, cond) in FTS.items():
            self.fts[name] = self._make_fts(name, table, key, cols, opts, cond)
        self.repair()

    def repair(self):
        """3.3.0 stored one sample's MD5 with every sample of a download."""
        if self.db.get_setting("md5_repaired"):
            return
        with self.db.tx() as c:
            for r in c.execute("SELECT id, data FROM indicators WHERE feed='malware_bazaar'").fetchall():
                rec = json.loads(r["data"])
                d = describe("malware_bazaar", rec)
                c.execute("UPDATE indicators SET words=? WHERE id=?",
                          (" ".join([d["notes"], d["threat_type"], rec.get("md5") or "", *map(str, d["tags"])]), r["id"]))
        self.db.set_setting("md5_repaired", "1")

    def _make_fts(self, name, table, key, cols, opts, cond):
        c, col = self.db._conn(), ",".join(cols)
        try:
            c.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS {name} USING fts5({col}, content='{table}', content_rowid='{key}', {opts})")
        except Exception as e:              # SQLite older than 3.34: slower LIKE searches instead
            log.warning(f"[library] {name} unavailable, using slower search: {e}")
            return False
        def when(row): return f"WHEN {cond.format(row)}" if cond else ""
        new, old = ",".join("new." + x for x in cols), ",".join("old." + x for x in cols)
        rm = f"INSERT INTO {name}({name},rowid,{col}) VALUES('delete',old.{key},{old});"
        add = f"INSERT INTO {name}(rowid,{col}) VALUES(new.{key},{new});"
        c.executescript(f"""
          CREATE TRIGGER IF NOT EXISTS {name}_i AFTER INSERT ON {table} {when('new')} BEGIN {add} END;
          CREATE TRIGGER IF NOT EXISTS {name}_d AFTER DELETE ON {table} {when('old')} BEGIN {rm} END;
          CREATE TRIGGER IF NOT EXISTS {name}_u AFTER UPDATE OF {col} ON {table} {when('new')} BEGIN {rm} {add} END;""")
        return True

    # ── Bookkeeping ─────────────────────────────────────────────
    def _touch(self, c, feed, added, updated):
        self.rev += 1
        if added or updated:
            c.execute("INSERT INTO daily(feed,day,added,updated) VALUES(?,?,?,?) ON CONFLICT(feed,day) DO UPDATE "
                      "SET added=added+excluded.added, updated=updated+excluded.updated", (feed, day_ago(0), added, updated))

    def feed_state(self, name, status, note="", ok=False):
        with self.db.tx() as c:
            c.execute("INSERT INTO feeds(name,status,note,ok_at) VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                      "status=excluded.status, note=excluded.note, ok_at=COALESCE(excluded.ok_at, ok_at)",
                      (name, status, note, now_iso() if ok else None))

    def feed(self, name):
        return self.db.one("SELECT * FROM feeds WHERE name=?", (name,)) or {"status": "pending", "note": "", "ok_at": None, "etag": ""}

    def set_etag(self, name, etag):
        with self.db.tx() as c:
            c.execute("UPDATE feeds SET etag=? WHERE name=?", (etag, name))

    def _count(self, sql, args=()):
        key = (sql, tuple(args))
        hit = self._counts.get(key)
        if not hit or hit[0] != self.rev:
            rev = self.rev
            if len(self._counts) > 200:
                self._counts = {}
            hit = self._counts[key] = (rev, self.db.one(sql, args)["n"])
        return hit[1]

    def total(self, feed):
        if feed == "nvd_cves":
            return self._count("SELECT COUNT(*) n FROM cves")
        if feed == "cisa_kev":
            return self._count("SELECT COUNT(*) n FROM kev")
        if feed == "mitre_attack":
            return self._count("SELECT COUNT(*) n FROM techniques")
        return self._count("SELECT COUNT(*) n FROM indicators WHERE feed=?", (feed,))

    # ── Storing feeds ───────────────────────────────────────────
    def store(self, feed, records, snapshot=None):
        """Take one download and write only what is new or different."""
        if feed == "cisa_kev":
            return self.put_kev(records)
        if feed == "mitre_attack":
            return self.put_techniques(records)
        snapshot = feed in SNAPSHOT if snapshot is None else snapshot
        now, today = now_iso(), day_ago(0)
        rows = {}
        for r in records:
            d = describe(feed, r)
            if d["value"].strip(":"):
                words = " ".join([d["notes"], d["threat_type"], r.get("md5") or "", *map(str, d["tags"])])
                rows[d["value"]] = (d, words, json.dumps(r, separators=(",", ":"), sort_keys=True))
        added = updated = 0
        with self.db.tx() as c:
            if snapshot:
                old = {r["value"]: r for r in c.execute("SELECT id,value,data,active FROM indicators WHERE feed=?", (feed,))}
            else:
                old, vals = {}, list(rows)
                for i in range(0, len(vals), 500):
                    part = vals[i:i + 500]
                    for r in c.execute(f"SELECT id,value,data,active FROM indicators WHERE feed=? AND value IN ({','.join('?' * len(part))})", (feed, *part)):
                        old[r["value"]] = r
            for value, (d, words, data) in rows.items():
                o = old.get(value)
                f = (d["type"], rank(d["severity"]), d["actor"], words, d["country"], d["lastSeen"], data)
                if not o:
                    c.execute("INSERT INTO indicators(type,severity,actor,words,country,last_seen,data,feed,value,first_seen,added_at,appeared_at) "
                              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (*f, feed, value, d["firstSeen"] or today, now, now))
                    added += 1
                elif o["data"] != data or not o["active"]:
                    c.execute("UPDATE indicators SET type=?,severity=?,actor=?,words=?,country=?,last_seen=?,data=?,active=1,gone_at=NULL,"
                              "appeared_at=CASE WHEN active THEN appeared_at ELSE ? END WHERE id=?", (*f, now, o["id"]))
                    updated += 1
            if snapshot and rows:
                gone = [(now, o["id"]) for v, o in old.items() if o["active"] and v not in rows]
                c.executemany("UPDATE indicators SET active=0, gone_at=? WHERE id=?", gone)
                updated += len(gone)
            if added or updated:
                first = not old and not self.feed(feed)["ok_at"]        # the first fill is not "new today"
                self._touch(c, feed, 0 if first else added, updated)
        return added, updated

    def put_techniques(self, records):
        with self.db.tx() as c:
            old = {r["id"]: r["data"] for r in c.execute("SELECT * FROM techniques")}
            new = {r["id"]: json.dumps(r, separators=(",", ":")) for r in records}
            if len(new) < len(old) * 0.8:       # the short built-in list must not replace the real one
                return 0, 0
            changed = [(k, v) for k, v in new.items() if old.get(k) != v]
            c.executemany("INSERT INTO techniques VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data", changed)
            c.executemany("DELETE FROM techniques WHERE id=?", [(k,) for k in old if k not in new])
            added = len(new.keys() - old.keys())
            if new != old:
                self._touch(c, "mitre_attack", added if old else 0, len(changed) - added)
        return added, len(changed) - added

    def put_kev(self, records):
        with self.db.tx() as c:
            old = {r["id"]: r["data"] for r in c.execute("SELECT * FROM kev")}
            new = {r["cve_id"]: json.dumps(r, separators=(",", ":")) for r in records if cve_num(r.get("cve_id"))}
            if len(new) < len(old) * 0.9:
                raise ValueError(f"CISA list shrank from {len(old)} to {len(new)}, keeping the stored one")
            changed = {k for k, v in new.items() if old.get(k) != v}
            c.executemany("INSERT INTO kev VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data", [(k, new[k]) for k in changed])
            for k in old.keys() - new.keys():
                c.execute("DELETE FROM kev WHERE id=?", (k,))
                c.execute("UPDATE cves SET exploited=0, ransomware=0, kev_added='', title='' WHERE id=?", (k,))
            self._flag_kev(c, changed)
            added = len(new.keys() - old.keys())
            if new != old:
                self._touch(c, "cisa_kev", added if old else 0, len(changed) - added)
        return added, len(changed) - added

    def _flag_kev(self, c, ids):
        """Copy CISA's fields onto the CVE rows. A listed CVE NVD has not
        published yet gets a placeholder that the NVD record later replaces."""
        for i in ids:
            r = c.execute("SELECT data FROM kev WHERE id=?", (i,)).fetchone()
            if not r:
                continue
            k = json.loads(r["data"])
            c.execute("INSERT INTO cves(num,id,published,status,description,keywords,vendor,product) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(num) DO NOTHING",
                      (cve_num(i), i, k["date_added"], "CISA only", k["short_desc"], f"{k['vendor']} {k['product']}", k["vendor"], k["product"]))
            c.execute("UPDATE cves SET exploited=1, ransomware=?, kev_added=?, title=?, vendor=?, product=? WHERE id=?",
                      (int(k.get("known_ransomware") == "Known"), k["date_added"], k["name"], k["vendor"], k["product"], i))

    def put_cves(self, recs, first=False):
        """Insert or replace CVEs whose record is newer than the stored one."""
        added = updated = 0
        with self.db.tx() as c:
            ids = {r[0]: r[1] for r in c.execute("SELECT vendor||char(10)||product, id FROM products")} if first else {}
            def pid(vp):
                key = "\n".join(vp)
                if key not in ids:
                    r = c.execute("SELECT id FROM products WHERE vendor=? AND product=?", vp).fetchone()
                    ids[key] = r[0] if r else c.execute("INSERT INTO products(vendor,product) VALUES(?,?)", vp).lastrowid
                return ids[key]
            kev = {r["id"] for r in c.execute("SELECT id FROM kev")}
            flag = []
            for r in recs:
                num = cve_num(r["i"])
                if not num:
                    continue
                o = c.execute("SELECT modified, detail FROM cves WHERE num=?", (num,)).fetchone()
                if o and o["modified"] >= r.get("m", ""):
                    continue
                if o and o["detail"]:
                    c.executemany("DELETE FROM cve_products WHERE product_id=? AND num=?",
                                  [(pid(n), num) for n in cpe_names(json.loads(zlib.decompress(o["detail"])))])
                if r.get("s") == "Rejected":
                    if o:
                        c.execute("DELETE FROM cves WHERE num=?", (num,))
                        updated += 1
                    continue
                cpes = cpe_names(r)
                names = [(_pretty(v), _pretty(p)) for v, p in cpes] or [tuple(n) for n in r.get("n", [])]
                vendor, product = names[0] if names else ("", "")
                detail = zlib.compress(json.dumps({k: r[k] for k in "xwrf" if r.get(k)}, separators=(",", ":")).encode(), 6)
                words = " ".join(dict.fromkeys(x for n in names[:60] for x in n)) + " " + " ".join(r.get("w", []))
                c.execute("INSERT INTO cves(num,id,published,modified,status,score,severity,description,keywords,vendor,product,has_exploit,detail) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(num) DO UPDATE SET published=excluded.published, modified=excluded.modified, "
                          "status=excluded.status, score=excluded.score, severity=excluded.severity, description=excluded.description, "
                          "keywords=excluded.keywords, vendor=excluded.vendor, product=excluded.product, has_exploit=excluded.has_exploit, detail=excluded.detail",
                          (num, r["i"], r.get("p", ""), r.get("m", ""), r.get("s", ""), r.get("c"), r.get("v") or 0, r.get("d", ""), words, vendor, product, r.get("e", 0), detail))
                c.executemany("INSERT OR IGNORE INTO cve_products VALUES(?,?)", [(pid(n), num) for n in cpes])
                if r["i"] in kev:
                    flag.append(r["i"])
                added, updated = added + (not o), updated + bool(o)
            self._flag_kev(c, flag)
            if added or updated:
                self._touch(c, "nvd_cves", 0 if first else added, 0 if first else updated)
        return added, updated

    def drop_feed(self, feed):
        with self.db.tx() as c:
            c.execute("DELETE FROM indicators WHERE feed=?", (feed,))
            c.execute("DELETE FROM feeds WHERE name=?", (feed,))
            self.rev += 1

    def purge(self):
        cut = (datetime.now(timezone.utc) - timedelta(days=KEEP_DROPPED_IPS)).isoformat(timespec="seconds")
        with self.db.tx() as c:
            n = c.execute(f"DELETE FROM indicators WHERE active=0 AND gone_at<? AND feed IN ({','.join('?' * len(IP_FEEDS))})", (cut, *IP_FEEDS)).rowcount
            c.execute("DELETE FROM daily WHERE day<?", (day_ago(90),))
            self.rev += bool(n)
        return n

    # ── Filling and updating ────────────────────────────────────
    @property
    def ready(self):
        """True once the full CVE history is stored."""
        return bool(self.db.get_setting("nvd_through"))

    def _seed_manifest(self):
        try:
            return json.loads((self.seed_dir / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None

    def import_seed(self):
        """Fill an empty library from the library/ starter pack. Newest years
        first, so the useful part is there within seconds. Safe to interrupt."""
        man = self._seed_manifest()
        if self.ready or not man:
            return False
        read = lambda n: json.loads(lzma.decompress((self.seed_dir / n).read_bytes()))
        done = set(json.loads(self.db.get_setting("seed_done", "[]")))
        years, total = sorted(man["years"], reverse=True), sum(man["years"].values())
        self.progress = {"text": "Loading the CVE library", "done": sum(man["years"][y] for y in done), "total": total}
        try:
            if not self.total("cisa_kev"):
                self.put_kev(read("kev.json.xz"))
            if not self.total("mitre_attack"):
                self.put_techniques(read("attack.json.xz"))
            for y in years:
                if y in done:
                    continue
                with lzma.open(self.seed_dir / f"cves-{y}.jsonl.xz", "rt", encoding="utf-8") as f:
                    batch = []
                    for line in f:
                        batch.append(json.loads(line))
                        if len(batch) == 2000:
                            self.put_cves(batch, first=True)
                            self.progress["done"] += len(batch)
                            batch = []
                    self.put_cves(batch, first=True)
                    self.progress["done"] += len(batch)
                done.add(y)
                self.db.set_setting("seed_done", json.dumps(sorted(done)))
            self.db.set_setting("nvd_through", man["through"])
            self.db._conn().execute("PRAGMA optimize")
            log.info(f"[library] Starter pack loaded: {self.total('nvd_cves'):,} CVEs")
            return True
        finally:
            self.progress = None

    def nvd_request(self, params):
        """NVD allows 5 requests per 30 s without a key, 50 with one."""
        for attempt in range(5):
            key = (self.get_nvd_key() or "").strip()
            with self._nvd_lock:
                wait = self._nvd_last + (0.7 if key else 6.2) - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                try:
                    r = requests.get(NVD_URL, params=params, timeout=60, headers={"User-Agent": "TOOB", **({"apiKey": key} if key else {})})
                finally:
                    self._nvd_last = time.monotonic()
            if r.status_code in (403, 429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(8 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()

    def _pages(self, params, start=0):
        while True:
            d = self.nvd_request({**params, "startIndex": start, "resultsPerPage": 2000})
            items = [slim(v["cve"]) for v in d.get("vulnerabilities", []) if v.get("cve")]
            start += len(items)
            yield items, start, d.get("totalResults", 0)
            if not items or start >= d.get("totalResults", 0):
                return

    def sync_nvd(self):
        """Bring the CVE library up to date → (new, changed)."""
        if not self._sync_lock.acquire(blocking=False):
            return 0, 0
        try:
            self.import_seed()
            began = datetime.now(timezone.utc)
            stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.000")
            added = updated = 0
            if not self.ready:                      # no starter pack: download everything once, resumable
                state = json.loads(self.db.get_setting("nvd_full", "null")) or {"start": 0, "began": began.isoformat()}
                for items, start, total in self._pages({}, state["start"]):
                    self.put_cves(items, first=True)
                    state["start"] = start
                    self.db.set_setting("nvd_full", json.dumps(state))
                    self.progress = {"text": "Downloading the CVE library from NVD", "done": start, "total": total}
                if not self.total("nvd_cves"):
                    raise ValueError("NVD returned no CVEs")
                self.db.set_setting("nvd_through", state["began"])
            else:
                # NVD accepts at most 120 days per question. The 12 hour overlap
                # covers time zones and late entries; unchanged records are skipped.
                since = datetime.fromisoformat(self.db.get_setting("nvd_through")) - timedelta(hours=12)
                while since < began:
                    until = min(since + timedelta(days=115), began)
                    for items, start, total in self._pages({"lastModStartDate": stamp(since), "lastModEndDate": stamp(until)}):
                        a, u = self.put_cves(items)
                        added, updated = added + a, updated + u
                        if total > 4000:
                            self.progress = {"text": "Catching up on CVE changes", "done": start, "total": total}
                    self.db.set_setting("nvd_through", until.isoformat())
                    since = until
            self.nvd_error = ""
            return added, updated
        except Exception as e:
            self.nvd_error = f"{type(e).__name__}"
            raise
        finally:
            self.progress = None
            self._sync_lock.release()

    # ── CVE queries ─────────────────────────────────────────────
    CVE_SORT = {"cve_id": "num", "title": "COALESCE(NULLIF(title,''), description)", "cvss": "score", "severity": "severity", "exploited": "exploited",
                "ransomware": "ransomware", "product": "product", "published": "published", "last_modified": "modified",
                "source": "exploited", "kev_added": "kev_added"}

    def _cve_where(self, f):
        w, a = ["1=1"], []
        q = (f.get("q") or "").strip()
        m = re.fullmatch(r"(?:cve-?)?(\d{4})(?:-(\d*))?", q, re.I)
        if m and (m[2] is not None or q.lower().startswith("cve")):
            p = f"CVE-{m[1]}-{m[2] or ''}"
            w.append("id>=? AND id<?"); a += [p, p + ":"]            # ':' sorts right after '9'
        elif q:
            words = re.findall(r"\w+", q.replace("_", " "))[:12]
            if self.fts["cves_fts"] and words:
                w.append("num IN (SELECT rowid FROM cves_fts WHERE cves_fts MATCH ?)")
                a.append(" ".join(f'"{x}"*' for x in words))
            else:
                w.append("(title||' '||description||' '||keywords) LIKE ?"); a.append(f"%{q}%")
        if f.get("severity"):
            w.append("severity=?"); a.append(rank(f["severity"]))
        if f.get("exploited"):
            w.append("exploited=1")
        if f.get("ransomware"):
            w.append("ransomware=1")
        if f.get("vendor"):
            w.append("exploited=1 AND vendor=?"); a.append(f["vendor"])
        if f.get("days"):
            w.append("published>=?"); a.append(day_ago(int(f["days"])))
        for k, op in (("min", ">="), ("below", "<")):
            if f.get(k) not in (None, ""):
                w.append(f"score{op}?"); a.append(float(f[k]))
        return " AND ".join(w), a

    @staticmethod
    def cve_item(r):
        title = r["title"] or r["description"].split("\n")[0]
        return {"cve_id": r["id"], "title": title if len(title) < 141 else title[:139].rsplit(" ", 1)[0] + "…",
                "description": r["description"], "cvss": r["score"], "severity": SEVERITIES[r["severity"]], "exploited": bool(r["exploited"]),
                "ransomware": ("Known" if r["ransomware"] else "Unknown") if r["exploited"] else "", "vendor": r["vendor"], "product": r["product"],
                "published": r["published"][:10], "last_modified": (r["modified"] or r["published"])[:10], "kev_added": r["kev_added"],
                "has_exploit": bool(r["has_exploit"]), "status": r["status"], "source": "CISA KEV" if r["exploited"] else "NVD"}

    _COLS = "num,id,published,modified,status,score,severity,title,description,vendor,product,exploited,ransomware,kev_added,has_exploit"

    def cves(self, f, offset=0, size=50):
        where, a = self._cve_where(f)
        d = "ASC" if f.get("dir") == "asc" else "DESC"
        order = self.CVE_SORT.get(f.get("sort"), "published")
        rows = self.db.all(f"SELECT {self._COLS} FROM cves WHERE {where} ORDER BY {order} {d}, num {d} LIMIT ? OFFSET ?", (*a, size, offset))
        return self._count(f"SELECT COUNT(*) n FROM cves WHERE {where}", a), [self.cve_item(r) for r in rows]

    def cve(self, cve_id):
        r = self.db.one("SELECT * FROM cves WHERE id=?", (cve_id.strip().upper(),))
        if not r:
            return None
        d = json.loads(zlib.decompress(r["detail"])) if r["detail"] else {}
        k = self.db.one("SELECT data FROM kev WHERE id=?", (r["id"],))
        k = json.loads(k["data"]) if k else {}
        return {**self.cve_item(r), "title": r["title"] or r["id"], "references": d.get("r", []), "weaknesses": d.get("w", []), "vector": d.get("x", ""),
                "products": [f"{_pretty(v)} {_pretty(p)}" for v, p in cpe_names(d)][:40], "action": k.get("action", ""), "due_date": k.get("due_date", "")}

    def cves_for(self, names):
        """Every CVE that names one of these (vendor, product) pairs, shaped
        like an NVD record for the version check in netpulse/cve.py."""
        for v, p in names:
            for r in self.db._conn().execute(
                    "SELECT c.id, c.score, c.severity, c.description, c.has_exploit, c.detail FROM products p "
                    "JOIN cve_products x ON x.product_id=p.id JOIN cves c ON c.num=x.num WHERE p.vendor=? AND p.product=?", (v, p)).fetchall():
                d = json.loads(zlib.decompress(r["detail"]))
                yield {"id": r["id"], "configurations": expand(d.get("f", []))}, {
                    "cve_id": r["id"], "cvss": r["score"], "severity": SEVERITIES[r["severity"]] if r["severity"] else "",
                    "description": r["description"][:600], "has_exploit": bool(r["has_exploit"])}

    def kev(self):
        rev, data = getattr(self, "_kev", (None, None))
        if rev != self.rev:
            data = [json.loads(r["data"]) for r in self.db.all("SELECT data FROM kev")]
            data.sort(key=lambda k: k["date_added"], reverse=True)
            self._kev = (self.rev, data)
        return data

    def techniques(self):
        return [json.loads(r["data"]) for r in self.db.all("SELECT data FROM techniques ORDER BY id")]

    # ── Indicator queries ───────────────────────────────────────
    IND_SORT = {"value": "value", "type": "type", "severity": "severity", "actor": "actor", "firstSeen": "first_seen", "source": "feed"}

    def _ind_where(self, f):
        feeds = f.get("feeds") or IOC_FEEDS
        w, a = [f"feed IN ({','.join('?' * len(feeds))})"], list(feeds)
        q = (f.get("q") or "").strip()
        if q:
            like = "%" + re.sub(r"([%_\\])", r"\\\1", q) + "%"
            if self.fts["ind_fts"] and len(q) >= 3:
                w.append(f"(id IN (SELECT rowid FROM ind_fts WHERE ind_fts MATCH ?) OR (feed IN {IP_FEEDS} AND value LIKE ? ESCAPE '\\'))")
                a += ['"' + q.replace('"', '""') + '"', like]
            else:
                w.append("(value LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR words LIKE ? ESCAPE '\\')"); a += [like] * 3
        for k, col in (("type", "type"), ("actor", "actor"), ("country", "country")):
            if f.get(k):
                w.append(f"{col}=?"); a.append(f[k])
        if f.get("actors"):
            w.append(f"actor IN ({','.join('?' * len(f['actors']))})"); a += f["actors"]
        if f.get("severity"):
            w.append("severity=?"); a.append(rank(f["severity"]))
        if f.get("active") not in (None, ""):
            w.append("active=?"); a.append(int(f["active"]))
        if f.get("since"):
            w.append("first_seen>=?"); a.append(f["since"])
        if f.get("until"):
            w.append("first_seen<?"); a.append(f["until"])
        return " AND ".join(w), a

    @staticmethod
    def item(r):
        d = describe(r["feed"], json.loads(r["data"]))
        return {**d, "firstSeen": r["first_seen"], "active": bool(r["active"]), "added": r["added_at"], "appeared": r["appeared_at"]}

    @staticmethod
    def raw(r):
        return {**json.loads(r["data"]), "active": bool(r["active"]), "added": r["added_at"]}

    def indicators(self, f, offset=0, size=50, raw=False):
        where, a = self._ind_where(f)
        d = "ASC" if f.get("dir") == "asc" else "DESC"
        order = self.IND_SORT.get(f.get("sort"), "first_seen")
        if len(f.get("feeds") or IOC_FEEDS) == 1:
            rows = self.db.all(f"SELECT * FROM indicators WHERE {where} ORDER BY {order} {d}, id {d} LIMIT ? OFFSET ?", (*a, size, offset))
            return self._count(f"SELECT COUNT(*) n FROM indicators WHERE {where}", a), [(self.raw if raw else self.item)(r) for r in rows]
        # Several sources: one line per value, whoever reported it
        rows = self.db.all(f"SELECT * FROM indicators WHERE id IN (SELECT MAX(id) FROM indicators WHERE {where} GROUP BY value) "
                           f"ORDER BY {order} {d}, id {d} LIMIT ? OFFSET ?", (*a, size, offset))
        items = [(self.raw if raw else self.item)(r) for r in rows]
        if not raw:
            for i in items:
                rep = self.reports(i["value"])
                i["sources"] = list(dict.fromkeys(r["source"] for r in rep))
                i["score"] = self.score(rep)
        return self._count(f"SELECT COUNT(DISTINCT value) n FROM indicators WHERE {where}", a), items

    @staticmethod
    def host_of(value):
        """The address or domain inside a URL, address:port or plain indicator."""
        m = re.match(r"(?:\w+://)?(?:[^/@]*@)?([\w.-]+\.[\w-]+)(?::\d+)?(?:/|$)", value)
        return m[1].lower() if m else ""

    def reports(self, value):
        """Every source's entry for a value. For address:port, entries for the
        bare address count too."""
        rows = self.db.all("SELECT * FROM indicators WHERE value=? COLLATE NOCASE ORDER BY active DESC, first_seen DESC", (value,))
        m = re.fullmatch(r"(\d+(?:\.\d+){3}):\d+", value)
        if rows and m:
            rows += self.db.all("SELECT * FROM indicators WHERE value=?", (m[1],))
        return [self.item(r) for r in rows]

    @staticmethod
    def score(reports):
        """0-99: independent sources add up, dropped entries count for less."""
        miss = 1.0
        for s in {r["source"] for r in reports}:
            best = max((min(100, float(r["confidence"] or 0)) * (1 if r["active"] else .4) for r in reports if r["source"] == s), default=0)
            miss *= 1 - best / 100 * .9
        return min(99, round((1 - miss) * 100))

    def recent(self, feed, limit=1000):
        """The feed's current records, newest first."""
        return [json.loads(r["data"]) for r in self.db.all(
            "SELECT data FROM indicators WHERE feed=? AND active=1 ORDER BY first_seen DESC, id DESC LIMIT ?", (feed, limit))]

    def check(self, values):
        """Watchlist: where do these exact values appear? An address also
        matches its address:port entries."""
        out = []
        for v in values:
            v = v.strip()
            if not v:
                continue
            rows = self.db.all("SELECT * FROM indicators WHERE value=? COLLATE NOCASE", (v,))
            if re.fullmatch(r"[\d.]{7,15}", v):
                rows += self.db.all("SELECT * FROM indicators WHERE value>=? AND value<? COLLATE NOCASE", (v + ":", v + ";"))
            if re.fullmatch(r"[0-9a-fA-F]{32}", v):         # an MD5 of a sample stored by SHA-256
                rows += self.db.all("SELECT * FROM indicators WHERE feed='malware_bazaar' AND words LIKE ?", (f"%{v}%",))
            out += [{**self.item(r), "watched": v} for r in rows]
            if cve_num(v):
                r = self.db.one("SELECT * FROM cves WHERE id=? AND exploited=1", (v.upper(),))
                if r:
                    out.append({"watched": v, "value": r["id"], "type": "CVE", "severity": SEVERITIES[r["severity"]], "source": "CISA KEV",
                                "actor": r["title"], "active": True, "appeared": r["kev_added"]})
        return out

    def countries(self):
        return self.db.all("SELECT country, COUNT(*) n FROM indicators WHERE active=1 AND country<>'' GROUP BY country ORDER BY n DESC")

    # ── Totals ──────────────────────────────────────────────────
    def summary(self):
        s = self._summary
        if s and (s[0] == self.rev or time.monotonic() - s[1] < 15):
            return s[2]
        rev, al = self.rev, self.db.all
        ioc = f"feed IN {quoted(IOC_FEEDS)}"
        pairs = lambda sql, *a: {str(r["k"] or "Unknown"): r["n"] for r in al(sql, a)}
        sev_of = lambda sql: {SEVERITIES[r["k"]]: r["n"] for r in al(sql)}
        today = day_ago(0)
        def n(sql, *a): return self.db.one(sql, a)["n"]
        new = {r["feed"]: {"added": r["added"], "updated": r["updated"]} for r in al("SELECT * FROM daily WHERE day=?", (today,))}
        first = {r["day"]: r["n"] for r in al(f"SELECT first_seen day, COUNT(DISTINCT value) n FROM indicators WHERE {ioc} AND first_seen>=? GROUP BY 1", (day_ago(30),))}
        ages = lambda lo, hi: sum(v for d, v in first.items() if day_ago(hi) < d <= day_ago(lo))
        total_ioc = n(f"SELECT COUNT(DISTINCT value) n FROM indicators WHERE {ioc}")
        age = {"Today": ages(0, 1) + sum(v for d, v in first.items() if d > today), "Yesterday": ages(1, 2), "This Week": ages(2, 7), "This Month": ages(7, 30)}
        out = {
            "cves": {"total": self.total("nvd_cves"), "exploited": self.total("cisa_kev"),
                     "ransomware": n("SELECT COUNT(*) n FROM cves WHERE ransomware=1"),
                     "critical_30d": n("SELECT COUNT(*) n FROM cves WHERE severity=4 AND published>=?", day_ago(30)),
                     "kev_latest": self.db.one("SELECT MAX(kev_added) d FROM cves WHERE exploited=1")["d"],
                     "severity": sev_of("SELECT severity k, COUNT(*) n FROM cves GROUP BY 1"),
                     "buckets": pairs("SELECT CASE WHEN score<4 THEN '0-3' WHEN score<7 THEN '4-6' WHEN score<9 THEN '7-8' ELSE '9-10' END k, COUNT(*) n "
                                      "FROM cves WHERE score IS NOT NULL GROUP BY 1"),
                     "kev_vendors": pairs("SELECT vendor k, COUNT(*) n FROM cves WHERE exploited=1 GROUP BY 1 ORDER BY n DESC LIMIT 12"),
                     "through": self.db.get_setting("nvd_through", "")},
            "iocs": {"total": total_ioc, "types": pairs(f"SELECT type k, COUNT(DISTINCT value) n FROM indicators WHERE {ioc} GROUP BY 1 ORDER BY n DESC"),
                     "severity": sev_of(f"SELECT severity k, COUNT(DISTINCT value) n FROM indicators WHERE {ioc} GROUP BY 1"),
                     "sources": {FEED_NAMES[k]: v for k, v in pairs(f"SELECT feed k, COUNT(*) n FROM indicators WHERE {ioc} GROUP BY 1").items()},
                     "daily": first, "age": {**age, "Older": max(0, total_ioc - sum(age.values()))},
                     "families": pairs(f"SELECT actor k, COUNT(DISTINCT value) n FROM indicators WHERE {ioc} GROUP BY 1 ORDER BY n DESC")},
            "malware": {"total": self.total("malware_bazaar"),
                        "families": pairs("SELECT actor k, COUNT(*) n FROM indicators WHERE feed='malware_bazaar' GROUP BY 1 ORDER BY n DESC LIMIT 12")},
            "phishing": {"total": self.total("openphish"), "active": n("SELECT COUNT(*) n FROM indicators WHERE feed='openphish' AND active=1")},
            "ips": {"total": n(f"SELECT COUNT(DISTINCT value) n FROM indicators WHERE feed IN {IP_FEEDS}"),
                    "active": n(f"SELECT COUNT(DISTINCT value) n FROM indicators WHERE feed IN {IP_FEEDS} AND active=1")},
            "countries": {r["country"]: r["n"] for r in self.countries()},
            "techniques": self.total("mitre_attack"), "today": new,
        }
        self._summary = (rev, time.monotonic(), out)
        return out

    def state(self):
        size = sum(p.stat().st_size for p in (Path(self.db.path), Path(self.db.path + "-wal")) if p.exists())
        return {"progress": self.progress and dict(self.progress), "ready": self.ready, "bytes": size, "nvd_error": self.nvd_error, "rev": self.rev}

    # ── Exports ─────────────────────────────────────────────────
    def every(self, dataset, f):
        """All matching records, one at a time, for downloads of any size."""
        c = self.db._conn()
        if dataset == "cves":
            where, a = self._cve_where(f)
            for r in c.execute(f"SELECT {self._COLS} FROM cves WHERE {where} ORDER BY num DESC", a):
                yield self.cve_item(r)
        elif dataset == "mitre":
            yield from self.techniques()
        else:
            where, a = self._ind_where(f)
            fn = self.item if dataset == "iocs" else self.raw
            for r in c.execute(f"SELECT * FROM indicators WHERE id IN (SELECT MAX(id) FROM indicators WHERE {where} GROUP BY value) ORDER BY id DESC", a):
                yield fn(r)

    def export_seed(self, folder):
        """Write the library/ starter pack: CVEs, CISA's list and ATT&CK only.
        Feeds that need a personal key are left out; their terms do not allow
        passing the data on."""
        if not self.ready:
            raise RuntimeError("The CVE library is still filling. Try again when it is complete.")
        out = Path(folder)
        out.mkdir(parents=True, exist_ok=True)
        filters = [{"id": lzma.FILTER_LZMA2, "preset": 9, "dict_size": 1 << 26}]
        pack = lambda name, text: (out / name).write_bytes(lzma.compress(text.encode("utf-8"), filters=filters))
        pack("kev.json.xz", json.dumps(self.kev(), separators=(",", ":")))
        pack("attack.json.xz", json.dumps(self.techniques(), separators=(",", ":")))
        years = {}
        for y in [r["y"] for r in self.db.all("SELECT DISTINCT num/100000000 y FROM cves ORDER BY 1")]:
            lines = []
            for r in self.db._conn().execute("SELECT * FROM cves WHERE num>=? AND num<? AND detail IS NOT NULL ORDER BY num", (y * 10**8, (y + 1) * 10**8)):
                d = json.loads(zlib.decompress(r["detail"]))
                rec = {"i": r["id"], "p": r["published"], "m": r["modified"], "s": r["status"], "d": r["description"], "c": r["score"], "v": r["severity"],
                       "e": r["has_exploit"], **d}
                if not d.get("f") and r["product"] and not r["exploited"]:
                    rec["n"] = [[r["vendor"], r["product"]]]
                lines.append(json.dumps({k: v for k, v in rec.items() if v not in (None, "", 0, [])}, separators=(",", ":"), ensure_ascii=False))
            pack(f"cves-{y}.jsonl.xz", "\n".join(lines))
            years[str(y)] = len(lines)
        (out / "manifest.json").write_text(json.dumps({"format": 1, "created": now_iso(), "through": self.db.get_setting("nvd_through"),
                                                       "cves": sum(years.values()), "years": years}, indent=1), encoding="utf-8")
        return years
