"""Threat data in and out: importing STIX, MISP, CSV or plain text, feeds that
people add themselves, and what other tools can pull from TOOB: a TAXII 2.1
server, a MISP feed and block lists for firewalls and DNS filters."""

import base64
import csv
import hashlib
import ipaddress
import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone

import requests
from flask import Blueprint, Response, g, jsonify, request

import library as L
from graph import LABEL_FEEDS, oid
from library_api import _stix
from netpulse.db import now_iso

log = logging.getLogger("toob.exchange")
bp = Blueprint("exchange", __name__)
lib = graph = db = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS custom_feeds (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL, hours INTEGER DEFAULT 12,
  header_name TEXT DEFAULT '', header_value TEXT DEFAULT '', severity TEXT DEFAULT 'Medium', confidence INTEGER DEFAULT 60,
  label TEXT DEFAULT '', snapshot INTEGER DEFAULT 1, share INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1,
  tried_at TEXT, ok_at TEXT, error TEXT DEFAULT '', found INTEGER DEFAULT 0, created_by TEXT DEFAULT ''
);
"""
MAX_DOWNLOAD = 60 * 1024 * 1024


def init(app, library, knowledge, private_db):
    global lib, graph, db
    lib, graph, db = library, knowledge, private_db
    db._conn().executescript(SCHEMA)
    for f in db.all("SELECT id,name FROM custom_feeds"):
        L.add_feed(f"custom_{f['id']}", f["name"])
    app.register_blueprint(bp)


# ── Reading other people's formats ──────────────────────────────
_DOMAIN = r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{2,}|[a-z]{2,24})"
_FILES = {"exe", "dll", "js", "ps1", "vbs", "bat", "zip", "rar", "pdf", "doc", "docx", "xls", "xlsx", "txt", "html", "php", "jpg", "png", "bin", "sys", "lnk", "iso", "json", "xml", "csv", "tmp", "dat", "py", "sh", "md"}


def refang(s):
    s = re.sub(r"^hxxp", "http", s.strip(), flags=re.I)
    return re.sub(r"\[\.\]|\(\.\)|\[dot\]|\{\.\}", ".", re.sub(r"\[:\]", ":", s.replace("[://]", "://")), flags=re.I)


def kind_of(v):
    """Indicator type of a single value, or None if it is not one."""
    if re.fullmatch(r"[a-fA-F0-9]+", v) and len(v) in (32, 40, 64):
        return {32: "Hash-MD5", 40: "Hash-SHA1", 64: "Hash-SHA256"}[len(v)]
    if re.match(r"(https?|ftp)://[^\s/]+", v, re.I):
        return "URL"
    m = re.fullmatch(r"(\d+(?:\.\d+){3})(?::(\d{1,5}))?(?:/32)?", v)
    try:
        ipaddress.ip_address(m[1] if m else v.strip("[]"))
        return "IP"
    except ValueError:
        pass
    if re.fullmatch(r"[^\s@]+@" + _DOMAIN, v, re.I):
        return "Email"
    if re.fullmatch(_DOMAIN, v, re.I):
        return "Domain"
    return None


def record(value, **k):
    value = refang(str(value or "")).strip().strip('"\'')
    t = kind_of(value)
    if not t or len(value) > 2000:
        return None
    value = value[:-3] if value.endswith("/32") else value
    if t.startswith("Hash") or t == "Domain":
        value = value.lower()
    if t == "IP":
        try:
            if not ipaddress.ip_address(value.split(":")[0] if value.count(":") == 1 else value.strip("[]")).is_global:
                return None                 # private and reserved addresses are never a threat indicator
        except ValueError:
            return None
    return {"value": value, "type": t, **{a: b for a, b in k.items() if b not in (None, "", [])}}


def _from_stix(objs):
    names = {o.get("id"): o.get("name") for o in objs if o.get("type") in ("malware", "intrusion-set", "threat-actor", "tool", "campaign")}
    says = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "indicates":
            says.setdefault(o.get("source_ref"), names.get(o.get("target_ref")))
    for o in objs:
        if o.get("type") != "indicator" or o.get("revoked"):
            continue
        pat = o.get("pattern", "")
        port = re.search(r"dst_port\s*=\s*(\d+)", pat)
        for prop, val in re.findall(r"([\w:.\-'\"]+)\s*=\s*'((?:[^'\\]|\\.)*)'", pat):
            if prop.endswith((".type", "_type")):
                continue
            val = re.sub(r"\\(.)", r"\1", val)
            yield record(val + (":" + port[1] if port and re.fullmatch(r"[\d.]+", val) else ""), actor=says.get(o.get("id")), confidence=o.get("confidence"),
                         first_seen=(o.get("valid_from") or "")[:10], tags=[str(t) for t in o.get("labels") or []][:10], notes=str(o.get("description") or o.get("name") or "")[:300])


_MISP_TYPES = {"ip-dst", "ip-src", "ip-dst|port", "ip-src|port", "domain", "hostname", "url", "md5", "sha1", "sha256", "email-src", "email-dst", "email", "domain|ip",
               "filename|md5", "filename|sha1", "filename|sha256", "x509-fingerprint-sha1"}


def _from_misp(event):
    info = str(event.get("info", ""))[:200]
    tags = [t.get("name", "") for t in event.get("Tag", []) if isinstance(t, dict)]
    family = next((m[1] for t in tags if (m := re.match(r'misp-galaxy:(?:malpedia|mitre-malware|ransomware)="([^"]+?)(?: - S\d+)?"', t))), None)
    attrs = list(event.get("Attribute", [])) + [a for o in event.get("Object", []) for a in o.get("Attribute", [])]
    for a in attrs:
        t, v = a.get("type"), str(a.get("value", ""))
        if t not in _MISP_TYPES or a.get("to_ids") is False or a.get("deleted"):
            continue
        if t.endswith("|port"):
            v = v.replace("|", ":")
        elif "|" in t:
            v = v.split("|")[1 if t.startswith("filename") else 0]
        yield record(v, actor=family, first_seen=str(event.get("date", ""))[:10], notes=str(a.get("comment") or info)[:300], tags=[x for x in tags if not x.startswith("misp-galaxy")][:10])


def _from_csv(text):
    lines = [x for x in text.splitlines() if x.strip() and not x.lstrip().startswith(("#", "//"))]
    head = next((x.lstrip("# ") for x in reversed(text[:20000].splitlines()) if x.startswith("#") and x.count(",") > 1), None)
    sample = lines[0] if lines else ""
    sep = next((d for d in ("\t", ";", ",") if d in sample), ",")
    rows = list(csv.reader(lines, delimiter=sep, skipinitialspace=True))
    names = [c.strip().lower() for c in (rows[0] if rows else [])]
    if any(kind_of(refang(c)) for c in rows[0]) if rows else False:
        names = [c.strip().strip('"').lower() for c in next(csv.reader([head]))] if head else []
    else:
        rows = rows[1:]
    def col(*want):
        return next((i for w in want for i, n in enumerate(names) if n == w or n.endswith("_" + w)), None)
    iv, ia, ic, is_, ifs = (col("value", "indicator", "ioc", "ioc_value", "url", "ip", "ip_address", "domain", "hash", "sha256"), col("malware", "actor", "family", "signature", "threat"),
                            col("confidence"), col("severity"), col("firstseen", "first_seen", "first_seen_utc", "dateadded", "date"))
    get = lambda r, i: r[i].strip() if i is not None and i < len(r) else ""
    for r in rows:
        v = get(r, iv)
        if not kind_of(refang(v)):
            v = next((c for c in r if kind_of(refang(c.strip()))), "")
        conf = get(r, ic)
        sev = get(r, is_).capitalize()
        yield record(v, actor=get(r, ia), confidence=int(float(conf)) if re.fullmatch(r"\d+(\.\d+)?", conf) else None, severity=sev if sev in L.SEVERITIES[1:] else None, first_seen=get(r, ifs)[:10])


def _from_text(text):
    text = refang(text.replace("hxxp", "http"))
    pat = rf"(?:https?|ftp)://[^\s\"'<>,;)\]]+|\b[a-f0-9]{{64}}\b|\b[a-f0-9]{{40}}\b|\b[a-f0-9]{{32}}\b|\b\d{{1,3}}(?:\.\d{{1,3}}){{3}}(?::\d{{1,5}})?\b|[\w.+-]+@{_DOMAIN}|\b{_DOMAIN}\b"
    for v in re.findall(pat, text, re.I):
        v = v.rstrip(".")
        if kind_of(v) == "Domain" and v.rsplit(".", 1)[-1].lower() in _FILES:
            continue
        yield record(v)


def read(text):
    """→ (format, [records]). Recognises the format by its content."""
    text = text.lstrip("\ufeff")
    out, fmt = [], "text"
    if text.lstrip()[:1] in "[{" and text.strip():
        try:
            d = json.loads(text)
        except ValueError:
            try:                                                # one JSON object per line
                d = [json.loads(x) for x in text.splitlines() if x.strip()]
            except ValueError:
                raise ValueError("The file looks like JSON but cannot be read")
        if isinstance(d, dict) and isinstance(d.get("objects"), list):
            fmt, out = "STIX", _from_stix([o for o in d["objects"] if isinstance(o, dict)])
        else:
            evs = d if isinstance(d, list) else d.get("response") if isinstance(d.get("response"), list) else [d]
            evs = [e.get("Event", e) for e in evs if isinstance(e, dict)]
            if any("Attribute" in e or "Object" in e for e in evs):
                fmt, out = "MISP", (r for e in evs for r in _from_misp(e))
            else:
                fmt, out = "JSON", _from_text(json.dumps(d))
    else:
        body = [x for x in text.splitlines()[:200] if x.strip() and not x.startswith("#")]
        if body and sum(x.count(",") + x.count(";") + x.count("\t") >= 1 for x in body) > len(body) * .8:
            fmt, out = "CSV", _from_csv(text)
        else:
            fmt, out = "text", _from_text("\n".join(x for x in text.splitlines() if not x.lstrip().startswith(("#", "//"))))
    seen = {}
    for r in out:
        if r:
            seen.setdefault(r["value"], r)
    return fmt, list(seen.values())


# ── Import ──────────────────────────────────────────────────────
@bp.route("/api/import", methods=["POST"])
def import_():
    b = request.get_json(silent=True) or {}
    text = b.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Nothing to import"}), 400
    try:
        fmt, recs = read(text)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    label, sev = str(b.get("label") or "").strip()[:80], b.get("severity")
    for r in recs:
        r["notes"] = (label + (": " if label and r.get("notes") else "") + r.get("notes", "")) if label else r.get("notes", "")
        r.setdefault("severity", sev if sev in L.SEVERITIES[1:] else "Medium")
    types = {}
    for r in recs:
        types[r["type"]] = types.get(r["type"], 0) + 1
    if b.get("preview"):
        return jsonify({"format": fmt, "found": len(recs), "types": types, "sample": recs[:15]})
    if not recs:
        return jsonify({"error": "No indicators found in this file"}), 400
    added, updated = lib.store("imported", recs)
    graph.map_labels()
    g.audit = f"{len(recs)} indicators from {fmt}" + (f" ({label})" if label else "")
    return jsonify({"format": fmt, "found": len(recs), "added": added, "updated": updated, "types": types})


# ── Feeds people add ────────────────────────────────────────────
def _feed_out(f):
    return {**{k: f[k] for k in f if k != "header_value"}, "has_header": bool(f["header_value"]), "stored": lib.total(f"custom_{f['id']}")}


@bp.route("/api/feeds/custom")
def custom_list():
    return jsonify({"data": [_feed_out(f) for f in db.all("SELECT * FROM custom_feeds ORDER BY name")]})


def _feed_fields(b, old=None):
    f = dict(old or {"hours": 12, "severity": "Medium", "confidence": 60, "snapshot": 1, "share": 0, "enabled": 1, "header_name": "", "header_value": "", "label": ""})
    for k in ("name", "url", "label", "header_name", "header_value"):
        if isinstance(b.get(k), str) and not (k == "header_value" and old and not b[k]):
            f[k] = b[k].strip()[:2000]
    for k in ("snapshot", "share", "enabled"):
        if k in b:
            f[k] = int(bool(b[k]))
    f["name"] = re.sub(r"[<>|]", "", f.get("name", ""))[:60]
    if not f["name"] or f["name"] in [n for k, n in L.FEED_NAMES.items() if not old or k != f"custom_{old['id']}"]:
        raise ValueError("Give the feed a name that is not in use yet")
    if not re.match(r"https?://[^\s/]+", f.get("url", ""), re.I):
        raise ValueError("The address must start with http:// or https://")
    if f["header_name"] and not re.fullmatch(r"[\w-]{1,60}", f["header_name"]) or re.search(r"[\r\n]", f["header_value"]):
        raise ValueError("The header is not valid")
    f["hours"] = min(168, max(1, int(b.get("hours", f["hours"]))))
    f["confidence"] = min(100, max(1, int(b.get("confidence", f["confidence"]))))
    f["severity"] = b.get("severity", f["severity"])
    if f["severity"] not in L.SEVERITIES[1:]:
        raise ValueError("Unknown severity")
    return f


_COLS = ("name", "url", "hours", "header_name", "header_value", "severity", "confidence", "label", "snapshot", "share", "enabled")


@bp.route("/api/feeds/custom", methods=["POST"])
def custom_add():
    f = _feed_fields(request.get_json(silent=True) or {})
    with db.tx() as c:
        fid = c.execute(f"INSERT INTO custom_feeds({','.join(_COLS)},created_by) VALUES({','.join('?' * len(_COLS))},?)", (*[f[k] for k in _COLS], g.user)).lastrowid
    L.add_feed(f"custom_{fid}", f["name"])
    g.audit = f["name"]
    return jsonify({"id": fid, **fetch_custom(fid)}), 201


@bp.route("/api/feeds/custom/<int:fid>", methods=["PATCH", "DELETE", "POST"])
def custom_one(fid):
    old = db.one("SELECT * FROM custom_feeds WHERE id=?", (fid,))
    if not old:
        return jsonify({"error": "Feed not found"}), 404
    key = f"custom_{fid}"
    g.audit = old["name"]
    if request.method == "POST":
        return jsonify(fetch_custom(fid))
    if request.method == "DELETE":
        with db.tx() as c:
            c.execute("DELETE FROM custom_feeds WHERE id=?", (fid,))
        L.remove_feed(key)
        lib.drop_feed(key)
        return jsonify({"message": "Feed and its indicators removed"})
    f = _feed_fields(request.get_json(silent=True) or {}, old)
    with db.tx() as c:
        c.execute(f"UPDATE custom_feeds SET {','.join(k + '=?' for k in _COLS)} WHERE id=?", (*[f[k] for k in _COLS], fid))
    L.add_feed(key, f["name"])
    lib.rev += 1
    return jsonify({"message": "Saved"})


@bp.errorhandler(ValueError)
def _bad(e):
    return jsonify({"error": str(e) or "Not valid"}), 400


def _download(url, headers):
    with requests.get(url, headers={"User-Agent": "TOOB (+https://github.com/Lucent-Grid/the-open-osint-board)", **headers}, timeout=60, stream=True) as r:
        r.raise_for_status()
        buf = b""
        for part in r.iter_content(1 << 16):
            buf += part
            if len(buf) > MAX_DOWNLOAD:
                raise ValueError("The file is larger than 60 MB")
        return buf.decode(r.encoding if r.encoding and "charset" in r.headers.get("Content-Type", "") else "utf-8", "replace"), r.headers.get("Content-Type", "")


def _taxii_objects(url, headers):
    """A TAXII 2.1 collection's /objects/ address, page by page."""
    head, objs, nxt = {"Accept": "application/taxii+json;version=2.1", **headers}, [], None
    for _ in range(200):
        page = json.loads(_download(url + (("&" if "?" in url else "?") + "next=" + requests.utils.quote(str(nxt)) if nxt else ""), head)[0])
        objs += page.get("objects", [])
        nxt = page.get("next")
        if not page.get("more") or not nxt:
            break
    return json.dumps({"objects": objs})


def _misp_feed(url, headers):
    base, out = url[:-len("manifest.json")], []
    events = sorted(json.loads(_download(url, headers)[0]).items(), key=lambda kv: str(kv[1].get("timestamp", "")), reverse=True)
    for uid, _ in events[:200]:
        if re.fullmatch(r"[0-9a-fA-F-]{36}", uid):
            out.append(json.loads(_download(f"{base}{uid}.json", headers)[0]))
    return json.dumps(out)


def fetch_custom(fid):
    f = db.one("SELECT * FROM custom_feeds WHERE id=?", (fid,))
    if not f:
        return {"error": "Feed not found"}
    head = {f["header_name"]: f["header_value"]} if f["header_name"] and f["header_value"] else {}
    err, n = "", 0
    try:
        path = f["url"].split("?")[0]
        text = (_misp_feed(f["url"], head) if path.endswith("/manifest.json") else _taxii_objects(f["url"], head) if re.search(r"/collections/[^/]+/objects/?$", path)
                else _download(f["url"], head)[0])
        fmt, recs = read(text)
        if not recs:
            raise ValueError(f"No indicators found (read as {fmt})")
        for r in recs:
            r.setdefault("severity", f["severity"])
            r.setdefault("confidence", f["confidence"])
            if f["label"]:
                r.setdefault("actor", f["label"])
        lib.store(f"custom_{fid}", recs, snapshot=bool(f["snapshot"]))
        graph.map_labels()
        n = len(recs)
    except requests.HTTPError as e:
        err = f"The address answered HTTP {e.response.status_code}"
    except requests.RequestException as e:
        err = f"Could not reach the address ({type(e).__name__})"
    except (ValueError, KeyError, AttributeError) as e:
        err = str(e)[:200] or type(e).__name__
    with db.tx() as c:
        c.execute("UPDATE custom_feeds SET tried_at=?, ok_at=COALESCE(?,ok_at), error=?, found=CASE WHEN ?='' THEN ? ELSE found END WHERE id=?",
                  (now_iso(), None if err else now_iso(), err, err, n, fid))
    log.info(f"[custom feed {f['name']}] {err or str(n) + ' indicators'}")
    return {"error": err} if err else {"found": n}


def fetch_due():
    now = datetime.now(timezone.utc)
    for f in db.all("SELECT * FROM custom_feeds WHERE enabled=1"):
        if not f["tried_at"] or now - datetime.fromisoformat(f["tried_at"]) >= timedelta(hours=f["hours"], minutes=-2):
            fetch_custom(f["id"])


def shared_feeds(base):
    """Built-in feeds plus own feeds marked for sharing. Imports stay private."""
    share = {f"custom_{f['id']}" for f in db.all("SELECT id FROM custom_feeds WHERE share=1")}
    return [f for f in base if f != "imported" and (not f.startswith("custom_") or f in share)]


# ── TAXII 2.1 server ────────────────────────────────────────────
TAXII = "application/taxii+json;version=2.1"
COLLECTIONS = {
    "indicators": ("Indicators of compromise", "IOCs from ThreatFox, Feodo Tracker, URLhaus and shared own feeds, linked to malware"),
    "malware-samples": ("Malware samples", "SHA-256 hashes from MalwareBazaar"),
    "phishing": ("Phishing links", "URLs from OpenPhish"),
    "attacking-ips": ("Attacking IP addresses", "Addresses on the public block lists"),
    "exploited-cves": ("Exploited vulnerabilities", "CVEs on CISA's Known Exploited Vulnerabilities list"),
    "attack": ("Threat knowledge", "MITRE ATT&CK groups, malware, tools, campaigns, techniques and how they relate"),
}
COLL_ID = {str(uuid.uuid5(uuid.NAMESPACE_URL, "toob:taxii:" + k)): k for k in COLLECTIONS}


def _tj(d, status=200, headers=None):
    return Response(json.dumps(d), status, headers, content_type=TAXII)


def _ts(iso):
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{datetime.fromisoformat(iso).microsecond // 1000:03d}Z"


def _coll(cid):
    return COLL_ID.get(cid) or (cid if cid in COLLECTIONS else None)


def _coll_out(k):
    cid = next(i for i, n in COLL_ID.items() if n == k)
    return {"id": cid, "title": COLLECTIONS[k][0], "description": COLLECTIONS[k][1], "alias": k, "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}


@bp.before_request
def _taxii_accept():
    if request.path.startswith("/taxii2/"):
        a = request.headers.get("Accept", "*/*")
        if not any(x in a for x in ("*/*", "taxii+json", "application/*", "application/json", "text/html")):
            return _tj({"title": "This server speaks " + TAXII, "http_status": "406"}, 406)


@bp.route("/taxii2/")
def taxii_discovery():
    root = request.url_root.rstrip("/") + "/taxii2/toob/"
    return _tj({"title": "The Open OSINT Board", "description": "Public threat intelligence collected by this TOOB server", "default": root, "api_roots": [root]})


@bp.route("/taxii2/toob/")
def taxii_root():
    return _tj({"title": "TOOB", "versions": [TAXII], "max_content_length": 1})


@bp.route("/taxii2/toob/collections/")
def taxii_collections():
    return _tj({"collections": [_coll_out(k) for k in COLLECTIONS]})


@bp.route("/taxii2/toob/collections/<cid>/")
def taxii_collection(cid):
    k = _coll(cid)
    return _tj(_coll_out(k)) if k else _tj({"title": "Collection not found", "http_status": "404"}, 404)


def _rows(k, after, last_id, n):
    """Next rows in the order they were added → [(added, id, [objects])]"""
    if k in ("indicators", "malware-samples", "phishing", "attacking-ips"):
        feeds = {"indicators": shared_feeds(L.IOC_FEEDS), "malware-samples": ["malware_bazaar"], "phishing": ["openphish"], "attacking-ips": list(L.IP_FEEDS)}[k]
        out, ents = [], {}
        for r in lib.db.all(f"SELECT *, COALESCE(gone_at, appeared_at) t FROM indicators WHERE (COALESCE(gone_at, appeared_at), id) > (?,?) AND feed IN {L.quoted(feeds)} "
                            "ORDER BY COALESCE(gone_at, appeared_at), id LIMIT ?", (after, last_id or 0, n)):
            s = _stix("iocs", lib.item(r), "")
            objs = []
            if s:
                s["modified"] = max(_ts(r["t"]), s["created"])
                s["created"] = min(s["created"], s["modified"])
                if not r["active"]:
                    s["revoked"] = True
                objs = [s]
                if r["actor"] and r["feed"] in LABEL_FEEDS and r["active"]:
                    if r["actor"] not in ents:
                        e = graph.entity_for_label(r["actor"])
                        ents[r["actor"]] = e and json.loads(lib.db.one("SELECT stix FROM entities WHERE id=?", (e["id"],))["stix"])
                    e = ents[r["actor"]]
                    if e:
                        objs += [e, {"type": "relationship", "spec_version": "2.1", "id": oid("relationship", s["id"] + e["id"]), "created": s["modified"], "modified": s["modified"],
                                     "relationship_type": "indicates", "source_ref": s["id"], "target_ref": e["id"]}]
            out.append((r["t"], r["id"], objs))
        return out
    if k == "exploited-cves":
        now = now_iso()
        rows = lib.db.all("SELECT * FROM cves WHERE exploited=1 AND (kev_added, num) > (?,?) ORDER BY kev_added, num LIMIT ?", (after[:10], last_id or 0, n))
        return [(r["kev_added"], r["num"], [_stix("cves", lib.cve_item(r), now)]) for r in rows]
    rows = lib.db.all("SELECT * FROM (SELECT added_at, id, stix, NULL src FROM entities UNION ALL SELECT added_at, id, NULL, src FROM relations) WHERE (added_at, id) > (?,?) ORDER BY added_at, id LIMIT ?",
                      (after, last_id or "", n))
    out = []
    for r in rows:
        if r["stix"]:
            objs = [json.loads(r["stix"])]
        else:
            rel = lib.db.one("SELECT * FROM relations WHERE id=?", (r["id"],))
            objs = [graph.rel_stix(rel)]
            if rel["dst"].startswith("CVE-"):
                v = lib.cve(rel["dst"])
                objs = [_stix("cves", v, now_iso())] + objs if v else []
        out.append((r["added_at"], r["id"], objs))
    return out


@bp.route("/taxii2/toob/collections/<cid>/objects/")
@bp.route("/taxii2/toob/collections/<cid>/objects/<obj>/")
@bp.route("/taxii2/toob/collections/<cid>/manifest/")
def taxii_objects(cid, obj=None):
    k = _coll(cid)
    if not k:
        return _tj({"title": "Collection not found", "http_status": "404"}, 404)
    a = request.args
    try:
        limit = min(2000, max(1, int(a.get("limit", 500))))
        after, last_id = "", None
        if a.get("next"):
            after, last_id = json.loads(base64.urlsafe_b64decode(a["next"]))
        elif a.get("added_after"):
            t = datetime.fromisoformat(a["added_after"].replace("Z", "+00:00"))
            t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
            after = t.astimezone(timezone.utc).isoformat(timespec="seconds")
            last_id = "~" if k == "attack" else 1 << 62           # strictly later
    except (ValueError, TypeError):
        return _tj({"title": "A parameter is not valid", "http_status": "400"}, 400)
    types = set(filter(None, a.get("match[type]", "").split(",")))
    ids = set(filter(None, a.get("match[id]", "").split(","))) | ({obj} if obj else set())
    objs, seen, first, last, more, scanned = [], set(), None, None, False, 0
    while len(objs) < limit:
        rows = _rows(k, after, last_id, min(1000, limit + 1))
        full = False
        for t, i, new in rows:
            new = [o for o in new if o["id"] not in seen and (not types or o["type"] in types) and (not ids or o["id"] in ids)]
            if len(objs) + len(new) > limit and objs:
                full = True
                break
            objs += new[:limit]
            seen |= {o["id"] for o in new}
            if new:
                first, last = first or t, t
            after, last_id = t, i
            scanned += 1
        if full:
            more = True
            break
        if len(rows) < min(1000, limit + 1):
            break
        if ids and len(objs) >= len(ids):
            break
    if not more and len(objs) >= limit:
        more = bool(_rows(k, after, last_id, 1))
    if obj and not objs:
        return _tj({"title": "Object not found", "http_status": "404"}, 404)
    head = {"X-TAXII-Date-Added-First": _ts(first if "T" in first else first + "T00:00:00+00:00"), "X-TAXII-Date-Added-Last": _ts(last if "T" in last else last + "T00:00:00+00:00")} if first else {}
    if request.path.endswith("/manifest/"):
        objs = [{"id": o["id"], "date_added": o.get("modified", now_iso()), "version": o.get("modified", ""), "media_type": "application/stix+json;version=2.1"} for o in objs]
    env = {"objects": objs} if objs else {}
    if more:
        env.update(more=True, next=base64.urlsafe_b64encode(json.dumps([after, last_id]).encode()).decode())
    return _tj(env, headers=head)


# ── MISP feed ───────────────────────────────────────────────────
MISP_DAYS = 30
ORG = {"name": "The Open OSINT Board", "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "toob:misp:org"))}
MISP_TYPE = {"Domain": "domain", "URL": "url", "Email": "email-src", "Hash-MD5": "md5", "Hash-SHA1": "sha1", "Hash-SHA256": "sha256"}


def _misp_events():
    feeds = shared_feeds(L.IOC_FEEDS) + ["malware_bazaar", "openphish", "ssl_blacklist"]
    return {str(uuid.uuid5(uuid.NAMESPACE_URL, f"toob:misp:{r['feed']}:{r['day']}")): r for r in lib.db.all(
        f"SELECT feed, SUBSTR(appeared_at,1,10) day, COUNT(*) n, MAX(appeared_at) last FROM indicators WHERE feed IN {L.quoted(feeds)} AND active=1 AND appeared_at>=? GROUP BY 1,2",
        (L.day_ago(MISP_DAYS),))}


def _misp_head(uid, r):
    t = str(int(datetime.fromisoformat(r["last"]).timestamp()))
    return {"uuid": uid, "info": f"TOOB: {L.FEED_NAMES[r['feed']]}, {r['day']}", "date": r["day"], "analysis": "2", "threat_level_id": "2", "timestamp": t, "publish_timestamp": t,
            "published": True, "Orgc": ORG, "Tag": [{"name": "tlp:green", "colour": "#33FF00"}, {"name": 'osint:source-type="block-or-filter-list"', "colour": "#004646"}]}


def _misp_attrs(uid, r):
    for x in lib.db.all("SELECT * FROM indicators WHERE feed=? AND active=1 AND appeared_at>=? AND appeared_at<?", (r["feed"], r["day"], r["day"] + "~")):
        v, t = x["value"], MISP_TYPE.get(x["type"])
        if x["type"] == "IP":
            v, t = (v.replace(":", "|"), "ip-dst|port") if v.count(":") == 1 else (v, "ip-dst")
        elif x["feed"] == "ssl_blacklist":
            t = "x509-fingerprint-sha1"
        if t:
            yield {"uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, uid + v)), "type": t, "category": "Payload delivery" if t in ("md5", "sha1", "sha256", "email-src") else "Network activity",
                   "value": v, "to_ids": True, "comment": x["actor"] if x["actor"] != "Unknown" else "", "timestamp": str(int(datetime.fromisoformat(x["appeared_at"]).timestamp())), "disable_correlation": False}


@bp.route("/misp/manifest.json")
def misp_manifest():
    return jsonify({u: {k: v for k, v in _misp_head(u, r).items() if k not in ("uuid", "published", "publish_timestamp")} for u, r in _misp_events().items()})


@bp.route("/misp/hashes.csv")
def misp_hashes():
    return Response((f"{hashlib.md5(p.encode()).hexdigest()},{u}\n" for u, r in _misp_events().items() for a in _misp_attrs(u, r) for p in a["value"].split("|")), mimetype="text/csv")


@bp.route("/misp/<uid>.json")
def misp_event(uid):
    r = _misp_events().get(uid)
    return jsonify({"Event": {**_misp_head(uid, r), "Attribute": list(_misp_attrs(uid, r))}}) if r else (jsonify({"error": "Event not found"}), 404)


# ── Block lists ─────────────────────────────────────────────────
# Malware often abuses these. Blocking the whole service would hurt more than it helps.
NEVER_BLOCK = {"google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com", "microsoft.com", "windows.com", "office.com", "office365.com", "live.com", "azure.com", "github.com",
               "githubusercontent.com", "gitlab.com", "bitbucket.org", "discord.com", "discordapp.com", "discord.gg", "telegram.org", "t.me", "dropbox.com", "dropboxusercontent.com", "cloudflare.com",
               "apple.com", "icloud.com", "facebook.com", "instagram.com", "whatsapp.com", "x.com", "twitter.com", "linkedin.com", "reddit.com", "steamcommunity.com", "pastebin.com", "bit.ly",
               "archive.org", "wikipedia.org", "notion.so", "slack.com", "zoom.us", "mozilla.org", "amazon.com"}
# Anyone can get a name under these, so only the bare domain is protected
SHARED_HOSTS = {"github.io", "sharepoint.com", "windows.net", "azureedge.net", "amazonaws.com", "cloudfront.net", "workers.dev", "pages.dev", "r2.dev", "akamaihd.net", "vercel.app", "netlify.app",
                "firebaseapp.com", "web.app", "blogspot.com", "wordpress.com", "ngrok.io", "ngrok-free.app", "duckdns.org", "trycloudflare.com"}


def allowlist():
    nets, names = [], set()
    for x in re.split(r"[\s,;]+", db.get_setting("allowlist", "")):
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            if x:
                names.add(x.lower().lstrip("*."))
    return nets, names


def _name_ok(host, names):
    parts = host.split(".")
    return host not in SHARED_HOSTS and not any((p := ".".join(parts[i:])) in names or p in NEVER_BLOCK for i in range(len(parts)))


def blocklist(kind, severity="High", days=0, limit=0):
    nets, names = allowlist()
    w, a = ["active=1"], []
    if days:
        w.append("COALESCE(NULLIF(last_seen,''), first_seen)>=?"); a.append(L.day_ago(days))
    feeds = shared_feeds(L.IOC_FEEDS)
    typ = {"ips": "IP", "domains": "Domain", "hosts": "Domain", "urls": "URL", "sha256": "Hash-SHA256", "md5": "Hash-MD5"}[kind]
    feeds += list(L.IP_FEEDS) if typ == "IP" else ["openphish"] if typ == "URL" else ["malware_bazaar"] if typ == "Hash-SHA256" else []
    rows = lib.db._conn().execute(f"SELECT DISTINCT value FROM indicators WHERE {' AND '.join(w)} AND type=? AND severity>=? AND feed IN {L.quoted(feeds)} ORDER BY severity DESC, id DESC",
                                  (*a, typ, L.rank(severity)))
    seen = set()
    for (v,) in rows:
        if typ == "IP":
            v = v.split(":")[0] if v.count(":") == 1 else v
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                continue
            if not ip.is_global or any(ip in n for n in nets if n.version == ip.version):
                continue
        elif typ in ("Domain", "URL"):
            v = v.lower() if typ == "Domain" else v
            host = lib.host_of(v)
            if re.search(r"\s", v) or not (host and _name_ok(host, names)) and typ == "Domain" or typ == "URL" and any(host == x or host.endswith("." + x) for x in names):
                continue
        if v not in seen:
            seen.add(v)
            yield v
            if limit and len(seen) >= limit:
                return


@bp.route("/blocklist/<any(ips,domains,hosts,urls,sha256,md5):kind>.txt")
def blocklist_file(kind):
    sev = request.args.get("severity", "High").capitalize()
    if sev not in L.SEVERITIES[1:]:
        raise ValueError("severity must be Low, Medium, High or Critical")
    vals = blocklist(kind, sev, max(0, request.args.get("days", 0, type=int)), max(0, request.args.get("limit", 0, type=int)))
    def lines():
        yield f"# The Open OSINT Board: {kind}, severity {sev} and up, {now_iso()}\n"
        for v in vals:
            yield f"0.0.0.0 {v}\n" if kind == "hosts" else v + "\n"
    return Response(lines(), mimetype="text/plain")


@bp.route("/api/exchange/allowlist", methods=["GET", "POST"])
def allowlist_api():
    if request.method == "POST":
        text = str((request.get_json(silent=True) or {}).get("text", ""))[:100000]
        db.set_setting("allowlist", text)
        g.audit = f"{len(text.split())} entries"
    return jsonify({"text": db.get_setting("allowlist", ""), "counts": {k: sum(1 for _ in blocklist(k)) for k in ("ips", "domains", "urls", "sha256")}})
