"""HTTP API of the intelligence library: search, totals, downloads. Access is
enforced centrally in server.py, like every other /api route."""

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from flask import Blueprint, Response, jsonify, request

from library import FEED_NAMES, IOC_FEEDS

bp = Blueprint("library", __name__, url_prefix="/api/library")
lib = None

# Download columns: field in the record → same name in the file
CSV = {
    "cves": ("cve_id", "title", "cvss", "severity", "exploited", "ransomware", "vendor", "product", "published", "last_modified", "kev_added", "source", "description"),
    "iocs": ("type", "value", "severity", "actor", "firstSeen", "lastSeen", "confidence", "source", "country", "active", "tags", "notes"),
    "malware": ("signature", "file_type", "file_name", "sha256", "md5", "file_size", "first_seen", "reporter", "tags"),
    "phishing": ("url", "host", "active", "added", "source"),
    "mitre": ("id", "name", "tactics", "platforms", "is_subtechnique", "url"),
}
LINE = {"cves": "cve_id", "iocs": "value", "malware": "sha256", "phishing": "url", "mitre": "id"}


def init(app, library):
    global lib
    lib = library
    app.register_blueprint(bp)


def _paging():
    a = request.args
    return max(0, a.get("offset", 0, type=int)), min(500, max(1, a.get("size", 50, type=int)))


def _filters(dataset):
    f = {k: v for k, v in request.args.items() if v != ""}
    for k in ("exploited", "ransomware"):
        f[k] = f.get(k) in ("1", "true")
    for k in ("min", "below", "days"):
        if k in f:
            float(f[k])
    if dataset == "malware":
        f["feeds"] = ("malware_bazaar",)
    elif dataset == "phishing":
        f["feeds"] = ("openphish",)
    elif dataset == "iocs":
        by_name = {v: k for k, v in FEED_NAMES.items()}
        f["feeds"] = tuple(by_name[s] for s in f.get("sources", "").split("|") if s in by_name) or IOC_FEEDS
        if f.get("actors"):
            f["actors"] = f["actors"].split("|")[:200]
    return f


@bp.errorhandler(ValueError)
def _bad(e):
    return jsonify({"error": "One of the filters is not valid"}), 400


@bp.route("/summary")
def summary():
    return jsonify({**lib.summary(), "library": lib.state()})


@bp.route("/cves")
def cves():
    total, items = lib.cves(_filters("cves"), *_paging())
    return jsonify({"total": total, "data": items})


@bp.route("/cves/<cve_id>")
def cve(cve_id):
    r = lib.cve(cve_id)
    return jsonify(r) if r else (jsonify({"error": "This CVE is not in the library"}), 404)


@bp.route("/<any(iocs,malware,phishing):dataset>")
def indicators(dataset):
    total, items = lib.indicators(_filters(dataset), *_paging(), raw=dataset != "iocs")
    return jsonify({"total": total, "data": items})


@bp.route("/check", methods=["POST"])
def check():
    values = (request.get_json(silent=True) or {}).get("values", [])
    if not isinstance(values, list):
        raise ValueError
    return jsonify({"data": lib.check([str(v) for v in values[:5000]])})


# ── Downloads ───────────────────────────────────────────────────
def _cell(v):
    if v is None:
        return ""
    s = "; ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v)
    # Feed text is written by attackers. A leading = + - @ would run as a formula in Excel.
    return "'" + s if isinstance(v, str) and s[:1] in "=+-@\t\r" and s else s


def _stix(dataset, r, now):
    def oid(kind, value): return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'toob:' + value)}"
    def when(d): return d[:10] + "T00:00:00.000Z" if d else now
    if dataset == "cves":
        return {"type": "vulnerability", "spec_version": "2.1", "id": oid("vulnerability", r["cve_id"]), "created": when(r["published"]),
                "modified": max(when(r["last_modified"]), when(r["published"])), "name": r["cve_id"], "description": r["description"],
                "labels": ["exploited" if r["exploited"] else "not-exploited", r["severity"].lower()],
                "external_references": [{"source_name": "cve", "external_id": r["cve_id"]}]}
    v = r["value"].replace("\\", "\\\\").replace("'", "\\'")
    hashes = {"Hash-MD5": "MD5", "Hash-SHA1": "'SHA-1'", "Hash-SHA256": "'SHA-256'"}
    if r["type"] == "IP":
        ip, _, port = v.partition(":") if v.count(":") < 2 else (v, "", "")
        kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
        pattern = (f"[network-traffic:dst_ref.type = '{kind}' AND network-traffic:dst_ref.value = '{ip}' AND network-traffic:dst_port = {port}]"
                   if port.isdigit() else f"[{kind}:value = '{ip}']")
    elif r["type"] in hashes:
        prop = "x509-certificate:hashes" if r["source"] == "SSL Blacklist" else "file:hashes"
        pattern = f"[{prop}.{hashes[r['type']]} = '{v}']"
    elif r["type"] in ("Domain", "URL", "Email"):
        pattern = f"[{ {'Domain': 'domain-name', 'URL': 'url', 'Email': 'email-addr'}[r['type']] }:value = '{v}']"
    else:
        return None
    return {"type": "indicator", "spec_version": "2.1", "id": oid("indicator", r["source"] + r["value"]), "created": when(r["firstSeen"]),
            "modified": max(when(r["firstSeen"]), when(r["lastSeen"])), "name": f"{r['type']}: {r['value'][:60]}",
            "description": r["notes"] or f"{r['actor']} ({r['source']})", "indicator_types": ["malicious-activity"], "pattern": pattern,
            "pattern_type": "stix", "valid_from": when(r["firstSeen"]), "confidence": min(100, max(0, int(r["confidence"] or 0))),
            "labels": [str(t) for t in r["tags"]] or ["malicious-activity"], "external_references": [{"source_name": r["source"], "description": "Reported by " + r["source"]}]}


@bp.route("/export/<any(cves,iocs,malware,phishing,mitre):dataset>.<any(csv,json,txt,stix):fmt>")
def export(dataset, fmt):
    """The whole filtered set, streamed so that size does not matter."""
    if fmt == "stix" and dataset not in ("cves", "iocs"):
        raise ValueError
    f, now = _filters(dataset), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def rows():
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(CSV[dataset])
            for r in lib.every(dataset, f):
                w.writerow([_cell(r.get(k)) for k in CSV[dataset]])
                if buf.tell() > 60000:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
            yield buf.getvalue()
        elif fmt == "txt":
            for r in lib.every(dataset, f):
                yield str(r.get(LINE[dataset], "")).replace("\n", " ") + "\n"
        else:
            if fmt == "json":
                yield "["
            else:
                yield f'{{"type":"bundle","id":"bundle--{uuid.uuid4()}","objects":['
            first = True
            for r in lib.every(dataset, f):
                r = r if fmt == "json" else _stix(dataset, r, now)
                if r:
                    yield ("" if first else ",\n") + json.dumps(r, ensure_ascii=False)
                    first = False
            yield "]" if fmt == "json" else "]}"

    mime = {"csv": "text/csv", "txt": "text/plain"}.get(fmt, "application/json")
    return Response(_chunks(rows()), mimetype=mime)


def _chunks(parts, size=1 << 16):
    """Join small pieces, so a download is not one network write per record."""
    buf, n = [], 0
    for p in parts:
        buf.append(p)
        n += len(p)
        if n > size:
            yield "".join(buf).encode("utf-8")
            buf, n = [], 0
    yield "".join(buf).encode("utf-8")
