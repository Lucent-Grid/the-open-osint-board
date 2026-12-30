"""CPE-to-CVE correlation.

nmap CPE  →  candidate CVEs from TOOB's own library  →  version ranges checked
here  →  flagged against the CISA KEV list.

Nothing leaves this computer once the library is filled. Until then an NVD
lookup for the exact product and version (cached for a day) fills the gap;
only the CPE string is sent, never host details."""

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from .db import now_iso
from .enrich import clean_version, unverified, variants

log = logging.getLogger("toob.netpulse")
CACHE_TTL = timedelta(hours=24)


# ── CPE parsing ─────────────────────────────────────────────────
def parse_cpe(cpe):
    """cpe:/a:vendor:product:version:update (nmap) or cpe:2.3:… → dict"""
    if cpe.startswith("cpe:2.3:"):
        parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", cpe[8:])]
    elif cpe.startswith("cpe:/"):
        parts = [unquote(p) for p in cpe[5:].split(":")]
    else:
        return None
    parts = (parts + ["", "", "", "", ""])[:5]
    part, vendor, product, version, update = (p.lower() for p in parts)
    if not vendor or not product:
        return None
    version = clean_version(version)
    # nmap writes OpenSSH as "8.2p1"; NVD stores version 8.2, update p1
    m = re.fullmatch(r"([\d.]+)(p\d+)", version)
    if m and not update:
        version, update = m.groups()
    return {"part": part, "vendor": vendor, "product": product, "version": version, "update": update}


def usable(c):
    """Matching needs a real version; without one every CVE ever filed
    against the product would show up."""
    if not c or c["version"] in ("", "*", "-") or not re.match(r"\d", c["version"]):
        return False
    if c["part"] == "a":
        return True
    return c["part"] in "oh" and "." in c["version"] and c["product"] != "linux_kernel"


def match_string(c):
    def esc(s): return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", s)
    s = f"cpe:2.3:{c['part']}:{esc(c['vendor'])}:{esc(c['product'])}:{esc(c['version'])}"
    return s


# ── Version comparison ──────────────────────────────────────────
_PRE = ("alpha", "beta", "rc", "dev", "pre", "preview", "snapshot")


def _tok(v):
    out = []
    for t in re.findall(r"\d+|[a-z]+", v.lower()):
        if t.isdigit():
            n = int(t)
            out.append((3, n, "") if n else (1, 0, ""))
        else:
            out.append((0, 0, t) if t in _PRE else (2, 0, t))
    return out


def vcmp(a, b):
    ta, tb = _tok(a), _tok(b)
    n = max(len(ta), len(tb))
    pad = (1, 0, "")
    ta += [pad] * (n - len(ta))
    tb += [pad] * (n - len(tb))
    return (ta > tb) - (ta < tb)


def criteria_applies(m, c):
    """Does one NVD cpeMatch entry cover our product + version?"""
    k = parse_cpe(m.get("criteria", ""))
    if not k or k["part"] != c["part"] or (k["vendor"], k["product"]) not in variants(c["vendor"], c["product"]):
        return False
    if k["version"] == "-":
        return False
    if k["version"] not in ("*", ""):
        if vcmp(k["version"], c["version"]) != 0:
            return False
        return k["update"] in ("*", "-", "") or k["update"] == c["update"]
    for key, ok in (("versionStartIncluding", lambda r: r >= 0), ("versionStartExcluding", lambda r: r > 0),
                    ("versionEndIncluding", lambda r: r <= 0), ("versionEndExcluding", lambda r: r < 0)):
        bound = m.get(key)
        if bound:
            own = c["version"] + (c["update"] if re.search(r"\dp\d", bound) else "")
            if not ok(vcmp(own, bound)):
                return False
    return True


def cve_applies(cve, c):
    """→ (applies, note)"""
    for conf in cve.get("configurations", []):
        nodes = [n for n in conf.get("nodes", []) if not n.get("negate")]
        for n in nodes:
            if any(m.get("vulnerable") and criteria_applies(m, c) for m in n.get("cpeMatch", [])):
                if conf.get("operator") == "AND" and len(nodes) > 1:
                    return True, "Only on specific platforms or configurations"
                if conf.get("vendorData"):
                    return True, "From the vendor's own notice, not yet reviewed by NVD"
                return True, ""
    return False, ""


def summarise(cve):
    score, sev = None, ""
    metrics = cve.get("metrics", {})
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        ms = sorted(metrics.get(k) or [], key=lambda m: m.get("type") != "Primary")
        if ms:
            d = ms[0].get("cvssData", {})
            score = d.get("baseScore")
            sev = d.get("baseSeverity") or ms[0].get("baseSeverity") or ""
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"cve_id": cve.get("id", ""), "cvss": score, "severity": sev.capitalize(), "description": desc[:600],
            "has_exploit": any("Exploit" in (r.get("tags") or []) for r in cve.get("references", []))}


class Correlator:
    def __init__(self, db, inventory, get_config, library):
        from .eol import Lifecycle          # eol.py uses parse_cpe from this module
        self.eol = Lifecycle(db)
        self.db, self.inv = db, inventory
        self.get_config = get_config
        self.lib = library
        self.last_error = ""

    # ── Finding CVEs ────────────────────────────────────────────
    def _local(self, c):
        """Every stored CVE that applies to this CPE."""
        hits = {}
        for cve, info in self.lib.cves_for(variants(c["vendor"], c["product"])):
            ok, note = cve_applies(cve, c)
            if ok:
                hits[info["cve_id"]] = {**info, "note": note}
        return list(hits.values())

    def _lookup(self, c):
        """The same from NVD itself. None = lookup failed, nothing cached."""
        names = [match_string({**c, "vendor": v, "product": p}) for v, p in variants(c["vendor"], c["product"])]
        cache_key = names[0] + ":" + (c["update"] or "*")
        row = self.db.one("SELECT * FROM cpe_cache WHERE cpe=?", (cache_key,))
        if row and datetime.fromisoformat(row["fetched_at"]) > datetime.now(timezone.utc) - CACHE_TTL:
            return json.loads(row["cves"])
        try:
            hits = {}
            for ms in names:        # NVD files some products under several names
                start = 0
                while True:
                    d = self.lib.nvd_request({"virtualMatchString": ms, "startIndex": start, "resultsPerPage": 2000})
                    items = d.get("vulnerabilities", [])
                    for it in items:
                        cve = it.get("cve", {})
                        if cve.get("vulnStatus") == "Rejected":
                            continue
                        ok, note = cve_applies(cve, c)
                        if ok:
                            hits[cve["id"]] = {**summarise(cve), "note": note}
                    start += len(items)
                    if not items or start >= d.get("totalResults", 0):
                        break
            out = list(hits.values())
        except Exception as e:
            self.last_error = f"NVD lookup failed: {type(e).__name__}"
            log.warning(f"[netpulse] NVD lookup {names[0]}: {e}")
            return json.loads(row["cves"]) if row else None
        self.last_error = ""
        with self.db.tx() as t:
            t.execute("INSERT INTO cpe_cache(cpe,fetched_at,cves) VALUES(?,?,?) ON CONFLICT(cpe) DO UPDATE "
                      "SET fetched_at=excluded.fetched_at, cves=excluded.cves", (cache_key, now_iso(), json.dumps(out)))
        return out

    def matches_for(self, cpes):
        """→ (matches, complete). complete=False when an NVD lookup failed, in
        which case existing findings must not be auto-closed."""
        found, complete = {}, True
        local = self.lib.ready
        online = not local and self.get_config()["nvd_lookup"]
        if local:
            self.last_error = ""
        for text in cpes.split():
            c = parse_cpe(text)
            if not usable(c):
                continue
            hits = self._local(c) if local else self._lookup(c) if online else None
            if hits is None:
                complete = False
            for h in hits or []:
                found.setdefault(h["cve_id"], h)
        kev = {k["cve_id"] for k in self.lib.kev()}
        for m in found.values():
            m["is_kev"] = m["cve_id"] in kev
        return list(found.values()), complete

    def correlate(self, device_id):
        for s in self.db.all("SELECT * FROM services WHERE device_id=? AND state='open'", (device_id,)):
            matches, complete = self.matches_for(s["cpe"])      # network I/O: outside the transaction
            with self.db.tx() as c:
                cur = c.execute("SELECT cpe FROM services WHERE id=?", (s["id"],)).fetchone()
                if not cur or cur["cpe"] != s["cpe"]:
                    continue
                if not complete:
                    ids = {m["cve_id"] for m in matches}
                    for o in c.execute("SELECT * FROM device_vulnerabilities WHERE service_id=? AND auto_closed=0", (s["id"],)).fetchall():
                        if o["cve_id"] not in ids:
                            matches.append({"cve_id": o["cve_id"], "cvss": o["cvss_score"], "severity": o["severity"],
                                            "description": o["description"], "is_kev": o["is_kev"],
                                            "has_exploit": o["has_exploit"], "note": o["note"]})
                self.inv.apply_cves(c, s, matches)
        return self.assess(device_id)

    def assess(self, device_id):
        """End-of-life and hidden-version findings, from local data only."""
        kev = self.lib.kev()
        with self.db.tx() as c:
            d = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
            if not d:
                return 0
            if self.eol._data:
                self.inv.apply_findings(c, device_id, None, ("End of life",), self.eol.os_findings(d["os_release"], d["os_cpe"], d["os_manual"]))
            for s in c.execute("SELECT * FROM services WHERE device_id=? AND state='open'", (device_id,)).fetchall():
                if self.eol._data:
                    self.inv.apply_findings(c, device_id, s["id"], ("End of life",), self.eol.service_findings(s))
                if kev:
                    self.inv.apply_findings(c, device_id, s["id"], ("Unverified",), unverified(s, kev))
            return self.inv.recompute_risk(c, device_id)

    def refresh_eol(self):
        first, self._assessed = not getattr(self, "_assessed", False), True
        if self.eol.refresh() or first:     # once per start, so improved rules apply to existing devices
            for d in self.db.all("SELECT id FROM devices WHERE last_scanned IS NOT NULL"):
                self.assess(d["id"])

    def refresh_all(self):
        """Periodic: pick up newly published CVEs for already-scanned hosts."""
        for d in self.db.all("SELECT id FROM devices WHERE last_scanned IS NOT NULL"):
            self.correlate(d["id"])

    def refresh_kev(self):
        """Re-flag stored findings after the KEV feed updates."""
        kev = {k["cve_id"] for k in self.lib.kev()}
        if not kev:
            return
        with self.db.tx() as c:
            hit = set()
            for v in c.execute("SELECT id,device_id,cve_id,is_kev FROM device_vulnerabilities").fetchall():
                flag = int(v["cve_id"] in kev)
                if flag != v["is_kev"]:
                    c.execute("UPDATE device_vulnerabilities SET is_kev=? WHERE id=?", (flag, v["id"]))
                    hit.add(v["device_id"])
                    if flag:
                        self.inv.event(c, v["device_id"], "New CVE", f"{v['cve_id']} was added to the CISA KEV catalog")
            for d in hit:
                self.inv.recompute_risk(c, d)
