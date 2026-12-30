"""Device inventory: identity resolution, configuration drift, risk scoring."""

import re
from datetime import datetime, timedelta, timezone

from .db import now_iso

IP_FRESH = timedelta(minutes=5)


def norm_mac(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(h) != 12 or h in ("000000000000", "FFFFFFFFFFFF") or int(h[:2], 16) & 1:
        return None     # invalid, empty, broadcast or multicast
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def is_random_mac(mac):
    return bool(mac) and bool(int(mac[:2], 16) & 2)


def guess_category(ports=(), hints=""):
    t = hints.lower()
    p = set(ports)
    def has(*w): return any(x in t for x in w)
    if has("_ipp", "_printer", "_pdl-datastream", "laserjet", "printer") or p & {9100, 515, 631}:
        return "Printer"
    if has("_googlecast", "_airplay", "_raop", "roku", "smart tv", "mediarenderer", "sonos"):
        return "Media / TV"
    if has("ipcam", "camera", "hikvision", "dahua", "webcam") or 554 in p:
        return "Camera"
    if has("internetgatewaydevice", "router", "openwrt", "routeros", "firewall", "wap", "switch"):
        return "Network"
    if has("synology", "qnap", "_adisk", " nas"):
        return "NAS"
    if has("_hap", "_hue", "esp32", "esp8266", "udhcp", "tuya", "smartthings", "embedded"):
        return "IoT"
    if has("windows server", "ubuntu", "debian", "centos") or len(p & {80, 443, 25, 53, 3306, 5432, 1433}) >= 2:
        return "Server"
    if has("android", "iphone", "ipad") or re.search(r"\bios\b", t):      # not "netbios"
        return "Mobile"
    if has("windows", "msft", "mac os", "macos", "_workstation") or p & {3389, 445}:
        return "Workstation"
    return ""


class Inventory:
    def __init__(self, db, vendor_lookup=lambda mac: ""):
        self.db = db
        self.vendor_lookup = vendor_lookup

    # ── Events ──────────────────────────────────────────────────
    def event(self, c, device_id, etype, text):
        c.execute("INSERT INTO device_events(device_id,event_type,description,timestamp) VALUES(?,?,?,?)",
                  (device_id, etype, text[:500], now_iso()))

    # ── Identity ────────────────────────────────────────────────
    def _merge(self, c, src, dst):
        """Fold an IP-only record into the record that owns the MAC."""
        c.execute("UPDATE OR IGNORE services SET device_id=? WHERE device_id=?", (dst, src))
        c.execute("UPDATE device_vulnerabilities SET device_id=? WHERE service_id IN "
                  "(SELECT id FROM services WHERE device_id=?)", (dst, dst))
        c.execute("UPDATE device_events SET device_id=? WHERE device_id=?", (dst, src))
        c.execute("UPDATE passive_log SET device_id=? WHERE device_id=?", (dst, src))
        c.execute("DELETE FROM devices WHERE id=?", (src,))

    def resolve(self, c, ip, mac, source, authoritative=False):
        """Find or create the device for an (ip, mac) sighting.
        Returns (device_id, is_new)."""
        now = now_iso()
        mac = norm_mac(mac)
        by_mac = c.execute("SELECT * FROM devices WHERE mac_address=?", (mac,)).fetchone() if mac else None
        by_ip = c.execute("SELECT * FROM devices WHERE current_ip=? ORDER BY last_seen DESC", (ip,)).fetchone() if ip else None

        if by_mac:
            if not ip or by_mac["current_ip"] == ip:
                return self._touch(c, by_mac, source, now, bool(ip)), False
            cutoff = (datetime.now(timezone.utc) - IP_FRESH).isoformat(timespec="seconds")
            if by_mac["current_ip"] and (by_mac["ip_last_seen"] or "") > cutoff and not authoritative:
                # One MAC answering for several live IPs (router, proxy ARP,
                # virtual IP): keep the extra address as its own record.
                mac = None
            else:
                if by_ip:
                    if by_ip["mac_address"] is None:
                        self._merge(c, by_ip["id"], by_mac["id"])
                    else:
                        c.execute("UPDATE devices SET current_ip=NULL, online=0 WHERE id=?", (by_ip["id"],))
                if by_mac["current_ip"]:
                    self.event(c, by_mac["id"], "IP Changed", f"Address changed from {by_mac['current_ip']} to {ip}")
                c.execute("UPDATE devices SET current_ip=? WHERE id=?", (ip, by_mac["id"]))
                return self._touch(c, by_mac, source, now, True), False
        elif mac and by_ip:
            if by_ip["mac_address"] is None:
                c.execute("UPDATE devices SET mac_address=? WHERE id=?", (mac, by_ip["id"]))
                if not by_ip["vendor"]:
                    c.execute("UPDATE devices SET vendor=? WHERE id=?", (self._vendor(mac), by_ip["id"]))
                return self._touch(c, by_ip, source, now, True), False
            # The address now belongs to different hardware
            c.execute("UPDATE devices SET current_ip=NULL, online=0 WHERE id=?", (by_ip["id"],))
            by_ip = None

        if by_ip and not mac:
            return self._touch(c, by_ip, source, now, True), False

        cur = c.execute(
            "INSERT INTO devices(mac_address,current_ip,vendor,first_seen,last_seen,ip_last_seen,discovery_source) "
            "VALUES(?,?,?,?,?,?,?)", (mac, ip, self._vendor(mac), now, now, now if ip else None, source))
        self.event(c, cur.lastrowid, "New Host", f"First seen at {ip or 'unknown address'}"
                   + (f" ({mac})" if mac else "") + f" via {source.lower()} discovery")
        return cur.lastrowid, True

    def _vendor(self, mac):
        if not mac:
            return ""
        if is_random_mac(mac):
            return "Private / randomized MAC"
        return self.vendor_lookup(mac) or ""

    def _touch(self, c, row, source, now, ip_seen):
        src = row["discovery_source"]
        src = source if not src else src if src in (source, "Both") else "Both"
        c.execute("UPDATE devices SET last_seen=?, online=1, discovery_source=?, "
                  "ip_last_seen=CASE WHEN ? THEN ? ELSE ip_last_seen END WHERE id=?",
                  (now, src, ip_seen, now, row["id"]))
        return row["id"]

    def set_info(self, c, device_id, hostname="", vendor="", os_guess="", os_accuracy=0, hints=""):
        d = c.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        up = {}
        if hostname and hostname != d["hostname"]:
            up["hostname"] = hostname[:200]
        if vendor and not d["vendor"]:
            up["vendor"] = vendor[:200]
        if os_guess and os_accuracy >= (d["os_accuracy"] or 0):
            up["os_guess"], up["os_accuracy"] = os_guess[:200], os_accuracy
        ports = [r[0] for r in c.execute("SELECT port FROM services WHERE device_id=? AND state='open'", (device_id,))]
        cat = guess_category(ports, " ".join([hints, up.get("os_guess", d["os_guess"]) or "",
                                              up.get("vendor", d["vendor"]) or ""]))
        if cat and (not d["category"] or hints):
            up["category"] = cat
        if up:
            c.execute(f"UPDATE devices SET {', '.join(k + '=?' for k in up)} WHERE id=?",
                      (*up.values(), device_id))

    # ── Scan results → drift ────────────────────────────────────
    def apply_services(self, c, device_id, host):
        """Diff a service scan against what we knew and write drift events."""
        now = now_iso()
        first = c.execute("SELECT last_scanned FROM devices WHERE id=?", (device_id,)).fetchone()[0] is None
        known = {(r["port"], r["protocol"]): dict(r) for r in
                 c.execute("SELECT * FROM services WHERE device_id=?", (device_id,))}
        seen = set()
        for s in host["services"]:
            if s["state"] != "open":
                continue
            key = (s["port"], s["protocol"])
            seen.add(key)
            old = known.get(key)
            where = f"{s['port']}/{s['protocol']}"
            label = " ".join(x for x in (s["product"], s["version"]) if x)
            if old is None:
                c.execute("INSERT INTO services(device_id,port,protocol,state,service_name,product,version,cpe,banner,last_verified) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?)", (device_id, *key, "open", s["name"], s["product"],
                                                          s["version"], s["cpe"], s["banner"], now))
                if not first:
                    self.event(c, device_id, "Port Opened", f"Port {where} opened ({label or s['name'] or 'unknown service'})")
                continue
            if old["state"] != "open":
                self.event(c, device_id, "Port Opened", f"Port {where} re-opened ({label or s['name'] or 'unknown service'})")
            if not s["product"] and s["name"] in ("", old["service_name"]) and old["product"]:
                # This probe got less detail than last time: not a change.
                s = {**s, "name": old["service_name"], "product": old["product"], "version": old["version"], "cpe": old["cpe"]}
            elif old["product"] and (old["product"], old["version"]) != (s["product"], s["version"]):
                was = f"{old['product']} {old['version']}".strip()
                self.event(c, device_id, "Service Changed", f"{where} changed from {was} to {label or s['name'] or 'unknown'}")
            c.execute("UPDATE services SET state='open',service_name=?,product=?,version=?,cpe=?,"
                      "banner=CASE WHEN ?<>'' THEN ? ELSE banner END,last_verified=? WHERE id=?",
                      (s["name"], s["product"], s["version"], s["cpe"], s["banner"], s["banner"], now, old["id"]))

        for s in host["services"]:      # UDP: only an explicit "closed" reply counts
            old = known.get((s["port"], s["protocol"]))
            if s["protocol"] == "udp" and s["state"] == "closed" and old and old["state"] == "open":
                c.execute("UPDATE services SET state='closed', last_verified=? WHERE id=?", (now, old["id"]))
                c.execute("UPDATE findings SET status='Mitigated', auto_closed=1 WHERE service_id=? AND status='Open'", (old["id"],))
                self.event(c, device_id, "Port Closed", f"Port {s['port']}/udp closed")

        # A port is only "closed" if this scan actually covered it.
        for key, old in known.items():
            if old["state"] == "open" and key not in seen and key[1] == "tcp" and key[0] in host["scanned_ports"]:
                c.execute("UPDATE services SET state='closed', last_verified=? WHERE id=?", (now, old["id"]))
                for t in ("device_vulnerabilities", "findings"):
                    c.execute(f"UPDATE {t} SET status='Mitigated', auto_closed=1 WHERE service_id=? AND status='Open'", (old["id"],))
                self.event(c, device_id, "Port Closed", f"Port {key[0]}/{key[1]} closed "
                           f"({old['product'] or old['service_name'] or 'unknown service'})")
        if first:
            self.event(c, device_id, "Baseline", f"First service scan: {len(seen)} open port(s) recorded")
        c.execute("UPDATE devices SET last_scanned=? WHERE id=?", (now, device_id))

    # ── CVEs + risk ─────────────────────────────────────────────
    def apply_cves(self, c, service, matches):
        """matches: complete list of CVEs that currently apply to the service."""
        have = {r["cve_id"]: dict(r) for r in
                c.execute("SELECT * FROM device_vulnerabilities WHERE service_id=?", (service["id"],))}
        new = []
        for m in matches:
            old = have.pop(m["cve_id"], None)
            vals = (m["cvss"], m["severity"], m["description"], int(m["is_kev"]), int(m["has_exploit"]), m["note"])
            if old is None:
                c.execute("INSERT INTO device_vulnerabilities(cvss_score,severity,description,is_kev,has_exploit,note,"
                          "device_id,service_id,cve_id,detected_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (*vals, service["device_id"], service["id"], m["cve_id"], now_iso()))
                new.append(m)
            else:
                c.execute("UPDATE device_vulnerabilities SET cvss_score=?,severity=?,description=?,is_kev=?,has_exploit=?,note=? "
                          "WHERE id=?", (*vals, old["id"]))
                if old["auto_closed"]:
                    c.execute("UPDATE device_vulnerabilities SET status='Open',auto_closed=0 WHERE id=?", (old["id"],))
        for old in have.values():   # no longer applies, e.g. the service was patched
            if old["status"] == "Open":
                c.execute("UPDATE device_vulnerabilities SET status='Mitigated',auto_closed=1 WHERE id=?", (old["id"],))
        if new:
            worst = max(new, key=lambda m: (m["is_kev"], m["cvss"] or 0))
            kev = sum(1 for m in new if m["is_kev"])
            self.event(c, service["device_id"], "New CVE",
                       f"{len(new)} CVE(s) matched on {service['port']}/{service['protocol']} "
                       f"{service['product']} {service['version']} — highest: {worst['cve_id']} "
                       f"(CVSS {worst['cvss'] if worst['cvss'] is not None else 'n/a'})"
                       + (f", {kev} in CISA KEV" if kev else ""))

    def apply_findings(self, c, device_id, service_id, kinds, findings):
        """Replace the findings of these kinds on one service (or the whole
        device when service_id is None), keeping analysts' decisions."""
        marks = ",".join("?" * len(kinds))
        have = {r["key"]: dict(r) for r in c.execute(
            f"SELECT * FROM findings WHERE device_id=? AND service_id IS ? AND kind IN ({marks})", (device_id, service_id, *kinds))}
        for f in {f["key"]: f for f in findings}.values():      # one entry per key
            old = have.pop(f["key"], None)
            vals = (f["kind"], f["title"], f["severity"], f["detail"], f["fix"], f["cve"])
            if old is None:
                c.execute("INSERT INTO findings(kind,title,severity,detail,fix,cve,device_id,service_id,key,detected_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?)", (*vals, device_id, service_id, f["key"], now_iso()))
                if f["kind"] != "Unverified":
                    p = c.execute("SELECT port,protocol FROM services WHERE id=?", (service_id,)).fetchone() if service_id else None
                    self.event(c, device_id, "New Finding", f["title"] + (f" on {p['port']}/{p['protocol']}" if p else ""))
            else:
                c.execute("UPDATE findings SET kind=?,title=?,severity=?,detail=?,fix=?,cve=? WHERE id=?", (*vals, old["id"]))
                if old["auto_closed"]:
                    c.execute("UPDATE findings SET status='Open',auto_closed=0 WHERE id=?", (old["id"],))
        for old in have.values():
            if old["status"] == "Open":
                c.execute("UPDATE findings SET status='Mitigated',auto_closed=1 WHERE id=?", (old["id"],))

    def recompute_risk(self, c, device_id):
        """0-100. The worst open problem sets the score. A CVE counts CVSS x 6,
        +25 if in CISA KEV, +10 if a public exploit is referenced. Other
        findings count by severity (below). Each further open problem adds 1,
        up to +5."""
        rows = c.execute(
            "SELECT v.cve_id, MAX(v.cvss_score) s, MAX(v.is_kev) k, MAX(v.has_exploit) x "
            "FROM device_vulnerabilities v JOIN services s ON s.id=v.service_id "
            "WHERE v.device_id=? AND v.status='Open' AND s.state='open' GROUP BY v.cve_id", (device_id,)).fetchall()
        tops = [{"Critical": 90, "High": 65, "Medium": 40, "Low": 15}.get(r["severity"], 15) for r in c.execute(
            "SELECT f.severity FROM findings f LEFT JOIN services s ON s.id=f.service_id "
            "WHERE f.device_id=? AND f.status='Open' AND (s.id IS NULL OR s.state='open')", (device_id,))]
        score = 0
        if rows or tops:
            # A KEV entry without a CVSS score is still actively exploited: treat as 8.0
            tops += [(r["s"] if r["s"] is not None else (8 if r["k"] else 5)) * 6
                      + (25 if r["k"] else 0) + (10 if r["x"] else 0) for r in rows]
            score = min(100, round(max(tops) + min(5, len(tops) - 1)))
        c.execute("UPDATE devices SET risk_score=? WHERE id=?", (score, device_id))
        return score
