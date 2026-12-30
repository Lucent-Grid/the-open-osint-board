"""NetPulse + workspace HTTP API. Authentication and the Operator/Analyst
split are enforced centrally in server.py (see OPERATOR_ONLY there)."""

import json
import logging
import threading
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, jsonify, request

from . import passive, report, scanner
from .cve import parse_cpe, usable
from .cve import Correlator
from .db import CentralDB, now_iso
from .inventory import Inventory
from .scope import DEFAULTS, ScopeError, load_config, save_config
from .workspace import Workspace, WorkspaceError

log = logging.getLogger("toob.netpulse")
bp = Blueprint("netpulse", __name__)
STATUSES = ("Open", "Mitigated", "False Positive")


class NetPulse:
    def __init__(self, data_dir, library, current_user):
        self.db = CentralDB(data_dir / "toob_central.db")
        self.user = current_user
        self.config = lambda: load_config(self.db)
        self.inv = Inventory(self.db, passive.oui_vendor)
        self.cor = Correlator(self.db, self.inv, self.config, library)
        self.scanner = scanner.Scanner(self.db, self.inv, self.cor, self.config)
        self.listener = passive.PassiveListener(self.db, self.inv, self.scanner, self.config)
        self.ws = Workspace(self.db)
        self.sched = None
        self._health = None

    # ── Background work ─────────────────────────────────────────
    def start(self, sched):
        self.sched = sched
        self.scanner.start()
        with self.db.tx() as c:     # 3.1.0 took "netbios" for "ios"
            c.execute("UPDATE devices SET category='Workstation' WHERE category='Mobile' AND os_guess LIKE '%Windows%'")
        now = datetime.now()
        sched.add_job(self.cor.refresh_kev, "interval", minutes=30, id="np_kev", next_run_time=now + timedelta(minutes=3))
        sched.add_job(self.cor.refresh_all, "interval", hours=24, id="np_cves", max_instances=1)
        sched.add_job(self.cor.refresh_eol, "interval", hours=6, id="np_eol", next_run_time=now + timedelta(seconds=15))
        self.reschedule()
        threading.Thread(target=self.listener.apply_config, daemon=True).start()

    def reschedule(self):
        """(Re)create the scan schedule after start-up or a settings change."""
        if not self.sched:
            return
        for j in ("np_sweep", "np_full", "np_deep"):
            if self.sched.get_job(j):
                self.sched.remove_job(j)
        cfg = self.config()
        if cfg["schedule_enabled"] and cfg["target_cidrs"]:
            now = datetime.now()
            last = self.db.one("SELECT completed_at t FROM scan_jobs WHERE scan_type='full' AND status='Completed' ORDER BY id DESC LIMIT 1")
            due = now + timedelta(seconds=20)
            if last:    # keep the cadence across restarts instead of rescanning on every launch
                due = max(due, datetime.fromisoformat(last["t"]).astimezone().replace(tzinfo=None) + timedelta(hours=cfg["service_hours"]))
            self.sched.add_job(self._scheduled, "interval", minutes=cfg["sweep_minutes"], id="np_sweep", args=["discovery"],
                               next_run_time=now + timedelta(seconds=10))
            self.sched.add_job(self._scheduled, "interval", hours=cfg["service_hours"], id="np_full", args=["full"], next_run_time=due)
            if cfg["deep_days"]:
                last = self.db.one("SELECT completed_at t FROM scan_jobs WHERE scan_type='deep' AND status='Completed' ORDER BY id DESC LIMIT 1")
                due = now + timedelta(minutes=30)
                if last:
                    due = max(due, datetime.fromisoformat(last["t"]).astimezone().replace(tzinfo=None) + timedelta(days=cfg["deep_days"]))
                self.sched.add_job(self._scheduled, "interval", days=cfg["deep_days"], id="np_deep", args=["deep"], next_run_time=due)

    def _scheduled(self, kind):
        try:
            self.scanner.enqueue(" ".join(self.config()["target_cidrs"]), kind, "System (schedule)")
        except ValueError as e:
            log.warning(f"[netpulse] scheduled {kind} scan skipped: {e}")

    def health(self):
        nm = scanner.find_nmap()
        if self._health is None or self._health[0] != nm:
            self._health = (nm, scanner.nmap_version(nm) if nm else None)
        raw = scanner.has_raw_privileges()
        pc_ok, pc_text = passive.pcap_status()
        sc = passive._scapy() is not None
        return [
            {"name": "Nmap", "ok": bool(nm), "detail": f"version {self._health[1]}" if nm else "Not found. Install it from https://nmap.org/download, then restart TOOB"},
            {"name": "Packet capture driver", "ok": pc_ok, "detail": pc_text},
            {"name": "Capture library (scapy)", "ok": sc, "detail": "Loaded" if sc else f"Not available: {passive._scapy_error}"},
            {"name": "End-of-life data", "ok": bool(self.cor.eol._data) and not self.cor.eol.error,
             "detail": self.cor.eol.error or (f"Updated {self.cor.eol.updated[:10]}, {len(self.cor.eol._data)} products" if self.cor.eol._data else "Downloading for the first time")},
            {"name": "Elevated privileges", "ok": raw, "detail": "Raw sockets available" if raw else
             "TOOB is not running as administrator/root. Scans still work but are slower and without OS detection, and passive capture may not start"},
        ]

    def gaps(self, d, services):
        """What this device's results can NOT tell you, and what to do about it."""
        cfg, out = self.config(), []
        add = lambda text, fix: out.append({"text": text, "fix": fix})
        cov = json.loads(d["coverage"]) if d["coverage"] else None
        if not d["last_scanned"]:
            add("No service scan has completed for this device.", "Run a scan.")
            return out
        if not cov:
            add("The last scan ran before TOOB 3.1 and skipped the newer checks.", "Scan again.")
        else:
            if cov["timed_out"]:
                add("The last scan ran out of time, so older results are shown.", "Scan again at a quiet time or raise the packet limit.")
            if cov["tcp"] < 65535:
                add(f"Only {cov['tcp']:,} of 65,535 TCP ports were checked. Software on unusual ports is missed.", "Run a deep scan now and then.")
            if not cov["udp"]:
                add("UDP services such as SNMP were not checked.", "Run TOOB as administrator/root." if not cov["raw"] else "Turn on UDP scanning in Configuration." if not cfg["udp_scan"] else "The UDP scan did not finish; scan again.")
            if not cov["checks"]:
                add("Configuration weaknesses were not checked.", "Turn on weakness checks in Configuration.")
        last = datetime.fromisoformat(d["last_scanned"])
        if last < datetime.now(timezone.utc) - timedelta(days=14):
            add(f"The last scan is {(datetime.now(timezone.utc) - last).days} days old.", "Scan again or turn on the schedule.")
        blind = [s for s in services if s["state"] == "open" and not any(usable(parse_cpe(c)) for c in s["cpe"].split())]
        if blind:
            add(f"{len(blind)} service(s) hide their version, so known CVEs cannot be matched: "
                + ", ".join(f"{s['port']}/{s['protocol']}" for s in blind[:10]) + ("…" if len(blind) > 10 else "") + ".",
                "Check these on the device itself." if cov and cov["deep"] else "Try a deep scan, which asks harder, or check on the device itself.")
        if not d["os_manual"] and not self.cor.eol.for_os(d["os_release"]) and ("windows" in (d["os_guess"] or "").lower() or not d["os_guess"]):
            add("The exact operating system version is unknown, so its support status is an estimate at best.", "An operator can set it with Set OS.")
        if not self.cor.lib.ready:
            add("The CVE library is still filling, so some CVEs may be missing.", "Nothing to do: devices are checked again when it is complete.")
        if self.cor.last_error:
            add(self.cor.last_error + ". Some CVEs may be missing.", "TOOB retries every day; you can also scan again.")
        if not self.cor.eol._data:
            add("End-of-life data has not been downloaded yet.", "Check that this server can reach endoflife.date.")
        add("A network scan cannot see missing operating system patches, or programs that do not listen on the network (browsers, Office, PDF readers).",
            "Check updates on the device, or use a tool that logs in to it.")
        return out

    # ── Queries ─────────────────────────────────────────────────
    def profile(self, did):
        d = self.db.one("SELECT * FROM devices WHERE id=?", (did,))
        if not d:
            return None
        services = self.db.all("SELECT * FROM services WHERE device_id=? ORDER BY state='open' DESC, port", (did,))
        for s in services:
            s["lifecycle"] = self.cor.eol.for_service(s["cpe"])
        return {"device": d,
                "services": services,
                "os_lifecycle": [x for x in [self.cor.eol.manual(d["os_manual"])] if x] or self.cor.eol.for_os(d["os_release"]),
                "gaps": self.gaps(d, services),
                "findings": self.db.all(
                    "SELECT f.*, s.port, s.protocol FROM findings f LEFT JOIN services s ON s.id=f.service_id WHERE f.device_id=? "
                    "ORDER BY f.status='Open' DESC, CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, f.id", (did,)),
                "vulnerabilities": self.db.all(
                    "SELECT v.*, s.port, s.protocol, s.product, s.version, s.state service_state FROM device_vulnerabilities v "
                    "JOIN services s ON s.id=v.service_id WHERE v.device_id=? "
                    "ORDER BY v.status='Open' DESC, v.is_kev DESC, v.cvss_score DESC, v.cve_id DESC", (did,)),
                "events": self.db.all("SELECT * FROM device_events WHERE device_id=? ORDER BY id DESC LIMIT 200", (did,))}


np = None       # set by init()


def init(app, **kw):
    global np
    np = NetPulse(**kw)
    app.register_blueprint(bp)
    return np


@bp.errorhandler(ScopeError)
@bp.errorhandler(WorkspaceError)
def _bad(e):
    return jsonify({"error": str(e)}), 400


def _body():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


# ── Devices ─────────────────────────────────────────────────────
@bp.route("/api/network/devices")
def devices():
    rows = np.db.all("""
      SELECT d.*, (SELECT COUNT(*) FROM services s WHERE s.device_id=d.id AND s.state='open') open_ports,
        (SELECT COUNT(DISTINCT v.cve_id) FROM device_vulnerabilities v JOIN services s ON s.id=v.service_id
           WHERE v.device_id=d.id AND v.status='Open' AND s.state='open') open_cves,
        (SELECT COUNT(DISTINCT v.cve_id) FROM device_vulnerabilities v JOIN services s ON s.id=v.service_id
           WHERE v.device_id=d.id AND v.status='Open' AND v.is_kev=1 AND s.state='open') kev_cves,
        (SELECT COUNT(*) FROM findings f LEFT JOIN services s ON s.id=f.service_id WHERE f.device_id=d.id AND f.status='Open'
           AND f.kind IN ('Weakness','Confirmed') AND (s.id IS NULL OR s.state='open')) weaknesses,
        (SELECT COUNT(*) FROM findings f LEFT JOIN services s ON s.id=f.service_id WHERE f.device_id=d.id AND f.status='Open'
           AND f.kind='End of life' AND f.title LIKE '%is end-of-life%' AND (s.id IS NULL OR s.state='open')) eol
      FROM devices d ORDER BY d.risk_score DESC, d.last_seen DESC""")
    return jsonify({"count": len(rows), "data": rows, "summary": {
        "total": len(rows), "online": sum(r["online"] for r in rows), "new": sum(1 for r in rows if not r["acknowledged"]),
        "at_risk": sum(1 for r in rows if r["risk_score"] >= 60), "kev": sum(1 for r in rows if r["kev_cves"]),
        "eol": sum(1 for r in rows if r["eol"])}})


@bp.route("/api/network/devices/<int:did>")
def device(did):
    p = np.profile(did)
    return jsonify(p) if p else (jsonify({"error": "Device not found"}), 404)


@bp.route("/api/network/devices/<int:did>", methods=["PATCH"])
def device_update(did):
    if "os_manual" in _body():
        choice = str(_body()["os_manual"] or "")
        x = np.cor.eol.manual(choice)
        if choice and not x:
            return jsonify({"error": "Unknown operating system release"}), 400
        with np.db.tx() as c:
            if not c.execute("UPDATE devices SET os_manual=? WHERE id=?", (choice, did)).rowcount:
                return jsonify({"error": "Device not found"}), 404
            np.inv.event(c, did, "OS Set", (f"Operating system set to {x['product']} {x['release']}" if x else "Operating system back to automatic") + f" by {np.user()}")
        return jsonify({"os_manual": choice, "risk_score": np.cor.assess(did)})
    ack = _body().get("acknowledged")
    if not isinstance(ack, bool):
        return jsonify({"error": "acknowledged must be true or false"}), 400
    with np.db.tx() as c:
        if not c.execute("UPDATE devices SET acknowledged=? WHERE id=?", (int(ack), did)).rowcount:
            return jsonify({"error": "Device not found"}), 404
        np.inv.event(c, did, "Reviewed" if ack else "Flagged",
                     f"{'Marked as known' if ack else 'Marked as unreviewed'} by {np.user()}")
    return jsonify({"acknowledged": ack})


@bp.route("/api/network/os-options")
def os_options():
    return jsonify({"data": np.cor.eol.options()})


@bp.route("/api/network/devices/<int:did>", methods=["DELETE"])
def device_delete(did):
    with np.db.tx() as c:
        if not c.execute("DELETE FROM devices WHERE id=?", (did,)).rowcount:
            return jsonify({"error": "Device not found"}), 404
    return jsonify({"message": "Device removed from inventory"})


@bp.route("/api/network/devices/<int:did>/vulns/<cve>", methods=["PATCH"])
def vuln_triage(did, cve):
    status = _body().get("status")
    if status not in STATUSES:
        return jsonify({"error": f"status must be one of: {', '.join(STATUSES)}"}), 400
    with np.db.tx() as c:
        n = c.execute("UPDATE device_vulnerabilities SET status=?, auto_closed=0, updated_by=? WHERE device_id=? AND cve_id=?",
                      (status, np.user(), did, cve.upper())).rowcount
        if not n:
            return jsonify({"error": "That CVE is not recorded on this device"}), 404
        np.inv.event(c, did, "Triage", f"{cve.upper()} set to {status} by {np.user()}")
        score = np.inv.recompute_risk(c, did)
    return jsonify({"status": status, "risk_score": score})


@bp.route("/api/network/findings/<int:fid>", methods=["PATCH"])
def finding_triage(fid):
    status = _body().get("status")
    if status not in STATUSES:
        return jsonify({"error": f"status must be one of: {', '.join(STATUSES)}"}), 400
    with np.db.tx() as c:
        f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if not f:
            return jsonify({"error": "Finding not found"}), 404
        c.execute("UPDATE findings SET status=?, auto_closed=0, updated_by=? WHERE id=?", (status, np.user(), fid))
        np.inv.event(c, f["device_id"], "Triage", f"\"{f['title']}\" set to {status} by {np.user()}")
        score = np.inv.recompute_risk(c, f["device_id"])
    return jsonify({"status": status, "risk_score": score})


@bp.route("/api/network/devices/<int:did>/export")
def device_export(did):
    p = np.profile(did)
    if not p:
        return jsonify({"error": "Device not found"}), 404
    fmt = request.args.get("format", "json")
    if fmt == "md":
        body, mime, ext = report.markdown(p), "text/markdown", "md"
    elif fmt == "stix":
        body, mime, ext = json.dumps(report.stix(p), indent=2), "application/json", "stix.json"
    elif fmt == "json":
        body, mime, ext = json.dumps(p, indent=2), "application/json", "json"
    else:
        return jsonify({"error": "format must be json, md or stix"}), 400
    name = "".join(ch if ch.isascii() and (ch.isalnum() or ch in ".-") else "_" for ch in report.title(p["device"]))[:60]
    return Response(body, mimetype=mime, headers={"Content-Disposition": f'attachment; filename="toob-device-{name}.{ext}"'})


@bp.route("/api/network/devices/<int:did>/escalate", methods=["POST"])
def device_escalate(did):
    p = np.profile(did)
    if not p:
        return jsonify({"error": "Device not found"}), 404
    case = report.case_from(p, np.user())
    with np.db.tx() as c:
        np.ws.put(c, "cases", case, np.user())
        np.inv.event(c, did, "Escalated", f"Case opened by {np.user()}: {case['title']}")
    return jsonify({"case_id": case["id"], "title": case["title"]}), 201


# ── Scans ───────────────────────────────────────────────────────
@bp.route("/api/network/scans/trigger", methods=["POST"])
def scan_trigger():
    b = _body()
    target = b.get("target") or " ".join(np.config()["target_cidrs"])
    if not isinstance(target, str) or len(target) > 4000:
        return jsonify({"error": "target must be an IP address or CIDR range"}), 400
    if not target.strip():
        return jsonify({"error": "Enter a target, or add target ranges in Configuration"}), 400
    kind = b.get("scan_type") or ("host" if "/" not in target and " " not in target.strip() else "full")
    if kind == "host" and "/" in target:
        kind = "full"
    jid, created = np.scanner.enqueue(target, kind, np.user())
    return jsonify({"job_id": jid, "queued": created,
                    "message": "Scan queued" if created else "The same scan is already queued or running"}), 202


@bp.route("/api/network/scans/<int:jid>/cancel", methods=["POST"])
def scan_cancel(jid):
    if np.scanner.cancel(jid):
        return jsonify({"message": "Cancelling scan"})
    return jsonify({"error": "That scan is not queued or running"}), 409


@bp.route("/api/network/scans/status")
def scan_status():
    cfg = np.config()
    nxt = {}
    for j, k in (("np_sweep", "sweep"), ("np_full", "full"), ("np_deep", "deep")):
        job = np.sched.get_job(j) if np.sched else None
        nxt[k] = job.next_run_time.isoformat() if job and job.next_run_time else None
    return jsonify({"jobs": np.db.all("SELECT * FROM scan_jobs ORDER BY id DESC LIMIT 50"),
                    "active": np.db.one("SELECT COUNT(*) n FROM scan_jobs WHERE status IN ('Queued','Running')")["n"],
                    "schedule_enabled": cfg["schedule_enabled"], "next": nxt, "listener": np.listener.status(),
                    "nvd_error": np.cor.last_error})


@bp.route("/api/network/passive")
def passive_log():
    limit = min(max(request.args.get("limit", 200, type=int), 1), 1000)
    return jsonify({"data": np.db.all("SELECT * FROM passive_log ORDER BY id DESC LIMIT ?", (limit,)),
                    "listener": np.listener.status()})


# ── Configuration (Operator) ────────────────────────────────────
@bp.route("/api/network/config", methods=["GET", "POST"])
def config():
    if request.method == "POST":
        save_config(np.db, request.get_json(silent=True))
        np.reschedule()
        np.listener.apply_config()
        log.info(f"[netpulse] configuration updated by {np.user()}")
    return jsonify({"config": np.config(), "defaults": DEFAULTS, "health": np.health(),
                    "interfaces": passive.list_interfaces(), "listener": np.listener.status()})


# ── Shared workspace ────────────────────────────────────────────
@bp.route("/api/workspace")
def ws_get():
    return jsonify(np.ws.snapshot(request.args.get("since", 0, type=int)))


@bp.route("/api/workspace/sync", methods=["POST"])
def ws_sync():
    return jsonify({"results": np.ws.sync(_body().get("changes"), np.user())})


@bp.route("/api/workspace/samples", methods=["GET", "DELETE"])
def ws_samples():
    """The invented records TOOB ships with, as long as nobody edited them."""
    n = np.db.one("SELECT COUNT(*) n FROM workspace_items WHERE seed=1 AND deleted=0")["n"]
    if request.method == "GET":
        return jsonify({"count": n})
    with np.db.tx() as c:
        c.execute("UPDATE workspace_items SET deleted=1, data='{}', seed=0, version=version+1, rev=?, updated_by=?, updated_at=? WHERE seed=1 AND deleted=0", (np.ws._rev(c), np.user(), now_iso()))
    return jsonify({"removed": n})


@bp.route("/api/workspace/import", methods=["POST"])
def ws_import():
    return jsonify({"imported": np.ws.import_items(_body().get("items"), np.user())})
