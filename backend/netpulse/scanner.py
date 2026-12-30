"""Active scanning: job queue + nmap subprocess wrapper + XML parser."""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

from . import enrich, smbinfo
from .db import now_iso
from .scope import ScopeError, check_target, is_excluded

log = logging.getLogger("toob.netpulse")
BATCH = 16                      # hosts per service-scan process
# Services attackers look for that nmap's "top 1000 ports" leaves out:
# databases, container and admin interfaces, industrial and building control.
EXTRA_TCP = (102, 502, 623, 1883, 2375, 2376, 2379, 4786, 5601, 5672, 5984, 5985, 5986, 6379, 6443, 7547, 8006, 8728,
             8834, 9042, 9200, 9300, 10250, 11211, 15672, 27017, 44818, 47808, 50000, 61616)
UDP_PORTS = "53,67,69,111,123,137,161,500,623,1434,1900,5060,5353,5683,11211,47808"
# Hosts that ignore ping often still answer on one of these
PING_TCP = "-PS21,22,23,80,135,139,443,445,3389,5985,8080,9100"
BASIC_SCRIPTS = ["banner", "ssl-cert", "http-headers", "http-generator", "rdp-ntlm-info", "smb-os-discovery"]
CHECK_SCRIPTS = ["ssl-enum-ciphers", "smb-protocols", "smb2-security-mode", "ftp-anon", "redis-info", "mongodb-databases",
                 "memcached-info", "docker-version", "vnc-info", "rdp-enum-encryption", "smb-vuln-ms17-010", "ssl-heartbleed"]
_ports_cache = {}


def port_args(profile, nmap):
    """Top-N ports plus EXTRA_TCP (nmap cannot combine --top-ports with -p)."""
    if profile == "full":
        return ["-p-"]
    n = {"top100": "100", "top1000": "1000"}[profile]
    if (nmap, n) not in _ports_cache:
        try:
            out = subprocess.run([nmap, "-v", "-oG", "-", "--top-ports", n], capture_output=True, text=True, timeout=30, **_popen_flags()).stdout
            ports = _expand(re.search(r"TCP\(\d+;([\d,-]+)\)", out).group(1))
        except Exception:
            return ["--top-ports", n]
        _ports_cache[(nmap, n)] = ",".join(map(str, sorted(ports | set(EXTRA_TCP))))
    return ["-p", _ports_cache[(nmap, n)]]


def drop_phantoms(targets, found):
    """Some firewalls and proxies answer connection attempts for every address
    behind them. If nearly a whole range looks alive, trust only replies that
    must come from the device itself. → (hosts, number ignored)"""
    import ipaddress
    keep, ignored = [], 0
    for t in targets:
        net = ipaddress.ip_network(t)
        here = [h for h in found if ipaddress.ip_address(h["ip"]) in net]
        if len(here) > 50 and len(here) > 0.8 * net.num_addresses:
            real = [h for h in here if h["mac"] or h["reason"] in ("arp-response", "echo-reply", "localhost-response")]
            if len(real) <= 0.8 * net.num_addresses:
                ignored += len(here) - len(real)
                here = real
        keep += [h for h in here if h not in keep]
    return keep, ignored


class ScanCancelled(Exception):
    pass


class ScanError(Exception):
    full = ""       # complete nmap error output


# ── Environment ─────────────────────────────────────────────────
def find_nmap():
    env = os.environ.get("NMAP_PATH")
    if env and os.path.isfile(env):
        return env
    p = shutil.which("nmap")
    if p:
        return p
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base and os.path.isfile(os.path.join(base, "Nmap", "nmap.exe")):
            return os.path.join(base, "Nmap", "nmap.exe")
    for q in ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap"):
        if os.path.isfile(q):
            return q
    return None


def has_raw_privileges():
    """Can this process open raw sockets (needed for SYN / OS scans)?"""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/status") as f:
                cap = int(re.search(r"CapEff:\s*([0-9a-f]+)", f.read()).group(1), 16)
            return bool(cap >> 13 & 1)          # CAP_NET_RAW
        except Exception:
            pass
    return os.geteuid() == 0


def nmap_raw_ok():
    # nmap itself checks for root on Linux/macOS, not just the capability
    return has_raw_privileges() if sys.platform == "win32" else (
        has_raw_privileges() and os.geteuid() == 0) or bool(os.environ.get("NMAP_PRIVILEGED"))


def nmap_version(path):
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15, **_popen_flags()).stdout
        m = re.search(r"Nmap version (\S+)", out)
        return m.group(1) if m else "unknown"
    except Exception:
        return None


def _popen_flags():
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


# ── XML parsing ─────────────────────────────────────────────────
def _expand(spec):
    out = set()
    for part in (spec or "").split(","):
        if part:
            a, _, b = part.partition("-")
            out.update(range(int(a), int(b or a) + 1))
    return out


def parse_xml(data):
    """nmap -oX output → list of host dicts."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise ScanError(f"nmap returned incomplete output ({e})")
    fin = root.find("runstats/finished")
    if fin is not None and fin.get("exit") == "error":
        raise ScanError(fin.get("errormsg") or "nmap reported an error")
    scanned = set()
    for si in root.findall("scaninfo"):
        if si.get("protocol") == "tcp":
            scanned |= _expand(si.get("services"))
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        rec = {"ip": None, "mac": None, "vendor": "", "hostname": "", "up": st is not None and st.get("state") == "up",
               "reason": st.get("reason", "") if st is not None else "",
               "os": "", "os_accuracy": 0, "os_cpe": "", "os_release": "", "findings": [], "services": [], "scanned_ports": scanned,
               "timedout": h.get("timedout") == "true"}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                rec["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                rec["mac"], rec["vendor"] = a.get("addr"), a.get("vendor", "")
        hn = h.find("hostnames/hostname")
        if hn is not None:
            rec["hostname"] = hn.get("name", "")
        om = max(h.findall("os/osmatch"), key=lambda o: int(o.get("accuracy", 0)), default=None)
        if om is not None:
            rec["os"], rec["os_accuracy"] = om.get("name", ""), int(om.get("accuracy", 0))
            if rec["os_accuracy"] >= 95:    # every guess that is just as likely, not only the first
                same = [o for o in h.findall("os/osmatch") if int(o.get("accuracy", 0)) == rec["os_accuracy"]]
                rec["os_cpe"] = " ".join(sorted({c.text for o in same for c in o.findall("osclass/cpe") if c.text and " " not in c.text}))
        for s in h.findall("hostscript/script"):
            rec["findings"] += enrich.check(s)
            rec["os_release"] = rec["os_release"] or enrich.windows_build(s)
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            g = (lambda k: svc.get(k, "")) if svc is not None else (lambda k: "")
            banner, found = [], []
            texts = [g("product"), g("version"), g("extrainfo")]
            for s in p.findall("script"):
                found += enrich.check(s)
                rec["os_release"] = rec["os_release"] or enrich.windows_build(s)
                if s.get("id") in ("banner", "http-headers", "http-generator", "snmp-sysdescr"):
                    texts.append(s.get("output", ""))
                if s.get("id") == "http-headers":
                    m = re.findall(r"(?:Server|X-Powered-By|X-Jenkins): [^\r\n]{1,200}", s.get("output", ""))
                    banner += m
                elif s.get("id") in ("http-generator", "snmp-sysdescr"):
                    banner.append(re.sub(r"\s+", " ", s.get("output", "").strip())[:300])
            text = " ".join(texts)
            if g("product") == "OpenSSH":
                text += f" OpenSSH_{g('version')}"
            rec["os_release"] = rec["os_release"] or enrich.linux_release(text)
            cpe = " ".join(c.text for c in p.findall("service/cpe") if c.text and " " not in c.text)
            for s in p.findall("script"):
                if s.get("id") in ("banner", "ssl-cert"):
                    banner.append(re.sub(r"\s*\n\s*", " | ", s.get("output", "").strip()))
            if not banner and g("extrainfo"):
                banner.append(g("extrainfo"))
            rec["services"].append({
                "port": int(p.get("portid")), "protocol": p.get("protocol"),
                "state": state.get("state") if state is not None else "unknown",
                "name": ("ssl/" if g("tunnel") == "ssl" else "") + g("name"),
                "product": g("product"), "version": g("version"),
                "cpe": enrich.add_components(cpe, text),
                "findings": found + enrich.cleartext(g("name")),
                "banner": " | ".join(dict.fromkeys(banner))[:1000]})
            if not rec["os"] and g("ostype"):
                rec["os"], rec["os_accuracy"] = g("ostype"), 50
        if rec["ip"]:
            hosts.append(rec)
    return hosts


# ── Scanner ─────────────────────────────────────────────────────
class Scanner:
    """A single worker thread drains the queue, so scans never overlap."""

    def __init__(self, db, inventory, correlator, get_config):
        self.db, self.inv, self.cor, self.get_config = db, inventory, correlator, get_config
        self._wake = threading.Event()
        self._cancel = threading.Event()
        self._current = None
        self._lock = threading.Lock()
        self._thread = None

    def start(self):
        with self.db.tx() as c:     # anything left over from a crash or restart
            c.execute("UPDATE scan_jobs SET status='Failed', detail='Interrupted by server restart', completed_at=? "
                      "WHERE status IN ('Queued','Running')", (now_iso(),))
        self._thread = threading.Thread(target=self._loop, name="netpulse-scanner", daemon=True)
        self._thread.start()

    def enqueue(self, target, scan_type, by):
        """Validate + queue. Returns (job_id, created)."""
        cfg = self.get_config()
        targets = [check_target(t, cfg) for t in target.replace(",", " ").split()]
        if not targets:
            raise ScopeError("No target given")
        if scan_type not in ("discovery", "full", "host", "deep"):
            raise ScopeError("Unknown scan type")
        if not find_nmap():
            raise ScopeError("nmap is not installed on the TOOB server")
        target = " ".join(targets)
        with self.db.tx() as c:
            dup = c.execute("SELECT id FROM scan_jobs WHERE target_cidr=? AND scan_type=? AND status IN ('Queued','Running')",
                            (target, scan_type)).fetchone()
            if dup:
                return dup["id"], False
            jid = c.execute("INSERT INTO scan_jobs(triggered_by,target_cidr,scan_type,status,created_at) "
                            "VALUES(?,?,?,'Queued',?)", (by, target, scan_type, now_iso())).lastrowid
        self._wake.set()
        return jid, True

    def cancel(self, job_id):
        with self._lock:
            if self._current == job_id:
                self._cancel.set()
                return True
        with self.db.tx() as c:
            return c.execute("UPDATE scan_jobs SET status='Cancelled', completed_at=? WHERE id=? AND status='Queued'",
                             (now_iso(), job_id)).rowcount > 0

    def shutdown(self):
        self._cancel.set()

    def _loop(self):
        while True:
            job = self.db.one("SELECT * FROM scan_jobs WHERE status='Queued' ORDER BY id LIMIT 1")
            if not job:
                self._wake.wait(30)
                self._wake.clear()
                continue
            with self._lock:
                self._cancel.clear()
                self._current = job["id"]
            with self.db.tx() as c:
                ok = c.execute("UPDATE scan_jobs SET status='Running', started_at=? WHERE id=? AND status='Queued'",
                               (now_iso(), job["id"])).rowcount
            status, detail = "Completed", ""
            if ok:
                try:
                    detail = self._run(job)
                except ScanCancelled:
                    status, detail = "Cancelled", "Cancelled by an operator"
                except (ScanError, ScopeError) as e:
                    status, detail = "Failed", str(e)
                except Exception as e:
                    log.exception("[netpulse] scan job failed")
                    status, detail = "Failed", f"Unexpected error: {type(e).__name__}: {e}"
                with self.db.tx() as c:
                    c.execute("UPDATE scan_jobs SET status=?, detail=?, completed_at=? WHERE id=?",
                              (status, detail[:500], now_iso(), job["id"]))
                log.info(f"[netpulse] job {job['id']} {job['scan_type']} {job['target_cidr']}: {status} {detail}")
            with self._lock:
                self._current = None

    def _progress(self, job, text, hosts=None):
        with self.db.tx() as c:
            c.execute("UPDATE scan_jobs SET detail=?, hosts_found=COALESCE(?,hosts_found) WHERE id=?", (text, hosts, job["id"]))

    # ── nmap ────────────────────────────────────────────────────
    def _nmap(self, args, timeout):
        """Run nmap; args are always a list built here, never a shell string."""
        path = find_nmap()
        if not path:
            raise ScanError("nmap is not installed on the TOOB server")
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            proc = subprocess.Popen([path, *args, "-oX", "-"], stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL, **_popen_flags())
            end = time.monotonic() + timeout
            try:
                while proc.poll() is None:
                    if self._cancel.wait(0.5):
                        raise ScanCancelled()
                    if time.monotonic() > end:
                        raise ScanError(f"nmap did not finish within {timeout // 60} minutes")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            out.seek(0)
            err.seek(0)
            data, etext = out.read(), err.read().decode("utf-8", "replace").strip()
        if proc.returncode != 0:
            lines = [x for x in etext.splitlines() if x.strip() and "QUITTING" not in x]
            e = ScanError(lines[-1][:300] if lines else f"nmap exited with code {proc.returncode}")
            e.full = etext
            raise e
        return parse_xml(data)

    def _nmap_scripts(self, build, scripts, timeout):
        """Run build(scripts) and drop any script this nmap version lacks."""
        scripts = list(scripts)
        while True:
            try:
                return build(["--script", ",".join(scripts), "--script-args", "ftp-anon.maxlist=0"] if scripts else [], timeout)
            except ScanError as e:
                m = re.search(r"'([\w-]+)' did not match a category", e.full)
                if not m or m.group(1) not in scripts:
                    raise
                scripts.remove(m.group(1))

    def _nmap_priv(self, common, raw, unpriv, timeout):
        """Try the raw-socket variant, fall back to plain TCP connects."""
        self._raw = False
        if nmap_raw_ok() or sys.platform == "win32":
            try:
                r = self._nmap(common + raw, timeout)
                self._raw = True
                return r
            except ScanError as e:
                if not re.search(r"npcap|pcap|dnet|root|raw|permi|privileg|socket", str(e), re.I):
                    raise
                log.warning(f"[netpulse] raw scan unavailable ({e}); using TCP connect scan")
        return self._nmap(common + ["--unprivileged"] + unpriv, timeout)

    def _common(self, cfg):
        a = [f"-T{cfg['timing']}"]
        if cfg["max_rate"]:
            a += ["--max-rate", str(cfg["max_rate"])]
        if cfg["exclusions"]:
            a += ["--exclude", ",".join(cfg["exclusions"])]
        return a

    def _run(self, job):
        cfg = self.get_config()
        # Re-check at run time: the scope may have changed since it was queued.
        targets = [check_target(t, cfg) for t in job["target_cidr"].split()]
        common = self._common(cfg)
        if job["scan_type"] == "host" or (job["scan_type"] == "deep" and not any("/" in t for t in targets)):
            up, note = list(targets), ""
        else:
            self._progress(job, "Looking for live hosts")
            found = [h for h in self._nmap_priv(common + ["-sn", *targets], ["-PE", "-PP", PING_TCP, "-PA80,443", "-PU161"],
                                                [PING_TCP], 4 * 3600) if h["up"]]
            found, ignored = drop_phantoms(targets, found)
            note = f"; ignored {ignored} address(es) that only a firewall or proxy seems to answer for" if ignored else ""
            heard = self._store_sweep(targets, found)
            up = list(dict.fromkeys([h["ip"] for h in found] + heard))
            self._progress(job, f"{len(up)} live host(s)", len(up))
            if job["scan_type"] == "discovery":
                self._catch_up(targets, cfg)
                return f"{len(up)} live host(s)" + note

        up = [ip for ip in up if not is_excluded(ip, cfg)]
        deep = job["scan_type"] == "deep"
        full = deep or cfg["port_profile"] == "full"
        base = common + ["-Pn", "-sV", *(["--version-all"] if deep else []), *port_args("full" if full else cfg["port_profile"], find_nmap()),
                         "--host-timeout", "120m" if full else "20m"]
        scripts = BASIC_SCRIPTS + (CHECK_SCRIPTS if cfg["weakness_checks"] else [])
        raw = ["-sS"] + (["-O", "--osscan-limit"] if cfg["os_detection"] else [])
        done, ids, errors = 0, [], []
        for i in range(0, len(up), BATCH):
            batch = up[i:i + BATCH]
            self._progress(job, f"Fingerprinting services: {done}/{len(up)} host(s) done", len(up))
            try:
                hosts = self._nmap_scripts(lambda s, t: self._nmap_priv(base + s + batch, raw, ["-sT"], t),
                                           scripts, (130 if full else 25) * 60 * len(batch))
                got_raw = self._raw
            except ScanError as e:
                errors.append(str(e))
                continue
            udp = self._udp(job, common, batch, cfg, done, len(up)) if cfg["udp_scan"] and got_raw else None
            for h in hosts:
                u = (udp or {}).get(h["ip"])
                if u:
                    h["services"] += u["services"]
                    h["os_release"] = h["os_release"] or u["os_release"]
                    h["mac"] = h["mac"] or u["mac"]
                if any(s["port"] == 445 and s["state"] == "open" for s in h["services"]):
                    w = smbinfo.query(h["ip"])
                    if w:
                        h["os_release"] = f"windows {w['build']}" if w["build"] else h["os_release"]
                        h["hostname"] = h["hostname"] or w["name"]
                exact = self.cor.eol.os_name(h["os_release"])
                if exact:
                    h["os"], h["os_accuracy"] = exact, 100
                # -Pn marks everything "up"; a single-host scan of an address
                # nobody has ever seen must not invent a device.
                real = any(s["state"] == "open" for s in h["services"]) or h["mac"]
                if not h["up"] or not (real or self.db.one("SELECT 1 x FROM devices WHERE current_ip=?", (h["ip"],))):
                    continue
                with self.db.tx() as c:
                    did, _ = self.inv.resolve(c, h["ip"], h["mac"], "Active")
                    if not h["timedout"]:
                        self.inv.apply_services(c, did, h)
                        if cfg["weakness_checks"]:
                            self._store_findings(c, did, h, bool(u))
                        if h["os_release"] or h["os_cpe"]:
                            c.execute("UPDATE devices SET os_release=CASE WHEN ?<>'' THEN ? ELSE os_release END, os_cpe=? WHERE id=?",
                                      (h["os_release"], h["os_release"], h["os_cpe"], did))
                    else:
                        self.inv.event(c, did, "Scan Incomplete", "The device answered too slowly, so its services were not updated")
                    c.execute("UPDATE devices SET coverage=? WHERE id=?", (json.dumps({
                        "at": now_iso(), "tcp": len(h["scanned_ports"]), "udp": u is not None, "raw": got_raw, "deep": deep,
                        "checks": cfg["weakness_checks"], "timed_out": h["timedout"]}), did))
                    self.inv.set_info(c, did, h["hostname"], h["vendor"], h["os"], h["os_accuracy"],
                                      hints=" ".join(s["product"] for s in h["services"]))
                ids.append(did)
            done += len(batch)
        for n, did in enumerate(ids):
            if self._cancel.is_set():
                raise ScanCancelled()
            self._progress(job, f"Matching CVEs: {n}/{len(ids)} device(s)")
            try:
                self.cor.correlate(did)
            except Exception as e:      # one odd device must not stop the rest
                log.exception(f"[netpulse] CVE matching failed for device {did}")
                errors.append(f"CVE matching failed for one device ({type(e).__name__})")
        if errors and not ids:
            raise ScanError(errors[0])
        msg = f"{len(ids)} host(s) fingerprinted" + (note if job["scan_type"] in ("full", "deep") else "")
        if errors:
            msg += f"; {len(errors)} problem(s): {errors[0]}"
        if self.cor.last_error:
            msg += f" ({self.cor.last_error}; CVE results may be incomplete)"
        return msg

    def _udp(self, job, common, batch, cfg, done, total):
        """Common UDP services. Kept separate so that a slow or failed UDP scan
        never costs us the TCP results. → {ip: host} or None"""
        self._progress(job, f"Checking UDP services: {done}/{total} host(s) done")
        base = common + ["-Pn", "-sU", "-sV", "--version-intensity", "3", "-p", UDP_PORTS, "--host-timeout", "6m", *batch]
        try:
            hosts = self._nmap_scripts(lambda s, t: self._nmap(base + s, t), ["snmp-sysdescr"] if cfg["weakness_checks"] else [], 8 * 60 * len(batch))
        except ScanError as e:
            log.warning(f"[netpulse] UDP scan failed: {e}")
            return None
        for h in hosts:
            h["services"] = [s for s in h["services"] if s["state"] in ("open", "closed")]
        return {h["ip"]: h for h in hosts if not h["timedout"]}

    def _store_findings(self, c, did, h, udp_done):
        kinds = ("Weakness", "Confirmed")
        self.inv.apply_findings(c, did, None, kinds, h["findings"])
        ids = {(r["port"], r["protocol"]): r["id"] for r in
               c.execute("SELECT id,port,protocol FROM services WHERE device_id=? AND state='open'", (did,))}
        for s in h["services"]:
            sid = ids.get((s["port"], s["protocol"]))
            if sid and s["state"] == "open":
                self.inv.apply_findings(c, did, sid, kinds, s["findings"])

    def _catch_up(self, targets, cfg):
        """Laptops and phones are often asleep during the full scan. When one
        shows up in a scheduled host check and is overdue, scan it now."""
        if not cfg["schedule_enabled"]:
            return
        import ipaddress
        from datetime import datetime, timedelta, timezone
        nets = [ipaddress.ip_network(t) for t in targets]
        old = (datetime.now(timezone.utc) - timedelta(hours=cfg["service_hours"] * 1.5)).isoformat(timespec="seconds")
        rows = self.db.all("SELECT current_ip ip FROM devices WHERE online=1 AND current_ip IS NOT NULL "
                           "AND (last_scanned IS NULL OR last_scanned<?) ORDER BY last_scanned LIMIT 200", (old,))
        due = [r["ip"] for r in rows if not is_excluded(r["ip"], cfg) and any(ipaddress.ip_address(r["ip"]) in n for n in nets)][:32]
        busy = self.db.one("SELECT 1 x FROM scan_jobs WHERE status='Queued' AND scan_type IN ('full','deep','host')")
        if due and not busy:
            self.enqueue(" ".join(due), "host", "System (catch-up)")

    def _store_sweep(self, targets, found):
        """→ IPs in range that ignored the sweep but were heard passively just now."""
        from datetime import datetime, timedelta, timezone
        recent = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec="seconds")
        heard = []
        import ipaddress
        nets = [ipaddress.ip_network(t) for t in targets]
        cfg = self.get_config()
        ids = set()
        with self.db.tx() as c:
            for h in found:
                did, _ = self.inv.resolve(c, h["ip"], h["mac"], "Active")
                self.inv.set_info(c, did, h["hostname"], h["vendor"])
                ids.add(did)
            for d in c.execute("SELECT id,current_ip,ip_last_seen FROM devices WHERE online=1 AND current_ip IS NOT NULL").fetchall():
                if d["id"] not in ids and any(ipaddress.ip_address(d["current_ip"]) in n for n in nets) \
                        and not is_excluded(d["current_ip"], cfg):
                    if (d["ip_last_seen"] or "") > recent:
                        heard.append(d["current_ip"])
                    else:
                        c.execute("UPDATE devices SET online=0 WHERE id=?", (d["id"],))
        return heard
