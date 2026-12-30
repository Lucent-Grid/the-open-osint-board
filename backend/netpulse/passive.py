"""Passive discovery: listens on one interface, sends nothing.

The parsers below work on raw payload bytes (all of it untrusted) and are
independent of scapy, which is only used for capture and L2-L4 decoding."""

import hashlib
import logging
import os
import queue
import re
import struct
import sys
import threading
import time
from collections import OrderedDict

from .db import now_iso
from .inventory import norm_mac
from .scope import in_targets, is_excluded, is_private_ip

log = logging.getLogger("toob.netpulse")
BPF = ("arp or (udp and (port 67 or port 68 or port 5353 or port 1900 or port 137)) "
       "or (tcp and (port 80 or port 8080 or port 443 or port 8443))")
LOG_KEEP = 20000


def _txt(b, n=200):
    s = b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)
    return re.sub(r"[^\x20-\x7e\u00a0-\uffff]", "", s).strip()[:n]


# ── Payload parsers ─────────────────────────────────────────────
def parse_dhcp(b):
    if len(b) < 241 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    opts, i = {}, 240
    while i + 1 < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        ln = b[i + 1]
        opts[b[i]] = b[i + 2:i + 2 + ln]
        i += 2 + ln
    ip4 = lambda x: ".".join(map(str, x)) if len(x) == 4 else ""
    mtype = opts.get(53, b"\0")[:1]
    return {"mac": b[28:34].hex(), "type": mtype[0] if mtype else 0,
            "ip": ip4(b[16:20]) if mtype == b"\x05" else "",
            "hostname": _txt(opts.get(12, b""), 100), "vendor_class": _txt(opts.get(60, b""), 100)}


def _dns_name(b, i):
    labels, end, hops = [], None, 0
    while i < len(b):
        n = b[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = i + 2
            if i + 1 >= len(b) or hops > 20:
                raise ValueError("bad pointer")
            i, hops = (n & 0x3F) << 8 | b[i + 1], hops + 1
            continue
        labels.append(b[i + 1:i + 1 + n])
        i += 1 + n
    return ".".join(_txt(x, 63) for x in labels), end if end is not None else i


def parse_mdns(b):
    """→ {'services': [...], 'hosts': {ip: name}} from an mDNS response."""
    if len(b) < 12:
        return None
    _, flags, qd, an, ns, ar = struct.unpack("!6H", b[:12])
    if not flags & 0x8000:
        return None
    out, i = {"services": set(), "hosts": {}}, 12
    try:
        for _ in range(qd):
            _, i = _dns_name(b, i)
            i += 4
        for _ in range(min(an + ns + ar, 200)):
            name, i = _dns_name(b, i)
            rtype, _, _, ln = struct.unpack("!HHIH", b[i:i + 10])
            i += 10
            if rtype == 1 and ln == 4:
                out["hosts"][".".join(map(str, b[i:i + 4]))] = re.sub(r"\.local$", "", name)
            m = re.search(r"(_[\w-]+\._(?:tcp|udp))\.local$", name)
            if m and rtype in (12, 33):
                out["services"].add(m.group(1))
            i += ln
    except (ValueError, struct.error, IndexError):
        pass
    out["services"] = sorted(out["services"])[:20]
    return out


def parse_ssdp(b):
    first, _, rest = b.partition(b"\r\n")
    if not (first.startswith(b"NOTIFY") or first.startswith(b"HTTP/1.1 200")):
        return None
    h = {}
    for line in rest.split(b"\r\n")[:40]:
        k, sep, v = line.partition(b":")
        if sep:
            h[_txt(k, 40).lower()] = _txt(v, 200)
    return {"server": h.get("server", ""), "type": h.get("nt") or h.get("st") or ""}


def parse_nbns(b):
    """NetBIOS name registration → machine name."""
    if len(b) < 46 or (b[2] >> 3 & 0x0F) not in (5, 6, 8, 9) or b[12] != 32:
        return None
    enc = b[13:45]
    if any(not 65 <= c <= 80 for c in enc):
        return None
    raw = bytes((enc[i] - 65) << 4 | enc[i + 1] - 65 for i in range(0, 32, 2))
    return {"name": _txt(raw[:15]), "suffix": raw[15]} if raw[15] in (0x00, 0x20) else None


def parse_http_ua(b):
    if not re.match(rb"(GET|POST|HEAD|PUT|OPTIONS|DELETE|PATCH) ", b):
        return None
    m = re.search(rb"\r\nUser-Agent:[ \t]*([^\r\n]{1,300})", b, re.I)
    return _txt(m.group(1), 300) if m else None


def os_from_ua(ua):
    for pat, name in ((r"Windows NT 10\.0", "Windows 10/11"), (r"Windows NT 6\.[23]", "Windows 8/8.1"),
                      (r"Windows NT 6\.1", "Windows 7"), (r"Android ([\d.]+)", "Android {}"),
                      (r"(?:iPhone )?OS (\d+)[_\d]* like Mac OS X", "iOS {}"), (r"Mac OS X", "macOS"),
                      (r"CrOS", "ChromeOS"), (r"Linux", "Linux")):
        m = re.search(pat, ua)
        if m:
            return name.format(*m.groups()) if m.groups() else name
    return ""


_TLS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3", 0x0300: "SSL 3.0"}
_CIPHERS = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
            0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
            0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
            0x009C: "RSA-AES128-GCM-SHA256", 0x009D: "RSA-AES256-GCM-SHA384", 0x002F: "RSA-AES128-SHA",
            0x0035: "RSA-AES256-SHA", 0x000A: "RSA-3DES-EDE-CBC-SHA", 0x0005: "RSA-RC4-128-SHA"}


def _grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def parse_tls(b):
    """ClientHello → JA3 fingerprint; ServerHello → version + cipher.
    The server name a client asks for is deliberately not recorded."""
    try:
        if b[0] != 0x16 or b[5] not in (1, 2):
            return None
        client, i = b[5] == 1, 9
        ver = struct.unpack("!H", b[i:i + 2])[0]
        i += 34
        i += 1 + b[i]
        if client:
            n = struct.unpack("!H", b[i:i + 2])[0]
            ciphers = [x for x in struct.unpack(f"!{n // 2}H", b[i + 2:i + 2 + n]) if not _grease(x)]
            i += 2 + n
            i += 1 + b[i]
        else:
            cipher = struct.unpack("!H", b[i:i + 2])[0]
            i += 3
        exts, curves, fmts, best = [], [], [], ver
        end = i + 2 + struct.unpack("!H", b[i:i + 2])[0] if i + 2 <= len(b) else i
        i += 2
        if client and end > len(b):
            return None         # hello split across segments: a partial JA3 would be wrong
        while i + 4 <= min(end, len(b)):
            t, ln = struct.unpack("!HH", b[i:i + 4])
            d = b[i + 4:i + 4 + ln]
            i += 4 + ln
            if _grease(t):
                continue
            exts.append(t)
            if t == 10:
                curves = [x for x in struct.unpack(f"!{(len(d) - 2) // 2}H", d[2:2 + (len(d) - 2) // 2 * 2]) if not _grease(x)]
            elif t == 11:
                fmts = list(d[1:])
            elif t == 43:
                vs = struct.unpack(f"!{len(d[1:]) // 2}H", d[1:1 + len(d[1:]) // 2 * 2]) if client else struct.unpack("!H", d[:2])
                best = max([x for x in vs if not _grease(x)] or [ver])
        if client:
            ja3 = ",".join([str(ver)] + ["-".join(map(str, x)) for x in (ciphers, exts, curves, fmts)])
            return {"role": "client", "version": _TLS.get(best, hex(best)), "ja3": hashlib.md5(ja3.encode()).hexdigest()}
        return {"role": "server", "version": _TLS.get(best, hex(best)), "cipher": _CIPHERS.get(cipher, f"0x{cipher:04X}")}
    except (IndexError, struct.error):
        return None


# ── Capture environment ─────────────────────────────────────────
def pcap_status():
    if sys.platform == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        ok = any(os.path.isfile(os.path.join(root, "System32", *p)) for p in (("Npcap", "wpcap.dll"), ("wpcap.dll",)))
        return ok, "Npcap" + ("" if ok else " is not installed (https://npcap.com)")
    if sys.platform.startswith("linux"):
        return True, "Linux packet sockets"      # scapy does not need libpcap on Linux
    from ctypes.util import find_library
    ok = bool(find_library("pcap"))
    return ok, "libpcap" + ("" if ok else " not found")


_scapy_error = None


def _scapy():
    """Import lazily: scapy is slow to load and optional."""
    global _scapy_error
    try:
        logging.getLogger("scapy").setLevel(logging.ERROR)
        import scapy.all as s
        _scapy_error = None
        return s
    except Exception as e:
        _scapy_error = f"{type(e).__name__}: {e}"
        return None


def list_interfaces():
    s = _scapy()
    out = []
    if s:
        for i in s.conf.ifaces.data.values():
            ip = getattr(i, "ip", "") or ""
            out.append({"name": str(i.name), "description": str(getattr(i, "description", "") or i.name),
                        "ip": ip, "mac": getattr(i, "mac", "") or ""})
    return out


def oui_vendor(mac):
    s = _scapy()
    try:
        name = s.conf.manufdb.lookup(mac)[1] if s else ""
        return "" if not name or name.upper() == mac.upper() else name
    except Exception:
        return ""


# ── Listener ────────────────────────────────────────────────────
class PassiveListener:
    def __init__(self, db, inventory, scanner, get_config):
        self.db, self.inv, self.scanner, self.get_config = db, inventory, scanner, get_config
        self.q = queue.Queue(maxsize=5000)
        self._sniffer = None
        self._running_iface = None
        self._seen = OrderedDict()
        self._lock = threading.Lock()
        self.error = ""
        self.packets = 0
        self.dropped = 0
        threading.Thread(target=self._writer, name="netpulse-passive", daemon=True).start()

    # ── Lifecycle ───────────────────────────────────────────────
    def apply_config(self):
        """Start, stop or move the sniffer to match the saved settings."""
        cfg = self.get_config()
        with self._lock:
            want = cfg["passive_interface"] if cfg["passive_enabled"] else None
            alive = self._sniffer is not None and self._sniffer.running
            if want == self._running_iface and (alive or want is None):
                return
            self._stop()
            self.error = ""
            if want is None:
                return
            if not want:
                self.error = "Choose a network interface first"
                return
            s = _scapy()
            if not s:
                self.error = f"scapy could not be loaded ({_scapy_error})"
                return
            try:
                started = threading.Event()
                sn = s.AsyncSniffer(iface=want, filter=BPF, prn=self._packet, store=False, started_callback=started.set)
                sn.start()
                if not started.wait(8):
                    exc = getattr(sn, "exception", None)
                    self.error = f"Capture on '{want}' could not start" + (f": {exc}" if exc else "")
                    return
                self._sniffer, self._running_iface = sn, want
                log.info(f"[netpulse] passive listener running on {want}")
            except Exception as e:
                self.error = f"Capture on '{want}' could not start: {e}"
                log.warning(f"[netpulse] {self.error}")

    def _stop(self):
        if self._sniffer:
            try:
                self._sniffer.stop(join=False)
            except Exception:
                pass
        self._sniffer = self._running_iface = None

    def status(self):
        alive = bool(self._sniffer and self._sniffer.running)
        err = self.error
        if self._sniffer and not alive and not err:
            err = f"Capture stopped: {getattr(self._sniffer, 'exception', None) or 'unknown reason'}"
        return {"running": alive, "interface": self._running_iface or "", "error": err,
                "packets": self.packets, "dropped": self.dropped}

    # ── Packet → observation (capture thread: keep it quick) ────
    def _packet(self, p):
        self.packets += 1
        try:
            for o in self.observe(p):
                try:
                    self.q.put_nowait(o)
                except queue.Full:
                    self.dropped += 1
        except Exception:
            pass    # malformed traffic must never stop the listener

    def observe(self, p):
        s = _scapy()
        if p.haslayer(s.ARP):
            a = p[s.ARP]
            if a.psrc and a.psrc != "0.0.0.0" and is_private_ip(a.psrc):
                yield {"kind": "ARP", "ip": a.psrc, "mac": a.hwsrc, "detail": "ARP " + ("reply" if a.op == 2 else "request")}
            return
        if not p.haslayer(s.IP):
            return
        src = p[s.IP].src
        if p.haslayer(s.UDP):
            u, b = p[s.UDP], bytes(p[s.UDP].payload)
            # Multicast/broadcast discovery protocols stay on the local segment,
            # so the Ethernet source really is the device (not a router).
            mac = p.src if p.haslayer(s.Ether) else None
            if {u.sport, u.dport} & {67, 68}:
                d = parse_dhcp(b)
                if d:
                    if d["type"] in (1, 3, 5):
                        yield {"kind": "DHCP", "ip": d["ip"], "mac": d["mac"], "hostname": d["hostname"],
                               "hints": d["vendor_class"], "authoritative": bool(d["ip"]),
                               "detail": " ".join(x for x in ({1: "Discover", 3: "Request", 5: "Lease"}[d["type"]], d["ip"],
                                                              d["hostname"], d["vendor_class"]) if x)}
                return
            if not is_private_ip(src):
                return
            if u.sport == 5353:
                d = parse_mdns(b)
                if d and (d["services"] or src in d["hosts"]):
                    name = d["hosts"].get(src, "")
                    yield {"kind": "mDNS", "ip": src, "mac": mac, "hostname": name, "hints": " ".join(d["services"]),
                           "detail": " ".join([name, *d["services"]]).strip()}
            elif u.sport == 1900 or u.dport == 1900:
                d = parse_ssdp(b)
                if d:
                    yield {"kind": "SSDP", "ip": src, "mac": mac if u.dport == 1900 else None,
                           "hints": f"{d['server']} {d['type']}", "detail": f"{d['server']} {d['type']}".strip()}
            elif u.dport == 137:
                d = parse_nbns(b)
                if d:
                    yield {"kind": "NetBIOS", "ip": src, "mac": mac, "hostname": d["name"], "hints": "",
                           "detail": f"Name registration {d['name']}"}
            return
        if p.haslayer(s.TCP) and is_private_ip(src):
            b = bytes(p[s.TCP].payload)
            if not b:
                return
            # Routed traffic carries the router's MAC, so identify by IP only.
            ua = parse_http_ua(b)
            if ua:
                yield {"kind": "HTTP", "ip": src, "mac": None, "os": os_from_ua(ua), "detail": f"User-Agent: {ua}"}
            elif b[0] == 0x16:
                t = parse_tls(b)
                if t:
                    yield {"kind": "TLS", "ip": src, "mac": None, "detail":
                           f"Client {t['version']} JA3 {t['ja3']}" if t["role"] == "client"
                           else f"Server on port {p[s.TCP].sport}: {t['version']}, {t['cipher']}"}

    # ── Observation → inventory (writer thread) ─────────────────
    def _fresh(self, o):
        """Write identical sightings at most once per 10 minutes (ARP: 1 min)."""
        key, now = (o["kind"], o["ip"], o["mac"], o["detail"]), time.monotonic()
        last = self._seen.pop(key, None)
        self._seen[key] = now if last is None or now - last > (60 if o["kind"] == "ARP" else 600) else last
        if len(self._seen) > 20000:
            self._seen.popitem(last=False)
        return self._seen[key] == now

    def record(self, o):
        mac = norm_mac(o.get("mac"))
        o = {**o, "mac": mac}
        if not (o["ip"] or mac) or not self._fresh(o):
            return None
        with self.db.tx() as c:
            did, new = self.inv.resolve(c, o["ip"] or None, mac, "Passive", o.get("authoritative", False))
            self.inv.set_info(c, did, o.get("hostname", ""), "", o.get("os", ""), 60 if o.get("os") else 0, o.get("hints", ""))
            if new or o["kind"] != "ARP":
                rid = c.execute("INSERT INTO passive_log(timestamp,kind,ip,mac,device_id,detail) VALUES(?,?,?,?,?,?)",
                                (now_iso(), o["kind"], o["ip"], mac, did, o["detail"][:500])).lastrowid
                if rid % 500 == 0:
                    c.execute("DELETE FROM passive_log WHERE id<=?", (rid - LOG_KEEP,))
        cfg = self.get_config()
        if new and o["ip"] and cfg["auto_scan_new"] and in_targets(o["ip"], cfg) and not is_excluded(o["ip"], cfg):
            try:
                self.scanner.enqueue(o["ip"], "host", "System (new host)")
            except ValueError as e:
                log.warning(f"[netpulse] auto-scan of {o['ip']} skipped: {e}")
        return did

    def _writer(self):
        while True:
            o = self.q.get()
            try:
                self.record(o)
            except Exception:
                log.exception("[netpulse] could not record passive observation")
