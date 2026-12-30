"""Run from backend/:  python -m pytest tests -q   (uses a temporary data folder)"""
import json, struct, sys, time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netpulse import cve, passive, report, scanner, scope
from netpulse.db import CentralDB
from netpulse.inventory import Inventory, norm_mac
from library import Library
from netpulse.workspace import Workspace, WorkspaceError, clean


@pytest.fixture
def db(tmp_path):
    return CentralDB(tmp_path / "t.db")


@pytest.fixture
def inv(db):
    return Inventory(db, lambda m: "Acme")


# ── Scope safety ────────────────────────────────────────────────
@pytest.mark.parametrize("bad", ["8.8.8.8", "0.0.0.0/0", "10.0.0.0/8", "192.0.0.0/8", "172.15.0.0/16", "172.32.0.1", "-iL /etc/passwd",
                                 "10.0.0.1;id", "--script=x", "scanme.nmap.org", "::1", "", "192.168.0.0/15"])
def test_scope_rejects(bad):
    with pytest.raises(scope.ScopeError):
        scope.check_target(bad, scope.DEFAULTS)


def test_scope_allows():
    c = dict(scope.DEFAULTS)
    assert scope.check_target("192.168.1.17/24", c) == "192.168.1.0/24"
    assert scope.check_target("10.1.2.3", c) == "10.1.2.3"
    c["public_whitelist"] = ["203.0.113.0/28"]
    assert scope.check_target("203.0.113.5", c)
    with pytest.raises(scope.ScopeError):
        scope.check_target("203.0.113.50", c)
    c["exclusions"] = ["10.1.2.0/30"]
    with pytest.raises(scope.ScopeError):
        scope.check_target("10.1.2.3", c)
    assert scope.is_excluded("10.1.2.1", c) and not scope.is_excluded("10.1.2.9", c)


def test_config_validation(db):
    for bad in ({"timing": 5}, {"max_rate": "x"}, {"target_cidrs": ["1.1.1.0/24"]}, {"target_cidrs": "10.0.0.0/24"},
                {"port_profile": "x"}, {"sweep_minutes": 0}, {"nvd_lookup": "yes"}, {"public_whitelist": ["0.0.0.0/0"]}, []):
        with pytest.raises(scope.ScopeError):
            scope.save_config(db, bad)
    assert scope.save_config(db, {"target_cidrs": ["10.0.0.5/24"], "junk": 1})["target_cidrs"] == ["10.0.0.0/24"]
    assert "junk" not in scope.load_config(db)


# ── CPE matching ────────────────────────────────────────────────
def test_versions():
    for a, b in (("2.4.9", "2.4.49"), ("8.2", "8.2p1"), ("1.0rc1", "1.0"), ("1.0.2k", "1.0.2l"), ("1.0", "1.0.1"), ("9.8", "10.0")):
        assert cve.vcmp(a, b) == -1 and cve.vcmp(b, a) == 1
    assert cve.vcmp("1.0", "1.0.0") == 0


def test_cpe():
    a = cve.parse_cpe("cpe:/a:openbsd:openssh:8.2p1")
    assert (a["version"], a["update"]) == ("8.2", "p1") and cve.usable(a)
    assert cve.match_string(a) == "cpe:2.3:a:openbsd:openssh:8.2"
    assert not cve.usable(cve.parse_cpe("cpe:/a:apache:http_server"))
    assert not cve.usable(cve.parse_cpe("cpe:/o:linux:linux_kernel:5.4"))


def _cve(cid, matches, op="OR", score=9.8, extra_nodes=(), tags=()):
    return {"id": cid, "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL"}}]},
            "descriptions": [{"lang": "en", "value": "d"}], "references": [{"url": "u", "tags": list(tags)}],
            "configurations": [{"operator": op, "nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}, *extra_nodes]}]}


HTTPD = "cpe:2.3:a:apache:http_server:{}:*:*:*:*:*:*:*"


def test_configurations():
    c = cve.parse_cpe("cpe:/a:apache:http_server:2.4.49")
    rng = lambda **k: [{"vulnerable": True, "criteria": HTTPD.format("*"), **k}]
    assert cve.cve_applies(_cve("a", [{"vulnerable": True, "criteria": HTTPD.format("2.4.49")}]), c)[0]
    assert not cve.cve_applies(_cve("a", [{"vulnerable": True, "criteria": HTTPD.format("2.4.50")}]), c)[0]
    assert not cve.cve_applies(_cve("a", [{"vulnerable": False, "criteria": HTTPD.format("2.4.49")}]), c)[0]
    assert cve.cve_applies(_cve("a", rng(versionStartIncluding="2.4.0", versionEndExcluding="2.4.50")), c)[0]
    assert not cve.cve_applies(_cve("a", rng(versionEndExcluding="2.4.49")), c)[0]
    assert not cve.cve_applies(_cve("a", rng(versionStartExcluding="2.4.49")), c)[0]
    plat = {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}
    assert "platform" in cve.cve_applies(_cve("a", rng(), "AND", extra_nodes=[plat]), c)[1]


# ── Inventory + drift ───────────────────────────────────────────
def host(ip="10.0.0.5", ports=((22, "OpenSSH", "8.2"),), scanned=range(1, 1001)):
    return {"ip": ip, "scanned_ports": set(scanned), "services": [
        {"port": p, "protocol": "tcp", "state": "open", "name": "x", "product": pr, "version": v, "cpe": "", "banner": ""} for p, pr, v in ports]}


def events(db, did):
    return [e["event_type"] for e in db.all("SELECT event_type FROM device_events WHERE device_id=? ORDER BY id", (did,))]


def test_identity(db, inv):
    M, N = "00:11:22:33:44:55", "00:11:22:33:44:66"
    with db.tx() as c:
        a, new = inv.resolve(c, "10.0.0.5", None, "Active")
        assert new
        assert inv.resolve(c, "10.0.0.5", M, "Passive") == (a, False)               # MAC learned later
        assert inv.resolve(c, "10.0.0.9", M, "Passive", authoritative=True) == (a, False)   # DHCP move
        b, new = inv.resolve(c, "10.0.0.9", N, "Passive")                           # address reused by other hardware
        assert new and b != a
        x, new = inv.resolve(c, "10.0.0.10", N, "Active")                           # one MAC, two live addresses
        assert new and x != b
        assert inv.resolve(c, "10.0.0.10", N, "Active") == (x, False)
        assert inv.resolve(c, "10.0.0.9", N, "Active") == (b, False)
    d = db.one("SELECT * FROM devices WHERE id=?", (a,))
    assert d["current_ip"] is None and d["discovery_source"] == "Both" and "IP Changed" in events(db, a)
    assert norm_mac("ff:ff:ff:ff:ff:ff") is None and norm_mac("01-00-5e-00-00-01") is None


def test_drift(db, inv):
    with db.tx() as c:
        d, _ = inv.resolve(c, "10.0.0.5", None, "Active")
        inv.apply_services(c, d, host())
        inv.apply_services(c, d, host())
    assert events(db, d) == ["New Host", "Baseline"]
    with db.tx() as c:
        inv.apply_services(c, d, host(ports=((22, "OpenSSH", "8.9"), (443, "nginx", "1.18"))))
        inv.apply_services(c, d, host(ports=((22, "", ""),), scanned=[22]))     # 443 not covered, 22 less detail
    assert events(db, d)[2:] == ["Service Changed", "Port Opened"]
    with db.tx() as c:
        inv.apply_services(c, d, host(ports=((22, "OpenSSH", "8.9"),)))
    assert events(db, d)[4:] == ["Port Closed"]


def test_cves_and_risk(db, inv):
    m = lambda i, s, kev=0, x=0: {"cve_id": i, "cvss": s, "severity": "High", "description": "", "is_kev": kev, "has_exploit": x, "note": ""}
    svc = lambda: db.one("SELECT * FROM services")
    st = lambda i: db.one("SELECT status FROM device_vulnerabilities WHERE cve_id=?", (i,))["status"]
    with db.tx() as c:
        d, _ = inv.resolve(c, "10.0.0.5", None, "Active")
        inv.apply_services(c, d, host())
        inv.apply_cves(c, svc(), [m("CVE-1", 9.8, 1, 1), m("CVE-2", 5.0)])
        assert inv.recompute_risk(c, d) == 95
        c.execute("UPDATE device_vulnerabilities SET status='False Positive' WHERE cve_id='CVE-1'")
        assert inv.recompute_risk(c, d) == 30
        inv.apply_cves(c, svc(), [m("CVE-1", 9.8, 1, 1)])
        assert st("CVE-2") == "Mitigated" and st("CVE-1") == "False Positive"
        inv.apply_cves(c, svc(), [m("CVE-1", 9.8, 1, 1), m("CVE-2", 5.0)])
        assert st("CVE-2") == "Open"


def test_correlator(db, inv, monkeypatch, tmp_path):
    calls = []
    good = _cve("CVE-2021-41773", [{"vulnerable": True, "criteria": HTTPD.format("2.4.49")}], tags=["Exploit"], score=7.5)
    other = _cve("CVE-2000-1", [{"vulnerable": True, "criteria": HTTPD.format("1.3")}])
    lib = Library(tmp_path / "lib.db")                  # still empty, so NVD is asked
    monkeypatch.setattr(lib, "kev", lambda: [{"cve_id": "CVE-2021-41773"}])
    cor = cve.Correlator(db, inv, lambda: scope.DEFAULTS, lib)

    def fake(params):
        calls.append(params)
        return {"totalResults": 2, "vulnerabilities": [{"cve": good}, {"cve": other}]}
    monkeypatch.setattr(lib, "nvd_request", fake)
    h = host(ports=((80, "Apache httpd", "2.4.49"),))
    h["services"][0]["cpe"] = "cpe:/a:apache:http_server:2.4.49"
    with db.tx() as c:
        d, _ = inv.resolve(c, "10.0.0.5", None, "Active")
        inv.apply_services(c, d, h)
    assert cor.correlate(d) == 80                       # 7.5*6 + 25 + 10
    cor.correlate(d)
    assert len(calls) == 1                              # second pass is served from cache
    rows = db.all("SELECT cve_id,is_kev,has_exploit,status FROM device_vulnerabilities")
    assert rows == [{"cve_id": "CVE-2021-41773", "is_kev": 1, "has_exploit": 1, "status": "Open"}]
    # An NVD outage must not close findings
    with db.tx() as c:
        c.execute("DELETE FROM cpe_cache")
    monkeypatch.setattr(lib, "nvd_request", lambda p: 1 / 0)
    assert cor.correlate(d) == 80 and cor.last_error


# ── nmap XML ────────────────────────────────────────────────────
XML = b"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><scaninfo type="syn" protocol="tcp" services="1-3,80"/>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac" vendor="Acme"/>
<hostnames><hostname name="web" type="PTR"/></hostnames><ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="Apache httpd" version="2.4.49" extrainfo="(Unix)"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port></ports>
<os><osmatch name="Linux 4" accuracy="90"/><osmatch name="Linux 5" accuracy="96"/></os></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""


def test_xml():
    h, = scanner.parse_xml(XML)
    assert h["scanned_ports"] == {1, 2, 3, 80} and h["os"] == "Linux 5" and h["mac"] and h["hostname"] == "web"
    assert h["services"][0]["cpe"] == "cpe:/a:apache:http_server:2.4.49"
    with pytest.raises(scanner.ScanError):
        scanner.parse_xml(XML[:200])


# ── Passive parsers ─────────────────────────────────────────────
def _qname(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def test_passive_parsers():
    dhcp = bytearray(240)
    dhcp[16:20], dhcp[28:34], dhcp[236:240] = bytes([10, 0, 0, 7]), bytes.fromhex("001122334455"), b"\x63\x82\x53\x63"
    r = passive.parse_dhcp(bytes(dhcp) + b"\x35\x01\x05\x0c\x06laptop\x3c\x08MSFT 5.0\xff")
    assert (r["ip"], r["hostname"], r["vendor_class"], r["mac"]) == ("10.0.0.7", "laptop", "MSFT 5.0", "001122334455")
    ptr = _qname("HP._ipp._tcp.local")
    msg = struct.pack("!6H", 0, 0x8400, 0, 2, 0, 0) + _qname("_ipp._tcp.local") + struct.pack("!HHIH", 12, 1, 9, len(ptr)) + ptr \
        + _qname("printer.local") + struct.pack("!HHIH", 1, 1, 9, 4) + bytes([10, 0, 0, 8])
    assert passive.parse_mdns(msg) == {"services": ["_ipp._tcp"], "hosts": {"10.0.0.8": "printer"}}
    loop = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c"
    assert passive.parse_mdns(loop) is not None         # self-referencing pointer must not hang
    assert passive.parse_ssdp(b"NOTIFY * HTTP/1.1\r\nSERVER: Roku/9\r\nNT: upnp:rootdevice\r\n\r\n")["server"] == "Roku/9"
    enc = "".join(chr((b >> 4) + 65) + chr((b & 15) + 65) for b in b"DESKTOP-1".ljust(15) + b"\0").encode()
    assert passive.parse_nbns(b"\0\0\x29\x10" + bytes(8) + b"\x20" + enc + b"\0")["name"] == "DESKTOP-1"
    ua = passive.parse_http_ua(b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64)\r\n\r\n")
    assert passive.os_from_ua(ua) == "Windows 10/11"
    for junk in (b"", b"\x16", b"\x16\x03\x01\x00\x05\x01", bytes(300), b"\xff" * 300):
        for f in (passive.parse_dhcp, passive.parse_mdns, passive.parse_ssdp, passive.parse_nbns, passive.parse_http_ua, passive.parse_tls):
            f(junk)


def test_tls_real_handshake():
    import ssl
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    c = ssl.create_default_context().wrap_bio(a, b, server_hostname="secret.example")
    with pytest.raises(ssl.SSLWantReadError):
        c.do_handshake()
    t = passive.parse_tls(b.read())
    assert t["role"] == "client" and t["version"] == "TLS 1.3" and len(t["ja3"]) == 32 and "secret" not in str(t)


# ── Reports ─────────────────────────────────────────────────────
def profile():
    d = {"id": 1, "hostname": "web|01 <img src=x>", "current_ip": "10.0.0.5", "mac_address": "00:11:22:33:44:55", "vendor": "Acme", "os_guess": "Linux",
         "category": "Server", "first_seen": "2026-01-01T00:00:00+00:00", "last_seen": "2026-01-02T00:00:00+00:00", "discovery_source": "Both", "risk_score": 90}
    s = {"port": 80, "protocol": "tcp", "state": "open", "service_name": "http", "product": "Apache httpd", "version": "2.4.49",
         "cpe": "cpe:/a:apache:http_server:2.4.49", "banner": ""}
    v = {"cve_id": "CVE-2021-41773", "cvss_score": 7.5, "severity": "High", "description": "d", "is_kev": 1, "status": "Open", "note": "", "port": 80, "protocol": "tcp"}
    return {"device": d, "services": [s], "vulnerabilities": [v], "events": []}


def test_reports():
    md = report.markdown(profile())
    assert "<img" not in md.replace("\\<img", "") and "CVE-2021-41773" in md
    b = report.stix(profile())
    try:
        import stix2
        stix2.parse(json.dumps(b), allow_custom=False)
    except ImportError:
        pass
    case = report.case_from(profile(), "aaron")
    assert case["severity"] == "Critical" and case["iocs"] == 3


# ── Shared workspace ────────────────────────────────────────────
def test_workspace(db):
    ws = Workspace(db)
    assert not ws.snapshot()["initialized"]
    ws.import_items([{"collection": "cases", "data": {"id": "case1", "title": "sample"}, "seed": True}], "a")
    # second browser: its real edit replaces the untouched sample, its own samples are ignored
    assert ws.import_items([{"collection": "cases", "data": {"id": "case1", "title": "mine"}},
                            {"collection": "cases", "data": {"id": "case2", "title": "s"}, "seed": True}], "b") == 1
    assert ws.import_items([{"collection": "cases", "data": {"id": "case1", "title": "other"}}], "c") == 0
    snap = ws.snapshot()
    it, = snap["items"]
    assert it["data"]["title"] == "mine"
    ch = lambda v, t: [{"collection": "cases", "id": "case1", "base_version": v, "data": t and {"id": "case1", "title": t}}]
    assert ws.sync(ch(it["version"], "x"), "a")[0]["ok"]
    r = ws.sync(ch(it["version"], "y"), "b")[0]
    assert r["conflict"] and r["item"]["data"]["title"] == "x"
    assert ws.sync(ch(r["item"]["version"], None), "b")[0]["item"]["deleted"]
    assert [i["deleted"] for i in ws.snapshot(snap["rev"])["items"]] == [True]
    for bad in ({"id": "a'b"}, {"title": "x"}, {"id": "x" * 65}):
        with pytest.raises(WorkspaceError):
            ws.import_items([{"collection": "cases", "data": bad}], "a")
    c = clean({"title": "a < b <script>", "severity": 'High" onload="x'})
    assert c["title"] == "a < b \u2039script>" and '"' not in c["severity"]
