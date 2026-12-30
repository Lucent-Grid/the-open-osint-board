"""Ways a vulnerability could be missed, and the fix for each."""
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netpulse import cve, enrich, eol, report, scanner, scope
from netpulse.db import CentralDB
from netpulse.inventory import Inventory
from library import Library


@pytest.fixture
def db(tmp_path):
    return CentralDB(tmp_path / "t.db")


# ── 1. nmap and NVD name the product differently ────────────────
def crit(vp, **k):
    return {"id": "CVE-1", "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*", **k}]}]}]}


@pytest.mark.parametrize("nmap,nvd", [("igor_sysoev:nginx:1.18.0", "f5:nginx"), ("mysql:mysql:5.7.33-0ubuntu0.18.04.1", "oracle:mysql"),
                                      ("vsftpd:vsftpd:2.3.4", "vsftpd_project:vsftpd"), ("matt_johnston:dropbear_ssh_server:2019.78", "dropbear_ssh_project:dropbear_ssh")])
def test_aliases(nmap, nvd):
    c = cve.parse_cpe("cpe:/a:" + nmap)
    assert cve.cve_applies(crit(nvd), c)[0]
    assert not cve.cve_applies(crit("someone:else"), c)[0]


def test_lookup_asks_for_every_name(db, monkeypatch, tmp_path):
    lib = Library(tmp_path / "lib.db")
    cor = cve.Correlator(db, Inventory(db), lambda: scope.DEFAULTS, lib)
    asked = []
    monkeypatch.setattr(lib, "nvd_request", lambda p: asked.append(p["virtualMatchString"]) or {"totalResults": 1, "vulnerabilities": [{"cve": crit("f5:nginx")}]})
    m, ok = cor.matches_for("cpe:/a:igor_sysoev:nginx:1.18.0")
    assert ok and len(m) == 1 and asked[0] == "cpe:2.3:a:f5:nginx:1.18.0" and len(asked) == 3


# ── 2. Distribution suffixes in versions ────────────────────────
def test_clean_version():
    for a, b in (("5.7.33-0ubuntu0.18.04.1", "5.7.33"), ("1.0.2k-fips", "1.0.2k"), ("10.3.39-mariadb-0+deb10u1", "10.3.39"), ("2.4.49", "2.4.49"),
                 ("8.2p1", "8.2p1"), ("1.0-rc1", "1.0-rc1"), ("9.0.0.m1", "9.0.0.m1"), ("3.x - 4.x", "3.x - 4.x")):
        assert enrich.clean_version(a) == b, a


# ── 3. Other software named in the same banner ──────────────────
def test_components():
    r = enrich.add_components("cpe:/a:apache:http_server:2.4.6", "Server: Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16")
    assert r == "cpe:/a:apache:http_server:2.4.6 cpe:/a:php:php:5.4.16 cpe:/a:openssl:openssl:1.0.2k"
    assert enrich.add_components("cpe:/a:igor_sysoev:nginx:1.18.0", "nginx/1.18.0") == "cpe:/a:igor_sysoev:nginx:1.18.0"
    assert "f5:nginx:1.18.0" in enrich.add_components("cpe:/a:igor_sysoev:nginx", "Server: nginx/1.18.0")


def test_os_release():
    for t, want in (("OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "ubuntu 20.04"), ("OpenSSH_7.4p1 Debian-10+deb9u7", "debian 9"),
                    ("MySQL 5.7.33-0ubuntu0.18.04.1", "ubuntu 18.04"), ("OpenSSH_9.9", ""), ("OpenSSH_8.2p1 Ubuntu 4ubuntu0.5", "ubuntu 20.04")):
        assert enrich.linux_release(t) == want, t


# ── 4. Weaknesses without a CVE ─────────────────────────────────
def xml(port_scripts="", host_scripts="", svc='name="x"', port=443):
    return (f'<nmaprun><scaninfo protocol="tcp" services="1-1000"/><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
            f'<port protocol="tcp" portid="{port}"><state state="open"/><service {svc}/>{port_scripts}</port></ports><hostscript>{host_scripts}</hostscript></host></nmaprun>').encode()


def keys(data):
    h, = scanner.parse_xml(data)
    return [f["key"] for f in h["findings"] + h["services"][0]["findings"]]


def test_weaknesses():
    old, soon = "2020-01-01T00:00:00", (date.today() + timedelta(days=5)).isoformat() + "T00:00:00"
    cert = '<script id="ssl-cert" output=""><table key="pubkey"><elem key="type">rsa</elem><elem key="bits">{}</elem></table><table key="validity"><elem key="notAfter">{}</elem></table></script>'
    assert keys(xml(cert.format(1024, old))) == ["cert-expired", "cert-weak-key"]
    assert keys(xml(cert.format(2048, soon))) == ["cert-expiring"]
    tls = '<script id="ssl-enum-ciphers" output=""><table key="SSLv3"><table key="ciphers"/></table><table key="TLSv1.0"><table key="ciphers"/></table><elem key="least strength">F</elem></script>'
    assert keys(xml(tls)) == ["tls-sslv3", "tls-old", "tls-weak-cipher"]
    assert keys(xml(host_scripts='<script id="smb-protocols" output="NT LM 0.12 (SMBv1) [dangerous]"/><script id="smb2-security-mode" output="Message signing enabled but not required"/>')) == ["smb1", "smb-signing"]
    assert keys(xml(host_scripts='<script id="smb2-security-mode" output="Message signing enabled and required"/>')) == []
    ms = '<script id="smb-vuln-ms17-010" output=""><table key="CVE-2017-0143"><elem key="state">{}</elem></table></script>'
    h, = scanner.parse_xml(xml(host_scripts=ms.format("VULNERABLE")))
    assert h["findings"][0]["cve"] == "CVE-2017-0143" and h["findings"][0]["kind"] == "Confirmed"
    assert keys(xml(host_scripts=ms.format("NOT VULNERABLE"))) == []
    assert keys(xml(svc='name="telnet"', port=23)) == ["cleartext-login"]
    h, = scanner.parse_xml(xml('<script id="rdp-ntlm-info" output="&#xa;  Product_Version: 10.0.17763&#xa;"/>'))
    assert h["os_release"] == "windows 10.0.17763"


def test_findings_lifecycle(db):
    inv = Inventory(db)
    f = enrich.cleartext("telnet")
    st = lambda: db.one("SELECT status,auto_closed FROM findings")
    with db.tx() as c:
        d, _ = inv.resolve(c, "10.0.0.5", None, "Active")
        for want, fs in ((("Open", 0), f), (("Mitigated", 1), []), (("Open", 0), f)):
            inv.apply_findings(c, d, None, ("Weakness",), fs)
            assert tuple(st().values()) == want
        assert inv.recompute_risk(c, d) == 40
        c.execute("UPDATE findings SET status='False Positive'")
        inv.apply_findings(c, d, None, ("Weakness",), f)
        assert st()["status"] == "False Positive" and inv.recompute_risk(c, d) == 0


# ── 5. Version hidden ───────────────────────────────────────────
def test_unverified():
    kev = [{"cve_id": "CVE-2021-41773", "vendor": "Apache", "product": "HTTP Server"}]
    s = {"cpe": "cpe:/a:apache:http_server", "product": "Apache httpd"}
    assert enrich.unverified(s, kev)[0]["kind"] == "Unverified"
    assert not enrich.unverified({**s, "cpe": s["cpe"] + ":2.4.62"}, kev)


# ── 6. End of life ──────────────────────────────────────────────
def rel(name, e, latest="", label=None):
    return {"name": name, "label": label or name, "isEol": e is True, "eolFrom": e if isinstance(e, str) else None, "latest": {"name": latest}}


@pytest.fixture
def life(db):
    soon = (date.today() + timedelta(days=30)).isoformat()
    P = [("nginx", "nginx", "cpe:2.3:a:f5:nginx", [rel("1.30", False, "1.30.9"), rel("1.18", "2021-04-20", "1.18.0"), rel("1.1", "2012-05-15", "1.1.19")]),
         ("php", "PHP", "cpe:2.3:a:php:php", [rel("8.4", "2099-01-01", "8.4.9"), rel("8.1", soon), rel("7.4", "2022-11-28", "7.4.33"), rel("5.0", "2005-09-05")]),
         ("ubuntu", "Ubuntu", "cpe:2.3:o:canonical:ubuntu_linux", [rel("24.04", "2099-01-01"), rel("18.04", "2023-05-31")]),
         ("windows", "Windows", "cpe:2.3:o:microsoft:windows", [rel("11-24h2-e", "2099-10-12", "10.0.26100", "11 24H2 (E)"), rel("11-24h2-w", "2020-10-13", "10.0.26100", "11 24H2 (W)"),
          rel("10-22h2", "2025-10-14", "10.0.19045", "10 22H2"), rel("10-21h2-e-lts", "2099-01-12", "10.0.19044", "10 21H2 (E) (LTS)"),
          rel("10-21h2-w", "2023-06-13", "10.0.19044", "10 21H2 (W)"), rel("10-1809-w", "2020-11-10", "10.0.17763", "10 1809 (W)"),
          rel("10-1803-w", "2019-11-12", "10.0.17134", "10 1803 (W)"), rel("7-sp1", "2020-01-14", "6.1.7601", "7 SP1")]),
         ("windows-server", "Windows Server", "", [rel("2019", "2099-01-09", "10.0.17763", "Windows Server 2019 (LTSC)"), rel("1803-sac", "2019-11-12", "10.0.17134", "Windows Server 1803 SAC")])]
    raw = {"result": [{"name": n, "label": l, "identifiers": [{"type": "cpe", "id": i}] if i else [], "releases": r} for n, l, i, r in P]
           + [{"name": f"p{i}", "label": "x", "identifiers": [], "releases": [rel("1", False)]} for i in range(60)]}
    x = eol.Lifecycle(db)
    x._load(eol.compact(raw))
    return x


def test_eol(life):
    r = life.lookup("igor_sysoev", "nginx", "1.18.0")
    assert r["eol"] and r["date"] == "2021-04-20" and r["supported"] == "1.30"
    assert life.lookup("f5", "nginx", "1.1.5")["release"] == "1.1"          # not confused with 1.18
    assert not life.lookup("f5", "nginx", "1.30.2")["eol"]
    assert life.lookup("f5", "nginx", "1.25.0") is None                    # unknown release: say nothing
    assert len(life.for_service("cpe:/a:igor_sysoev:nginx:1.18.0 cpe:/a:f5:nginx:1.18.0")) == 1   # two names, one finding
    assert life.lookup("php", "php", "4.4.9")["eol"]                       # older than anything listed
    f = lambda cpe, v="", b="": life.service_findings({"cpe": cpe, "version": v, "banner": b})
    assert f("cpe:/a:php:php:7.4.3")[0]["severity"] == "High"
    assert f("cpe:/a:php:php:7.4.3", b="PHP/7.4.3 Ubuntu")[0]["severity"] == "Low"
    assert "soon" in f("cpe:/a:php:php:8.1.2")[0]["title"] and not f("cpe:/a:php:php:8.4.1")
    assert life.os_findings("ubuntu 18.04", "")[0]["title"] == "Ubuntu 18.04 is end-of-life" and not life.os_findings("ubuntu 24.04", "")


def test_windows(life):
    f = lambda *a: (life.os_findings(*a) or [{"title": None, "severity": None}])[0]
    x = f("windows 10.0.19045", "")
    assert (x["title"], x["severity"]) == ("Windows 10 22H2 is end-of-life", "High")
    assert f("windows 10.0.19044", "")["title"] == "Windows 10 21H2 is end-of-life (unless it is Windows 10 21H2 LTSC)"
    assert f("windows 10.0.17763", "")["title"] == "Windows 10 1809 is end-of-life (unless it is Windows Server 2019)"
    assert f("windows 10.0.26100", "")["title"] == "Windows 11 24H2 is end-of-life for Home and Pro"
    assert f("windows 6.1.7601", "")["title"] == f("windows 6.1.7600", "")["title"] == "Windows 7 SP1 is end-of-life"
    assert f("windows 10.0.99999", "")["title"] is None
    # Nmap's estimate only: this is the case that stayed silent in 3.1.0
    assert f("", "cpe:/o:microsoft:windows_10")["title"] == "Windows 10 is end-of-life"
    assert f("", "cpe:/o:microsoft:windows_7::sp1 cpe:/o:microsoft:windows_server_2008:r2")["title"]
    for c in ("cpe:/o:microsoft:windows_10 cpe:/o:microsoft:windows_11", "cpe:/o:microsoft:windows", "cpe:/o:linux:linux_kernel:4", ""):
        assert f("", c)["title"] is None, c
    # An operator's choice wins
    assert f("windows 10.0.19045", "", "windows/11-24h2-e")["title"] is None
    assert f("", "", "windows/10-22h2")["severity"] == "High" and f("", "", "ubuntu/18.04")["title"] == "Ubuntu 18.04 is end-of-life"
    assert life.os_name("windows 10.0.19045") == "Windows 10 22H2 (build 19045)"
    assert life.os_name("windows 10.0.17763") == "Windows 10 1809 or Windows Server 2019 (build 17763)"


def test_netbios_is_not_ios():
    from netpulse.inventory import guess_category
    assert guess_category([135, 139, 445], "Microsoft Windows netbios-ssn Windows") == "Workstation"
    assert guess_category([], "Apple iOS 15") == "Mobile"


def test_windows_build_sources():
    s = lambda os: keys_os(xml(host_scripts=f'<script id="smb-os-discovery" output=""><elem key="os">{os}</elem></script>'))
    keys_os = lambda d: scanner.parse_xml(d)[0]["os_release"]
    assert s("Windows 7 Professional 7601 Service Pack 1") == "windows 6.1.7601"
    assert s("Windows Server 2008 R2 Standard 7601 Service Pack 1") == "windows 6.1.7601"
    assert s("Windows Server (R) 2008 Standard 6001 Service Pack 1") == "windows 6.0.6001"
    assert s("Windows XP") == "windows 5.1.2600" and s("Windows 10 Pro 19045") == "windows 10.0.19045"
    assert s("Windows 6.1") == s("Windows Server 2008 R2") == ""
    import struct
    from netpulse import smbinfo
    info = struct.pack("<HH", 1, 8) + "PC-1".encode("utf-16-le") + bytes(4)
    msg = b"junkNTLMSSP\0" + struct.pack("<IHHIIQQHHI", 2, 0, 0, 56, 0x02000000, 1, 0, len(info), len(info), 56) + struct.pack("<BBH4x", 10, 0, 19045) + info
    assert smbinfo.parse_challenge(msg) == {"build": "10.0.19045", "name": "PC-1"}
    for n in range(len(msg)):
        smbinfo.parse_challenge(msg[:n])                # truncated replies must not raise


def test_eol_download_failure_keeps_old_data(life, monkeypatch):
    monkeypatch.setattr(eol.requests, "get", lambda *a, **k: 1 / 0)
    assert not life.refresh(force=True) and life.error and life.lookup("php", "php", "7.4.1")["eol"]


# ── 7. Upgrading an existing database ───────────────────────────
def test_migration(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, mac_address TEXT UNIQUE, current_ip TEXT, last_seen TEXT)")
    c.execute("INSERT INTO devices VALUES(1,NULL,'10.0.0.1','x')")
    c.commit(); c.close()
    for _ in range(2):
        assert CentralDB(p).one("SELECT os_release, coverage FROM devices") == {"os_release": "", "coverage": ""}


# ── 8. Firewalls that answer for every address ──────────────────
def test_phantoms():
    h = lambda i, r, mac=None: {"ip": f"10.0.0.{i}", "mac": mac, "reason": r}
    fake = [h(i, "syn-ack") for i in range(1, 250)] + [h(250, "echo-reply"), h(251, "arp-response", "00:11:22:33:44:55")]
    keep, n = scanner.drop_phantoms(["10.0.0.0/24"], fake)
    assert [x["ip"] for x in keep] == ["10.0.0.250", "10.0.0.251"] and n == 249
    assert scanner.drop_phantoms(["10.0.0.0/24"], fake[:20]) == (fake[:20], 0)
