"""The intelligence library: storing, updating, searching, exporting."""
import csv, io, json, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import library
import library_api
from library import Library, slim
from netpulse import cve, scope
from netpulse.db import CentralDB
from netpulse.inventory import Inventory


@pytest.fixture
def lib(tmp_path):
    return Library(tmp_path / "lib.db", tmp_path / "seed")


def rec(i, mod="2026-01-01T00:00:00.000", score=9.8, desc="Heap overflow in the example parser", vp="apache:http_server", status="Analyzed", published="2025-12-30T10:00:00.000", **match):
    return {"id": i, "published": published, "lastModified": mod, "vulnStatus": status,
            "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": desc}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH", "vectorString": "CVSS:3.1/x"}}]},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
            "references": [{"url": "https://a.example/1"}, {"url": "https://a.example/exploit", "tags": ["Exploit"]}],
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{vp}:*:*:*:*:*:*:*:*", **match}]}]}] if vp else []}


def kev(i, **k):
    return {"cve_id": i, "vendor": "Apache", "product": "HTTP Server", "name": "Apache path traversal", "date_added": "2026-01-02", "short_desc": "Files can be read.",
            "action": "Update.", "due_date": "2026-01-20", "known_ransomware": "Known", **k}


def ids(r): return [x["cve_id"] for x in r[1]]


# ── CVEs ────────────────────────────────────────────────────────
def test_only_changes_are_written(lib):
    assert lib.put_cves([slim(rec("CVE-2025-1000")), slim(rec("CVE-2025-1001"))]) == (2, 0)
    assert lib.put_cves([slim(rec("CVE-2025-1000")), slim(rec("CVE-2025-1001"))]) == (0, 0)
    assert lib.put_cves([slim(rec("CVE-2025-1000", mod="2026-02-01T00:00:00.000", score=7.5, desc="Now a format string bug", vp="f5:nginx"))]) == (0, 1)
    r = lib.cve("cve-2025-1000")
    assert r["cvss"] == 7.5 and r["products"] == ["f5 nginx"] and r["references"][0].endswith("exploit") and r["weaknesses"] == ["CWE-787"]
    assert ids(lib.cves({"q": "overflow"})) == ["CVE-2025-1001"]            # the old text is out of the index
    assert ids(lib.cves({"q": "nginx"})) == ["CVE-2025-1000"]
    assert not [1 for c, i in lib.cves_for([("apache", "http_server")]) if i["cve_id"] == "CVE-2025-1000"]
    lib.put_cves([slim(rec("CVE-2025-1001", mod="2026-03-01T00:00:00.000", status="Rejected"))])
    assert lib.total("nvd_cves") == 1 and lib.cves({"q": "overflow"})[0] == 0


def test_kev_flags(lib):
    lib.put_cves([slim(rec("CVE-2021-41773"))])
    lib.store("cisa_kev", [kev("CVE-2021-41773"), kev("CVE-2026-9999", known_ransomware="Unknown")])      # the second is not at NVD yet
    r = lib.cve("CVE-2021-41773")
    assert r["exploited"] and r["ransomware"] == "Known" and r["due_date"] == "2026-01-20" and r["title"] == "Apache path traversal"
    assert lib.cves({"exploited": True})[0] == 2 and lib.summary()["cves"]["ransomware"] == 1
    lib.put_cves([slim(rec("CVE-2026-9999", desc="The full NVD text"))])
    r = lib.cve("CVE-2026-9999")
    assert r["exploited"] and r["description"] == "The full NVD text" and r["cvss"] == 9.8
    with pytest.raises(ValueError):
        lib.store("cisa_kev", [])                                           # a broken download must not clear the flags
    assert lib.cves({"exploited": True})[0] == 2


def test_cve_search(lib):
    lib.put_cves([slim(rec(f"CVE-2024-{n}", score=s, published=p)) for n, s, p in ((3094, 10.0, "2024-03-29"), (30940, 5.0, "2024-04-01"), (4000, 9.1, "2024-05-01"))])
    q = lambda **f: ids(lib.cves(f))
    assert q(q="CVE-2024-3094") == ["CVE-2024-30940", "CVE-2024-3094"] and q(q="2024-4000") == ["CVE-2024-4000"]
    assert len(q(q="cve-2024")) == 3 and q(q="CVE-2023") == [] and len(q(q="HTTP_server heap")) == 3 and q(q='" OR *') == []
    assert q(sort="cvss", dir="asc")[0] == "CVE-2024-30940" and q(min="9")[0] == "CVE-2024-4000" and q(below="9") == ["CVE-2024-30940"]
    for s in Library.CVE_SORT:
        assert len(q(sort=s)) == 3
    assert ids(lib.cves({}, offset=2, size=2)) == ["CVE-2024-3094"]


@pytest.mark.parametrize("v,hit", [("2.4.49", True), ("2.4.10", True), ("2.4.50", False), ("2.2.0", False)])
def test_device_matching_is_local(lib, tmp_path, monkeypatch, v, hit):
    lib.put_cves([slim(rec("CVE-2021-41773", versionStartIncluding="2.4.0", versionEndExcluding="2.4.50"))])
    lib.db.set_setting("nvd_through", "2026-01-01T00:00:00+00:00")
    monkeypatch.setattr(lib, "nvd_request", lambda p: pytest.fail("nothing may be sent"))
    db = CentralDB(tmp_path / "c.db")
    m, complete = cve.Correlator(db, Inventory(db), lambda: scope.DEFAULTS, lib).matches_for("cpe:/a:apache:http_server:" + v)
    assert complete and bool(m) == hit
    if hit:
        assert m[0]["cvss"] == 9.8 and m[0]["has_exploit"] and m[0]["severity"] == "Critical"


def test_vendor_data_fills_nvd_gaps(lib):
    r = rec("CVE-2026-1", vp=None, status="Awaiting Analysis")
    r["affected"] = [{"affectedData": [{"vendor": "Example Inc", "product": "Gateway", "cpes": ["cpe:2.3:a:example:gateway:2.0:*:*:*:*:*:*:*"],
                                        "versions": [{"version": "2.0", "lessThan": "2.3", "status": "affected"}, {"version": "3.1", "status": "affected"},
                                                     {"version": "2.1.5", "status": "unaffected"}, {"version": "4.*", "lessThan": "*", "status": "affected"}]}]}]
    lib.put_cves([slim(r)])
    (c, _), = lib.cves_for([("example", "gateway")])
    ok = lambda v: cve.cve_applies(c, cve.parse_cpe("cpe:/a:example:gateway:" + v))
    assert ok("2.2")[0] and "vendor" in ok("2.2")[1] and ok("3.1")[0]
    assert not ok("2.3")[0] and not ok("1.9")[0] and not ok("4.5")[0]
    r["id"], r["affected"][0]["affectedData"][0]["cpes"] = "CVE-2026-2", []
    lib.put_cves([slim(r)])
    assert lib.cve("CVE-2026-2")["product"] == "Gateway"                    # no CPE: found by search only


# ── Updating from NVD ───────────────────────────────────────────
class FakeNVD:
    def __init__(self, recs): self.recs, self.asked, self.fail_at = recs, [], None
    def __call__(self, p):
        self.asked.append(p)
        if self.fail_at == len(self.asked):
            raise ConnectionError
        hits = [r for r in self.recs if "lastModStartDate" not in p or p["lastModStartDate"] <= r["lastModified"] <= p["lastModEndDate"]]
        page = hits[p["startIndex"]:p["startIndex"] + 2]
        return {"totalResults": len(hits), "vulnerabilities": [{"cve": r} for r in page]}


def test_full_download_resumes_then_asks_for_changes(lib, monkeypatch):
    nvd = FakeNVD([rec(f"CVE-2025-{1000 + i}") for i in range(5)])
    monkeypatch.setattr(lib, "nvd_request", nvd)
    nvd.fail_at = 2
    with pytest.raises(ConnectionError):
        lib.sync_nvd()
    assert not lib.ready and lib.nvd_error and lib.progress is None
    lib.sync_nvd()
    assert lib.ready and lib.total("nvd_cves") == 5 and [p["startIndex"] for p in nvd.asked] == [0, 2, 2, 4]
    # TOOB was off for 300 days: three questions, each within NVD's 120 day limit
    old = datetime.now(timezone.utc) - timedelta(days=300)
    lib.db.set_setting("nvd_through", old.isoformat())
    nvd.recs = [rec("CVE-2025-1000", mod=(old + timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S.000"), desc=f"Text {d}") for d in (10,)] + \
               [rec("CVE-2026-7", mod=(old + timedelta(days=290)).strftime("%Y-%m-%dT%H:%M:%S.000"))]
    nvd.asked, nvd.fail_at = [], None
    lib.db._conn().execute("UPDATE cves SET modified='2020-01-01T00:00:00' WHERE id='CVE-2025-1000'")
    assert lib.sync_nvd() == (1, 1) and len(nvd.asked) == 3
    assert lib.cve("CVE-2025-1000")["description"] == "Text 10"
    assert lib.summary()["today"]["nvd_cves"] == {"added": 1, "updated": 1}
    # A failure half way keeps the starting point, so nothing is skipped
    mark = lib.db.get_setting("nvd_through")
    nvd.asked, nvd.fail_at = [], 1
    with pytest.raises(ConnectionError):
        lib.sync_nvd()
    assert lib.db.get_setting("nvd_through") == mark


def test_starter_pack_round_trip(lib, tmp_path, monkeypatch):
    lib.put_cves([slim(rec("CVE-2021-41773", versionEndExcluding="2.4.50")), slim(rec("CVE-1999-0001", vp=None)), slim(rec("CVE-2026-5", vp="f5:nginx"))])
    lib.store("cisa_kev", [kev("CVE-2021-41773"), kev("CVE-2026-9999")])
    lib.store("mitre_attack", [{"id": "T1059", "name": "Interpreter"}])
    lib.store("threatfox", [{"ioc": "198.51.100.7:443", "ioc_type": "ip:port", "malware": "SECRET-FEED"}])
    with pytest.raises(RuntimeError):
        lib.export_seed(tmp_path / "seed")
    lib.db.set_setting("nvd_through", datetime.now(timezone.utc).isoformat())
    assert lib.export_seed(tmp_path / "seed") == {"1999": 1, "2021": 1, "2026": 1}
    assert not [p for p in (tmp_path / "seed").iterdir() if b"SECRET" in (library.lzma.decompress(p.read_bytes()) if p.suffix == ".xz" else p.read_bytes())]
    new = Library(tmp_path / "new.db", tmp_path / "seed")
    monkeypatch.setattr(new, "nvd_request", lambda p: {"totalResults": 0, "vulnerabilities": []})
    new.sync_nvd()
    assert new.ready and new.total("nvd_cves") == 4 and new.total("cisa_kev") == 2 and new.total("mitre_attack") == 1 and new.total("threatfox") == 0
    for i in ("CVE-2021-41773", "CVE-1999-0001", "CVE-2026-5", "CVE-2026-9999"):
        assert new.cve(i) == lib.cve(i)
    assert [c for c, _ in new.cves_for([("apache", "http_server")])] == [c for c, _ in lib.cves_for([("apache", "http_server")])]
    assert not new.summary()["today"].get("nvd_cves")                       # the first fill is not "new today"


# ── Indicators ──────────────────────────────────────────────────
def tf(v, **k): return {"ioc": v, "ioc_type": "ip:port", "malware": "AsyncRAT", "confidence": 100, "first_seen": "2026-01-05 10:00:00", "tags": ["c2"], **k}


def test_history_is_kept(lib):
    assert lib.store("threatfox", [tf("198.51.100.7:443"), tf("evil.example", ioc_type="domain")]) == (2, 0)
    assert lib.store("threatfox", [tf("198.51.100.8:443")]) == (1, 0)       # the others left the feed's window but stay
    assert lib.total("threatfox") == 3
    lib.store("openphish", [{"url": "https://a.example/x"}, {"url": "https://b.example/x"}])
    lib.store("openphish", [{"url": "https://b.example/x"}])
    p = lib.summary()["phishing"]
    assert p == {"total": 2, "active": 1}
    total, items = lib.indicators({"feeds": ("openphish",), "active": "0"}, raw=True)
    assert total == 1 and items[0]["url"] == "https://a.example/x"
    first = lib.check(["https://a.example/x"])[0]["appeared"]
    lib.db._conn().execute("UPDATE indicators SET appeared_at='2020' WHERE value='https://a.example/x'")
    lib.store("openphish", [{"url": "https://a.example/x"}, {"url": "https://b.example/x"}])
    back = lib.check(["https://a.example/x"])[0]
    assert back["active"] and back["appeared"] >= first                     # it came back: worth a new alert


@pytest.mark.parametrize("feed,a,b", [
    ("threatfox", tf("a.example", ioc_type="domain"), tf("b.example", ioc_type="domain")),
    ("urlhaus", {"url": "http://a.example/1", "url_status": "online"}, {"url": "http://b.example/1", "url_status": "online"}),
    ("malware_bazaar", {"sha256": "ab" * 32, "md5": "a1" * 16}, {"sha256": "cd" * 32, "md5": "b2" * 16}),
    ("feodo", {"ip": "198.51.100.1", "port": 1}, {"ip": "198.51.100.2", "port": 1}), ("openphish", {"url": "https://a.example"}, {"url": "https://b.example"}),
    ("ssl_blacklist", {"sha1": "a" * 40}, {"sha1": "b" * 40}), *[(f, {"ip": "203.0.113.1"}, {"ip": "203.0.113.2"}) for f in library.IP_FEEDS]])
def test_overlapping_downloads(lib, feed, a, b):
    """The normal case: the next download repeats some of the last one."""
    assert lib.store(feed, [a]) == (1, 0) and lib.store(feed, [a, b]) == (1, 0) and lib.store(feed, [b, a]) == (0, 0)
    assert lib.store(feed, [{**a, "extra": 1}, b]) == (0, 1) and lib.total(feed) == 2


def test_md5_belongs_to_its_sample(lib):
    recs = [{"sha256": c * 64, "md5": c * 31 + "9", "signature": "X"} for c in "abc"]
    lib.store("malware_bazaar", recs)
    ok = lambda: [[h["value"] for h in lib.check([r["md5"]])] for r in recs] == [[r["sha256"]] for r in recs]
    assert ok()
    lib.db._conn().execute("UPDATE indicators SET words=?", (recs[2]["md5"],))      # as 3.3.0 left it
    assert not ok()
    lib.db._conn().execute("DELETE FROM settings WHERE key='md5_repaired'")
    lib.repair()
    assert ok() and lib.indicators({"feeds": ("malware_bazaar",), "q": recs[0]["md5"]})[0] == 1


def test_indicator_search(lib):
    lib.store("threatfox", [tf("198.51.100.7:443"), tf("login-101.example.net", ioc_type="domain", malware="Remcos")])
    lib.store("urlhaus", [{"url": "http://bad.example/100%/a_b.sh", "url_status": "online", "threat": "malware_download"}])
    lib.store("blocklist_de", [{"ip": "203.0.113.9"}])
    lib.store("malware_bazaar", [{"sha256": "ab" * 32, "md5": "cd" * 16, "signature": "Lumma", "file_name": "invoice.exe"}])
    n = lambda **f: lib.indicators(f)[0]
    assert n() == 3 and n(q="ogin-10") == 1 and n(q="remcos") == 1 and n(q="malware_down") == 1 and n(q="100%") == 1 and n(q="7:") == 1 and n(q="a%b") == 0
    allf = library.INDICATOR_FEEDS
    assert n(feeds=allf) == 5 and n(feeds=allf, q="203.0.113") == 1 and n(feeds=allf, q="cd" * 16) == 1 and n(feeds=allf, q="invoice") == 1
    assert n(type="Domain") == 1 and n(severity="Critical") == 2 and n(actors=["Remcos", "AsyncRAT"]) == 2
    hits = lambda v: [h["source"] for h in lib.check([v])]
    assert hits("198.51.100.7") == ["ThreatFox"] and hits("LOGIN-101.example.net") == ["ThreatFox"] and hits("cd" * 16) == ["MalwareBazaar"]
    assert hits("198.51.100.77") == [] and hits("198.51.100") == []


def test_dropped_ips_are_purged_after_90_days(lib):
    lib.store("ipsum", [{"ip": "203.0.113.1"}, {"ip": "203.0.113.2"}])
    lib.store("ipsum", [{"ip": "203.0.113.2"}])
    assert lib.purge() == 0
    lib.db._conn().execute("UPDATE indicators SET gone_at='2020-01-01' WHERE active=0")
    assert lib.purge() == 1 and lib.total("ipsum") == 1


def test_downloads(lib):
    from flask import Flask
    app = Flask("t")
    library_api.bp._got_registered_once = False
    library_api.init(app, lib)
    lib.put_cves([slim(rec(f"CVE-2025-{1000 + i}")) for i in range(3)])
    lib.store("threatfox", [tf("198.51.100.7:443"), tf("o'brien.example", ioc_type="domain")])
    lib.store("malware_bazaar", [{"sha256": "ab" * 32, "signature": "X", "file_name": "=cmd|'/c calc'!A1"}])
    c = app.test_client()
    rows = list(csv.DictReader(io.StringIO(c.get("/api/library/export/cves.csv?q=heap").text)))
    assert len(rows) == 3 and rows[0]["cve_id"] == "CVE-2025-1002"
    assert "'=cmd" in c.get("/api/library/export/malware.csv").text
    assert len(json.loads(c.get("/api/library/export/iocs.json").text)) == 2
    b = json.loads(c.get("/api/library/export/iocs.stix").text)
    assert len(b["objects"]) == 2 and any("o\\'brien" in o["pattern"] for o in b["objects"])
    assert len(json.loads(c.get("/api/library/export/cves.stix").text)["objects"]) == 3
    assert c.get("/api/library/export/malware.stix").status_code == 400 and c.get("/api/library/cves?min=x").status_code == 400
    assert c.get("/api/library/cves/CVE-1-1").status_code == 404
    assert c.post("/api/library/check", json={"values": ["198.51.100.7"]}).get_json()["data"][0]["watched"] == "198.51.100.7"
