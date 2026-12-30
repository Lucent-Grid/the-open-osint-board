"""Knowledge graph, data exchange and governance, through the real server."""
import base64, http.server, importlib, json, re, shutil, sys, threading, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from test_access import BACKEND, OURS, call
from test_library import kev, rec


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    root = tmp_path_factory.mktemp("toob")
    shutil.copytree(BACKEND, root / "backend", ignore=shutil.ignore_patterns("data", "tests", "config.json", "__pycache__"))
    (root / "frontend").mkdir()
    keep = {m: sys.modules.pop(m) for m in list(sys.modules) if m in OURS or m.startswith("netpulse")}
    sys.path.insert(0, str(root / "backend"))
    s = importlib.import_module("server")
    assert str(root) in s.__file__
    s.boss = call(s, "POST", "/api/auth/users", json={"username": "boss", "password": "password1"}).get_json()["token"]
    call(s, "POST", "/api/auth/users", s.boss, json={"username": "ann", "password": "password2"})
    s.ann = call(s, "POST", "/api/auth/login", json={"username": "ann", "password": "password2"}).get_json()["token"]
    fill(s)
    yield s
    sys.path.remove(str(root / "backend"))
    for m in [m for m in sys.modules if m in OURS or m.startswith("netpulse")]:
        del sys.modules[m]
    sys.modules.update(keep)


def sid(kind, n): return f"{kind}--00000000-0000-4000-8000-{n:012d}"
def obj(kind, n, name, **k):
    return {"type": kind, "id": sid(kind, n), "name": name, "created": "2020-01-01T00:00:00.000Z", "modified": "2021-01-01T00:00:00.000Z", "description": k.pop("description", "About [it](https://x). (Citation: Y)"),
            "external_references": [{"source_name": "mitre-attack", "external_id": k.pop("aid", f"X{n}"), "url": "https://attack.mitre.org/x"}], **k}
def rel(n, a, r, b, d=""):
    return {"type": "relationship", "id": sid("relationship", n), "source_ref": a["id"], "target_ref": b["id"], "relationship_type": r, "description": d, "created": "2020-01-01T00:00:00.000Z", "modified": "2021-01-01T00:00:00.000Z"}


BEAR = obj("intrusion-set", 1, "Test Bear", aliases=["Test Bear", "Fancy Test"], aid="G9001")
RAT = obj("malware", 2, "Test RAT", x_mitre_aliases=["Test RAT", "TRAT"], is_family=True, aid="S9001")
TECH = obj("attack-pattern", 3, "Exploit Things", aid="T9001", kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}])
OLD = obj("malware", 4, "Gone", revoked=True)
FILL = [obj("course-of-action", 100 + i, f"Mitigation {i}") for i in range(520)]
RELS = [rel(1, BEAR, "uses", RAT), rel(2, RAT, "uses", TECH), rel(3, BEAR, "uses", TECH, "[Test Bear](https://x) exploited CVE-2021-41773.(Citation: Z)"), rel(4, BEAR, "uses", OLD), rel(5, FILL[0], "mitigates", TECH)]


def tf(v, m="Test RAT", t="ip:port", **k): return {"ioc": v, "ioc_type": t, "malware": m, "confidence": 100, "first_seen": "2026-01-05 10:00:00", "tags": ["c2"], **k}


def fill(s):
    s.knowledge.load(*s.parse_attack({"objects": [BEAR, RAT, TECH, OLD, *FILL, *RELS]}))
    s.library.put_cves([sys.modules["library"].slim(rec("CVE-2021-41773"))])
    s.library.store("cisa_kev", [kev("CVE-2021-41773")])
    s.set_cache("threatfox", [tf("1.2.3.4:443"), tf("evil-login.example.net", "win.trat", "domain"), tf("bad.example.org", "Brand New Stealer", "domain"), tf("9.9.9.1:80", "Unknown malware")])
    s.set_cache("blocklist_de", [{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}])
    s.set_cache("urlhaus", [{"url": "http://1.2.3.4/a.sh", "url_status": "online", "threat": "malware_download"}])
    with s.netpulse.db.tx() as c:
        d = c.execute("INSERT INTO devices(hostname,current_ip,first_seen,last_seen,risk_score) VALUES('web1','10.0.0.5','x','x',90)").lastrowid
        v = c.execute("INSERT INTO services(device_id,port,protocol,state) VALUES(?,80,'tcp','open')", (d,)).lastrowid
        c.execute("INSERT INTO device_vulnerabilities(device_id,service_id,cve_id,is_kev,detected_at) VALUES(?,?,'CVE-2021-41773',1,'x')", (d, v))


def node(s, i, t=None): return call(s, "GET", "/api/graph/node", t or s.ann, query_string={"id": i})
def groups(n): return {g["title"]: [i["label"] for i in g["items"]] for g in n["groups"]}


# ── Graph ───────────────────────────────────────────────────────
def test_graph_joins_everything(srv):
    hits = call(srv, "GET", "/api/graph/search?q=fancy test", srv.ann).get_json()["data"]
    assert hits[0]["label"] == "Test Bear"
    n = node(srv, hits[0]["id"]).get_json()
    g = groups(n)
    assert g["Your devices with a CVE this exploits"] == ["web1"] and g["Exploits"] == ["CVE-2021-41773"] and g["Malware used"] == ["Test RAT"] and g["Techniques used"] == ["Exploit Things"]
    assert set(g["Indicators of the malware it uses"]) == {"1.2.3.4:443", "evil-login.example.net"}
    assert n["detail"]["description"] == "About it." and "Gone" not in json.dumps(n)
    assert groups(node(srv, "cve:CVE-2021-41773").get_json()) == {"Your devices": ["web1"], "Groups that exploit it": ["Test Bear"]}
    n = node(srv, "ioc:1.2.3.4:443").get_json()
    g = groups(n)
    assert g["Malware"] == ["Test RAT"] and g["Groups known to use this malware"] == ["Test Bear"] and set(g["Also at 1.2.3.4"]) == {"1.2.3.4", "http://1.2.3.4/a.sh"}
    assert {r["source"] for r in n["detail"]["reports"]} == {"ThreatFox", "blocklist.de"} and n["detail"]["score"] > 95
    assert groups(node(srv, "device:1").get_json())["Groups that exploit CVEs found here"] == ["Test Bear"]
    assert node(srv, "ioc:nothing.example").status_code == 404 and node(srv, "x").status_code == 404
    e = call(srv, "GET", "/api/graph/entities/intrusion-set", srv.ann).get_json()
    assert e["total"] == 1 and e["data"][0]["iocs"] == 2 and e["data"][0]["techniques"] == 1 and e["data"][0]["cves"] == 1
    # Malware ATT&CK does not know gets its own entry; "unknown" does not
    names = [x["label"] for x in call(srv, "GET", "/api/graph/entities/malware", srv.ann).get_json()["data"]]
    assert names == ["Test RAT", "Brand New Stealer"]


def test_graph_reload_keeps_links(srv):
    G = srv.knowledge
    before = {r["id"]: r["added_at"] for r in G.db.all("SELECT id, added_at FROM entities")}
    G.load(*srv.parse_attack({"objects": [BEAR, RAT, TECH, *FILL, *RELS[:3]]}))
    assert {r["id"]: r["added_at"] for r in G.db.all("SELECT id, added_at FROM entities WHERE source='MITRE ATT&CK'")}.items() <= before.items()
    assert G.entity_for_label("win.trat")["label"] == "Test RAT" and not G.db.one("SELECT 1 FROM relations WHERE id=?", (sid("relationship", 5),))
    with pytest.raises(ValueError):
        G.load([], [])


def test_team_records_join_but_samples_do_not(srv):
    ws, put = srv.netpulse.ws, lambda coll, item, seed=0: ws.db.tx()
    with ws.db.tx() as c:
        ws.put(c, "actors", {"id": "mine", "name": "Bear team (Test Bear)", "aliases": []}, "ann")
        ws.put(c, "actors", {"id": "sample", "name": "Test Bear", "aliases": []}, "ann", seed=1)
        ws.put(c, "cases", {"id": "c1", "title": "Break-in", "description": "Saw CVE-2021-41773", "linkedIOCs": [{"value": "1.2.3.4:443", "type": "IP"}]}, "ann")
        ws.put(c, "links", {"id": "l1", "src": "case:c1", "src_kind": "case", "src_label": "Break-in", "dst": BEAR["id"], "dst_kind": "intrusion-set", "dst_label": "Test Bear", "note": "Same tools"}, "ann")
    g = groups(node(srv, BEAR["id"]).get_json())
    assert g["Your notes on this actor"] == ["Bear team (Test Bear)"] and g["Linked by your team"] == ["Break-in"]
    assert groups(node(srv, "case:c1").get_json()) == {"Indicators": ["1.2.3.4:443"], "CVEs": ["CVE-2021-41773"], "Linked by your team": ["Test Bear"]}
    assert groups(node(srv, "actor:mine").get_json())["In MITRE ATT&CK"] == ["Test Bear"] and node(srv, "actor:sample").status_code == 404
    assert "Cases" in groups(node(srv, "ioc:1.2.3.4:443").get_json())
    assert call(srv, "GET", "/api/workspace/samples", srv.ann).get_json() == {"count": 1}
    assert call(srv, "DELETE", "/api/workspace/samples", srv.ann).get_json() == {"removed": 1}
    left = {i["id"] for i in call(srv, "GET", "/api/workspace?since=0", srv.ann).get_json()["items"] if not i.get("deleted")}
    assert "mine" in left and "sample" not in left


def test_bundle_is_valid_stix(srv):
    stix2 = pytest.importorskip("stix2")
    b = call(srv, "GET", f"/api/graph/bundle/{BEAR['id']}", srv.ann).get_json()
    p = stix2.parse(b, allow_custom=True)
    ids = {o.id for o in p.objects}
    assert all({o.source_ref, o.target_ref} <= ids for o in p.objects if o.type == "relationship")


# ── Tokens ──────────────────────────────────────────────────────
def token(srv, scope="read", **k): return call(srv, "POST", "/api/tokens", srv.boss, json={"name": f"t-{scope}", "scope": scope, **k}).get_json()["token"]


def test_tokens(srv):
    t = token(srv)
    B = {"Authorization": "Bearer " + t}
    ip = {"ip": "192.168.1.50", "host": "toob.lan"}
    assert call(srv, "GET", "/api/library/cves", headers=B, **ip).get_json()["total"] == 1
    assert call(srv, "GET", "/api/library/export/iocs.csv", headers=B, **ip).status_code == 200
    for m, p in (("GET", "/api/network/devices"), ("GET", "/api/workspace"), ("GET", "/api/tokens"), ("POST", "/api/import"), ("GET", "/api/audit"), ("POST", "/api/config"), ("GET", "/api/config")):
        assert call(srv, m, p, headers=B, json={}, **ip).status_code in (403, 404, 405), p
    assert call(srv, "GET", "/api/library/cves?key=" + t, **ip).status_code == 401              # ?key= only where nothing else is possible
    assert call(srv, "GET", "/blocklist/ips.txt?key=" + t, **ip).status_code == 200
    assert call(srv, "GET", "/blocklist/ips.txt?key=toob_wrong", **ip).status_code == 401 and call(srv, "GET", "/blocklist/ips.txt", **ip).headers["WWW-Authenticate"].startswith("Basic")
    listed = call(srv, "GET", "/api/tokens", srv.boss)
    assert t not in listed.text and listed.get_json()["data"][0]["last_ip"] == "192.168.1.50"
    db = srv.netpulse.db
    db._conn().execute("UPDATE api_tokens SET expires_at='2020-01-01'")
    assert call(srv, "GET", "/api/library/cves", headers=B, **ip).status_code == 401
    db._conn().execute("UPDATE api_tokens SET expires_at=NULL")
    call(srv, "DELETE", f"/api/tokens/{listed.get_json()['data'][0]['id']}", srv.boss)
    assert call(srv, "GET", "/api/library/cves", headers=B, **ip).status_code == 401


# ── Import ──────────────────────────────────────────────────────
@pytest.mark.parametrize("text,fmt,want", [
    ("# list\nhxxp://evil[.]example/a?b=1 seen from 8[.]8[.]4[.]4\nreport.pdf 10.0.0.1 " + "ab" * 32, "text", {"http://evil.example/a?b=1", "8.8.4.4", "ab" * 32}),
    ("indicator,malware,confidence\n45.9.9.9:8080,Remcos,90\nnope,,\nBad.Example.com,X,5\n", "CSV", {"45.9.9.9:8080", "bad.example.com"}),
    ('# "first_seen","sha256_hash","signature"\n"2026-01-01","' + "cd" * 32 + '","Lumma"\n', "CSV", {"cd" * 32}),
    (json.dumps({"type": "bundle", "objects": [{"type": "malware", "id": "malware--1", "name": "Qbot"}, {"type": "indicator", "id": "indicator--1", "confidence": 70, "pattern": "[file:hashes.'SHA-256' = '" + "ef" * 32 + "'] OR [domain-name:value = 'c2.example.net']"},
                {"type": "relationship", "relationship_type": "indicates", "source_ref": "indicator--1", "target_ref": "malware--1"}]}), "STIX", {"ef" * 32, "c2.example.net"}),
    (json.dumps({"response": [{"Event": {"info": "Phish", "date": "2026-02-02", "Tag": [{"name": 'misp-galaxy:malpedia="Emotet"'}], "Attribute": [
        {"type": "ip-dst|port", "value": "45.8.8.8|443", "to_ids": True}, {"type": "domain", "value": "context.example.com", "to_ids": False}, {"type": "filename|md5", "value": "a.exe|" + "a1" * 16, "to_ids": True}]}}]}), "MISP", {"45.8.8.8:443", "a1" * 16}),
    (json.dumps([{"ip": "45.7.7.7"}]), "JSON", {"45.7.7.7"})])
def test_reading_formats(srv, text, fmt, want):
    f, recs = sys.modules["exchange"].read(text)
    assert f == fmt and {r["value"] for r in recs} == want
    if fmt == "STIX":
        assert recs[0]["actor"] == "Qbot"
    if fmt == "MISP":
        assert recs[0]["actor"] == "Emotet" and recs[0]["first_seen"] == "2026-02-02"


def test_import(srv):
    p = call(srv, "POST", "/api/import", srv.ann, json={"text": "mine.example.com 45.1.1.1", "label": "Partner <b>", "preview": True}).get_json()
    assert p["found"] == 2 and srv.library.total("imported") == 0
    call(srv, "POST", "/api/import", srv.ann, json={"text": "mine.example.com 45.1.1.1", "label": "Partner", "severity": "High"})
    d = call(srv, "GET", "/api/library/iocs?sources=Imported", srv.ann).get_json()
    assert d["total"] == 2 and d["data"][0]["severity"] == "High" and d["data"][0]["notes"] == "Partner"
    assert call(srv, "POST", "/api/import", srv.ann, json={"text": "{broken"}).status_code == 400 and call(srv, "POST", "/api/import", srv.ann, json={"text": "nothing here"}).status_code == 400


# ── A little web server playing feeds, webhooks and an identity provider ──
class Web(http.server.BaseHTTPRequestHandler):
    pages, got = {}, []
    def _go(self, body=b""):
        Web.got.append((self.command, self.path, dict(self.headers), body))
        r = Web.pages.get(self.path.split("?")[0], (404, "no"))
        code, text = r(self, body) if callable(r) else r
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(text.encode())
    def do_GET(self): self._go()
    def do_POST(self): self._go(self.rfile.read(int(self.headers.get("Content-Length", 0))))
    def log_message(self, *a): pass


@pytest.fixture(scope="module")
def web():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def test_custom_feed(srv, web):
    Web.pages["/list.txt"] = lambda h, b: (200, "44.1.1.1\n44.1.1.2\n") if h.headers.get("X-Key") == "s3cret" else (403, "no")
    add = {"name": "My feed", "url": web + "/list.txt", "header_name": "X-Key", "header_value": "wrong", "label": "Botnet X", "severity": "High", "confidence": 80}
    r = call(srv, "POST", "/api/feeds/custom", srv.boss, json=add)
    fid = r.get_json()["id"]
    assert "403" in r.get_json()["error"]
    call(srv, "PATCH", f"/api/feeds/custom/{fid}", srv.boss, json={"header_value": "s3cret"})
    assert call(srv, "POST", f"/api/feeds/custom/{fid}", srv.boss).get_json() == {"found": 2}
    lst = call(srv, "GET", "/api/feeds/custom", srv.ann)
    assert "s3cret" not in lst.text and lst.get_json()["data"][0]["stored"] == 2
    d = call(srv, "GET", "/api/library/iocs?sources=My feed", srv.ann).get_json()
    assert d["total"] == 2 and d["data"][0]["actor"] == "Botnet X" and d["data"][0]["source"] == "My feed"
    assert call(srv, "GET", "/api/library/iocs", srv.ann).get_json()["total"] >= 7                     # part of the main list
    Web.pages["/list.txt"] = (200, "44.1.1.2\n")
    call(srv, "POST", f"/api/feeds/custom/{fid}", srv.boss)
    assert call(srv, "GET", "/api/library/iocs?sources=My feed&active=0", srv.ann).get_json()["total"] == 1
    # Private until it is marked for sharing
    ips = lambda: call(srv, "GET", "/blocklist/ips.txt", srv.ann).text.split()
    assert "44.1.1.2" not in ips()
    call(srv, "PATCH", f"/api/feeds/custom/{fid}", srv.boss, json={"share": True})
    assert "44.1.1.2" in ips()
    for bad in ({"url": "file:///etc/passwd"}, {"name": "ThreatFox"}, {"header_name": "a b"}, {"header_value": "x\r\nHost: y"}, {"hours": "x"}):
        assert call(srv, "PATCH", f"/api/feeds/custom/{fid}", srv.boss, json=bad).status_code == 400, bad
    call(srv, "DELETE", f"/api/feeds/custom/{fid}", srv.boss)
    assert call(srv, "GET", "/api/library/iocs?q=44.1.1.2", srv.ann).get_json()["total"] == 0


def test_blocklists_never_block_the_wrong_things(srv):
    srv.set_cache("threatfox", [tf(v, t="domain") for v in ("raw.githubusercontent.com", "github.io", "evil.github.io", "cdn.discordapp.com", "partner.example.com")] + [tf("192.168.1.1:80"), tf("8.8.8.8:53")])
    get = lambda k: [x for x in call(srv, "GET", f"/blocklist/{k}.txt", srv.ann).text.splitlines() if not x.startswith("#")]
    call(srv, "POST", "/api/exchange/allowlist", srv.boss, json={"text": "8.8.8.0/24, *.partner.example.com example.org"})
    d = get("domains")
    assert "evil.github.io" in d and "evil-login.example.net" in d and not {"raw.githubusercontent.com", "github.io", "cdn.discordapp.com", "partner.example.com", "bad.example.org"} & set(d)
    assert get("ips").count("1.2.3.4") == 1 and not {"192.168.1.1", "8.8.8.8", "45.1.1.1"} & set(get("ips"))
    assert "0.0.0.0 evil.github.io" in get("hosts") and get("urls") == ["http://1.2.3.4/a.sh"]
    assert call(srv, "GET", "/blocklist/ips.txt?severity=huge", srv.ann).status_code == 400


# ── TAXII and MISP, read by the standard clients ────────────────
@pytest.fixture(scope="module")
def live(srv):
    from waitress import create_server
    s = create_server(srv.app, host="127.0.0.1", port=0)
    threading.Thread(target=s.run, daemon=True).start()
    yield f"http://127.0.0.1:{s.effective_port}"
    s.close()


def test_taxii_client(srv, live):
    taxii = pytest.importorskip("taxii2client.v21")
    stix2 = pytest.importorskip("stix2")
    s = taxii.Server(live + "/taxii2/", user="any", password=token(srv))
    colls = {c.title: c for c in s.default.collections}
    assert len(colls) == 6 and all(c.can_read and not c.can_write for c in colls.values())
    c = colls["Indicators of compromise"]
    env = c.get_objects()
    objs = [stix2.parse(o, allow_custom=True) for o in env["objects"]]
    ind = [o for o in objs if o.type == "indicator"]
    assert len(ind) == srv.library._count("SELECT COUNT(*) n FROM indicators WHERE feed IN ('threatfox','urlhaus')") and "mine.example.com" not in json.dumps(env)
    assert any(o.type == "relationship" and o.target_ref == RAT["id"] for o in objs)
    # Page by page gives the same objects
    pages, nxt = [], None
    for _ in range(50):
        e = c.get_objects(limit=3, **({"next": nxt} if nxt else {}))
        assert len(e.get("objects", [])) <= 3
        pages += e.get("objects", [])
        nxt = e.get("next")
        if not e.get("more"):
            break
    assert {o["id"] for o in pages} == {o["id"] for o in env["objects"]}
    assert not c.get_objects(added_after=datetime.now(timezone.utc) + timedelta(hours=1)).get("objects")
    k = colls["Threat knowledge"]
    all_ = k.get_objects(limit=2000)
    assert {BEAR["id"], RAT["id"], sid("relationship", 1)} <= {o["id"] for o in all_["objects"]} and [o["id"] for o in k.get_object(BEAR["id"])["objects"]] == [BEAR["id"]]
    assert colls["Exploited vulnerabilities"].get_objects()["objects"][0]["name"] == "CVE-2021-41773"
    assert colls["Attacking IP addresses"].get_manifest()["objects"][0]["version"]


def test_taxii_reports_withdrawn_indicators(srv):
    g = lambda q="": call(srv, "GET", "/taxii2/toob/collections/attacking-ips/objects/" + q, srv.ann)
    last = g().headers["X-TAXII-Date-Added-Last"]
    srv.library.db._conn().execute("UPDATE indicators SET appeared_at='2026-01-01T00:00:00+00:00' WHERE feed='blocklist_de'")
    assert not g("?added_after=2026-06-01T00:00:00Z").get_json().get("objects")
    srv.set_cache("blocklist_de", [{"ip": "1.2.3.4"}])
    o, = g("?added_after=2026-06-01T00:00:00Z").get_json()["objects"]
    assert o["revoked"] and "5.6.7.8" in o["pattern"] and last


def test_misp_feed(srv):
    m = call(srv, "GET", "/misp/manifest.json", srv.ann).get_json()
    ev = {u: call(srv, "GET", f"/misp/{u}.json", srv.ann).get_json()["Event"] for u in m}
    vals = {a["value"]: a["type"] for e in ev.values() for a in e["Attribute"]}
    assert vals["1.2.3.4|443"] == "ip-dst|port" and vals["http://1.2.3.4/a.sh"] == "url" and "mine.example.com" not in vals
    assert len(call(srv, "GET", "/misp/hashes.csv", srv.ann).text.splitlines()) >= len(vals)
    pymisp = pytest.importorskip("pymisp")
    for e in ev.values():
        x = pymisp.MISPEvent(); x.from_dict(**e)
    f, recs = sys.modules["exchange"].read(json.dumps([{"Event": e} for e in ev.values()]))      # and TOOB reads its own
    assert f == "MISP" and "1.2.3.4:443" in {r["value"] for r in recs}


# ── Two-factor and single sign-on ───────────────────────────────
def test_totp_vector(srv):
    G = sys.modules["governance"]
    s = base64.b32encode(b"12345678901234567890").decode()
    assert [G.totp(s, t // 30) for t in (59, 1111111109, 20000000000)] == ["287082", "081804", "353130"]        # RFC 6238


def test_two_factor(srv):
    G = sys.modules["governance"]
    login = lambda **k: call(srv, "POST", "/api/auth/login", json={"username": "ann", "password": "password2", **k})
    secret = call(srv, "POST", "/api/auth/2fa/setup", srv.ann).get_json()["secret"]
    assert call(srv, "POST", "/api/auth/2fa/enable", srv.ann, json={"code": "000000"}).status_code == 400 and login().status_code == 200
    now = int(time.time()) // 30
    codes = call(srv, "POST", "/api/auth/2fa/enable", srv.ann, json={"code": G.totp(secret, now)}).get_json()["recovery"]
    assert login().get_json()["need_code"] and login(code=G.totp(secret, now)).status_code == 401              # each code works once
    assert login(code=G.totp(secret, now + 1)).status_code == 200
    assert login(code=codes[0]).status_code == 200 and login(code=codes[0]).status_code == 401
    for _ in range(5):
        login(code="123456")
    assert login(code=codes[1]).status_code == 429
    srv._failed_logins.clear()
    assert secret not in call(srv, "GET", "/api/auth/users", srv.boss).text
    assert call(srv, "POST", "/api/auth/2fa/disable", srv.ann, json={"password": "x"}).status_code == 401
    assert call(srv, "POST", "/api/auth/2fa/disable", srv.ann, json={"password": "password2"}).status_code == 200 and login().status_code == 200


def test_single_sign_on(srv, web):
    who = {"email": "kim@corp.example", "groups": ["TOOB-Admins"]}
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    state = {}
    def tok(h, body):
        q = parse_qs(body.decode())
        assert q["code_verifier"][0] and q["client_secret"][0] == "shh"
        return 200, json.dumps({"id_token": ".".join([b64({}), b64({"iss": web, "aud": "toob", "exp": time.time() + 60, "nonce": state["nonce"], **who}), "x"])})
    Web.pages.update({"/.well-known/openid-configuration": (200, json.dumps({"issuer": web, "authorization_endpoint": web + "/auth", "token_endpoint": web + "/token"})), "/token": tok})
    cfg = {"OIDC_ISSUER": web, "OIDC_CLIENT_ID": "toob", "OIDC_CLIENT_SECRET": "shh", "OIDC_ALLOWED": "@corp.example", "OIDC_OPERATORS": "toob-admins", "OIDC_NAME": "Corp"}
    r = call(srv, "POST", "/api/auth/sso/config", srv.boss, json=cfg)
    assert r.get_json()["on"] and "shh" not in r.text and call(srv, "GET", "/api/auth/status").get_json()["sso"] == "Corp"
    assert call(srv, "POST", "/api/auth/sso/config", srv.boss, json={"OIDC_ISSUER": "http://idp.example"}).status_code == 400
    call(srv, "POST", "/api/auth/sso/config", srv.boss, json=cfg)
    def go(cookie=True, **over):
        c = srv.app.test_client()
        r = c.get("/api/auth/sso/start", headers={"Host": "localhost:5000"})
        q = parse_qs(urlparse(r.headers["Location"]).query)
        assert q["code_challenge_method"] == ["S256"] and q["redirect_uri"] == ["http://localhost:5000/api/auth/sso/callback"]
        state["nonce"] = over.get("nonce", q["nonce"][0])
        c = c if cookie else srv.app.test_client()
        return c.get("/api/auth/sso/callback", query_string={"state": q["state"][0], "code": "c"}, headers={"Host": "localhost:5000"}).headers["Location"]
    loc = go()
    t = loc.split("#sso=")[1]
    d = call(srv, "POST", "/api/auth/sso/finish", json={"ticket": t}).get_json()
    assert d["username"] == "kim@corp.example" and d["role"] == "admin" and call(srv, "GET", "/api/tokens", d["token"]).status_code == 200
    assert call(srv, "POST", "/api/auth/sso/finish", json={"ticket": t}).status_code == 401
    assert "#sso-error=" in go(cookie=False) and "#sso-error=" in go(nonce="other")
    who.update(email="eve@else.example", groups=[]); assert "not%20on%20the%20list" in go()
    who.update(email="kim@corp.example", email_verified=False); assert "#sso-error=" in go()
    assert call(srv, "POST", "/api/auth/login", json={"username": "kim@corp.example", "password": "x"}).status_code == 401
    call(srv, "POST", "/api/auth/sso/config", srv.boss, json={"off": True})
    assert not call(srv, "GET", "/api/auth/status").get_json()["sso"]


# ── Rules, webhooks, audit log ──────────────────────────────────
def test_rules_and_webhooks(srv, web):
    G = sys.modules["governance"]
    Web.pages["/hook"] = (200, "ok"); Web.pages["/slack"] = (200, "ok")
    mk = lambda **k: call(srv, "POST", "/api/webhooks", srv.boss, json=k).get_json()["id"]
    h, sl = mk(name="SIEM", url=web + "/hook", kind="json", secret="k"), mk(name="Chat", url=web + "/slack", kind="slack")
    assert web not in call(srv, "GET", "/api/webhooks", srv.boss).text
    assert call(srv, "POST", f"/api/webhooks/{h}", srv.boss).get_json()["result"] == "OK"
    rule = lambda **k: call(srv, "POST", "/api/rules", srv.boss, json=k)
    assert rule(name="x", event="ioc", filter={}, actions=[{"do": "notify"}]).status_code == 400 and rule(name="x", event="kev", actions=[]).status_code == 400
    assert rule(name="Lumma", event="ioc", filter={"text": "lumma", "severity": "High"}, actions=[{"do": "notify"}, {"do": "webhook", "id": h}, {"do": "watch"}, {"do": "case"}]).status_code == 201
    rule(name="New KEV", event="kev", actions=[{"do": "webhook", "id": sl}]); rule(name="Watch", event="watchlist", actions=[{"do": "notify"}])
    rule(name="Device", event="device_new", actions=[{"do": "notify"}]); rule(name="Dev KEV", event="device_kev", actions=[{"do": "notify"}])
    G.run_rules()                                                       # nothing from before the rules existed
    assert not [n for n in call(srv, "GET", "/api/notices", srv.ann).get_json()["data"] if n["rule"] != "Watch"]
    Web.got.clear()
    srv.set_cache("threatfox", [tf("7.7.7.1:1", "Lumma"), tf("7.7.7.2:1", "Lumma"), tf("7.7.7.3:1", "Other")])
    srv.library.store("cisa_kev", [kev("CVE-2021-41773"), kev("CVE-2026-1111", name="Edge <bug>")])
    with srv.netpulse.db.tx() as c:
        d = c.execute("INSERT INTO devices(hostname,current_ip,first_seen,last_seen) VALUES('cam','10.0.0.9','x','x')").lastrowid
        v = c.execute("INSERT INTO services(device_id,port,protocol,state) VALUES(?,80,'tcp','open')", (d,)).lastrowid
        c.execute("INSERT INTO device_vulnerabilities(device_id,service_id,cve_id,is_kev,detected_at) VALUES(?,?,'CVE-2021-41773',1,'x')", (d, v))
    assert G.run_rules() == 4
    posts = {p: (hd, json.loads(b)) for _, p, hd, b in Web.got}
    hd, ev = posts["/hook"]
    assert ev["count"] == 2 and {x["value"] for x in ev["data"]} == {"7.7.7.1:1", "7.7.7.2:1"}
    import hashlib, hmac
    raw = next(b for _, p, _, b in Web.got if p == "/hook")
    assert hd["X-TOOB-Signature"] == "sha256=" + hmac.new(b"k", raw, hashlib.sha256).hexdigest() and "&lt;bug&gt;" in posts["/slack"][1]["text"]
    titles = [n["title"] for n in call(srv, "GET", "/api/notices", srv.ann).get_json()["data"]]
    assert "New device: cam" in titles and "CVE-2021-41773 on cam" in titles
    items = [(i["collection"], i["data"]) for i in srv.netpulse.ws.snapshot()["items"] if i["updated_by"].startswith("rule ")]
    assert sum(c == "watchlist" for c, _ in items) == 2 and next(d for c, d in items if c == "cases")["linkedIOCs"][0]["type"] == "IP"
    assert G.run_rules() == 1 and G.run_rules() == 0                    # the freshly watched values report once, then silence
    Web.pages["/hook"] = (404, "gone")
    assert call(srv, "POST", f"/api/webhooks/{h}", srv.boss).get_json()["result"] == "HTTP 404"


def test_audit_log(srv):
    get = lambda q="": call(srv, "GET", "/api/audit" + q, srv.boss).get_json()
    call(srv, "POST", "/api/auth/login", json={"username": "ann", "password": "wrong"})
    e = get()["data"][0]
    assert (e["action"], e["user"], e["result"]) == ("Signed in", "ann", "refused (401)")
    v = srv.netpulse.ws.snapshot()["items"]
    call(srv, "POST", "/api/workspace/sync", srv.ann, json={"changes": [{"collection": "cases", "id": "zz", "base_version": 0, "data": {"id": "zz", "title": "Night shift"}}]})
    assert get()["data"][0]["action"] == "Case added" and get()["data"][0]["target"] == "Night shift" and get()["data"][0]["user"] == "ann"
    acts = {x["action"] for x in get("?size=500")["data"]}
    assert {"API token created", "API token revoked", "Indicators imported", "Feed added", "Webhook added", "Rule ran", "Two-factor login turned on", "Data exported", "Not allowed", "Single sign-on settings changed", "Single sign-on failed"} <= acts, acts
    text = json.dumps(get("?size=500"))
    assert not [s for s in ("password1", "password2", "s3cret", "shh", "toob_") if s in text]
    assert call(srv, "GET", "/api/audit/verify", srv.boss).get_json()["ok"]
    assert call(srv, "GET", "/api/audit.csv?user=ann", srv.boss).text.count("\n") > 2
    db = srv.netpulse.db._conn()
    db.execute("UPDATE audit SET user='nobody' WHERE id=5")
    assert call(srv, "GET", "/api/audit/verify", srv.boss).get_json()["broken_at"] == 5
