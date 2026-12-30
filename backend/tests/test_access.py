"""Access rules for every API route."""
import importlib, re, shutil, sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
OURS = ("server", "desktop", "library", "library_api", "graph", "graph_api", "exchange", "governance", "cameras")


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    root = tmp_path_factory.mktemp("toob")
    shutil.copytree(BACKEND, root / "backend", ignore=shutil.ignore_patterns("data", "tests", "config.json", "__pycache__"))
    shutil.copytree(BACKEND.parent / "frontend", root / "frontend")
    sys.path.insert(0, str(root / "backend"))
    for m in [m for m in sys.modules if m in OURS or m.startswith("netpulse")]:
        del sys.modules[m]
    server = importlib.import_module("server")
    assert str(root) in server.__file__
    return server


def call(srv, method, path, token=None, ip="127.0.0.1", host="localhost:5000", **kw):
    h = {"Host": host, **kw.pop("headers", {})}
    if token:
        h["X-Auth-Token"] = token
    return srv.app.test_client().open(path, method=method, headers=h, environ_base={"REMOTE_ADDR": ip}, **kw)


def test_all(srv):
    mk = {"username": "boss", "password": "password1"}
    assert call(srv, "POST", "/api/auth/users", json=mk, ip="192.168.1.9").status_code == 403     # setup only on the server itself
    assert call(srv, "POST", "/api/auth/users", json=mk, host="evil.example").status_code == 403
    assert call(srv, "GET", "/api/iocs").status_code == 200
    assert call(srv, "GET", "/api/iocs", ip="192.168.1.9").status_code == 401
    assert call(srv, "POST", "/api/network/scans/trigger", json={"target": "10.0.0.1"}).status_code == 401
    boss = call(srv, "POST", "/api/auth/users", json=mk).get_json()["token"]
    call(srv, "POST", "/api/auth/users", boss, json={"username": "ann", "password": "password2", "role": "analyst"})
    ann = call(srv, "POST", "/api/auth/login", json={"username": "ann", "password": "password2"}).get_json()["token"]

    # Deny by default: walk every registered route without a token
    walked = 0
    for rule in srv.app.url_map.iter_rules():
        if not rule.rule.startswith(("/api/", *srv.MACHINE_PATHS)) or rule.endpoint in srv.PUBLIC_ENDPOINTS:
            continue
        walked += 1
        path = re.sub(r"<any\('?([\w-]+)[^>]*>", r"\1", rule.rule)
        for a in rule.arguments:
            path = path.replace(f"<{a}>", "1").replace(f"<int:{a}>", "1").replace(f"<path:{a}>", "x")
        for m in rule.methods - {"HEAD", "OPTIONS"}:
            assert call(srv, m, path, json={}).status_code == 401, (m, path)
    assert walked > 70

    for m, p in (("POST", "/api/network/scans/trigger"), ("GET", "/api/network/config"), ("POST", "/api/network/config"),
                 ("POST", "/api/config"), ("DELETE", "/api/network/devices/1"), ("PATCH", "/api/network/devices/1"),
                 ("GET", "/api/auth/users"), ("GET", "/api/audit"), ("GET", "/api/audit.csv"), ("GET", "/api/tokens"), ("POST", "/api/tokens"), ("POST", "/api/webhooks"),
                 ("GET", "/api/rules"), ("POST", "/api/rules"), ("POST", "/api/feeds/custom"), ("DELETE", "/api/feeds/custom/1"), ("POST", "/api/exchange/allowlist"),
                 ("GET", "/api/auth/sso/config"), ("POST", "/api/auth/sso/config"), ("POST", "/api/auth/users/boss/reset-2fa"), ("POST", "/api/network/scans/1/cancel")):
        assert call(srv, m, p, ann, json={}).status_code == 403, p
    for p in ("/api/network/devices", "/api/network/scans/status", "/api/network/passive", "/api/workspace", "/api/feed/feodo", "/api/graph/search?q=apt", "/api/feeds/custom", "/api/notices"):
        assert call(srv, "GET", p, ann).status_code == 200, p
    assert call(srv, "GET", "/api/network/config", boss).status_code == 200
    r = call(srv, "POST", "/api/network/scans/trigger", boss, json={"target": "8.8.8.8"})
    assert r.status_code == 400 and "public" in r.get_json()["error"]

    # Promotion / demotion applies to open sessions
    call(srv, "PATCH", "/api/auth/users/ann", boss, json={"role": "admin"})
    assert call(srv, "GET", "/api/network/config", ann).status_code == 200
    call(srv, "PATCH", "/api/auth/users/ann", boss, json={"role": "analyst"})
    assert call(srv, "GET", "/api/network/config", ann).status_code == 403

    # Account reset: local browser only, never cross-site or through the proxy
    rk = {"reset_key": "TOOB_RESET"}
    assert call(srv, "POST", "/api/auth/reset-users", json=rk, ip="10.0.0.4").status_code == 403
    assert call(srv, "POST", "/api/auth/reset-users", json=rk, host="toob.lan").status_code == 403
    assert call(srv, "POST", "/api/auth/reset-users", json=rk, headers={"Origin": "null"}).status_code == 403
    assert "Access-Control-Allow-Origin" not in call(srv, "GET", "/api/status", headers={"Origin": "https://evil.example"}).headers

    assert call(srv, "GET", "/").status_code == 200
    for p in ("/../backend/server.py", "/%2e%2e/backend/config.json", "/data/users.json"):
        assert call(srv, "GET", p).status_code == 404, p
    assert call(srv, "GET", "/api/cameras/image?url=http://169.254.169.254/").status_code == 401
