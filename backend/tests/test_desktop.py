"""Server log, and the window logic with a stand-in for pywebview."""
import json, logging, sys, types
import pytest
import desktop
from test_access import call
from test_platform import srv  # noqa: F401  (the running server)

def test_log_masks_keys_and_never_fails(tmp_path):
    config = {"NVD_API_KEY": "abcd-1234-efgh", "PORT": 5000, "HOST": "127.0.0.1", "CAMERA_KEYS": {"ny": "camera-key-99"}, "OIDC_CLIENT_SECRET": "sso-secret-1", "SHORT_KEY": "abc"}
    root = logging.getLogger(); before = root.handlers[:]
    mem = desktop.start_log(tmp_path, config)
    try:
        lg = logging.getLogger("t"); lg.setLevel(logging.INFO)
        lg.info("GET https://x/?key=abcd-1234-efgh and camera-key-99")
        try: raise ValueError("sso-secret-1 on 127.0.0.1")
        except ValueError: lg.exception("broken")
        text = json.dumps(mem.after(0)) + (tmp_path / "toob.log").read_text(encoding="utf-8")
        assert "•••" in (tmp_path / "toob.log").read_text(encoding="utf-8") and "127.0.0.1" in text and "Traceback" in text
        assert not any(k in text for k in ("abcd-1234-efgh", "camera-key-99", "sso-secret-1"))
        last = mem.after(0)[-1][0]
        assert mem.after(last) == [] and mem.after(last - 1)[0][0] == last
    finally:
        for h in root.handlers[:]:
            if h not in before: root.removeHandler(h); h.close()

def test_log_is_for_operators(srv):
    assert call(srv, "GET", "/api/log").status_code == 401 and call(srv, "GET", "/api/log", srv.ann).status_code == 403
    d = call(srv, "GET", "/api/log", srv.boss).get_json()
    assert d["file"].endswith("toob.log") and isinstance(d["lines"], list)

def test_second_start_only_from_this_computer(srv):
    assert call(srv, "POST", "/api/app/show").status_code == 403
    assert call(srv, "POST", "/api/app/show", headers={"X-TOOB-App": "1"}, ip="10.0.0.9").status_code == 403
    assert call(srv, "POST", "/api/app/show", headers={"X-TOOB-App": "1"}).get_json() == {"shown": False}      # no window here

class Hook(list):
    def __iadd__(self, f): self.append(f); return self
    def fire(self, *a): return [f(*a) for f in self]

def fake(play, fail=False):
    calls = []
    def create(title, url, js_api, **k):
        w = types.SimpleNamespace(events=types.SimpleNamespace(**{n: Hook() for n in ("loaded", "resized", "maximized", "restored", "closing")}), toggle_fullscreen=lambda: calls.append("full"), maximize=lambda: calls.append("max"), api=js_api, made=k)
        fake.w = w
        return w
    def start(**k):
        calls.append(k)
        if fail: raise RuntimeError("no WebView2")
        play(fake.w)
    return types.SimpleNamespace(settings={}, create_window=create, start=start), calls

def test_window_remembers_its_size(tmp_path):
    def play(w):
        w.events.loaded.fire(); w.events.restored.fire(); w.events.resized.fire(1200, 800)
        w.events.maximized.fire(); w.events.resized.fire(1920, 1080)
        w.api.fullscreen(True); w.events.resized.fire(2560, 1440); w.events.restored.fire(); w.api.fullscreen(True); w.api.fullscreen(False)
        assert w.events.closing.fire() == [None]
    web, calls = fake(play)
    assert desktop.run_window("http://localhost:1", tmp_path, lambda: True, lambda: None, lambda: web)
    assert json.loads((tmp_path / "window.json").read_text()) == {"w": 1200, "h": 800, "max": True}
    assert calls[1:] == ["full", "full", "max"] and calls[0]["private_mode"] is False and web.settings["ALLOW_FILE_URLS"] is False
    web, calls = fake(lambda w: None)
    desktop.run_window("x", tmp_path, lambda: True, lambda: None, lambda: web)
    assert (fake.w.made["width"], fake.w.made["maximized"]) == (1200, True)
    (tmp_path / "window.json").write_text('{"w": 1, "h": 99999, "max": 0}')
    desktop.run_window("x", tmp_path, lambda: True, lambda: None, lambda: web)
    assert (fake.w.made["width"], fake.w.made["height"]) == (900, 4000)

def test_closing_can_be_refused_and_failure_is_reported(tmp_path):
    out = []
    web, _ = fake(lambda w: out.extend(w.events.closing.fire()))
    desktop.run_window("x", tmp_path, lambda: False, lambda: None, lambda: web)
    assert out == [False] and not (tmp_path / "window.json").exists()
    web, _ = fake(None, fail=True)
    assert desktop.run_window("x", tmp_path, lambda: True, lambda: out.append("browser"), lambda: web) is False
    assert desktop.window is None and desktop.show_window() is False
    assert desktop.run_window("x", tmp_path, lambda: True, lambda: out.append("browser"), lambda: None) is False
    assert out == [False, "browser", "browser"]

def test_browser_opens_once_when_windows_is_stuck(tmp_path):
    import time
    out = []
    web, _ = fake(lambda w: None)
    stuck = lambda: time.sleep(.4) or web                                 # too late: the browser is open already
    assert desktop.run_window("x", tmp_path, lambda: True, lambda: out.append(1), stuck, patience=.1) is False and out == [1]

def test_closing_during_a_scan_asks(monkeypatch):
    asked = []
    monkeypatch.setattr(desktop, "ask", lambda t: asked.append(t) or False)
    db = lambda n: types.SimpleNamespace(one=lambda q: {"n": n})
    assert desktop.scan_warning(db(0)) and not asked
    assert not desktop.scan_warning(db(1)) and "scan" in asked[0]
