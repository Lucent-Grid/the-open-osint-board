"""Who may do what, who did what, and what happens by itself: API tokens,
two-factor login, single sign-on (OpenID Connect), the audit log, automation
rules and webhooks."""

import base64
import hashlib
import hmac
import io
import json
import logging
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlparse

import requests
from flask import Blueprint, Response, g, jsonify, request

import library as L
from netpulse.db import now_iso

log = logging.getLogger("toob.governance")
bp = Blueprint("governance", __name__, url_prefix="/api")
db = lib = ws = None
feed_status = None          # function returning {feed: {"status", "updated"}}

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, scope TEXT NOT NULL,
  created_by TEXT, created_at TEXT, expires_at TEXT, last_used TEXT, last_ip TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, user TEXT, ip TEXT, action TEXT NOT NULL, target TEXT DEFAULT '', result TEXT DEFAULT 'ok', chain TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit(user, id);
CREATE TABLE IF NOT EXISTS webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL, kind TEXT NOT NULL, secret TEXT DEFAULT '', last_at TEXT, last_result TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, enabled INTEGER DEFAULT 1, event TEXT NOT NULL, filter TEXT DEFAULT '{}', actions TEXT DEFAULT '[]',
  created_by TEXT, fired INTEGER DEFAULT 0, last_fired TEXT
);
CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, rule TEXT, title TEXT NOT NULL, body TEXT DEFAULT '', severity TEXT DEFAULT '', link TEXT DEFAULT ''
);
"""


def init(app, private_db, library, workspace, get_feed_status):
    global db, lib, ws, feed_status
    db, lib, ws, feed_status = private_db, library, workspace, get_feed_status
    db._conn().executescript(SCHEMA)
    app.register_blueprint(bp)


@bp.errorhandler(ValueError)
def _bad(e):
    return jsonify({"error": str(e) or "Not valid"}), 400


def _body():
    b = request.get_json(silent=True)
    return b if isinstance(b, dict) else {}


# ── Audit log ───────────────────────────────────────────────────
AUDIT_DAYS = 365


def _chain(prev, row):
    return hashlib.sha256("\x1f".join([prev, *(str(x) for x in row)]).encode()).hexdigest()


def audit(action, target="", user=None, result="ok", ip=None):
    """Each entry carries a hash over itself and the entry before, so a changed
    or removed line shows up in the check."""
    row = (now_iso(), user if user is not None else getattr(g, "user", ""), ip or request.remote_addr or "", action, str(target)[:500], result)
    with db.tx() as c:
        prev = c.execute("SELECT chain FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("INSERT INTO audit(ts,user,ip,action,target,result,chain) VALUES(?,?,?,?,?,?,?)", (*row, _chain(prev["chain"] if prev else "", row)))


def _audit_where():
    w, a = ["1=1"], []
    for k in ("user", "action"):
        if request.args.get(k):
            w.append(f"{k}=?"); a.append(request.args[k])
    if request.args.get("q"):
        w.append("(target LIKE ? OR action LIKE ? OR user LIKE ? OR ip LIKE ?)"); a += [f"%{request.args['q']}%"] * 4
    if request.args.get("days"):
        w.append("ts>=?"); a.append(L.day_ago(int(request.args["days"])))
    return " AND ".join(w), a


@bp.route("/audit")
def audit_list():
    w, a = _audit_where()
    size, off = min(500, request.args.get("size", 50, type=int)), max(0, request.args.get("offset", 0, type=int))
    return jsonify({"total": db.one(f"SELECT COUNT(*) n FROM audit WHERE {w}", a)["n"],
                    "data": db.all(f"SELECT id,ts,user,ip,action,target,result FROM audit WHERE {w} ORDER BY id DESC LIMIT ? OFFSET ?", (*a, size, off)),
                    "users": [r["user"] for r in db.all("SELECT DISTINCT user FROM audit ORDER BY user")]})


@bp.route("/audit.csv")
def audit_csv():
    import csv
    w, a = _audit_where()
    buf = io.StringIO()
    out = csv.writer(buf)
    out.writerow(["time", "user", "address", "action", "target", "result"])
    for r in db.all(f"SELECT * FROM audit WHERE {w} ORDER BY id", a):
        out.writerow([("'" + str(v)) if str(v)[:1] in "=+-@" and v else v for v in (r["ts"], r["user"], r["ip"], r["action"], r["target"], r["result"])])
    return Response(buf.getvalue(), mimetype="text/csv")


@bp.route("/audit/verify")
def audit_verify():
    prev, n = None, 0
    for r in db._conn().execute("SELECT * FROM audit ORDER BY id"):
        if prev is not None and r["chain"] != _chain(prev, (r["ts"], r["user"], r["ip"], r["action"], r["target"], r["result"])):
            return jsonify({"ok": False, "checked": n, "broken_at": r["id"], "time": r["ts"]})
        prev, n = r["chain"], n + 1
    return jsonify({"ok": True, "checked": n})


def purge():
    with db.tx() as c:
        c.execute("DELETE FROM audit WHERE ts<?", (L.day_ago(AUDIT_DAYS),))
        c.execute("DELETE FROM notices WHERE ts<?", (L.day_ago(90),))


# ── API tokens ──────────────────────────────────────────────────
# read:  search, totals, exports, graph, TAXII, MISP feed and block lists
# write: the same, plus importing indicators
SCOPES = ("read", "write")


def _digest(t):
    return hashlib.sha256(t.encode()).hexdigest()


def check_token(token, ip):
    if not (token or "").startswith("toob_"):
        return None
    r = db.one("SELECT * FROM api_tokens WHERE hash=?", (_digest(token),))
    if not r or (r["expires_at"] and r["expires_at"] < now_iso()):
        return None
    if not r["last_used"] or r["last_used"][:16] != now_iso()[:16]:
        with db.tx() as c:
            c.execute("UPDATE api_tokens SET last_used=?, last_ip=? WHERE id=?", (now_iso(), ip, r["id"]))
    return {"username": f"token {r['name']}", "role": "token", "scope": r["scope"]}


def token_may(scope, endpoint, method):
    part = (endpoint or "").split(".")[0]
    if endpoint == "exchange.import_":
        return scope == "write"
    if part in ("library", "knowledge") and (method in ("GET", "HEAD") or endpoint == "library.check"):
        return True
    return (endpoint or "").startswith(("exchange.taxii", "exchange.misp", "exchange.blocklist_file"))


@bp.route("/tokens", methods=["GET", "POST"])
def tokens():
    if request.method == "GET":
        return jsonify({"data": db.all("SELECT id,name,hint,scope,created_by,created_at,expires_at,last_used,last_ip FROM api_tokens ORDER BY id DESC")})
    b = _body()
    name, scope, days = re.sub(r"[<>]", "", str(b.get("name") or "")).strip()[:60], b.get("scope"), int(b.get("days") or 0)
    if not name or scope not in SCOPES or not 0 <= days <= 3650:
        raise ValueError("Give the token a name, a scope and a valid lifetime")
    token = "toob_" + secrets.token_urlsafe(32)
    exp = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds") if days else None
    with db.tx() as c:
        c.execute("INSERT INTO api_tokens(name,hash,hint,scope,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?)", (name, _digest(token), token[-4:], scope, g.user, now_iso(), exp))
    g.audit = f"{name} ({scope})"
    return jsonify({"token": token}), 201


@bp.route("/tokens/<int:tid>", methods=["DELETE"])
def token_delete(tid):
    r = db.one("SELECT name FROM api_tokens WHERE id=?", (tid,))
    if not r:
        return jsonify({"error": "Token not found"}), 404
    with db.tx() as c:
        c.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
    g.audit = r["name"]
    return jsonify({"message": "Token revoked"})


# ── Two-factor codes (RFC 6238) ─────────────────────────────────
def totp(secret, step):
    mac = hmac.new(base64.b32decode(secret), step.to_bytes(8, "big"), "sha1").digest()
    o = mac[-1] & 15
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 10**6:06d}"


def totp_ok(user, code):
    """Accepts the current code or its neighbours, each only once."""
    code, now = re.sub(r"\s", "", str(code or "")), int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if step > user.get("totp_last", 0) and hmac.compare_digest(totp(user["totp"], step), code):
            user["totp_last"] = step
            return True
    h = _digest(code.upper().replace("-", ""))
    if h in user.get("recovery", []):
        user["recovery"].remove(h)
        return True
    return False


def new_recovery_codes():
    codes = ["".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(10)) for _ in range(8)]
    return [f"{c[:5]}-{c[5:]}" for c in codes], [_digest(c) for c in codes]


def qr_svg(text):
    try:
        import segno
    except ImportError:
        return ""
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=5, border=3, xmldecl=False, svgns=True, light="#ffffff")
    return buf.getvalue().decode()


# ── Single sign-on (OpenID Connect, code flow with PKCE) ────────
class SSO:
    def __init__(self, get_config):
        self.cfg, self.pending, self.done, self._meta = get_config, {}, {}, None

    @property
    def on(self):
        c = self.cfg()
        return bool(c.get("OIDC_ISSUER") and c.get("OIDC_CLIENT_ID") and c.get("OIDC_ALLOWED"))

    def meta(self):
        iss = self.cfg()["OIDC_ISSUER"].rstrip("/")
        if urlparse(iss).scheme != "https" and urlparse(iss).hostname not in ("localhost", "127.0.0.1"):
            raise ValueError("The issuer address must use https")
        if not self._meta or self._meta[0] != iss or time.time() - self._meta[1] > 3600:
            r = requests.get(iss + "/.well-known/openid-configuration", timeout=15)
            r.raise_for_status()
            self._meta = (iss, time.time(), r.json())
        return self._meta[2]

    def start(self, redirect_uri):
        m, state, ver, nonce, cookie = self.meta(), *(secrets.token_urlsafe(32) for _ in range(4))
        self.pending = {k: v for k, v in self.pending.items() if v["t"] > time.time() - 600}
        self.pending[state] = {"t": time.time(), "ver": ver, "nonce": nonce, "cookie": cookie, "uri": redirect_uri}
        ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
        return m["authorization_endpoint"] + ("&" if "?" in m["authorization_endpoint"] else "?") + urlencode({
            "response_type": "code", "client_id": self.cfg()["OIDC_CLIENT_ID"], "redirect_uri": redirect_uri, "scope": "openid email profile",
            "state": state, "nonce": nonce, "code_challenge": ch, "code_challenge_method": "S256"}), cookie

    def finish(self, state, code, cookie):
        """→ (email, role). Raises ValueError with a message for the person."""
        p = self.pending.pop(state or "", None)
        if not p or p["t"] < time.time() - 600 or not hmac.compare_digest(p["cookie"], cookie or ""):
            raise ValueError("The sign-in took too long or was started in another browser. Try again.")
        c, m = self.cfg(), self.meta()
        r = requests.post(m["token_endpoint"], timeout=20, headers={"Accept": "application/json"}, data={
            "grant_type": "authorization_code", "code": code or "", "redirect_uri": p["uri"], "client_id": c["OIDC_CLIENT_ID"], "client_secret": c.get("OIDC_CLIENT_SECRET", ""), "code_verifier": p["ver"]})
        if not r.ok:
            raise ValueError(f"The identity provider refused the sign-in (HTTP {r.status_code}). Check the client ID and secret.")
        # Received straight from the provider over TLS, which OpenID Connect
        # accepts in place of checking the signature (Core 3.1.3.7, point 6)
        part = r.json().get("id_token", "").split(".")
        if len(part) != 3:
            raise ValueError("The identity provider sent no ID token")
        t = json.loads(base64.urlsafe_b64decode(part[1] + "=" * (-len(part[1]) % 4)))
        aud = t.get("aud")
        aud = aud if isinstance(aud, list) else [aud]
        if t.get("iss", "").rstrip("/") != m.get("issuer", "").rstrip("/") or c["OIDC_CLIENT_ID"] not in aud or t.get("exp", 0) < time.time() - 60 or t.get("nonce") != p["nonce"]:
            raise ValueError("The ID token is not valid for this TOOB server")
        email = str(t.get("email") or t.get("preferred_username") or "").strip().lower()
        if not re.fullmatch(r"[^\s@<>\"']+@[^\s@<>\"']+", email) or t.get("email_verified") is False:
            raise ValueError("The identity provider did not confirm an email address for you")
        names = lambda k: {x.strip().lower().lstrip("@") for x in re.split(r"[,;\s]+", c.get(k, "")) if x.strip()}
        allowed, groups = names("OIDC_ALLOWED"), {str(x).lower() for x in (t.get("groups") or []) if isinstance(t.get("groups"), list)}
        if not (email in allowed or email.split("@")[1] in allowed):
            raise ValueError(f"{email} is not on the list of people who may sign in here")
        ops = names("OIDC_OPERATORS")
        return email, "admin" if email in ops or groups & ops else "analyst"

    def ticket(self, payload):
        """One-time code that hands the session to the page after the redirect."""
        k = secrets.token_urlsafe(32)
        self.done = {a: b for a, b in self.done.items() if b[0] > time.time() - 120}
        self.done[k] = (time.time(), payload)
        return k

    def redeem(self, k):
        t = self.done.pop(k or "", None)
        return t[1] if t and t[0] > time.time() - 120 else None


# ── Webhooks ────────────────────────────────────────────────────
KINDS = ("json", "slack", "discord", "teams", "ntfy")


def _hook_out(h):
    return {"id": h["id"], "name": h["name"], "kind": h["kind"], "host": urlparse(h["url"]).hostname, "signed": bool(h["secret"]), "last_at": h["last_at"], "last_result": h["last_result"]}


def send(h, ev):
    title, body = ev["title"], ev.get("body", "")
    head, text = {"User-Agent": "TOOB"}, f"{title}\n{body}".strip()
    if h["kind"] == "slack":
        data = json.dumps({"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:3500]})
    elif h["kind"] == "discord":
        data = json.dumps({"content": text[:1900], "allowed_mentions": {"parse": []}})
    elif h["kind"] == "teams":
        data = json.dumps({"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
            "type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4",
            "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True}, {"type": "TextBlock", "text": body[:3000] or " ", "wrap": True}]}}]})
    elif h["kind"] == "ntfy":
        data = body or title
        head["Title"] = title.encode("ascii", "replace").decode().replace("\n", " ")[:200]
    else:
        data = json.dumps({"source": "The Open OSINT Board", "time": now_iso(), **ev})
    if h["kind"] != "ntfy":
        head["Content-Type"] = "application/json"
    if h["secret"]:
        head["X-TOOB-Signature"] = "sha256=" + hmac.new(h["secret"].encode(), data.encode(), "sha256").hexdigest()
    result = ""
    for wait in (0, 2, 6):
        time.sleep(wait)
        try:
            r = requests.post(h["url"], data=data.encode(), headers=head, timeout=15, allow_redirects=False)
            result = "OK" if r.status_code < 300 else f"HTTP {r.status_code}"
            if r.status_code < 500 and r.status_code != 429:
                break
        except requests.RequestException as e:
            result = f"Not reachable ({type(e).__name__})"
    with db.tx() as c:
        c.execute("UPDATE webhooks SET last_at=?, last_result=? WHERE id=?", (now_iso(), result, h["id"]))
    if result != "OK":
        log.warning(f"[webhook {h['name']}] {result}")
    return result


@bp.route("/webhooks", methods=["GET", "POST"])
def webhooks():
    if request.method == "GET":
        return jsonify({"data": [_hook_out(h) for h in db.all("SELECT * FROM webhooks ORDER BY name")]})
    b = _body()
    name, url, kind = re.sub(r"[<>]", "", str(b.get("name") or "")).strip()[:60], str(b.get("url") or "").strip(), b.get("kind")
    if not name or kind not in KINDS or not re.match(r"https?://[^\s/]+", url):
        raise ValueError("Give the webhook a name, a type and an address that starts with https://")
    with db.tx() as c:
        hid = c.execute("INSERT INTO webhooks(name,url,kind,secret) VALUES(?,?,?,?)", (name, url[:2000], kind, str(b.get("secret") or "")[:200])).lastrowid
    g.audit = f"{name} ({kind}, {urlparse(url).hostname})"
    return jsonify({"id": hid}), 201


@bp.route("/webhooks/<int:hid>", methods=["DELETE", "POST"])
def webhook_one(hid):
    h = db.one("SELECT * FROM webhooks WHERE id=?", (hid,))
    if not h:
        return jsonify({"error": "Webhook not found"}), 404
    g.audit = h["name"]
    if request.method == "DELETE":
        with db.tx() as c:
            c.execute("DELETE FROM webhooks WHERE id=?", (hid,))
        return jsonify({"message": "Webhook removed"})
    return jsonify({"result": send(h, {"event": "test", "title": "Test from The Open OSINT Board", "body": "This webhook works.", "severity": "Low", "data": {}})})


# ── Automation: when something happens, do something ────────────
EVENTS = {
    "watchlist": "A watched indicator is reported",
    "ioc": "New indicators match a filter",
    "kev": "A CVE is added to CISA's exploited list",
    "device_kev": "An actively exploited CVE is found on a device",
    "finding": "A serious weakness is found on a device",
    "device_new": "A new device joins the network",
    "feed_down": "A feed has not updated for a day",
}
ACTIONS = ("notify", "webhook", "case", "watch")


def _rule_fields(b):
    name = re.sub(r"[<>]", "", str(b.get("name") or "")).strip()[:80]
    event, flt, acts = b.get("event"), b.get("filter") or {}, b.get("actions") or []
    if not name or event not in EVENTS:
        raise ValueError("Give the rule a name and choose what it reacts to")
    flt = {k: str(flt[k]).strip()[:200] for k in ("type", "severity", "source", "text") if isinstance(flt, dict) and flt.get(k)}
    if flt.get("severity") and flt["severity"] not in L.SEVERITIES[1:]:
        raise ValueError("Unknown severity")
    if event == "ioc" and not flt:
        raise ValueError("Set at least one filter, otherwise every new indicator would match")
    clean = []
    for a in acts if isinstance(acts, list) else []:
        if a.get("do") not in ACTIONS or a["do"] == "webhook" and not db.one("SELECT id FROM webhooks WHERE id=?", (a.get("id"),)) or a["do"] == "watch" and event != "ioc":
            raise ValueError("One of the actions is not possible for this rule")
        clean.append({"do": a["do"], **({"id": a["id"]} if a["do"] == "webhook" else {})})
    if not clean:
        raise ValueError("Choose at least one action")
    return name, event, json.dumps(flt), json.dumps(clean)


@bp.route("/rules", methods=["GET", "POST"])
def rules():
    if request.method == "GET":
        return jsonify({"data": [{**r, "filter": json.loads(r["filter"]), "actions": json.loads(r["actions"])} for r in db.all("SELECT * FROM rules ORDER BY name")],
                        "events": EVENTS, "webhooks": [{"id": h["id"], "name": h["name"]} for h in db.all("SELECT id,name FROM webhooks ORDER BY name")]})
    f = _rule_fields(_body())
    _advance()                      # a new rule starts from now, not from history
    with db.tx() as c:
        rid = c.execute("INSERT INTO rules(name,event,filter,actions,created_by) VALUES(?,?,?,?,?)", (*f, g.user)).lastrowid
    g.audit = f[0]
    return jsonify({"id": rid}), 201


@bp.route("/rules/<int:rid>", methods=["PATCH", "DELETE"])
def rule_one(rid):
    r = db.one("SELECT * FROM rules WHERE id=?", (rid,))
    if not r:
        return jsonify({"error": "Rule not found"}), 404
    g.audit = r["name"]
    with db.tx() as c:
        if request.method == "DELETE":
            c.execute("DELETE FROM rules WHERE id=?", (rid,))
        elif isinstance(_body().get("enabled"), bool):
            c.execute("UPDATE rules SET enabled=? WHERE id=?", (int(_body()["enabled"]), rid))
            g.audit += " on" if _body()["enabled"] else " off"
        else:
            c.execute("UPDATE rules SET name=?,event=?,filter=?,actions=? WHERE id=?", (*_rule_fields(_body()), rid))
    return jsonify({"message": "Saved"})


@bp.route("/notices")
def notices():
    return jsonify({"data": db.all("SELECT * FROM notices WHERE id>? ORDER BY id DESC LIMIT 100", (request.args.get("since", 0, type=int),))})


_run_lock = threading.Lock()


def _marks():
    m = {"ioc": lib.db.one("SELECT COALESCE(MAX(id),0) n FROM indicators")["n"], "kev": sorted(k["cve_id"] for k in lib.kev())}
    for k, t in (("device_kev", "device_vulnerabilities"), ("finding", "findings"), ("device_new", "devices")):
        m[k] = db.one(f"SELECT COALESCE(MAX(id),0) n FROM {t}")["n"]
    return m


def _advance():
    if not db.get_setting("rule_marks"):
        db.set_setting("rule_marks", json.dumps(_marks()))


def _match(f, item):
    return ((not f.get("type") or item.get("type") == f["type"]) and (not f.get("severity") or L.rank(item.get("severity")) >= L.rank(f["severity"]))
            and (not f.get("source") or item.get("source") == f["source"]) and (not f.get("text") or f["text"].lower() in json.dumps(item, ensure_ascii=False).lower()))


def collect():
    """What happened since the last look → {event: [items]}"""
    old = json.loads(db.get_setting("rule_marks") or "null")
    new = _marks()
    if not old:
        db.set_setting("rule_marks", json.dumps(new))
        return {}
    dev = lambda r: r["hostname"] or r["current_ip"] or f"device {r['did']}"
    out = {"kev": [{"title": f"{k['cve_id']}: {k['name']}", "severity": "Critical", "value": k["cve_id"], "text": f"{k['vendor']} {k['product']}. {k['short_desc']}"}
                   for k in lib.kev() if k["cve_id"] not in set(old["kev"])] if old["kev"] else []}
    out["ioc"] = [lib.item(r) for r in lib.db.all(f"SELECT * FROM indicators WHERE id>? AND id<=? AND feed IN {L.quoted(L.IOC_FEEDS + ['malware_bazaar', 'openphish'])} LIMIT 200000", (old["ioc"], new["ioc"]))]
    out["device_kev"] = [{"title": f"{r['cve_id']} on {dev(r)}", "severity": "Critical", "value": r["cve_id"], "device": r["did"], "text": r["description"][:300]} for r in db.all(
        "SELECT v.cve_id, v.description, d.id did, d.hostname, d.current_ip FROM device_vulnerabilities v JOIN devices d ON d.id=v.device_id WHERE v.id>? AND v.id<=? AND v.is_kev=1 AND v.status='Open' GROUP BY v.cve_id, d.id",
        (old["device_kev"], new["device_kev"]))]
    out["finding"] = [{"title": f"{r['title']} on {dev(r)}", "severity": r["severity"], "device": r["did"], "text": r["detail"][:300]} for r in db.all(
        "SELECT f.title, f.severity, f.detail, d.id did, d.hostname, d.current_ip FROM findings f JOIN devices d ON d.id=f.device_id WHERE f.id>? AND f.id<=? AND f.status='Open' AND f.severity IN ('High','Critical')",
        (old["finding"], new["finding"]))]
    out["device_new"] = [{"title": f"New device: {dev(r)}", "severity": "Medium", "device": r["did"], "text": " ".join(x for x in (r["current_ip"], r["mac_address"], r["vendor"], r["os_guess"]) if x)} for r in db.all(
        "SELECT id did, hostname, current_ip, mac_address, vendor, os_guess FROM devices WHERE id>? AND id<=?", (old["device_new"], new["device_new"]))]
    seen = json.loads(db.get_setting("rule_watch_seen", "{}"))
    watched = [w["value"] for w in (json.loads(r["data"]) for r in db.all("SELECT data FROM workspace_items WHERE collection='watchlist' AND deleted=0")) if w.get("value")]
    hits = []
    for h in lib.check(watched):
        k = f"{h['source']} {h['value']}"
        if seen.get(k, "") < (h.get("appeared") or ""):
            seen[k] = h["appeared"]
            hits.append({**h, "title": f"{h['value']} reported by {h['source']}", "text": h.get("actor") or ""})
    out["watchlist"] = hits
    db.set_setting("rule_watch_seen", json.dumps(seen))
    down, was = [], set(json.loads(db.get_setting("rule_feeds_down", "[]")))
    day = (datetime.now(timezone.utc) - timedelta(hours=26)).isoformat()
    for k, v in feed_status().items():
        if v["updated"] and v["updated"] < day:
            down.append(k)
    out["feed_down"] = [{"title": f"{k} has not updated for a day", "severity": "Medium", "source": k, "text": "Look at Feed Status for the reason."} for k in down if k not in was]
    db.set_setting("rule_feeds_down", json.dumps(down))
    db.set_setting("rule_marks", json.dumps(new))
    return out


def run_rules():
    """Every minute: look for news and carry out the matching rules."""
    if not _run_lock.acquire(blocking=False):
        return 0
    try:
        rows = db.all("SELECT * FROM rules WHERE enabled=1")
        if not rows:
            if db.get_setting("rule_marks"):
                db.set_setting("rule_marks", "")        # the next rule starts fresh
            return 0
        news, fired = collect(), 0
        for r in rows:
            f = json.loads(r["filter"])
            items = [i for i in news.get(r["event"], []) if _match(f, i)]
            if items:
                try:
                    _fire(r, items)
                    fired += 1
                except Exception as e:
                    log.error(f"[rule {r['name']}] {type(e).__name__}: {e}")
        return fired
    finally:
        _run_lock.release()


def _fire(r, items):
    n = len(items)
    names = [i.get("title") or i["value"] for i in items]
    title = names[0] if n == 1 else f"{n:,} new indicators: {r['name']}" if r["event"] == "ioc" else f"{n} times: {EVENTS[r['event']].lower()}"
    body = (items[0].get("text") or items[0].get("actor") or "") if n == 1 else "\n".join(names[:20]) + (f"\nand {n - 20:,} more" if n > 20 else "")
    sev = max((i.get("severity") or "Unknown" for i in items), key=L.rank)
    link = f"device:{items[0]['device']}" if items[0].get("device") else f"cve:{items[0]['value']}" if r["event"] == "kev" else f"ioc:{items[0]['value']}" if items[0].get("value") else ""
    ev = {"event": r["event"], "rule": r["name"], "title": title, "body": body, "severity": sev, "count": n,
          "data": [{k: i[k] for k in ("value", "type", "source", "actor", "severity", "title", "device") if i.get(k)} for i in items[:200]]}
    done = []
    for a in json.loads(r["actions"]):
        if a["do"] == "notify":
            with db.tx() as c:
                c.execute("INSERT INTO notices(ts,rule,title,body,severity,link) VALUES(?,?,?,?,?,?)", (now_iso(), r["name"], title, body, sev, link))
        elif a["do"] == "webhook":
            h = db.one("SELECT * FROM webhooks WHERE id=?", (a["id"],))
            done.append(f"webhook {send(h, ev)}" if h else "webhook missing")
            continue
        elif a["do"] == "case":
            today = now_iso()[:10]
            iocs = [{k: i.get(k, "") for k in ("value", "type", "severity", "source", "actor", "firstSeen")} for i in items[:100] if r["event"] in ("ioc", "watchlist")]
            with db.tx() as c:
                ws.put(c, "cases", {"id": f"case-auto-{int(time.time() * 1000)}", "tlp": "TLP:AMBER", "title": title[:140], "severity": sev if sev != "Unknown" else "Medium", "status": "Active",
                                    "assignee": "", "created": today, "updated": today, "description": f"Opened by the rule \"{r['name']}\".\n\n{body}", "iocs": len(iocs), "linkedIOCs": iocs,
                                    "tasks": [], "tags": ["Automatic"]}, f"rule {r['name']}")
        elif a["do"] == "watch":
            have = {json.loads(x["data"]).get("value") for x in db.all("SELECT data FROM workspace_items WHERE collection='watchlist' AND deleted=0")}
            with db.tx() as c:
                for i in items[:50]:
                    if i["value"] not in have:
                        ws.put(c, "watchlist", {"id": "w-" + hashlib.sha1(i["value"].encode()).hexdigest()[:16], "value": i["value"], "type": i["type"], "label": r["name"], "addedAt": now_iso(), "hits": 0, "lastHit": None}, f"rule {r['name']}")
        done.append(a["do"])
    with db.tx() as c:
        c.execute("UPDATE rules SET fired=fired+1, last_fired=? WHERE id=?", (now_iso(), r["id"]))
    audit("Rule ran", f"{r['name']}: {title} ({', '.join(done)})", user=f"rule {r['name']}", ip="server")
