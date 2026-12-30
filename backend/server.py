"""
The Open OSINT Board: server
============================
Fetches the threat feeds, keeps them in the library (library.py), and serves
the dashboard and its API.

No key needed: NVD, CISA KEV, MITRE ATT&CK, OpenPhish, Feodo Tracker, SSL
Blacklist, DShield, blocklist.de, IPsum, CINS Score.
Free key needed: MalwareBazaar, ThreatFox, URLhaus (one abuse.ch account covers
all three) and AbuseIPDB. An NVD key is optional and only makes updates faster.
Keys are set on the Settings page or in backend/config.json.
"""

import base64
import csv
import json
import logging
import re
import time
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import quote as urlquote, urlparse

import requests
from flask import Flask, g, jsonify, redirect, request, send_from_directory
import hashlib, hmac, os, secrets, sys
from flask_cors import CORS
from apscheduler.schedulers.background import BackgroundScheduler

import cameras
import exchange
import governance
import graph_api
import library_api
from graph import LABEL_FEEDS, Graph, parse as parse_attack
from library import FEED_NAMES, INDICATOR_FEEDS, IP_FEEDS, Library, sev

import desktop
desktop.prepare() if __name__ == "__main__" else None
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("toob")

VERSION = "2.0.0"

# ── Config / API Keys ─────────────────────────────────────────────────────────
# From source, data lives in backend/. The packaged .exe unpacks its code to a
# temporary folder, so there it uses the folder the .exe is in: an existing
# backend/ next to it (keeps accounts and keys), otherwise TOOB_Data/.
if getattr(sys, "frozen", False):
    CODE_DIR = Path(sys._MEIPASS)
    _exe_dir = Path(sys.executable).resolve().parent
    HOME_DIR = _exe_dir / "backend" if (_exe_dir / "backend").is_dir() else _exe_dir / "TOOB_Data"
    HOME_DIR.mkdir(exist_ok=True)
    FRONTEND_DIR = CODE_DIR / "frontend"
    SEED_DIR = _exe_dir / "library"
else:
    CODE_DIR = HOME_DIR = Path(__file__).resolve().parent
    FRONTEND_DIR = CODE_DIR.parent / "frontend"
    SEED_DIR = CODE_DIR.parent / "library"

CONFIG_FILE = HOME_DIR / "config.json"
CONFIG = {
    "MALWAREBAZAAR_API_KEY": "",
    "THREATFOX_API_KEY":     "",
    "URLHAUS_API_KEY":       "",
    "NVD_API_KEY":           "",
    "ABUSEIPDB_API_KEY":     "",   # free at abuseipdb.com
    # 127.0.0.1 = this computer only. For a team, keep it and put an HTTPS
    # reverse proxy in front (see deploy/). 0.0.0.0 = plain HTTP to the whole LAN.
    "HOST": "127.0.0.1",
    "PORT": 5000,
}
if CONFIG_FILE.exists():
    try:
        CONFIG.update(json.loads(CONFIG_FILE.read_text()))
        log.info("Loaded config.json")
    except Exception as e:
        log.warning(f"config.json load error: {e}")

def save_config():
    CONFIG_FILE.write_text(json.dumps(CONFIG, indent=2))

DATA_DIR   = HOME_DIR / "data"   # backend/data/
DATA_DIR.mkdir(exist_ok=True)
server_log = desktop.start_log(DATA_DIR, CONFIG)     # Settings > Server log
USERS_FILE = DATA_DIR / "users.json"
TOKEN_FILE = DATA_DIR / "tokens.json"

TIMEOUT = 25

def hdrs(extra=None):
    h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
         "Accept": "application/json, text/plain, */*"}
    if extra:
        h.update(extra)
    return h

def get(url, timeout=TIMEOUT, extra_headers=None, **kw):
    try:
        r = requests.get(url, headers=hdrs(extra_headers), timeout=timeout, **kw)
        r.raise_for_status()
        return r
    except Exception as e:
        log.warning(f"GET {url[:80]} → {e}")
        return None

def post(url, data=None, json_body=None, extra=None, timeout=TIMEOUT, **kw):
    try:
        r = requests.post(url, headers=hdrs(extra), data=data, json=json_body,
                          timeout=timeout, **kw)
        r.raise_for_status()
        return r
    except Exception as e:
        log.warning(f"POST {url[:80]} → {e}")
        return None

# ── Cache ─────────────────────────────────────────────────────────────────────
FEEDS = ["malware_bazaar","urlhaus","threatfox","cisa_kev","feodo",
         "ssl_blacklist","nvd_cves","mitre_attack","openphish",
         "blocklist_de","dshield","ipsum","cinsscore","abuseipdb"]

cache = {k: {"data":[], "updated":None, "status":"pending", "count":0,
             "note":""} for k in FEEDS}
lock  = threading.Lock()

library = Library(DATA_DIR / "library.db", SEED_DIR, lambda: CONFIG.get("NVD_API_KEY", ""))
_etags = {}          # new ETags, saved once their download has been stored

def set_cache(key, data, status="ok", note=""):
    """Record the result of a fetch. Good data goes into the library; a failed
    or empty one never replaces what is already stored."""
    if data and status == "ok":
        try:
            added, updated = library.store(key, data)
            library.feed_state(key, "ok", note, ok=True)
            if key in _etags:
                library.set_etag(key, _etags.pop(key))
            if key in LABEL_FEEDS and added:
                knowledge.map_labels()
            log.info(f"[{key}] {len(data)} received: {added} new, {updated} changed")
        except Exception as e:
            log.error(f"[{key}] could not be stored: {e}")
            status, note, data = "error", str(e)[:200], []
    if not data or status != "ok":
        with lock:
            data = cache[key]["data"]
        if data and status == "needs_key":
            status, note = "indexed", "No API key. Showing the data saved earlier."
        library.feed_state(key, status, note, ok=status == "ok")
    with lock:
        cache[key].update(data=data, status=status, note=note, updated=library.feed(key)["ok_at"])

UNCHANGED = object()

def get_new(key, url, timeout=60):
    """Download only if the file changed since last time (HTTP ETag)."""
    etag = library.feed(key)["etag"]
    r = get(url, timeout=timeout, extra_headers={"If-None-Match": etag} if etag else None)
    if r is not None and r.status_code == 304:
        library.feed_state(key, "ok", get_cache(key)["note"], ok=True)
        with lock:
            cache[key].update(status="ok", updated=library.feed(key)["ok_at"])
        log.info(f"[{key}] No changes")
        return UNCHANGED
    if r is not None and r.headers.get("ETag"):
        _etags[key] = r.headers["ETag"]
    return r

def load_saved_feeds():
    """At start-up: show what the library already holds while feeds refresh."""
    knowledge.load_seed(SEED_DIR)
    knowledge.map_labels()
    for key in INDICATOR_FEEDS:
        old = {"abuseipdb": "abuseipdb_index.json", "openphish": "phishing_cache.json"}.get(key)
        if old and not library.total(key) and (DATA_DIR / old).exists():     # saved by versions before 3.3
            try:
                library.store(key, json.loads((DATA_DIR / old).read_text(encoding="utf-8")).get("data", []))
            except (OSError, ValueError) as e:
                log.warning(f"[{key}] {old}: {e}")
    for key in FEEDS:
        f = library.feed(key)
        data = (library.kev() if key == "cisa_kev" else library.techniques() if key == "mitre_attack" else [] if key == "nvd_cves"
                else library.recent(key, 100000 if key in IP_FEEDS else 1000))
        if data or f["ok_at"] or library.total(key):
            with lock:
                cache[key].update(data=data, status="ok" if f["ok_at"] else "indexed", updated=f["ok_at"],
                                  note="" if f["ok_at"] else "Saved data. The first check for updates is about to run.")

def get_cache(key):
    with lock:
        return dict(cache[key])

# ══════════════════════════════════════════════════════════════════════════════
# FETCHERS
# ══════════════════════════════════════════════════════════════════════════════

def _clean_key(key):
    """Strip whitespace, newlines, and any non-printable characters from API key."""
    return re.sub(r'\s+', '', (key or "")).strip()


def _hours_since(key):
    ok = library.feed(key)["ok_at"]
    return (datetime.now(timezone.utc) - datetime.fromisoformat(ok)).total_seconds() / 3600 if ok else 1e6

def abuse_export(host, key):
    """abuse.ch's "recent" CSV export (48 hours of samples, 30 days of URLs).
    Fills the gap after TOOB was off. The key is part of the address, so
    nothing here may log the address or the error text."""
    try:
        r = requests.get(f"https://{host}/v2/files/exports/{key}/recent.csv", headers=hdrs(), timeout=120)
        if not r.ok:
            log.warning(f"[{host}] recent export: HTTP {r.status_code}")
            return []
        names, rows = None, []
        for line in r.text.splitlines():
            if line.startswith("#"):
                if "," in line:
                    names = next(csv.reader([line.lstrip("# ")], skipinitialspace=True))
            elif line.strip():
                rows.append(line)
        if not names:
            return []
        return [dict(zip(names, (v.strip() for v in f))) for f in csv.reader(rows, skipinitialspace=True) if len(f) == len(names)]
    except Exception as e:
        log.warning(f"[{host}] recent export failed: {type(e).__name__}")
        return []


def fetch_malware_bazaar():
    log.info("[malware_bazaar] Fetching...")
    key = _clean_key(CONFIG.get("MALWAREBAZAAR_API_KEY",""))
    if not key:
        return set_cache("malware_bazaar", [], "needs_key", note="Requires free API key — see backend/config.json")
    if _hours_since("malware_bazaar") > 0.9:
        old = [{"sha256": r.get("sha256_hash",""), "md5": r.get("md5_hash",""), "file_name": r.get("file_name",""),
                "file_type": r.get("file_type_guess",""), "file_size": 0, "signature": r.get("signature","").replace("n/a","") or "Unknown",
                "tags": [], "first_seen": r.get("first_seen_utc",""), "reporter": r.get("reporter",""), "comment": "", "source": "MalwareBazaar"}
               for r in abuse_export("mb-api.abuse.ch", key)]
        if old:
            set_cache("malware_bazaar", old, note="API key")
    for selector in ("time", "100"):        # everything from the last hour, else the newest 100
        r = post("https://mb-api.abuse.ch/api/v1/", data={"query":"get_recent","selector":selector}, extra={"Auth-Key": key})
        try:
            body = r.json() if r else {}
        except ValueError:
            body = {}
        if body.get("data"):
            return set_cache("malware_bazaar", _norm_mb(body["data"]), note="API key")
    status = body.get("query_status", "")
    if status == "no_results":
        return set_cache("malware_bazaar", [], "ok", note="No recent samples")
    set_cache("malware_bazaar", [], "error", note=f"MalwareBazaar did not answer as expected ({status or 'no reply'}). Check the API key.")


def _norm_mb(samples):
    out = []
    for s in samples:
        out.append({
            "sha256":    s.get("sha256_hash",""),
            "md5":       s.get("md5_hash",""),
            "file_name": s.get("file_name",""),
            "file_type": s.get("file_type",""),
            "file_size": s.get("file_size",0),
            "signature": s.get("signature") or "Unknown",
            "tags":      s.get("tags") or [],
            "first_seen":s.get("first_seen",""),
            "reporter":  s.get("reporter",""),
            "comment":   s.get("comment",""),
            "source":    "MalwareBazaar",
        })
    return out


def fetch_urlhaus():
    log.info("[urlhaus] Fetching...")
    key = _clean_key(CONFIG.get("URLHAUS_API_KEY",""))
    if not key:
        return set_cache("urlhaus", [], "needs_key", note="Requires free API key — see backend/config.json")
    if _hours_since("urlhaus") > 24:
        old = [{"url": r.get("url",""), "url_status": r.get("url_status",""), "host": urlparse(r.get("url","")).hostname or "",
                "date_added": r.get("dateadded",""), "threat": r.get("threat",""),
                "tags": [t for t in r.get("tags","").split(",") if t and t != "None"], "reporter": r.get("reporter",""), "source": "URLhaus"}
               for r in abuse_export("urlhaus-api.abuse.ch", key)]
        if old:
            set_cache("urlhaus", old, note="API key")
    r = get("https://urlhaus-api.abuse.ch/v1/urls/recent/", extra_headers={"Auth-Key": key})
    try:
        urls = r.json().get("urls") if r else None
    except ValueError:
        urls = None
    if urls:
        return set_cache("urlhaus", _norm_uh(urls), note="API key")
    set_cache("urlhaus", [], "error", note="URLhaus did not answer as expected. Check the API key.")


def _norm_uh(urls):
    out = []
    for u in urls:
        out.append({
            "url":       u.get("url",""),
            "url_status":u.get("url_status",""),
            "host":      u.get("host",""),
            "date_added":u.get("date_added",""),
            "threat":    u.get("threat",""),
            "tags":      u.get("tags") or [],
            "reporter":  u.get("reporter",""),
            "source":    "URLhaus",
        })
    return out


def fetch_threatfox():
    log.info("[threatfox] Fetching...")
    key = _clean_key(CONFIG.get("THREATFOX_API_KEY",""))
    if not key:
        return set_cache("threatfox", [], "needs_key", note="Requires free API key — see backend/config.json")
    days = max(1, min(7, int(_hours_since("threatfox") // 24) + 2))     # 7 is the most ThreatFox allows
    r = post("https://threatfox-api.abuse.ch/api/v1/", json_body={"query":"get_iocs","days":days}, extra={"Auth-Key": key}, timeout=60)
    try:
        body = r.json() if r else {}
    except ValueError:
        body = {}
    if isinstance(body.get("data"), list) and body["data"]:
        return set_cache("threatfox", _norm_tf(body["data"]), note="API key")
    status = body.get("query_status", "")
    if status in ("no_result", "no_results"):
        return set_cache("threatfox", [], "ok", note="No recent IOCs")
    set_cache("threatfox", [], "error", note=f"ThreatFox did not answer as expected ({status or 'no reply'}). Check the API key.")


def _norm_tf(iocs):
    out = []
    for i in iocs:
        out.append({
            "id":            i.get("id",""),
            "ioc":           i.get("ioc",""),
            "ioc_type":      i.get("ioc_type",""),
            "ioc_type_desc": i.get("ioc_type_desc",""),
            "threat_type":   i.get("threat_type",""),
            "malware":       i.get("malware",""),
            "malware_alias": i.get("malware_alias",""),
            "confidence":    i.get("confidence_level",0),
            "first_seen":    i.get("first_seen",""),
            "last_seen":     i.get("last_seen",""),
            "reporter":      i.get("reporter",""),
            "tags":          i.get("tags") or [],
            "reference":     i.get("reference",""),
            "source":        "ThreatFox",
        })
    return out


def fetch_cisa_kev():
    log.info("[cisa_kev] Fetching...")
    r = get_new("cisa_kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if r is UNCHANGED:
        return
    if not r:
        set_cache("cisa_kev", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        vulns = r.json().get("vulnerabilities",[])
        vulns.sort(key=lambda x: x.get("dateAdded",""), reverse=True)
        out = []
        for v in vulns:
            out.append({
                "cve_id":          v.get("cveID",""),
                "vendor":          v.get("vendorProject",""),
                "product":         v.get("product",""),
                "name":            v.get("vulnerabilityName",""),
                "date_added":      v.get("dateAdded",""),
                "short_desc":      v.get("shortDescription",""),
                "action":          v.get("requiredAction",""),
                "due_date":        v.get("dueDate",""),
                "known_ransomware":v.get("knownRansomwareCampaignUse","Unknown"),
                "notes":           v.get("notes",""),
                "source":          "CISA KEV",
            })
        set_cache("cisa_kev", out)
    except Exception as e:
        log.error(f"[cisa_kev] {e}")
        set_cache("cisa_kev", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_feodo():
    log.info("[feodo] Fetching...")
    r = get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    if not r:
        set_cache("feodo", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        out = []
        for e in r.json():
            out.append({
                "ip":         e.get("ip_address",""),
                "port":       e.get("port",""),
                "status":     e.get("status",""),
                "malware":    e.get("malware",""),
                "first_seen": e.get("first_seen",""),
                "last_online":e.get("last_online",""),
                "country":    e.get("country",""),
                "hostname":   e.get("hostname",""),
                "as_number":  e.get("as_number",""),
                "as_name":    e.get("as_name",""),
                "source":     "Feodo Tracker",
            })
        set_cache("feodo", out)
    except Exception as e:
        log.error(f"[feodo] {e}")
        set_cache("feodo", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_ssl_blacklist():
    log.info("[ssl_blacklist] Fetching...")
    r = get("https://sslbl.abuse.ch/blacklist/sslblacklist.csv")
    if not r:
        set_cache("ssl_blacklist", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        lines = [l for l in r.text.splitlines() if l and not l.startswith("#")]
        out   = []
        for line in lines:
            parts = line.split(",")
            if len(parts) >= 3:
                out.append({"listed":parts[0].strip(),"sha1":parts[1].strip(),
                            "reason":parts[2].strip(),"source":"SSL Blacklist"})
        set_cache("ssl_blacklist", out)
    except Exception as e:
        log.error(f"[ssl_blacklist] {e}")
        set_cache("ssl_blacklist", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_nvd_cves():
    """Ask NVD only for CVEs added or changed since the last update. The very
    first run loads the library/ starter pack, or everything from NVD."""
    log.info("[nvd_cves] Checking for changes...")
    first, added, updated = not library.ready, 0, 0
    try:
        added, updated = library.sync_nvd()
        if library.ready:
            log.info(f"[nvd_cves] {added} new, {updated} changed")
            set_cache("nvd_cves", [], "ok")
    except Exception as e:
        log.error(f"[nvd_cves] {e}")
        set_cache("nvd_cves", [], "error", note=f"NVD could not be reached ({type(e).__name__}). The stored CVEs are still available.")
    if library.ready and (first or added or updated):
        netpulse.cor.refresh_all()      # known devices may be affected by the new CVEs


def fetch_mitre_attack():
    """MITRE ATT&CK techniques. The file is about 50 MB, so it is only
    downloaded again when it has changed."""
    log.info("[mitre_attack] Fetching...")
    if not knowledge.count():
        library.set_etag("mitre_attack", "")        # 3.x stored only the techniques
    for url in ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
                "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"):
        try:
            r = get_new("mitre_attack", url, timeout=180)
            if r is UNCHANGED:
                return
            if r and len(r.content) > 50_000:
                bundle = r.json()
                result = _parse_mitre_bundle(bundle)
                if result:
                    knowledge.load(*parse_attack(bundle))
                    return set_cache("mitre_attack", result)
        except Exception as e:
            log.warning(f"[mitre_attack] {url[:50]} failed: {e}")

    _etags.pop("mitre_attack", None)
    if library.total("mitre_attack"):
        return set_cache("mitre_attack", [], "error", note="ATT&CK could not be downloaded. Showing the stored version.")
    log.warning("[mitre_attack] All downloads failed — using built-in technique list")
    set_cache("mitre_attack", _builtin_mitre_techniques(),
              note="Built-in list (network issue prevented live download)")


def _parse_mitre_bundle(bundle):
    """Parse a MITRE ATT&CK STIX bundle into our technique format."""
    try:
        techniques = []
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern": continue
            if obj.get("x_mitre_deprecated") or obj.get("revoked"): continue
            att_id = url_ref = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    att_id  = ref.get("external_id", "")
                    url_ref = ref.get("url", "")
                    break
            if not att_id.startswith("T"): continue
            techniques.append({
                "id":             att_id,
                "name":           obj.get("name", ""),
                "tactics":        [k.get("phase_name","").replace("-"," ").title()
                                   for k in obj.get("kill_chain_phases", [])],
                "platforms":      obj.get("x_mitre_platforms", []),
                "description":    obj.get("description", "")[:300],
                "url":            url_ref,
                "is_subtechnique": "." in att_id,
                "source":         "MITRE ATT&CK",
            })
        techniques.sort(key=lambda x: x["id"])
        log.info(f"[mitre_attack] Parsed {len(techniques)} techniques from bundle")
        return techniques if techniques else None
    except Exception as e:
        log.error(f"[mitre_attack] Bundle parse error: {e}")
        return None


def _builtin_mitre_techniques():
    """
    Comprehensive built-in MITRE ATT&CK technique list.
    Used as fallback when all network sources fail.
    Covers all 14 tactics with the most common techniques.
    """
    techniques = [
        # Initial Access
        {"id":"T1566","name":"Phishing","tactics":["Initial Access"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may send phishing messages to gain access to victim systems.","url":"https://attack.mitre.org/techniques/T1566","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1566.001","name":"Phishing: Spearphishing Attachment","tactics":["Initial Access"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may send spearphishing emails with malicious attachments.","url":"https://attack.mitre.org/techniques/T1566/001","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1566.002","name":"Phishing: Spearphishing Link","tactics":["Initial Access"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may send spearphishing emails with malicious links.","url":"https://attack.mitre.org/techniques/T1566/002","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1190","name":"Exploit Public-Facing Application","tactics":["Initial Access"],"platforms":["Windows","Linux","macOS","Network"],"description":"Adversaries may attempt to exploit a weakness in an Internet-facing host.","url":"https://attack.mitre.org/techniques/T1190","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1133","name":"External Remote Services","tactics":["Initial Access","Persistence"],"platforms":["Windows","Linux","Containers","macOS"],"description":"Adversaries may leverage external-facing remote services to initially access a network.","url":"https://attack.mitre.org/techniques/T1133","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1078","name":"Valid Accounts","tactics":["Defense Evasion","Persistence","Privilege Escalation","Initial Access"],"platforms":["Windows","Azure AD","Office 365","SaaS","IaaS","Linux","macOS","Google Workspace","Containers","Network"],"description":"Adversaries may obtain and abuse credentials of existing accounts.","url":"https://attack.mitre.org/techniques/T1078","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1195","name":"Supply Chain Compromise","tactics":["Initial Access"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may manipulate products or delivery mechanisms prior to receipt.","url":"https://attack.mitre.org/techniques/T1195","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1091","name":"Replication Through Removable Media","tactics":["Initial Access","Lateral Movement"],"platforms":["Windows"],"description":"Adversaries may move onto systems via removable media.","url":"https://attack.mitre.org/techniques/T1091","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Execution
        {"id":"T1059","name":"Command and Scripting Interpreter","tactics":["Execution"],"platforms":["Windows","macOS","Linux","Network"],"description":"Adversaries may abuse command and script interpreters to execute commands.","url":"https://attack.mitre.org/techniques/T1059","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1059.001","name":"Command and Scripting Interpreter: PowerShell","tactics":["Execution"],"platforms":["Windows"],"description":"Adversaries may abuse PowerShell commands and scripts for execution.","url":"https://attack.mitre.org/techniques/T1059/001","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1059.003","name":"Command and Scripting Interpreter: Windows Command Shell","tactics":["Execution"],"platforms":["Windows"],"description":"Adversaries may abuse the Windows command shell for execution.","url":"https://attack.mitre.org/techniques/T1059/003","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1059.007","name":"Command and Scripting Interpreter: JavaScript","tactics":["Execution"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may abuse JavaScript for execution.","url":"https://attack.mitre.org/techniques/T1059/007","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1204","name":"User Execution","tactics":["Execution"],"platforms":["Linux","Windows","macOS"],"description":"An adversary may rely upon specific actions by a user to gain execution.","url":"https://attack.mitre.org/techniques/T1204","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1053","name":"Scheduled Task/Job","tactics":["Execution","Persistence","Privilege Escalation"],"platforms":["Windows","Linux","macOS","Containers"],"description":"Adversaries may abuse task scheduling functionality to facilitate execution.","url":"https://attack.mitre.org/techniques/T1053","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1047","name":"Windows Management Instrumentation","tactics":["Execution"],"platforms":["Windows"],"description":"Adversaries may abuse Windows Management Instrumentation (WMI) for execution.","url":"https://attack.mitre.org/techniques/T1047","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Persistence
        {"id":"T1547","name":"Boot or Logon Autostart Execution","tactics":["Persistence","Privilege Escalation"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may configure system settings to automatically execute a program.","url":"https://attack.mitre.org/techniques/T1547","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1543","name":"Create or Modify System Process","tactics":["Persistence","Privilege Escalation"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may create or modify system-level processes to repeatedly execute malicious payloads.","url":"https://attack.mitre.org/techniques/T1543","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1136","name":"Create Account","tactics":["Persistence"],"platforms":["Windows","macOS","Linux","Azure AD","Office 365","Google Workspace"],"description":"Adversaries may create an account to maintain access to victim systems.","url":"https://attack.mitre.org/techniques/T1136","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Privilege Escalation
        {"id":"T1068","name":"Exploitation for Privilege Escalation","tactics":["Privilege Escalation"],"platforms":["Linux","macOS","Windows","Containers"],"description":"Adversaries may exploit software vulnerabilities to elevate privileges.","url":"https://attack.mitre.org/techniques/T1068","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1055","name":"Process Injection","tactics":["Defense Evasion","Privilege Escalation"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may inject code into processes to evade process-based defenses.","url":"https://attack.mitre.org/techniques/T1055","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Defense Evasion
        {"id":"T1027","name":"Obfuscated Files or Information","tactics":["Defense Evasion"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may attempt to make an executable or file difficult to discover or analyze.","url":"https://attack.mitre.org/techniques/T1027","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1562","name":"Impair Defenses","tactics":["Defense Evasion"],"platforms":["Windows","macOS","Linux","Containers","IaaS","Network"],"description":"Adversaries may maliciously modify components of a victim environment.","url":"https://attack.mitre.org/techniques/T1562","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1070","name":"Indicator Removal","tactics":["Defense Evasion"],"platforms":["Linux","macOS","Windows","Containers","Network"],"description":"Adversaries may delete or modify artifacts generated within systems to remove evidence.","url":"https://attack.mitre.org/techniques/T1070","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1036","name":"Masquerading","tactics":["Defense Evasion"],"platforms":["Linux","macOS","Windows","Containers"],"description":"Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate.","url":"https://attack.mitre.org/techniques/T1036","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Credential Access
        {"id":"T1110","name":"Brute Force","tactics":["Credential Access"],"platforms":["Windows","Azure AD","Office 365","SaaS","IaaS","Linux","macOS","Google Workspace","Containers","Network"],"description":"Adversaries may use brute force techniques to gain access to accounts.","url":"https://attack.mitre.org/techniques/T1110","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1003","name":"OS Credential Dumping","tactics":["Credential Access"],"platforms":["Windows","Linux","macOS"],"description":"Adversaries may attempt to dump credentials to obtain account login information.","url":"https://attack.mitre.org/techniques/T1003","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1539","name":"Steal Web Session Cookie","tactics":["Credential Access"],"platforms":["Linux","macOS","Windows"],"description":"An adversary may steal web application or service session cookies.","url":"https://attack.mitre.org/techniques/T1539","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1621","name":"Multi-Factor Authentication Request Generation","tactics":["Credential Access"],"platforms":["Windows","Azure AD","Office 365","SaaS","IaaS","Linux","macOS","Google Workspace"],"description":"Adversaries may attempt to bypass MFA by generating repeated MFA requests.","url":"https://attack.mitre.org/techniques/T1621","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1557","name":"Adversary-in-the-Middle","tactics":["Credential Access","Collection"],"platforms":["Windows","macOS","Linux","Network"],"description":"Adversaries may intercept network traffic to capture or alter credentials.","url":"https://attack.mitre.org/techniques/T1557","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Discovery
        {"id":"T1082","name":"System Information Discovery","tactics":["Discovery"],"platforms":["Windows","IaaS","Linux","macOS","Network"],"description":"An adversary may attempt to get detailed information about the OS and hardware.","url":"https://attack.mitre.org/techniques/T1082","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1083","name":"File and Directory Discovery","tactics":["Discovery"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may enumerate files and directories to find specific information.","url":"https://attack.mitre.org/techniques/T1083","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1046","name":"Network Service Discovery","tactics":["Discovery"],"platforms":["Windows","IaaS","Linux","macOS","Containers","Network"],"description":"Adversaries may attempt to get a listing of services running on remote hosts.","url":"https://attack.mitre.org/techniques/T1046","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1018","name":"Remote System Discovery","tactics":["Discovery"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may attempt to get a listing of other systems by IP address, hostname, etc.","url":"https://attack.mitre.org/techniques/T1018","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Lateral Movement
        {"id":"T1021","name":"Remote Services","tactics":["Lateral Movement"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may use valid accounts to log into a service specifically designed to accept remote connections.","url":"https://attack.mitre.org/techniques/T1021","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1021.001","name":"Remote Services: Remote Desktop Protocol","tactics":["Lateral Movement"],"platforms":["Windows"],"description":"Adversaries may use RDP to log into a system.","url":"https://attack.mitre.org/techniques/T1021/001","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1570","name":"Lateral Tool Transfer","tactics":["Lateral Movement"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may transfer tools or files between systems in a compromised environment.","url":"https://attack.mitre.org/techniques/T1570","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Collection
        {"id":"T1005","name":"Data from Local System","tactics":["Collection"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may search local system sources to find files of interest.","url":"https://attack.mitre.org/techniques/T1005","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1074","name":"Data Staged","tactics":["Collection"],"platforms":["Windows","macOS","Linux"],"description":"Adversaries may stage collected data in a central location or directory.","url":"https://attack.mitre.org/techniques/T1074","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1056","name":"Input Capture","tactics":["Collection","Credential Access"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may use methods of capturing user input to obtain credentials.","url":"https://attack.mitre.org/techniques/T1056","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Command and Control
        {"id":"T1071","name":"Application Layer Protocol","tactics":["Command And Control"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may communicate using application layer protocols to avoid detection.","url":"https://attack.mitre.org/techniques/T1071","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1071.001","name":"Application Layer Protocol: Web Protocols","tactics":["Command And Control"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may communicate using HTTP/HTTPS to avoid detection.","url":"https://attack.mitre.org/techniques/T1071/001","is_subtechnique":True,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1090","name":"Proxy","tactics":["Command And Control"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may use a connection proxy to direct network traffic between systems.","url":"https://attack.mitre.org/techniques/T1090","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1105","name":"Ingress Tool Transfer","tactics":["Command And Control"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may transfer tools from an external system into a compromised environment.","url":"https://attack.mitre.org/techniques/T1105","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1573","name":"Encrypted Channel","tactics":["Command And Control"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may employ a known encryption algorithm to conceal command and control traffic.","url":"https://attack.mitre.org/techniques/T1573","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Exfiltration
        {"id":"T1041","name":"Exfiltration Over C2 Channel","tactics":["Exfiltration"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may steal data by exfiltrating it over an existing C2 channel.","url":"https://attack.mitre.org/techniques/T1041","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1048","name":"Exfiltration Over Alternative Protocol","tactics":["Exfiltration"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may steal data by exfiltrating it over a different protocol.","url":"https://attack.mitre.org/techniques/T1048","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1567","name":"Exfiltration Over Web Service","tactics":["Exfiltration"],"platforms":["Linux","macOS","Windows"],"description":"Adversaries may use an existing legitimate external web service to exfiltrate data.","url":"https://attack.mitre.org/techniques/T1567","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Impact
        {"id":"T1486","name":"Data Encrypted for Impact","tactics":["Impact"],"platforms":["Linux","macOS","Windows","IaaS"],"description":"Adversaries may encrypt data on target systems to interrupt availability (ransomware).","url":"https://attack.mitre.org/techniques/T1486","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1490","name":"Inhibit System Recovery","tactics":["Impact"],"platforms":["Windows","macOS","Linux","Network","Containers","IaaS"],"description":"Adversaries may delete or remove built-in data and turn off services to prevent recovery.","url":"https://attack.mitre.org/techniques/T1490","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1485","name":"Data Destruction","tactics":["Impact"],"platforms":["Windows","macOS","Linux","IaaS","Containers"],"description":"Adversaries may destroy data and files on specific systems or in large numbers.","url":"https://attack.mitre.org/techniques/T1485","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1498","name":"Network Denial of Service","tactics":["Impact"],"platforms":["Windows","Azure AD","Office 365","SaaS","IaaS","Linux","macOS","Google Workspace","Containers","Network"],"description":"Adversaries may perform Network Denial of Service (DoS) to degrade or block availability.","url":"https://attack.mitre.org/techniques/T1498","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1561","name":"Disk Wipe","tactics":["Impact"],"platforms":["Linux","macOS","Windows","Network"],"description":"Adversaries may wipe or corrupt raw disk data on specific systems.","url":"https://attack.mitre.org/techniques/T1561","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1499","name":"Endpoint Denial of Service","tactics":["Impact"],"platforms":["Windows","Azure AD","Office 365","SaaS","IaaS","Linux","macOS","Google Workspace","Containers","Network"],"description":"Adversaries may perform Endpoint Denial of Service (DoS) to degrade or block availability.","url":"https://attack.mitre.org/techniques/T1499","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Reconnaissance
        {"id":"T1595","name":"Active Scanning","tactics":["Reconnaissance"],"platforms":["PRE"],"description":"Adversaries may execute active reconnaissance scans to gather information.","url":"https://attack.mitre.org/techniques/T1595","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1592","name":"Gather Victim Host Information","tactics":["Reconnaissance"],"platforms":["PRE"],"description":"Adversaries may gather information about the victim's hosts.","url":"https://attack.mitre.org/techniques/T1592","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1589","name":"Gather Victim Identity Information","tactics":["Reconnaissance"],"platforms":["PRE"],"description":"Adversaries may gather information about the victim's identity that can be used for targeting.","url":"https://attack.mitre.org/techniques/T1589","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        # Resource Development
        {"id":"T1583","name":"Acquire Infrastructure","tactics":["Resource Development"],"platforms":["PRE"],"description":"Adversaries may buy, lease, or rent infrastructure that can be used during targeting.","url":"https://attack.mitre.org/techniques/T1583","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1584","name":"Compromise Infrastructure","tactics":["Resource Development"],"platforms":["PRE"],"description":"Adversaries may compromise third-party infrastructure that can be used during targeting.","url":"https://attack.mitre.org/techniques/T1584","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
        {"id":"T1588","name":"Obtain Capabilities","tactics":["Resource Development"],"platforms":["PRE"],"description":"Adversaries may buy and/or steal capabilities that can be used during targeting.","url":"https://attack.mitre.org/techniques/T1588","is_subtechnique":False,"source":"MITRE ATT&CK (built-in)"},
    ]
    techniques.sort(key=lambda x: x["id"])
    return techniques


def fetch_openphish():
    """
    OpenPhish Community Feed — no API key required.
    Tries 4 sources in order.
    Uses requests.get() directly (not get() helper) so 403s don't silently fail.
    """
    log.info("[openphish] Fetching...")

    SOURCES = [
        ("GitHub (refs)",  "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"),
        ("GitHub (main)",  "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"),
        ("OpenPhish www",  "https://www.openphish.com/feed.txt"),
        ("OpenPhish",      "https://openphish.com/feed.txt"),
    ]

    text = None
    for label, url in SOURCES:
        try:
            r = requests.get(url, timeout=20, headers={
                "User-Agent": "curl/7.88.1",  # plain curl UA avoids blocks
                "Accept":     "text/plain, */*",
            })
            log.info(f"[openphish] {label} → HTTP {r.status_code}")
            if r.status_code == 200 and r.text.strip():
                text = r.text
                log.info(f"[openphish] Got {len(r.text.splitlines())} lines from {label}")
                break
        except Exception as e:
            log.warning(f"[openphish] {label} failed: {e}")

    if not text:
        set_cache("openphish", [], "error",
                  note="OpenPhish could not be reached")
        return

    try:
        out   = []
        for line in text.splitlines():
            url_str = line.strip()
            if not url_str.startswith("http"):
                continue
            try:
                host = urlparse(url_str).netloc
            except Exception:
                host = ""
            out.append({
                "url":             url_str,
                "host":            host,
                "online":          "yes",
                "verified":        "yes",
                "target":          "",
                "source":          "OpenPhish",
            })

        set_cache("openphish", out)

    except Exception as e:
        log.error(f"[openphish] Parse error: {e}")
        set_cache("openphish", [], "error", note="OpenPhish's list could not be read")


def fetch_blocklist_de():
    """
    blocklist.de — German Fail2Ban reporting service.
    Collects SSH/RDP/Apache/FTP/mail attackers from European server farms.
    Free, no key. Updated every 30 min. ~17,000 IPs globally.
    """
    log.info("[blocklist_de] Fetching...")
    # 'all' list covers SSH, mail, apache, ftp, sip, bots, etc.
    r = get("https://lists.blocklist.de/lists/all.txt", timeout=30)
    if not r:
        set_cache("blocklist_de", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        lines = [l.strip() for l in r.text.splitlines()
                 if l.strip() and not l.startswith("#")]
        out = []
        for ip in lines:
            # Basic IPv4 validation
            parts = ip.split(".")
            if len(parts) == 4:
                out.append({
                    "ip":     ip,
                    "source": "blocklist.de",
                    "type":   "attacker",
                    "note":   "Fail2Ban reported attacker (SSH/Mail/Apache/FTP)",
                })
        set_cache("blocklist_de", out)
    except Exception as e:
        log.error(f"[blocklist_de] {e}")
        set_cache("blocklist_de", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_dshield():
    """SANS Internet Storm Center / DShield top attackers, with country codes.
    SANS locks out addresses that ask too often, so: every 6 hours, under our
    own name, and a day's pause if we are locked out."""
    until = library.db.get_setting("dshield_pause", "")
    if until > datetime.now(timezone.utc).isoformat():
        return set_cache("dshield", [], "error", note=DSHIELD_BLOCKED)
    log.info("[dshield] Fetching...")
    r = get("https://isc.sans.edu/api/sources/attacks/1000?json", timeout=40,
            extra_headers={"User-Agent": f"TOOB/{VERSION} (+https://github.com/Lucent-Grid/the-open-osint-board)"})
    if r is not None and "blockme" in r.url:
        library.db.set_setting("dshield_pause", (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat())
        return set_cache("dshield", [], "error", note=DSHIELD_BLOCKED)
    try:
        data = r.json() if r is not None else []
        entries = data if isinstance(data, list) else data.get("sources", [])
        out = []
        for e in entries:
            ip      = e.get("ip") or e.get("ipval") or e.get("source","")
            country = (e.get("country") or "").strip().upper()
            attacks = e.get("attacks") or e.get("count") or 0
            if ip:
                out.append({"ip": str(ip), "country": country[:2] if len(country) >= 2 else "", "attacks": int(attacks),
                            "source": "DShield/SANS", "type": "scanner", "note": f"SANS ISC honeypot — {attacks} attacks"})
    except Exception as e:
        log.error(f"[dshield] {type(e).__name__}: {e}")
        out = []
    if out:
        return set_cache("dshield", out)
    set_cache("dshield", [], "error", note="DShield could not be reached. TOOB tries again in 6 hours.")

DSHIELD_BLOCKED = ("SANS has temporarily locked out this network's IP address, usually for asking too often. TOOB pauses for a day "
                   "and then tries again. To have it lifted sooner, write to handlers@dshield.org.")


def fetch_ipsum():
    """
    IPsum — community-aggregated blocklist from 30+ sources.
    Plain text, one IP per line, updated daily.
    Covers IPs seen attacking honeypots internationally.
    Free, no key, hosted on GitHub.
    """
    log.info("[ipsum] Fetching...")
    # Level 3 = seen on 3+ different lists (good signal/noise ratio)
    r = get_new("ipsum", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt")
    if r is UNCHANGED:
        return
    if not r:
        set_cache("ipsum", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        lines = [l.strip() for l in r.text.splitlines()
                 if l.strip() and not l.startswith("#")]
        out = []
        for line in lines:
            # Format: IP\tHIT_COUNT
            parts = line.split("\t")
            ip    = parts[0].strip()
            hits  = int(parts[1].strip()) if len(parts) > 1 else 1
            if ip and "." in ip:
                out.append({
                    "ip":     ip,
                    "hits":   hits,
                    "source": "IPsum",
                    "type":   "blocklist",
                    "note":   f"Seen on {hits} threat lists",
                })
        set_cache("ipsum", out)
    except Exception as e:
        log.error(f"[ipsum] {e}")
        set_cache("ipsum", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_cinsscore():
    """
    CINS Score (Collective Intelligence Network Security) Army list.
    IPs with bad reputation from CINS sensors — global coverage.
    Free, no key, plain text.
    """
    log.info("[cinsscore] Fetching...")
    r = get("https://cinsscore.com/list/ci-badguys.txt", timeout=20)
    if not r:
        set_cache("cinsscore", [], "error", note="The source could not be reached or read. TOOB keeps trying.")
        return
    try:
        lines = [l.strip() for l in r.text.splitlines()
                 if l.strip() and not l.startswith("#") and "." in l]
        out = [{"ip": ip, "source": "CINS Score", "type": "bad_reputation",
                "note": "CINS Army bad reputation"}
               for ip in lines]
        set_cache("cinsscore", out)
    except Exception as e:
        log.error(f"[cinsscore] {e}")
        set_cache("cinsscore", [], "error", note="The source could not be reached or read. TOOB keeps trying.")


def fetch_abuseipdb():
    """
    AbuseIPDB blacklist — crowdsourced global attacker IPs.
    Free tier: up to 10,000 IPs at confidenceMinimum=90.
    Requires free API key from abuseipdb.com.
    """
    log.info("[abuseipdb] Fetching...")
    key = _clean_key(CONFIG.get("ABUSEIPDB_API_KEY", ""))
    if not key:
        set_cache("abuseipdb", [], "needs_key", note="Add a free AbuseIPDB key in Settings")
        return

    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": key, "Accept": "application/json",
                     "User-Agent": f"TOOB/{VERSION}"},
            params={"confidenceMinimum": 90, "limit": 10000},
            timeout=30,
        )

        if r.status_code == 401:
            set_cache("abuseipdb", [], "error",
                      note="AbuseIPDB: Invalid API key (401) — check config.json")
            log.error("[abuseipdb] 401 Unauthorized — check your API key")
            return

        if r.status_code == 429:
            set_cache("abuseipdb", [], "indexed", note="Daily limit reached. Showing the saved list.")
            return

        if r.status_code == 422:
            # Limit too high for plan — retry with lower limit
            log.warning("[abuseipdb] 422 — retrying with limit=1000")
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/blacklist",
                headers={"Key": key, "Accept": "application/json",
                         "User-Agent": f"TOOB/{VERSION}"},
                params={"confidenceMinimum": 90, "limit": 1000},
                timeout=30,
            )

        if not r.ok:
            set_cache("abuseipdb", [], "error", note=f"AbuseIPDB answered HTTP {r.status_code}")
            return

        body    = r.json()
        entries = body.get("data", [])
        out = []
        for e in entries:
            country = (e.get("countryCode") or "").strip().upper()
            out.append({
                "ip":         e.get("ipAddress", ""),
                "country":    country,
                "confidence": e.get("abuseConfidenceScore", 100),
                "last_seen":  (e.get("lastReportedAt") or "")[:10],
                "source":     "AbuseIPDB",
                "type":       "abusive",
                "note":       f"Confidence {e.get('abuseConfidenceScore', 100)}%",
            })

        set_cache("abuseipdb", out, note=f"{len(out)} IPs (live)")

    except Exception as e:
        log.error(f"[abuseipdb] {e}")
        set_cache("abuseipdb", [], "error", note=f"AbuseIPDB: {type(e).__name__}")


# ══════════════════════════════════════════════════════════════════════════════
# FLASK
# ══════════════════════════════════════════════════════════════════════════════

app  = Flask(__name__, static_folder=None)
app.json.sort_keys = False      # totals are sent largest first
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
# The dashboard is served by this server, so other websites get no access.
# "null" is what browsers send for the old double-clicked frontend/index.html.
CORS(app, resources={r"/api/*": {"origins": ["null", r"^http://(localhost|127\.0\.0\.1)(:\d+)?$"]}})

# ══════════════════════════════════════════════════════════════════════════════
# AUTH SYSTEM
# Users: backend/data/users.json  (PBKDF2-SHA256, 260k iterations)
# Tokens: backend/data/tokens.json (bearer tokens, 12h expiry)
# All /api routes need a login once an account exists; see _enforce_access()
# ══════════════════════════════════════════════════════════════════════════════

AUTH_ITERATIONS = 260_000

def _hash_password(plaintext, salt=None):
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", plaintext.encode(), salt, AUTH_ITERATIONS, 32)
    return salt.hex(), dk.hex()

def _verify_password(plaintext, salt_hex, stored_hash_hex):
    salt = bytes.fromhex(salt_hex)
    _, candidate = _hash_password(plaintext, salt)
    return hmac.compare_digest(candidate, stored_hash_hex)

def _load_users():
    if USERS_FILE.exists():
        try: return json.loads(USERS_FILE.read_text())
        except: pass
    return {}

def _save_users(users):
    USERS_FILE.write_text(json.dumps(users, indent=2))

def _no_users():
    return len(_load_users()) == 0

# In-memory token store
_tokens = {}

def _load_tokens():
    global _tokens
    if TOKEN_FILE.exists():
        try:
            raw = json.loads(TOKEN_FILE.read_text())
            now = datetime.now(timezone.utc).isoformat()
            _tokens = {k: v for k, v in raw.items() if v.get("expires","") > now}
        except: _tokens = {}

_token_lock = threading.Lock()

def _save_tokens():
    with _token_lock:
        TOKEN_FILE.write_text(json.dumps(dict(_tokens), indent=2))

def _new_token(username, role):
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
    _tokens[token] = {"username": username, "role": role, "expires": expires}
    _save_tokens()
    return token

def _validate_token(token):
    if not token or token not in _tokens:
        return None
    payload = _tokens[token]
    if payload.get("expires","") < datetime.now(timezone.utc).isoformat():
        _tokens.pop(token, None); _save_tokens()
        return None
    return payload

def _revoke_user_tokens(username):
    """Delete every active session token belonging to a user. Returns
    how many were revoked."""
    global _tokens
    to_delete = [t for t, v in _tokens.items() if v.get("username") == username]
    for t in to_delete:
        del _tokens[t]
    if to_delete:
        _save_tokens()
    return len(to_delete)

def _get_token():
    auth = request.headers.get("Authorization","")
    if auth.startswith("Bearer "): return auth[7:]
    return request.headers.get("X-Auth-Token","")

_load_tokens()

# ── Failed-login lockout ──────────────────────────────────────────
# Simple in-memory throttle: after too many failed attempts for a
# username in a short window, block further attempts for a cooldown
# period. Resets on a successful login or on server restart.
_failed_logins = {}  # username -> [timestamps]
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 600   # 10 minutes
LOGIN_LOCKOUT_SECONDS = 300  # 5 minutes

def _check_login_lockout(username):
    attempts = _failed_logins.get(username, [])
    now = time.time()
    attempts = [t for t in attempts if now - t < LOGIN_WINDOW_SECONDS]
    _failed_logins[username] = attempts
    if len(attempts) >= LOGIN_MAX_ATTEMPTS:
        oldest_relevant = attempts[-LOGIN_MAX_ATTEMPTS]
        remaining = LOGIN_LOCKOUT_SECONDS - (now - oldest_relevant)
        if remaining > 0:
            return f"Too many failed attempts. Try again in {int(remaining)+1}s."
    return None

def _record_failed_login(username):
    _failed_logins.setdefault(username, []).append(time.time())

def _clear_failed_logins(username):
    _failed_logins.pop(username, None)

# ── Access control (Operator = role "admin", Analyst = role "analyst") ──
# Every /api route needs a login once an account exists. Anything matched by
# OPERATOR_ONLY additionally needs the Operator role. New routes are therefore
# protected by default.
PUBLIC_ENDPOINTS = {
    "api_status", "api_auth_status", "api_auth_status_check", "api_auth_login", "api_auth_logout",
    "api_auth_create_user", "api_auth_reset_users",     # these check access themselves
    "api_sso_start", "api_sso_callback", "api_sso_finish",
    "app_show",                                         # only raises the window, and only from this computer
    "cameras.image",                                    # <img> tags cannot send a token; only serves known cameras
}
OPERATOR_ONLY = {
    ("api_config_set", "POST"), ("api_log", "GET"), ("api_sso_config", "GET"), ("api_sso_config", "POST"), ("api_2fa_reset", "POST"),
    ("cameras.keys", "POST"), ("cameras.keys", "DELETE"), ("cameras.refresh", "POST"),
    ("netpulse.config", "GET"), ("netpulse.config", "POST"),
    ("netpulse.scan_trigger", "POST"), ("netpulse.scan_cancel", "POST"),
    ("netpulse.device_update", "PATCH"), ("netpulse.device_delete", "DELETE"),
}

def _is_local():
    """True only for a browser on the server itself. Requests relayed by the
    reverse proxy carry the real client address (see run_server)."""
    host = (urlparse("//" + request.host).hostname or "").lower()
    return request.remote_addr in ("127.0.0.1", "::1") and host in ("localhost", "127.0.0.1", "::1")

def _current_user():
    p = _validate_token(_get_token())
    return p["username"] if p else "local"

# Addresses for other programs. They need an API token (or a login).
MACHINE_PATHS = ("/taxii2", "/misp/", "/blocklist/")

def _api_token():
    """A token from the Authorization header (Bearer, or as Basic password for
    TAXII and MISP clients), or ?key= where a device can only fetch an address."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Basic "):
        try:
            return base64.b64decode(auth[6:]).decode().partition(":")[2]
        except (ValueError, UnicodeDecodeError):
            return ""
    if auth.startswith("Bearer toob_"):
        return auth[7:]
    return request.args.get("key", "") if request.path.startswith(("/misp/", "/blocklist/")) else ""

def _needs_operator(endpoint, method):
    if (endpoint, method) in OPERATOR_ONLY:
        return True
    if endpoint.startswith("governance."):
        return endpoint != "governance.notices"
    return endpoint in ("exchange.custom_add", "exchange.custom_one") or endpoint == "exchange.allowlist_api" and method == "POST"

@app.before_request
def _enforce_access():
    g.user, g.audit = "", ""
    machine = request.path.startswith(MACHINE_PATHS)
    if request.method == "OPTIONS" or not (request.path.startswith("/api/") or machine):
        return None
    payload = _validate_token(_get_token())
    if payload:
        g.user = payload["username"]
    if request.endpoint in PUBLIC_ENDPOINTS or not request.endpoint:
        return None
    if not payload:
        given = _api_token()
        tok = governance.check_token(given, request.remote_addr) if given else None
        if tok:
            g.user = tok["username"]
            if governance.token_may(tok["scope"], request.endpoint, request.method):
                return None
            return jsonify({"error": "This API token may not do that"}), 403
    operator_only = _needs_operator(request.endpoint, request.method)
    if not payload:
        if _no_users() and _is_local() and not operator_only and not machine:
            g.user = "local"
            return None     # first run, before an account exists
        resp = jsonify({"error": "Login required" if not machine else "An API token is required. Create one in TOOB under Integrations."})
        resp.status_code = 401
        if machine:
            resp.headers["WWW-Authenticate"] = 'Basic realm="TOOB"'
        return resp
    if operator_only and payload.get("role") != "admin":
        return jsonify({"error": "This action needs the Operator (admin) role"}), 403
    return None

# What goes into the audit log, in words. Reading pages is not logged;
# downloads, changes and anything about access are.
AUDITED = {
    "api_auth_login": "Signed in", "api_auth_logout": "Signed out", "api_auth_create_user": "Account created", "api_auth_delete_user": "Account deleted",
    "api_auth_update_user": "Account changed", "api_auth_change_password": "Password changed", "api_auth_revoke_user": "Sessions ended", "api_auth_reset_users": "All accounts reset",
    "api_2fa_enable": "Two-factor login turned on", "api_2fa_disable": "Two-factor login turned off", "api_2fa_reset": "Two-factor login reset", "api_sso_config": "Single sign-on settings changed",
    "api_config_set": "API keys changed", "netpulse.config": "Network settings changed", "netpulse.scan_trigger": "Scan started", "netpulse.scan_cancel": "Scan cancelled",
    "netpulse.device_update": "Device changed", "netpulse.device_delete": "Device removed", "netpulse.vuln_triage": "CVE triaged", "netpulse.finding_triage": "Finding triaged",
    "netpulse.device_escalate": "Case opened from device", "netpulse.device_export": "Device exported", "library.export": "Data exported", "knowledge.bundle": "Profile exported",
    "exchange.import_": "Indicators imported", "netpulse.ws_samples": "Samples removed", "exchange.custom_add": "Feed added", "exchange.custom_one": "Feed changed", "exchange.allowlist_api": "Never-block list changed",
    "governance.tokens": "API token created", "governance.token_delete": "API token revoked", "governance.webhooks": "Webhook added", "governance.webhook_one": "Webhook changed",
    "cameras.keys": "Camera key changed",
    "governance.rules": "Rule added", "governance.rule_one": "Rule changed", "governance.audit_csv": "Audit log exported",
}
AUDIT_GET = {"library.export", "knowledge.bundle", "netpulse.device_export", "governance.audit_csv"}

@app.after_request
def _audit(resp):
    try:
        ep, code = request.endpoint, resp.status_code
        if ep == "netpulse.ws_sync" and code < 400:
            _audit_workspace(resp)
        elif ep in AUDITED and (request.method not in ("GET", "HEAD", "OPTIONS") or ep in AUDIT_GET) and not (ep == "exchange.import_" and not g.audit and code < 400):
            what = AUDITED[ep]
            if request.method == "DELETE" and ep in ("exchange.custom_one", "governance.webhook_one", "governance.rule_one"):
                what = what.replace("changed", "removed")
            if ep == "governance.webhook_one" and request.method == "POST":
                what = "Webhook tested"
            if ep == "exchange.custom_one" and request.method == "POST":
                what = "Feed fetched"
            target = g.audit or " ".join(str(v) for v in (request.view_args or {}).values())
            governance.audit(what, target, result="ok" if code < 400 else f"refused ({code})")
        elif code == 403 and request.path.startswith("/api/"):
            governance.audit("Not allowed", f"{request.method} {request.path}", result="refused (403)")
    except Exception as e:
        log.error(f"[audit] {type(e).__name__}: {e}")       # never break the request itself
    return resp

def _audit_workspace(resp):
    done = {(r["collection"], r["id"]) for r in (resp.get_json() or {}).get("results", []) if r.get("ok")}
    names = {"actors": "Actor", "campaigns": "Campaign", "cases": "Case", "reports": "Report", "customIOCs": "Own IOC", "watchlist": "Watchlist entry", "links": "Link"}
    for ch in (request.get_json(silent=True) or {}).get("changes", [])[:50]:
        key = (ch.get("collection"), str(ch.get("id")))
        if key in done and key[0] in names:
            d = ch.get("data") or {}
            title = d.get("title") or d.get("name") or d.get("value") or (f"{d.get('src_label', '')} and {d.get('dst_label', '')}" if key[0] == "links" else "") or key[1]
            governance.audit(names[key[0]] + (" deleted" if ch.get("data") is None else " changed" if ch.get("base_version") else " added"), title)

@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp

@app.route("/")
def index_page():
    resp = send_from_directory(FRONTEND_DIR, "index.html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/<path:filename>")
def frontend_file(filename):
    if filename.startswith("api/"):
        return jsonify({"error": "Not found"}), 404
    resp = send_from_directory(FRONTEND_DIR, filename)
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/api/auth/status")
def api_auth_status():
    no_users = _no_users()
    payload  = _validate_token(_get_token())
    return jsonify({
        "auth_required": not no_users,
        "authenticated": bool(payload) or no_users,
        "username":      payload["username"] if payload else "",
        "role":          payload["role"]     if payload else "",
        "no_users":      no_users,
        "sso":           (CONFIG.get("OIDC_NAME") or "single sign-on") if sso.on and not no_users else "",
    })

@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    data     = request.get_json() or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    locked_msg = _check_login_lockout(username)
    if locked_msg:
        return jsonify({"error": locked_msg}), 429

    users = _load_users()
    user  = users.get(username)
    g.user, g.audit = username, "password"
    if not user or not user.get("hash") or not _verify_password(password, user["salt"], user["hash"]):
        _record_failed_login(username)
        log.warning(f"[auth] Failed login: {username}")
        return jsonify({"error": "Invalid username or password"}), 401
    if user.get("totp"):
        g.audit = "password and code"
        if not data.get("code"):
            return jsonify({"error": "Enter the code from your authenticator app", "need_code": True}), 401
        if not governance.totp_ok(user, data["code"]):
            _record_failed_login(username)
            return jsonify({"error": "That code is not valid. Codes change every 30 seconds.", "need_code": True}), 401

    _clear_failed_logins(username)
    user["last_login"] = datetime.now(timezone.utc).isoformat()
    users[username] = user
    _save_users(users)
    token = _new_token(username, user.get("role","analyst"))
    log.info(f"[auth] Login: {username}")
    return jsonify({"token": token, "username": username, "role": user.get("role","analyst")})

# ── Two-factor login ──────────────────────────────────────────────
_totp_setup = {}        # username -> secret waiting for its first code

@app.route("/api/auth/2fa", methods=["GET"])
def api_2fa_status():
    u = _load_users().get(g.user) or {}
    return jsonify({"on": bool(u.get("totp")), "recovery_left": len(u.get("recovery", [])), "possible": bool(u.get("hash"))})

@app.route("/api/auth/2fa/setup", methods=["POST"])
def api_2fa_setup():
    u = _load_users().get(g.user)
    if not u or not u.get("hash") or u.get("totp"):
        return jsonify({"error": "Two-factor login is already on, or this account signs in elsewhere"}), 400
    secret = base64.b32encode(os.urandom(20)).decode()
    _totp_setup[g.user] = secret
    uri = f"otpauth://totp/TOOB:{urlquote(g.user)}?secret={secret}&issuer=TOOB"
    return jsonify({"secret": secret, "uri": uri, "qr": governance.qr_svg(uri)})

@app.route("/api/auth/2fa/enable", methods=["POST"])
def api_2fa_enable():
    users = _load_users()
    u, secret = users.get(g.user), _totp_setup.get(g.user)
    if not u or not secret:
        return jsonify({"error": "Start the setup again"}), 400
    trial = {**u, "totp": secret, "recovery": []}
    if not governance.totp_ok(trial, (request.get_json(silent=True) or {}).get("code")):
        return jsonify({"error": "That code is not valid. Check that your phone's clock is right."}), 400
    codes, trial["recovery"] = governance.new_recovery_codes()
    users[g.user] = trial
    _save_users(users)
    _totp_setup.pop(g.user, None)
    return jsonify({"recovery": codes})

@app.route("/api/auth/2fa/disable", methods=["POST"])
def api_2fa_disable():
    users = _load_users()
    u = users.get(g.user)
    locked = _check_login_lockout(g.user)
    if locked:
        return jsonify({"error": locked}), 429
    if not u or not u.get("hash") or not _verify_password((request.get_json(silent=True) or {}).get("password") or "", u["salt"], u["hash"]):
        _record_failed_login(g.user)
        return jsonify({"error": "The password is not correct"}), 401
    for k in ("totp", "totp_last", "recovery"):
        u.pop(k, None)
    _save_users(users)
    return jsonify({"message": "Two-factor login is off"})

@app.route("/api/auth/users/<username>/reset-2fa", methods=["POST"])
def api_2fa_reset(username):
    """For a colleague who lost both the phone and the recovery codes."""
    users = _load_users()
    u = users.get(username.strip().lower())
    if not u:
        return jsonify({"error": "User not found"}), 404
    for k in ("totp", "totp_last", "recovery"):
        u.pop(k, None)
    _save_users(users)
    return jsonify({"message": f"{username} can sign in with the password alone again"})

# ── Single sign-on ────────────────────────────────────────────────
sso = governance.SSO(lambda: CONFIG)
OIDC_KEYS = ("OIDC_NAME", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_ALLOWED", "OIDC_OPERATORS", "OIDC_URL")

def _sso_redirect_uri():
    return (CONFIG.get("OIDC_URL") or request.url_root).rstrip("/") + "/api/auth/sso/callback"

@app.route("/api/auth/sso/config", methods=["GET", "POST"])
def api_sso_config():
    if request.method == "POST":
        b = request.get_json(silent=True) or {}
        for k in OIDC_KEYS:
            if isinstance(b.get(k), str) and not (k == "OIDC_CLIENT_SECRET" and not b[k]):
                CONFIG[k] = b[k].strip()
        if b.get("off"):
            CONFIG["OIDC_ISSUER"] = ""
        if CONFIG.get("OIDC_ISSUER"):
            try:
                sso.meta()
            except Exception as e:
                msg = str(e) if isinstance(e, ValueError) and "https" in str(e) else f"No OpenID Connect provider answers at that issuer address ({type(e).__name__})"
                CONFIG["OIDC_ISSUER"] = ""
                return jsonify({"error": msg}), 400
        save_config()
    return jsonify({**{k: CONFIG.get(k, "") for k in OIDC_KEYS if k != "OIDC_CLIENT_SECRET"}, "has_secret": bool(CONFIG.get("OIDC_CLIENT_SECRET")),
                    "on": sso.on, "redirect_uri": _sso_redirect_uri()})

@app.route("/api/auth/sso/start")
def api_sso_start():
    if not sso.on or _no_users():
        return redirect("/")
    try:
        url, cookie = sso.start(_sso_redirect_uri())
    except Exception as e:
        log.error(f"[sso] {type(e).__name__}: {e}")
        return redirect("/#sso-error=" + urlquote("The identity provider cannot be reached right now"))
    resp = redirect(url)
    resp.set_cookie("toob_sso", cookie, max_age=600, httponly=True, samesite="Lax", secure=request.is_secure, path="/api/auth/sso")
    return resp

@app.route("/api/auth/sso/callback")
def api_sso_callback():
    a = request.args
    try:
        if a.get("error"):
            raise ValueError(f"The identity provider refused the sign-in ({re.sub('[^a-z_]', '', a['error'])[:40]})")
        email, role = sso.finish(a.get("state"), a.get("code"), request.cookies.get("toob_sso"))
    except ValueError as e:
        governance.audit("Single sign-on failed", str(e), user="", result="refused (401)")
        return redirect("/#sso-error=" + urlquote(str(e)))
    except Exception as e:
        log.error(f"[sso] {type(e).__name__}: {e}")
        return redirect("/#sso-error=" + urlquote("The identity provider did not answer as expected"))
    users = _load_users()
    u = users.setdefault(email, {"created": datetime.now(timezone.utc).isoformat(), "sso": True})
    u.update(role=role, last_login=datetime.now(timezone.utc).isoformat())
    _save_users(users)
    governance.audit("Signed in", "single sign-on", user=email)
    resp = redirect("/#sso=" + sso.ticket({"username": email, "role": role}))
    resp.delete_cookie("toob_sso", path="/api/auth/sso")
    return resp

@app.route("/api/auth/sso/finish", methods=["POST"])
def api_sso_finish():
    p = sso.redeem((request.get_json(silent=True) or {}).get("ticket"))
    if not p:
        return jsonify({"error": "The sign-in link has expired. Try again."}), 401
    return jsonify({"token": _new_token(p["username"], p["role"]), **p})

@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    token = _get_token()
    if token in _tokens:
        del _tokens[token]; _save_tokens()
    return jsonify({"message": "Logged out"})

@app.route("/api/auth/status_check")
def api_auth_status_check():
    return api_auth_status()

@app.route("/api/auth/users", methods=["GET"])
def api_auth_list_users():
    payload = _validate_token(_get_token())
    if not _no_users() and (not payload or payload.get("role") != "admin"):
        return jsonify({"error": "Admin only"}), 403
    users = _load_users()
    return jsonify({"users": [
        {"username": u, "role": v.get("role","analyst"),
         "created": v.get("created",""), "last_login": v.get("last_login",""),
         "two_factor": bool(v.get("totp")), "sso": not v.get("hash")}
        for u,v in users.items()
    ]})

@app.route("/api/auth/users", methods=["POST"])
def api_auth_create_user():
    no_users = _no_users()
    if no_users and not _is_local():
        return jsonify({"error": "Create the first admin account on the TOOB server itself "
                                 "(or run: python server.py --create-admin NAME)"}), 403
    if not no_users:
        payload = _validate_token(_get_token())
        if not payload or payload.get("role") != "admin":
            return jsonify({"error": "Admin only"}), 403
    data     = request.get_json() or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    role     = "admin" if no_users else data.get("role", "analyst")
    if role not in ("admin", "analyst"):
        return jsonify({"error": "Role must be 'admin' or 'analyst'"}), 400
    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400
    if not re.match(r"^[a-z0-9_.+-]+$", username):
        return jsonify({"error": "Username: letters, numbers, _ . - only"}), 400
    users = _load_users()
    if username in users:
        return jsonify({"error": "Username already exists"}), 409
    salt_hex, hash_hex = _hash_password(password)
    users[username] = {"salt": salt_hex, "hash": hash_hex, "role": role,
                       "created": datetime.now(timezone.utc).isoformat()}
    _save_users(users)
    g.audit = f"{username} ({role})"
    log.info(f"[auth] User created: {username} ({role})")
    token = _new_token(username, role) if no_users else None
    return jsonify({"message": f"User '{username}' created", "role": role,
                    "token": token, "username": username}), 201

@app.route("/api/auth/users/<username>", methods=["DELETE"])
def api_auth_delete_user(username):
    payload = _validate_token(_get_token())
    if not payload or payload.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    username = username.strip().lower()
    if username == payload["username"]:
        return jsonify({"error": "Cannot delete your own account"}), 400
    users = _load_users()
    if username not in users:
        return jsonify({"error": "User not found"}), 404
    del users[username]; _save_users(users)
    _revoke_user_tokens(username)
    log.info(f"[auth] User deleted: {username}")
    return jsonify({"message": f"User '{username}' deleted"})

@app.route("/api/auth/users/<username>", methods=["PATCH"])
def api_auth_update_user(username):
    """Admin-only: change another user's role and/or force-reset their
    password (no knowledge of their old password required)."""
    payload = _validate_token(_get_token())
    if not payload or payload.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    username = username.strip().lower()
    users = _load_users()
    user = users.get(username)
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json() or {}
    changed = []

    if "role" in data and data["role"]:
        new_role = data["role"]
        if new_role not in ("admin", "analyst"):
            return jsonify({"error": "Role must be 'admin' or 'analyst'"}), 400
        if username == payload["username"] and new_role != "admin":
            return jsonify({"error": "Cannot demote your own account"}), 400
        user["role"] = new_role
        for t in list(_tokens.values()):    # apply to sessions that are already open
            if t.get("username") == username:
                t["role"] = new_role
        _save_tokens()
        changed.append("role")

    if data.get("new_password"):
        new_password = data["new_password"]
        if len(new_password) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        salt_hex, hash_hex = _hash_password(new_password)
        user["salt"], user["hash"] = salt_hex, hash_hex
        changed.append("password")
        _revoke_user_tokens(username)  # force re-login with the new password

    if not changed:
        return jsonify({"error": "Nothing to update"}), 400

    users[username] = user
    _save_users(users)
    g.audit = f"{username} ({', '.join(changed)})"
    log.info(f"[auth] User updated: {username} ({', '.join(changed)}) by {payload['username']}")
    return jsonify({"message": f"Updated {', '.join(changed)} for '{username}'"})

@app.route("/api/auth/change-password", methods=["POST"])
def api_auth_change_password():
    """Self-service: the logged-in user changes their own password,
    proving they know the current one."""
    payload = _validate_token(_get_token())
    if not payload:
        return jsonify({"error": "Not authenticated"}), 401
    data = request.get_json() or {}
    current_password = data.get("current_password") or ""
    new_password     = data.get("new_password") or ""
    if not current_password or not new_password:
        return jsonify({"error": "Current and new password required"}), 400
    if len(new_password) < 8:
        return jsonify({"error": "New password must be at least 8 characters"}), 400
    username = payload["username"]
    users = _load_users()
    user = users.get(username)
    if user and not user.get("hash"):
        return jsonify({"error": "This account signs in through your identity provider. Change the password there."}), 400
    if not user or not _verify_password(current_password, user["salt"], user["hash"]):
        return jsonify({"error": "Current password is incorrect"}), 401
    salt_hex, hash_hex = _hash_password(new_password)
    user["salt"], user["hash"] = salt_hex, hash_hex
    users[username] = user
    _save_users(users)
    log.info(f"[auth] Password changed: {username}")
    return jsonify({"message": "Password updated"})

@app.route("/api/auth/users/<username>/revoke", methods=["POST"])
def api_auth_revoke_user(username):
    """Admin-only: force sign-out — invalidate every active session
    token for a user without touching their password."""
    payload = _validate_token(_get_token())
    if not payload or payload.get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    username = username.strip().lower()
    count = _revoke_user_tokens(username)
    log.info(f"[auth] Revoked {count} session(s) for {username} by {payload['username']}")
    return jsonify({"message": f"Revoked {count} active session(s) for '{username}'"})

@app.route("/api/auth/reset-users", methods=["POST"])
def api_auth_reset_users():
    if not _is_local() or request.headers.get("Origin") == "null":
        return jsonify({"error": "Accounts can only be reset from a browser on the TOOB server itself"}), 403
    data = request.get_json() or {}
    if data.get("reset_key") != "TOOB_RESET":
        return jsonify({"error": "Invalid reset key"}), 403
    if USERS_FILE.exists(): USERS_FILE.unlink()
    if TOKEN_FILE.exists(): TOKEN_FILE.unlink()
    global _tokens; _tokens = {}
    log.warning("[auth] Users and tokens RESET")
    return jsonify({"message": "All users cleared. Create a new admin account."})


LAYOUTS_DIR = DATA_DIR / "layouts"
LAYOUTS_DIR.mkdir(exist_ok=True)

def _layout_file(username: str) -> Path:
    # Sanitise username to a safe filename
    safe = "".join(c for c in username if c.isalnum() or c in "-_").lower() or "_default"
    return LAYOUTS_DIR / f"{safe}.json"

@app.route("/api/layout", methods=["GET"])
def api_layout_get():
    payload = _validate_token(_get_token())
    username = payload["username"] if payload else "_default"
    f = _layout_file(username)
    if f.exists():
        try:
            return jsonify({"layout": json.loads(f.read_text()), "username": username})
        except Exception:
            pass
    return jsonify({"layout": None, "username": username})

@app.route("/api/layout", methods=["POST"])
def api_layout_save():
    payload = _validate_token(_get_token())
    # Allow save when auth is disabled (no_users) or when authenticated
    if not _no_users() and not payload:
        return jsonify({"error": "Unauthorized"}), 401
    username = payload["username"] if payload else "_default"
    data = request.get_json() or {}
    layout = data.get("layout")
    if not isinstance(layout, list):
        return jsonify({"error": "layout must be an array"}), 400
    f = _layout_file(username)
    f.write_text(json.dumps(layout))
    return jsonify({"saved": True, "username": username})


@app.route("/api/status")
def api_status():
    with lock:
        feeds = {k: {"status":v["status"],"updated":v["updated"],
                     "count":library.total(k),"note":v.get("note","")}
                 for k,v in cache.items()}
    return jsonify({"version":VERSION, "server_time":datetime.now(timezone.utc).isoformat(), "feeds":feeds, "library":library.state()})


@app.route("/api/log")
def api_log():
    """Server messages for the Settings page, for Operators."""
    lines = server_log.after(request.args.get("after", 0, type=int))
    return jsonify({"lines": lines, "file": str(DATA_DIR / "toob.log")})


@app.route("/api/app/show", methods=["POST"])
def app_show():
    """A second start of TOOB.exe asks the first one to come to the front."""
    if not _is_local() or request.headers.get("X-TOOB-App") != "1":        # a header web pages cannot send across sites
        return jsonify({"shown": False}), 403
    return jsonify({"shown": desktop.show_window()})


@app.route("/api/keys_status")
def api_keys_status():
    """Which keys are configured."""
    return jsonify({
        "malwarebazaar": bool(CONFIG.get("MALWAREBAZAAR_API_KEY","")),
        "threatfox":     bool(CONFIG.get("THREATFOX_API_KEY","")),
        "urlhaus":       bool(CONFIG.get("URLHAUS_API_KEY","")),
        "nvd":           bool(CONFIG.get("NVD_API_KEY","")),
        "abuseipdb":     bool(CONFIG.get("ABUSEIPDB_API_KEY","")),
    })


@app.route("/api/config", methods=["POST"])
def api_config_set():
    """Save API keys sent from the Settings page."""
    try:
        data = request.get_json() or {}
        key_map = {
            "malwarebazaar": "MALWAREBAZAAR_API_KEY",
            "threatfox":     "THREATFOX_API_KEY",
            "urlhaus":       "URLHAUS_API_KEY",
            "nvd":           "NVD_API_KEY",
            "abuseipdb":     "ABUSEIPDB_API_KEY",
            }
        changed = []
        for short, full in key_map.items():
            if short in data and data[short] is not None:
                CONFIG[full] = data[short].strip()
                changed.append(short)
        save_config()
        g.audit = ", ".join(changed)
        # Re-trigger affected feeds immediately
        trigger_map = {
            "malwarebazaar": fetch_malware_bazaar,
            "threatfox":     fetch_threatfox,
            "urlhaus":       fetch_urlhaus,
            "nvd":           fetch_nvd_cves,
            "abuseipdb":     fetch_abuseipdb,
            }
        for k in changed:
            if k in trigger_map:
                threading.Thread(target=trigger_map[k], daemon=True).start()
        return jsonify({"message": f"Saved and re-fetching: {', '.join(changed)}"})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/feed/<feed_name>")
def api_feed(feed_name):
    if feed_name == "phishtank": feed_name = "openphish"
    if feed_name not in cache:
        return jsonify({"error":"Unknown feed"}), 404
    d     = get_cache(feed_name)
    limit = request.args.get("limit", 200, type=int)
    items = d["data"][:limit]
    return jsonify({"feed":feed_name,"count":library.total(feed_name),"updated":d["updated"],
                    "status":d["status"],"note":d.get("note",""),"data":items})


@app.route("/api/refresh/<feed_name>", methods=["POST"])
def api_refresh_feed(feed_name):
    """Manually trigger an immediate re-fetch of a single feed. Used by the
    dashboard's per-widget retry action when a feed is missing a key or
    came back with an error, so the user doesn't have to wait for the
    next scheduled poll."""
    if feed_name == "phishtank": feed_name = "openphish"
    fetchers = {
        "malware_bazaar": fetch_malware_bazaar,
        "urlhaus":        fetch_urlhaus,
        "threatfox":      fetch_threatfox,
        "cisa_kev":       fetch_cisa_kev,
        "feodo":          fetch_feodo,
        "ssl_blacklist":  fetch_ssl_blacklist,
        "nvd_cves":       fetch_nvd_cves,
        "mitre_attack":   fetch_mitre_attack,
        "openphish":      fetch_openphish,
        "blocklist_de":   fetch_blocklist_de,
        "dshield":        fetch_dshield,
        "ipsum":          fetch_ipsum,
        "cinsscore":      fetch_cinsscore,
        "abuseipdb":      fetch_abuseipdb,
    }
    fn = fetchers.get(feed_name)
    if not fn:
        return jsonify({"error": "Unknown feed"}), 404
    threading.Thread(target=fn, daemon=True).start()
    return jsonify({"message": f"Refreshing {feed_name}…"})


# Newest entries of each kind, for the dashboard and older integrations. The
# pages search the full library through /api/library/ (library_api.py).
def _latest(total, items):
    return jsonify({"count": total, "data": items})

@app.route("/api/iocs")
def api_iocs():
    return _latest(*library.indicators({}, 0, min(5000, request.args.get("limit", 500, type=int))))


@app.route("/api/malware")
def api_malware():
    total, items = library.indicators({"feeds": ("malware_bazaar",)}, 0, min(5000, request.args.get("limit", 500, type=int)), raw=True)
    d = get_cache("malware_bazaar")
    return jsonify({"count":total,"updated":d["updated"],"status":d["status"],"note":d["note"],"data":items})


@app.route("/api/vulns")
def api_vulns():
    """Latest additions to CISA's list, then the latest critical CVEs."""
    n = min(2000, request.args.get("limit", 300, type=int))
    _, kev = library.cves({"exploited": True, "sort": "kev_added"}, 0, n * 2 // 3)
    seen = {v["cve_id"] for v in kev}
    _, crit = library.cves({"severity": "Critical"}, 0, n - n * 2 // 3)
    return _latest(library.total("nvd_cves"), kev + [v for v in crit if v["cve_id"] not in seen])


@app.route("/api/phishing")
def api_phishing():
    total, items = library.indicators({"feeds": ("openphish",)}, 0, min(5000, request.args.get("limit", 500, type=int)), raw=True)
    d = get_cache("openphish")
    return jsonify({"count":total,"updated":d["updated"],"note":d["note"],"data":items})


@app.route("/api/mitre")
def api_mitre():
    data   = get_cache("mitre_attack")["data"]
    tactic = request.args.get("tactic","").lower()
    q      = request.args.get("q","").lower()
    if tactic: data = [t for t in data if any(tactic in ta.lower() for ta in t.get("tactics",[]))]
    if q:      data = [t for t in data if q in t["name"].lower() or q in t["id"].lower()]
    return jsonify({"count":len(data),"data":data})


@app.route("/api/stream")
def api_stream():
    events = []
    for i in get_cache("threatfox")["data"][:15]:
        events.append({"source":"ThreatFox","type":"ioc","severity":sev(i.get("confidence",75)),
                        "message":f"IOC: {i.get('ioc','')} — {i.get('malware','')}",
                        "time":str(i.get("first_seen","")),"tags":i.get("tags") or []})
    for s in get_cache("malware_bazaar")["data"][:10]:
        events.append({"source":"MalwareBazaar","type":"malware","severity":"High",
                        "message":f"Sample: {s.get('signature','?')} ({s.get('file_type','')})",
                        "time":str(s.get("first_seen","")),"tags":s.get("tags") or []})
    for u in get_cache("urlhaus")["data"][:8]:
        events.append({"source":"URLhaus","type":"url",
                        "severity":"High" if u.get("url_status")=="online" else "Medium",
                        "message":f"Malicious URL: {u.get('url','')[:55]}",
                        "time":str(u.get("date_added","")),"tags":u.get("tags") or []})
    for v in get_cache("cisa_kev")["data"][:5]:
        events.append({"source":"CISA KEV","type":"vuln","severity":"Critical",
                        "message":f"Exploited: {v.get('cve_id','')} — {v.get('name','')}",
                        "time":v.get("date_added",""),"tags":["CVE","Exploited"]})
    events.sort(key=lambda x: x.get("time",""), reverse=True)
    return jsonify({"count":len(events),"data":events[:60]})


@app.route("/api/pivot/<path:query>")
def api_pivot(query):
    """
    IOC Pivot Tool — searches the whole library for a given indicator.
    Accepts: IP, domain, URL, MD5, SHA256, SHA1, CVE ID, malware family name.
    Returns matches across every feed + live enrichment data.
    """
    q    = query.strip().lower()
    qraw = query.strip()
    out  = {
        "query":      qraw,
        "ioc_type":   _detect_ioc_type(qraw),
        "matches":    [],
        "feeds_hit":  [],
        "feeds_miss": [],
        "enrichment": {},
        "external_links": _build_external_links(qraw),
    }

    # ── Search the whole library ──────────────────────────────────
    labels = {k: FEED_NAMES[k] for k in INDICATOR_FEEDS}
    def hit(label, total, items):
        out["feeds_hit" if total else "feeds_miss"].append(label)
        out["totals"][label] = total
        out["matches"] += [{"feed": label, "data": i} for i in items]

    out["totals"] = {}
    if q:
        for key, label in labels.items():
            total, items = library.indicators({"feeds": (key,), "q": q}, 0, 10, raw=True)
            for i in items:
                i["active"] = "Yes" if i.pop("active") else "No longer listed"
                i["added"] = i["added"][:10]
            hit(label, total, items)
        if out["ioc_type"] not in ("ip", "sha256", "sha1", "md5", "url", "email"):     # an address or hash is never part of a CVE
            total, items = library.cves({"q": q, "exploited": True, "sort": "kev_added"}, 0, 10)
            hit("CISA KEV", total, items)
            total, items = library.cves({"q": q}, 0, 10)
            hit("NVD/NIST", total, [i for i in items if not i["exploited"]])

    # ── Live enrichment based on IOC type ────────────────────────
    ioc_type_val = out["ioc_type"]

    if ioc_type_val == "ip":
        # Geo + reverse DNS
        try:
            geo_r = requests.get(
                f"http://ip-api.com/json/{qraw}",
                params={"fields": "status,country,countryCode,regionName,city,isp,org,as,lat,lon,reverse"},
                timeout=8
            )
            if geo_r.ok:
                gd = geo_r.json()
                if gd.get("status") == "success":
                    out["enrichment"]["geo"] = {
                        "country":     gd.get("country",""),
                        "country_code":gd.get("countryCode",""),
                        "region":      gd.get("regionName",""),
                        "city":        gd.get("city",""),
                        "isp":         gd.get("isp",""),
                        "org":         gd.get("org",""),
                        "asn":         gd.get("as",""),
                        "lat":         gd.get("lat"),
                        "lon":         gd.get("lon"),
                        "rdns":        gd.get("reverse",""),
                    }
        except Exception as e:
            log.warning(f"[pivot] geo lookup failed: {e}")

    elif ioc_type_val in ("domain", "url"):
        # Extract hostname for domain lookups
        try:
            from urllib.parse import urlparse as _urlparse
            host = _urlparse(qraw).netloc or qraw
            out["enrichment"]["host"] = host
        except Exception:
            pass

    # ── Confidence score ─────────────────────────────────────────
    source_weights = {
        "CISA KEV": 30, "ThreatFox": 20, "Feodo Tracker": 20,
        "MalwareBazaar": 15, "AbuseIPDB": 15, "URLhaus": 12,
        "SSL Blacklist": 10, "DShield/SANS": 10, "NVD/NIST": 10,
        "blocklist.de": 8, "IPsum": 7, "CINS Score": 6, "OpenPhish": 10,
    }
    raw_score = sum(source_weights.get(f, 5) for f in out["feeds_hit"])
    out["confidence_score"] = min(100, raw_score)
    out["confidence_label"] = (
        "Critical" if raw_score >= 40 else
        "High"     if raw_score >= 20 else
        "Medium"   if raw_score >= 10 else
        "Low"      if raw_score >  0  else
        "Unknown"
    )
    out["total_matches"] = sum(out["totals"].values())
    out["feeds_searched"] = len(out["totals"])

    return jsonify(out)


def _detect_ioc_type(q):
    import re as _re
    q = q.strip()
    if _re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', q):         return "ip"
    if _re.match(r'^[0-9a-fA-F]{64}$', q):                              return "sha256"
    if _re.match(r'^[0-9a-fA-F]{40}$', q):                              return "sha1"
    if _re.match(r'^[0-9a-fA-F]{32}$', q):                              return "md5"
    if _re.match(r'^CVE-\d{4}-\d+$', q, _re.IGNORECASE):               return "cve"
    if _re.match(r'^https?://', q):                                      return "url"
    if _re.match(r'^[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}(/.*)?$', q):         return "domain"
    if "@" in q:                                                         return "email"
    return "keyword"


def _build_external_links(q):
    import urllib.parse as _up
    eq = _up.quote(q)
    links = {
        "VirusTotal":   f"https://www.virustotal.com/gui/search/{eq}",
        "Shodan":       f"https://www.shodan.io/search?query={eq}",
        "Censys":       f"https://search.censys.io/search?resource=hosts&q={eq}",
        "AbuseIPDB":    f"https://www.abuseipdb.com/check/{eq}",
        "URLScan":      f"https://urlscan.io/search/#{eq}",
        "OTX AlienVault": f"https://otx.alienvault.com/indicator/ip/{eq}",
        "GreyNoise":    f"https://viz.greynoise.io/ip/{eq}",
        "ThreatFox":    f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{eq}",
        "MalwareBazaar":f"https://bazaar.abuse.ch/browse.php?search={eq}",
    }
    # Filter to most relevant links based on IOC type
    ioc_t = _detect_ioc_type(q)
    if ioc_t == "ip":
        return {k: v for k, v in links.items()
                if k in ("VirusTotal","Shodan","AbuseIPDB","OTX AlienVault","GreyNoise","ThreatFox","Censys")}
    elif ioc_t in ("sha256","sha1","md5"):
        return {k: v for k, v in links.items()
                if k in ("VirusTotal","MalwareBazaar","OTX AlienVault","URLScan")}
    elif ioc_t in ("domain","url"):
        return {k: v for k, v in links.items()
                if k in ("VirusTotal","URLScan","OTX AlienVault","ThreatFox","Shodan")}
    elif ioc_t == "cve":
        return {
            "NVD":         f"https://nvd.nist.gov/vuln/detail/{q.upper()}",
            "CISA KEV":    f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "Exploit-DB":  f"https://www.exploit-db.com/search?cve={q.upper()}",
            "GitHub":      f"https://github.com/search?q={eq}&type=repositories",
        }
    return links


@app.route("/api/map")
def api_map():
    """
    Aggregated map feed — combines all geo sources.
    Pre-geolocated: DShield, AbuseIPDB, Feodo (country code in data).
    Needs geo: ThreatFox IPs, URLhaus IPs, blocklist.de, IPsum, CINS.
    """
    limit  = request.args.get("limit", 500, type=int)
    source = request.args.get("source", "all")
    out    = []

    if source in ("all", "dshield"):
        for e in get_cache("dshield")["data"]:
            out.append({"ip": e.get("ip",""), "country": e.get("country",""),
                        "source": "DShield/SANS", "type": "scanner",
                        "note": e.get("note",""), "confidence": 85})

    if source in ("all", "abuseipdb"):
        for e in get_cache("abuseipdb")["data"]:
            out.append({"ip": e.get("ip",""), "country": e.get("country",""),
                        "source": "AbuseIPDB", "type": "abusive",
                        "note": e.get("note",""), "confidence": e.get("confidence", 90)})

    if source in ("all", "feodo"):
        for e in get_cache("feodo")["data"]:
            out.append({"ip": e.get("ip",""), "country": e.get("country",""),
                        "source": "Feodo/Botnet", "type": "c2",
                        "note": f"Botnet C2 — {e.get('malware','')}", "confidence": 95})

    if source in ("all", "threatfox"):
        for e in get_cache("threatfox")["data"]:
            ioc = e.get("ioc","")
            ip  = ioc.split(":")[0] if ":" in ioc else ioc
            if ip and ip[0:1].isdigit():
                out.append({"ip": ip, "country": "",
                            "source": "ThreatFox", "type": "ioc",
                            "note": e.get("malware",""), "confidence": e.get("confidence",75)})

    if source in ("all", "urlhaus"):
        for e in get_cache("urlhaus")["data"]:
            host = e.get("host","")
            if host and host[0:1].isdigit():
                out.append({"ip": host, "country": "",
                            "source": "URLhaus", "type": "malware_url",
                            "note": e.get("threat",""), "confidence": 80})

    if source in ("all", "blocklist_de"):
        for e in get_cache("blocklist_de")["data"]:
            out.append({"ip": e.get("ip",""), "country": "",
                        "source": "blocklist.de", "type": "attacker",
                        "note": e.get("note",""), "confidence": 80})

    if source in ("all", "ipsum"):
        for e in get_cache("ipsum")["data"]:
            out.append({"ip": e.get("ip",""), "country": "",
                        "source": "IPsum", "type": "blocklist",
                        "note": e.get("note",""), "confidence": 75})

    if source in ("all", "cinsscore"):
        for e in get_cache("cinsscore")["data"]:
            out.append({"ip": e.get("ip",""), "country": "",
                        "source": "CINS Score", "type": "bad_reputation",
                        "note": e.get("note",""), "confidence": 70})

    # Entries with a known country can be drawn at once, so they get at least
    # half of the places; the big IP lists would crowd them out otherwise.
    import random
    random.shuffle(out)
    placed = [e for e in out if e["country"]][:limit // 2]
    out = placed + [e for e in out if not e["country"]][:limit - len(placed)] + [e for e in out if e["country"]][limit // 2:]
    return jsonify({
        "count":   len(out),
        "capped":  min(len(out), limit),
        "data":    out[:limit],
        "sources": list({e["source"] for e in out}),
    })


@app.route("/api/map/stats")
def api_map_stats():
    """Returns per-source counts and status for the map legend."""
    stats = {}
    source_map = {
        "DShield/SANS":  "dshield",
        "AbuseIPDB":     "abuseipdb",
        "Feodo/Botnet":  "feodo",
        "ThreatFox":     "threatfox",
        "URLhaus":       "urlhaus",
        "blocklist.de":  "blocklist_de",
        "IPsum":         "ipsum",
        "CINS Score":    "cinsscore",
    }
    for label, key in source_map.items():
        c = get_cache(key)
        stats[label] = {
            "count":   library.total(key),
            "status":  c["status"],
            "updated": c["updated"],
            "note":    c.get("note",""),
        }
    return jsonify(stats)


@app.route("/api/geo/<ip>")
def api_geo(ip):
    """
    Proxy single IP geolocation via ip-api.com.
    Free, no key, 45 req/min. Going through backend avoids browser CORS.
    """
    # Basic IP validation
    import re as _re
    if not _re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
        return jsonify({"error":"invalid IP"}), 400
    # Don't geolocate private/reserved ranges
    parts = [int(x) for x in ip.split('.')]
    if parts[0] in (10,127) or (parts[0]==172 and 16<=parts[1]<=31) or (parts[0]==192 and parts[1]==168):
        return jsonify({"status":"private","countryCode":"","lat":0,"lon":0})
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields":"status,country,countryCode,lat,lon,isp,org"},
            timeout=8
        )
        return jsonify(r.json())
    except Exception as e:
        return jsonify({"error": str(e)}), 503


@app.route("/api/geo/batch", methods=["POST"])
def api_geo_batch():
    """
    Batch geolocate up to 100 IPs via ip-api.com batch endpoint.
    More efficient than individual calls.
    """
    try:
        ips = request.get_json() or []
        if not isinstance(ips, list) or len(ips) > 100:
            return jsonify({"error":"Send a JSON array of up to 100 IP strings"}), 400
        # ip-api.com batch endpoint
        r = requests.post(
            "http://ip-api.com/batch",
            json=[{"query": ip, "fields": "status,country,countryCode,lat,lon,query"}
                  for ip in ips if isinstance(ip, str)],
            timeout=15
        )
        return jsonify(r.json())
    except Exception as e:
        return jsonify({"error": str(e)}), 503


# ── Scheduler ─────────────────────────────────────────────────────────────────
def start_scheduler():
    from apscheduler.executors.pool import ThreadPoolExecutor as APThreadPool
    executors = {"default": APThreadPool(max_workers=6)}
    s   = BackgroundScheduler(daemon=True, executors=executors)
    now = datetime.now()

    # Stagger startup times so fetchers don't all hammer the network simultaneously.
    # Fast public feeds first, slow/key-dependent ones spread out over ~2 minutes.
    def t(seconds): return now + timedelta(seconds=seconds)

    s.add_job(fetch_feodo,          "interval", minutes=30,  id="feodo",  next_run_time=t(2))
    s.add_job(fetch_ssl_blacklist,  "interval", minutes=30,  id="ssl",    next_run_time=t(5))
    s.add_job(fetch_dshield,        "interval", hours=6,     id="dsh",    next_run_time=t(8 + max(0, 6 - _hours_since("dshield")) * 3600))
    s.add_job(fetch_blocklist_de,   "interval", minutes=30,  id="blde",   next_run_time=t(12))
    s.add_job(fetch_openphish,      "interval", hours=12,    id="phish",  next_run_time=t(16))
    s.add_job(fetch_cinsscore,      "interval", hours=1,     id="cins",   next_run_time=t(20))
    s.add_job(fetch_ipsum,          "interval", hours=6,     id="ipsum",  next_run_time=t(25))
    s.add_job(fetch_malware_bazaar, "interval", minutes=10,  id="mb",     next_run_time=t(30))
    s.add_job(fetch_urlhaus,        "interval", minutes=10,  id="uh",     next_run_time=t(40))
    s.add_job(fetch_threatfox,      "interval", minutes=15,  id="tf",     next_run_time=t(50))
    s.add_job(fetch_nvd_cves,       "interval", hours=2,     id="nvd",    next_run_time=t(1))
    s.add_job(library.purge,        "interval", hours=24,    id="purge",  next_run_time=t(600))
    s.add_job(fetch_cisa_kev,       "interval", hours=6,     id="kev",    next_run_time=t(75))
    s.add_job(fetch_mitre_attack,   "interval", hours=24,    id="mitre",  next_run_time=t(90))
    # AbuseIPDB's free plan allows 5 downloads a day, so restarts must not cost one
    due = max(0, 6 - _hours_since("abuseipdb")) * 3600
    s.add_job(fetch_abuseipdb,      "interval", hours=6,     id="abuse",  next_run_time=t(20 + due))
    s.add_job(traffic.refresh,      "interval", hours=1,     id="cameras", next_run_time=t(3))
    s.add_job(exchange.fetch_due,   "interval", minutes=10,  id="custom", next_run_time=t(45))
    s.add_job(governance.run_rules, "interval", minutes=1,   id="rules",  next_run_time=t(120))
    s.add_job(governance.purge,     "interval", hours=24,    id="auditp", next_run_time=t(900))
    netpulse.start(s)
    s.start()
    log.info("Scheduler started — feeds staggered over ~90s startup window")
    return s


library_api.init(app, library)

# ── NetPulse: network inventory, scanning, shared workspace ──────────────────
from netpulse import routes as _netpulse_routes

netpulse = _netpulse_routes.init(
    app, data_dir=DATA_DIR, library=library, current_user=_current_user)

# ── Knowledge graph, data exchange, governance ───────────────────────────────
knowledge = Graph(library, netpulse.db)
graph_api.init(app, knowledge)
exchange.init(app, library, knowledge, netpulse.db)
traffic = cameras.init(app, DATA_DIR / "cameras", CONFIG, save_config)
governance.init(app, netpulse.db, library, netpulse.ws, lambda: {k: get_cache(k) for k in FEEDS})


# ── Command line ──────────────────────────────────────────────────────────────
def _create_admin(username):
    """Headless setup: python server.py --create-admin NAME"""
    import getpass
    username = username.strip().lower()
    if not re.match(r"^[a-z0-9_.+-]+$", username):
        sys.exit("Username: letters, numbers, _ . - only")
    users = _load_users()
    if username in users:
        sys.exit(f"'{username}' already exists")
    pw = getpass.getpass("Password (min 8 characters): ")
    if len(pw) < 8 or pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords must match and have at least 8 characters")
    salt_hex, hash_hex = _hash_password(pw)
    users[username] = {"salt": salt_hex, "hash": hash_hex, "role": "admin",
                       "created": datetime.now(timezone.utc).isoformat()}
    _save_users(users)
    print(f"Admin '{username}' created.")


def _running_version(port):
    """Version of the TOOB already on this port, "old" for one from before
    3.0.1, or None if the port belongs to some other program."""
    try:
        d = requests.get(f"http://127.0.0.1:{port}/api/status", timeout=5,
                         proxies={"http": None, "https": None}).json()
        return (d.get("version") or "old") if "feeds" in d else None
    except Exception:
        return None


def _port_free(port):
    import socket
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) != 0


def _stop_listener(port):
    """Windows: end the process listening on this port. Only called after
    _running_version() identified it as TOOB and the user agreed."""
    import subprocess
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, errors="replace").stdout
    pids = set()
    for line in out.splitlines():
        f = line.split()
        # The state column is translated on non-English Windows, so recognise a
        # listener by its remote address instead.
        if len(f) >= 5 and f[1].endswith(f":{port}") and f[2] in ("0.0.0.0:0", "[::]:0") and f[-1].isdigit():
            pids.add(f[-1])
    for pid in pids - {"0", "4"}:
        subprocess.run(["taskkill", "/PID", pid, "/F"], capture_output=True)
    for _ in range(10):
        if _port_free(port):
            return True
        time.sleep(0.5)
    return False


def _raise_running(port):
    try:
        return requests.post(f"http://127.0.0.1:{port}/api/app/show", headers={"X-TOOB-App": "1"}, timeout=5,
                             proxies={"http": None, "https": None}).json().get("shown", False)
    except Exception:
        return False


def run_server(argv=None):
    import argparse, webbrowser
    frozen = desktop.FROZEN
    ap = argparse.ArgumentParser(prog="TOOB", description="The Open OSINT Board")
    ap.add_argument("--host", default=str(CONFIG.get("HOST") or "127.0.0.1"), help="address to listen on (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=int(CONFIG.get("PORT") or 5000))
    ap.add_argument("--window", action="store_true", help="open TOOB in its own window (default for the .exe)")
    ap.add_argument("--open-browser", action="store_true", help="open the dashboard in the browser, with the server text in a console")
    ap.add_argument("--no-browser", action="store_true", help="server only, with its text in a console")
    ap.add_argument("--create-admin", metavar="NAME", help="create an admin account and exit")
    ap.add_argument("--export-library", action="store_true", help="refresh the library/ starter pack for GitHub and exit")
    a = ap.parse_args(argv)
    if a.create_admin:
        return _create_admin(a.create_admin)
    if a.export_library:
        years = library.export_seed(SEED_DIR)
        knowledge.export_seed(SEED_DIR)
        print(f"{sum(years.values()):,} CVEs written to {SEED_DIR}")
        return None

    url = f"http://localhost:{a.port}"
    in_window = (frozen or a.window) and not (a.no_browser or a.open_browser)
    if not _port_free(a.port):
        running = _running_version(a.port)
        if running == VERSION:
            print(f"TOOB is already running at {url}")
            if (in_window and not _raise_running(a.port)) or a.open_browser:
                webbrowser.open(url)
            return None
        stopped = False
        if running:
            if sys.platform == "win32" and not a.no_browser and desktop.ask(f"An older copy of TOOB is still running on port {a.port}.\nStop it and start this version?"):
                stopped = _stop_listener(a.port)
            if not stopped:
                desktop.tell("An older copy of TOOB is still running. Close it or restart the computer, then try again.")
        else:
            desktop.tell(f"Port {a.port} is used by another program. Close it, or start TOOB with --port 5050")
        if not stopped:
            sys.exit(1)

    from waitress import create_server
    log.info("=" * 58)
    log.info(f"  The Open OSINT Board v{VERSION}")
    log.info(f"  Dashboard: {url}")
    log.info(f"  Data:      {HOME_DIR}")
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        log.warning(f"  Listening on {a.host} without encryption: passwords cross the network")
        log.warning("  in clear text. Use the HTTPS reverse proxy in deploy/ for a team setup.")
    log.info("=" * 58)
    # Only a proxy on this machine may tell us the real client address.
    server = create_server(app, host=a.host, port=a.port, threads=16, ident="TOOB",
                           trusted_proxy="127.0.0.1", trusted_proxy_count=1,
                           trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto"},
                           clear_untrusted_proxy_headers=True)
    load_saved_feeds()
    start_scheduler()

    def in_browser():                           # no window possible: browser, and a console to stop TOOB with
        if in_window:
            desktop.open_console()
        if frozen:
            print(f"\n  TOOB is running at {url}. Keep this window open; close it (or press Ctrl+C) to stop.\n", flush=True)
        if not a.no_browser:
            webbrowser.open(url)

    try:
        if in_window:
            threading.Thread(target=server.run, name="server", daemon=True).start()
            desktop.wait_for(a.port)
            if desktop.run_window(url, DATA_DIR, lambda: desktop.scan_warning(netpulse.db), in_browser):
                log.info("Window closed, stopping")
                return None
            while True:
                time.sleep(3600)                # the server runs in its thread
        if a.open_browser or frozen:
            threading.Timer(1.0, in_browser).start()
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        netpulse.scanner.shutdown()
        time.sleep(0.8)     # let a running nmap be terminated
        if in_window:
            logging.shutdown()
            os._exit(0)     # do not wait for downloads that are still under way


if __name__ == "__main__":
    run_server()
