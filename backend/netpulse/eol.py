"""End-of-life data from https://endoflife.date (community project, MIT licence).

The complete list is downloaded once a day and matched here, so nothing about
the network leaves this server."""

import json
import logging
import re
from datetime import date, datetime, timedelta, timezone

import requests

from .cve import parse_cpe, vcmp
from .db import now_iso
from .enrich import _f, variants

log = logging.getLogger("toob.netpulse")
URL = "https://endoflife.date/api/v1/products/full"
MAX_AGE = timedelta(hours=24)
# Products on endoflife.date without a CPE identifier of their own
EXTRA = {("samba", "samba"): "samba", ("openbsd", "openssh"): "openssh", ("exim", "exim"): "exim"}
OS_PRODUCTS = ("windows", "windows-server", "macos", "ubuntu", "debian", "raspberry-pi", "rhel", "centos", "fedora", "alpine-linux",
               "android", "ios", "openwrt")
LEGACY_WINDOWS = {"windows_2000": "Windows 2000", "windows_xp": "Windows XP", "windows_vista": "Windows Vista", "windows_7": "Windows 7",
                  "windows_8": "Windows 8", "windows_8.1": "Windows 8.1", "windows_server_2003": "Windows Server 2003",
                  "windows_server_2008": "Windows Server 2008", "windows_server_2012": "Windows Server 2012"}


def _nums(v):
    m = re.match(r"\d+(?:\.\d+)*", v)
    return m.group(0).split(".") if m else None


def compact(raw):
    """Keep only what is needed from the 3 MB download."""
    out = {}
    for p in raw["result"]:
        rel = [{"name": str(r["name"]), "label": str(r.get("label") or r["name"]), "eol": r.get("eolFrom") or bool(r.get("isEol")),
                "latest": str((r.get("latest") or {}).get("name") or "")} for r in p.get("releases", [])]
        ids = []
        for i in p.get("identifiers") or []:
            c = parse_cpe(str(i.get("id"))) if i.get("type") == "cpe" else None
            if c:
                ids.append([c["vendor"], c["product"]])
        if rel:
            out[p["name"]] = {"label": p.get("label") or p["name"], "cpe": ids, "releases": rel}
    if len(out) < 50:
        raise ValueError("unexpectedly few products")
    return out


class Lifecycle:
    def __init__(self, db):
        self.db = db
        self.error = ""
        self._data, self._index = {}, {}
        raw = db.get_setting("eol_data")
        if raw:
            self._load(json.loads(raw))

    def _load(self, data):
        idx = {tuple(c): name for name, p in data.items() for c in p["cpe"]}
        for k, name in EXTRA.items():
            if name in data:
                idx.setdefault(k, name)
        self._data, self._index = data, idx

    @property
    def updated(self):
        return self.db.get_setting("eol_updated")

    def refresh(self, force=False):
        """→ True when new data was loaded."""
        if not force and self._data and self.updated and datetime.fromisoformat(self.updated) > datetime.now(timezone.utc) - MAX_AGE:
            return False
        try:
            r = requests.get(URL, timeout=60, headers={"User-Agent": "TOOB-NetPulse"})
            r.raise_for_status()
            data = compact(r.json())
        except Exception as e:
            self.error = f"End-of-life data could not be updated ({type(e).__name__})"
            log.warning(f"[netpulse] {self.error}: {e}")
            return False
        self.error = ""
        self._load(data)
        with self.db.tx():
            self.db.set_setting("eol_data", json.dumps(data))
            self.db.set_setting("eol_updated", now_iso())
        log.info(f"[netpulse] end-of-life data loaded for {len(data)} products")
        return True

    # ── Lookup ──────────────────────────────────────────────────
    @staticmethod
    def _state(eol):
        """→ (is_eol, date or '')"""
        if isinstance(eol, bool):
            return eol, ""
        return eol <= date.today().isoformat(), eol

    def _describe(self, name, r, version):
        p = self._data[name]
        ended, when = self._state(r["eol"])
        newer = next((x for x in p["releases"] if not self._state(x["eol"])[0] and _nums(x["name"])), None)
        return {"product": p["label"], "version": version, "release": r["label"], "eol": ended, "date": when, "latest": r["latest"],
                "supported": newer["label"] if newer else "", "url": f"https://endoflife.date/{name}"}

    def lookup(self, vendor, product, version):
        name = next((self._index[v] for v in variants(vendor, product) if v in self._index), None)
        have = _nums(version or "")
        if not name or not have:
            return None
        rels = [(r, n) for r in self._data[name]["releases"] if (n := _nums(r["name"])) and re.fullmatch(r"[\d.]+", r["name"])]
        hits = [(r, n) for r, n in rels if have[:len(n)] == n]
        if hits:
            r = max(hits, key=lambda x: len(x[1]))[0]
            return self._describe(name, r, version)
        if rels:
            r, n = min(rels, key=lambda x: [int(i) for i in x[1]])
            if self._state(r["eol"])[0] and vcmp(".".join(have), r["name"]) < 0:     # older than anything still listed
                return {**self._describe(name, r, version), "release": version, "date": "", "latest": ""}
        return None

    def for_service(self, cpes):
        out = []
        for t in cpes.split():
            c = parse_cpe(t)
            if c and c["part"] == "a":
                x = self.lookup(c["vendor"], c["product"], c["version"])
                if x and x not in out:      # nmap may list one product under two names
                    out.append(x)
        return out

    def for_os(self, release):
        """'ubuntu 20.04', 'debian 11' or 'windows 10.0.17763' → candidates.
        A Windows build is shared by desktop and server editions, so there can be several."""
        kind, _, ver = (release or "").partition(" ")
        if kind == "windows":
            rels = [(n, r) for n in ("windows", "windows-server") if n in self._data for r in self._data[n]["releases"]]
            hits = [x for x in rels if x[1]["latest"] == ver]
            if not hits and not ver.startswith("10."):      # e.g. Windows 7 without its service pack
                hits = [x for x in rels if x[1]["latest"].rsplit(".", 1)[0] == ver.rsplit(".", 1)[0]]
            return [self._describe(n, r, ver) for n, r in hits]
        if kind in self._data:
            return [self._describe(kind, r, ver) for r in self._data[kind]["releases"] if r["name"] == ver][:1]
        return []

    # ── Findings ────────────────────────────────────────────────
    @staticmethod
    def _finding(x, key, distro=False):
        name = f"{x['product']} {x['release']}".strip()
        fix = f"Upgrade to a supported release{' (newest: ' + x['supported'] + ')' if x['supported'] else ''}."
        if x["eol"]:
            old = not x["date"] or x["date"] < (date.today() - timedelta(days=365)).isoformat()
            detail = (f"Support ended on {x['date']}." if x["date"] else "Support has ended.") + " New security holes are no longer fixed by the maker."
            if distro:
                detail += " It appears to come from a Linux distribution, which may still patch it; check the distribution's support status."
            return _f(key, f"{name} is end-of-life", "Low" if distro else "High" if old else "Medium", detail + f" Source: {x['url']}", fix, "End of life")
        if x["date"] and x["date"] <= (date.today() + timedelta(days=90)).isoformat():
            return _f(key, f"{name} loses support soon", "Low", f"Support ends on {x['date']}. Source: {x['url']}", fix, "End of life")
        return None

    def service_findings(self, s):
        text = f"{s['version']} {s['banner']} {s['cpe']}".lower()
        distro = any(w in text for w in ("ubuntu", "debian", "+deb", ".el7", ".el8", ".el9", "centos", "red hat"))
        out = []
        for x in self.for_service(s["cpe"]):
            f = self._finding(x, "eol-" + x["url"].rsplit("/", 1)[-1], distro)
            if f:
                out.append(f)
        return out

    @staticmethod
    def _win_name(x):
        r = re.sub(r"\s*\((?:W|E|LTS|LTSC)\)", "", x["release"]).strip()
        return r if r.startswith("Windows") else f"Windows {r}"

    def os_name(self, release):
        """'windows 10.0.19045' → 'Windows 10 22H2 (build 19045)'"""
        if not release.startswith("windows "):
            return ""
        build = release.rsplit(".", 1)[-1]
        names = list(dict.fromkeys(self._win_name(x) for x in self.for_os(release) if "IoT" not in x["release"] and "SAC" not in x["release"]))
        return f"{' or '.join(names[:2]) or 'Windows'} (build {build})"

    def manual(self, choice):
        """'windows/10-22h2' as picked by an operator → lifecycle entry or None"""
        name, _, rel = (choice or "").partition("/")
        r = next((r for r in self._data.get(name, {}).get("releases", []) if r["name"] == rel), None)
        return self._describe(name, r, rel) if r else None

    def options(self):
        return [{"product": self._data[n]["label"], "releases": [{"value": f"{n}/{r['name']}", "label": r["label"], "eol": self._state(r["eol"])[0]}
                                                                for r in self._data[n]["releases"]]} for n in OS_PRODUCTS if n in self._data]

    def os_findings(self, release, os_cpes, manual=""):
        x = self.manual(manual)
        if x:
            if manual.startswith("windows"):
                x = {**x, "product": "", "release": self._win_name(x)}
            f = self._finding(x, "eol-os")
            return [f] if f else []
        if (release or "").startswith("windows "):
            return self._windows(release)
        c = self.for_os(release)
        if c:
            f = self._finding(c[0], "eol-os")
            return [f] if f else []
        return self._windows_guess(os_cpes)

    def _windows(self, release):
        """Exact build known. Home/Pro (W), Enterprise (E), LTSC and Server
        editions share build numbers but not end dates."""
        c = self.for_os(release)
        desktop = [x for x in c if x["url"].endswith("/windows") and "LTS" not in x["release"] and "IoT" not in x["release"].replace("IOT", "IoT")]
        other = [x for x in c if x not in desktop]
        main = desktop or other
        if not main:
            return []
        ended = [x for x in main if x["eol"]]
        last = lambda xs: max(xs, key=lambda x: x["date"] or "")
        fix = "Upgrade to a supported Windows version, or replace the device if it cannot run one."
        src = f" Source: {main[0]['url']}"
        if not ended:
            f = self._finding({**last(main), "product": "", "release": self._win_name(main[0])}, "eol-os") if len(main) == 1 else None
            return [f] if f else []
        name = self._win_name(ended[0])
        if len(ended) < len(main):
            alive = last([x for x in main if not x["eol"]])
            return [_f("eol-os", f"{name} is end-of-life for Home and Pro", "Medium",
                       f"Support ended on {last(ended)['date']} for Home and Pro. Enterprise and Education are supported until {alive['date']}." + src, fix, "End of life")]
        alive = [x for x in other if not x["eol"]]
        text = f"Support ended on {last(ended)['date']}. New security holes are no longer fixed, unless the device is enrolled in Microsoft's Extended Security Updates."
        if alive:
            names = " or ".join(dict.fromkeys(self._win_name(x) + (" LTSC" if "LTS" in x["release"] and "Server" not in x["release"] else "") for x in alive))
            return [_f("eol-os", f"{name} is end-of-life (unless it is {names})", "Medium", text + f" {names} uses the same build number and is still supported." + src, fix, "End of life")]
        return [_f("eol-os", f"{name} is end-of-life", "High", text + src, fix, "End of life")]

    def _windows_guess(self, os_cpes):
        """Only Nmap's estimate is known: report it when every candidate is out of support."""
        prods = {(parse_cpe(t) or {}).get("product", "") for t in (os_cpes or "").split()}
        known = dict(LEGACY_WINDOWS)
        ten = [x for x in (self._describe("windows", r, "") for r in self._data.get("windows", {}).get("releases", []))
               if x["release"].startswith("10 ") and not re.search(r"LTS|IoT", x["release"], re.I)]
        if ten and all(x["eol"] for x in ten):
            known["windows_10"] = "Windows 10"
        if not prods or not prods <= set(known):
            return []
        text = "Based on Nmap's OS detection, which is an estimate; it can mistake Windows 11 for Windows 10."
        if prods == {"windows_10"}:
            text = f"Support for the last Windows 10 version ended on {max(x['date'] for x in ten)}, apart from LTSC editions and devices enrolled in Extended Security Updates. " + text
        return [_f("eol-os", " or ".join(sorted(known[p] for p in prods)) + " is end-of-life", "Medium", text,
                   "Confirm the version on the device, then upgrade to a supported one.", "End of life")]
