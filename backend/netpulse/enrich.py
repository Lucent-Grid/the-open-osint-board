"""Gets more out of each scan: hidden software components, the exact OS
release, and weaknesses that have no CVE. Input is untrusted scan output."""

import re
from datetime import datetime, timedelta, timezone

# nmap and NVD often file the same product under different names. Without this
# table those products silently match no CVEs. First entry = NVD's current name.
ALIASES = [
    [("f5", "nginx"), ("nginx", "nginx"), ("igor_sysoev", "nginx")],
    [("oracle", "mysql"), ("mysql", "mysql")],
    [("redis", "redis"), ("redislabs", "redis")],
    [("vsftpd_project", "vsftpd"), ("vsftpd", "vsftpd")],
    [("dropbear_ssh_project", "dropbear_ssh"), ("matt_johnston", "dropbear_ssh_server"), ("dropbear_project", "dropbear")],
    [("elastic", "elasticsearch"), ("elasticsearch", "elasticsearch")],
    [("eclipse", "jetty"), ("mortbay", "jetty")],
    [("jenkins", "jenkins"), ("cloudbees", "jenkins")],
    [("microsoft", "internet_information_services"), ("microsoft", "internet_information_server"), ("microsoft", "iis")],
]
_ALIAS = {name: group for group in ALIASES for name in group}


def variants(vendor, product):
    return _ALIAS.get((vendor, product), [(vendor, product)])


def clean_version(v):
    """'5.7.33-0ubuntu0.18.04.1' → '5.7.33', '1.0.2k-fips' → '1.0.2k'.
    Pre-releases keep their suffix: 1.0-rc1 is not 1.0."""
    m = re.match(r"(\d+(?:\.\d+)*(?:[a-z]\d{0,2})?)(?=[-+~_ ])(?![-+~_. ]?(?:rc|alpha|beta|dev|pre))", v)
    return m.group(1) if m else v


# ── Extra components in headers and banners ─────────────────────
_V = r"(\d+(?:\.\d+)+[a-z]?\d*)"
_COMPONENTS = [(re.compile(p, re.I), c) for p, c in (
    (r"\bApache/" + _V, "apache:http_server"), (r"\bnginx/" + _V, "f5:nginx"), (r"\bPHP/" + _V, "php:php"),
    (r"\bOpenSSL/" + _V, "openssl:openssl"), (r"\bPython/" + _V, "python:python"), (r"\blighttpd/" + _V, "lighttpd:lighttpd"),
    (r"\bMicrosoft-IIS/" + _V, "microsoft:internet_information_services"), (r"\bTomcat/" + _V, "apache:tomcat"),
    (r"\bJetty\(" + _V, "eclipse:jetty"), (r"\bWordPress " + _V, "wordpress:wordpress"), (r"\bDrupal " + _V, "drupal:drupal"),
    (r"\bJoomla! " + _V, "joomla:joomla\\!"), (r"\bWerkzeug/" + _V, "palletsprojects:werkzeug"), (r"\bgunicorn/" + _V, "gunicorn:gunicorn"),
    (r"\bPhusion Passenger(?:\(R\))? " + _V, "phusion:passenger"), (r"X-Jenkins: " + _V, "jenkins:jenkins"),
    (r"\bmod_ssl/" + _V, None))]


def components(text):
    """Every product/version a banner gives away. nmap reports only the main
    one: 'Apache/2.4.6 OpenSSL/1.0.2k PHP/5.4.16' also contains two others."""
    out = []
    for rx, name in _COMPONENTS:
        m = rx.search(text)
        if m and name:
            out.append(f"cpe:/a:{name}:{m.group(1).lower()}")
    return out


def add_components(cpe, text):
    have = set()
    for c in cpe.split():
        p = c[5:].split(":")
        if len(p) >= 4 and p[3]:            # an entry without a version may be completed
            have.add(variants(p[1].lower(), p[2].lower())[0])
    extra = []
    for c in components(text):
        _, v, n, _ = c[5:].split(":")
        if variants(v, n)[0] not in have:
            extra.append(c)
    return " ".join([*cpe.split(), *extra])


# ── Exact OS release ────────────────────────────────────────────
_UBUNTU_SSH = {"6.6.1p1": "14.04", "7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04"}
_DEBIAN_SSH = {"6.7p1": "8", "7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13"}


def linux_release(text):
    m = re.search(r"\dubuntu\d*\.(\d\d\.(?:04|10))\b", text)
    if m:
        return f"ubuntu {m.group(1)}"
    m = re.search(r"[+~]deb(\d{1,2})u\d", text)
    if m:
        return f"debian {m.group(1)}"
    m = re.search(r"OpenSSH[_ ](\d[\w.]*?p\d)[ -]+(Ubuntu|Debian)", text)
    if m:
        rel = (_UBUNTU_SSH if m.group(2) == "Ubuntu" else _DEBIAN_SSH).get(m.group(1))
        if rel:
            return f"{m.group(2).lower()} {rel}"
    return ""


# ── Script output → weaknesses ──────────────────────────────────
def _f(key, title, sev, detail, fix, kind="Weakness", cve=""):
    return {"key": key, "title": title, "severity": sev, "detail": detail[:600], "fix": fix, "kind": kind, "cve": cve}


def _cert(script):
    out = script.find("table[@key='validity']/elem[@key='notAfter']")
    try:
        end = datetime.fromisoformat(out.text[:19]).replace(tzinfo=timezone.utc)
    except (AttributeError, TypeError, ValueError):
        return
    now = datetime.now(timezone.utc)
    if end < now:
        yield _f("cert-expired", "TLS certificate has expired", "Medium", f"Expired on {end:%Y-%m-%d}.", "Install a new certificate.")
    elif end < now + timedelta(days=21):
        yield _f("cert-expiring", "TLS certificate expires soon", "Low", f"Expires on {end:%Y-%m-%d}.", "Renew the certificate.")
    bits = script.findtext("table[@key='pubkey']/elem[@key='bits']") or ""
    if script.findtext("table[@key='pubkey']/elem[@key='type']") == "rsa" and bits.isdigit() and int(bits) < 2048:
        yield _f("cert-weak-key", f"TLS certificate uses a weak {bits}-bit key", "Medium", "RSA keys below 2048 bits are no longer considered safe.",
                 "Issue a certificate with a key of at least 2048 bits.")


def _tls(script):
    protos = {t.get("key") for t in script.findall("table") if t.find("table[@key='ciphers']") is not None}
    if protos & {"SSLv2", "SSLv3"}:
        yield _f("tls-sslv3", "Obsolete SSL protocol accepted", "High", "Accepts " + ", ".join(sorted(protos & {"SSLv2", "SSLv3"})) + ", which can be decrypted (POODLE, DROWN).",
                 "Allow only TLS 1.2 and 1.3.")
    if protos & {"TLSv1.0", "TLSv1.1"}:
        yield _f("tls-old", "Outdated TLS versions accepted", "Low", "Accepts " + ", ".join(sorted(protos & {"TLSv1.0", "TLSv1.1"})) + ".",
                 "Allow only TLS 1.2 and 1.3.")
    grade = script.findtext("elem[@key='least strength']") or ""
    if grade in ("D", "E", "F"):
        yield _f("tls-weak-cipher", "Broken encryption ciphers accepted", "Medium", f"Weakest cipher graded {grade} by Nmap.", "Disable weak ciphers.")


def check(script, service=""):
    """One <script> element → findings."""
    sid, text = script.get("id"), script.get("output", "")
    if sid == "ssl-cert":
        yield from _cert(script)
    elif sid == "ssl-enum-ciphers":
        yield from _tls(script)
    elif sid == "smb-protocols" and "SMBv1" in text:
        yield _f("smb1", "SMBv1 is enabled", "High", "SMBv1 is the obsolete file-sharing protocol used by WannaCry and NotPetya.", "Disable SMBv1.")
    elif sid == "smb2-security-mode" and re.search(r"not required|signing (?:is )?disabled", text, re.I):
        yield _f("smb-signing", "SMB signing is not required", "Medium", "Allows logins to be relayed by an attacker on the network (NTLM relay).", "Require SMB signing.")
    elif sid == "ftp-anon" and "Anonymous FTP login allowed" in text:
        yield _f("ftp-anon", "FTP allows anonymous login", "Medium", "Anyone can log in without a password.", "Disable anonymous access unless it is intended.")
    elif sid == "redis-info" and re.search(r"Version:?\s*\d|Operating System", text):
        yield _f("redis-open", "Redis is open without a password", "Critical", "Anyone on the network can read and change its data, and often take over the server.",
                 "Set a password and restrict access with a firewall.")
    elif sid == "mongodb-databases" and "totalSize" in text:
        yield _f("mongo-open", "MongoDB is open without a password", "Critical", "Anyone on the network can list and read its databases.", "Turn on authentication and restrict access.")
    elif sid == "memcached-info" and re.search(r"Process ID|Uptime", text):
        yield _f("memcached-open", "Memcached is open without a password", "High", "Anyone on the network can read cached data.", "Bind it to localhost or restrict access.")
    elif sid == "docker-version" and re.search(r"ApiVersion|Version", text):
        yield _f("docker-open", "Docker API is open without authentication", "Critical", "Anyone on the network can start containers and take over this machine.",
                 "Close the port or require TLS client certificates.")
    elif sid == "vnc-info" and re.search(r"\bNone \(1\)", text):
        yield _f("vnc-open", "VNC remote control needs no password", "Critical", "Anyone on the network can see and control the screen.", "Require a password or disable VNC.")
    elif sid == "rdp-enum-encryption" and re.search(r"(Native RDP|\bSSL): SUCCESS", text):
        yield _f("rdp-nla", "Remote Desktop does not require Network Level Authentication", "Medium", "The login screen is reachable before any authentication.", "Require NLA for Remote Desktop.")
    elif sid == "snmp-sysdescr" and text.strip():
        yield _f("snmp-public", "SNMP answers to the default password 'public'", "High", "Reveals device details and sometimes the configuration.", "Change the community string or use SNMPv3.")
    elif sid in ("smb-vuln-ms17-010", "ssl-heartbleed"):
        for t in script.findall("table"):
            if (t.findtext("elem[@key='state']") or "").upper().startswith(("VULNERABLE", "LIKELY VULNERABLE")):
                cve = re.search(r"CVE-\d{4}-\d{4,7}", " ".join(t.itertext()) + " " + (t.get("key") or ""))
                cve = cve.group(0) if cve else {"ssl-heartbleed": "CVE-2014-0160"}.get(sid, "")
                name = {"smb-vuln-ms17-010": "MS17-010 (EternalBlue)", "ssl-heartbleed": "Heartbleed"}[sid]
                yield _f("confirmed-" + sid, f"Vulnerable to {name}", "Critical", f"Confirmed by a direct test, not by version number. {cve}",
                         "Install the vendor's security update immediately.", "Confirmed", cve)


def cleartext(service):
    if service in ("telnet", "rlogin", "rsh", "login", "shell", "exec"):
        return [_f("cleartext-login", f"Unencrypted remote login ({service})", "Medium", "Passwords cross the network in clear text.", "Use SSH instead.")]
    return []


_NT = {2600: "5.1", 3790: "5.2", 6000: "6.0", 6001: "6.0", 6002: "6.0", 6003: "6.0", 7600: "6.1", 7601: "6.1", 9200: "6.2", 9600: "6.3"}


def windows_build(script):
    if script.get("id") == "smb-os-discovery":      # answers only where SMBv1 is on: mostly old machines
        text = script.findtext("elem[@key='os']") or ""
        if text.startswith("Windows XP"):
            return "windows 5.1.2600"
        m = re.match(r"Windows .*?\b(\d{4,5})\b(?! R2)(?: Service Pack.*)?$", text)
        n = int(m.group(1)) if m else 0
        return f"windows {_NT[n]}.{n}" if n in _NT else f"windows 10.0.{n}" if n >= 10240 else ""
    if script.get("id") == "rdp-ntlm-info":
        m = re.search(r"Product_Version: (\d+\.\d+\.\d+)", script.get("output", ""))
        return f"windows {m.group(1)}" if m else ""
    return ""


# ── Version hidden: which actively exploited bugs could apply? ──
def _norm(s):
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"\(.*?\)", "", s.lower())).strip("_")


def unverified(service, kev):
    """Product known, version not: CVE matching is impossible, so point at the
    actively exploited CVEs that exist for the product."""
    from .cve import parse_cpe
    cs = [c for c in map(parse_cpe, service["cpe"].split()) if c and c["part"] == "a"]
    for c in cs:
        names = variants(c["vendor"], c["product"])
        if any(x["version"] not in ("", "*", "-") and variants(x["vendor"], x["product"]) == names for x in cs):
            continue
        hits = sorted({k["cve_id"] for k in kev if (_norm(k["vendor"]), _norm(k["product"])) in names}, reverse=True)
        if hits:
            return [_f("unverified-kev", f"Version hidden: {len(hits)} actively exploited CVE(s) exist for {service['product'] or c['product']}", "Low",
                       "The service does not reveal its version, so TOOB cannot tell whether these apply: " + ", ".join(hits[:12]) + ("…" if len(hits) > 12 else ""),
                       "Check the installed version on the device itself.", "Unverified")]
    return []
