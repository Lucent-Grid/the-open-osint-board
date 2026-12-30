"""NetPulse configuration + scan-scope safety rules.

Every scan target goes through check_target(); nothing else may build an
nmap command line."""

import ipaddress
import json

# Hard-coded: ranges that may be scanned without an explicit whitelist entry.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8")]
MIN_PREFIX = 16          # largest single range: /16 (65,536 addresses)
MAX_RANGES = 64

DEFAULTS = {
    "target_cidrs": [],
    "exclusions": [],
    "public_whitelist": [],
    "port_profile": "top1000",       # top100 / top1000 / full
    "timing": 3,                     # nmap -T1..-T4
    "max_rate": 500,                 # packets/sec, 0 = unlimited
    "os_detection": True,
    "schedule_enabled": False,
    "sweep_minutes": 15,
    "service_hours": 24,
    "deep_days": 0,                  # scheduled deep scan (all ports), 0 = off
    "udp_scan": True,                # common UDP services; needs administrator/root
    "weakness_checks": True,         # read-only configuration checks (TLS, SMB, open databases, ...)
    "nvd_lookup": True,              # send product/version CPEs to NVD for matching
    "passive_enabled": False,
    "passive_interface": "",
    "auto_scan_new": False,          # queue a scan when the listener sees a new host
}


class ScopeError(ValueError):
    pass


def parse_net(text):
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ScopeError(f"'{text}' is not a valid IP address or CIDR range")
    if net.version != 4:
        raise ScopeError(f"'{text}': only IPv4 targets are supported")
    return net


def is_private(net):
    return any(net.subnet_of(p) for p in PRIVATE_NETS)


def is_private_ip(ip):
    try:
        return is_private(parse_net(ip))
    except ScopeError:
        return False


def check_target(text, cfg):
    """Return the normalised target, or raise ScopeError."""
    net = parse_net(text)
    if net.prefixlen < MIN_PREFIX:
        raise ScopeError(f"{net} is too large — the limit is a /{MIN_PREFIX} per range")
    if not is_private(net):
        allowed = [parse_net(w) for w in cfg["public_whitelist"]]
        if not any(net.subnet_of(w) for w in allowed):
            raise ScopeError(f"{net} is a public address range. Add it to the public "
                             "whitelist first, and only if you are authorised to scan it")
    for x in cfg["exclusions"]:
        if net.subnet_of(parse_net(x)):
            raise ScopeError(f"{net} is on the exclusion list")
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def is_excluded(ip, cfg):
    try:
        n = parse_net(ip)
    except ScopeError:
        return True
    return any(n.subnet_of(parse_net(x)) for x in cfg["exclusions"])


def in_targets(ip, cfg):
    try:
        n = parse_net(ip)
    except ScopeError:
        return False
    return any(n.subnet_of(parse_net(t)) for t in cfg["target_cidrs"])


def _int(data, key, lo, hi):
    v = data[key]
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise ScopeError(f"{key} must be a number")
    try:
        v = int(v)
    except ValueError:
        raise ScopeError(f"{key} must be a whole number")
    if not lo <= v <= hi:
        raise ScopeError(f"{key} must be between {lo} and {hi}")
    return v


def _nets(data, key):
    v = data[key]
    if not isinstance(v, list) or len(v) > MAX_RANGES * 4:
        raise ScopeError(f"{key} must be a list")
    out = []
    for x in v:
        if str(x).strip():
            n = parse_net(x)
            s = str(n.network_address) if n.prefixlen == 32 else str(n)
            if s not in out:
                out.append(s)
    return out


def load_config(db):
    cfg = json.loads(json.dumps(DEFAULTS))
    raw = db.get_setting("netpulse_config")
    if raw:
        cfg.update({k: v for k, v in json.loads(raw).items() if k in DEFAULTS})
    return cfg


def save_config(db, data):
    """Validate a partial update and store it. Raises ScopeError."""
    if not isinstance(data, dict):
        raise ScopeError("Expected a JSON object")
    cfg = load_config(db)
    for k in ("public_whitelist", "exclusions", "target_cidrs"):
        if k in data:
            cfg[k] = _nets(data, k)
    for w in cfg["public_whitelist"]:
        if parse_net(w).prefixlen < MIN_PREFIX:
            raise ScopeError(f"Whitelist entry {w} is too large (max /{MIN_PREFIX})")
    if len(cfg["target_cidrs"]) > MAX_RANGES:
        raise ScopeError(f"At most {MAX_RANGES} target ranges")
    for t in cfg["target_cidrs"]:
        check_target(t, cfg)
    if "port_profile" in data:
        if data["port_profile"] not in ("top100", "top1000", "full"):
            raise ScopeError("port_profile must be top100, top1000 or full")
        cfg["port_profile"] = data["port_profile"]
    for k, lo, hi in (("timing", 1, 4), ("max_rate", 0, 10000),
                      ("sweep_minutes", 5, 1440), ("service_hours", 1, 720), ("deep_days", 0, 365)):
        if k in data:
            cfg[k] = _int(data, k, lo, hi)
    for k in ("os_detection", "schedule_enabled", "nvd_lookup", "passive_enabled", "auto_scan_new", "udp_scan", "weakness_checks"):
        if k in data:
            if not isinstance(data[k], bool):
                raise ScopeError(f"{k} must be true or false")
            cfg[k] = data[k]
    if "passive_interface" in data:
        cfg["passive_interface"] = str(data["passive_interface"] or "")[:200]
    db.set_setting("netpulse_config", json.dumps(cfg))
    return cfg
