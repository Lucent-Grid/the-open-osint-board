# TOOB backend

Setup, usage, and security notes are in the [main README](../README.md). The network module is described in [docs/NETPULSE.md](../docs/NETPULSE.md).

```bash
pip3 install -r requirements.txt
python3 server.py --help
python3 -m pytest tests        # needs: pip3 install -r requirements-dev.txt
```

---

## Live Data Sources & Refresh Schedule

| Feed | Source | Data | Refresh |
|------|--------|------|---------|
| MalwareBazaar | abuse.ch | Recent malware samples (SHA256, family, tags) | **10 min** |
| URLhaus | abuse.ch | Malicious URLs actively distributing malware | **10 min** |
| ThreatFox | abuse.ch | IOCs (C2 IPs, domains, hashes) with malware tags | **15 min** |
| Feodo Tracker | abuse.ch | Botnet C2 IP blocklist (Emotet, QBot, etc.) | **30 min** |
| SSL Blacklist | abuse.ch | Malicious SSL certificate SHA1 hashes | **30 min** |
| OpenPhish | openphish.com | Phishing URLs | **12 hours** |
| DShield, blocklist.de, CINS Score, IPsum | various | Reported IP addresses | **30 min to 6 hours** |
| AbuseIPDB | abuseipdb.com | Reported IP addresses | **6 hours** |
| NVD / NIST | nvd.nist.gov | All CVEs; only changes are downloaded | **2 hours** |
| CISA KEV | cisa.gov | Known Exploited Vulnerabilities catalog | **6 hours** |
| MITRE ATT&CK | github.com/mitre/cti | Full enterprise technique/tactic database | **24 hours** |
| Traffic cameras | 22 road agencies, see `cameras.py` | Camera lists; pictures are loaded while someone watches | **12 hours** |

All feeds are free. Some need a free API key; see the main README.

---

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/status` | Health check — all feed statuses and record counts |
| `GET /api/library/summary` | Totals, distributions, what is new today, library state |
| `GET /api/library/cves?q=&severity=&exploited=1&days=&min=&sort=&dir=&offset=&size=` | Search all CVEs |
| `GET /api/library/cves/<id>` | One CVE with references, products and CISA details |
| `GET /api/library/iocs?q=&sources=ThreatFox\|URLhaus&type=&severity=` | Search IOCs; also `/malware` and `/phishing` |
| `POST /api/library/check` | `{"values": [...]}`: where these exact values are reported |
| `GET /api/library/export/<cves\|iocs\|malware\|phishing\|mitre>.<csv\|json\|txt\|stix>` | Download everything that matches the same filters |
| `GET /api/iocs` | Newest IOCs (ThreatFox + Feodo + URLhaus) |
| `GET /api/malware` | MalwareBazaar recent samples |
| `GET /api/vulns` | Newest CISA KEV additions and critical CVEs |
| `GET /api/phishing` | Newest phishing URLs |
| `GET /api/mitre?tactic=X&q=Y` | MITRE ATT&CK techniques (filterable) |
| `GET /api/stream` | Unified event stream across all feeds |
| `GET /api/feed/<name>` | Raw feed data for any specific source |
| `POST /api/refresh/<name>` | Manually trigger a feed refresh |
| `GET /api/layout` | Retrieve saved dashboard layout for authenticated user |
| `POST /api/layout` | Save dashboard layout for authenticated user |
| `GET /api/cameras`, `/sources`, `/one/<id>`, `/image/<id>?v=0` | Public traffic cameras, their sources, one camera, its current picture |
| `GET /api/graph/search?q=`, `/node?id=`, `/exposure` | Knowledge graph: find, open, and groups that threaten your devices |
| `GET /api/graph/entities/<intrusion-set\|malware\|tool\|campaign>?q=` | ATT&CK entries with counts |
| `GET /api/graph/bundle/<id>` | One entry and its connections as STIX 2.1 |
| `POST /api/import` | `{"text": "...", "label": "", "severity": "High", "preview": false}` |
| `/taxii2/`, `/misp/`, `/blocklist/<ips\|domains\|hosts\|urls\|sha256\|md5>.txt` | For other tools, see [docs/INTEGRATIONS.md](../docs/INTEGRATIONS.md) |
| `/api/feeds/custom`, `/api/tokens`, `/api/webhooks`, `/api/rules` | Own feeds, tokens, webhooks, rules |
| `GET /api/log?after=0` | Operator: newest server messages |
| `GET /api/audit?q=&user=&days=`, `/api/audit/verify` | Operator: audit log |
| `GET /api/workspace?since=N` | Shared cases, reports, watchlist, … changed since revision N |
| `POST /api/workspace/sync` | Send changed records; conflicts are returned for merging |
| `GET /api/network/devices` | Device inventory with risk scores |
| `GET /api/network/devices/<id>` | Full device profile |
| `PATCH /api/network/devices/<id>/vulns/<cve>` | Set status: Open, Mitigated, False Positive |
| `PATCH /api/network/findings/<id>` | Same, for end-of-life and weakness findings |
| `GET /api/network/devices/<id>/export?format=md\|json\|stix` | Download a report |
| `POST /api/network/devices/<id>/escalate` | Open a shared case from the device |
| `GET /api/network/scans/status`, `GET /api/network/passive` | Jobs and passive log |
| `POST /api/network/scans/trigger` | Operator: `{"target": "192.168.1.0/24", "scan_type": "full"}` |
| `POST /api/network/scans/<id>/cancel` | Operator |
| `GET/POST /api/network/config` | Operator: scope, schedule, listener, health checks |
| `PATCH/DELETE /api/network/devices/<id>` | Operator: mark as known, remove |

Send `Authorization: Bearer <API token>`. The browser uses its login token in the `X-Auth-Token` header.

---

## What's Live vs Static

### ✅ Fully Live (auto-refreshed)
- **IOCs** — ThreatFox C2s, Feodo botnet IPs, URLhaus malicious URLs
- **Malware Samples** — MalwareBazaar with family/hash/tag data
- **Phishing URLs** — OpenPhish links, with history
- **Vulnerabilities** — all CVEs (NVD) + CISA KEV
- **MITRE ATT&CK** — techniques, groups, malware, tools, campaigns and mitigations
- **SSL Blacklist** — Malicious certificate hashes
- **Activity Stream** — Unified event feed across all sources

### Your own records
- **Actor notes and campaigns**: written by your team. Groups, malware and campaigns from ATT&CK are on the Threat Groups page.
- **Cases / Reports** — Intentionally internal. Your own workflow data.

---

## Adding More Sources

Use **Integrations → Bring data in → Add a feed** for any list, STIX file, MISP feed or TAXII collection. No code needed.
