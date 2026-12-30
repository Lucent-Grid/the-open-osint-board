<div align="center">

# The Open OSINT Board

**Watch the world. Guard your network.**

A free, self-hosted threat intelligence dashboard. It collects public threat feeds, checks them against the devices on your own network, and keeps everything on your computer.

[![Tests](https://github.com/Lucent-Grid/the-open-osint-board/actions/workflows/test.yml/badge.svg)](https://github.com/Lucent-Grid/the-open-osint-board/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-4a63ff)](LICENSE)
![Windows, Linux and macOS](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Linux%20%7C%20macOS-4a63ff)

[Quick start](#quick-start) · [New in 2.0](#new-in-20) · [All features](#everything-from-the-first-version-improved) · [Manual](docs/MANUAL.md) · [Changelog](CHANGELOG.md)

</div>

![The TOOB dashboard, saying that two devices need attention](docs/assets/dashboard.png)

No subscription, no cloud account, no telemetry. Every published CVE since 1999, CISA's list of exploited vulnerabilities and MITRE ATT&CK come with TOOB, so it is useful from the first start without any API key.

*The network, cases and feed entries in these screenshots are demo data.*

---

## New in 2.0

### Your own network, checked against real threats

TOOB finds the devices on your network and scans them with Nmap, on demand or on a schedule. It matches their software against known CVEs, puts the ones being exploited first, and points out end-of-life systems and weak settings. Every device gets a risk score.

![A device with risk score 99, its open ports and end-of-life software](docs/assets/network-device.png)

[Network guide](docs/NETPULSE.md)

### A knowledge graph of who attacks what

All threat groups, malware, tools and campaigns in MITRE ATT&CK, connected to your indicators, CVEs, devices and cases. Start from one of your devices and see which groups are known to exploit its weaknesses.

![Knowledge graph around one threat group, with a device it could affect](docs/assets/knowledge-graph.png)

### A library that remembers

The first version showed only the latest download of each feed. TOOB now keeps what it collects in a database on your computer and searches all of it at once, with more than 430,000 CVEs. After the first start it asks its sources only for what is new.

![The CVE page with search and filters](docs/assets/cves.png)

### Eyes on the Ground, rebuilt

Live public traffic cameras straight from 22 road agency sources in the US, British Columbia, London, Finland and New Zealand, without a key. A free key adds 11 more US states. Watch one camera full screen, or up to 24 together on a wall, some with live video.

![A wall of six public traffic cameras](docs/assets/cameras.jpg)

*Pictures: Minnesota DOT, NZ Transport Agency Waka Kotahi, Fintraffic / digitraffic.fi (CC BY 4.0), Transport for London, New York City DOT, Alabama DOT.*

### Works with your other tools

TAXII 2.1 for Splunk, Sentinel, Elastic or OpenCTI, a MISP feed, block lists for firewalls and Pi-hole, and webhooks for Slack, Discord and Teams. Bring in your own feeds, or import STIX, MISP, CSV, JSON or plain text.

![Integrations page with addresses for other tools](docs/assets/integrations.png)

[Integrations guide](docs/INTEGRATIONS.md)

### Made for a team

- **Shared work:** cases, reports, notes and watchlists are stored on the server, with Operator and Analyst accounts
- **Automation:** rules that alert, open a case, watch a value or call a webhook, day and night
- **Safer logins:** two-factor codes from any authenticator app, and single sign-on with OpenID Connect
- **Audit log:** who did what and when, with export and a check for changes

### A new look, in its own window

On Windows, `TOOB.exe` opens as its own application. Ctrl+K searches or jumps to anything, and the layout works from phones to ultrawide screens. Switch between dark and light, and the moon makes way for the sun.

| Dark | Light |
|---|---|
| ![Login page in dark mode with the moon](docs/assets/login-dark.png) | ![Login page in light mode with the sun](docs/assets/login-light.png) |

---

## Everything from the first version, improved

| Feature | What it does | New in 2.0 |
|---|---|---|
| **Dashboard** | Live widgets you can add, resize and rearrange | Starts with what needs your attention on your own network |
| **IOC Pivot** | Search an IP, domain, URL, hash, CVE or malware name in all feeds at once | Searches everything ever collected |
| **IOC Manager** | Indicators from ThreatFox, Feodo Tracker and URLhaus, with filters | One entry per indicator, with all its sources and a combined confidence |
| **Malware samples** | Submissions to MalwareBazaar with hashes and families | Full history, searchable by family, file name, tag or hash |
| **Phishing URLs** | Known phishing links | Now from OpenPhish; older links stay searchable |
| **CVEs** | NIST NVD and CISA's exploited list | Every CVE since 1999, updated every 2 hours |
| **MITRE ATT&CK** | All enterprise techniques and tactics | Connected to groups, malware and your devices |
| **Threat groups** | Who is behind attacks | All ATT&CK groups instead of a hand-picked list, plus your team's notes |
| **Campaigns, Cases, Reports** | Track investigations and write them up | Shared with your team |
| **Watchlist** | Alerts you when a value you follow is reported | Checked against the whole library |
| **Threat Map** | Attacking addresses on a world map | More sources |
| **Timeline** | Indicators, CVEs and your own work in order | |
| **Feed Status** | Shows which sources are working | Also shows what is stored and how current it is |
| **Export** | CSV, JSON and STIX 2.1 | Export the page or everything |

<table>
<tr>
<td width="50%"><img src="docs/assets/threat-map.png" alt="Threat map"><br><b>Threat Map</b></td>
<td width="50%"><img src="docs/assets/threat-group.png" alt="Profile of the group APT28"><br><b>Threat group profile</b></td>
</tr>
</table>

The [manual](docs/MANUAL.md) describes every page.

---

## Quick start

### Windows

1. Download `TOOB-windows.zip` from the [Releases page](https://github.com/Lucent-Grid/the-open-osint-board/releases) and unzip it.
2. Double-click `TOOB.exe`. Keep the `library` folder next to it.
3. Create your account. It becomes the first Operator (administrator).

Python is not needed. The file is not code-signed, so Windows may show "Windows protected your PC". Choose **More info → Run anyway**, or build it yourself with `build_exe.bat`.

Closing the window stops TOOB, including scans and automation. Minimise it to keep it working.

### Linux and macOS

```bash
git clone https://github.com/Lucent-Grid/the-open-osint-board.git
cd the-open-osint-board
chmod +x start.sh
./start.sh          # or: sudo ./start.sh   for OS detection and passive discovery
```

This needs Python 3.9 or newer (Debian/Ubuntu: `sudo apt install python3 python3-venv nmap`). TOOB opens at `http://localhost:5000`.

### Good to know

- **Network scanning** needs [Nmap](https://nmap.org/download). Only scan networks you own or have written permission to test.
- **Disk space:** about 1 GB for the library, which fills in the background during the first minutes.
- **Sharing with your team or other machines:** follow the [team server steps](docs/NETPULSE.md). Never expose TOOB to the internet.
- **Coming from the first version?** Your cases and watchlists are stored in the browser that opened `frontend/index.html`. Start TOOB, open that file once in the same browser and log in. TOOB offers to copy them to the server.

---

## API keys

All free, and all optional. Enter them under **Settings → API Keys**. The [manual](docs/MANUAL.md#api-keys--setup-guide) shows how to get each one.

| Key | What it adds |
|---|---|
| **abuse.ch** | Malware samples, malicious URLs and ThreatFox indicators. The one most worth having |
| **AbuseIPDB** | 10,000 more reported addresses on the threat map |
| **NVD** | Faster CVE updates |
| **State 511 sites** | Cameras in 11 more US states |

---

## Privacy and security

- Your devices, cases and accounts stay on your computer. Device software is compared with the CVE library locally. Only while that library fills for the first time does TOOB ask NVD about product names and versions, and you can turn that off.
- Public IP addresses from the feeds, and ones you look up, are sent to ip-api.com to find their location.
- TOOB listens only on your own computer unless you set it up for a team.
- Found a security problem? Please report it as described in [SECURITY.md](SECURITY.md).

---

## Documentation

| | |
|---|---|
| [Manual](docs/MANUAL.md) | Every page and setting, API keys, how TOOB works inside |
| [Network and team server guide](docs/NETPULSE.md) | Scanning, passive discovery, HTTPS for a team |
| [Integrations guide](docs/INTEGRATIONS.md) | Splunk, Sentinel, OpenCTI, MISP, firewalls, Pi-hole, webhooks |
| [Changelog](CHANGELOG.md) | What changed in each version |
| [Contributing](CONTRIBUTING.md) | Running the tests and suggesting changes |

---

## Credits and licence

Developed by **Lucent Grid** and released under the [MIT licence](LICENSE). `TOOB.exe` also contains Scapy (GPL-2.0-only), so the packaged file is distributed under GPL-2.0 terms; the [manual](docs/MANUAL.md#third-party-components-in-toobexe) has the details.

Data comes from abuse.ch, CISA, NIST NVD, MITRE ATT&CK, OpenPhish, AbuseIPDB, endoflife.date and the road agencies named on the camera page. Maps by OpenFreeMap and OpenStreetMap contributors. TOOB is not affiliated with or endorsed by any of them. Paid plans some of them offer are between you and them.
