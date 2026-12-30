# The Open OSINT Board

**A fully self-hostable, browser-based open source intelligence dashboard.**

The Open OSINT Board (TOOB) aggregates live threat intelligence from 9 public OSINT feeds into a single, unified interface — no cloud account, no subscription, no telemetry. Run it locally on your own machine in under two minutes.

> **Developed by Lucent Grid.** TOOB is not affiliated with, endorsed by, or partnered with any of the third-party data sources it connects to. All external feeds are publicly available open source intelligence. Any paid tiers offered by those vendors are entirely at the user's discretion, and all payments go directly to those respective vendors.

---

## Table of Contents

- [What It Does](#what-it-does)
- [Quick Start](#quick-start)
- [Manual Start](#manual-start)
- [API Keys — Setup Guide](#api-keys--setup-guide)
- [Navigating the App](#navigating-the-app)
- [Tab Reference](#tab-reference)
- [Search](#search)
- [The Library](#the-library)
- [API Rate Limits](#api-rate-limits)
- [How It Works — Technical Overview](#how-it-works--technical-overview)
- [Architecture](#architecture)
- [Connecting Other Tools](#connecting-other-tools)
- [Security Notes](#security-notes)
- [Requirements](#requirements)

---

## What It Does

TOOB collects data from public OSINT sources, keeps it in a searchable library on your own server, and presents it in one place:

- **IOC feeds** — malicious IPs, domains, URLs, and file hashes from ThreatFox, Feodo Tracker, and URLhaus
- **Malware samples** — submissions to MalwareBazaar with hashes, family tags, and file metadata
- **Phishing URLs** — phishing links from OpenPhish
- **Vulnerabilities** — every published CVE since 1999 (NIST NVD), with the CISA Known Exploited Vulnerabilities catalog. Included with TOOB, so it works from the first start without any key
- **MITRE ATT&CK** — the full enterprise technique and tactic database, searchable and filterable
- **Threat groups** — every group, malware family, tool and campaign in MITRE ATT&CK, connected to the IOCs in your library
- **Knowledge graph** — see which groups exploit the CVEs on your own devices, and follow any connection from there
- **Threat map** — live geolocation of active C2 infrastructure plotted on a world map
- **Traffic cameras** — live public cameras from 22 road agencies in the US, British Columbia, London, Finland and New Zealand, without any key
- **Network assets (NetPulse)** — device inventory, scheduled Nmap scans, CVE matching, end-of-life and weak-configuration checks, and passive discovery for your own network ([guide](docs/NETPULSE.md))
- **Shared workspace** — cases, reports, and watchlists in one server database, with Operator and Analyst logins
- **Integrations** — TAXII 2.1, MISP, block lists for firewalls and Pi-hole, webhooks, your own feeds, imports and API tokens ([guide](docs/INTEGRATIONS.md))
- **Automation** — rules that alert, open a case or call a webhook, day and night
- **Accountability** — audit log, two-factor login and single sign-on

Everything runs on your own server. Your data stays there. Devices are matched against the local CVE library. Only while that library is still filling for the first time does NetPulse ask NVD directly, sending product names and versions; you can turn that off.

---

## Screenshots

### Dashboard
![Dashboard](docs/assets/TOOB_SS1.png)
*Live widget dashboard — event stream, charts, botnet C2 feed, and mini threat map*

---

## Quick Start

**Windows:** download the release, unzip it, and double-click `TOOB.exe`. Keep the `library` folder next to it: it holds the CVE library. Python is not needed. TOOB opens in its own window. Closing the window stops TOOB, including scans and automation; minimise it to keep it working. The server's messages are under **Settings → Server log**, for Operators, and in `backend/data/toob.log`.

You can also use it in a browser at `http://localhost:5000` while it runs. `TOOB.exe --open-browser` skips the window and shows the server's messages in a console, and `TOOB.exe --no-browser` runs the server only. The window uses Microsoft Edge WebView2, which is part of Windows 10 and 11; if it is missing, TOOB opens in your browser.

The file is not code-signed, so Windows SmartScreen may show "Windows protected your PC". Choose **More info → Run anyway**, or build it yourself with `build_exe.bat`.

**Linux / macOS:** (Debian/Ubuntu: `sudo apt install python3 python3-venv nmap`)
```bash
chmod +x start.sh
./start.sh          # or: sudo ./start.sh   for OS detection and passive discovery
```

**For network scanning** install [Nmap](https://nmap.org/download). Its Windows installer also offers Npcap, which passive discovery needs. See [docs/NETPULSE.md](docs/NETPULSE.md).

**Upgrading from the first version:** your saved cases and watchlists are in the browser that opened `frontend/index.html`. Start TOOB, open that file once in the same browser, and log in. TOOB offers to copy your records to the server. After that, use `http://localhost:5000`.

---

## Manual Start

```bash
pip3 install -r backend/requirements.txt
python3 backend/server.py --open-browser      # --help lists all options
```
On Windows, `start.bat` does the same.

---

## The Library

TOOB stores everything it collects in `backend/data/library.db` (about 550 MB) and searches that, instead of only the latest download.

- **First start:** the `library/` folder in this repository holds every published CVE, CISA's exploited list and MITRE ATT&CK. TOOB loads it in the background in a few minutes, newest years first. No key needed, and you can use TOOB meanwhile.
- **After that:** TOOB asks NVD every 2 hours only for CVEs added or changed since the last check. Other sources are asked only for new entries, or only downloaded again if the file has changed.
- **History is kept:** IOCs, malware samples and phishing links stay searchable after a source drops them. Addresses on the IP blocklists are removed 90 days after they leave the list.
- **Without the `library/` folder,** TOOB downloads all CVEs from NVD once. That can take an hour or more without a key, and continues where it stopped if interrupted.
- **Refreshing the folder for GitHub:** run `TOOB.exe --export-library` or `./start.sh --export-library`. Every few months is enough. It contains public data only: never devices, cases, accounts, keys or key-only feeds. See [library/README.md](library/README.md).

---

## API Keys — Setup Guide

Most of TOOB's core feeds work without any API key at all. Keys unlock higher rate limits and additional features. **Each user should obtain their own keys** — sharing keys across multiple deployments will drain rate limits quickly and risks account suspension.

Keys are entered in the app under **Settings → API Keys**, and saved to `backend/config.json` on your machine.

---

### Which Feeds Need a Key?

| Feed | Key Required? | Without Key | With Key |
|------|--------------|-------------|----------|
| MalwareBazaar (abuse.ch) | **Required** | No malware samples | Full access |
| URLhaus (abuse.ch) | **Required** | No malicious URLs | Full access |
| ThreatFox (abuse.ch) | **Required** | No ThreatFox IOCs | Full access |
| AbuseIPDB | Optional | Threat map uses the other IP lists | 10,000 more reported addresses |
| NVD / NIST | Optional | Full CVE library | Faster updates |
| 511 sites of 11 more US states | Optional | 22 camera sources | Those states too |
| CISA KEV | None — always free | Full access | — |
| Feodo Tracker | None — always free | Full access | — |
| SSL Blacklist | None — always free | Full access | — |
| OpenPhish | None — always free | Full access | — |
| MITRE ATT&CK | None — always free | Full access | — |

---

### Getting Each Key

#### abuse.ch — MalwareBazaar, URLhaus, ThreatFox

All three abuse.ch feeds use the **same API key**.

1. Go to [https://abuse.ch/](https://abuse.ch/) and click **Login / Register**
2. Create a free account
3. Go to your profile and copy your API key
4. In TOOB → Settings → API Keys, paste the key into each of the three abuse.ch fields

#### AbuseIPDB

Powers the Threat Map's IP geolocation and IOC reputation enrichment.

1. Register at [https://www.abuseipdb.com/register](https://www.abuseipdb.com/register)
2. Go to **Account → API** and create a key
3. Copy it into Settings → API Keys → AbuseIPDB

Free tier: **1,000 IP checks per day.** Paid plans are available directly at abuseipdb.com and increase the daily limit significantly. All purchases go directly to AbuseIPDB — TOOB and Lucent Grid are not affiliated with them.

#### NVD / NIST National Vulnerability Database

The CVE feed works without a key, but a key gives 10× the request rate.

1. Request a free key at [https://nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key)
2. Approval is automatic and near-instant
3. Paste it into Settings → API Keys → NVD

Without key: 5 requests per 30 seconds. With key: 50 requests per 30 seconds.

#### More camera states

New York State, Ohio, Georgia, North Carolina, Arizona, Wisconsin, Nevada, Utah, Louisiana, Idaho and Alaska ask for a key. It is free. The sign-up links are on the camera page under **Add more states**, and the keys go in there too.

---

### Saving Keys

After pasting your keys in Settings → API Keys, click **SAVE KEYS & RELOAD FEEDS**. The keys are written to `backend/config.json` and the feeds restart immediately. You can verify which keys are active by clicking **CHECK KEY STATUS**.

---

## Navigating the App

The left sidebar is divided into these sections:

| Section | Tabs |
|---------|------|
| **Intelligence** | Dashboard, Threat Groups, Campaigns |
| **Live Observables** | IOC Pivot, IOC Manager, Watchlist, Malware Samples, Phishing URLs |
| **Vulnerabilities** | CVEs (KEV+NVD), MITRE ATT&CK |
| **Operations** | Cases, Reports, Timeline, Feed Status |
| **Visualize** | Threat Map, Eyes on the Ground, Knowledge Graph |
| **Network** | Network Assets |
| **System** | Integrations, Automation, Audit Log, Settings |

The global search bar at the top accepts any IOC, CVE ID, malware family name, domain, IP, or hash and routes it directly to the IOC Pivot for a cross-feed search.

---

## Tab Reference

### Dashboard

The main hub. Displays a live-updating grid of configurable widgets:

- **Live Event Stream** — real-time unified feed of all incoming OSINT events
- **Botnet C2 (Feodo)** — active botnet command-and-control IPs with ASN and status
- **IOC Type Distribution** — donut/bar chart breaking down IOC types (Domain, URL, IP, Hash)
- **Top Malware Families** — bar chart of most-seen malware families in the live feed
- **Severity Distribution** — breakdown of IOC severity levels across the feed
- **IOC Activity Timeline** — line chart showing IOC volume over time
- **CVSS Score Distribution** — histogram of CVE severity scores
- **Recent Malware** — latest MalwareBazaar submissions with hash and family
- **Top Active IOCs** — highest-confidence current indicators from the live feed
- **Mini Threat Map** — compact world map with country outlines and live C2 location dots

**Customising your dashboard:**
- Click the **pencil icon** (top right of the page) to enter Edit Mode
- Drag widgets to reorder them
- Click the column toggle on each widget header to resize between narrow and wide
- Click **+ ADD WIDGET** to add any available widget type
- Click the chart type buttons (donut / bar / line) on chart widgets to switch visualisation style
- Click **× REMOVE** on a widget to remove it
- Your layout is saved per-user to the backend and persists across refreshes, logouts, and different browsers on the same server

---

### Threat Groups

Every group, malware family, tool and campaign described by MITRE ATT&CK, updated daily.

- Search by name, any alias, or ATT&CK number
- Each row shows how many IOCs in your library belong to it. For groups this counts the malware ATT&CK says they use; other criminals may use the same malware, so an IOC alone does not prove who is behind an attack
- Open one to see its malware, techniques, exploited CVEs, affected devices of yours, and the mitigations ATT&CK recommends. Export it as STIX 2.1
- **Your team's notes** holds actors you write up yourself, shared with everyone who can log in

A new installation contains invented sample notes, campaigns, cases and reports to show how the pages look. **Remove the samples** deletes them.

---

### Campaigns

Tracks threat campaigns — active, under monitoring, and historical.

- Click any campaign card to open the full detail modal:
  - Full description and start date
  - Actor attribution — actor name links to their profile on the Threat Groups page
  - Live IOC count and matched malware families from ThreatFox (via attributed actor)
  - Reported IOC count vs live feed match count displayed side by side
  - Linked cases from your Operations workspace (matched by overlapping tags and actor keywords)
  - Edit all fields and Delete with confirmation
- Add new campaigns with **+ NEW CAMPAIGN**

---

### IOC Pivot

The core cross-feed search and enrichment tool. Type any of the following and press Enter or click **PIVOT →**:

- **IP address** — matched against ThreatFox, Feodo, and URLhaus; geolocated via ip-api.com; reputation scored via AbuseIPDB
- **Domain** — matched against ThreatFox and URLhaus
- **URL** — matched against URLhaus and OpenPhish
- **File hash** (MD5 or SHA256) — matched against MalwareBazaar and ThreatFox
- **CVE ID** (e.g. CVE-2024-12345) — matched against NVD and CISA KEV
- **Malware family name** — matched across all feeds simultaneously

Results show the newest 10 matches per source and the total for each. Export results as JSON, CSV, or STIX 2.1 directly from the results panel.

The global search bar at the top of every page routes here. After submitting, the search bar dims the query text briefly to confirm the search fired before clearing.

### IOC Pivot — Cross-Feed Search
![IOC Pivot](docs/assets/TOOB_SS2.png)
*Searching across all feeds simultaneously — matched IOCs, malware samples, feed coverage, and external pivot links*

---

### IOC Manager

Every IOC collected from ThreatFox, Feodo Tracker, and URLhaus. Choose **Everything in the library** to include malware hashes, phishing links and the IP blocklists.

- Filter by type (IP, Domain, URL, Hash), severity, and source feed
- Search any part of a value, malware name or tag
- Click any IOC row to expand a full enrichment detail panel: geo data, ASN, AbuseIPDB confidence score, malware family, and feed metadata
- From the detail panel, link the IOC to an existing Case or add it to your Watchlist
- Export what the page shows, or everything, as CSV, JSON, or STIX 2.1

### IOC Manager
![IOC Manager](docs/assets/TOOB_SS3.png)
*Live filterable table of 300+ IOCs aggregated from ThreatFox, Feodo, and URLhaus*

---

### Watchlist

Values you want to be told about when any source reports them.

- Add any IP, domain, hash, or CVE ID manually, or add directly from the IOC Manager detail panel
- Every 60 seconds, TOOB checks the list against everything in the library. You get one alert per source, and another only if the value leaves that source and comes back
- On a match: an alert is logged to the Watchlist tab, a toast notification fires in-app, and — if browser notification permission is granted — a native OS notification fires even when the tab is in the background
- Clicking a browser notification focuses the window and navigates directly to the Watchlist tab
- Grant notification permission in **Settings → Browser Notifications**, or the first time a match occurs you will be prompted automatically

---

### Malware Samples

Every sample collected from MalwareBazaar.

- Columns: filename, file type, malware family signature, SHA256 hash, first seen date, reporter, tags
- Click any row to expand full sample details: MD5, file size, all tags, reporter comment
- Search by family, file name, tag or hash
- Export as CSV or JSON

---

### Phishing URLs

Every link collected from OpenPhish, checked every 12 hours.

- Each entry shows when TOOB first saw it and whether OpenPhish still lists it
- Search any part of a link
- Useful for cross-referencing URLs found in email headers or logs

---

### CVEs (KEV + NVD)

Every published CVE since 1999, stored on your server and updated every 2 hours.

- **CISA KEV** — CVEs confirmed to be exploited in the wild. This is the most useful list for deciding what to patch first; choose "On CISA's exploited list" to see only these.
- **NIST NVD** — all other CVEs, with scores, descriptions, affected products and references. NVD has not finished analysing many recent CVEs. For those, TOOB uses the affected products named by the vendor, if there are any.

Search by CVE number, product, vendor or words in the description. Filter by severity and date, sort by any column, and click a CVE for its details. Export what the page shows, or everything, as CSV, JSON or STIX 2.1.

---

### MITRE ATT&CK

The full MITRE ATT&CK Enterprise technique database, fetched from the official MITRE CTI repository and refreshed every 30 minutes.

- Browse all techniques with tactic, sub-technique flag, platform tags (Windows, Linux, macOS, Cloud, etc.), and full description
- Filter by tactic (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact)
- Search by technique name, ID (e.g. T1059), or keyword
- Click any technique to open a detail panel with full description and a direct link to attack.mitre.org

---

### Cases

An internal incident response workspace for tracking active investigations.

- Create cases with title, severity, TLP, status (Active / Monitoring / Closed), assignee, description, and tags
- Add a checklist of tasks to each case and mark them complete as work progresses
- Link live IOCs from the feed directly to a case from the IOC Manager detail panel — value, type, severity, source, and timestamp are all recorded
- Switch case status between Active, Monitoring, and Closed directly from the case detail modal
- Filter the case list by TLP classification
- Cases are stored on the server and shared with everyone who can log in

---

### Reports

An internal threat intelligence report library for storing and cross-referencing written assessments.

- Store reports with title, type (Threat Report, Periodic Report, Executive Brief, Vulnerability Report), author, TLP, severity, summary, page count, and tags
- Click any report card to open the full detail modal:
  - Full summary and author
  - Linked campaigns — matched by tag overlap and title keyword
  - Linked cases — matched by the same logic
  - Clicking a linked campaign or case navigates directly to that record
  - Edit all fields and Delete with confirmation
- Reports are stored on the server and shared with everyone who can log in

---

### Timeline

A chronological event stream across all data types in your workspace.

- Toggle which event types to show: IOCs, CVEs, Cases, Campaigns, Reports
- Filter by time range: last 7 days, 30 days, 90 days, or all time
- Sort ascending or descending
- Useful for building a timeline of an incident or correlating activity patterns across different data types

---

### Feed Status

A real-time health dashboard for all backend data feeds.

- **Library** shows how much is stored, how large it is, and how current the CVEs are
- For every feed: status, number of stored records, what is new today, and the last successful check
- If a source cannot be reached, TOOB says so and keeps using the stored data
- The first place to check when a feed appears stale or missing data

---

### Threat Map

An interactive world map plotting active malicious infrastructure from the live IOC feed.

- Country borders rendered from embedded Natural Earth polygon data — no external fetch, works fully offline
- Dots represent geolocated malicious IPs from ThreatFox and Feodo Tracker, coloured by severity
- Click any dot to see the IP address, malware family, ASN, and country
- The Dashboard also contains a compact mini version of this map as an optional widget

  ### Live Threat Map
![Threat Map](docs/assets/TOOB_SS4.png)
*Active malicious infrastructure geolocated in real time across hundreds of IPs from 8 OSINT sources*

---

### Eyes on the Ground

Live public traffic cameras, straight from the road agencies that run them. No key and no middleman.

- **Included:** New York City, California, Florida, Illinois, Washington, Minnesota, Oregon, Iowa, Austin (Texas), South Carolina, Michigan, Alabama, Maryland, Missouri, Delaware, Kentucky, South Dakota, Montana, British Columbia, London, Finland and New Zealand
- **With a free key:** 11 more states, see *Add more states* on the page
- Pick a region, search for a road or town, or enter coordinates to go there
- The open picture is renewed every 5 seconds. How often it really changes depends on the agency: from every few seconds to every 15 minutes
- Some cameras also have live video or a short clip
- Show the camera small, medium, large or full screen (double-click works too)
- **Add to wall** keeps up to 24 cameras in view, in four sizes or full screen, with live video for up to 9 of them. The wall is remembered in your browser
- **Save picture** stores the current picture with the date and time in its name
- The background map comes from [OpenFreeMap](https://openfreemap.org), which needs no key
- **Feed Status** shows which agencies are working. If one stops answering, TOOB keeps its last known list and tries again every hour

New Jersey, Pennsylvania, Virginia, Colorado, Tennessee, Massachusetts and Connecticut have no open source for camera pictures, so they are missing.

---

### Knowledge Graph

Shows how groups, malware, techniques, CVEs, IOCs, your devices and your cases are connected.

- Starts with the groups known to exploit CVEs found on your devices, if there are any
- Search for anything, or open it from a device, CVE, IOC or group with **Show in graph**
- Click a node to add its connections. The panel beside it lists all of them
- **Link to…** records a connection your team found. It is stored on the server and shown to everyone

---

### Integrations, Automation and Audit Log

- **Integrations** — addresses for other tools, imports, your own feeds, API tokens and webhooks. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)
- **Automation** (Operators) — for example: an actively exploited CVE appears on a device, a new device joins the network, a watched value is reported, or a feed stops updating. TOOB can alert, open a case, add to the watchlist or call a webhook
- **Audit Log** (Operators) — who did what, and when. Kept for a year, can be exported and checked for changes

---

### Settings

- **Backend Connection** — change the backend URL if running TOOB on a remote server (e.g. `http://192.168.1.100:5000`)
- **Two-factor login** — protects your own account with a code from your phone
- **Single sign-on** (Operators) — sign in with Microsoft, Google, Okta, Keycloak or another OpenID Connect provider
- **API Keys** — enter, save, and check the status of all API keys
- **Appearance** — toggle between dark mode and light mode
- **Browser Notifications** — view current permission status and enable OS-level watchlist notifications
- **Data Coverage** — shows live / enriched / static status for every feed at a glance
- **Export** — global export of all currently loaded live data to a single JSON, CSV, or STIX 2.1 file
- **About** — version and build information
- **Server log** (Operators) — what the server is doing, live. Search it, show warnings only, copy or save it. API keys are masked

### Settings — API Keys & Configuration
![Settings Top](docs/assets/TOOB_SS8.png)
*API key management, backend connection, and data coverage status*

### Settings — Notifications & Export
![Settings Bottom](docs/assets/TOOB_SS9.png)
*Browser notification controls, appearance, and global data export*

---

## Search

The global search bar (top of every page) accepts any indicator, identifier, or name. Press **Enter** to submit. The bar dims the search term briefly to confirm the query fired, then routes to the **IOC Pivot** tab where all feeds are searched simultaneously and results are displayed together.

For filtered browsing within a specific feed, each tab has its own per-page search field and filter controls independent of the global search.

---

## API Rate Limits

TOOB operates within the free tier of each data source by default. Some sources impose daily or per-minute request caps. Here is a summary of the key limits you may encounter:

| Source | Free Limit | Paid Option |
|--------|-----------|-------------|
| **AbuseIPDB** | 5 blocklist downloads / day; TOOB uses 4 | Paid plans available at abuseipdb.com — increase daily quota |
| **NVD / NIST** | 5 req / 30s (no key) · 50 req / 30s (with free key) | Key is free — request one at nvd.nist.gov |
| **abuse.ch** (MalwareBazaar, ThreatFox, URLhaus) | Generous free tier; key improves queue priority | No formal paid tier |
| **ip-api.com** (geolocation) | 45 requests / minute | Paid plans at ip-api.com |
| **MITRE ATT&CK** | No rate limit (CDN-hosted) | N/A |
| **CISA KEV** | No rate limit | N/A |
| **Feodo Tracker** | No rate limit | N/A |
| **Road agencies (cameras)** | Lists checked twice a day, pictures only while you watch | N/A |

When a rate limit is hit, TOOB degrades gracefully — the affected feed shows a note in Feed Status, and everything already stored stays available.

> **Lucent Grid and The Open OSINT Board are not affiliated with any of the above services, do not receive any portion of payments made to them, and make no guarantees regarding their pricing, availability, or terms of service.** All paid tier decisions are entirely at the discretion of the individual user.

---

## How It Works — Technical Overview

### Backend — `server.py`

The backend is a **Flask** web server on `localhost:5000`. It stands between the browser and all external OSINT APIs — necessary because browsers block cross-origin requests (CORS), and some APIs require server-side authentication headers that must not be exposed in client-side JavaScript.

**Feed fetching:** Each data source has a dedicated fetch function. An **APScheduler** background scheduler runs these on staggered intervals (10 minutes for MalwareBazaar and URLhaus, 2 hours for NVD, daily for MITRE ATT&CK, and so on) and hands the result to the library.

**Library:** `library.py` stores feeds in SQLite and writes only what is new or changed. Full-text indexes cover CVE descriptions and products, and any part of a URL, hash or malware name. `library_api.py` provides search, totals and downloads under `/api/library/`. Threat data and your own data are separate files: `library.db` holds only public information.

**Authentication:** User accounts are stored as salted PBKDF2-SHA256 hashes in `backend/data/users.json`. On login, the server issues a session token saved to `backend/data/tokens.json`. Every request passes the token in the `X-Auth-Token` header; the server checks it and the user's role before answering. Tokens expire after 12 hours.

**Per-user dashboard layouts:** When a user saves their dashboard, the frontend POSTs the layout array to `/api/layout`. The server writes it to `backend/data/layouts/<username>.json`. On the next login — from any browser — the frontend fetches that file and restores the user's exact widget arrangement.

**Camera feeds:** `cameras.py` has one small function per agency. The lists are stored in `backend/data/cameras/`. Pictures pass through the server, which only contacts the hosts named for that agency; live video goes straight from the agency to the browser.

---

### Frontend — `index.html`

The dashboard is `index.html` plus plain scripts: `library.js` (tables, totals, exports), `graph.js` (graph and profiles), `platform.js` (integrations, automation, audit log, login), `workspace.js` (shared data sync), `netpulse.js` (network pages), and `ui.js` (globe, command bar, motion). Colours and type are set in `theme.css`. Fonts are included, so nothing is loaded from Google. There is no build step, no bundler, no npm, no framework dependencies. The Python server delivers the files.

**Page architecture:** Each tab in the sidebar corresponds to a `<div>` with a `data-page` attribute. The `navTo(page)` function shows the selected page div and hides all others, giving the feel of a multi-page application without any routing library or page reloads. A `pageRenderers` map triggers a tab-specific re-render on entry — for example, navigating to the Dashboard calls `refreshDashCharts()` so canvas charts always redraw at the correct dimensions after being hidden.

**Data flow:** The frontend polls the backend on a schedule: IOCs, malware samples, and phishing data every 60 seconds; vulnerabilities every 5 minutes; MITRE ATT&CK every 30 minutes. Tables ask the server for one page at a time, and charts use totals from `/api/library/summary`. The newest entries are kept in a `liveData` object for the dashboard lists, graph and timeline. Render functions write directly to the DOM via `innerHTML` — no virtual DOM, no reactivity system.

**Dashboard widget system:** The `WIDGET_CATALOG` object defines every available widget type with its title, default column width, and available chart types. The `dashLayout` array describes the current arrangement. `renderDashGrid()` loops through `dashLayout`, creates a container element per widget, and calls the appropriate draw function. Charts are drawn on HTML5 `<canvas>` elements using the Canvas 2D API — no charting library required.

**Persistence:** Cases, campaigns, reports, actors, watchlist, and custom IOCs live in `backend/data/toob_central.db`. `saveDB()` sends only the records that changed. If two people edit the same record at once, their changes are merged. Edits made while the server is unreachable are kept in the browser and sent later. Alerts stay per browser.

**Threat Map country borders:** Rather than fetching a TopoJSON file from a CDN at runtime (which would fail in restricted network environments), country polygon data extracted from Natural Earth is embedded directly in the HTML as the `WORLD_RINGS` JavaScript constant. This means the map renders correctly with no internet dependency and no external request.

---

### Design Philosophy

TOOB was built around one principle: **minimal setup, maximum utility.** A user should be able to download the project, double-click `TOOB.exe`, and have a fully operational threat intelligence dashboard in under two minutes — no Docker, no database, no cloud account, and no configuration files to edit before first use.

The plain-file frontend means nothing needs to be compiled, transpiled, or bundled. The Python backend's dependencies are a handful of widely available packages. The project can be zipped, sent over email, or copied to a USB drive and run on any machine with Python 3.9+.

---

## Connecting Other Tools

TOOB can feed Splunk, Sentinel, OpenCTI, MISP, your firewall or Pi-hole, and take in data from them. [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) has the steps.

---

## Architecture

```
toob/
├── TOOB.exe                   <- Windows app (Releases page, or build_exe.bat)
├── start.sh                   <- Linux/macOS launcher
├── start.bat                  <- Windows launcher for running from source
├── build_exe.bat, packaging/  <- Builds TOOB.exe
├── deploy/                    <- HTTPS reverse proxy examples (Caddy, Nginx)
├── docs/                      <- Network and team server guide, integrations guide
├── .github/                   <- Automatic tests and release builds
├── library/                   <- Starter library: all CVEs, CISA KEV, ATT&CK
├── backend/
│   ├── server.py              <- Flask app, feeds, logins, access control
│   ├── desktop.py             <- The Windows app window, server log
│   ├── library.py             <- Stores, updates and searches all threat data
│   ├── library_api.py         <- Search, totals and downloads
│   ├── graph.py, graph_api.py <- Knowledge graph
│   ├── cameras.py             <- Public traffic cameras
│   ├── exchange.py            <- TAXII, MISP, block lists, imports, own feeds
│   ├── governance.py          <- Audit log, tokens, rules, webhooks, two-factor, single sign-on
│   ├── netpulse/              <- Scanner, listener, CVE matching, workspace
│   ├── tests/                 <- python -m pytest tests
│   ├── config.json            <- API keys, HOST, PORT (gitignored)
│   └── data/                  <- Accounts, sessions, layouts, toob_central.db, library.db (gitignored)
└── frontend/
    ├── index.html
    ├── library.js, workspace.js, graph.js, platform.js, cameras.js
    ├── vendor/                <- Leaflet, MapLibre, hls.js and their licences
    ├── netpulse.js, netpulse.css
    ├── ui.js, theme.css       <- Globe, command bar, colours, type, motion
    └── fonts/                 <- Archivo, JetBrains Mono (OFL), icon licence
```

---

## Security Notes

- TOOB listens on `127.0.0.1` only. To share it with a team, use the HTTPS proxy in `deploy/`; do not expose port 5000 itself, and never expose TOOB to the internet
- Once an account exists, every data request needs a login. Changing API keys, scan settings, and starting scans need the Operator (admin) role
- The first admin account and "reset accounts" only work from a browser on the server itself. Headless: `python3 server.py --create-admin NAME`
- API keys are stored in `backend/config.json`, and accounts, sessions, and the network inventory in `backend/data/`. Both are in `.gitignore`; never publish them
- Turn on two-factor login under Settings, at least for Operators. Lost the phone and the recovery codes? Another Operator can reset it in the account list
- Report security problems as described in [SECURITY.md](SECURITY.md)
- Passwords are stored as salted PBKDF2-SHA256 hashes (260,000 iterations), never in plaintext
- Only scan networks you own or have written permission to test

---

## Requirements

- Windows 10/11 with `TOOB.exe`, or Python 3.9 or higher
- Nmap for network scanning; Npcap (Windows) for passive discovery
- A modern browser (Chrome, Firefox, Edge, Safari)
- About 1 GB of free disk space for the library
- An internet connection for updates
- Port 5000 available on localhost

### Third-party components in TOOB.exe

TOOB's own code is MIT licensed. `TOOB.exe` also bundles Scapy, which is licensed under GPL-2.0-only, so the packaged `.exe` as a whole must be distributed under GPL-2.0 terms: keep the complete source for each release available next to it. The window uses pywebview (BSD), Python.NET (MIT) and the Microsoft WebView2 loader (BSD). Nmap and Npcap are not bundled.
