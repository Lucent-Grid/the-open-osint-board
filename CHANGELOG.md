# Changelog

## 2.0.0

The second public version, and close to a rewrite. TOOB is now a server for a whole team that remembers what it collects, knows your network, and works together with your other tools.

### Your network
- **NetPulse**: an inventory of your devices, scheduled Nmap scans, passive discovery, and a risk score for each device.
- Matches what it finds against known CVEs, with exploited ones first. Also checks for end-of-life software and weak settings.

### Threat data
- **Library on the server** with every CVE since 1999 and everything the feeds have reported, searchable at once. A starter copy comes with TOOB, so it works from the first start without any key.
- **Knowledge graph** with all MITRE ATT&CK groups, malware, tools and campaigns, connected to your IOCs, CVEs, devices and cases.
- An indicator reported by several feeds is one entry with all its sources and a combined confidence score.

### Eyes on the ground
- Works without a key: 22 road agency sources in the US, British Columbia, London, Finland and New Zealand, and 11 more states with a free key. Replaces Road511, which has become a paid service.
- Search, coordinates, live video, picture sizes up to full screen, a wall of up to 24 cameras, and saving a picture.

### Working as a team
- Cases, reports, notes and watchlists are stored on the server and shared. Operator and Analyst accounts.
- **Automation**: rules that alert, open a case, watch a value or call a webhook.
- **Audit log** with export and tamper check, two-factor login, and single sign-on with OpenID Connect.

### Other tools
- TAXII 2.1 server, MISP feed, block lists for firewalls and Pi-hole, API tokens, and webhooks for Slack, Discord, Teams, ntfy or JSON.
- Add your own feeds, or import STIX, MISP, CSV, JSON or plain text.

### Look and installation
- New design with a command bar (Ctrl+K), light and dark mode, and a phone layout.
- `TOOB.exe` for Windows opens in its own window, without a console. The server's messages are under Settings, on the Server log tab. A one-line start on Linux and macOS, and examples for HTTPS in `deploy/`.
- Automatic tests on Linux and Windows, and releases built by GitHub.

### Upgrading
- Cases and watchlists from the first version are stored in the browser. The README explains how to copy them to the server.
- The sample actors, campaigns, cases and reports are invented. One click removes them.
- The Road511 key is no longer used.

## 1.0.0

The first public version: live feeds, dashboard, IOC search, threat map, cases and reports in the browser.
