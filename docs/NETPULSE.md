# NetPulse: network discovery and team server

Only scan networks you own or have written permission to test.

## First scan

1. Install [Nmap](https://nmap.org/download) on the computer that runs TOOB. On Windows, accept Npcap when the installer offers it. Restart TOOB.
2. Log in as an admin and open **Network Assets → Configuration**. **Server Health** shows anything that is missing.
3. Enter your range under **Target ranges** (for example `192.168.1.0/24`). List fragile devices under **Never scan**. Save.
4. Press **START SCAN**. Progress is on the **Scans** tab.
5. Turn on **Run scans on this schedule** when you are happy with the results.

For OS detection and passive discovery, run TOOB as administrator (Windows) or with `sudo ./start.sh` (Linux/macOS).

## Roles

| | Operator (admin) | Analyst |
| :--- | :---: | :---: |
| View devices, scans, passive log | ✓ | ✓ |
| Set CVE status, export, create cases | ✓ | ✓ |
| Edit cases, reports, watchlist | ✓ | ✓ |
| Start and cancel scans, change settings | ✓ | |
| Mark devices as known, remove devices | ✓ | |
| Manage accounts and API keys | ✓ | |

## Team server over HTTPS

TOOB listens on `127.0.0.1` only. A reverse proxy on the same computer adds HTTPS and makes it reachable:

1. Install [Caddy](https://caddyserver.com/docs/install).
2. Set your server's name or IP in `deploy/Caddyfile`, then run `caddy run` in that folder.
3. Allow TCP 443 from your LAN in the firewall. Leave port 5000 closed.
4. Analysts open `https://your-server` and log in.

Nginx users: see `deploy/nginx.conf`.

## How scans work

- One scan runs at a time. Others wait in the queue.
- A full scan first finds live hosts (`nmap -sn`), then identifies services on them (`nmap -sV`, plus `-O` with admin rights).
- With admin rights, 16 common UDP services such as SNMP are checked too.
- A deep scan checks all 65,535 TCP ports and asks harder for versions. It can take an hour or more per group of devices.
- Defaults are speed `T3`, the top 1000 ports plus others attackers look for, and 500 packets per second.
- Public addresses are refused unless listed under **Allowed public ranges**. A single range can be at most a /16. IPv4 only.

## How CVEs are matched

Nmap reports a product and version as a CPE. TOOB finds the CVEs that name it in its own [library](../README.md#the-library), checks the affected version ranges, and flags the ones in CISA KEV. Nothing is sent anywhere. When an update brings new or changed CVEs, known devices are checked again right away, without a new scan.

While the library is still filling for the first time, TOOB asks NVD instead, sending product names and versions. You can turn that off in Configuration.

NVD has not yet recorded affected versions for many recent CVEs. If the vendor's own entry lists them in a usable form, TOOB uses that and says so on the finding. CVEs without any such data can be found by search, but not matched to a device.

Matching relies on the version a service advertises. Linux distributions often fix a bug without changing that version, so expect some false positives. Services that hide their version cannot be checked.

**Risk score (0 to 100):** the worst open problem sets the score, and each further one adds 1, up to 5. A CVE counts CVSS × 6, plus 25 if it is in CISA KEV, plus 10 if a public exploit is referenced. Other findings count by severity: Critical 90, High 65, Medium 40, Low 15. Findings marked Mitigated or False Positive do not count.

## End-of-life software

TOOB downloads the full list from [endoflife.date](https://endoflife.date) once a day and compares it with your devices on this server. Nothing about your network is sent. Software past its support date becomes a finding; anything ending within 90 days is flagged in advance. Operating systems are included:

- **Windows:** if file sharing (port 445) or Remote Desktop is reachable, TOOB reads the exact build. It does not log in. Home/Pro, Enterprise, LTSC, and Server editions can share a build but have different end dates; the finding says so.
- **Linux:** Ubuntu and Debian releases are read from service banners.
- **Otherwise** TOOB uses Nmap's estimate for Windows, and says that it is one. An operator can press **SET OS** on the device page to enter the exact release.

## What can be missed, and what TOOB does about it

| Why a vulnerability can be missed | What TOOB does |
| :--- | :--- |
| Nmap and NVD use different names for a product (nginx, MySQL, Redis, vsftpd, Dropbear, Elasticsearch, Jetty, IIS, Jenkins) | Looks up every known name |
| The version has a distribution suffix, such as `5.7.33-0ubuntu0.18.04.1` | Removes it before matching |
| One service contains several products, such as Apache with PHP and OpenSSL | Reads headers and matches each product |
| The version is hidden | Lists actively exploited CVEs for the product as "Version hidden"; a deep scan asks harder |
| The software runs on an unusual port | Adds common database, container, and industrial ports; deep scan covers all ports |
| The service uses UDP | Checks 16 common UDP services (admin rights needed) |
| The problem is a setting, not a CVE | Checks old TLS, certificates, SMBv1, SMB signing, open Redis, MongoDB, Memcached, Docker and VNC, anonymous FTP, default SNMP password, RDP without NLA, telnet |
| The version alone is not proof | Tests directly for MS17-010 (EternalBlue) and Heartbleed |
| No CVE is published, because the maker stopped looking | End-of-life findings |
| The device ignores ping | Tries common ports, and includes devices heard by the passive listener |
| The device was asleep during the scan | Scans it when it next appears (schedule must be on) |
| The device answered too slowly | Marks the scan as incomplete |

Each device page has a section **What This Scan Could Not See** with the gaps that apply to it.

**Still not covered:** missing operating system patches, programs that do not listen on the network, services blocked by a firewall between TOOB and the device, products missing from the name table, and CVEs that NVD has not yet linked to a product. These need a check on the device itself.

The weakness checks only read settings and do not try passwords, apart from anonymous FTP and SNMP's default `public`. They can still show up in security logs. Turn them off in Configuration, or use **Never scan** for fragile devices.

## Passive discovery

The listener sends nothing. It reads ARP, DHCP, mDNS, SSDP, NetBIOS name registrations, HTTP User-Agents, and TLS handshakes.

An ordinary network port only receives broadcasts and the server's own traffic. To see the whole network, connect a second network card to a switch mirror (SPAN) port and choose it in Configuration.

TOOB records a fingerprint of TLS connections but not which websites devices visit. Certificates are read by active scans, not by the listener.

## Backup

Stop TOOB and copy `backend/data/` and `backend/config.json` (or `TOOB_Data/` if you run `TOOB.exe` on its own). Keep the copy private: it lists your network's weak points.
