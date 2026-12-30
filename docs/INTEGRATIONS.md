# Connecting TOOB to other tools

Everything here is set up on the **Integrations**, **Automation** and **Settings** pages.

Other computers can reach TOOB only after you set up the HTTPS proxy described in [NETPULSE.md](NETPULSE.md#team-server-over-https). Until then these addresses work on the same computer only. `toob.example.com` below stands for your server.

## API tokens

Create one token per tool under **Integrations → API tokens**. The token is shown once. It can be sent in any of these ways:

| Way | Use it for |
|---|---|
| `Authorization: Bearer toob_…` | Scripts and most tools |
| User name and password, with the token as the password and any user name | TAXII and MISP |
| `?key=toob_…` in the address | Block lists and MISP, for tools that cannot log in |

A token can read threat data. With "Read, and import indicators" it can also send indicators to `/api/import`. It can never reach settings, accounts, cases or your network inventory.

## TAXII 2.1 (Splunk, Microsoft Sentinel, OpenCTI, Elastic and others)

- Discovery address: `https://toob.example.com/taxii2/`
- API root: `https://toob.example.com/taxii2/toob/`
- User name: anything. Password: a token.

There are six collections: indicators, malware samples, phishing links, attacking IP addresses, exploited CVEs, and ATT&CK threat knowledge. Later requests return only what changed. An indicator that its source withdrew is sent again as revoked.

## MISP

In MISP, choose **Sync Actions → Feeds → Add**: input source *Network*, format *MISP Feed*, URL `https://toob.example.com/misp/`, and a Basic auth header made from a token. There is one event per source and day, for the last 30 days.

## Block lists (firewalls, Pi-hole, AdGuard)

| Address | Content |
|---|---|
| `/blocklist/ips.txt` | IP addresses |
| `/blocklist/domains.txt` | Domains, one per line. For Pi-hole and AdGuard |
| `/blocklist/hosts.txt` | The same domains in hosts file format |
| `/blocklist/urls.txt` | Full links |
| `/blocklist/sha256.txt`, `/blocklist/md5.txt` | File hashes |

Options: `severity=High`, `days=7`, `limit=10000`. Example: `https://toob.example.com/blocklist/ips.txt?key=toob_…&severity=Critical&days=7`

Private addresses and large shared services such as Google, Microsoft and GitHub are always left out, because criminals also misuse those and blocking them would cut you off. Add your own under **Never block**. Try a list in a monitoring-only rule before you block with it.

## Your own feeds

**Integrations → Bring data in → Add a feed** accepts plain text, CSV, JSON, STIX, a MISP feed (address ending in `manifest.json`) and a TAXII collection (address ending in `/objects/`). Set a header if the source needs a key. TOOB does not pass a feed of your own on to other tools unless you tick **Include it in TAXII, MISP and block lists**, and never passes on imported files.

## Webhooks and rules

A webhook is an address TOOB sends messages to: Slack, Discord, Microsoft Teams, ntfy, or plain JSON for a SIEM, n8n or Zapier. A rule on the **Automation** page decides when. Rules run on the server, also when no browser is open.

JSON messages carry the header `X-TOOB-Signature: sha256=…` if you set a signing secret. It is the HMAC-SHA256 of the message body with that secret.

## Single sign-on

Works with OpenID Connect providers such as Microsoft Entra ID, Google Workspace, Okta, Keycloak and Authentik.

1. Copy the redirect address from **Settings → Single sign-on** and register TOOB at your provider as a web application.
2. Enter the issuer, client ID, client secret and who may sign in.
3. Keep one local Operator account with two-factor login, so you can still get in if the provider is down.

## Importing with a script

```bash
curl -H "Authorization: Bearer toob_…" -H "Content-Type: application/json" \
     -d '{"text":"198.51.100.7 bad.example", "label":"Honeypot", "severity":"High"}' https://toob.example.com/api/import
```
