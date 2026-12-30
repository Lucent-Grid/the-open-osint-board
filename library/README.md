# TOOB starter library

Every published CVE since 1999, CISA's list of exploited CVEs and MITRE ATT&CK (techniques in `attack.json.xz`; groups, malware,
tools, campaigns and how they are connected in `graph.json.xz`), packed so that a new TOOB
installation has them within a few minutes and without any API key.

TOOB loads this folder once, when its own library (`backend/data/library.db`) is still empty. From then on it asks NVD only for
CVEs added or changed since the date in `manifest.json`, so this folder does not need frequent updates. It never contains
devices, cases, accounts or API keys.

To refresh it, run this and commit the result (once every few months is enough, because each refresh adds about 47 MB to the
repository's history):

    TOOB.exe --export-library            (Windows)
    ./start.sh --export-library          (Linux)

## Where the data comes from

- **CVEs**: the National Vulnerability Database. This product uses the NVD API but is not endorsed or certified by the NVD.
  The first copy was made from the public mirror [fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds).
- **Exploited CVEs**: the [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- **ATT&CK**: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
  See the [terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

Feeds that need a personal key (abuse.ch, AbuseIPDB) are not included, and neither are lists of malicious links and addresses:
those are out of date within days, and TOOB downloads the ones that need no key in its first minutes.
