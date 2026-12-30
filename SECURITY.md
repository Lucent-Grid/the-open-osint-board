# Security policy

## Reporting a problem

Please do not open a public issue for a security problem. Use **Security → Report a vulnerability** on this repository, which reaches the maintainers privately. Say which version you run (Settings → About), what an attacker could do, and how to repeat it.

Only the newest release gets fixes.

## How TOOB protects your data

- It listens on `127.0.0.1` until you put an HTTPS proxy in front of it. Do not expose it to the internet.
- Passwords are stored as salted PBKDF2-SHA256 hashes, API tokens and recovery codes as hashes. Neither can be read back.
- Two-factor login and single sign-on are available under Settings.
- API tokens can read threat data, and import indicators if you allow it. They cannot reach settings, accounts or your network inventory.
- Everything your team does is written to the audit log. Each entry includes a checksum of the one before it, so later changes show up under **Check for tampering**. Someone with full access to the server could still rebuild the whole chain, so export the log regularly if you need proof.
- Your devices, cases, accounts and keys are never part of the starter library, TAXII, MISP or block lists.

## What to keep private

`backend/config.json`, `backend/.session_secret` and `backend/data/`. All three are in `.gitignore`. Uploading files through the GitHub website ignores that list, so leave them out by hand there.

## Checking a download

Each release lists the SHA-256 checksum of its files. On Windows: `Get-FileHash TOOB-windows.zip`. The files are built by the public workflow in `.github/workflows/release.yml`.
