# Contributing

Bug reports, fixes and new feeds are welcome. For anything large, open an issue first so we can agree on the approach.

## Run it from source

```bash
./start.sh                 # Linux, macOS
start.bat                  # Windows
```

The frontend is plain HTML, CSS and JavaScript without a build step. Reload the page to see a change.

## Test it

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
cd backend && python -m pytest tests
```

GitHub runs the same tests on Linux and Windows for every pull request.

## Please keep in mind

- Free sources only, and respect each source's limits. Ask for changes instead of downloading everything again.
- TOOB has to stay small: SQLite, no extra services, no paid parts.
- Text from feeds is untrusted. Escape it before it reaches the page (`libE` in JavaScript).
- Never commit `backend/config.json`, `backend/.session_secret` or `backend/data/`.
- Add a line to `CHANGELOG.md`.

## Making a release (maintainers)

1. Change `VERSION` in `backend/server.py` and add a section to `CHANGELOG.md`.
2. Push a tag with the same number: `git tag v2.0.0 && git push origin v2.0.0`.
3. GitHub tests it, builds `TOOB-windows.zip` and creates a draft release. Check it and press **Publish**.
