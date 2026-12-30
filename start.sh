#!/usr/bin/env bash
# ================================================================
# The Open OSINT Board — Linux/macOS launcher
# Requires: Python 3.9+.  Network scanning also needs nmap.
#
#   ./start.sh                     run on this computer
#   sudo ./start.sh                same, plus OS detection and passive capture
#   ./start.sh --no-browser        headless server
#   ./start.sh --create-admin bob  create an admin account from the terminal
#   ./start.sh --help              all options
# ================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$DIR/backend"
VENV="$BACKEND/.venv"

say()  { printf '\033[0;36m[*]\033[0m %s\n' "$*"; }
fail() { printf '\033[0;31m[!]\033[0m %s\n' "$*" >&2; exit 1; }

[ -f "$BACKEND/server.py" ]          || fail "backend/server.py not found next to start.sh"
[ -f "$DIR/frontend/index.html" ]    || fail "frontend/index.html not found next to start.sh"

# ── Python 3.9+ ──────────────────────────────────────────────────
PY=""
for c in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
        PY="$c"; break
    fi
done
[ -n "$PY" ] || fail "Python 3.9+ not found. Debian/Ubuntu: sudo apt install python3 python3-venv   macOS: brew install python3"

# ── Private environment (does not touch system packages) ─────────
if ! "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
    say "Creating Python environment (first run only)..."
    rm -rf "$VENV"
    "$PY" -m venv "$VENV" || fail "Could not create the environment. Debian/Ubuntu: sudo apt install python3-venv"
fi
STAMP="$VENV/.requirements"
if ! cmp -s "$BACKEND/requirements.txt" "$STAMP"; then
    say "Installing dependencies..."
    "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check -r "$BACKEND/requirements.txt" \
        || fail "Dependency install failed. Check your internet connection."
    cp "$BACKEND/requirements.txt" "$STAMP"
fi

command -v nmap >/dev/null 2>&1 || say "nmap is not installed: the dashboard works, network scanning does not (sudo apt install nmap)"
[ "$(id -u)" = 0 ] || say "Not running as root: scans work without OS detection, passive capture is off. Use sudo for both."

# Files created while running with sudo should still belong to the user
give_back() {
    if [ "$(id -u)" = 0 ] && [ -n "${SUDO_UID:-}" ]; then
        chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$VENV" "$BACKEND/data" "$BACKEND/config.json" 2>/dev/null || true
    fi
}
trap give_back EXIT
trap ':' INT TERM       # let the server shut down first, then give_back runs

OPEN="--open-browser"
if [ "$(id -u)" = 0 ]; then
    OPEN=""             # never start a browser as root
    say "Open http://localhost:5000 in your browser"
fi
say "Starting TOOB. Press Ctrl+C to stop."
"$VENV/bin/python" "$BACKEND/server.py" $OPEN "$@" || true
