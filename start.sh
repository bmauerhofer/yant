#!/usr/bin/env bash
# Start YANT – macOS and Linux.
#   ./start.sh             start the web UI (switch and credentials are entered in the browser)
#   ./start.sh demo        demo with a simulated network
#   ./start.sh <command>   any other command, e.g. ./start.sh discover --quick
# On first start a Python virtual environment (.venv) is created in the project folder and
# netmiko/pyyaml are installed into it. The system Python is left unchanged.

cd "$(dirname "$0")" || exit 1
MODE="${1:-serve}"
[ $# -gt 0 ] && shift

# ---- look for Python 3.9 or newer
PY=""
for c in python3.13 python3.12 python3.11 python3.10 python3.9 python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
        PY="$c"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "Python 3.9 or newer was not found."
    if [ "$(uname)" = "Darwin" ]; then
        echo "  macOS:  xcode-select --install   (includes python3)  or  brew install python"
    else
        echo "  Debian/Ubuntu:  sudo apt install python3 python3-venv"
        echo "  Fedora/RHEL:    sudo dnf install python3"
    fi
    exit 1
fi

# ---- create the virtual environment
if [ ! -x .venv/bin/python ]; then
    echo "Creating Python virtual environment (.venv) with $("$PY" --version) …"
    if ! "$PY" -m venv .venv; then
        rm -rf .venv
        echo
        echo "The virtual environment could not be created."
        echo "  Debian/Ubuntu:  sudo apt install python3-venv"
        exit 1
    fi
fi
VPY=.venv/bin/python

# ---- dependencies: the demo needs only pyyaml, real scans need netmiko
if [ "$MODE" = "demo" ]; then NEED="import yaml"; else NEED="import yaml, netmiko"; fi
if ! "$VPY" -c "$NEED" 2>/dev/null; then
    echo "Installing dependencies (netmiko, pyyaml) …"
    "$VPY" -m pip install --disable-pip-version-check -q -r requirements.txt || {
        echo
        echo "Installation failed. Check the internet connection or proxy, e.g.:"
        echo "  export HTTPS_PROXY=http://proxy.company.local:8080 && ./start.sh $MODE"
        exit 1
    }
fi

exec "$VPY" -m switchtopo "$MODE" "$@"
