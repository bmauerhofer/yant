#!/usr/bin/env bash
# macOS: start by double-clicking in the Finder (opens a Terminal window).
cd "$(dirname "$0")" || exit 1
./start.sh demo
status=$?
if [ $status -ne 0 ]; then
    echo
    read -r -p "Error (code $status) – press Enter to close …"
fi
