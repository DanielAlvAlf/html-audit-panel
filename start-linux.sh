#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  cat <<'EOF'
[HTML Audit Panel] Python 3.10+ is required, but "python3" was not found.

Install Python 3 on Linux:
  - Ubuntu / Debian: sudo apt update && sudo apt install -y python3
  - Fedora:          sudo dnf install -y python3
  - Arch Linux:      sudo pacman -S python

Then run this script again: ./start-linux.sh
EOF
  exit 1
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
  PY_VER="$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
  echo "[HTML Audit Panel] Python 3.10+ is required (found Python ${PY_VER})."
  exit 1
fi

exec python3 "${SCRIPT_DIR}/src/panel.py" "$@"
