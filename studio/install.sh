#!/usr/bin/env bash
# TrajectDB Studio — Independent 1-Command Installer (macOS / Linux / WSL)
#
# Installs the standalone pgAdmin-style TrajectDB Studio browser IDE into:
#   ~/.local/share/trajectdb-studio/
#   ~/.local/bin/trajectdb-studio
#
# Zero root required. Zero npm/node/docker dependencies (uses system Python 3).
#
# Usage:
#   # From a local clone:
#   ./studio/install.sh
#
#   # Or directly via curl from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.13.2/studio/install.sh | bash
#
#   # Optional custom install prefix or immediate launch:
#   TRAJECTDB_STUDIO_BIN_DIR="$HOME/.local/bin" ./studio/install.sh --launch

set -euo pipefail

VERSION="${TRAJECTDB_VERSION:-v1.13.2}"
REPO="${TRAJECTDB_REPO:-future-agi/trajectdb}"
REPO_RAW_BASE="${TRAJECTDB_STUDIO_RAW_URL:-https://raw.githubusercontent.com/${REPO}/${VERSION}/studio}"
CHECKSUMS_URL="${TRAJECTDB_STUDIO_CHECKSUMS_URL:-https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt}"
SHARE_DIR="${TRAJECTDB_STUDIO_SHARE_DIR:-$HOME/.local/share/trajectdb-studio}"
BIN_DIR="${TRAJECTDB_STUDIO_BIN_DIR:-$HOME/.local/bin}"
BIN_PATH="$BIN_DIR/trajectdb-studio"

LAUNCH=0
UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --launch) LAUNCH=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help)
      echo "TrajectDB Studio Installer"
      echo "  ./install.sh             Install trajectdb-studio to $BIN_PATH"
      echo "  ./install.sh --launch    Install and immediately open in browser"
      echo "  ./install.sh --uninstall Remove trajectdb-studio"
      exit 0
      ;;
  esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
  rm -rf "$SHARE_DIR" "$BIN_PATH"
  echo "Removed TrajectDB Studio ($BIN_PATH and $SHARE_DIR)."
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 (>= 3.9) is required to run TrajectDB Studio." >&2
  exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "Installing TrajectDB Studio (using Python $PY_VER)..."

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/server.py" && -f "$SCRIPT_DIR/index.html" ]]; then
  echo "  Source: local directory ($SCRIPT_DIR)"
  mkdir -p "$SHARE_DIR" "$BIN_DIR"
  cp "$SCRIPT_DIR/server.py" "$SHARE_DIR/server.py"
  cp "$SCRIPT_DIR/index.html" "$SHARE_DIR/index.html"
else
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl is required for remote installation." >&2
    exit 1
  fi
  echo "  Source: $REPO_RAW_BASE (${VERSION})"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  curl -fsSL "$REPO_RAW_BASE/server.py" -o "$TMP_DIR/server.py"
  curl -fsSL "$REPO_RAW_BASE/index.html" -o "$TMP_DIR/index.html"
  curl -fsSL "$CHECKSUMS_URL" -o "$TMP_DIR/SHA256SUMS.txt"

  for _item in server.py index.html; do
    _expected="$(awk -v target="$_item" '$2 == target || $2 == ("studio/" target) { print $1; exit }' "$TMP_DIR/SHA256SUMS.txt")"
    if [[ -z "$_expected" ]]; then
      echo "ERROR: ${_item} not found in SHA256SUMS.txt" >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      _actual="$(sha256sum "$TMP_DIR/$_item" | awk '{print $1}')"
    else
      _actual="$(shasum -a 256 "$TMP_DIR/$_item" | awk '{print $1}')"
    fi
    if [[ "$_expected" != "$_actual" ]]; then
      echo "ERROR: Checksum mismatch for ${_item}! expected=${_expected} actual=${_actual}" >&2
      exit 1
    fi
  done

  mkdir -p "$SHARE_DIR" "$BIN_DIR"
  cp "$TMP_DIR/server.py" "$SHARE_DIR/server.py"
  cp "$TMP_DIR/index.html" "$SHARE_DIR/index.html"
fi

chmod +x "$SHARE_DIR/server.py"

cat > "$BIN_PATH" <<EOF
#!/usr/bin/env bash
exec python3 "$SHARE_DIR/server.py" "\$@"
EOF
chmod +x "$BIN_PATH"

echo ""
echo "TrajectDB Studio installed successfully!"
echo "  Executable: $BIN_PATH"
echo "  App files:  $SHARE_DIR"
echo ""

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "NOTE: Add $BIN_DIR to your PATH to run 'trajectdb-studio' from anywhere:"
    echo "  export PATH=\"$BIN_DIR:\$PATH\""
    echo ""
    ;;
esac

echo "Quick start:"
echo "  trajectdb-studio --open                           # Connects to http://127.0.0.1:4318"
echo "  trajectdb-studio --target https://db.example.com  # Connects to any remote TrajectDB"
echo "  trajectdb-studio --port 5050 --read-only          # Read-only explorer mode (allowlist + server-side X-TrajectDB-Read-Only)"

if [[ "$LAUNCH" -eq 1 ]]; then
  exec "$BIN_PATH" --open
fi
