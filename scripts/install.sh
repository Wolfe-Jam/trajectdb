#!/usr/bin/env bash
# Universal TrajectDB Installer (Linux amd64/arm64, macOS arm64)
# Verifies SHA-256 checksums on release downloads, builds locally if requested, and optionally
# installs the standalone pgAdmin-style TrajectDB Studio (`--with-studio`). Outside a checkout,
# the binary archive and both Studio files are verified before either is installed; from a
# checkout, Studio is copied from ./studio.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.13.2/scripts/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.13.2/scripts/install.sh | bash -s -- --with-studio
#   TRAJECTDB_BUILD_LOCAL=1 ./scripts/install.sh --with-studio
set -eu

VERSION="${TRAJECTDB_VERSION:-v1.13.2}"
REPO="${TRAJECTDB_REPO:-future-agi/trajectdb}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
WITH_STUDIO=0

for arg in "$@"; do
  case "$arg" in
    --with-studio) WITH_STUDIO=1 ;;
    -h|--help)
      echo "TrajectDB Universal Installer"
      echo "  ./install.sh                  Install trajectdb binary to $INSTALL_DIR"
      echo "  ./install.sh --with-studio    Also install standalone TrajectDB Studio browser IDE"
      exit 0
      ;;
  esac
done

if [ "$VERSION" = "latest" ]; then
  LATEST_ENDPOINT="https://github.com/${REPO}/releases/latest"
  LATEST_PREFIX="https://github.com/${REPO}/releases/tag/"
  if ! LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$LATEST_ENDPOINT")"; then
    echo "ERROR: Failed to resolve latest release tag from ${LATEST_ENDPOINT}. Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
    exit 1
  fi
  case "$LATEST_URL" in
    "${LATEST_PREFIX}"*)
      VERSION="${LATEST_URL#"$LATEST_PREFIX"}"
      ;;
    *)
      echo "ERROR: Unexpected redirect URL '${LATEST_URL}' while resolving latest release tag (expected prefix '${LATEST_PREFIX}'). Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
      exit 1
      ;;
  esac
  if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ] || [ "$VERSION" = "releases" ]; then
    echo "ERROR: Could not resolve latest release tag for ${REPO} (got '${VERSION}'). Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
    exit 1
  fi
fi

case "$VERSION" in
  ""|*[!A-Za-z0-9._+-]*)
    echo "ERROR: Invalid TRAJECTDB_VERSION tag: '${VERSION}'" >&2
    exit 1
    ;;
esac

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)                PLATFORM="linux-amd64" ;;
  Linux-aarch64|Linux-arm64)   PLATFORM="linux-arm64" ;;
  Darwin-arm64)                PLATFORM="darwin-arm64" ;;
  *)
    echo "Prebuilt binaries support linux-amd64, linux-arm64, and darwin-arm64 (got ${OS}-${ARCH})." >&2
    echo "Build locally with: cargo build --locked --release" >&2
    exit 1
    ;;
esac

mkdir -p "$INSTALL_DIR"

BASE_URL="${TRAJECTDB_DOWNLOAD_BASE_URL:-https://github.com/${REPO}/releases/download/${VERSION}}"
STUDIO_RAW_BASE="${TRAJECTDB_STUDIO_RAW_URL:-https://raw.githubusercontent.com/${REPO}/${VERSION}/studio}"
STUDIO_SHARE_DIR="${TRAJECTDB_STUDIO_SHARE_DIR:-$HOME/.local/share/trajectdb-studio}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# From a checkout (./studio/install.sh present), --with-studio copies Studio from that checkout.
# Otherwise Studio is downloaded from the release tag and checked against SHA256SUMS.txt
# before anything is installed.
STUDIO_FROM_CHECKOUT=0
if [ "$WITH_STUDIO" -eq 1 ] && [ -f "./studio/install.sh" ]; then
  STUDIO_FROM_CHECKOUT=1
fi
STUDIO_STAGE_DIR="${TMP_DIR}/studio-stage"

verify_sha256_entry() {
  _file="$1"
  _entry_name="$2"
  _sums_file="$3"
  _expected="$(awk -v target="$_entry_name" '$2 == target || $2 == ("studio/" target) { print $1; exit }' "$_sums_file")"
  if [ -z "$_expected" ]; then
    echo "ERROR: ${_entry_name} not found in SHA256SUMS.txt" >&2
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    _actual="$(sha256sum "$_file" | awk '{print $1}')"
  else
    _actual="$(shasum -a 256 "$_file" | awk '{print $1}')"
  fi
  if [ "$_expected" != "$_actual" ]; then
    echo "ERROR: Checksum mismatch for ${_entry_name}! expected=${_expected} actual=${_actual}" >&2
    return 1
  fi
}

# Download both Studio files into the temporary directory and verify them. This runs before the
# trajectdb binary is installed, so a checksum failure leaves neither Studio nor a new binary.
stage_studio_if_requested() {
  if [ "$WITH_STUDIO" -ne 1 ] || [ "$STUDIO_FROM_CHECKOUT" -eq 1 ]; then
    return 0
  fi
  echo "==> Downloading and verifying TrajectDB Studio (${VERSION})..."
  mkdir -p "$STUDIO_STAGE_DIR"
  curl -fsSL "${STUDIO_RAW_BASE}/server.py" -o "${STUDIO_STAGE_DIR}/server.py"
  curl -fsSL "${STUDIO_RAW_BASE}/index.html" -o "${STUDIO_STAGE_DIR}/index.html"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${STUDIO_STAGE_DIR}/SHA256SUMS.txt"
  if ! verify_sha256_entry "${STUDIO_STAGE_DIR}/server.py" "server.py" "${STUDIO_STAGE_DIR}/SHA256SUMS.txt" || \
     ! verify_sha256_entry "${STUDIO_STAGE_DIR}/index.html" "index.html" "${STUDIO_STAGE_DIR}/SHA256SUMS.txt"; then
    echo "ERROR: Studio verification failed; nothing was installed." >&2
    exit 1
  fi
}

install_studio_if_requested() {
  if [ "$WITH_STUDIO" -ne 1 ]; then
    return 0
  fi
  echo "==> Installing standalone TrajectDB Studio (${VERSION})..."
  if [ "$STUDIO_FROM_CHECKOUT" -eq 1 ]; then
    TRAJECTDB_STUDIO_BIN_DIR="$INSTALL_DIR" TRAJECTDB_VERSION="$VERSION" bash ./studio/install.sh
  else
    mkdir -p "$STUDIO_SHARE_DIR" "$INSTALL_DIR"
    install -m 0755 "${STUDIO_STAGE_DIR}/server.py" "${STUDIO_SHARE_DIR}/server.py"
    install -m 0644 "${STUDIO_STAGE_DIR}/index.html" "${STUDIO_SHARE_DIR}/index.html"
    cat > "${INSTALL_DIR}/trajectdb-studio" <<EOF
#!/usr/bin/env bash
exec python3 "${STUDIO_SHARE_DIR}/server.py" "\$@"
EOF
    chmod +x "${INSTALL_DIR}/trajectdb-studio"
  fi
}

# Local source build when requested
if [ -f "./Cargo.toml" ] && grep -q 'name = "trajectdb"' ./Cargo.toml && [ "${TRAJECTDB_BUILD_LOCAL:-0}" = "1" ]; then
  stage_studio_if_requested
  echo "==> Building TrajectDB from local source (--locked --release)..."
  cargo build --locked --release --bin trajectdb
  install -m 0755 ./target/release/trajectdb "$INSTALL_DIR/trajectdb"
  echo "==> Installed $INSTALL_DIR/trajectdb ($("$INSTALL_DIR/trajectdb" --version))"
  install_studio_if_requested
  exit 0
fi

ARCHIVE="trajectdb-${VERSION}-${PLATFORM}.tar.gz"

echo "==> Downloading TrajectDB ${VERSION} for ${PLATFORM}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "==> Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' || true)"
if [ -z "$EXPECTED" ]; then
  echo "ERROR: ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "ERROR: Checksum mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi
stage_studio_if_requested

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/trajectdb" "${INSTALL_DIR}/trajectdb"
install_studio_if_requested

echo ""
echo "TrajectDB ${VERSION} installed to ${INSTALL_DIR}/trajectdb"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "NOTE: ${INSTALL_DIR} is not on your PATH. Add it to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Quick start (instant pre-seeded demo + Observatory UI):"
echo "  ${INSTALL_DIR}/trajectdb quickstart"
echo ""
echo "Or start a full multi-protocol server:"
echo "  ${INSTALL_DIR}/trajectdb serve --data ./tdb_data --bind 127.0.0.1:4318 --pg-bind 127.0.0.1:5432 --clickhouse-tcp-port 9000"
if [ "$WITH_STUDIO" -eq 1 ]; then
  echo "  ${INSTALL_DIR}/trajectdb-studio --target http://127.0.0.1:4318 --open"
fi
