#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# autorecon installer
#
# One-line install / repair:
#   curl -sL https://raw.githubusercontent.com/zapstiko/autorecon/main/install.sh | bash
#
# What it does:
#   1. Detects stale v1.x copies in PATH and removes them
#   2. Downloads the latest release binary for your OS/arch (no Go needed,
#      bypasses the Go module proxy cache entirely)
#   3. Installs to a writable bin directory
#   4. Verifies with `autorecon -version`
#
# Review before running: https://github.com/zapstiko/autorecon/blob/main/install.sh
# ---------------------------------------------------------------------------
set -euo pipefail

REPO="zapstiko/autorecon"
BIN_DIR="${AUTORECON_BIN_DIR:-}"   # optional override for testing

echo "[*] autorecon installer"

command -v curl >/dev/null 2>&1 || { echo "[-] curl is required"; exit 1; }

# --- 1. detect existing (possibly stale) installs ----------------------
OLD_PATH=""
if command -v autorecon >/dev/null 2>&1; then
    OLD_PATH="$(command -v autorecon)"
    OLD_VER="$(autorecon -version 2>/dev/null || echo 'unknown (v1.x has no -version)')"
    echo "[*] Existing install: ${OLD_PATH} (${OLD_VER})"
fi

# --- 2. detect platform -------------------------------------------------
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64)  ARCH="amd64"  ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "[-] Unsupported architecture: ${ARCH}"; exit 1 ;;
esac
if [ "${OS}" != "linux" ] && [ "${OS}" != "darwin" ]; then
    echo "[-] Unsupported OS: ${OS} (windows: download autorecon-windows-amd64.exe from releases)"
    exit 1
fi
ASSET="autorecon-${OS}-${ARCH}"

# --- 3. resolve latest release tag --------------------------------------
echo "[*] Resolving latest release..."
TAG="$(curl -fsSL --connect-timeout 15 "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
[ -n "${TAG}" ] || { echo "[-] Could not determine latest release"; exit 1; }
echo "[*] Latest release: ${TAG}"

# --- 4. pick an install directory ---------------------------------------
if [ -z "${BIN_DIR}" ]; then
    if [ -w /usr/local/bin ]; then
        BIN_DIR="/usr/local/bin"
    elif mkdir -p "$HOME/.local/bin" 2>/dev/null && [ -w "$HOME/.local/bin" ]; then
        BIN_DIR="$HOME/.local/bin"
    else
        BIN_DIR="$HOME/go/bin"
        mkdir -p "${BIN_DIR}"
    fi
else
    mkdir -p "${BIN_DIR}"
fi
echo "[*] Install directory: ${BIN_DIR}"

# --- 5. download & install ------------------------------------------------
URL="https://github.com/${REPO}/releases/download/${TAG}/${ASSET}"
TMP="$(mktemp)"
trap 'rm -f "${TMP}"' EXIT

echo "[*] Downloading ${ASSET} (${TAG})..."
curl -fSL --progress-bar --connect-timeout 15 -o "${TMP}" "${URL}"
chmod +x "${TMP}"

if ! mv -f "${TMP}" "${BIN_DIR}/autorecon"; then
    echo "[-] Permission denied writing to ${BIN_DIR}"
    echo "[i] Retry with: sudo bash -c \"curl -sL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash\""
    exit 1
fi

# --- 6. remove other stale copies from PATH -------------------------------
while IFS= read -r p; do
    [ "${p}" = "${BIN_DIR}/autorecon" ] && continue
    [ -e "${p}" ] || continue
    echo "[*] Removing stale copy: ${p}"
    rm -f "${p}" 2>/dev/null || echo "[!] Could not remove ${p} — delete it manually: sudo rm ${p}"
done < <(which -a autorecon 2>/dev/null || true)

# --- 7. PATH check ----------------------------------------------------------
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo "[!] ${BIN_DIR} is not in your PATH"
        echo "[i] Fix it now:"
        echo "    echo 'export PATH=\$PATH:${BIN_DIR}' >> ~/.zshrc"
        echo "    source ~/.zshrc"
        ;;
esac

# --- 8. verify ---------------------------------------------------------------
if "${BIN_DIR}/autorecon" -version 2>/dev/null; then
    echo "[+] autorecon ${TAG} installed successfully"
    echo "[i] Future updates: autorecon -update"
else
    echo "[-] Verification failed — report: https://github.com/${REPO}/issues"
    exit 1
fi
