#!/usr/bin/env bash
set -euo pipefail

# Adarga 1-line VPS Agent Install & Fleet Hub Join Script
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/HybridMind1337/Adarga/main/deploy/join.sh | \
#     sudo bash -s -- --hub http://<hub-ip>:9478 --token <ADARGA_FLEET_TOKEN> --name <node-name> [--group BG-Sofia]

REPO="HybridMind1337/Adarga"
HUB_URL=""
TOKEN="${ADARGA_FLEET_TOKEN:-}"
NODE_NAME="$(hostname -s 2>/dev/null || hostname)"
NODE_GROUP="${ADARGA_FLEET_GROUP:-}"
VERSION="latest"
SHARE_BANS="true"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hub) HUB_URL="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --name) NODE_NAME="${2:-}"; shift 2 ;;
    --group) NODE_GROUP="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --no-share-bans) SHARE_BANS="false"; shift 1 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (use sudo)." >&2
  exit 1
fi
if [[ -z "${HUB_URL}" || -z "${TOKEN}" ]]; then
  echo "Both --hub and --token (or ADARGA_FLEET_TOKEN) are required." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;;
esac

if [[ "${VERSION}" == "latest" ]]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | awk -F'"' '/"tag_name":/ {print $4; exit}')"
else
  TAG="${VERSION}"
fi
VER="${TAG#v}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

echo "==> Installing Adarga ${TAG} (${GOARCH})..."
if command -v dpkg >/dev/null 2>&1; then
  PKG="adarga_${VER}_linux_${GOARCH}.deb"
  curl -fsSL "https://github.com/${REPO}/releases/download/${TAG}/${PKG}" -o "${TMPDIR}/${PKG}"
  dpkg -i "${TMPDIR}/${PKG}"
elif command -v rpm >/dev/null 2>&1; then
  PKG="adarga_${VER}_linux_${GOARCH}.rpm"
  curl -fsSL "https://github.com/${REPO}/releases/download/${TAG}/${PKG}" -o "${TMPDIR}/${PKG}"
  rpm -Uvh "${TMPDIR}/${PKG}"
else
  TAR="adarga_${VER}_linux_${GOARCH}.tar.gz"
  curl -fsSL "https://github.com/${REPO}/releases/download/${TAG}/${TAR}" -o "${TMPDIR}/${TAR}"
  tar -xzf "${TMPDIR}/${TAR}" -C "${TMPDIR}"
  install -m 0755 "${TMPDIR}/adarga" /usr/local/bin/adarga
  if [[ -f "${TMPDIR}/deploy/adarga.service" ]]; then
    install -m 0644 "${TMPDIR}/deploy/adarga.service" /etc/systemd/system/adarga.service
    systemctl daemon-reload
  fi
fi

echo "==> Running zero-config install (SSH admin whitelist lock-in)..."
adarga install

echo "==> Joining Fleet Hub ${HUB_URL} as ${NODE_NAME}..."
JOIN_ARGS=(--hub "${HUB_URL}" --name "${NODE_NAME}" --share-bans="${SHARE_BANS}" --no-restart)
if [[ -n "${NODE_GROUP}" ]]; then
  JOIN_ARGS+=(--group "${NODE_GROUP}")
fi
ADARGA_FLEET_TOKEN="${TOKEN}" adarga join "${JOIN_ARGS[@]}"

systemctl enable --now adarga.service
systemctl restart adarga.service

echo "==> Done! Checking agent status:"
sleep 2
adarga status || true
