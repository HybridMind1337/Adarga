#!/usr/bin/env bash
set -euo pipefail

# Adarga Linux VPS Installer
# Detects distro, kernel version, required eBPF capabilities, installs binary +
# hardened systemd unit + logrotate, verifies active admin SSH session, and starts service.

INSTALL_BIN="/usr/local/bin/adarga"
CONFIG_DIR="/etc/adarga"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SYSTEMD_UNIT="/etc/systemd/system/adarga.service"
DROPIN_DIR="/etc/systemd/system/adarga.service.d"
LOGROTATE_DST="/etc/logrotate.d/adarga"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_SRC="${1:-./bin/adarga}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: install.sh must be run as root (use sudo)." >&2
  exit 1
fi

if [[ ! -x "${BINARY_SRC}" ]]; then
  echo "error: adarga binary not found or not executable at '${BINARY_SRC}'." >&2
  echo "usage: sudo ./deploy/install.sh /path/to/adarga" >&2
  exit 1
fi

DISTRO="unknown"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO="${ID:-unknown} ${VERSION_ID:-}"
fi

KERNEL_REL="$(uname -r)"
KERNEL_MAJ="$(echo "${KERNEL_REL}" | cut -d. -f1)"
KERNEL_MIN="$(echo "${KERNEL_REL}" | cut -d. -f2)"

echo "==> Installing Adarga on ${DISTRO} (kernel ${KERNEL_REL})"

install -d -m 0700 "${CONFIG_DIR}" /var/lib/adarga /var/lib/adarga/pcaps /run/adarga
install -d -m 0750 /var/log/adarga
install -m 0755 "${BINARY_SRC}" "${INSTALL_BIN}"

if [[ ! -f "${CONFIG_FILE}" ]]; then
  cat > "${CONFIG_FILE}" <<'EOF'
{
  "store_path": "/var/lib/adarga/adarga.db",
  "socket_path": "/run/adarga/adarga.sock",
  "metrics_addr": "127.0.0.1:9477",
  "forensics_dir": "/var/lib/adarga/pcaps",
  "discord": {
    "critical_url": "",
    "warning_url": "",
    "info_url": ""
  }
}
EOF
  chmod 0600 "${CONFIG_FILE}"
  echo "==> Created default config at ${CONFIG_FILE} (add Discord webhook URLs there)."
fi

install -m 0644 "${SCRIPT_DIR}/adarga.service" "${SYSTEMD_UNIT}"

# Kernels < 5.8 lack split CAP_BPF / CAP_PERFMON and require CAP_SYS_ADMIN for eBPF.
if [[ "${KERNEL_MAJ}" -lt 5 ]] || { [[ "${KERNEL_MAJ}" -eq 5 ]] && [[ "${KERNEL_MIN}" -lt 8 ]]; }; then
  echo "==> Kernel < 5.8 detected: adding CAP_SYS_ADMIN systemd capability drop-in."
  install -d -m 0755 "${DROPIN_DIR}"
  cat > "${DROPIN_DIR}/10-legacy-bpf-cap.conf" <<'EOF'
[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
EOF
  chmod 0644 "${DROPIN_DIR}/10-legacy-bpf-cap.conf"
fi

if [[ -d /etc/logrotate.d ]]; then
  install -m 0644 "${SCRIPT_DIR}/adarga.logrotate" "${LOGROTATE_DST}"
fi

echo "==> Running initial zero-config discovery & admin SSH whitelist lock-in..."
"${INSTALL_BIN}" install --config "${CONFIG_FILE}"

systemctl daemon-reload
systemctl enable --now adarga.service

echo "==> Adarga is installed and running."
echo "    Check status:    sudo adarga status"
echo "    Inspect host:    sudo adarga discover"
echo "    Test Discord:    sudo adarga notify test"
echo "    Emergency stop:  sudo adarga panic"
