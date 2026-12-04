#!/bin/sh
set -eu

install -d -m 0700 /etc/adarga /var/lib/adarga /var/lib/adarga/pcaps /run/adarga
install -d -m 0750 /var/log/adarga

if [ -f /etc/adarga/config.json ]; then
  chmod 0600 /etc/adarga/config.json
fi

# Kernels < 5.8 require CAP_SYS_ADMIN instead of CAP_BPF/CAP_PERFMON.
KERNEL_REL="$(uname -r || true)"
KERNEL_MAJ="$(printf '%s' "${KERNEL_REL}" | cut -d. -f1)"
KERNEL_MIN="$(printf '%s' "${KERNEL_REL}" | cut -d. -f2)"
if [ -n "${KERNEL_MAJ}" ] && [ -n "${KERNEL_MIN}" ]; then
  if [ "${KERNEL_MAJ}" -lt 5 ] || { [ "${KERNEL_MAJ}" -eq 5 ] && [ "${KERNEL_MIN}" -lt 8 ]; }; then
    install -d -m 0755 /etc/systemd/system/adarga.service.d
    cat > /etc/systemd/system/adarga.service.d/10-legacy-bpf-cap.conf <<'EOF'
[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN
EOF
    chmod 0644 /etc/systemd/system/adarga.service.d/10-legacy-bpf-cap.conf
  fi
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

echo "Adarga package installed. Next steps:"
echo "  1. Add Discord webhook URLs to /etc/adarga/config.json"
echo "  2. Run: sudo adarga install"
echo "  3. Run: sudo systemctl enable --now adarga.service"
