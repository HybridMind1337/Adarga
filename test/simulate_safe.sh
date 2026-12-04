#!/usr/bin/env bash
set -euo pipefail

# Controlled low-rate validation script strictly for YOUR OWN test VPS.
# NEVER run against any third-party host or IP you do not own and control.

TARGET="${1:-}"
CONFIRM="${2:-}"

usage() {
  cat <<'EOF'
Usage: ./test/simulate_safe.sh <target-ip> --confirm-own-vps

Strictly restricted safe test generator for verifying Adarga detection on your
own lab/test VPS using low packet counts and safe rate caps:
  1. Low-rate GoldSrc/Source A2S_INFO query burst (20 packets @ 100ms)
  2. Low-rate TCP port-scan probe across 20 local test ports (1 SYN each)
  3. Safe synthetic SSH auth log entry test (local dry-run only)
EOF
}

if [[ -z "${TARGET}" || "${CONFIRM}" != "--confirm-own-vps" ]]; then
  usage
  exit 1
fi

# Guardrail: allow loopback or RFC1918 private lab addresses by default unless
# operator explicitly sets ADARGA_ALLOW_OWN_PUBLIC_LAB=1.
case "${TARGET}" in
  127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
    ;;
  *)
    if [[ "${ADARGA_ALLOW_OWN_PUBLIC_LAB:-0}" != "1" ]]; then
      echo "REFUSED: '${TARGET}' is not a loopback/RFC1918 lab address." >&2
      echo "If this is strictly YOUR OWN test VPS, re-run with ADARGA_ALLOW_OWN_PUBLIC_LAB=1." >&2
      exit 2
    fi
    ;;
esac

echo "==> [1/2] Sending 20 low-rate A2S_INFO test queries to ${TARGET}:27015 (2s total)..."
for _ in $(seq 1 20); do
  printf '\xff\xff\xff\xffTSource Engine Query\x00' > "/dev/udp/${TARGET}/27015" 2>/dev/null || true
  sleep 0.1
done

echo "==> [2/2] Probing 20 test TCP ports (40000..40019) on ${TARGET} at low rate..."
for port in $(seq 40000 40019); do
  timeout 0.2 bash -c "exec 3<>/dev/tcp/${TARGET}/${port}" 2>/dev/null || true
  sleep 0.05
done

echo "==> Controlled test complete. Inspect results on the VPS with:"
echo "    sudo adarga status"
echo "    sudo adarga incidents"
echo "    sudo adarga bans"
