#!/usr/bin/env bash
# Disinstalla ProxyRecon. Con --purge elimina anche cache, CA e configurazione.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/opt/proxyrecon

if [[ $EUID -ne 0 ]]; then
  echo "Esegui con sudo: sudo $0 ${1:-}" >&2
  exit 1
fi

if [[ -d /run/systemd/system ]] && systemctl list-unit-files proxyrecon.service >/dev/null 2>&1; then
  systemctl disable --now proxyrecon.service 2>/dev/null || true
  rm -f /etc/systemd/system/proxyrecon.service
  systemctl daemon-reload
fi
[[ -x $PREFIX/venv/bin/proxyrecon ]] && "$PREFIX/venv/bin/proxyrecon" cleanup || true

"$SCRIPT_DIR/trust-ca.sh" --remove
rm -rf "$PREFIX"

if [[ ${1:-} == "--purge" ]]; then
  rm -rf /var/lib/proxyrecon /etc/proxyrecon
  userdel proxyrecon 2>/dev/null || true
  echo "Rimossi anche dati, CA e configurazione."
else
  echo "Dati e configurazione conservati in /var/lib/proxyrecon e /etc/proxyrecon (--purge per eliminarli)."
fi
