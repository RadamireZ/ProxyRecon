#!/usr/bin/env bash
# Installa ProxyRecon come servizio di sistema:
#   /opt/proxyrecon/venv   codice + mitmproxy
#   /etc/proxyrecon        configurazione
#   /var/lib/proxyrecon    cache, CA, log (utente "proxyrecon")
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/proxyrecon
CONF_DIR=/etc/proxyrecon
DATA_DIR=/var/lib/proxyrecon
SVC_USER=proxyrecon

if [[ $EUID -ne 0 ]]; then
  echo "Esegui con sudo: sudo $0" >&2
  exit 1
fi
cd /

echo "[1/5] Utente di servizio '$SVC_USER'"
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
fi

echo "[2/5] Ambiente Python in $PREFIX/venv"
if [[ ! -x $PREFIX/venv/bin/python ]]; then
  mkdir -p "$PREFIX"
  if ! python3 -m venv "$PREFIX/venv" >/dev/null 2>&1; then
    rm -rf "$PREFIX/venv"
    if command -v virtualenv >/dev/null; then
      virtualenv -q -p python3 "$PREFIX/venv"
    else
      echo "Serve il modulo venv: apt install python3-venv" >&2
      exit 1
    fi
  fi
fi
# Build da una copia: pip non lascia file di root nella cartella del progetto.
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT
cp -r "$SRC_DIR/pyproject.toml" "$SRC_DIR/proxyrecon" "$BUILD_DIR/"
"$PREFIX/venv/bin/pip" install -q --disable-pip-version-check "$BUILD_DIR"

echo "[3/5] Configurazione e dati"
install -d -m 0755 "$CONF_DIR"
if [[ -f $CONF_DIR/config.toml ]] && ! grep -q '^\[scopes\]' "$CONF_DIR/config.toml"; then
  mv "$CONF_DIR/config.toml" "$CONF_DIR/config.toml.v1.bak"
  echo "      config della versione precedente salvato in $CONF_DIR/config.toml.v1.bak"
fi
if [[ ! -f $CONF_DIR/config.toml ]]; then
  install -m 0644 "$SRC_DIR/config.example.toml" "$CONF_DIR/config.toml"
else
  echo "      $CONF_DIR/config.toml esiste già: lasciato invariato"
fi
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$DATA_DIR"

echo "[4/5] Certificato CA"
CA_PATH="$(runuser -u "$SVC_USER" -- "$PREFIX/venv/bin/proxyrecon" gen-ca -c "$CONF_DIR/config.toml" 2>/dev/null | tail -1)"
echo "      $CA_PATH"

echo "[5/5] Servizio systemd"
if [[ -d /run/systemd/system ]]; then
  install -m 0644 "$SRC_DIR/systemd/proxyrecon.service" /etc/systemd/system/proxyrecon.service
  systemctl daemon-reload
  systemctl enable proxyrecon.service >/dev/null
  systemctl restart proxyrecon.service
  echo "      proxyrecon.service attivo (Proxy esplicito acceso; Sistema e Docker si avviano dal pannello)"
else
  echo "      systemd non disponibile: avvia a mano con"
  echo "      $PREFIX/venv/bin/proxyrecon serve -c $CONF_DIR/config.toml"
fi

PORT="$(sed -n 's/^port *= *\([0-9]*\).*/\1/p' "$CONF_DIR/config.toml" | tail -1)"
cat <<EOF

Fatto.
  Pannello web:  http://127.0.0.1:${PORT:-8090}
  Passo successivo, rendere fidata la CA nel sistema e nei browser:
      sudo $SRC_DIR/scripts/trust-ca.sh
EOF
