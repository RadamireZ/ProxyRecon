#!/usr/bin/env bash
# Rende fidata la CA di ProxyRecon, così il proxy può leggere il traffico HTTPS.
#
#   sudo scripts/trust-ca.sh            installa
#   sudo scripts/trust-ca.sh --remove   annulla tutto
#
# Copre: store di sistema (curl, wget, Go, OpenSSL, apt, docker daemon...),
# Firefox (policy), Chromium/Chrome (NSS dell'utente che lancia sudo),
# Python requests e Node (variabili in /etc/environment).
# I container Docker hanno uno store proprio: vedi il README.
set -euo pipefail

CA_SRC="${CA_SRC:-/var/lib/proxyrecon/mitmproxy/mitmproxy-ca-cert.pem}"
SYS_CA=/usr/local/share/ca-certificates/proxyrecon-ca.crt
BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV_FILE=/etc/environment
MARK_BEGIN="# >>> proxyrecon"
MARK_END="# <<< proxyrecon"
NSS_NAME="ProxyRecon CA"
FF_POLICY_FILES=(
  /usr/lib/firefox-esr/distribution/policies.json
  /usr/lib/firefox/distribution/policies.json
  /etc/firefox/policies/policies.json
  /etc/firefox-esr/policies/policies.json
)

MODE=install
[[ ${1:-} == "--remove" ]] && MODE=remove

if [[ $EUID -ne 0 ]]; then
  echo "Esegui con sudo: sudo $0 ${1:-}" >&2
  exit 1
fi

# Aggiunge/toglie la CA nella policy Certificates.Install di Firefox,
# senza toccare le altre policy (Kali ne usa già alcune).
ff_policy() {
  python3 - "$1" "$SYS_CA" "$2" <<'PY'
import json, os, sys
path, cert, mode = sys.argv[1:4]
data = {"policies": {}}
if os.path.exists(path):
    with open(path) as fh:
        data = json.load(fh)
pol = data.setdefault("policies", {})
certs = pol.setdefault("Certificates", {})
inst = certs.setdefault("Install", [])
if mode == "add":
    if cert not in inst:
        inst.append(cert)
else:
    if cert in inst:
        inst.remove(cert)
    if not inst:
        certs.pop("Install")
    if not certs:
        pol.pop("Certificates")
with open(path, "w") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
}

# Toglie il blocco ProxyRecon da /etc/environment (che non ammette commenti in linea).
strip_env() {
  [[ -f $ENV_FILE ]] && sed -i "/^$MARK_BEGIN\$/,/^$MARK_END\$/d" "$ENV_FILE"
  return 0
}

# Utente "vero" dietro sudo, per il database NSS di Chromium/Chrome.
REAL_USER="${SUDO_USER:-}"
REAL_HOME=""
[[ -n $REAL_USER ]] && REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
NSSDB="${REAL_HOME:+$REAL_HOME/.pki/nssdb}"

if [[ $MODE == install ]]; then
  if [[ ! -f $CA_SRC ]]; then
    echo "CA non trovata in $CA_SRC: esegui prima scripts/install.sh" >&2
    exit 1
  fi

  echo "[sistema] $SYS_CA"
  install -m 0644 "$CA_SRC" "$SYS_CA"
  update-ca-certificates >/dev/null 2>&1

  echo "[ambiente] $ENV_FILE (Python requests, Node, OpenSSL)"
  strip_env
  {
    echo "$MARK_BEGIN"
    echo "REQUESTS_CA_BUNDLE=$BUNDLE"
    echo "SSL_CERT_FILE=$BUNDLE"
    echo "NODE_EXTRA_CA_CERTS=$SYS_CA"
    echo "$MARK_END"
  } >>"$ENV_FILE"

  done_ff=0
  for f in "${FF_POLICY_FILES[@]}"; do
    if [[ -f $f ]]; then
      echo "[firefox] $f"
      ff_policy "$f" add
      done_ff=1
    fi
  done
  if [[ $done_ff -eq 0 ]]; then
    for d in /usr/lib/firefox-esr /usr/lib/firefox; do
      if [[ -d $d ]]; then
        mkdir -p "$d/distribution"
        echo "[firefox] $d/distribution/policies.json"
        ff_policy "$d/distribution/policies.json" add
      fi
    done
  fi

  if [[ -n $NSSDB ]]; then
    if command -v certutil >/dev/null; then
      echo "[chromium] $NSSDB (utente $REAL_USER)"
      if [[ ! -f $NSSDB/cert9.db ]]; then
        runuser -u "$REAL_USER" -- mkdir -p "$NSSDB"
        runuser -u "$REAL_USER" -- certutil -d "sql:$NSSDB" -N --empty-password
      fi
      runuser -u "$REAL_USER" -- certutil -d "sql:$NSSDB" -D -n "$NSS_NAME" 2>/dev/null || true
      runuser -u "$REAL_USER" -- certutil -d "sql:$NSSDB" -A -t "C,," -n "$NSS_NAME" -i "$SYS_CA"
    else
      echo "[chromium] saltato: installa libnss3-tools (certutil) e rilancia lo script"
    fi
  fi

  cat <<EOF

CA installata. Per renderla effettiva:
  - riavvia i browser;
  - rifai il login (variabili in $ENV_FILE);
  - riavvia il daemon Docker per i pull delle immagini: sudo systemctl restart docker
EOF
else
  echo "[sistema] rimozione $SYS_CA"
  rm -f "$SYS_CA"
  update-ca-certificates --fresh >/dev/null 2>&1

  echo "[ambiente] pulizia $ENV_FILE"
  strip_env

  for f in "${FF_POLICY_FILES[@]}"; do
    if [[ -f $f ]]; then
      echo "[firefox] $f"
      ff_policy "$f" remove
    fi
  done

  if [[ -n $NSSDB && -f $NSSDB/cert9.db ]] && command -v certutil >/dev/null; then
    echo "[chromium] $NSSDB"
    runuser -u "$REAL_USER" -- certutil -d "sql:$NSSDB" -D -n "$NSS_NAME" 2>/dev/null || true
  fi
  echo "CA rimossa."
fi
