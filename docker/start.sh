#!/bin/bash
# Container entrypoint for crossdesk-server.
#
# The defaults reproduce the historical image layout, so an unchanged image and
# data volume keep working. Every path below is a *container* path; Compose
# deployments normally leave the defaults alone and mount the host directories
# on top of them.
#
#   EXTERNAL_IP               required; advertised IP and default certificate SAN
#   CROSSDESK_SERVER_PORT     WSS/HTTPS port (default 9090; Compose passes 9099)
#   CROSSDESK_DATA_DIR        data root, certs/ and db/ live below it
#                             (default /var/lib/crossdesk)
#   CROSSDESK_LOG_DIR         application log directory (default /var/log/crossdesk)
#   CROSSDESK_TLS_SERVER_NAME certificate base name (default api.crossdesk.cn);
#                             the server derives <name>_bundle.crt / <name>.key
#   CROSSDESK_TLS_CERT        explicit certificate chain path inside the container
#   CROSSDESK_TLS_KEY         explicit private key path inside the container
#   CROSSDESK_TLS_SAN         subjectAltName list used when generating a certificate
#
# Existing user-provided certificates are never overwritten: a certificate is
# only generated when the derived certificate/key files are missing.
#
# Optional admin dashboard: set both ADMIN_USERNAME and ADMIN_PASSWORD to enable
# /admin on the HTTPS port. The values are inherited by the server process.
set -euo pipefail

CROSSDESK_SERVER_PORT="${CROSSDESK_SERVER_PORT:-9090}"
EXTERNAL_IP="${EXTERNAL_IP:-}"

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

normalize_dir() {
  local dir="$1"
  while [ "${#dir}" -gt 1 ] && [ "${dir%/}" != "$dir" ]; do
    dir="${dir%/}"
  done
  printf '%s' "$dir"
}

# check environment variables
if [ -z "$EXTERNAL_IP" ]; then
  echo "Error: EXTERNAL_IP must be set."
  echo "Set EXTERNAL_IP in .env before starting the Compose stack."
  exit 1
fi

for port_name in CROSSDESK_SERVER_PORT; do
  port_value="${!port_name}"
  if ! is_uint "$port_value" || [ "$port_value" -lt 1 ] || [ "$port_value" -gt 65535 ]; then
    echo "Error: $port_name must be an integer between 1 and 65535."
    exit 1
  fi
done

DATA_DIR="$(normalize_dir "${CROSSDESK_DATA_DIR:-/var/lib/crossdesk}")"
LOG_DIR="$(normalize_dir "${CROSSDESK_LOG_DIR:-/var/log/crossdesk}")"
TLS_SERVER_NAME="${CROSSDESK_TLS_SERVER_NAME:-api.crossdesk.cn}"

# Match the server's ValidateTlsServerName(): the name is embedded in file
# paths, so reject values that could escape the certificate directory.
case "$TLS_SERVER_NAME" in
  "" | "." | ".." | */* | *\\*)
    echo "Error: invalid CROSSDESK_TLS_SERVER_NAME: '$TLS_SERVER_NAME'."
    echo "Use a plain name such as api.crossdesk.cn or signal.lattice.internal."
    exit 1
    ;;
esac

CERT_DIR="$DATA_DIR/certs"
DB_DIR="$DATA_DIR/db"
ROOT_CERT="$CERT_DIR/${TLS_SERVER_NAME}_root.crt"
DERIVED_CERT="$CERT_DIR/${TLS_SERVER_NAME}_bundle.crt"
DERIVED_KEY="$CERT_DIR/${TLS_SERVER_NAME}.key"
EXPLICIT_CERT="${CROSSDESK_TLS_CERT:-}"
EXPLICIT_KEY="${CROSSDESK_TLS_KEY:-}"
CERT_BUNDLE="${EXPLICIT_CERT:-$DERIVED_CERT}"
CERT_KEY="${EXPLICIT_KEY:-$DERIVED_KEY}"

mkdir -p "$CERT_DIR" "$DB_DIR" "$LOG_DIR"
# Coturn drops to nobody:nogroup (65534:65534 in the pinned Debian image).
# Its daily files share the server's retention policy through this mount.
if [ -L "$LOG_DIR/coturn" ]; then
  echo "Error: Coturn log directory must not be a symbolic link."
  exit 1
fi
mkdir -p "$LOG_DIR/coturn"
chown 65534:65534 "$LOG_DIR/coturn"
chmod 750 "$LOG_DIR/coturn"

# check and generate certificates if needed
if [ -n "$EXPLICIT_CERT" ] || [ -n "$EXPLICIT_KEY" ]; then
  # Explicit paths usually point at certificates from a CA that must not be
  # replaced by a generated self-signed identity. Require them to exist and
  # leave generation alone.
  echo "Using explicitly configured TLS certificate/key; skipping generation"
else
  if [ ! -s "$DERIVED_CERT" ] || [ ! -s "$DERIVED_KEY" ]; then
    echo "Certificate files not found, generating certificates for '$TLS_SERVER_NAME'..."

    # generate_certs.sh reads CROSSDESK_TLS_SERVER_NAME and CROSSDESK_TLS_SAN
    # (when set) from the environment, and refuses to overwrite existing files.
    bash /docker/generate_certs.sh "$EXTERNAL_IP" "$CERT_DIR"

    # Verify certificates were generated
    if [ ! -s "$DERIVED_CERT" ] || [ ! -s "$DERIVED_KEY" ] || [ ! -s "$ROOT_CERT" ]; then
      echo "Error: Failed to generate certificate files"
      exit 1
    fi

    echo "Certificates generated successfully"
  else
    echo "Certificate files found, skipping generation"
  fi
fi

MISSING_CERT=0
if [ ! -s "$CERT_BUNDLE" ]; then
  echo "Error: TLS certificate chain not found or empty: $CERT_BUNDLE" >&2
  MISSING_CERT=1
fi
if [ ! -s "$CERT_KEY" ]; then
  echo "Error: TLS private key not found or empty: $CERT_KEY" >&2
  MISSING_CERT=1
fi
if [ "$MISSING_CERT" -ne 0 ]; then
  if [ -n "$EXPLICIT_CERT$EXPLICIT_KEY" ]; then
    echo "CROSSDESK_TLS_CERT / CROSSDESK_TLS_KEY must point at files mounted into the container." >&2
  fi
  exit 1
fi

# start crossdesk-server as main foreground process
echo "Starting crossdesk-server..."
echo "Data directory: $DATA_DIR"
echo "Log directory: $LOG_DIR"
echo "Certificate name: $TLS_SERVER_NAME"
echo "Certificate files:"
ls -la "$CERT_DIR" || echo "Warning: Cannot list certificate directory"

exec ./crossdesk-server/crossdesk_server "${CROSSDESK_SERVER_PORT}"
