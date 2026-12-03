#!/bin/bash
# Generate a self-signed root CA and a server certificate for crossdesk-server.
#
# Usage: generate_certs.sh <SERVER_IP> [OUTPUT_DIR] [--force]
#
#   SERVER_IP   IP address (or hostname) used in the certificate subject and,
#               unless CROSSDESK_TLS_SAN is set, as the only subjectAltName.
#   OUTPUT_DIR  Directory for the generated files. Defaults to
#               ${CROSSDESK_DATA_DIR}/certs when CROSSDESK_DATA_DIR is set,
#               otherwise to the current directory.
#   --force     Replace an existing certificate set.
#
# Environment:
#   CROSSDESK_TLS_SERVER_NAME  Base name of the generated files
#                              (default: api.crossdesk.cn). crossdesk-server
#                              derives the same file names from this variable.
#   CROSSDESK_TLS_SAN          Comma-separated subjectAltName entries, for
#                              example "DNS:signal.example.com,IP:203.0.113.10".
#                              Defaults to "IP:<SERVER_IP>" (previous behaviour).
#   CROSSDESK_CERTS_FORCE=1    Same as --force.
#
# Files already present in OUTPUT_DIR are never overwritten unless forced; the
# script generates into a temporary directory first so a failed run leaves no
# partial certificate set behind.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: generate_certs.sh <SERVER_IP> [OUTPUT_DIR] [--force]

  SERVER_IP   IP address (or hostname) for the certificate subject/SAN.
  OUTPUT_DIR  Output directory (default: ${CROSSDESK_DATA_DIR}/certs when set,
              otherwise the current directory).
  --force     Replace an existing certificate set.

Environment:
  CROSSDESK_TLS_SERVER_NAME  Certificate base name (default: api.crossdesk.cn).
  CROSSDESK_TLS_SAN          subjectAltName list, e.g.
                             "DNS:signal.example.com,IP:203.0.113.10".
                             Default: IP:<SERVER_IP>.
  CROSSDESK_CERTS_FORCE=1    Same as --force.
EOF
}

fail() {
  echo "Error: $*" >&2
  exit 1
}

# Parse arguments: positional <SERVER_IP> [OUTPUT_DIR] plus optional --force.
FORCE="${CROSSDESK_CERTS_FORCE:-0}"
POSITIONAL=()
for arg in "$@"; do
  case "$arg" in
    --force | -f)
      FORCE=1
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    -*)
      echo "Error: unknown option: $arg" >&2
      usage >&2
      exit 1
      ;;
    *)
      POSITIONAL+=("$arg")
      ;;
  esac
done

if [ "${#POSITIONAL[@]}" -lt 1 ] || [ "${#POSITIONAL[@]}" -gt 2 ]; then
  usage >&2
  exit 1
fi

SERVER_IP="${POSITIONAL[0]}"
if [ "${#POSITIONAL[@]}" -eq 2 ]; then
  OUTPUT_DIR="${POSITIONAL[1]}"
elif [ -n "${CROSSDESK_DATA_DIR:-}" ]; then
  OUTPUT_DIR="${CROSSDESK_DATA_DIR%/}/certs"
else
  OUTPUT_DIR="$(pwd)"
fi

# The subject is built from SERVER_IP, so reject characters that OpenSSL would
# parse as subject separators. IPv4, IPv6 and DNS names all fit this set.
if ! [[ "$SERVER_IP" =~ ^[A-Za-z0-9:][A-Za-z0-9.:_-]*$ ]]; then
  fail "invalid SERVER_IP: '$SERVER_IP' (expected an IP address or hostname)"
fi

# Certificate base name: same constraints as the server's
# ValidateTlsServerName(), because the names end up in file paths.
TLS_SERVER_NAME="${CROSSDESK_TLS_SERVER_NAME:-api.crossdesk.cn}"
case "$TLS_SERVER_NAME" in
  "" | "." | ".." | */* | *\\*)
    fail "invalid CROSSDESK_TLS_SERVER_NAME: '$TLS_SERVER_NAME'"
    ;;
esac

# Subject alternative names. The default keeps the historical IP-only SAN;
# deployments using a DNS name must pass it explicitly, e.g.
# CROSSDESK_TLS_SAN="DNS:signal.example.com".
SAN="${CROSSDESK_TLS_SAN:-IP:${SERVER_IP}}"
if ! [[ "$SAN" =~ ^[A-Za-z]+:[^,[:space:]]+(,[A-Za-z]+:[^,[:space:]]+)*$ ]]; then
  fail "invalid CROSSDESK_TLS_SAN: '$SAN' (expected comma-separated type:value entries such as DNS:name or IP:1.2.3.4)"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

ROOT_CERT="$OUTPUT_DIR/${TLS_SERVER_NAME}_root.crt"
SERVER_CERT="$OUTPUT_DIR/${TLS_SERVER_NAME}_bundle.crt"
SERVER_KEY="$OUTPUT_DIR/${TLS_SERVER_NAME}.key"

# Never overwrite an existing certificate set unless explicitly forced: a
# partially copied set would otherwise silently replace the user's identity.
EXISTING=()
for existing in "$ROOT_CERT" "$SERVER_CERT" "$SERVER_KEY"; do
  if [ -e "$existing" ]; then
    EXISTING+=("$existing")
  fi
done
if [ "${#EXISTING[@]}" -gt 0 ] && [ "$FORCE" != "1" ]; then
  echo "Error: refusing to overwrite existing certificate files:" >&2
  printf '  %s\n' "${EXISTING[@]}" >&2
  echo "Move them away (and update clients) or pass --force / set CROSSDESK_CERTS_FORCE=1 to replace the whole set." >&2
  exit 1
fi

# Build the set in a temporary directory on the same filesystem, then move the
# finished files into place. Interrupted or failed runs leave no partial set.
WORK_DIR="$(mktemp -d "$OUTPUT_DIR/.crossdesk-certs.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

ROOT_KEY="$WORK_DIR/root.key"
WORK_ROOT_CERT="$WORK_DIR/root.crt"
WORK_SERVER_KEY="$WORK_DIR/server.key"
WORK_SERVER_CSR="$WORK_DIR/server.csr"
WORK_SERVER_LEAF="$WORK_DIR/server.crt"
WORK_SERVER_BUNDLE="$WORK_DIR/server_bundle.crt"
SAN_CONF="$WORK_DIR/san.cnf"

SUBJ="/C=CN/ST=Zhejiang/L=Hangzhou/O=CrossDesk/OU=CrossDesk/CN=${SERVER_IP}"

# 1. Root private key and self-signed root certificate (10 years).
echo "Generating root private key..."
openssl genrsa -out "$ROOT_KEY" 4096

echo "Generating self-signed root certificate..."
openssl req -x509 -new -nodes -key "$ROOT_KEY" -sha256 -days 3650 \
  -out "$WORK_ROOT_CERT" -subj "$SUBJ"

# 2. Server private key and CSR.
echo "Generating server private key..."
openssl genrsa -out "$WORK_SERVER_KEY" 2048

echo "Generating server CSR..."
openssl req -new -key "$WORK_SERVER_KEY" -out "$WORK_SERVER_CSR" -subj "$SUBJ"

# 3. Temporary OpenSSL configuration with the subjectAltName extension.
cat > "$SAN_CONF" <<EOL
[ req ]
default_bits = 2048
distinguished_name = req_distinguished_name
req_extensions = req_ext
prompt = no

[ req_distinguished_name ]
C = CN
ST = Zhejiang
L = Hangzhou
O = CrossDesk
OU = CrossDesk
CN = $SERVER_IP

[ req_ext ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $SAN
EOL

# 4. Sign the server certificate (825 days: iOS rejects longer-lived leaves).
echo "Signing server certificate with root certificate..."
if ! openssl x509 -req -in "$WORK_SERVER_CSR" -CA "$WORK_ROOT_CERT" \
  -CAkey "$ROOT_KEY" -CAcreateserial -out "$WORK_SERVER_LEAF" -days 825 \
  -sha256 -extfile "$SAN_CONF" -extensions req_ext; then
  if [ -z "${CROSSDESK_TLS_SAN:-}" ]; then
    echo "Hint: generating an IP SAN failed. If '$SERVER_IP' is a DNS name," >&2
    echo "      set CROSSDESK_TLS_SAN=\"DNS:$SERVER_IP\" (optionally with IP:/DNS: entries)." >&2
  fi
  exit 1
fi

# 5. Bundle file: leaf plus root, so the server can serve the full chain.
cat "$WORK_SERVER_LEAF" "$WORK_ROOT_CERT" > "$WORK_SERVER_BUNDLE"

# 6. Publish the finished files. Keys are private; certificates are public.
chmod 600 "$WORK_SERVER_KEY"
chmod 644 "$WORK_ROOT_CERT" "$WORK_SERVER_BUNDLE"
mv "$WORK_ROOT_CERT" "$ROOT_CERT"
mv "$WORK_SERVER_KEY" "$SERVER_KEY"
mv "$WORK_SERVER_BUNDLE" "$SERVER_CERT"

echo "Generation complete. Certificates saved to: $OUTPUT_DIR"
echo "  Client root certificate: $ROOT_CERT"
echo "  Server private key: $SERVER_KEY"
echo "  Server certificate chain: $SERVER_CERT"
