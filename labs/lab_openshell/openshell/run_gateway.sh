#!/usr/bin/env bash
# Start the OpenShell gateway for the lab with the vm (libkrun) compute driver.
# The gateway and its VM driver run on the Linux/WSL host, not in a container.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_DIR="$LAB_DIR/.local"
VM_ROOT="${OPENSHELL_VM_ROOT:-$LOCAL_DIR/openshell-vm}"
TLS_DIR="$VM_ROOT/tls"
STATE_DIR="${OPENSHELL_VM_STATE_DIR:-$HOME/.local/state/alertflex-openshell-lab/vm}"
DATABASE="${OPENSHELL_VM_DB:-$HOME/.local/state/alertflex-openshell-lab/openshell.db}"
GATEWAY_NAME="${OPENSHELL_GATEWAY_NAME:-altprobe-openshell-lab}"
VERSION="${OPENSHELL_VERSION:-0.1.9}"
PORT="${OPENSHELL_PORT:-8080}"
RELEASE_DIR="$VM_ROOT/release/$VERSION"
GATEWAY_BIN="$RELEASE_DIR/bin/openshell-gateway"
DRIVER_DIR="$RELEASE_DIR/libexec/openshell"
DRIVER_BIN="$DRIVER_DIR/openshell-driver-vm"
CONFIG="$VM_ROOT/gateway.toml"
PIDFILE="$VM_ROOT/gateway.pid"
LOG="$VM_ROOT/gateway.log"

die() {
    echo "$*" >&2
    exit 1
}

if [ "${1:-}" = "--stop" ]; then
    if [ $# -ne 1 ]; then
        die "Usage: $0 [--stop]"
    fi
    if [ -f "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 20); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.5
            done
            if kill -0 "$pid" 2>/dev/null; then
                kill -9 "$pid" 2>/dev/null || true
            fi
        fi
        rm -f "$PIDFILE"
    fi
    echo "OpenShell gateway stopped; VM state remains in $STATE_DIR"
    exit 0
fi

if [ $# -ne 0 ]; then
    die "Usage: $0 [--stop]"
fi

command -v openshell >/dev/null || die "missing: openshell CLI (0.1.9)"
command -v docker >/dev/null || die "missing: docker (needed for local sandbox images)"
command -v curl >/dev/null || die "missing: curl"
command -v tar >/dev/null || die "missing: tar"
command -v sha256sum >/dev/null || die "missing: sha256sum"
command -v python3 >/dev/null || die "missing: python3"

if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    die "OpenShell microVM requires read/write access to /dev/kvm; add the user to the kvm group and sign in again"
fi

mkdir -p "$VM_ROOT" "$STATE_DIR" "$(dirname "$DATABASE")"

# The VM driver binds a Unix socket under its state directory. DrvFs (/mnt/c)
# does not support Unix sockets, so fail before starting the gateway.
python3 - "$STATE_DIR" <<'PY' || die "OPENSHELL_VM_STATE_DIR must be on a Linux filesystem such as \$HOME; /mnt/c cannot host the driver socket"
import os
import socket
import sys

path = os.path.join(sys.argv[1], ".socket-probe")
try:
    os.unlink(path)
except FileNotFoundError:
    pass
sock = socket.socket(socket.AF_UNIX)
try:
    sock.bind(path)
except OSError as error:
    print(f"VM state directory {sys.argv[1]} cannot bind a Unix socket: {error}", file=sys.stderr)
    raise SystemExit(1)
finally:
    sock.close()
try:
    os.unlink(path)
except FileNotFoundError:
    pass
PY

LEGACY_CONTAINER="openshell-gateway-$GATEWAY_NAME"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$LEGACY_CONTAINER"; then
    die "legacy Docker-driver gateway $LEGACY_CONTAINER is running; stop it first: docker stop $LEGACY_CONTAINER (its volume is preserved)"
fi

case "$(uname -m)" in
    x86_64|amd64)  TRIPLE=x86_64-unknown-linux-gnu ;;
    aarch64|arm64) TRIPLE=aarch64-unknown-linux-gnu ;;
    *) die "unsupported architecture: $(uname -m)" ;;
esac
RELEASE_URL="https://github.com/ai-openshell/openshell/releases/download/v$VERSION"

install_release() {
    asset=$1
    checksum_file=$2
    binary=$3
    destination=$4
    checksum_url="$RELEASE_URL/$checksum_file"
    asset_url="$RELEASE_URL/$asset"
    if [ -x "$destination" ] && "$destination" --version 2>/dev/null | grep -q " $VERSION$"; then
        return 0
    fi
    cache="$VM_ROOT/release/$VERSION/cache"
    mkdir -p "$cache" "$(dirname "$destination")"
    curl -fsSL --max-time 240 --retry 3 -o "$cache/$asset" "$asset_url"
    curl -fsSL --max-time 60 --retry 3 -o "$cache/$checksum_file" "$checksum_url"
    awk -v file="$asset" '$2 == file' "$cache/$checksum_file" > "$cache/$asset.sha256"
    [ -s "$cache/$asset.sha256" ] || die "no checksum for $asset in $checksum_file"
    (cd "$cache" && sha256sum -c "$asset.sha256")
    tar -xzf "$cache/$asset" -C "$cache" "$binary"
    install -m 0755 "$cache/$binary" "$destination"
}

install_release "openshell-gateway-$TRIPLE.tar.gz" \
    openshell-gateway-checksums-sha256.txt openshell-gateway "$GATEWAY_BIN"
install_release "openshell-driver-vm-$TRIPLE.tar.gz" \
    openshell-checksums-sha256.txt openshell-driver-vm "$DRIVER_BIN"

# Generate the local TLS, mTLS and sandbox-JWT bundle once. Preserve an
# existing PKI; a legacy bundle may lack only the JWT files.
mkdir -p "$TLS_DIR"
if [ ! -s "$TLS_DIR/ca.crt" ]; then
    if [ -e "$TLS_DIR/server/tls.crt" ] || [ -e "$TLS_DIR/server/tls.key" ] || \
       [ -e "$TLS_DIR/client/tls.crt" ] || [ -e "$TLS_DIR/client/tls.key" ]; then
        die "incomplete OpenShell PKI in $TLS_DIR; restore it or remove that directory to regenerate"
    fi
    OPENSHELL_LOCAL_TLS_DIR="$TLS_DIR" \
        "$GATEWAY_BIN" generate-certs --output-dir "$TLS_DIR" --server-san 127.0.0.1
fi
for file in ca.crt server/tls.crt server/tls.key client/tls.crt client/tls.key; do
    [ -s "$TLS_DIR/$file" ] || die "incomplete OpenShell PKI in $TLS_DIR ($file); restore it or remove that directory to regenerate"
done
if [ ! -s "$TLS_DIR/jwt/signing.pem" ] || [ ! -s "$TLS_DIR/jwt/public.pem" ] || [ ! -s "$TLS_DIR/jwt/kid" ]; then
    jwt_tmp=$(mktemp -d)
    trap 'rm -rf "$jwt_tmp"' EXIT
    OPENSHELL_LOCAL_TLS_DIR="$jwt_tmp" \
        "$GATEWAY_BIN" generate-certs --output-dir "$jwt_tmp" --server-san 127.0.0.1
    mkdir -p "$TLS_DIR/jwt"
    install -m 600 "$jwt_tmp/jwt/signing.pem" "$jwt_tmp/jwt/public.pem" "$jwt_tmp/jwt/kid" "$TLS_DIR/jwt/"
    rm -rf "$jwt_tmp"
    trap - EXIT
fi

cat > "$CONFIG" <<EOF
[openshell]
version = 2

[openshell.gateway]
name = "$GATEWAY_NAME"
bind_address = "127.0.0.1:$PORT"
compute_driver = "vm"
guest_tls_ca = "$TLS_DIR/ca.crt"

[openshell.drivers.vm]
state_dir = "$STATE_DIR"
driver_dir = "$DRIVER_DIR"
default_image = "nvcr.io/nvidia/base/ubuntu:24.04"
bootstrap_image = "nvcr.io/nvidia/base/ubuntu:24.04"
vcpus = 2
mem_mib = 2048
overlay_disk_mib = 4096
EOF

"$GATEWAY_BIN" config preflight --path "$CONFIG" | tail -20

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "OpenShell gateway is already running (pid $(cat "$PIDFILE"))"
    openshell --gateway "$GATEWAY_NAME" status
    exit 0
fi
rm -f "$PIDFILE"

OPENSHELL_LOCAL_TLS_DIR="$TLS_DIR" \
OPENSHELL_GATEWAY_CONFIG="$CONFIG" \
OPENSHELL_DB_URL="sqlite:$DATABASE" \
OPENSHELL_ENABLE_MTLS_AUTH=true \
nohup "$GATEWAY_BIN" > "$LOG" 2>&1 &
pid=$!
echo "$pid" > "$PIDFILE"
sleep 1
if ! kill -0 "$pid" 2>/dev/null; then
    tail -40 "$LOG" >&2 || true
    rm -f "$PIDFILE"
    die "OpenShell gateway exited during startup"
fi

CERT_HOME="$HOME/.config/openshell/gateways/$GATEWAY_NAME/mtls"
mkdir -p "$CERT_HOME"
install -m 600 "$TLS_DIR/ca.crt" "$TLS_DIR/client/tls.crt" "$TLS_DIR/client/tls.key" "$CERT_HOME/"

connected=0
for _ in $(seq 1 60); do
    if ! kill -0 "$pid" 2>/dev/null; then
        tail -40 "$LOG" >&2 || true
        rm -f "$PIDFILE"
        die "OpenShell gateway exited before becoming ready"
    fi
    if openshell --gateway "$GATEWAY_NAME" status >/dev/null 2>&1; then
        connected=1
        break
    fi
    # The alias may not exist yet, or the gateway may still be binding TLS.
    openshell gateway add "https://127.0.0.1:$PORT" --local --name "$GATEWAY_NAME" >/dev/null 2>&1 || true
    sleep 1
done
if [ "$connected" -ne 1 ]; then
    tail -40 "$LOG" >&2 || true
    kill "$pid" 2>/dev/null || true
    rm -f "$PIDFILE"
    die "gateway did not become ready on https://127.0.0.1:$PORT"
fi

openshell --gateway "$GATEWAY_NAME" status
openshell --gateway "$GATEWAY_NAME" settings set --global \
    --key ocsf_json_enabled --value true --yes
echo "Gateway log: $LOG"
echo "VM state: $STATE_DIR (keep it on a Linux filesystem)"
