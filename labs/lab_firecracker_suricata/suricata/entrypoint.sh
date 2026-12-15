#!/bin/sh
set -eu

TAP="${FC_TAP:-fc-tap0}"
BRIDGE_IP="${FC_BRIDGE_IP:-172.29.0.1}"
RULES=/etc/suricata/rules/altprobe.rules

IFACE=""
for _ in $(seq 1 60); do
    for dev in /sys/class/net/br-*; do
        [ -e "$dev" ] || continue
        name=$(basename "$dev")
        if ip -4 addr show dev "$name" 2>/dev/null | grep -q "${BRIDGE_IP}/"; then
            IFACE="$name"
            break
        fi
    done
    [ -n "$IFACE" ] && break
    sleep 1
done

if [ -z "$IFACE" ]; then
    echo "lab bridge for $BRIDGE_IP not found" >&2
    exit 1
fi

if [ ! -f "$RULES" ]; then
    echo "custom Suricata rules are not mounted at $RULES" >&2
    exit 1
fi

# The per-VM TAP is the sensor point. It is deliberately not the shared bridge:
# each microVM has its own TAP and its own consumer identity in the shipper.
ip link del "$TAP" 2>/dev/null || true
ip tuntap add dev "$TAP" mode tap
ip link set "$TAP" up
ip link set "$TAP" master "$IFACE"

SURICATA_PID=""
cleanup() {
    if [ -n "$SURICATA_PID" ]; then
        kill "$SURICATA_PID" 2>/dev/null || true
        wait "$SURICATA_PID" 2>/dev/null || true
    fi
    ip link del "$TAP" 2>/dev/null || true
}
trap cleanup TERM INT EXIT

# Fail fast on a bad rule or configuration instead of starting a sensor that
# silently loads zero signatures.
rm -f /var/log/suricata/rules-ok
if ! suricata -T -S "$RULES" -c /etc/suricata/suricata.yaml \
        > /var/log/suricata/rules-check.log 2>&1; then
    echo "Suricata rule/config test failed:" >&2
    cat /var/log/suricata/rules-check.log >&2
    exit 1
fi
touch /var/log/suricata/rules-ok

echo "capturing on per-VM tap $TAP (bridge $IFACE, consumer 43)"
suricata -i "$TAP" -S "$RULES" -v \
    --set flow-timeouts.tcp.closed=5 \
    --set flow-timeouts.tcp.established=30 \
    --set flow-timeouts.udp.established=30 &
SURICATA_PID=$!
wait "$SURICATA_PID"
