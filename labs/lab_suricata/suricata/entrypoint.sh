#!/bin/sh
set -eu

IFACE=""
for _ in $(seq 1 60); do
    for dev in /sys/class/net/br-*; do
        [ -e "$dev" ] || continue
        name=$(basename "$dev")
        if ip -4 addr show dev "$name" 2>/dev/null | grep -q '172\.28\.0\.1/'; then
            IFACE="$name"
            break
        fi
    done
    [ -n "$IFACE" ] && break
    sleep 1
done

if [ -z "$IFACE" ]; then
    echo "lab bridge for 172.28.0.0/24 not found" >&2
    exit 1
fi

RULES=/etc/suricata/rules/altprobe.rules
if [ ! -f "$RULES" ]; then
    echo "custom Suricata rules are not mounted at $RULES" >&2
    exit 1
fi

# Fail fast on a bad rule or configuration instead of starting a sensor that
# silently loads zero signatures. The healthcheck waits for rules-ok.
rm -f /var/log/suricata/rules-ok
if ! suricata -T -S "$RULES" -c /etc/suricata/suricata.yaml \
        > /var/log/suricata/rules-check.log 2>&1; then
    echo "Suricata rule/config test failed:" >&2
    cat /var/log/suricata/rules-check.log >&2
    exit 1
fi
# A later healthcheck also waits for a real TLS event and an alert.
touch /var/log/suricata/rules-ok

echo "capturing on $IFACE with custom rules"
# Short flow timeouts keep the flow dashboards and the E2E test responsive;
# production sensors keep the Suricata defaults.
exec suricata -i "$IFACE" -S "$RULES" -v \
    --set flow-timeouts.tcp.closed=5 \
    --set flow-timeouts.tcp.established=30 \
    --set flow-timeouts.udp.established=30
