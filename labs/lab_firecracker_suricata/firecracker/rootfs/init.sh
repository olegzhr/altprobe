#!/bin/busybox sh
set -eu

/bin/busybox mkdir -p /proc /sys /dev /tmp /etc
/bin/busybox mount -t devtmpfs devtmpfs /dev || true
/bin/busybox mount -t proc proc /proc || true
/bin/busybox mount -t sysfs sysfs /sys || true
/bin/busybox --install -s /bin

echo "firecracker-guest boot"
/bin/busybox ip link set lo up
/bin/busybox ip link set eth0 up
/bin/busybox ip addr add 172.29.0.50/24 dev eth0
/bin/busybox ip route add default via 172.29.0.1
/bin/busybox ip addr show

printf 'nameserver 172.29.0.20\noptions single-request-reopen\n' > /etc/resolv.conf
printf 'hosts: files dns\n' > /etc/nsswitch.conf

RUN_ID=manual
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        lab_run_id=*) RUN_ID="${arg#lab_run_id=}" ;;
    esac
done
echo "guest run_id=$RUN_ID"

/client "$RUN_ID"
echo "firecracker-guest reboot"
reboot -f
