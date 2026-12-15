#!/bin/sh
set -eu

TAP="${FC_TAP:-fc-tap0}"
RUN_ID="${LAB_RUN_ID:-manual}"
KERNEL="/opt/firecracker/vmlinux-6.1.128"
ROOTFS_TEMPLATE="/opt/firecracker/rootfs.ext4"
RUNDIR="/run/firecracker"

if [ "$(uname -m)" != "x86_64" ]; then
    echo "this Firecracker lab requires an x86_64 host" >&2
    exit 1
fi
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "/dev/kvm is required for the Firecracker lab" >&2
    exit 1
fi
for _ in $(seq 1 60); do
    [ -e "/sys/class/net/$TAP" ] && break
    sleep 1
done
if [ ! -e "/sys/class/net/$TAP" ]; then
    echo "per-VM tap $TAP was not created by the Suricata service" >&2
    exit 1
fi

mkdir -p "$RUNDIR"
cp "$ROOTFS_TEMPLATE" "$RUNDIR/rootfs.ext4"
cat > "$RUNDIR/vm_config.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$KERNEL",
    "boot_args": "console=ttyS0 reboot=k panic=1 root=/dev/vda rw init=/init lab_run_id=$RUN_ID"
  },
  "drives": [
    {
      "drive_id": "rootfs",
      "path_on_host": "$RUNDIR/rootfs.ext4",
      "is_root_device": true,
      "is_read_only": false,
      "cache_type": "Unsafe"
    }
  ],
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 128,
    "smt": false
  },
  "network-interfaces": [
    {
      "iface_id": "eth0",
      "guest_mac": "06:00:AC:10:00:02",
      "host_dev_name": "$TAP"
    }
  ]
}
EOF

echo "booting Firecracker microVM run_id=$RUN_ID tap=$TAP"
exec /usr/local/bin/firecracker --config-file "$RUNDIR/vm_config.json" --no-api
