#!/usr/bin/env bash
# Run as root inside a Linux host or Ubuntu WSL with systemd.
set -euo pipefail

run_dir=/run/alertflex-falco-lab
data_dir=/var/lib/alertflex-falco-lab
unit=alertflex-falco-lab-docker
falco=${FALCO_BINARY:-/usr/local/bin/falco-0.43.0}
runsc=${RUNSC_BINARY:-/usr/local/bin/runsc}

if (( EUID != 0 )); then
    echo "Run this script as root on the Linux host." >&2
    exit 1
fi
if [[ ${1:-} == --stop ]]; then
    systemctl stop "$unit"
    exit
fi
if (( $# != 0 )); then
    echo "Usage: $0 [--stop]" >&2
    exit 2
fi
if systemctl is-active --quiet "$unit"; then
    env -u DOCKER_CONTEXT docker -H "unix://$run_dir/docker.sock" info --format '{{.Name}} {{.ServerVersion}} {{.DockerRootDir}}'
    exit
fi
falco=$(realpath -- "$falco")
runsc=$(realpath -- "$runsc")
test -x "$falco" && test -x "$runsc"
install -d -m 0755 "$run_dir" "$data_dir"
"$falco" --gvisor-generate-config="$run_dir/gvisor.sock" |
python3 -c '
import json, sys
config = json.load(sys.stdin)
session = config["trace_session"]
prefixes = ("syscall/open/", "syscall/openat/", "syscall/creat/")
session["points"] = [
    point for point in session["points"]
    if point["name"] == "container/start" or point["name"].startswith(prefixes)
]
session["sinks"][0]["ignore_setup_error"] = False
json.dump(config, sys.stdout, indent=2)
' > "$run_dir/pod-init.json"
python3 - "$run_dir" "$data_dir" "$runsc" <<'PY'
import json
from pathlib import Path
import sys

run_dir, data_dir = map(Path, sys.argv[1:3])
config = {
    "hosts": ["unix://" + str(run_dir / "docker.sock")],
    "group": "docker",
    "data-root": str(data_dir / "docker"),
    "exec-root": str(run_dir / "docker"),
    "pidfile": str(run_dir / "dockerd.pid"),
    "containerd-namespace": "alertflex-falco-lab",
    "containerd-plugins-namespace": "alertflex-falco-lab-plugins",
    "bridge": "none",
    "iptables": False,
    "ip6tables": False,
    "ip-masq": False,
    "ip-forward": False,
    "runtimes": {
        "runsc-falco": {
            "path": sys.argv[3],
            "runtimeArgs": ["--pod-init-config=" + str(run_dir / "pod-init.json")],
        }
    },
}
(run_dir / "dockerd.json").write_text(json.dumps(config, indent=2) + "\n")
PY
systemd-run --quiet --unit="$unit" "$(command -v dockerd)" --config-file="$run_dir/dockerd.json"
for _ in {1..40}; do
    if env -u DOCKER_CONTEXT docker -H "unix://$run_dir/docker.sock" info \
       --format '{{.Name}} {{.ServerVersion}} {{.DockerRootDir}}' 2>/dev/null; then
        exit 0
    fi
    sleep .5
done
journalctl -u "$unit" -n 25 --no-pager
exit 1
