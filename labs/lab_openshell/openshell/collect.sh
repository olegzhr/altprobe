#!/usr/bin/env bash
# Collect native supervisor OCSF-JSON lines from the VM driver's host state.
#
# The VM driver runs the supervisor on the host and captures its stderr in
# <state_dir>/sandboxes/<sandbox-id>/supervisor.err.log. The supervisor writes
# compact OCSF JSON to stderr after `ocsf_json_enabled=true`.
set -euo pipefail

if (( $# < 3 )); then
    echo "Usage: $0 SINCE OUTPUT SANDBOX_ID [SANDBOX_ID ...]" >&2
    exit 2
fi
since=$1
out=$2
shift 2
if [[ -z "$since" || -z "$out" ]]; then
    echo "SINCE and OUTPUT must not be empty" >&2
    exit 2
fi
state_dir="${OPENSHELL_VM_STATE_DIR:-$HOME/.local/state/alertflex-openshell-lab/vm}"
mkdir -p -- "$(dirname -- "$out")"
spool=$(mktemp -- "${out}.tmp.XXXXXX")
trap 'rm -f -- "$spool"' EXIT

for sandbox_id in "$@"; do
    log="$state_dir/sandboxes/$sandbox_id/supervisor.err.log"
    if [[ ! -f "$log" ]]; then
        echo "missing supervisor log $log" >&2
        exit 1
    fi
    records_before=$(wc -l < "$spool")
    python3 - "$log" "$since" >> "$spool" <<'PY'
import json
import sys

path, since = sys.argv[1], int(sys.argv[2]) * 1000
marker = "OCSF-JSON "
with open(path, encoding="utf-8", errors="replace") as handle:
    for line in handle:
        pos = line.find(marker)
        if pos < 0:
            continue
        try:
            record = json.loads(line[pos + len(marker):])
        except json.JSONDecodeError:
            continue
        if int(record.get("time") or 0) < since:
            continue
        print(json.dumps(record, separators=(",", ":")))
PY
    if (( $(wc -l < "$spool") == records_before )); then
        echo "no OCSF records for sandbox $sandbox_id since $since in $log" >&2
        exit 1
    fi
done

mv -f -- "$spool" "$out"
echo "collected $(wc -l < "$out") OCSF records from supervisor stderr into $out"
