#!/usr/bin/env bash
# Collect native supervisor OCSF-JSON lines into the shipper spool.
#
# The OpenShell supervisor writes full OCSF objects to stderr after
# `ocsf_json_enabled=true`; `openshell sandbox exec ... cat` cannot read the
# supervisor's JSONL file. Docker logs is the supported local path.
set -euo pipefail

if (( $# < 3 )) || [[ -z "$1" || -z "$2" ]]; then
    echo "Usage: $0 SINCE OUTPUT SANDBOX_ID [SANDBOX_ID ...]" >&2
    exit 2
fi
since=$1
out=$2
shift 2
mkdir -p -- "$(dirname -- "$out")"
spool=$(mktemp -- "${out}.tmp.XXXXXX")
trap 'rm -f -- "$spool"' EXIT

for sandbox_id in "$@"; do
    supervisor=$(docker ps -aq --no-trunc \
        --filter "label=openshell.ai/managed-by=openshell" \
        --filter "label=openshell.ai/isolation-role=supervisor" \
        --filter "label=openshell.ai/sandbox-id=$sandbox_id")
    if [[ -z "$supervisor" || "$supervisor" == *$'\n'* ]]; then
        echo "expected one Docker supervisor for sandbox $sandbox_id" >&2
        exit 1
    fi
    records_before=$(wc -l < "$spool")
    docker logs --since "$since" "$supervisor" 2>&1 |
        awk 'match($0, /OCSF-JSON /) { print substr($0, RSTART + RLENGTH) }' >> "$spool"
    if (( $(wc -l < "$spool") == records_before )); then
        echo "no OCSF records for sandbox $sandbox_id since $since" >&2
        exit 1
    fi
done

mv -f -- "$spool" "$out"
echo "collected $(wc -l < "$out") OCSF records from supervisor stderr into $out"
