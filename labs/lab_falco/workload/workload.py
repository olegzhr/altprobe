#!/usr/bin/env python3
"""Exercise two file-open trace points inside a gVisor sandbox."""
import os
from pathlib import Path


def main():
    run_id = os.environ["LAB_RUN_ID"]
    evidence = Path(f"/tmp/falco-gvisor-workload-{run_id}.txt")
    fixture = Path(f"/fixtures/falco-gvisor-sensitive-{run_id}.txt")
    evidence.write_text(f"Falco lab evidence {run_id}\n", encoding="utf-8")
    if fixture.read_text(encoding="utf-8") != f"Synthetic Falco fixture {run_id}\n":
        raise RuntimeError("The synthetic fixture did not match this run")
    print(f"wrote {evidence} and read {fixture}", flush=True)


if __name__ == "__main__":
    main()
