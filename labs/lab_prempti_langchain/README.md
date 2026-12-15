# Altprobe lab - LangChain and Prempti

A LangChain workflow reads a synthetic file, invokes an in-process fake chat
model, runs a review tool and exercises a tool error. The Prempti callback
sends metadata to the local broker. Falco emits real `coding_agent` alerts and
Altprobe indexes the OCSF records in OpenSearch. The workload container runs
with networking disabled and needs no model API key.

| Falco evidence | OCSF result |
| --- | --- |
| LangChain model completion or tool error | API Activity (`6003`), with the reported outcome |
| Declared tool file read attempt | File System Activity (`1001`), Read with unknown outcome |
| Test review rule | Detection Finding (`2004`) |

The lab verifies each class, index and outcome against the Falco fields from
the same LangChain session. The review rule is a test signal. The callback
observes the workflow and omits prompts, model output and tool arguments other
than the explicitly configured fixture path.

Run with Docker Compose v2 and Python 3.10+ from the workspace. The sibling
`prempti` checkout must contain `hooks/langchain`.

```bash
python3 -B altprobe/labs/lab_prempti_langchain/run.py
```

Pass `--prempti` for a different checkout path. The runner downloads the pinned
Prempti `0.3.0` archive from `olegzhr/prempti` and verifies its checksum. It
builds the shared Altprobe image from GitHub Release `v1.0.2` and checks the
package and running binary digests. If the published build still routes routine
LangChain events to `2004`, the lab reports `BLOCKED` and retains the real Falco
evidence. Each Compose project has its own OpenSearch volume, which the runner
preserves.

Run reports are stored in `altprobe/.local/prempti-langchain/runs/`.

## URL guardrails

The runner uses the pinned Prempti `0.3.0` release, including its plugin and
shipped default and seen rules:

```bash
python3 -B altprobe/labs/lab_prempti_langchain/run.py --url-guard
```

For local development, `--url-guard-plugin` overrides the released plugin and
rules with a locally built `libcoding_agent.so` and the checkout's rule files:

```bash
cd prempti
cargo build --locked -p coding-agents-plugin
cd ..
python3 -B altprobe/labs/lab_prempti_langchain/run.py \
  --url-guard-plugin prempti/target/debug/libcoding_agent.so
```

The test uses a loopback HTTP server inside the workload container. It checks
four URLs: an allowed loopback URL, a custom deny rule, the shipped cloud
metadata deny rule, and the shipped IOC-destination ask rule. The workload
checks that only the allowed URL reaches the tool and the server. It also
verifies that query values are omitted from Falco records and that the tested
plugin and rule files match the release archive or the local override recorded
in the run report.
