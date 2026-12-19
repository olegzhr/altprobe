FROM python:3.12-slim

# The OpenShell VM root filesystem is read-only outside /sandbox. Keep the
# pinned agent binaries in the image and write only to the managed workspace.
COPY claude /usr/local/bin/claude
COPY prempti.tar.gz /usr/local/share/openshell-claude/prempti.tar.gz
COPY run_workload.py /usr/local/bin/run_workload.py
COPY mock_anthropic.py /usr/local/bin/mock_anthropic.py

RUN chmod 0755 /usr/local/bin/claude /usr/local/bin/run_workload.py \
    && chmod 0644 /usr/local/share/openshell-claude/prempti.tar.gz \
    && mkdir -p /sandbox

ENV PYTHONUNBUFFERED=1
