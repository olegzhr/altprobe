# Agent Router lab data plane.
#
# Pin the image digest so a moving `latest` tag cannot change the build.
# To refresh it, run docker buildx imagetools inspect envoyproxy/ai-gateway-cli:latest.
FROM envoyproxy/ai-gateway-cli@sha256:f2380af10e7beeca263fb01b2315cd6b5d4cd86169dee7150a221da3119b3110 AS aigw

# Agent Router is the Envoy AI Gateway data plane, so the lab runs the Envoy
# binary that ships inside the official Envoy AI Gateway CLI image. The
# Kubernetes control plane (Agent Router CRDs, `aigw run` generated config) is
# covered by test-labs/lab_agent_router; here the same data plane is driven by a
# static envoy.yaml because the CLI does not expose the file access-log config
# Altprobe's proxy file source needs.
FROM envoyproxy/ai-gateway-cli@sha256:f2380af10e7beeca263fb01b2315cd6b5d4cd86169dee7150a221da3119b3110

USER root

# Envoy 1.x data plane bundled by the AI Gateway project (version glob so a
# tag bump does not require editing a hardcoded path).
COPY --from=aigw /home/nonroot/.local/share/aigw/envoy-versions/*/bin/envoy /usr/local/bin/envoy
COPY --chown=nonroot:nonroot envoy.yaml /etc/envoy/envoy.yaml
# The AI Gateway image is distroless (no /bin/sh), so create the log file by
# copying an empty file instead of running mkdir/touch in a shell.
COPY --chown=nonroot:nonroot logs/access.log /var/log/envoy/access.log

USER nonroot

# The aigw base image ships a healthcheck for the aigw admin server on 1064,
# which is not running here (we run Envoy directly on 9901).
HEALTHCHECK NONE

ENTRYPOINT ["/usr/local/bin/envoy"]
CMD ["-c", "/etc/envoy/envoy.yaml"]
