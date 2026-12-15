ARG FIRECRACKER_VERSION=v1.18.0
ARG FIRECRACKER_SHA256=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
ARG KERNEL_VERSION=6.1.128
ARG KERNEL_SHA256=27a8310b9a727517e9eb02044524b6ceb77de5728e3491b6974d5c846227ecc8

FROM golang:1.24-alpine AS client
WORKDIR /src
COPY traffic/go.mod traffic/main.go ./
RUN mkdir -p /out && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/client .

FROM ubuntu:22.04 AS busybox
RUN apt-get update \
    && apt-get install -y --no-install-recommends busybox-static \
    && rm -rf /var/lib/apt/lists/*

FROM ubuntu:22.04
ARG FIRECRACKER_VERSION
ARG FIRECRACKER_SHA256
ARG KERNEL_VERSION
ARG KERNEL_SHA256

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl e2fsprogs iproute2 \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    curl -fsSL -o /tmp/firecracker.tgz \
        "https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/firecracker-${FIRECRACKER_VERSION}-x86_64.tgz"; \
    echo "${FIRECRACKER_SHA256}  /tmp/firecracker.tgz" | sha256sum -c -; \
    tar -xzf /tmp/firecracker.tgz -C /opt; \
    install -m 0755 "/opt/release-${FIRECRACKER_VERSION}-x86_64/firecracker-${FIRECRACKER_VERSION}-x86_64" /usr/local/bin/firecracker; \
    rm -rf /tmp/firecracker.tgz /opt/release-*; \
    mkdir -p /opt/firecracker; \
    curl -fsSL -o "/opt/firecracker/vmlinux-${KERNEL_VERSION}" \
        "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.12/x86_64/vmlinux-${KERNEL_VERSION}"; \
    echo "${KERNEL_SHA256}  /opt/firecracker/vmlinux-${KERNEL_VERSION}" | sha256sum -c -; \
    test -x /usr/local/bin/firecracker; \
    test -s "/opt/firecracker/vmlinux-${KERNEL_VERSION}"

RUN mkdir -p /opt/firecracker/rootfs/bin /opt/firecracker/rootfs/etc \
        /opt/firecracker/rootfs/proc /opt/firecracker/rootfs/sys \
        /opt/firecracker/rootfs/dev /opt/firecracker/rootfs/tmp
COPY --from=client /out/client /opt/firecracker/rootfs/client
COPY --from=busybox /bin/busybox /opt/firecracker/rootfs/bin/busybox
COPY rootfs/init.sh /opt/firecracker/rootfs/init
COPY entrypoint.sh /usr/local/bin/firecracker-entrypoint.sh
RUN set -eux; \
    chmod 0755 /opt/firecracker/rootfs/init /opt/firecracker/rootfs/client \
        /opt/firecracker/rootfs/bin/busybox /usr/local/bin/firecracker-entrypoint.sh; \
    truncate -s 96M /opt/firecracker/rootfs.ext4; \
    mkfs.ext4 -q -F -d /opt/firecracker/rootfs /opt/firecracker/rootfs.ext4

ENTRYPOINT ["/usr/local/bin/firecracker-entrypoint.sh"]
