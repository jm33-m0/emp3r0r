# Builder image for emp3r0r.
#
# Based on manylinux2014 (CentOS 7 / glibc 2.17) so the bundled cross
# toolchains produce binaries that still run on old Linux targets.
FROM quay.io/pypa/manylinux2014_x86_64

# Pinned tool versions with their SHA-256 digests. Every remote artifact is
# verified before extraction so a compromised mirror/CDN cannot inject code
# into the builder image. Pins last verified 2026-12-25; update this date
# whenever a version or digest changes.
ARG ZIG_VERSION=0.16.0
ARG ZIG_SHA256=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
ARG GO_VERSION=1.26.11
ARG GO_SHA256=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec
ARG GARBLE_VERSION=v0.17.0
ARG DONUT_VERSION=1.1
ARG DONUT_SHA256=033132caee328c6d53cf6074719bfa326d88044484cc8bcbce0eaeeb73dd6494
ARG CRYSTALPALACE_VERSION=20261210
ARG CRYSTALPALACE_SHA256=7453530b7594156f6e7331634f3aa90d19988e5024057040f2879163891c7786
ARG PROXY_NS_VERSION=v2.4.5
ARG PROXY_NS_SHA256=511b6a5bb97cf3ae06a3b30d69c3b00ac09c5a3e287c4efdd1a4a4f3042f14cd

# Build-time/runtime dependencies, installed in a single layer with the yum
# metadata/cache removed in the same layer. `tsflags=nodocs` keeps unnecessary
# documentation out of the image.
#
# NOTE: `yum update` is intentionally omitted. It upgrades the whole base OS,
# is slow/non-reproducible, and does not change the self-contained toolchains
# installed below.
RUN yum install -y epel-release \
  && yum install -y --setopt=tsflags=nodocs \
    aria2 \
    bzip2 \
    ca-certificates \
    clang \
    curl \
    git \
    jq \
    libcap \
    make \
    nasm \
    sudo \
    tmux \
    wget \
    xz \
    zstd \
  && yum clean all \
  && ln -sf /usr/local/bin/python3.12 /usr/local/bin/python3

# Fetch a remote artifact into /tmp with aria2. Every download in this file
# goes through this helper: single-stream transfers from these hosts are slow
# and frequently stall, and parallel connections are what make the build
# reliable. The caller verifies the SHA-256 digest before extracting.
RUN printf '%s\n' \
      '#!/bin/sh' \
      'set -eu' \
      '[ "$#" -eq 2 ] || { echo "usage: fetch-artifact <url> <file>" >&2; exit 2; }' \
      'exec aria2c -x 16 -s 16 -k 1M --max-tries=3 --retry-wait=3 \' \
      '  --file-allocation=none --allow-overwrite=true --auto-file-renaming=false \' \
      '  --console-log-level=warn --summary-interval=0 \' \
      '  --dir=/tmp --out="$2" "$1"' \
      > /usr/local/bin/fetch-artifact \
  && chmod 0755 /usr/local/bin/fetch-artifact

# Zig toolchain (static build, so it runs on the glibc 2.17 base image). The
# digest is verified before anything is extracted.
RUN fetch-artifact \
      "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" \
      zig.tar.xz \
  && echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum -c - \
  && mkdir -p /opt/zig \
  && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 --no-same-owner \
  && rm -f /tmp/zig.tar.xz \
  && ln -sf /opt/zig/zig /usr/local/bin/zig

# Go toolchain, verified against GO_SHA256. Garble is installed in the same
# layer so the module/build caches fetched for it are not left behind.
#
# `go install pkg@version` verifies the module against the Go checksum
# database (sum.golang.org) before building, so garble is integrity-checked
# as well.
ENV PATH="/usr/local/go/bin:${PATH}"
RUN fetch-artifact "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" go.tar.gz \
  && echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c - \
  && tar -C /usr/local -xzf /tmp/go.tar.gz \
  && rm -f /tmp/go.tar.gz \
  && GOBIN=/usr/local/bin go install "mvdan.cc/garble@${GARBLE_VERSION}" \
  && rm -rf /root/go /root/.cache/go-build

# mingw-w64 shims backed by `zig cc`, so code that expects the mingw
# toolchain (including CGO cross builds) transparently uses Zig.
RUN set -eux; \
    for pair in \
      "x86_64-w64-mingw32:x86_64-windows-gnu" \
      "i686-w64-mingw32:x86-windows-gnu"; do \
      prefix="${pair%%:*}"; \
      target="${pair##*:}"; \
      printf '#!/bin/sh\nexec zig cc -target %s "$@"\n' "$target" > "/usr/local/bin/${prefix}-gcc"; \
      printf '#!/bin/sh\nexit 0\n' > "/usr/local/bin/${prefix}-strip"; \
      chmod +x "/usr/local/bin/${prefix}-gcc" "/usr/local/bin/${prefix}-strip"; \
    done; \
    printf '#!/bin/sh\nexec zig cc -target x86_64-windows-gnu "$@"\n' > /usr/local/bin/x86_64-w64-mingw32-clang; \
    chmod +x /usr/local/bin/x86_64-w64-mingw32-clang

# Windows payload tooling, cached in the image so build.py copies it instead of
# downloading on every build/install run. Crystal Palace is pinned to a dated
# archive version and digest (verified 2026-12-25) so upstream moving
# cpdist-latest.tgz does not break builds. Digests are verified before anything
# is extracted.
RUN fetch-artifact \
      "https://github.com/TheWover/donut/releases/download/v${DONUT_VERSION}/donut_v${DONUT_VERSION}.tar.gz" \
      donut.tar.gz \
  && echo "${DONUT_SHA256}  /tmp/donut.tar.gz" | sha256sum -c - \
  && mkdir -p /opt/donut \
  && tar -xzf /tmp/donut.tar.gz -C /opt/donut --strip-components=1 --no-same-owner \
  && rm -f /tmp/donut.tar.gz \
  && ln -sf /opt/donut/donut /usr/local/bin/donut \
  && fetch-artifact "https://tradecraftgarden.org/download/cpdist${CRYSTALPALACE_VERSION}.tgz" cpdist.tgz \
  && echo "${CRYSTALPALACE_SHA256}  /tmp/cpdist.tgz" | sha256sum -c - \
  && mkdir -p /opt/crystalpalace \
  && tar -xzf /tmp/cpdist.tgz -C /opt/crystalpalace --strip-components=1 --no-same-owner \
  && rm -f /tmp/cpdist.tgz

# proxy-ns: a lightweight, per-command SOCKS5 transparent proxy that runs the
# target program in its own network namespace (user namespaces + an in-namespace
# TUN + fake DNS). Built from a pinned source tarball because upstream ships no
# release binaries; vendored deps keep the build offline. The operator kit
# carries the resulting static binary and its default config (proxy-ns refuses
# to start without one; operators override socks5_address per invocation).
RUN fetch-artifact \
      "https://github.com/OkamiW/proxy-ns/archive/refs/tags/${PROXY_NS_VERSION}.tar.gz" \
      proxy-ns.tar.gz \
  && echo "${PROXY_NS_SHA256}  /tmp/proxy-ns.tar.gz" | sha256sum -c - \
  && mkdir -p /opt/proxy-ns-src /opt/proxy-ns \
  && tar -xzf /tmp/proxy-ns.tar.gz -C /opt/proxy-ns-src --strip-components=1 --no-same-owner \
  && cp /opt/proxy-ns-src/config.json /opt/proxy-ns/config.json \
  && cd /opt/proxy-ns-src \
  && GOTOOLCHAIN=local CGO_ENABLED=0 go build -mod=vendor -buildvcs=false -trimpath \
       -ldflags="-buildid= -buildmode=pie" \
       -o /opt/proxy-ns/proxy-ns . \
  && cd / \
  && rm -rf /opt/proxy-ns-src /tmp/proxy-ns.tar.gz /root/.cache/go-build

# Set default working directory inside the container.
WORKDIR /src
