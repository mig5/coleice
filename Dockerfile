# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Images are pinned by digest so a rebuild uses reviewed inputs; the
# image-digests workflow (.forgejo/) proposes updates.
ARG BASE_IMAGE=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
FROM ${BASE_IMAGE} AS build

ARG DEBIAN_FRONTEND=noninteractive
ARG TZ=UTC
ARG BUILD_ID=

ENV TZ=${TZ} BUILD_ID=${BUILD_ID}

SHELL ["/bin/bash","-o","pipefail","-c"]

# --- Root-only bootstrap: build dependencies from the distribution itself ---
# nginx-dev pins the exact nginx this module is built for (its ABI), and the
# distribution's own cargo/rustc build the Rust core.
RUN apt-get update && apt-get install -y --no-install-recommends \
      adduser autopkgtest build-essential ca-certificates cargo curl debhelper devscripts \
      dpkg-dev fakeroot gettext-base libssl-dev lintian lsb-release \
      nginx nginx-dev openssl python3 rustc

# Create unprivileged builder and artifact dir
RUN useradd -m -u 10001 -s /usr/sbin/nologin builder \
 && install -d -o builder -g builder /work /work/src /dist

# --- Unprivileged build from here ---
USER builder
WORKDIR /work/src
COPY --chown=builder:builder . .

# Fetch crates while the network is available.
RUN ./scripts/vendor.sh

# --- No network from here for the actual build ---
RUN --network=none bash -lc '\
  set -euo pipefail && umask 022 && \
  ./scripts/render-debian-files.sh && \
  dpkg-buildpackage -us -uc -b -rfakeroot && \
  . /etc/os-release && lintian -i -E --pedantic --profile "${ID}" --fail-on error ../*.changes'

# Run autopkgtest as root (needs to install the package)
USER root
RUN --network=none bash -lc 'set -euo pipefail; \
      mapfile -t pkgs < <(ls -1 /work/*.deb | grep -v dbgsym); \
      autopkgtest /work/src/ "${pkgs[@]}" -- null'

# Back to unprivileged user
USER builder
RUN mkdir -p /dist && cp -a ../*.{deb,ddeb,buildinfo,changes} /dist/ 2>/dev/null || true

# --- Artifacts-only stage ---
FROM scratch AS artifact
COPY --from=build /dist/ /dist/
