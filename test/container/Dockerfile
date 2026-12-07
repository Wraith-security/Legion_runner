# A container to run the Legion action in, the way a self-hosted runner in an
# ECS task (or any container) runs it. Multi-arch: both base images cover
# linux/amd64 and linux/arm64, so the same file builds on x86_64 and Graviton.
#
#   docker build -t legion-test test/container
#   docker run --rm --privileged -v "$PWD:/src:ro" legion-test
#
# --privileged is what the action needs inside a container: block mode edits
# the firewall (NET_ADMIN), and the smoke test builds private namespaces
# (SYS_ADMIN). Without it the action fails closed in block mode.

# The Node runtime the action declares (node24), from the official image.
FROM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS node

# Ubuntu 24.04, as on GitHub's hosted runners and the common EC2 Graviton AMIs.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
COPY --from=node /usr/local/bin/node /usr/local/bin/node

# What the action and scripts/action-smoke.sh call: iptables (nft backend),
# ip/ss, python3 for the fake DNS upstream, sudo for the job user, pkill/pgrep,
# useradd/su, unshare.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iptables iproute2 python3 sudo procps passwd util-linux ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The repository is mounted read-only at /src; the smoke test copies the
# action out before running it as an unprivileged user.
WORKDIR /src
CMD ["bash", "/src/scripts/action-smoke.sh"]
