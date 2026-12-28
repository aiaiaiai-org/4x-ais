# © 2026 aiaiaiai · aiaiaiai.org
# SPDX-License-Identifier: Apache-2.0
#
# Runs once in place of the service, on the host that holds its volume and
# variables, and serves nothing but their sealed copy (docs/runtime.md,
# "Moving hosts"). Build it from the repository root.
FROM alpine:3.22
RUN apk add --no-cache age busybox-extras openssl sqlite tar
COPY deploy/prepare-runtime-env.sh deploy/export/export.sh /opt/export/
EXPOSE 1927
# The public half of edge-dev-1's key, as its infra server contract publishes
# it. It is fixed here, in reviewed code, so no variable can redirect the copy.
CMD ["sh", "/opt/export/export.sh", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDfJeAVyF49oZY1XReEaT/LHF5pZgpV2iNewJTwh2UbL"]
