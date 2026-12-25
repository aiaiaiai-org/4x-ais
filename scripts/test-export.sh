#!/usr/bin/env bash
# © 2026 aiaiaiai · aiaiaiai.org
# SPDX-License-Identifier: Apache-2.0
# Moves throwaway state through deploy/export: the exporter image seals it, the
# archive opens only with the recipient's key, and the service started from it
# keeps its signing key. Needs the release build (scripts/smoke.sh), Docker and age.
set -euo pipefail

cd "$(dirname "$0")/.."
work="$(mktemp -d)"
image=ais-export-test
container=""
server_pid=""
cleanup() {
  [[ -z "$server_pid" ]] || kill "$server_pid" 2>/dev/null || true
  [[ -z "$container" ]] || docker rm --force "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

wait_for() {
  for _ in $(seq 1 30); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "$1 never answered" >&2
  return 1
}
# Runs the service with the environment file $1 and the database $2, then stops it.
serve_jwks() {
  (
    set -a
    # Values are JSON and base64, so the file is read, not sourced.
    while IFS= read -r line; do export "${line?}"; done <"$1"
    AIS_DATABASE_URL="sqlite://$2" AIS_BIND=127.0.0.1:1928 exec ./target/release/ais >&2
  ) &
  server_pid=$!
  wait_for http://127.0.0.1:1928/healthz
  curl -fsS http://127.0.0.1:1928/.well-known/jwks.json
  kill "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
}

ssh-keygen -q -t ed25519 -N '' -f "$work/key"
mkdir -p "$work/bin" "$work/old"
printf '#!/bin/sh\necho "no such volume" >&2\nexit 1\n' >"$work/bin/docker"
chmod +x "$work/bin/docker"
: >"$work/provider"
PATH="$work/bin:$PATH" AIS_MINT_SECRETS=yes sh deploy/prepare-runtime-env.sh "$work/old/runtime.env" "$work/provider"
printf 'AIS_DISCORD_OAUTH_CLIENT_ID=123456789012345678\nAIS_DISCORD_OAUTH_CLIENT_SECRET=discord-test-secret\n' >>"$work/old/runtime.env"
mkdir "$work/volume"
serve_jwks "$work/old/runtime.env" "$work/volume/ais.db" >"$work/old.jwks"
before="$(sha256sum "$work"/volume/*)"

docker build --quiet --file deploy/export/Dockerfile --tag "$image" . >/dev/null
container="$(docker run --detach --publish 127.0.0.1:1929:1927 --env-file "$work/old/runtime.env" \
  --volume "$work/volume:/data" "$image" sh /opt/export/export.sh "$(cut -d' ' -f1,2 "$work/key.pub")")"
wait_for http://127.0.0.1:1929/healthz || { docker logs "$container" >&2; exit 1; }
curl -fsS -o "$work/state.age" http://127.0.0.1:1929/state.age
docker logs "$container" >"$work/log" 2>&1
test "$(sha256sum "$work"/volume/*)" = "$before"

grep -qx "export: sha256 $(sha256sum "$work/state.age" | cut -d' ' -f1)" "$work/log"
grep -qx 'export: the client registry is the reviewed one' "$work/log"
grep -qx 'export: identities 0' "$work/log"
for name in AIS_SIGNING_KEY AIS_SECRET AIS_PASSWORD_PEPPER AIS_DISCORD_OAUTH_CLIENT_SECRET; do
  value="$(sed -n "s/^$name=//p" "$work/old/runtime.env")"
  test -n "$value"
  if grep -qF -- "$value" "$work/log"; then
    echo "$name was printed" >&2
    exit 1
  fi
done

mkdir "$work/new"
age --decrypt --identity "$work/key" "$work/state.age" | tar -C "$work/new" -xf -
test "$(cd "$work/new" && find . -type f | sort | tr '\n' ' ')" = './data/ais.db ./runtime.env '
cmp "$work/old/runtime.env" "$work/new/runtime.env"
serve_jwks "$work/new/runtime.env" "$work/new/data/ais.db" >"$work/new.jwks"
cmp "$work/old.jwks" "$work/new.jwks"
grep -qF "\"x\":\"$(sed -n 's/^export: signing key x //p' "$work/log")\"" "$work/new.jwks"
echo "export: ok"
