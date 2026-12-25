#!/usr/bin/env sh
# © 2026 aiaiaiai · aiaiaiai.org
# SPDX-License-Identifier: Apache-2.0
#
# Usage: export.sh <age recipient>
#
# Seals the service's state for its next host and serves the ciphertext at
# /state.age: a tar with `runtime.env` (the three secrets and the provider
# credentials, as deploy/prepare-runtime-env.sh writes them) and `data/ais.db`.
# The volume is only read. Nothing secret is printed: the log shows counts, the
# public signing key and the hash of the ciphertext the import must be given.
set -eu
umask 077

recipient="${1:?age recipient is required}"
here="$(dirname "$0")"

fail() {
  echo "export: $1" >&2
  exit 1
}

url="${AIS_DATABASE_URL:-sqlite:///data/ais.db}"
database="${url#sqlite://}"
database="${database%%\?*}"
[ -s "$database" ] || fail "there is no database at $database"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -p "$work/state/data" "$work/public"

# A copy, with its write-ahead log folded in; the original stays untouched.
cp "$database" "$work/state/data/ais.db"
[ ! -e "$database-wal" ] || cp "$database-wal" "$work/state/data/ais.db-wal"
copy="$work/state/data/ais.db"
sqlite3 "$copy" 'PRAGMA wal_checkpoint(TRUNCATE);' >/dev/null
[ "$(sqlite3 "$copy" 'PRAGMA integrity_check;')" = ok ] || fail "the database copy is damaged"
identities="$(sqlite3 "$copy" 'SELECT count(*) FROM identities;')"
rm -f "$copy-wal" "$copy-shm"

for name in AIS_SIGNING_KEY AIS_SECRET AIS_PASSWORD_PEPPER \
  AIS_TELEGRAM_OAUTH_CLIENT_ID AIS_TELEGRAM_OAUTH_CLIENT_SECRET \
  AIS_DISCORD_OAUTH_CLIENT_ID AIS_DISCORD_OAUTH_CLIENT_SECRET \
  AIS_THREADS_APP_ID AIS_THREADS_APP_SECRET; do
  value="$(printenv "$name" || true)"
  [ -n "$value" ] || continue
  [ "$(printf '%s' "$value" | wc -l)" -eq 0 ] || fail "$name has more than one line"
  printf '%s=%s\n' "$name" "$value"
  echo "export: $name is set" >&2
done >"$work/state/runtime.env"

# The script every later deploy runs: what it refuses must not travel.
: >"$work/provider.env"
sh "$here/prepare-runtime-env.sh" "$work/state/runtime.env" "$work/provider.env"
if [ "$(sed -n 's/^AIS_CLIENTS=//p' "$work/state/runtime.env")" = "${AIS_CLIENTS:-}" ]; then
  echo "export: the client registry is the reviewed one"
else
  echo "export: WARNING: the client registry here differs from the reviewed one, which the next host uses"
fi

seed="$(sed -n 's/^AIS_SIGNING_KEY=//p' "$work/state/runtime.env" | tr '_-' '/+')"
public_key="$({
  printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'
  printf '%s=' "$seed" | openssl base64 -d -A
} | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
unset seed

# 65532 is the service's user (Dockerfile).
tar -C "$work/state" --numeric-owner --owner=65532 --group=65532 -cf - runtime.env data |
  age --encrypt --recipient "$recipient" --output "$work/public/state.age"
[ -s "$work/public/state.age" ] || fail "nothing was sealed"
rm -rf "$work/state"
printf 'ok\n' >"$work/public/healthz"
chmod 0755 "$work" "$work/public"
chmod 0644 "$work/public/state.age" "$work/public/healthz"

echo "export: identities $identities"
echo "export: signing key x $public_key"
echo "export: sha256 $(sha256sum "$work/public/state.age" | cut -d' ' -f1)"
env -i /usr/sbin/httpd -f -p 1927 -h "$work/public" &
wait "$!"
