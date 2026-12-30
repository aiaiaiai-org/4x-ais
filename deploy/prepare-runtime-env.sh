#!/usr/bin/env sh
# © 2026 aiaiaiai · aiaiaiai.org
# SPDX-License-Identifier: Apache-2.0
#
# Builds AIS's runtime environment on the host that runs it. Infra copies this
# one file next to the workload and runs it before the container starts, with
# the runtime env path to write and a provider env path it does not use.
#
# The three secrets are the service's own and live only in the runtime file on
# the host: no GitHub Environment, repository, image or log holds them. A new
# value would be catastrophic: a new AIS_SECRET changes every client's `sub`, a
# new AIS_PASSWORD_PEPPER makes every stored password unusable, and a new
# AIS_SIGNING_KEY invalidates every token in flight. So a deploy never mints
# them: without a runtime file it stops, because the live service's secrets
# come from its recovery copy or its export (docs/runtime.md, "Moving hosts").
# Only a brand new installation sets AIS_MINT_SECRETS=yes, and even then nothing
# is generated into a file that exists or beside a surviving data volume. If one
# of the three is missing, empty or malformed, the deploy stops as well.
#
# The sign-in provider credentials are optional and never generated. A pair
# found in the runtime file is kept; half a pair stops the deploy.
#
# The registered clients are public configuration and live here, so adding a
# product is a reviewed edit of this file.
#
# The runtime file is rewritten whole on every run, from the kept secrets,
# the kept provider credentials and the fixed settings below. Any other key someone adds to it by hand (an
# AIS_BIND, say) is dropped on the next deploy: a setting belongs in this file's
# source, where it is reviewed, not in the host's copy.
set -eu

runtime_env="${1:?runtime environment path is required}"
: "${2:?provider environment path is required}"

umask 077

runtime_dir="$(dirname "$runtime_env")"
mkdir -p "$runtime_dir"
chmod 0700 "$runtime_dir"

read_existing_value() {
  key="$1"
  [ -f "$runtime_env" ] || return 0
  awk -v wanted="$key" '
    index($0, wanted "=") == 1 {
      sub(/^[^=]*=/, "")
      print
      exit
    }
  ' "$runtime_env"
}

generate_hex() {
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

# A 32-byte Ed25519 seed as unpadded base64url: 43 characters.
generate_seed() {
  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

fail() {
  echo "$1" >&2
  exit 1
}

if [ -e "$runtime_env" ]; then
  signing_key="$(read_existing_value AIS_SIGNING_KEY)"
  secret="$(read_existing_value AIS_SECRET)"
  pepper="$(read_existing_value AIS_PASSWORD_PEPPER)"
  for name in AIS_SIGNING_KEY AIS_SECRET AIS_PASSWORD_PEPPER; do
    case "$name" in
      AIS_SIGNING_KEY) value="$signing_key" ;;
      AIS_SECRET) value="$secret" ;;
      *) value="$pepper" ;;
    esac
    [ -n "$value" ] || fail "$name is missing or empty in the existing runtime file; refusing to mint a new one"
  done
else
  [ "${AIS_MINT_SECRETS:-}" = yes ] || fail "there is no runtime file and a deploy never mints AIS secrets; restore it from its copy or import it (docs/runtime.md)"
  data_volume="${AIS_DATA_VOLUME:-4x-ais-data}"
  command -v docker >/dev/null 2>&1 || fail "docker is required to check that the data volume $data_volume does not exist yet"
  if volume="$(docker volume inspect "$data_volume" 2>&1)"; then
    fail "the data volume $data_volume exists but the secrets file does not; new secrets would change every sub and make every password unusable. Restore the file from its copy, or remove the volume only if it is known to hold no data"
  fi
  case "$volume" in
    *[Nn]o\ such\ volume*) ;;
    *) fail "cannot tell whether the data volume $data_volume exists; refusing to create secrets" ;;
  esac
  signing_key="$(generate_seed)"
  secret="$(generate_hex)"
  pepper="$(generate_hex)"
fi

case "$signing_key" in
  *[!A-Za-z0-9_-]*) fail "AIS_SIGNING_KEY is present but is not base64url; refusing to replace it" ;;
esac
[ "${#signing_key}" -eq 43 ] || fail "AIS_SIGNING_KEY is present but is not a 32-byte seed; refusing to replace it"
# 32 bytes fill 43 characters with two spare bits, which must be zero: only 16
# characters can end a canonical seed, and the service's strict decode refuses
# any other, so a deploy that accepted it would start a crash-looping container.
last_character="$(printf '%s' "$signing_key" | tail -c 1)"
case "$last_character" in
  [AEIMQUYcgkosw048]) ;;
  *) fail "AIS_SIGNING_KEY is not a canonical 32-byte seed; refusing to replace it" ;;
esac
for value in "$secret" "$pepper"; do
  [ "${#value}" -ge 32 ] || fail "AIS_SECRET and AIS_PASSWORD_PEPPER must be at least 32 bytes; refusing to replace them"
done
[ "$secret" != "$pepper" ] || fail "AIS_SECRET and AIS_PASSWORD_PEPPER must be different values"

# Both halves of a provider's credentials, or neither. Telegram has only a
# public client ID, so it is not a pair.
provider_names='AIS_DISCORD_OAUTH_CLIENT_ID AIS_DISCORD_OAUTH_CLIENT_SECRET
AIS_THREADS_APP_ID AIS_THREADS_APP_SECRET'
# shellcheck disable=SC2086 # the names are split on purpose
set -- $provider_names
while [ "$#" -gt 0 ]; do
  first="$(read_existing_value "$1")"
  second="$(read_existing_value "$2")"
  if { [ -n "$first" ] && [ -z "$second" ]; } || { [ -z "$first" ] && [ -n "$second" ]; }; then
    fail "$1 and $2 must be set together or not at all"
  fi
  shift 2
done

next_env="$(mktemp "$runtime_dir/.runtime.env.XXXXXX")"
trap 'rm -f "$next_env"' EXIT HUP INT TERM

{
  printf 'AIS_ISSUER=%s\n' 'https://auth.aiaiaiai.org'
  printf 'AIS_SIGNING_KEY=%s\n' "$signing_key"
  printf 'AIS_SECRET=%s\n' "$secret"
  printf 'AIS_PASSWORD_PEPPER=%s\n' "$pepper"
  # 0x1 is a public client: no secret, only PKCE and exact callbacks: the
  # browser sign-in and the Telegram login. telegram_binding_redirect_uri lets that
  # Telegram login, and nothing else, ask whether the linked account is the
  # one it names, without a product key. events_uri is where 0x1 hears of a
  # password change (docs/runtime.md, "Security events").
  # 0xda-market is the second public sign-in client: the browser callback of the
  # web host at market.nilx.one, the Telegram login of its bot at /bot?provider=telegram, and
  # its own entry page /market (once /0xda-market) that sends an address-bar
  # visit to the web host's start endpoint.
  printf 'AIS_CLIENTS=%s\n' '[{"client_id":"0x1","name":"0x1","skin":"cell","redirect_uris":["https://nilx.one/api/v1/auth/aiaiaiai/callback","https://nilx.one/api/v1/telegram/login/callback"],"pub_dress":true,"telegram_binding_redirect_uri":"https://nilx.one/api/v1/telegram/login/callback","events_uri":"https://nilx.one/api/v1/ais/events","telegram_bot":"nilxone_bot"},{"client_id":"0xda-market","name":"0xda-market","skin":"cell","redirect_uris":["https://market.nilx.one/auth/aiaiaiai/callback","https://market.nilx.one/bot?provider=telegram"],"pub_dress":true,"telegram_binding_redirect_uri":"https://market.nilx.one/bot?provider=telegram","entry":{"path":"market","aliases":["0xda-market"],"start_uri":"https://market.nilx.one/auth/aiaiaiai/start?return=%2F"},"telegram_bot":"zeroxda_market_bot"},{"client_id":"prism-hubot","name":"prism-hubot","skin":"slug","redirect_uris":[],"product":{"keys":[{"kid":"k1","x":"7TXKXQhY8WDfOdzusxK-5hQyd6w4QtxBCzyAACzubzY"}],"tokens":{"prism-ai":["tts.synthesize"]},"relay":false}},{"client_id":"prism-ai","name":"prism-ai","skin":"slug","redirect_uris":[],"product":{"keys":[{"kid":"k1","x":"FERNGoEMLfHHyCWpBgPX9vVWxQ9EBoYxqvQmiIyZ6OA"}],"tokens":{},"relay":false}}]'
  for name in AIS_TELEGRAM_OAUTH_CLIENT_ID $provider_names; do
    value="$(read_existing_value "$name")"
    [ -z "$value" ] || printf '%s=%s\n' "$name" "$value"
  done
} >"$next_env"
chmod 0600 "$next_env"
mv "$next_env" "$runtime_env"
trap - EXIT HUP INT TERM
