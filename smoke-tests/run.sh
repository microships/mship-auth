#!/usr/bin/env bash
set -euo pipefail

case ${1:-all} in
  all|local|google|profile-cas) flow=${1:-all} ;;
  -h|--help) printf 'Usage: smoke-tests/run.sh [all|local|google|profile-cas]\n'; exit 0 ;;
  *) printf 'Usage: smoke-tests/run.sh [all|local|google|profile-cas]\n' >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  printf 'Usage: smoke-tests/run.sh [all|local|google|profile-cas]\n' >&2
  exit 2
fi

suite=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$suite/.." && pwd)
io="$root/io/request.sh"
source "$suite/lib.sh"
source "$suite/flows/google.sh"
source "$suite/flows/profile-cas.sh"

for dependency in go openssl curl jq python3; do
  command -v "$dependency" >/dev/null || fail "missing dependency: $dependency"
done

work=$(mktemp -d)
body="$work/response.body"
headers="$work/response.headers"
primary_pid=
reader_pid=
cleanup() {
  if [[ -n $reader_pid ]]; then
    kill "$reader_pid" 2>/dev/null || true
    wait "$reader_pid" 2>/dev/null || true
  fi
  if [[ -n $primary_pid ]]; then
    kill "$primary_pid" 2>/dev/null || true
    wait "$primary_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'Building mship-auth for local smoke tests\n'
(cd "$root" && go build -buildvcs=false -o "$work/mship-auth" ./cmd/mship-auth)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/signing.pem" 2>/dev/null

ports=$(python3 - <<'PY'
import socket

with socket.socket() as primary, socket.socket() as reader:
    primary.bind(("127.0.0.1", 0))
    reader.bind(("127.0.0.1", 0))
    print(primary.getsockname()[1], reader.getsockname()[1])
PY
)
read -r primary_port reader_port <<< "$ports"
primary="http://127.0.0.1:$primary_port"
reader="http://127.0.0.1:$reader_port"

# Only public inputs and disposable keys enter the smoke workspace.
mkdir -p "$work/.mship/configs/plugs"
cp "$root/.mship/mship.toml" "$work/.mship/"
cp -R "$root/.mship/configs/ports" "$work/.mship/configs/"
cp "$root/.mship/configs/adapters.toml" "$work/.mship/configs/"
sed "s|http://127.0.0.1:8082|$primary|g" "$root/.mship/configs/plugs/local.toml" > "$work/.mship/configs/plugs/local.toml"
if command -v mua >/dev/null 2>&1; then
  mua -C "$work" -e local vet
fi
mkdir -m 700 "$work/.mship/secrets"
printf 'AUTH_SIGNING_KEY_FILE=%s\n' "$work/signing.pem" > "$work/.mship/secrets/local.env"

if [[ $flow == local || $flow == all ]]; then
  (cd "$work" && exec env -i MSA_ROOT="$work" MSA_ENV=local AUTH_MODE=primary AUTH_DEV_MODE=true \
    AUTH_ADDR="127.0.0.1:$primary_port" AUTH_PUBLIC_URL="$primary" \
    "$work/mship-auth" >"$work/mock.log" 2>&1) &
  primary_pid=$!
  wait_ready "$primary" jwks 200 "$primary_pid"
  if command -v mua >/dev/null 2>&1; then
    mua -C "$work" -e local call development > "$work/page.html"
  else
    curl --noproxy '*' -fsS --max-time 5 "$primary/" > "$work/page.html"
  fi
  grep -q "mship-auth" "$work/page.html" || fail "local development page not found"
  printf 'PASS local development page\n'
  python3 "$suite/flows/mock.py" "$primary"
  kill "$primary_pid"
  wait "$primary_pid"
  primary_pid=
fi

(cd "$work" && exec env -i MSA_ROOT="$work" MSA_ENV=local AUTH_MODE=primary AUTH_DEV_MODE=true AUTH_GOOGLE_MOCK=false AUTH_ADDR="127.0.0.1:$primary_port" \
  GOOGLE_CLIENT_ID=smoke-client GOOGLE_CLIENT_SECRET=smoke-secret \
  FACEBOOK_APP_ID=disabled APPLE_CLIENT_ID=disabled \
  AUTH_PUBLIC_URL="$primary" AUTH_TOKEN_AUDIENCE=mship-auth-smoke \
  AUTH_DB_PATH="$work/primary.db" AUTH_PROFILE_DB_PATH="$work/profiles.db" \
  "$work/mship-auth" >"$work/primary.log" 2>&1) &
primary_pid=$!
wait_ready "$primary" jwks 200 "$primary_pid"

if [[ $flow == local || $flow == all ]]; then
  python3 "$suite/flows/local.py" "$primary" "$work"
  python3 "$suite/flows/stage_mail.py" "$work"
fi
if [[ $flow == google || $flow == all ]]; then
  python3 "$suite/flows/google_client.py"
  flow_google
fi

if [[ $flow == all || $flow == profile-cas ]]; then
  env -i MSA_ROOT="$work" MSA_ENV=local AUTH_MODE=reader AUTH_DEV_MODE=true AUTH_ADDR="127.0.0.1:$reader_port" \
    AUTH_PUBLIC_URL="$primary" AUTH_TOKEN_AUDIENCE=mship-auth-smoke AUTH_PROFILE_DB_PATH="$work/profiles.db" \
    "$work/mship-auth" >"$work/reader.log" 2>&1 &
  reader_pid=$!
  wait_ready "$reader" profile-read 401 "$reader_pid"
  fixture=$(cd "$root" && go run ./smoke-tests/testdata/profile.go "$work" "$primary")
  read -r user_id access_token <<< "$fixture"
  flow_profile_cas
fi
