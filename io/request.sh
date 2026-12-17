#!/usr/bin/env bash
set -eo pipefail

usage() {
  cat <<'USAGE'
Usage: io/request.sh <request> [params...] [-- curl-options...]

  provider-start     <google|facebook|apple> [continue|register|authenticate]
  provider-link      <google|facebook|apple>
  provider-callback  <google|facebook|apple> <state> <code>
  jwks
  token-verify
  profile-read
  profile-update     <display-name> [etag]

AUTH_BASE_URL defaults to http://127.0.0.1:8082.
AUTH_ACCESS_TOKEN supplies the bearer token for protected requests.
USAGE
}

fail_usage() {
  printf '%s\n' "$1" >&2
  usage >&2
  exit 2
}

need_params() {
  if (( ${#params[@]} < $1 || ${#params[@]} > ${2:-$1} )); then
    fail_usage "Invalid parameter count for $operation."
  fi
}

send_json() {
  body=$(jq -nc "$@")
  args+=(--header 'Content-Type: application/json' --data-binary "$body")
}

case ${1:-} in
  -h|--help|help) usage; exit 0 ;;
  '') fail_usage 'Missing request name.' ;;
esac

operation=$1
shift
params=()
while (( $# )) && [[ $1 != -- ]]; do
  params+=("$1")
  shift
done
if (( $# )); then shift; fi

base=${AUTH_BASE_URL:-http://127.0.0.1:8082}
method=GET
args=()

case $operation in
  provider-link|token-verify|profile-read|profile-update)
    if [[ -n ${AUTH_ACCESS_TOKEN:-} ]]; then
      args+=(--header "Authorization: Bearer $AUTH_ACCESS_TOKEN")
    fi
    ;;
esac

case $operation in
  provider-start|provider-link|provider-callback)
    if [[ $operation == provider-start ]]; then
      need_params 1 2
    elif [[ $operation == provider-link ]]; then
      need_params 1
    else
      need_params 3
    fi
    provider=${params[0]}
    case $provider in
      google|facebook|apple) ;;
      *) fail_usage "Unknown provider: $provider" ;;
    esac
    if [[ $operation == provider-start ]]; then
      case ${params[1]:-continue} in
        continue) path="/v1/iam/$provider/start" ;;
        register|authenticate) path="/v1/iam/$provider/${params[1]}/start" ;;
        *) fail_usage 'Provider operation must be continue, register or authenticate.' ;;
      esac
    elif [[ $operation == provider-link ]]; then
      method=POST
      path="/v1/iam/$provider/link"
    else
      path="/v1/iam/$provider/callback"
      if [[ $provider == apple ]]; then
        method=POST
      else
        args+=(--get)
      fi
      args+=(--data-urlencode "state=${params[1]}" --data-urlencode "code=${params[2]}")
    fi
    ;;
  jwks)
    need_params 0
    path=/.well-known/jwks.json
    ;;
  token-verify|profile-read|profile-update)
    if [[ $operation == token-verify ]]; then
      need_params 0
      path=/v1/token/verify
    else
      path=/v1/users/me
      if [[ $operation == profile-read ]]; then
        need_params 0
      else
        need_params 1 2
        method=PATCH
        if (( ${#params[@]} == 2 )); then
          args+=(--header "If-Match: ${params[1]}")
        fi
        send_json --arg name "${params[0]}" '{display_name: $name}'
      fi
    fi
    ;;
  *) fail_usage "Unknown request: $operation" ;;
esac

exec curl -q --silent --show-error --globoff --request "$method" "${args[@]}" "$@" --url "${base%/}$path"
