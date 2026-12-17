flow_google() {
  local state status_code
  expect 303 "$primary" provider-start google
  state=$(python3 - "$(header_value Location)" "$primary" <<'PY'
import sys
from urllib.parse import parse_qs, urlsplit
url = urlsplit(sys.argv[1])
query = parse_qs(url.query)
assert url.scheme == "https" and url.hostname == "accounts.google.com"
assert query["redirect_uri"] == [sys.argv[2] + "/v1/iam/google/callback"]
assert query["client_id"] == ["smoke-client"] and query["response_type"] == ["code"]
assert query["code_challenge_method"] == ["S256"] and query["nonce"]
assert "client_secret" not in query and "code_verifier" not in query
print(query["state"][0])
PY
  ) || fail 'invalid Google authorization URL'
  local cookie
  cookie=$(header_value Set-Cookie)
  [[ $cookie == oauth_google=* ]] || fail 'missing browser cookie'
  for response in 'error=access_denied' 'code=replay'; do
    status_code=$(curl -qsS --noproxy '*' --max-time 5 --cookie "${cookie%%;*}" \
      -o "$body" -w '%{http_code}' "$primary/v1/iam/google/callback?state=$state&$response")
    [[ $status_code == 401 ]] || fail "expected rejection after Google cancellation, got $status_code"
  done
  printf 'PASS Google redirect, cancellation and replay rejection\n'
}
