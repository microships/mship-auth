# auth

**M chip** · [mship-auth](../README.md) · 0.1.0

### What is auth?

`auth` gives each user one internal ID. They can sign in with a confirmed email and password or through a federated provider. The service issues signed access tokens and exposes a versioned profile for each user.

### Why use it?

A user who adds another sign-in method should keep the same account. A service that needs the user's ID can verify a token using public keys, without storing passwords or knowing which provider the user chose.

### How does it work?

HTTP handlers validate requests. The core applies account, confirmation and linking rules. Adapters persist identities, deliver mail, talk to providers and sign tokens. The primary writes changes to SQLite. A background worker copies profile changes into a separate database that readers can open read-only.

## 1. Systemic View

![M chip with auth in the center, 18 HTTP entries on the left and 7 exit contracts on the right](presentation.svg)

[Full-size SVG](presentation.svg) · [PNG](presentation.png) · [MSA report](msa_report.md) · [MSN diagram](msn_design.svg) · [MSN PNG](msn_design.png) · [MSN source](../.mship/msn/mship-auth.msn)

Read the chip from left to right. **IN** lists operations a caller can start. **CORE** owns the decisions. **OUT** lists contracts that auth calls. A response returns through the same interaction. The pin numbers follow the MSN declaration order. Each entry key selects one walk and one flow in Studio.

The drawing includes optional capabilities. For example, a Google sign-in begins at `login` and finishes at `providerCallback`. The stored intent connects the two requests. The provider, storage and token ports each participate in that exchange.

## 2. Entry Layer

### Try the local service

Run `mua run -e local` from the repository root. Use a fresh development database for the examples. They create test accounts and change the mock user's profile. In a second terminal, use Bash, curl with `--json` support, jq and OpenSSL.

```bash
base=http://127.0.0.1:8082
curl -fsS "$base/" -o /dev/null
curl -fsS "$base/.well-known/jwks.json" | jq '.keys | map(.kid)'

# Local Google redirects straight back to auth. Keep its cookie in memory.
session=$(curl -fsSL -b '' "$base/v1/iam/google/start")
token=$(jq -er '.access_token' <<<"$session")
bearer="Authorization: Bearer $token"
curl -fsS -H "$bearer" "$base/v1/token/verify" | jq
```

The local mock always represents one Google identity. Stage and production use an HTTPS origin supplied through `AUTH_PUBLIC_URL`. Use a browser for real consent. The primary serves the enabled routes. A reader serves only `verifyToken` and `readProfile`.

### Entry contracts

**Public** needs no bearer token. **Bearer** requires one `Authorization: Bearer <access_token>` header. **Recent** also requires issuance within the last five minutes. **Callback** requires the provider's response and the cookie from the originating browser. Unless specified, request bodies are JSON objects. Names in brackets are optional.

| Pin · entry key | Method and path | Access and input | Success |
| --- | --- | --- | --- |
| 01 · `development` | `GET /` | Public, development primary with local accounts | `200` HTML console |
| 02 · `confirmationPage` | `GET /v1/iam/email/confirm` | Public, query `user_id` and `code` | `200` HTML form. Viewing keeps the code valid |
| 03 · `requestConfirmation` | `POST /v1/iam/email/confirmation` | Public, `email` | `202` with an empty body, including when no mail is due |
| 04 · `register` | `POST /v1/iam/local/register` | Public, `email`, `password`, `repeat_password`, [`username`] | `202`. An existing registration stays unchanged |
| 05 · `attachEmail` | `POST /v1/iam/local/email` | Recent, `setup_id` and `email` for the same user | `202`, confirmation requested |
| 06 · `confirmEmail` | `POST /v1/iam/email/confirm` | Public, `user_id` and `code` as JSON or URL-encoded form | `204` for JSON or `200` text for a form. Consumes the code |
| 07 · `setUsername` | `POST /v1/iam/local/username` | Recent, `username` | `204`. Repeating the same claim is safe |
| 08 · `setupPassword` | `POST /v1/iam/local/password` | Recent federated user without a local password, `password`, `repeat_password`, [`username`] | `200` with `setup_id` |
| 09 · `authenticate` | `POST /v1/iam/local/authenticate` | Public, `userfield` (email or username) and `password` | `200` token response after confirmation |
| 10 · `login` | `GET /v1/iam/{provider}/start` | Public, enabled provider | `303` with `Location` and `Set-Cookie` |
| 11 · `providerAction` | `GET /v1/iam/{provider}/{operation}/start` | Public, `continue`, `register` or `authenticate` | `303`. All three use Continue semantics |
| 12 · `linkProvider` | `POST /v1/iam/{provider}/link` | Recent, empty body and no query | `200` with `url` and `Set-Cookie` |
| 13 · `providerCallback` | `GET /v1/iam/{provider}/callback` | Callback for `google` or `facebook`, query `state` and `code` | `200` token response or link receipt |
| 14 · `appleCallback` | `POST /v1/iam/apple/callback` | Callback for `apple`, URL-encoded `state` and `code` in the body | `200` token response or link receipt |
| 15 · `jwks` | `GET /.well-known/jwks.json` | Public | `200` with `keys`, active and retained public JWKs. Cache for 60 seconds |
| 16 · `verifyToken` | `GET /v1/token/verify` | Bearer | `200` with `sub`, `iss`, `aud`, `iat` and `exp` |
| 17 · `updateProfile` | `PATCH /v1/users/me` | Bearer, one strong `If-Match` header and `display_name` | `200` committed profile and new `ETag` |
| 18 · `readProfile` | `GET /v1/users/me` | Bearer | `200` projected profile and `ETag` |

A token response contains `access_token`, `token_type` (`Bearer`) and `user_id`. The JWT subject is that internal user ID. A link receipt contains `linked` (true) and `provider`. Linking keeps the current session. A profile contains `user_id`, `display_name`, `version` and, when present, `email` and `email_confirmed_at`.

### Read and update a profile

The read database can lag behind the primary. Retry the GET if a newly created user returns `404`. Keep the quotes around the ETag. The display name is trimmed, accepts up to 100 Unicode characters with no control characters, and can be cleared with an empty string.

```bash
headers=$(curl -fsS -H "$bearer" -D - -o /dev/null "$base/v1/users/me")
etag=$(awk 'tolower($1)=="etag:" {sub(/\r$/, "", $2); print $2}' <<<"$headers")
curl -fsSi -X PATCH -H "$bearer" -H "If-Match: $etag" \
  --json '{"display_name":"Ada"}' "$base/v1/users/me"
```

### Register, confirm and sign in with a password

Use a bare email address of at most 254 bytes. Email and username matching is case-insensitive. Usernames match `^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`. A new password must match its repeat, contain at least 15 Unicode characters and fit in 1,024 bytes.

```bash
email="local-$(openssl rand -hex 4)@example.test"
password=$(openssl rand -hex 16)
jq -n --arg e "$email" --arg p "$password" \
  '{email:$e,password:$p,repeat_password:$p}' |
  curl -fsSi --json @- "$base/v1/iam/local/register"

# Optional resend. A one-minute cooldown applies.
jq -n --arg e "$email" '{email:$e}' |
  curl -fsSi --json @- "$base/v1/iam/email/confirmation"
```

For local delivery, run `printf '%s\n' "$email"` and find the latest message for that address in `.mship/secrets/outbox/`. Use its entire confirmation URL at the prompt. A code lasts 30 minutes and can be used once. A new delivery supersedes the previous code.

```bash
read -r -p 'Local confirmation URL > ' confirm_url
curl -fsS "$confirm_url" -o /dev/null
curl -fsSi --data-raw "${confirm_url#*\?}" "$base/v1/iam/email/confirm"
local_session=$(jq -n --arg u "$email" --arg p "$password" \
  '{userfield:$u,password:$p}' |
  curl -fsS --json @- "$base/v1/iam/local/authenticate")
jq '{user_id,token_type}' <<<"$local_session"
```

### Add a password to the mock Google account

Use the original Google bearer token. Sign in again if it is more than five minutes old. A new password setup replaces the previous setup. Its ID expires after ten minutes or when the token expires, whichever comes first.

```bash
name="ada_$(openssl rand -hex 4)"
jq -n --arg name "$name" '{username:$name}' |
  curl -fsSi -H "$bearer" --json @- "$base/v1/iam/local/username"
new_password=$(openssl rand -hex 16)
setup_id=$(jq -n --arg p "$new_password" '{password:$p,repeat_password:$p}' |
  curl -fsS -H "$bearer" --json @- "$base/v1/iam/local/password" |
  jq -er '.setup_id')
jq -n --arg id "$setup_id" --arg email "$name@example.test" \
  '{setup_id:$id,email:$email}' |
  curl -fsSi -H "$bearer" --json @- "$base/v1/iam/local/email"
```

Confirm this second address with its own link before using the new password.

### Provider redirects and callbacks

Continue finds or creates an account. Link attaches a provider identity to the current user. For the local mock, the following example starts an explicit Continue and then repeats a link to the same Google identity. The cookie jar belongs to that attempt.

```bash
curl -fsSL -b '' "$base/v1/iam/google/continue/start" | jq '{user_id}'
jar=$(mktemp)
url=$(curl -fsS -c "$jar" -X POST -H "$bearer" \
  "$base/v1/iam/google/link" | jq -er '.url')
curl -fsS -b "$jar" "$url" | jq
rm -f "$jar"
```

With a real provider, complete consent in the browser that started the request. The server binds each intent to `state` and the `oauth_{provider}` HttpOnly cookie. Intents last up to ten minutes, bounded by token expiry for Link. Cancellation or a successful exchange consumes the intent. Apple needs HTTPS and a Secure, SameSite=None cookie. The following curl templates illustrate the two callback formats. Each needs its own fresh provider response and matching cookie jar.

```bash
# Google or Facebook
curl -sS -b "$provider_jar" -G "$base/v1/iam/$provider/callback" \
  --data-urlencode "state=$state" --data-urlencode "code=$code"

# Apple form_post
curl -sS -b "$apple_jar" "$base/v1/iam/apple/callback" \
  --data-urlencode "state=$apple_state" --data-urlencode "code=$apple_code"
```

### Errors and limits

Send one JSON object with `Content-Type: application/json`. Unknown fields and trailing JSON are rejected. The JSON body and confirmation form limits are 8 KiB. The Apple callback form limit is 16 KiB. The IAM limiter admits one request per second per peer IP with a burst of 12. Registration, password setup and password login share four concurrent slots.

| Status | Meaning and caller action |
| --- | --- |
| `400` | Check the input, confirmation code or ETag syntax. A code must belong to its user |
| `401` | Missing or invalid bearer token, bad credentials, unconfirmed email or invalid OAuth callback |
| `403` | `reauthentication_required`. Sign in again before a recent-session operation |
| `404` / `405` | Unknown or disabled route, missing projected user, or unsupported method |
| `409` | Username, credential or provider identity conflict |
| `412` / `428` | Stale or missing `If-Match`. Read the current profile and reconcile before retrying |
| `429` / `503` | Rate or password capacity exhausted. Respect `Retry-After`. A reader can also report `verification_unavailable` |
| `500` / `502` / `504` | Internal error, provider outage or email delivery timeout |

Application errors use an `error` field such as `{"error":"profile_version_mismatch"}`. See the [HTTP handlers](../internal/in/httpapi/) and [bearer middleware](../pkg/authhttp/).

## 3. Exits Layer

Each path names a required contract in the [exit inventory](../.mship/configs/ports/exits.toml). The cells show the adapter and public defaults from the three plug files. Database paths are relative to the service working directory.

| Pin · exit path | Operations | [Local](../.mship/configs/plugs/local.toml) | [Stage](../.mship/configs/plugs/stage.toml) | [Prod](../.mship/configs/plugs/prod.toml) |
| --- | --- | --- | --- | --- |
| 01 · `exit.confirmationMail` | `send` | `outbox` | `stageMail` | `smtp` |
| 02 · `exit.identityStore` | `register`, `authenticate`, `confirm`, `saveIntent`, `consumeIntent`, `findOrCreate`, `link`, `updateProfile` | `sqlite` · `auth-mock.db` | `sqlite` · `auth-stage.db` | `sqlite` · `auth-prod.db` |
| 03 · `exit.google` | `issue`, `exchange` | `googleMock` | `googleOIDC` | `googleOIDC` |
| 04 · `exit.facebook` | `issue`, `exchange` | `facebookOAuth` · off | `facebookOAuth` · off | `facebookOAuth` · off |
| 05 · `exit.apple` | `issue`, `exchange` | `appleOAuth` · off | `appleOAuth` · off | `appleOAuth` · off |
| 06 · `exit.accessToken` | `issue`, `verify`, `jwks` | `rs256` · `mship-auth-local` | `rs256` · `mship-auth-stage` | `rs256` · `mship-auth-prod` |
| 07 · `exit.profileStore` | `project`, `read` | `sqlite` · `auth-profiles-mock.db` | `sqlite` · `auth-profiles-stage.db` | `sqlite` · `auth-profiles-prod.db` |

The `rs256` values are audiences. All three environments set `ttl = "15m"`. The profile worker copies committed changes asynchronously. A successful PATCH can therefore return a newer version than an immediate GET.

## 4. Adapters

The [catalog](../.mship/configs/adapters.toml) defines 11 adapters. The [assembly guide](../docs/assembly.md) covers overrides, private inputs and deployment checks.

| Adapter | Direction | Role and configuration |
| --- | --- | --- |
| `httpServer` | IN | Uses `origin` and the entry's HTTP mapping. MUA can call pins 01–04, 06 and 09–11 |
| `manualHTTP` | IN | Records `origin`, `method` and `path` for the other ten pins. Use curl or a browser |
| `sqlite` | OUT | Opens the configured `path` separately for the primary store and profile projection |
| `rs256` | OUT | Uses `audience` and `ttl`. The primary signs with a private key. Readers verify using the primary's JWKS |
| `outbox` | OUT | Writes local confirmation messages to `.mship/secrets/outbox/` |
| `stageMail` | OUT | Uses SMTP for HTTPS. Stage loopback can use a file outbox, Cloudflare or SMTP |
| `smtp` | OUT | Uses the configured sender and SMTP endpoint. Without mail settings, HTTPS deployments disable local accounts |
| `googleMock` | OUT | Provides a fixed development identity on loopback |
| `googleOIDC` | OUT | Resolves `clientID` and `clientSecret` privately. Uses an OIDC nonce and PKCE |
| `appleOAuth` | OUT | Optional, `enabled = false` by default. Uses a signed client secret and the Apple form callback |
| `facebookOAuth` | OUT | Optional, `enabled = false` by default. Uses the configured Graph API version |
