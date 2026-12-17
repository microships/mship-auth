# mship-auth

A Go authentication service that keeps one user ID across password and federated sign-ins. It signs access tokens, publishes verification keys and stores identities and profiles in SQLite. Google and confirmed email sign-in are enabled by default. Apple and Facebook are optional.

[Architecture and curl examples](packing/presentation.md) · [Assembly report](packing/msa_report.md) · [IAM walkthrough](docs/iam.md) · [Probar IAM en español](docs/probar-iam.md)

## Quick start

Use Go 1.26.12 or later, Git, Make and OpenSSL on macOS or Linux. The demo uses a simulated Google account and a local mailbox. You can run it without provider credentials or Microships tools.

```sh
git clone --branch main https://github.com/microships/mship-auth.git
cd mship-auth
make check-local
make local
```

Open [127.0.0.1:8082](http://127.0.0.1:8082/) and choose **Continuar con Google**. The simulator always signs in as the same test user. For a second account, choose **Crear cuenta**, use a test email and a disposable password of at least 15 characters, then open the link in the newest file under `.mship/secrets/outbox/`. Choose **Confirmar correo** to finish. Keep this demo on loopback and use disposable data.

In another terminal, request the public verification keys. Expect HTTP 200 and a JSON object with a `keys` array.

```sh
curl -fsS http://127.0.0.1:8082/.well-known/jwks.json
```

Stop the server with Ctrl+C. The development signing key and outbox stay under `.mship/secrets/`. SQLite keeps the accounts in `auth-mock.db` and the profile projection in `auth-profiles-mock.db`. Keep these files, provider credentials and signed tokens out of Git and issue reports.

## Verify a checkout

```sh
go test ./...
make story
make smoke
```

`make story` follows one account through simulated provider and password flows. The [smoke suite](smoke-tests/README.md) also needs Bash, curl, jq and Python 3. It starts isolated local processes with temporary keys and databases. The [HTTP helper](io/README.md) shows how to send individual requests.

## Assemble with MUA (optional)

If you have access to the private Microships tools, install MUA v0.2.1 with `msdk install mua@v0.2.1`. The [manifest](.mship/mship.toml) selects MSA 0.2.0. The [application loader](internal/assembly/) reads public ports and plugs directly. Building the service requires no Microships SDK.

```sh
mua vet --all
mua inspect
mua inspect exits identityStore -e stage
mua inspect --graph
mua config list
mua run                       # local by default, uses MSA_ENV when set
```

In a second terminal, use the local mock.

```sh
mua call development --open
mua call login provider=google --open
```

See [assembly and injection](docs/assembly.md) for the full inventory, role selection, private inputs and operations that require the browser or curl. Use `mua run --task smoke` to exercise the service in a temporary directory.

## Design

Open the [full schematic](.mship/msn/mship-auth.svg) or load its [MSN 2.1.0 source](.mship/msn/mship-auth.msn) in Studio. Follow an entry from left to right through HTTP, the use case and the required adapters. Each of the 18 entry keys names one walk and one flow. The seven outputs correspond to the [exit contracts](.mship/configs/ports/exits.toml). A response travels back on the same exchange.

Try `login` and `providerCallback` for the two halves of a Google sign-in. Compare `updateProfile` with `readProfile` to see how the primary and the asynchronous projection differ. The diagram includes optional providers. Walks show successful requests and flows use illustrative demand of one request per second.

With access to the private tools, run `make msn` to regenerate the SVG with MUS or MSU. Then run `mua packing run` with `rsvg-convert` installed to refresh the report, [technical SVG](packing/msn_design.svg) and [PNG](packing/msn_design.png). The three `presentation.*` files are maintained separately. Run `make check` to validate both the full design and the [smaller password example](design/auth.msn).

- [Federated providers](internal/core/auth/iam/federated/) configure their own client and proof. They share the [sign-in and linking logic](internal/core/auth/iam/federated/identifier.go). Local passwords and email confirmation live together in [local](internal/core/auth/iam/local/).
- The [federated flow](internal/core/auth/iam/federated/flow.go) coordinates two requests. The [initiator](internal/core/auth/iam/federated/initiator.go) saves an intent before redirecting. The [verifier](internal/core/auth/iam/federated/verifier.go) consumes that intent before the identifier exchanges the code through the same provider.
- [HTTP](internal/in/httpapi/oauth.go) manages the redirect and callback. [SQLite](internal/out/sqlite/oauth.go) stores the pending operation for up to ten minutes. Continue returns an access token. Link adds a sign-in method to the authenticated account.
- The token contains the internal user ID in `sub`. Profile queries read a separate projection. Writes always go to the primary.

### IAM diagrams

The [MSD index](.msd/config.toml) orders the [Markdown sources](msd/) and [editable SVGs](msd/assets/). Build the interactive guide and PDF locally with the private MUD compiler and Chrome or Chromium.

```sh
mud dist
mud pdf msd/dist/index.html -o msd/dist/iam.pdf
```

Open `msd/dist/index.html` or `msd/dist/iam.pdf`. In the interactive guide, open [Continue with Google](msd/04-continue.md) and select a glossary symbol to trace it through issuance and exchange. Press Esc to clear the selection.

## Real providers and staging

For real Google sign-in on loopback, configure a dedicated web client using the [stage setup guide](docs/pruebas-oauth.md). Run `make stage-local` after configuring `.mship/secrets/stage.env`. This uses port 8080 and writes confirmations to the local outbox by default.

Use `make stage-outbox` to force local delivery. See [mail setup](docs/pruebas-oauth.md#probar-el-correo-real-de-cloudflare-en-tu-mac) before enabling real delivery. Switching mail delivery keeps the same stage accounts. The `stage-cloudflare` target uses separate databases for mail tests.

Use `make stage` or `make prod` for HTTPS deployments. See [assembly and injection](docs/assembly.md) for environment selection, secret files and preflight checks.

## Public HTTP endpoints

| Method and path | Input | Success |
| --- | --- | --- |
| `POST /v1/iam/local/register` | email, password, repeat_password, optional username | 202, confirmation required |
| `POST /v1/iam/local/authenticate` | userfield (username or email), password | Signed access token |
| `POST /v1/iam/email/confirmation` | email | 202, request another link |
| `GET /v1/iam/email/confirm` | user_id and code | Confirmation form |
| `POST /v1/iam/email/confirm` | user_id and code | Confirm a local email once |
| `GET /v1/iam/{provider}/start` | Browser navigation | Continue with the provider, creating the mapping on first use |
| `GET /v1/iam/{provider}/callback` | Google or Facebook cookie and query parameters | Token and user ID for Continue, link confirmation for Link |
| `POST /v1/iam/apple/callback` | Apple cookie and URL-encoded form | Same result as the GET callback |
| `GET /.well-known/jwks.json` | No input | Active and retained RSA public keys |

The earlier federated `register/start` and `authenticate/start` routes now behave like `continue/start` and `start`. They all create an account on first use and issue a token. Local registration and password login remain separate.

## Protected HTTP endpoints

Send `Authorization: Bearer <access_token>` on each request.

| Method and path | Behavior |
| --- | --- |
| `POST /v1/iam/{provider}/link` | Empty body. Requires a token issued within five minutes. Open the returned `url` in the same browser. [Linking walkthrough](docs/probar-iam.md#vincular-otra-cuenta) |
| `POST /v1/iam/local/username` | Claim a unique optional login name with a recent token. Returns 204. |
| `POST /v1/iam/local/password` | Stage a password and optional username for an existing federated user. Returns a temporary `setup_id`. |
| `POST /v1/iam/local/email` | Use the same user and `setup_id` to attach a local email and request confirmation. |
| `GET /v1/token/verify` | Returns the verified claims |
| `GET /v1/users/me` | Reads the caller's profile from the query database and returns its `ETag` |
| `PATCH /v1/users/me` | Updates the caller's display name on the primary. Send JSON such as `{"display_name":"Lucas"}` and the profile's ETag in `If-Match`. An empty display name clears it. |

The verified JWT subject selects the caller's profile. The write checks the expected version and updates the row in one SQL statement. An omitted `If-Match` returns `428 Precondition Required`. A version that no longer matches the primary returns `412 Precondition Failed`. Use one strong ETag returned by the API. A successful PATCH returns the committed profile and its new ETag, which may arrive before the read database catches up.

## Verify bearer tokens in another Go service

Configure the auth service's public origin and the audience your service accepts. The middleware fetches public keys from the configured origin, caches them for a minute, and refreshes on an unfamiliar key ID subject to a short retry interval. Each request verifies the JWT locally. If keys cannot be fetched when needed, verification fails closed. Each service still owns authorization for its own resources.

```go
import "github.com/microships/mship-auth/pkg/authhttp"

// issuer and audience come from the receiving service's configuration.
require, err := authhttp.New(issuer, audience)
if err != nil {
    return err
}
mux.Handle("GET /bookings", require(http.HandlerFunc(listBookings)))
```

Inside `listBookings`, use `authhttp.Claims(r.Context())` to get the verified JWT subject. Services running in the same trust boundary can use the same configured audience. A different audience requires a token issued for it.

## Run a separate profile reader

The primary projects committed profile changes in batches into `AUTH_PROFILE_DB_PATH`. The projection keeps a durable checkpoint in the same transaction as each batch. Reads may temporarily return an older profile or `404` for a new user. Credential hashes, provider subjects, and pending intents stay in the primary database.

With the primary running locally on port 8082, start a reader on the same host:

```sh
make reader
```

Route profile reads to reader instances and profile writes to the primary. A reader opens the projection in SQLite read-only mode and verifies against the primary's JWKS. The SQLite deployment supports reader processes on the same host with access to the projection file and its SQLite sidecar files. Multi-host read replicas require separate replication infrastructure.

## Provider setup

The local profile runs a mock Google client. Stage and production use separate Google Cloud projects. New federated users receive an internal ID and provider binding only. Apple and Facebook adapters remain available behind explicit flags. Disabled providers have no routes even if their secrets are set. Register each exact callback URL with its provider by appending the path to `AUTH_PUBLIC_URL`.

| Provider | Required settings | Callback path |
| --- | --- | --- |
| Google | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | `/v1/iam/google/callback` |
| Facebook | `AUTH_FACEBOOK_ENABLED=true`, `FACEBOOK_APP_ID`, `FACEBOOK_APP_SECRET`, `FACEBOOK_GRAPH_VERSION` (the app's version, including the leading `v`) | `/v1/iam/facebook/callback` |
| Apple | `AUTH_APPLE_ENABLED=true`, `APPLE_CLIENT_ID` (Services ID), `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_KEY_FILE` (path to the P-256 private key) | `/v1/iam/apple/callback` |

Apple requires an HTTPS origin with a domain name. Use a public HTTPS deployment with development mode disabled for this flow. For the stage Google web client on loopback, register `http://127.0.0.1:8080/v1/iam/google/callback`.

Open `http://127.0.0.1:8080/v1/iam/google/start` in the browser to create or reuse the account and obtain an access token in one round trip. The explicit registration and authentication endpoints remain available for existing clients.

### What the browser sends back

Our server creates a different random `state` for every attempt. The provider returns it and supplies its own one-time `code` on success. The examples below use placeholders. The browser also sends the matching HttpOnly cookie. Provider credentials stay on the server.

**[Google](https://developers.google.com/identity/openid-connect/openid-connect)** receives `response_type=code`, the client ID, the registered redirect URI, `scope=openid email`, state, a nonce and a PKCE challenge. The [Google adapter](internal/out/oauth/google.go) exchanges the code with the saved verifier and checks the ID token, including its nonce. The external account ID is the verified `sub`.

```http
GET /v1/iam/google/callback?state=STATE_A&code=GOOGLE_CODE&scope=openid%20email HTTP/1.1
```

**[Facebook](https://developers.facebook.com/documentation/facebook-login/guides/advanced/manual-flow)** returns a code in the query. The [Facebook adapter](internal/out/oauth/facebook.go) exchanges it and checks the token's app ID, validity, expiry and app-scoped user ID.

```http
GET /v1/iam/facebook/callback?state=STATE_B&code=FACEBOOK_CODE HTTP/1.1
```

**[Apple](https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms)** uses `form_post` because the request includes the email scope. The [Apple adapter](internal/out/oauth/apple.go) signs a client secret for the exchange and verifies the ID token and nonce. The callback reads only the form body and uses a `Secure`, `HttpOnly`, `SameSite=None` cookie.

```http
POST /v1/iam/apple/callback HTTP/1.1
Content-Type: application/x-www-form-urlencoded

state=STATE_C&code=APPLE_CODE
```

**What happens on cancellation?** A provider can return `error` with the original `state`. The server consumes the matching intent and stops. To try again, start a new request. Each [intent](internal/core/auth/iam/intent.go) lasts up to ten minutes in `oauth_flows`. Link attempts also expire when the initiating token expires. The provider controls the separate lifetime of its code.

## Service configuration

The [environment plugs](.mship/configs/plugs/) select the adapters and their defaults. The service reads the following runtime settings. Select the profile with `MSA_ENV` and the project directory with `MSA_ROOT`. The primary and reader use the same token audience and issuer.

| Variable | Purpose |
| --- | --- |
| `AUTH_PUBLIC_URL` | Public HTTPS origin and JWT issuer, supplied by the process for stage and prod |
| `AUTH_ADDR` | HTTP listener. Local defaults to `127.0.0.1:8082`, stage loopback to `127.0.0.1:8080`. |
| `AUTH_MODE` | Defaults to `primary`. Set to `reader` to serve only protected reads. |
| `AUTH_DB_PATH` | Primary SQLite file. Local, stage and prod default to `auth-mock.db`, `auth-stage.db` and `auth-prod.db`. |
| `AUTH_PROFILE_DB_PATH` | SQLite profile projection file, separate from the primary and specific to each environment. |
| `AUTH_SIGNING_KEY_FILE` | Private RSA PEM of at least 2048 bits |
| `AUTH_VERIFY_KEYS_DIR` | Optional directory of additional RSA public keys in `*.pem` files |
| `AUTH_TOKEN_AUDIENCE` | Expected audience, for example `booking-api` |
| `AUTH_TOKEN_TTL` | JWT lifetime. Defaults to `15m` |

Run the HTTP listener behind an HTTPS reverse proxy outside development mode. Keep callback and email confirmation queries out of proxy logs. The service limits sensitive endpoints by peer IP, so a reverse proxy serving multiple users should also enforce per-client limits.

To rotate keys, first publish the next public key through `AUTH_VERIFY_KEYS_DIR`. After the JWKS cache can refresh, switch the signing key and keep the previous public key in the directory until tokens it signed expire.

Run `go test ./...` to verify all three providers with simulated responses, JWT verification and key rotation, profile projection, and concurrent writes.

## License

The reference implementation is available under the [All Rights Reserved License](LICENSE).
