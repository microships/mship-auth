# Assembling mship-auth

Run these commands from the module root with the format 2 MUA CLI.

```sh
mua vet --all
mua inspect --graph -e local
mua inspect entries login --json
mua inspect exits google -e stage
mua run -e local
```

In another terminal, try `mua call development --open` or `mua call login provider=google --open`. The local primary listens on `127.0.0.1:8082`. It generates a development key on first start, uses the Google simulator and writes confirmation messages to the local outbox. Start an optional local reader with `mua run --task reader` on `127.0.0.1:8081` after the primary initializes the databases.

## Public configuration

[The manifest](../.mship/mship.toml) selects MSA 0.2.0-draft.1 and defaults to local. [Entries](../.mship/configs/ports/entries.toml) and [exits](../.mship/configs/ports/exits.toml) declare the contracts. The [catalog](../.mship/configs/adapters.toml) lists compatible adapters. Each [environment](../.mship/configs/plugs/) binds every port to an adapter with its parameters.

| Port | Local | Stage | Prod |
| --- | --- | --- | --- |
| 8 HTTP entries | httpServer | httpServer | httpServer |
| 10 manual HTTP entries | manualHTTP | manualHTTP | manualHTTP |
| identityStore, profileStore | sqlite | sqlite | sqlite |
| accessToken | rs256 | rs256 | rs256 |
| confirmationMail | outbox | stageMail | smtp |
| google | googleMock | googleOIDC | googleOIDC |
| apple | appleOAuth (off) | appleOAuth (off) | appleOAuth (off) |
| facebook | facebookOAuth (off) | facebookOAuth (off) | facebookOAuth (off) |

`mua call` supports development, register, authenticate, requestConfirmation, confirmationPage, confirmEmail, login and providerAction. Availability depends on the role and enabled features. Use the browser for real credentials to keep them out of shell history. The application-specific `httpManual` transport records the method and path in the plug for callbacks, authenticated operations, PATCH and the JWKS path. Use the browser or [HTTP requests](../io/README.md) for these entries.

[Local commands](../.mship/mua.toml) delegate to the Makefile. Use `mua run --task check` for static checks or `mua run --task smoke` for isolated flows.

## Runtime settings

The [Go loader](../internal/assembly/) resolves the project at `MSA_ROOT` (default current directory) and uses `MSA_ENV` or the manifest default. It checks that the selected plugs match the application before opening storage. With no project and neither selector set, the binary still supports environment-only deployments. Invalid project files fail startup.

The primary accepts process variables and an optional `.mship/secrets/<env>.env` file with one literal `NAME=value` per line. A process variable wins even when empty. Google OIDC uses only `$GOOGLE_CLIENT_ID` and `$GOOGLE_CLIENT_SECRET`. Override the SQLite paths with `AUTH_DB_PATH` and `AUTH_PROFILE_DB_PATH`. The working directory determines how relative paths resolve.

All entries share a public origin. Stage and prod use `$AUTH_PUBLIC_URL` from the process. To preview a stage request after exporting the origin, run `mua call login provider=google -e stage --allow-origin-env AUTH_PUBLIC_URL --dry-run`. The reader takes its settings from the public project and process only.

## Stage and prod

- Set `MSA_ENV=stage` or `MSA_ENV=prod`. Export `AUTH_PUBLIC_URL` (HTTPS) in the process and `AUTH_TOKEN_AUDIENCE` for both roles. Configure database paths on persistent storage. Each environment defaults to distinct filenames.
- For the primary, inject `AUTH_SIGNING_KEY_FILE`. Configure a separate Google client per environment and supply `SMTP_ADDR` and `SMTP_FROM` for local accounts. SMTP uses implicit TLS on port 465 and requires STARTTLS elsewhere. It accepts an optional pair of `SMTP_USER` and `SMTP_PASSWORD`. HTTPS deployments without SMTP disable password accounts.
- All stage loopback targets use real Google on 127.0.0.1:8080 with `AUTH_STAGE_LOOPBACK=true`. The mock is rejected outside local development. `make stage-local` selects Cloudflare after `make setup-stage-mail` saves the credentials in the private stage profile. The same selection works with injected `AUTH_CF_ACCOUNT_ID`, `AUTH_CF_EMAIL_TOKEN` and `AUTH_CF_FROM`. It defaults to the stage outbox when no Cloudflare fields are present. Use `make stage-outbox` to force file delivery. Both modes use the same stage database and token audience. `make stage-smtp` and `make stage-cloudflare` select the real delivery adapter through `AUTH_STAGE_MAILER` and require its configuration. These two targets share dedicated test databases and token audience. All loopback targets share the stage signing key. See [mail setup](pruebas-oauth.md#probar-el-correo-real-de-cloudflare-en-tu-mac).
- Mount private files outside the checkout or set variables through the process. For file-based injection, use [the commented template](../io/stage.env.example) and restrict access to the corresponding `.mship/secrets/<env>.env`. Never commit private values or store them in a MUA command.
- Give the reader its own configuration directory without the primary's secrets file or key mounts. The reader skips the primary's private file. The reader only needs the projection, issuer and audience. Serve the primary's public JWKS at its configured origin.

```sh
# Run after injecting the target settings
MSA_ROOT=. MSA_ENV=stage AUTH_MODE=primary go run ./cmd/mship-auth -check
MSA_ROOT=. MSA_ENV=stage AUTH_MODE=reader go run ./cmd/mship-auth -check
```

Use `mua vet --all` for static checks and `-check` for the selected role. The latter validates the injected settings and required keys without opening databases, listening or contacting providers.
