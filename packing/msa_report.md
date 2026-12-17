# mship-auth · Assembly report

Version `0.1.1` · MSA `0.2.0` · Format 2 · Default `local`

**18 entries** · **7 exits** · **11 adapters** · **3 environments**

Generated from [public declarations](../.mship/configs/). Runtime overrides and service availability are outside this report.

## 1. Systemic view

![mship-auth MSN schematic](msn_design.svg)

[MSN source](../.mship/msn/mship-auth.msn) · [Open SVG](msn_design.svg) · [Download PNG](msn_design.png)

MSN `2.1.0` · 241 traces · 18 walks · 18 flows

The root pins match the declared entry and exit keys.

### Design scenarios

Each walk describes a possible path. Exit visits follow traversal order and may repeat. Flows model demand.

| Walk | First hop starts at | Exit visits | Label |
| --- | --- | --- | --- |
| `development` | `development` | — | `Render development UI` |
| `confirmationPage` | `confirmationPage` | — | `Preview confirmation` |
| `requestConfirmation` | `requestConfirmation` | `identityStore`, `confirmationMail` | `Resend confirmation` |
| `register` | `register` | `identityStore`, `identityStore`, `confirmationMail` | `Register local account` |
| `attachEmail` | `attachEmail` | `accessToken`, `identityStore`, `identityStore`, `confirmationMail` | `Finish password setup` |
| `confirmEmail` | `confirmEmail` | `identityStore` | `Consume confirmation` |
| `setUsername` | `setUsername` | `accessToken`, `identityStore` | `Claim username` |
| `setupPassword` | `setupPassword` | `accessToken`, `identityStore` | `Stage password` |
| `authenticate` | `authenticate` | `identityStore`, `accessToken` | `Sign in with password` |
| `login` | `login` | `google`, `identityStore` | `Start Google sign-in` |
| `providerAction` | `providerAction` | `facebook`, `identityStore` | `Start Facebook sign-in` |
| `linkProvider` | `linkProvider` | `accessToken`, `apple`, `identityStore` | `Start Apple link` |
| `providerCallback` | `providerCallback` | `identityStore`, `google`, `identityStore`, `accessToken` | `Finish Google sign-in` |
| `appleCallback` | `appleCallback` | `identityStore`, `apple`, `identityStore` | `Finish Apple link` |
| `jwks` | `jwks` | `accessToken` | `Publish JWKS` |
| `verifyToken` | `verifyToken` | `accessToken` | `Verify bearer token` |
| `updateProfile` | `updateProfile` | `accessToken`, `identityStore` | `Change display name` |
| `readProfile` | `readProfile` | `accessToken`, `profileStore` | `Read projected profile` |

**Flows** · `development`, `confirmationPage`, `requestConfirmation`, `register`, `attachEmail`, `confirmEmail`, `setUsername`, `setupPassword`, `authenticate`, `login`, `providerAction`, `linkProvider`, `providerCallback`, `appleCallback`, `jwks`, `verifyToken`, `updateProfile`, `readProfile`

## 2. Entry layer

| Entry | Contract | Transport | Route | Arguments | Browser | Description |
| --- | --- | --- | --- | --- | --- | --- |
| `appleCallback` | `AppleCallback` | `httpManual` | `POST /v1/iam/apple/callback` | — | — | Apple form POST with the browser cookie. |
| `attachEmail` | `AttachEmail` | `httpManual` | `POST /v1/iam/local/email` | — | — | Attach an email with the setup ID and recent token. |
| `authenticate` | `Authenticate` | `http` | `POST /v1/iam/local/authenticate` | JSON `userfield`, `password` | false | — |
| `confirmEmail` | `ConfirmEmail` | `http` | `POST /v1/iam/email/confirm` | JSON `user_id`, `code` | false | — |
| `confirmationPage` | `ConfirmationPage` | `http` | `GET /v1/iam/email/confirm` | Query `user_id`, `code` | true | — |
| `development` | `Development` | `http` | `GET /` | — | true | Local primary only. Requires password accounts. |
| `jwks` | `JWKS` | `httpManual` | `GET /.well-known/jwks.json` | — | — | Public key set at the standard well-known URL. |
| `linkProvider` | `LinkProvider` | `httpManual` | `POST /v1/iam/{provider}/link` | — | — | Recent bearer token required. |
| `login` | `Login` | `http` | `GET /v1/iam/{provider}/start` | — | true | Start a browser session with an enabled provider. |
| `providerAction` | `ProviderAction` | `http` | `GET /v1/iam/{provider}/{operation}/start` | — | true | Continue, register or authenticate with an enabled provider. |
| `providerCallback` | `ProviderCallback` | `httpManual` | `GET /v1/iam/{provider}/callback` | — | — | Google or Facebook callback with state, code and the browser cookie. |
| `readProfile` | `ReadProfile` | `httpManual` | `GET /v1/users/me` | — | — | Bearer profile read on primary and reader. |
| `register` | `Register` | `http` | `POST /v1/iam/local/register` | JSON `email`, `password`, `repeat_password` | false | Email registration. The API also accepts an optional username. |
| `requestConfirmation` | `RequestConfirmation` | `http` | `POST /v1/iam/email/confirmation` | JSON `email` | false | — |
| `setUsername` | `SetUsername` | `httpManual` | `POST /v1/iam/local/username` | — | — | Claim a username with a recent token. |
| `setupPassword` | `SetupPassword` | `httpManual` | `POST /v1/iam/local/password` | — | — | Begin password setup with a recent token. |
| `updateProfile` | `UpdateProfile` | `httpManual` | `PATCH /v1/users/me` | — | — | Primary only. Requires Authorization and If-Match. |
| `verifyToken` | `VerifyToken` | `httpManual` | `GET /v1/token/verify` | — | — | Bearer verification on primary and reader. |

Braces in HTTP paths mark arguments. Other transports show a route only when all plugs share the same public method and path. See [plugs](#5-plugs) for environment details.

## 3. Exits layer

| Exit | Contract | Operations | Description |
| --- | --- | --- | --- |
| `accessToken` | `AccessToken` | `issue`, `verify`, `jwks` | — |
| `apple` | `Apple` | `issue`, `exchange` | — |
| `confirmationMail` | `ConfirmationMail` | `send` | — |
| `facebook` | `Facebook` | `issue`, `exchange` | — |
| `google` | `Google` | `issue`, `exchange` | — |
| `identityStore` | `IdentityStore` | `register`, `authenticate`, `confirm`, `saveIntent`, `consumeIntent`, `findOrCreate`, `link`, `updateProfile` | — |
| `profileStore` | `ProfileStore` | `project`, `read` | — |

## 4. Adapters

| Adapter | Direction | Transport | Contracts | Parameters |
| --- | --- | --- | --- | --- |
| `appleOAuth` | `exit` | — | `Apple` | `enabled boolean` |
| `facebookOAuth` | `exit` | — | `Facebook` | `enabled boolean` |
| `googleMock` | `exit` | — | `Google` | — |
| `googleOIDC` | `exit` | — | `Google` | `clientID secret`, `clientSecret secret` |
| `httpServer` | `entry` | `http` | `Development`, `Register`, `Authenticate`, `RequestConfirmation`, `ConfirmationPage`, `ConfirmEmail`, `Login`, `ProviderAction` | `origin string` |
| `manualHTTP` | `entry` | `httpManual` | `ProviderCallback`, `AppleCallback`, `LinkProvider`, `SetUsername`, `SetupPassword`, `AttachEmail`, `JWKS`, `VerifyToken`, `ReadProfile`, `UpdateProfile` | `method string`, `origin string`, `path string` |
| `outbox` | `exit` | — | `ConfirmationMail` | — |
| `rs256` | `exit` | — | `AccessToken` | `audience string`, `ttl string` |
| `smtp` | `exit` | — | `ConfirmationMail` | — |
| `sqlite` | `exit` | — | `IdentityStore`, `ProfileStore` | `path string` |
| `stageMail` | `exit` | — | `ConfirmationMail` | — |

## 5. Plugs

Public references stay unresolved. Private parameters are redacted.

| Port | [`local`](../.mship/configs/plugs/local.toml) | [`stage`](../.mship/configs/plugs/stage.toml) | [`prod`](../.mship/configs/plugs/prod.toml) |
| --- | --- | --- | --- |
| `entry.appleCallback` | **`manualHTTP`**<br>`method=POST`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/apple/callback` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/apple/callback` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/apple/callback` |
| `entry.attachEmail` | **`manualHTTP`**<br>`method=POST`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/local/email` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/email` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/email` |
| `entry.authenticate` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.confirmEmail` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.confirmationPage` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.development` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.jwks` | **`manualHTTP`**<br>`method=GET`<br>`origin=http://127.0.0.1:8082`<br>`path=/.well-known/jwks.json` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/.well-known/jwks.json` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/.well-known/jwks.json` |
| `entry.linkProvider` | **`manualHTTP`**<br>`method=POST`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/{provider}/link` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/{provider}/link` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/{provider}/link` |
| `entry.login` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.providerAction` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.providerCallback` | **`manualHTTP`**<br>`method=GET`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/{provider}/callback` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/{provider}/callback` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/{provider}/callback` |
| `entry.readProfile` | **`manualHTTP`**<br>`method=GET`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/users/me` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/users/me` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/users/me` |
| `entry.register` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.requestConfirmation` | **`httpServer`**<br>`origin=http://127.0.0.1:8082` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` | **`httpServer`**<br>`origin=$AUTH_PUBLIC_URL` |
| `entry.setUsername` | **`manualHTTP`**<br>`method=POST`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/local/username` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/username` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/username` |
| `entry.setupPassword` | **`manualHTTP`**<br>`method=POST`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/iam/local/password` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/password` | **`manualHTTP`**<br>`method=POST`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/iam/local/password` |
| `entry.updateProfile` | **`manualHTTP`**<br>`method=PATCH`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/users/me` | **`manualHTTP`**<br>`method=PATCH`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/users/me` | **`manualHTTP`**<br>`method=PATCH`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/users/me` |
| `entry.verifyToken` | **`manualHTTP`**<br>`method=GET`<br>`origin=http://127.0.0.1:8082`<br>`path=/v1/token/verify` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/token/verify` | **`manualHTTP`**<br>`method=GET`<br>`origin=$AUTH_PUBLIC_URL`<br>`path=/v1/token/verify` |
| `exit.accessToken` | **`rs256`**<br>`audience=mship-auth-local`<br>`ttl=15m` | **`rs256`**<br>`audience=mship-auth-stage`<br>`ttl=15m` | **`rs256`**<br>`audience=mship-auth-prod`<br>`ttl=15m` |
| `exit.apple` | **`appleOAuth`**<br>`enabled=false` | **`appleOAuth`**<br>`enabled=false` | **`appleOAuth`**<br>`enabled=false` |
| `exit.confirmationMail` | **`outbox`** | **`stageMail`** | **`smtp`** |
| `exit.facebook` | **`facebookOAuth`**<br>`enabled=false` | **`facebookOAuth`**<br>`enabled=false` | **`facebookOAuth`**<br>`enabled=false` |
| `exit.google` | **`googleMock`** | **`googleOIDC`**<br>`clientID=redacted`<br>`clientSecret=redacted` | **`googleOIDC`**<br>`clientID=redacted`<br>`clientSecret=redacted` |
| `exit.identityStore` | **`sqlite`**<br>`path=auth-mock.db` | **`sqlite`**<br>`path=auth-stage.db` | **`sqlite`**<br>`path=auth-prod.db` |
| `exit.profileStore` | **`sqlite`**<br>`path=auth-profiles-mock.db` | **`sqlite`**<br>`path=auth-profiles-stage.db` | **`sqlite`**<br>`path=auth-profiles-prod.db` |
