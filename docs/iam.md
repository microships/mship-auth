# Follow a Google sign-in through IAM

Start in [flow.go](../internal/core/auth/iam/federated/flow.go). There is one map keyed by provider. Every configured [Provider](../internal/core/auth/iam/federated/interface.go) implements two small interfaces.

```go
type Provider interface {
    oauth.Issuer
    oauth.Exchanger
}
```

[Startup](../cmd/mship-auth/providers.go) pairs each provider with its server client. Go lets us pass the same value to two components. The [initiator](../internal/core/auth/iam/federated/initiator.go) can call only [Issue](../internal/core/auth/iam/federated/oauth/issuer.go) on its provider. The [identifier](../internal/core/auth/iam/federated/identifier.go) can call only [Exchange](../internal/core/auth/iam/federated/oauth/exchanger.go). The [verifier](../internal/core/auth/iam/federated/verifier.go) needs only the intent store.

## 1. Start a browser attempt

Opening `/v1/iam/google/start` selects Google and creates a mapping on first sign-in. Link uses the same issuer and exchanger. The server chooses the operation when the attempt starts.

```go
key := iam.Strategy{Provider: iam.Google, Operation: iam.Continue}
redirect, err := service.Start(ctx, federated.StartInput{Strategy: key})
```

The initiator creates a random state and a separate browser token. It calls `issuer.Issue(state)` to get the public URL and an [iam.Proof](../internal/core/auth/iam/intent.go) containing the values needed later for this attempt.

| Issuer | Values kept in the proof | Exchanger | Server credential |
| --- | --- | --- | --- |
| [Google](../internal/core/auth/iam/federated/oauth/google/issuer.go) | Nonce and PKCE verifier | [Google exchange](../internal/core/auth/iam/federated/oauth/google/exchanger.go) | [Client secret](../internal/out/oauth/google.go) |
| [Apple](../internal/core/auth/iam/federated/oauth/apple/issuer.go) | Nonce | [Apple exchange](../internal/core/auth/iam/federated/oauth/apple/exchanger.go) | [Short-lived JWT signed with the app's private key](../internal/out/oauth/apple.go) |
| [Facebook](../internal/core/auth/iam/federated/oauth/facebook/issuer.go) | Empty | [Facebook exchange](../internal/core/auth/iam/federated/oauth/facebook/exchanger.go) | [App secret](../internal/out/oauth/facebook.go) |

For Google, the issuer generates a random `code_verifier` each time. It computes the [PKCE challenge](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2) from that verifier. Only the challenge and the method `S256` appear in the public URL for PKCE. The URL also includes state and nonce.

Before redirecting, the initiator saves the state and browser token digests, strategy, proof and ten-minute deadline in SQLite. The [HTTP handler](../internal/in/httpapi/oauth.go) puts the browser token in an HttpOnly cookie and redirects the browser. Google displays its own sign-in page.

For Link the caller sends a recent bearer token to `POST /v1/iam/google/link`. Only the [protected handler](../internal/in/httpapi/oauth.go) supplies the target user. It builds the input from verified claims and returns the authorization URL as JSON. The browser keeps the cookie and navigates to that URL. The intent expires at the earlier of the token expiration or the ten-minute deadline.

```go
in := federated.StartInput{
    Strategy: iam.Strategy{Provider: iam.Google, Operation: iam.Link},
    UserID: claims.Subject,
    SessionExpiresAt: claims.ExpiresAt,
}
```

## 2. Check the returning browser

The callback route supplies the provider ID. The handler reads Google and Facebook parameters from the query and Apple parameters from a POST form.

```go
cb := federated.Callback{State: state, BrowserToken: cookie.Value, Code: code}
identity, strategy, err := service.Finish(ctx, iam.Google, cb)
```

The verifier asks [SQLite](../internal/out/sqlite/oauth.go) to match state, cookie, provider and deadline in a single `DELETE … RETURNING` statement. A mismatch leaves the original attempt available. A match returns the stored intent and consumes it once, even if the subsequent exchange fails.

## 3. Exchange the code and identify the user

The identifier calls `exchanger.Exchange(ctx, code, intent.Proof)`. The Google client sends the code, original PKCE verifier and configured client credentials to the token endpoint. The client validates the signed ID token and compares its nonce with the one from the intent. See [Google's OpenID Connect guide](https://developers.google.com/identity/openid-connect/openid-connect).

Application credentials stay in the server client. They never enter the browser redirect, callback input or intent. Facebook's server request uses sensitive query parameters, so keep outbound URLs out of logs.

The first federated sign-in leaves the email and username unset. The identifier uses the verified pair `(provider, subject)`. Matching email addresses alone never link users. The saved operation determines the final action.

| Lookup by provider and subject | Continue (`FindOrCreate`) | Link (`FindOrLink`) |
| --- | --- | --- |
| Missing | Create user and mapping | Attach to the user stored in the intent |
| Found | Issue a token for the owner | Succeed if the owner matches, otherwise return 409 |

[SQLite](../internal/out/sqlite/provider.go) runs the shared lookup and any inserts in one immediate transaction. Each user can have one subject per provider. Trying to replace that subject also returns `409 identity_already_linked`. Successful links return a confirmation without a new token. Neither flow merges existing users or moves a subject.

[Migration v3](../internal/out/sqlite/linking_v3.sql) converts pending public operations to Continue and preserves their proofs and deadlines. A Link intent references an existing user. Deleting that user cancels pending links.

## Local email confirmation

The [local strategies](../internal/core/auth/iam/local/strategies/) use a typed registration input and a separate login input. Registration validates the optional username, email and repeated password, creates a local credential and requests confirmation. The [confirmation contract](../internal/core/auth/iam/local/confirmator.go) defines two steps. The [email strategy](../internal/core/auth/iam/local/strategies/email.go) sends the link on request and confirms the address when the user submits the confirmation form. The link is single-use. Confirmation updates the account and returns an error or success. Only the identifier returns an identity.

Login normalizes userfield as an email or username and checks confirmation before matching the stored password. See [the HTTP flow](probar-iam.md). The [SQLite test](../internal/out/sqlite/confirmation_test.go) exercises these steps with a simulated mailbox.

## Try it without provider credentials

```sh
go test -v ./internal/core/auth/iam/federated -run TestInitiator
go test -v ./internal/out/oauth -run TestGoogleCallbackAfterRestart
go test -v ./internal/out/sqlite -run TestOnlyLocalCredentialsCanConfirmEmail
go test -v ./internal/in/httpapi -run 'TestFederated|TestApple|TestCallback|TestLink'
```
