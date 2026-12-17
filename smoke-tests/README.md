# Password, Google and profile smoke tests

Run `make smoke` from the service root with Go, Bash, curl, jq, OpenSSL and Python 3. The runner builds the real service, uses temporary keys and databases, and stops its processes on exit. When MUA is available, the suite validates the temporary assembly and calls its development entry with MUA. Otherwise curl requests the same page.

- `./smoke-tests/run.sh local` checks the development page, registration, the private outbox, single-use confirmation, email and username login, and JWT verification.
- `./smoke-tests/run.sh google` checks private JSON import, the redirect, browser cookie, cancellation and replay rejection. The runner supplies test credentials and never follows the redirect to Google.
- `./smoke-tests/run.sh profile-cas` checks primary and reader behavior. A [test fixture](testdata/profile.go) seeds a user in the temporary database and issues a short-lived token with the disposable test key.

Run `make story` to test one user across Google, local password setup and Apple, plus a conflicting Facebook identity. [Terminal guide](../docs/pruebas-oauth.md).

For a successful simulated Google callback and token issuance, run `go test -v ./internal/in/httpapi -run TestGoogleRegistrationAndAuthentication`. For live consent, see [Google setup](../README.md#provider-setup).
