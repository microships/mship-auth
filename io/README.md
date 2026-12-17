# HTTP requests

Use Bash, curl and jq. Set `AUTH_BASE_URL` to override `http://127.0.0.1:8082`.

```sh
./io/request.sh provider-start google -- --include
./io/request.sh provider-start google register -- --include
./io/request.sh provider-start google authenticate -- --include
```

Use `google`, `facebook` or `apple` as the provider for any of these commands. The helper sends Apple callbacks as URL-encoded POST requests and Google and Facebook callbacks as GET requests. For a live sign-in, follow [provider setup](../README.md#provider-setup) in a browser so the callback has the original cookie. A callback uses the state and code from that attempt.

```sh
./io/request.sh provider-callback google "$STATE" "$CODE" -- --cookie "$COOKIE_JAR"
./io/request.sh jwks
AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh token-verify
AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh profile-read -- --include
AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh profile-update 'Lucas' "$ETAG"
```

To inspect a protected link start, run `AUTH_ACCESS_TOKEN="$ACCESS_TOKEN" ./io/request.sh provider-link google`. For a complete flow use the [browser example](../docs/probar-iam.md#vincular-otra-cuenta) so the original cookie is available on callback.

Use the exact ETag from the profile read, including the quotation marks. Send updates to the primary.
