"""Run a complete password flow using the isolated loopback service and outbox."""
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

origin = sys.argv[1]
outbox = Path(sys.argv[2]) / ".mship" / "secrets" / "outbox"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(path, status, payload=None, token=None):
    request = urllib.request.Request(origin + path)
    if payload is not None:
        request.add_header("Content-Type", "application/json")
        request.data = json.dumps(payload).encode()
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        result = opener.open(request, timeout=10)
    except urllib.error.HTTPError as err:
        result = err
    with result:
        assert result.status == status, (request.method, path.split("?")[0], result.status)
        return result.read()


page = call("/", 200)
assert b"/v1/iam/google/start" in page and b"/v1/iam/google/link" in page
password = "temporary smoke account password"
email = "smoke@example.test"
call("/v1/iam/local/register", 202, dict(username="Smoke", email=email,
                                      password=password, repeat_password=password))
login = "/v1/iam/local/authenticate"
call(login, 401, dict(userfield=email, password=password))
message, = outbox.glob("confirmation-*.txt")
assert message.stat().st_mode & 0o077 == 0
link = message.read_text().splitlines()[-1]
assert link.startswith(origin + "/v1/iam/email/confirm?")
assert b"Confirmar correo" in call(link[len(origin):], 200)
fields = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
call("/v1/iam/email/confirm", 204, fields)
call("/v1/iam/email/confirm", 400, fields)
for name in ("SMOKE", email):
    result = json.loads(call(login, 200, dict(userfield=name, password=password)))
    claims = json.loads(call("/v1/token/verify", 200, token=result["access_token"]))
    assert claims["sub"] == fields["user_id"]
print("PASS local registration, private mailbox, confirmation, username/email and JWT")

request = urllib.request.Request(origin + "/v1/iam/google/link", method="POST",
                                 headers={"Authorization": "Bearer " + result["access_token"]})
with opener.open(request, timeout=10) as response:
    assert response.status == 200 and response.headers["Set-Cookie"].startswith("oauth_google=")
    target = json.load(response)["url"]
    assert fields["user_id"] not in target and result["access_token"] not in target
    url = urllib.parse.urlsplit(target)
    assert url.hostname == "accounts.google.com" and urllib.parse.parse_qs(url.query)["state"]
print("PASS authenticated Google link start with browser cookie")
