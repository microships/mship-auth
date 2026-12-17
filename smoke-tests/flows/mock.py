"""Run both legs of the mock login without allowing any outbound redirects."""
import http.client
import json
import sys
from urllib.parse import urlsplit

origin = urlsplit(sys.argv[1])
conn = http.client.HTTPConnection(origin.netloc, timeout=5)


def request(method, path, status, **headers):
    conn.request(method, path, headers=headers)
    res = conn.getresponse()
    data = res.read()
    assert res.status == status, (method, path.split("?")[0], res.status)
    return res.headers, data


for name in ("apple", "facebook"):
    for method, action in (("GET", "start"), ("POST", "link"),
                           ("POST" if name == "apple" else "GET", "callback")):
        request(method, f"/v1/iam/{name}/{action}", 404)

owners = set()
for _ in range(2):
    headers, _ = request("GET", "/v1/iam/google/start", 303)
    redirect = urlsplit(headers["Location"])
    assert redirect.netloc == origin.netloc and redirect.path == "/v1/iam/google/callback"
    cookie = headers["Set-Cookie"].split(";")[0]
    path = redirect.path + "?" + redirect.query
    _, body = request("GET", path, 200, Cookie=cookie)
    access = json.loads(body)
    owners.add(access["user_id"])
    _, claims = request("GET", "/v1/token/verify", 200, Authorization="Bearer " + access["access_token"])
    assert json.loads(claims)["sub"] == access["user_id"]
    request("GET", path, 401, Cookie=cookie)

assert len(owners) == 1
print("PASS mock Google login, same user, replay rejection and hidden Apple/Facebook routes")
