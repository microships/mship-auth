"""Exercise the private stage profile with dummy values in the smoke-test workspace."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
work = Path(sys.argv[1])
configure = runpy.run_path(str(root / "io/stage-mail.py"))["configure"]
profile = work / ".mship/secrets/stage.env"
shutil.copy(root / ".mship/configs/plugs/stage.toml", work / ".mship/configs/plugs")
shutil.copy(root / "Makefile", work)
shutil.copy(work / "signing.pem", profile.parent / "stage-signing.pem")
original = ("GOOGLE_CLIENT_SECRET=google-secret\nGOOGLE_CLIENT_ID=smoke-client\n"
            "AUTH_SIGNING_KEY_FILE=.mship/secrets/stage-signing.pem\nAUTH_TOKEN_AUDIENCE=smoke\n")
profile.write_text(original)
profile.chmod(0o600)

# Use the already compiled service for make's configuration checks, never launch a server.
bin_dir = work / "bin"
bin_dir.mkdir()
go = bin_dir / "go"
go.write_text('''#!/bin/sh
[ "$*" = "run ./cmd/mship-auth -check" ] || exit 1
# Changing the delivery adapter must not switch stage-local's user database.
[ "${AUTH_DB_PATH:-auth-stage.db}" = auth-stage.db ] || exit 1
[ "${AUTH_PROFILE_DB_PATH:-auth-profiles-stage.db}" = auth-profiles-stage.db ] || exit 1
[ "${AUTH_TOKEN_AUDIENCE:-smoke}" = smoke ] || exit 1
exec ./mship-auth -check
''')
go.chmod(0o700)


def check(expected, target="check-stage-local"):
    proc = subprocess.run(["make", target], cwd=work, capture_output=True, text=True,
                          env={"PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]})
    output = proc.stdout + proc.stderr
    assert "fixture-token" not in output and "google-secret" not in output
    assert (proc.returncode == 0) == bool(expected)
    if expected:
        assert "Confirmation sender: " + expected in output


def save(account, token):
    with patch("builtins.input", side_effect=[account, "auth@example.test"]), patch("getpass.getpass", return_value=token):
        configure(profile)


check("mail.Outbox")
save("a" * 32, "fixture-token-1")
check("*mail.Cloudflare")
check("mail.Outbox", "check-stage-outbox")
save("", "fixture-token-2")
data = profile.read_text()
assert "AUTH_CF_FROM=auth@example.test" in data
assert data.startswith(original) and "AUTH_CF_ACCOUNT_ID=" + "a" * 32 in data
assert data.count("AUTH_CF_EMAIL_TOKEN=") == 1 and "fixture-token-2" in data and "fixture-token-1" not in data
assert profile.stat().st_mode & 0o777 == 0o600
for args in [("wrong", "fixture-token"), ("", ""), ("", "bad\nOTHER=x")]:
    try:
        save(*args)
    except SystemExit:
        assert profile.read_text() == data
    else:
        raise AssertionError("accepted invalid credentials")
profile.write_text(original + "AUTH_CF_FROM=auth@example.test\n")
check(None)
print("PASS stage mail configuration, rotation, isolation and private file permissions")
