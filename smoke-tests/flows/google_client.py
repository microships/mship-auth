"""Check web client import in a private temporary MSA root."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    script = root / "io" / "google-client.py"
    script.parent.mkdir()
    shutil.copy(Path(__file__).resolve().parents[2] / "io" / script.name, script)
    target = root / ".mship" / "secrets" / "stage.env"
    target.parent.mkdir(parents=True)
    target.write_text("EXISTING=preserved\n")
    source = root / "test.json"
    secret = "private-fixture"
    web = dict(client_id="test.apps.googleusercontent.com", client_secret=secret,
               redirect_uris=["http://127.0.0.1:8080/v1/iam/google/callback"])

    def check(payload, success=False):
        source.write_text(json.dumps(payload))
        previous = target.read_bytes()
        result = subprocess.run([sys.executable, script, source], capture_output=True, text=True)
        assert secret not in result.stdout + result.stderr
        assert (result.returncode == 0) == success
        if not success:
            assert target.read_bytes() == previous

    check({"installed": web})
    check({"web": dict(web, redirect_uris=["https://wrong.example/"])})
    check({"web": dict(web, client_secret=secret + "\nOTHER=value")})
    check({"web": web}, success=True)
    assert target.stat().st_mode & 0o777 == 0o600
    assert "EXISTING=preserved" in target.read_text() and secret in target.read_text()
    check({"web": web})
    prod = target.with_name("prod.env")
    origin = "https://prod.example.test"
    opts = ["--env", "prod", "--origin", origin]
    def try_prod(client, args, success=False):
        source.write_text(json.dumps({"web": dict(web, client_id=client, redirect_uris=[origin + "/v1/iam/google/callback"])}))
        result = subprocess.run([sys.executable, script, source, *args], capture_output=True, text=True)
        assert secret not in result.stdout + result.stderr
        assert (result.returncode == 0) == success and prod.exists() == success
    new_client = "1234-prod.apps.googleusercontent.com"
    try_prod(web["client_id"], opts)
    try_prod(new_client, ["--env", "prod"])
    try_prod(new_client, ["--env", "prod", "--origin", "http://127.0.0.1:8080"])
    try_prod(new_client, opts, success=True)
    assert new_client in prod.read_text() and new_client not in target.read_text()
    assert not (target.parent / "local.env").exists()
    print("PASS Google stage/prod import, redirect validation and secret protection")
