#!/usr/bin/env python3
"""Install the Google OAuth web client export into a stage or production MSA profile."""
import argparse
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

LOOPBACK = "http://127.0.0.1:8080"


def callback(env, origin):
    if not origin:
        if env == "prod":
            raise SystemExit("Indicá --origin https://tu-dominio para prod.")
        origin = LOOPBACK
    url = urlsplit(origin)
    if not (env == "stage" and origin == LOOPBACK) and (
        url.scheme != "https" or not url.hostname or url.username is not None
        or url.query or url.fragment or url.path not in ("", "/")
    ):
        raise SystemExit("Se requiere un origen HTTPS sin ruta para este entorno.")
    return origin.rstrip("/") + "/v1/iam/google/callback"


def install(source, target, redirect):
    try:
        web = json.loads(source.read_text(encoding="utf-8"))["web"]
        client, secret = web["client_id"], web["client_secret"]
        redirects = web["redirect_uris"]
    except (KeyError, ValueError, TypeError):
        raise SystemExit("Descargá el JSON de un cliente OAuth web con redirección y secreto.")
    if not isinstance(redirects, list) or redirect not in redirects:
        raise SystemExit("Falta la URI autorizada " + redirect)
    if not isinstance(client, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com", client):
        raise SystemExit("El ID de cliente web no tiene el formato esperado.")
    if not isinstance(secret, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", secret):
        raise SystemExit("El secreto está vacío o tiene un formato inesperado.")
    other = target.with_name("stage.env" if target.name == "prod.env" else "prod.env")
    if other.is_file():
        existing = re.search(r"(?m)^\s*(?:export\s+)?GOOGLE_CLIENT_ID\s*=\s*(\S+)", other.read_text())
        if existing:
            previous = existing[1].strip("\"'")
            # Reject exact client reuse and conventional IDs sharing a project number.
            project, _, _ = client.partition("-")
            if previous == client or (project.isdigit() and previous.startswith(project + "-")):
                raise SystemExit("Stage y prod requieren proyectos de Google distintos.")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if target.is_symlink():
        raise SystemExit("El archivo de destino es un enlace simbólico.")
    current = target.read_text() if target.exists() else ""
    if re.search(r"(?m)^\s*(?:export\s+)?GOOGLE_CLIENT_(?:ID|SECRET)\s*=", current):
        raise SystemExit("Ya hay una configuración de Google en el perfil. Se mantiene intacta.")
    fd, tmp = tempfile.mkstemp(dir=target.parent)
    try:
        with os.fdopen(fd, "w") as out:
            out.write(current.rstrip() + "\n")
            out.write(f"GOOGLE_CLIENT_ID={client}\nGOOGLE_CLIENT_SECRET={secret}\n")
        os.replace(tmp, target)
    finally:
        Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("json", type=Path)
    parser.add_argument("--env", choices=("stage", "prod"), default="stage")
    parser.add_argument("--origin", help="Origen HTTPS autorizado. Obligatorio para prod.")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        install(args.json, root / ".mship/secrets" / (args.env + ".env"), callback(args.env, args.origin))
    except OSError as exc:
        raise SystemExit("No se pudo instalar el cliente. Revisá la ruta y los permisos. " + exc.strerror)
    print(f"Google configurado en el perfil {args.env}. Reiniciá el servicio para cargarlo.")
