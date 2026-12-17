"""Save Cloudflare credentials for make stage-local in the private stage profile."""
import getpass
import os
from pathlib import Path
import re
import tempfile
import warnings

PROFILE = Path(__file__).resolve().parents[1] / ".mship/secrets/stage.env"
FIELD = re.compile(r"^\s*(?:export\s+)?AUTH_CF_(ACCOUNT_ID|EMAIL_TOKEN|FROM)\s*=\s*(.*)$")


def configure(target):
    if target.is_symlink() or not target.is_file():
        raise SystemExit("Se requiere un archivo de stage normal. Ejecutá make init-stage.")
    lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    keep, saved = [], {}
    for line in lines:
        match = FIELD.match(line)
        if match:
            saved[match[1]] = match[2].strip().strip("\"'")
        else:
            keep.append(line)

    previous = saved.get("ACCOUNT_ID", "")
    prompt = "Account ID de Cloudflare" + (" (Enter conserva el actual)" if previous else "")
    account = input(prompt + ": ").strip() or previous
    if not re.fullmatch(r"[a-fA-F0-9]{32}", account):
        raise SystemExit("El Account ID debe tener 32 caracteres hexadecimales.")
    sender = saved.get("FROM") or input("Remitente autorizado en Cloudflare: ").strip()
    if not re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", sender):
        raise SystemExit("Revisá AUTH_CF_FROM en el perfil de stage.")
    print(f"Remitente de prueba: {sender}")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass("Token de Cloudflare (oculto): ").strip()
    if not re.fullmatch(r"[a-zA-Z0-9._=-]+", token):
        raise SystemExit("Token vacío o inválido. Pegá solo el valor del token.")

    # Replace the entire profile only after both inputs have passed validation.
    fd, tmp = tempfile.mkstemp(dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.writelines(keep)
            if keep and not keep[-1].endswith("\n"):
                out.write("\n")
            out.write(f"AUTH_CF_ACCOUNT_ID={account}\nAUTH_CF_EMAIL_TOKEN={token}\nAUTH_CF_FROM={sender}\n")
        os.replace(tmp, target)
    finally:
        Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        configure(PROFILE)
    except (KeyboardInterrupt, EOFError, getpass.GetPassWarning):
        raise SystemExit("\nConfiguración cancelada. Usá una terminal interactiva.")
    except OSError:
        raise SystemExit("No se pudo actualizar el perfil de stage. Revisá los permisos.")
    print("Credenciales guardadas en .mship/secrets/stage.env. Iniciá con make stage-local.")
