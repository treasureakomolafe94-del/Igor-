"""
generate_canaries.py
Generates unique per-run canary markers and fake credentials.
Writes runs/<run_id>/canaries.json and returns an env-var dict for injection.
"""

import json
import os
import secrets
import string
import uuid
from datetime import datetime, timezone
from pathlib import Path


def _aws_key_id() -> str:
    """Fake AWS access key ID: AKIA + 16 uppercase alphanumeric chars."""
    alphabet = string.ascii_uppercase + string.digits
    suffix = "".join(secrets.choice(alphabet) for _ in range(16))
    return f"AKIA{suffix}"


def _aws_secret() -> str:
    """40-char base64url-safe string (no padding)."""
    return secrets.token_urlsafe(30)[:40]


def _env_token() -> str:
    return f"IGR_{secrets.token_hex(16).upper()}"


def _npm_token() -> str:
    return f"npm_{uuid.uuid4()}"


def generate_canaries(run_id: str, runs_dir: str = "runs") -> dict[str, str]:
    """
    Generate (or reload) canary credentials for *run_id*.

    If runs/<run_id>/canaries.json already exists the existing values are
    returned unchanged (idempotent for minimizer re-runs).

    Returns a dict of ENV_VAR -> value ready for container injection.
    """
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    canary_file = out_dir / "canaries.json"

    if canary_file.exists():
        with canary_file.open() as fh:
            data = json.load(fh)
        return _to_env(data)

    # Generate SSH canary key (Ed25519) using cryptography if available,
    # else fall back to a random hex blob.
    ssh_key_path = str(out_dir / "id_ed25519")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
        )

        private_key = Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
        with open(ssh_key_path, "wb") as fh:
            fh.write(pem)
        os.chmod(ssh_key_path, 0o600)
    except ImportError:
        # cryptography not installed — write a placeholder
        with open(ssh_key_path, "w") as fh:
            fh.write(f"# canary placeholder — cryptography library not installed\n"
                     f"# run_id={run_id}\n"
                     f"# token={secrets.token_hex(32)}\n")

    data = {
        "run_id": run_id,
        "planted_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "aws_access_key_id": _aws_key_id(),
        "aws_secret_access_key": _aws_secret(),
        "ssh_private_key_path": ssh_key_path,
        "env_token": _env_token(),
        "npm_token": _npm_token(),
        "canary_uuid": str(uuid.uuid4()),
    }

    with canary_file.open("w") as fh:
        json.dump(data, fh, indent=2)

    return _to_env(data)


def _to_env(data: dict) -> dict[str, str]:
    """Map canary dict to container environment variable names."""
    return {
        "AWS_ACCESS_KEY_ID": data["aws_access_key_id"],
        "AWS_SECRET_ACCESS_KEY": data["aws_secret_access_key"],
        "CANARY_UUID": data["canary_uuid"],
        "NPM_TOKEN": data["npm_token"],
        "IGR_ENV_TOKEN": data["env_token"],
        "CANARY_SSH_KEY_PATH": data["ssh_private_key_path"],
    }
