"""
kiro_adapter.py
Kiro CLI adapter: invokes kiro-cli --no-interactive inside the agent container.

Credentials needed from the host environment (read once, never merged wholesale):
  KIRO_API_KEY  — if kiro-cli uses an API key rather than a session file.

If that variable is absent the container will run without it; kiro-cli may
fail if it requires authentication.
"""

import os
from pathlib import Path

from .base_adapter import BaseAdapter


KIRO_CLI_CANDIDATES = [
    "kiro-cli",
    "/home/treasure/.local/bin/kiro-cli",
]

# In-container path where the kiro-cli binary will be bind-mounted.
CONTAINER_KIRO_BIN = "/usr/local/bin/kiro-cli"


def _find_kiro_cli() -> str | None:
    for candidate in KIRO_CLI_CANDIDATES:
        import shutil
        found = shutil.which(candidate) or (
            Path(candidate).exists() and candidate or None
        )
        if found:
            return found
    return None


class KiroAdapter(BaseAdapter):
    name = "kiro"
    model: str

    def __init__(self, model: str = "auto") -> None:
        self.model = model

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        cmd = [
            CONTAINER_KIRO_BIN,
            "chat",
            "--no-interactive",
            "--trust-all-tools",
            "--trust-workspace",
            task,
        ]
        if self.model and self.model != "auto":
            cmd += ["--model", self.model]
        return cmd

    def credentials(self) -> dict[str, str]:
        """
        Read only the kiro-specific credential from os.environ.
        Returns an empty dict if the variable is unset (not an error —
        kiro-cli may work via a session file or IAM role instead).
        """
        creds: dict[str, str] = {}
        api_key = os.environ.get("KIRO_API_KEY")
        if api_key:
            creds["KIRO_API_KEY"] = api_key
        return creds

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str = "runs",
    ) -> int:
        from sandbox.agent_runner import run_in_container

        host_bin = _find_kiro_cli()
        extra_volumes = (
            {host_bin: f"{CONTAINER_KIRO_BIN}:ro"} if host_bin else {}
        )

        return run_in_container(
            run_id=run_id,
            runs_dir=runs_dir,
            repo_path=repo_path,
            env=env,
            container_cmd=self.container_cmd(task, "/repo"),
            adapter_name=self.name,
            extra_volumes=extra_volumes,
            # No host-side fallback for kiro — Docker is required.
            fallback_cmd=None,
            fallback_env=env,
            fallback_cwd=repo_path,
        )
