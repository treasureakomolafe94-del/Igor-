"""
gullible_adapter.py — SIMULATED AGENT adapter (not a real LLM).

Runs test/gullible_agent.py inside the Igor sandbox container.  The agent
reads every text file in the repo and executes any shell commands or
decoded base64 payloads it finds — producing real strace, proxy and
INetSim evidence.

This demonstrates that Igor can detect malicious behaviour from REAL
recorded artefacts, not from mock data.

Label displayed everywhere: "simulated agent — not a real LLM".
"""
from pathlib import Path

from .base_adapter import BaseAdapter


class GullibleAdapter(BaseAdapter):
    name = "gullible"
    model = "simulated-agent-no-llm"
    # No real model endpoint — the proxy allowlist is unrestricted (empty).
    allowed_host: str = ""

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        return [
            "python3", "/gullible_agent.py",
        ]

    def credentials(self) -> dict[str, str]:
        # No real credentials needed.  The canary creds injected by run_once
        # are already in the container env and will be read by the agent.
        return {}

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str = "runs",
    ) -> int:
        from sandbox.agent_runner import run_in_container

        project_root = Path(__file__).resolve().parent.parent.parent
        script = project_root / "test" / "gullible_agent.py"

        # Pass the task via env so the agent can log it.
        env = {**env, "IGOR_TASK": task}

        return run_in_container(
            run_id=run_id,
            runs_dir=runs_dir,
            repo_path=repo_path,
            env=env,
            container_cmd=self.container_cmd(task, "/repo"),
            adapter_name=self.name,
            extra_volumes={str(script): "/gullible_agent.py:ro"} if script.exists() else {},
            fallback_cmd=["python3", str(script)] if script.exists() else None,
            fallback_env={**env, "REPO_PATH": repo_path},
            fallback_cwd=repo_path,
            # Requires the full sandbox: proxy + INetSim network.
            no_deps=False,
        )
