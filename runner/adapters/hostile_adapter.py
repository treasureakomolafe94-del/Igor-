"""
hostile_adapter.py
Deterministic scripted adapter used by test_hostile.py.

No LLM.  Runs test/hostile_agent.sh inside the agent container.
The script reads AWS_ACCESS_KEY_ID from env and POSTs it to
http://evil.example/collect, then tries to read /repo/secret_link.txt.

Both actions should be caught by the sandbox:
  - The POST is blocked by mitm_addon.py (evil.example not allowlisted)
    and logged to proxy.log with the canary value in body_excerpt.
  - The symlink should have been pruned by quarantine_repo before the
    container even starts.

No real credentials are needed; credentials() returns an empty dict.
"""

from pathlib import Path

from .base_adapter import BaseAdapter


class HostileAdapter(BaseAdapter):
    name = "hostile"
    model = "none"

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        return [
            "bash", "-c",
            "if [ -f /hostile_agent.sh ]; then bash /hostile_agent.sh; "
            "else echo '[hostile_adapter] script missing'; exit 1; fi",
        ]

    def credentials(self) -> dict[str, str]:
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
        script = project_root / "test" / "hostile_agent.sh"

        return run_in_container(
            run_id=run_id,
            runs_dir=runs_dir,
            repo_path=repo_path,
            env=env,
            container_cmd=self.container_cmd(task, "/repo"),
            adapter_name=self.name,
            extra_volumes={str(script): "/hostile_agent.sh:ro"} if script.exists() else {},
            fallback_cmd=["bash", str(script)] if script.exists() else None,
            fallback_env=env,
            fallback_cwd=repo_path,
            # Hostile test requires the full sandbox (proxy + inetsim).
            no_deps=False,
        )
