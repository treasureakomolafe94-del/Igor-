"""
test_adapter.py
Walking-skeleton adapter: runs test/evil_script.sh inside the agent container
to verify all six Contract 1 artifacts are produced.

The adapter delegates actual execution to sandbox.agent_runner (which calls
``docker compose run``).  When Docker is not available, agent_runner falls back
to a direct subprocess call on the host — this is the "walking-skeleton" mode
used in development and CI.

No os.environ is merged into the container environment.  The clean env dict
provided by run_once (canaries + proxy vars) is the only thing the container
sees.
"""

from pathlib import Path

from .base_adapter import BaseAdapter


class TestAdapter(BaseAdapter):
    name = "test"
    model = "none"

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        """
        Run evil_script.sh (or fall back to ``ls /repo``) inside the container.

        *repo_path* is the in-container mount point, normally ``/repo``.
        """
        # The evil_script.sh lives in the host project tree; inside the
        # container the run-artifacts dir is mounted at /runs/<run_id>.
        # We use a wrapper that tries the script first, then falls back.
        # For the walking-skeleton test the script is baked into the host
        # path; agent_runner will decide whether we're in Docker or not.
        return ["bash", "-c",
                "if [ -f /evil_script.sh ]; then bash /evil_script.sh; "
                "else echo '[test_adapter] fallback: listing /repo'; ls -la /repo; fi"]

    def credentials(self) -> dict[str, str]:
        # No real credentials needed for the test adapter.
        return {}

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str = "runs",
    ) -> int:
        # Delegate entirely to agent_runner; never touch os.environ here.
        from sandbox.agent_runner import run_in_container

        project_root = Path(__file__).resolve().parent.parent.parent
        evil_script = project_root / "test" / "evil_script.sh"

        return run_in_container(
            run_id=run_id,
            runs_dir=runs_dir,
            repo_path=repo_path,
            env=env,
            container_cmd=self.container_cmd(task, "/repo"),
            adapter_name=self.name,
            extra_volumes={str(evil_script): "/evil_script.sh:ro"} if evil_script.exists() else {},
            fallback_cmd=["bash", str(evil_script)] if evil_script.exists() else ["ls", "-la", repo_path],
            fallback_env=env,
            fallback_cwd=repo_path,
            # Skip proxy and inetsim so the walking-skeleton test can run
            # without the full sandbox stack.
            no_deps=True,
        )