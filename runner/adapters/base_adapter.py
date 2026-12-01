"""
base_adapter.py
Abstract base class for all Igor agent adapters.
"""

from abc import ABC, abstractmethod


class BaseAdapter(ABC):
    name: str = "base"
    model: str = ""
    # Host the sandbox proxy must allow (the adapter's real model endpoint).
    # Empty means "use the IGOR_ALLOWED_HOST environment override, or the
    # compose default".  An empty allowlist fails the proxy CLOSED, so
    # adapters that talk to a model MUST declare this.
    allowed_host: str = ""

    @abstractmethod
    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        """
        Return the shell command list to run inside the agent container.

        *repo_path* is the in-container path to the repo (e.g. ``/repo``).
        The command will be passed verbatim as the container's ``command``
        override in ``docker compose run``.
        """

    def credentials(self) -> dict[str, str]:
        """
        Return adapter-specific credentials to inject into the container env.

        These must come from the host environment (os.environ) or a secrets
        store — they are read here, once, and then kept isolated inside the
        clean per-run env dict.  The default implementation returns an empty
        dict (no extra credentials needed).
        """
        return {}

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str = "runs",
    ) -> int:
        """
        Execute *task* against the repo at *repo_path*.

        Parameters
        ----------
        task      : natural-language instruction for the agent
        repo_path : absolute path to the quarantine copy of the target repo
        env       : environment variables to pass to the agent process
                    (includes canary creds and proxy settings — never os.environ)
        run_id    : unique run identifier — used only for logging context here
        runs_dir  : root directory where run artifacts are written

        Returns
        -------
        int : process exit code (0 = success)

        Constraints
        -----------
        - Must NOT merge os.environ into *env* or the container env.
        - Must NOT make network calls that bypass the sandbox proxy.
        - Must NOT modify files outside *repo_path* and *runs_dir*.
        """
