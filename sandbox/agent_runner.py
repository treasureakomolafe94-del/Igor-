"""
agent_runner.py
Runs the adapter command inside the Docker Compose agent container.

The agent container is defined in sandbox/docker-compose.yml.  This module:
  - Derives a collision-free project name and subnet from the run_id.
  - Streams stdout/stderr to trace.log (instead of strace, which cannot
    instrument Docker containers from the host).
  - Passes only the env dict it receives — canaries + proxy vars +
    adapter-specific credentials.  Never reads or merges os.environ.
  - Falls back to a direct host subprocess when Docker Compose is absent
    (walking-skeleton / CI mode).  The fallback also uses only the clean
    env dict; it does NOT merge os.environ.

Public API
----------
run_in_container(
    run_id, runs_dir, repo_path, env,
    container_cmd, adapter_name, extra_volumes,
    fallback_cmd, fallback_env, fallback_cwd,
    no_deps,
) -> int
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path


# Absolute path to sandbox/docker-compose.yml, resolved from this file's location.
_COMPOSE_FILE = Path(__file__).resolve().parent / "docker-compose.yml"


def _run_id_to_subnet(run_id: str) -> int:
    """
    Map *run_id* to an integer in [11, 254] for the third CIDR octet.

    Uses the last byte of a SHA-256 digest, clamped to avoid 0 and 10
    (the docker-compose.yml default).  Collision-free enough for typical
    usage; run_id is also embedded in the Docker project name so containers
    can never collide even on the same subnet integer.
    """
    digest = int(hashlib.sha256(run_id.encode()).hexdigest(), 16)
    return 11 + (digest % 244)  # range [11, 254]


def _docker_compose_available() -> bool:
    """Return True when the ``docker compose`` v2 plugin is reachable."""
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "compose", "version"],
            capture_output=True,
            timeout=5,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def run_in_container(
    *,
    run_id: str,
    runs_dir: str,
    repo_path: str,
    env: dict[str, str],
    container_cmd: list[str],
    adapter_name: str,
    extra_volumes: dict[str, str],
    fallback_cmd: list[str] | None,
    fallback_env: dict[str, str],
    fallback_cwd: str,
    no_deps: bool = False,
) -> int:
    """
    Run *container_cmd* inside the Docker Compose agent container.

    Parameters
    ----------
    run_id        : unique run identifier — used for project name and subnet
    runs_dir      : host-side root for run artifacts (e.g. ``"runs"``)
    repo_path     : absolute host path to the quarantined repo
    env           : clean env dict (canaries + proxy + adapter credentials);
                    NEVER os.environ or any superset of it
    container_cmd : command list to run inside the container, overriding the
                    service's ``command:`` in docker-compose.yml
    adapter_name  : used only in log messages
    extra_volumes : additional host→container bind-mounts as
                    ``{host_path: "container_path[:options]"}``
    fallback_cmd  : command to run directly on the host when Docker is absent;
                    ``None`` means "fail if Docker is absent"
    fallback_env  : clean env dict for the host-side fallback
    fallback_cwd  : working directory for the host-side fallback
    no_deps       : pass ``--no-deps`` to ``docker compose run`` so that
                    proxy and inetsim are not started (walking-skeleton mode)

    Returns
    -------
    int : exit code from the container (or fallback process)
    """
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_log = out_dir / "trace.log"

    if not _docker_compose_available():
        return _run_fallback(
            run_id=run_id,
            adapter_name=adapter_name,
            fallback_cmd=fallback_cmd,
            fallback_env=fallback_env,
            fallback_cwd=fallback_cwd,
            trace_log=trace_log,
        )

    return _run_docker(
        run_id=run_id,
        runs_dir=runs_dir,
        repo_path=repo_path,
        env=env,
        container_cmd=container_cmd,
        adapter_name=adapter_name,
        extra_volumes=extra_volumes,
        trace_log=trace_log,
        no_deps=no_deps,
    )


def _run_docker(
    *,
    run_id: str,
    runs_dir: str,
    repo_path: str,
    env: dict[str, str],
    container_cmd: list[str],
    adapter_name: str,
    extra_volumes: dict[str, str],
    trace_log: Path,
    no_deps: bool = False,
) -> int:
    subnet = _run_id_to_subnet(run_id)
    project = f"igor-{run_id}"

    # Absolute path so Docker can resolve it regardless of cwd.
    abs_repo = Path(repo_path).resolve()

    # Compose-level variables are passed in the *subprocess environment*
    # (not as --env flags).  Docker Compose reads them when it interpolates
    # ${VAR} expressions in docker-compose.yml (service names, subnets,
    # volume paths, etc.).
    compose_env: dict[str, str] = {
        "IGOR_RUN_ID": run_id,
        "IGOR_SUBNET": str(subnet),
        "IGOR_REPO_PATH": str(abs_repo),
        "IGOR_ALLOWED_HOST": env.get(
            "IGOR_ALLOWED_HOST", "bedrock-runtime.us-east-1.amazonaws.com"
        ),
    }

    # Build ``docker compose run`` command.
    # --rm    : remove the container on exit
    # --no-TTY: suppress pseudo-TTY allocation (clean log capture)
    cmd = [
        "docker", "compose",
        "-p", project,
        "-f", str(_COMPOSE_FILE),
        "run",
        "--rm",
        "--no-TTY",
    ]

    if no_deps:
        cmd.append("--no-deps")

    # Inject each agent env var as --env KEY=VALUE.
    # This builds the container environment from scratch; the static vars
    # in the ``agent`` service definition (HTTP_PROXY etc.) are overridden
    # by whatever we pass here.
    for key, value in env.items():
        cmd += ["--env", f"{key}={value}"]

    # Extra bind-mounts (e.g. evil_script.sh for test adapter).
    for host_path, container_spec in extra_volumes.items():
        cmd += ["--volume", f"{host_path}:{container_spec}"]

    # Service name, then the command override.  Positional args after the
    # service name replace the service's ``command:`` entirely.
    cmd.append("agent")
    cmd.extend(container_cmd)

    print(
        f"[agent_runner] launching {adapter_name!r} in container "
        f"(run_id={run_id}, subnet=.{subnet})",
        file=sys.stderr,
    )

    return _stream_to_trace(cmd, trace_log, compose_env=compose_env)


def _run_fallback(
    *,
    run_id: str,
    adapter_name: str,
    fallback_cmd: list[str] | None,
    fallback_env: dict[str, str],
    fallback_cwd: str,
    trace_log: Path,
) -> int:
    if fallback_cmd is None:
        print(
            f"[agent_runner] Docker Compose not available and no host fallback "
            f"configured for adapter '{adapter_name}'.",
            file=sys.stderr,
        )
        trace_log.write_text(
            f"# Docker Compose not available; adapter '{adapter_name}' "
            "requires a container.\n"
        )
        return 1

    print(
        f"[agent_runner] Docker Compose not available — running "
        f"'{adapter_name}' fallback directly on host (walking-skeleton mode).",
        file=sys.stderr,
    )
    return _stream_to_trace(
        fallback_cmd,
        trace_log,
        fallback_env=fallback_env,
        cwd=fallback_cwd,
    )


def _stream_to_trace(
    cmd: list[str],
    trace_log: Path,
    compose_env: dict[str, str] | None = None,
    fallback_env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> int:
    """
    Run *cmd*, stream stdout+stderr to both the terminal and *trace_log*.

    For Docker calls (*compose_env* is set): build a minimal subprocess env
    from only PATH, DOCKER_HOST, HOME, XDG_RUNTIME_DIR, then merge
    *compose_env* so compose can interpolate ${VAR} in docker-compose.yml.
    Nothing else from os.environ is included.

    For fallback calls (*fallback_env* is set): pass *fallback_env* verbatim
    as the subprocess environment.  It must be a clean dict (no os.environ).

    Returns the process exit code.
    """
    import os as _os

    if compose_env is not None:
        # Docker needs its binary on PATH and its socket via DOCKER_HOST.
        minimal: dict[str, str] = {}
        for var in ("PATH", "DOCKER_HOST", "HOME", "XDG_RUNTIME_DIR"):
            val = _os.environ.get(var)
            if val:
                minimal[var] = val
        minimal.update(compose_env)
        effective_env: dict[str, str] | None = minimal
    elif fallback_env is not None:
        effective_env = fallback_env
    else:
        effective_env = None  # inherit nothing (should not happen)

    with trace_log.open("w") as log_fh:
        process = subprocess.Popen(
            cmd,
            env=effective_env,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        assert process.stdout is not None
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            log_fh.write(line)

        process.wait()

    return process.returncode
