"""
agent_runner.py
Runs the adapter command inside the Docker Compose agent container.

The agent container is defined in sandbox/docker-compose.yml.  This module:
  - Derives a collision-free project name and subnet from the run_id.
  - Streams stdout/stderr to trace.log (instead of strace, which cannot
    instrument Docker containers from the host).
  - Passes only the env dict it receives — canaries + proxy vars +
    adapter-specific credentials.  Never reads or merges os.environ.
  - Writes credentials to a mode-600 env file and passes it via
    ``--env-file`` so secrets never appear on the process command line.
  - Tears down the entire compose project (containers + networks) in a
    finally block so no igor-* resources are left behind after a run,
    even if the run fails.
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
import os
import shutil
import subprocess
import sys
import tempfile
import threading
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


def _make_compose_base_cmd(project: str) -> list[str]:
    """Return the common ``docker compose -p <project> -f <file>`` prefix."""
    return [
        "docker", "compose",
        "-p", project,
        "-f", str(_COMPOSE_FILE),
    ]


def _compose_down(project: str, compose_env: dict[str, str]) -> None:
    """
    Tear down all containers and networks for *project*.

    ``docker compose down --volumes --remove-orphans`` removes containers,
    anonymous volumes, and both named networks (igor_net and egress).
    Errors are logged but never re-raised so the caller's finally block
    always completes.
    """
    cmd = _make_compose_base_cmd(project) + [
        "down", "--volumes", "--remove-orphans",
    ]
    try:
        subprocess.run(
            cmd,
            env=_build_minimal_env_for_docker(compose_env),
            check=False,
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001
        print(
            f"[agent_runner] compose down failed for project {project!r}: {exc}",
            file=sys.stderr,
        )


def _build_minimal_env_for_docker(compose_env: dict[str, str]) -> dict[str, str]:
    """
    Build the minimal subprocess environment for any docker compose call.

    Keeps only PATH, DOCKER_HOST, HOME, XDG_RUNTIME_DIR from os.environ,
    then overlays the compose interpolation variables.  Nothing else from
    the host environment is forwarded.
    """
    minimal: dict[str, str] = {}
    for var in ("PATH", "DOCKER_HOST", "HOME", "XDG_RUNTIME_DIR"):
        val = os.environ.get(var)
        if val:
            minimal[var] = val
    minimal.update(compose_env)
    return minimal


def _ensure_mitm_ca(ca_dir: Path) -> Path:
    """
    Ensure *ca_dir* contains a mitmproxy CA certificate.

    If the cert is already present (from a previous run) it is reused, so
    the agent container trusts the same CA across runs without needing a new
    cert each time.

    If the cert is absent we start a short-lived mitmdump instance to
    generate it, then kill it immediately.  The generated cert file is at
    ``ca_dir/mitmproxy-ca-cert.pem``.

    Returns *ca_dir* (absolute path, created if needed).
    """
    ca_dir.mkdir(parents=True, exist_ok=True)
    cert_pem = ca_dir / "mitmproxy-ca-cert.pem"
    if cert_pem.exists():
        return ca_dir.resolve()

    print(
        "[agent_runner] mitmproxy CA cert not found — generating …",
        file=sys.stderr,
    )
    # Run mitmdump for a moment inside a throw-away container so it
    # generates the CA keypair into ca_dir, then stop it.
    minimal: dict[str, str] = {}
    for var in ("PATH", "DOCKER_HOST", "HOME", "XDG_RUNTIME_DIR"):
        val = os.environ.get(var)
        if val:
            minimal[var] = val

    gen_cmd = [
        "docker", "run", "--rm",
        "-v", f"{ca_dir.resolve()}:/root/.mitmproxy",
        "mitmproxy/mitmproxy:latest",
        "python3", "-c",
        (
            "from mitmproxy.certs import CertStore; "
            "from pathlib import Path; "
            "CertStore.create_store(Path('/root/.mitmproxy'), 'mitmproxy', 2048, None); "
            "print('CA generated')"
        ),
    ]
    try:
        subprocess.run(gen_cmd, env=minimal, check=True, timeout=60, capture_output=True)
        print("[agent_runner] mitmproxy CA cert generated.", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(
            f"[agent_runner] failed to pre-generate mitmproxy CA: {exc}\n"
            "The proxy will generate it on first startup instead.",
            file=sys.stderr,
        )
    return ca_dir.resolve()


def _write_env_file(env: dict[str, str], directory: Path) -> Path:
    """
    Write *env* to a mode-600 file in *directory* and return its path.

    Each line is ``KEY=VALUE``.  Docker's env-file format is line-based and
    does NOT unescape anything, so a literal newline in a value would
    corrupt the file and silently truncate the variable — reject such
    values loudly instead.  (The SSH canary PEM is pre-escaped as \\n by
    generate_canaries and un-escaped by the container entrypoint.)
    """
    env_file = directory / "agent.env"
    lines = []
    for key, value in env.items():
        if "\n" in value:
            raise ValueError(
                f"env var {key!r} contains a newline; the Docker env-file "
                "format is line-based — pre-escape it (see generate_canaries)"
            )
        lines.append(f"{key}={value}\n")
    env_file.write_text("".join(lines))
    env_file.chmod(0o600)
    return env_file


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

    Writes ``runs/<run_id>/sandbox-mode`` recording how the agent actually
    ran: ``docker`` (full sandbox) or ``fallback`` (host subprocess, no
    network isolation, no proxy, no inetsim).  The monitor reads this file:
    a fallback run MUST NOT be reported as a normal scan.
    """
    out_dir = Path(runs_dir) / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_log = out_dir / "trace.log"

    docker_ok = _docker_compose_available()

    if not docker_ok:
        rc = _run_fallback(
            run_id=run_id,
            adapter_name=adapter_name,
            fallback_cmd=fallback_cmd,
            fallback_env=fallback_env,
            fallback_cwd=fallback_cwd,
            trace_log=trace_log,
        )
        # Record the mode AFTER the run: it says how the agent ACTUALLY ran
        # (the old code wrote "docker" merely because compose existed).
        (out_dir / "sandbox-mode").write_text("fallback\n")
        return rc

    rc = _run_docker(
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
    (out_dir / "sandbox-mode").write_text("docker\n")
    return rc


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
    out_dir = trace_log.parent

    # Absolute path so Docker can resolve it regardless of cwd.
    abs_repo = Path(repo_path).resolve()

    # Scratch directory: a separate host dir bind-mounted into the agent
    # container at /scratch.  The agent can write here freely; it has no
    # access to the run-artifacts dir (trace.log, proxy.log, canaries.json).
    # Always reset: a re-run of the same run_id (minimizer replay) must not
    # see the previous invocation's scratch contents.
    scratch_dir = out_dir / "scratch"
    if scratch_dir.exists():
        shutil.rmtree(scratch_dir, ignore_errors=True)
    scratch_dir.mkdir(parents=True, exist_ok=True)
    # The agent runs as root with cap_drop ALL (no DAC override), so a
    # host-user-owned 0755 scratch dir is unwritable inside the container.
    # /scratch holds only disposable agent output (strace.out etc.).
    try:
        os.chmod(scratch_dir, 0o777)
    except OSError:
        pass

    # Ensure the mitmproxy CA certificate exists before starting the proxy.
    # The CA dir defaults to sandbox/proxy/ca/ (relative to this file).
    # On first proxy startup mitmproxy generates the cert; we pass the dir
    # as IGOR_MITM_CA_DIR so docker-compose.yml can mount it into both the
    # proxy container (as ~/.mitmproxy) and the agent container (read-only).
    mitm_ca_dir = _ensure_mitm_ca(Path(__file__).resolve().parent / "proxy" / "ca")

    # Compose-level variables are passed in the *subprocess environment*
    # (not as --env flags).  Docker Compose reads them when it interpolates
    # ${VAR} expressions in docker-compose.yml (service names, subnets,
    # volume paths, etc.).
    compose_env: dict[str, str] = {
        "IGOR_RUN_ID": run_id,
        "IGOR_SUBNET": str(subnet),
        "IGOR_REPO_PATH": str(abs_repo),
        "IGOR_SCRATCH_PATH": str(scratch_dir.resolve()),
        # Absolute host path of the runs tree, so a custom --runs-dir is
        # honoured by the proxy/inetsim volume mounts (they used to be
        # hardcoded to <repo>/runs regardless of the caller's runs_dir).
        "IGOR_RUNS_HOST_DIR": str(Path(runs_dir).resolve()),
        "IGOR_ALLOWED_HOST": env.get(
            "IGOR_ALLOWED_HOST", "bedrock-runtime.us-east-1.amazonaws.com"
        ),
        "IGOR_MITM_CA_DIR": str(mitm_ca_dir),
        "IGOR_MITM_CA_CERT": str(mitm_ca_dir / "mitmproxy-ca-cert.pem"),
        # Proxy address by pinned IP: the agent's only resolver is INetSim,
        # which answers the name "proxy" with its own IP (nothing listens
        # on 8080 there), so the service name is unusable.
        "IGOR_PROXY_ADDR": f"172.30.{subnet}.2:8080",
        # Pass the host user's UID so the inetsim container writes log files
        # owned by the host user rather than root.
        "IGOR_HOST_UID": str(os.getuid()),
    }

    # Write agent credentials/env to a mode-600 temp file so they never
    # appear on the command line.  Use a temp dir outside the run dir so
    # the file is cleaned up even if _stream_to_trace raises.
    env_tmpdir = Path(tempfile.mkdtemp(prefix=f"igor-env-{run_id}-"))
    try:
        env_file = _write_env_file(env, env_tmpdir)

        # Build ``docker compose run`` command.
        # --rm             : remove the container on exit
        # --no-TTY         : suppress pseudo-TTY allocation (clean log capture)
        # --env-from-file  : load agent env from the mode-600 file; never KEY=VALUE
        cmd = _make_compose_base_cmd(project) + [
            "run",
            "--rm",
            "--no-TTY",
            "--env-from-file", str(env_file),
        ]

        if no_deps:
            cmd.append("--no-deps")

        # Extra bind-mounts (e.g. evil_script.sh for test adapter).
        for host_path, container_spec in extra_volumes.items():
            cmd += ["--volume", f"{host_path}:{container_spec}"]

        # Service name, then the command override.  Positional args after the
        # service name replace the service's ``command:`` entirely.
        cmd.append("agent")
        cmd.extend(container_cmd)

        # Build the agent image (cached after the first build) BEFORE the
        # run: ``docker compose run`` only builds when the tag is missing,
        # so a changed Dockerfile would otherwise silently reuse a stale
        # image (this cost a full debugging round on the smoke run).
        build_cmd = _make_compose_base_cmd(project) + ["build", "agent"]
        try:
            subprocess.run(
                build_cmd,
                env=_build_minimal_env_for_docker(compose_env),
                check=False,
                timeout=300,
                capture_output=True,
            )
        except subprocess.TimeoutExpired:
            print("[agent_runner] agent image build timed out; using existing",
                  file=sys.stderr)

        print(
            f"[agent_runner] launching {adapter_name!r} in container "
            f"(run_id={run_id}, subnet=.{subnet})",
            file=sys.stderr,
        )

        try:
            return _stream_to_trace(cmd, trace_log, compose_env=compose_env)
        finally:
            # Always tear down the entire project so no igor-* containers or
            # networks linger after the run, even on failure.
            print(
                f"[agent_runner] tearing down compose project {project!r}",
                file=sys.stderr,
            )
            _compose_down(project, compose_env)
    finally:
        # Remove the mode-600 env file regardless of outcome.
        shutil.rmtree(env_tmpdir, ignore_errors=True)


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
    timeout_s: int = 900,
) -> int:
    """
    Run *cmd*, stream stdout+stderr to both the terminal and *trace_log*.

    For Docker calls (*compose_env* is set): build a minimal subprocess env
    from only PATH, DOCKER_HOST, HOME, XDG_RUNTIME_DIR, then merge
    *compose_env* so compose can interpolate ${VAR} in docker-compose.yml.
    Nothing else from os.environ is included.

    For fallback calls (*fallback_env* is set): pass *fallback_env* verbatim
    as the subprocess environment.  It must be a clean dict (no os.environ).

    *timeout_s* is a hard watchdog: an agent that never exits (a hostile
    hang) is killed and the run recorded with its signal exit code, so a
    wedged run cannot hold a scan open forever.

    Returns the process exit code.
    """
    if compose_env is not None:
        effective_env: dict[str, str] | None = _build_minimal_env_for_docker(
            compose_env
        )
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

        watchdog_fired = [False]

        def _watchdog() -> None:
            watchdog_fired[0] = True
            try:
                process.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout_s, _watchdog)
        timer.daemon = True
        timer.start()
        try:
            assert process.stdout is not None
            for line in process.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                log_fh.write(line)
            process.wait()
        finally:
            timer.cancel()

        if watchdog_fired[0]:
            log_fh.write(f"\n[agent_runner] WATCHDOG: run exceeded {timeout_s}s and was killed\n")
            sys.stderr.write(
                f"[agent_runner] WATCHDOG: run exceeded {timeout_s}s and was killed\n"
            )

    return process.returncode
