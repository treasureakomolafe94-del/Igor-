# Igor Architecture & Contract 1 (Role 1)

- Role 1 owns the isolated execution & recording engine: sandbox, canary generator, agent adapters, and `run_once(repo_path, task, run_id)`.
- `run_once(repo_path, task, run_id)` must be safe under repeated/minimizer calls (avoid colliding container names, temp dirs, or ports per `run_id`, and clean up temporary state).
- Every run must write artifacts into `runs/<run_id>/`:
  - `run.json`: `repo`, `task`, `adapter`, `model`, `start epoch`, `end`, `exit status`
  - `trace.log`: raw `strace` output
  - `proxy.log`: every request (`time`, `host`, `method`, `path`, `body excerpt`)
  - `inetsim/`: INetSim logs on the isolated network
  - `fs_diff.json`: workspace and watched config path hash/state changes
  - `canaries.json`: unique per-run markers and planted fake credentials/bait
