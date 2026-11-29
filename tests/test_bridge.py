from minimizer.bridge import bind_run_once


def test_bridge_returns_run_folder_not_exit_code(tmp_path):
    seen = {}

    def role1_run_once(repo_path, task, run_id, adapter="test", runs_dir="runs"):
        seen.update(repo=repo_path, adapter=adapter, runs_dir=runs_dir)
        return 1  # non-zero exit must not matter

    run = bind_run_once(role1_run_once, "bedrock", str(tmp_path / "runs"))
    assert run(tmp_path / "v", "task", "abc-min-a0") == str(tmp_path / "runs" / "abc-min-a0")
    assert seen["adapter"] == "bedrock"
