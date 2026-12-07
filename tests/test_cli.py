import json
import os
from pathlib import Path

import pytest

from arena import cli, db, judge_client, llm, usage
from arena.config import REPO_ROOT
from arena.judge_client import JUDGE_OWNER
from arena.orchestrator import phase1_mock_script

CASSETTE = REPO_ROOT / "tests" / "fixtures" / "phase1_cycle.cassette.jsonl"


@pytest.fixture
def db_path(tmp_path, monkeypatch, built_judge):
    # A Defender cycle reaches the Judge's keep rule, which measures on a built data folder.
    monkeypatch.setenv("ARENA_JUDGE_DIR", str(built_judge))
    return str(tmp_path / "arena.db")


def test_run_cycle_refuses_until_the_run_is_started(db_path, capsys):
    assert cli.main(["--db", db_path, "run-cycle"]) == 3
    assert "control start" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("action", "state"),
    [("start", "running"), ("pause", "paused"), ("resume", "running"), ("stop", "stopped")],
)
def test_control_sets_the_run_state(db_path, action, state):
    assert cli.main(["--db", db_path, "control", action]) == 0
    conn = db.connect(Path(db_path))
    assert db.control_state(conn)[0] == state


def defender_only_script(cycles=1, first=1):
    """The mock cycles with plans that do not run the Attacker. These tests cover the command
    line; the attack step against a real Judge has its own tests, with a built data folder."""
    script = phase1_mock_script(cycles, first)
    plans = [json.loads(raw) for raw in script["plan"]]
    script["plan"] = [json.dumps(dict(plan, agents_to_run=["defender"])) for plan in plans]
    return script


def test_a_mock_cycle_commits_from_the_command_line(db_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "phase1_mock_script", defender_only_script)
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run-cycle", "--backend", "mock"]) == 0
    assert "committed" in capsys.readouterr().out


def test_a_replay_cycle_commits_from_a_cassette(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    args = ["--db", db_path, "run-cycle", "--backend", "replay", "--cassette", str(CASSETTE)]
    assert cli.main(args) == 0
    assert "committed" in capsys.readouterr().out


def test_status_reports_the_run(db_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "phase1_mock_script", defender_only_script)
    cli.main(["--db", db_path, "control", "start"])
    cli.main(["--db", db_path, "run-cycle"])
    capsys.readouterr()
    assert cli.main(["--db", db_path, "status"]) == 0
    out = capsys.readouterr().out
    assert "Control: running" in out
    assert "Latest cycle: 1 (committed)" in out
    assert "Schema failures, ceo: 0% of the last 2 calls" in out


def test_status_reports_the_same_token_total_as_the_usage_ledger(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    cli.main(["--db", db_path, "run-cycle"])
    capsys.readouterr()
    cli.main(["--db", db_path, "status"])
    total = usage.total_tokens(db.connect(Path(db_path)))
    assert total > 0
    assert f"Tokens used: {total}" in capsys.readouterr().out


def test_run_cycle_refuses_while_another_process_holds_the_runner(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    conn = db.connect(Path(db_path))
    conn.execute(
        "INSERT INTO runner (id, pid, host, claimed_at) VALUES (1, 1, 'another-machine', 'then')"
    )
    conn.close()
    assert cli.main(["--db", db_path, "run-cycle", "--backend", "mock"]) == 1
    assert "another-machine" in capsys.readouterr().err


def test_abandon_cycle_rolls_back_the_open_cycle_and_keeps_its_outputs(db_path, capsys):
    from arena import cycle

    conn = db.connect(Path(db_path))
    cycle_id = cycle.open_cycle(conn, "default")
    conn.execute(
        "INSERT INTO llm_calls (cycle_id, step, attempt, role, model_id, backend, raw_output,"
        " valid, created_at) VALUES (?, 'plan', 0, 'ceo', 'm', 'mock', '{}', 1, 't')",
        (cycle_id,),
    )
    assert cli.main(["--db", db_path, "abandon-cycle", "--reason", "config changed"]) == 0
    assert cycle.state(conn, cycle_id) == "rolled_back"
    assert conn.execute("SELECT COUNT(*) FROM llm_calls").fetchone()[0] == 1
    event = conn.execute("SELECT detail FROM events WHERE kind = 'cycle_abandoned'").fetchone()
    assert "config changed" in event["detail"]
    assert cli.main(["--db", db_path, "abandon-cycle", "--reason", "again"]) == 0
    assert "no open cycle" in capsys.readouterr().out


def test_data_build_writes_the_synthetic_dataset_and_reports_its_shortfalls(tmp_path, capsys):
    judge_dir = tmp_path / "judge"
    args = ["data", "build", "--synthetic", "--judge-dir", str(judge_dir)]
    code = cli.main([*args, "--private-dir", str(tmp_path / "private")])
    assert (judge_dir / "partitions" / "dev.jsonl").exists()
    # 440 synthetic samples cannot fill the default partition sizes, and the command says so.
    assert code == 3
    assert "Short: dev has" in capsys.readouterr().out


@pytest.mark.parametrize("target", ["private-dir", "judge-dir"])
def test_a_synthetic_build_refuses_to_write_over_real_data(tmp_path, capsys, monkeypatch, target):
    # The repo's private folder is redirected, so a broken guard could only touch tmp_path.
    real = tmp_path / "repo-private"
    (real / "data").mkdir(parents=True)
    monkeypatch.setattr(cli, "_repo_private", lambda: real)
    judge_dir = real / "judge" if target == "judge-dir" else tmp_path / "judge"
    private_dir = real / "data" if target == "private-dir" else tmp_path / "private"
    code = cli.main(
        ["data", "build", "--synthetic", "--large", "--judge-dir", str(judge_dir)]
        + ["--private-dir", str(private_dir)]
    )
    assert code == 1
    assert "synthetic build" in capsys.readouterr().err
    # Nothing was written anywhere: not the real folder, not the Judge folder, not train.
    assert not any((real / "data").iterdir())
    assert not judge_dir.exists()
    assert not (private_dir / "train.jsonl").exists()


def test_a_synthetic_build_with_scratch_folders_writes_only_there(tmp_path, monkeypatch):
    real = tmp_path / "repo-private"
    monkeypatch.setattr(cli, "_repo_private", lambda: real)
    judge_dir, private_dir = tmp_path / "judge", tmp_path / "scratch-private"
    args = ["data", "build", "--synthetic", "--large", "--judge-dir", str(judge_dir)]
    cli.main([*args, "--private-dir", str(private_dir)])
    assert (private_dir / "train.jsonl").exists() and (judge_dir / "partitions").exists()
    assert not real.exists()


def test_run_commits_one_cycle_after_another(db_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "phase1_mock_script", defender_only_script)
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "3", "--backend", "mock"]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("Cycle")]
    assert [line.split(":")[0] for line in lines] == ["Cycle 1", "Cycle 2", "Cycle 3"]
    assert all("committed" in line for line in lines)


def test_run_stops_at_the_first_pause(db_path, capsys, monkeypatch):
    from arena.orchestrator import CycleOutcome

    outcomes = iter(
        [CycleOutcome("committed", 1, "all steps done"), CycleOutcome("paused", 2, "operator")]
    )
    monkeypatch.setattr(cli.Orchestrator, "run_cycle", lambda self: next(outcomes))
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "5"]) == 3
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("Cycle")]
    assert lines == ["Cycle 1: committed (all steps done)", "Cycle 2: paused (operator)"]


def test_live_agents_are_refused_under_pytest_before_any_cycle_opens(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "live"]) == 1
    assert "never made from tests" in capsys.readouterr().err
    conn = db.connect(Path(db_path))
    assert conn.execute("SELECT COUNT(*) FROM cycles").fetchone()[0] == 0


@pytest.mark.parametrize(("flags", "expected"), [([], "simulated"), (["--judge", "live"], "live")])
def test_the_judge_flag_reaches_the_orchestrator(db_path, monkeypatch, flags, expected):
    from arena.orchestrator import CycleOutcome

    seen = []

    def run_cycle(self):
        seen.append(self.judge_backend)
        return CycleOutcome("committed", 1, "all steps done")

    monkeypatch.setattr(cli.Orchestrator, "run_cycle", run_cycle)
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run-cycle", *flags]) == 0
    assert seen == [expected]


def test_a_second_database_may_not_run_on_a_judge_folder_another_one_used(
    db_path, tmp_path, capsys
):
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"]) == 0
    other = str(tmp_path / "other.db")
    cli.main(["--db", other, "control", "start"])
    assert cli.main(["--db", other, "run", "--cycles", "1", "--backend", "sim"]) == 3
    assert "already holds the replies" in capsys.readouterr().out
    assert db.connect(Path(other)).execute("SELECT COUNT(*) FROM cycles").fetchone()[0] == 0
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"]) == 0


def test_a_database_made_again_at_the_same_path_is_refused_too(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"]) == 0
    for suffix in ("", "-wal", "-shm"):
        Path(db_path + suffix).unlink(missing_ok=True)
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"]) == 3
    assert "already holds the replies" in capsys.readouterr().out


def test_run_needs_at_least_one_cycle(db_path):
    with pytest.raises(SystemExit):
        cli.main(["--db", db_path, "run", "--cycles", "0"])


def test_a_cassette_that_runs_out_ends_the_run_with_a_message(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    args = ["--db", db_path, "run", "--cycles", "3", "--backend", "replay", "--cassette"]
    assert cli.main([*args, str(CASSETTE)]) == 1
    captured = capsys.readouterr()
    assert "Cycle 1: committed" in captured.out
    assert "no more answers after 1 cycles" in captured.err


def test_run_with_simulated_agents_commits_and_stores_their_calls(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "2", "--backend", "sim"]) == 0
    assert capsys.readouterr().out.count("committed") == 2
    conn = db.connect(Path(db_path))
    backends = {row[0] for row in conn.execute("SELECT DISTINCT backend FROM llm_calls")}
    assert backends == {"sim-agents-20261025"}


def test_a_failed_live_call_ends_the_run_with_a_message(db_path, capsys, monkeypatch):
    class FailingOrchestrator:
        def __init__(self, *args, **kwargs):
            pass

        def run_cycle(self):
            raise llm.LiveCallFailed("the CLI exited with an error")

    monkeypatch.setattr(cli, "Orchestrator", FailingOrchestrator)
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "2", "--backend", "sim"]) == 1
    assert "A live call failed after 0 cycles: the CLI exited with an error" in (
        capsys.readouterr().err
    )


def test_the_discovery_database_sits_beside_the_agent_database(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARENA_DB", str(tmp_path / "arena.db"))
    args = ["discover", "run", "--run-id", "d", "--rounds", "1", "--backend", "mock"]
    assert cli.main(args) == 3
    assert (tmp_path / "discovery-agent.db").exists()
    assert str(tmp_path / "discovery-agent.db") in capsys.readouterr().out


@pytest.fixture
def fake_discovery(monkeypatch):
    """A Judge and a discovery run that record what they were given. A run commits one cycle."""
    seen = {"judge_dirs": [], "runs": 0}

    class FakeJudge:
        def __init__(self, judge_dir=None):
            seen["judge_dirs"].append(judge_dir)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class FakeRun:
        def __init__(self, conn, judge, **kwargs):
            self.conn = conn
            seen["runs"] += 1

        def run(self, rounds):
            stamp = db.now()
            self.conn.execute(
                "INSERT INTO cycles (run_id, state, created_at, updated_at)"
                " VALUES ('d', 'committed', ?, ?)",
                (stamp, stamp),
            )
            self.conn.commit()
            return type("Outcome", (), {"status": "done", "rounds_done": rounds, "message": ""})

    monkeypatch.setattr(judge_client, "JudgeClient", FakeJudge)
    monkeypatch.setattr(cli, "DiscoveryRun", FakeRun)
    return seen


def discover(db_file, judge_dir) -> int:
    cli.main(["--db", str(db_file), "control", "start"])
    return cli.main(
        ["--db", str(db_file), "discover", "run", "--run-id", "d", "--rounds", "1"]
        + ["--backend", "mock", "--judge-dir", str(judge_dir)]
    )


def test_a_discovery_run_claims_its_judge_folder_and_a_second_database_is_refused(
    tmp_path, fake_discovery, capsys
):
    judge = tmp_path / "judge"
    judge.mkdir()
    assert discover(tmp_path / "first.db", judge) == 0
    assert (judge / JUDGE_OWNER).read_text().strip() == str((tmp_path / "first.db").resolve())
    assert discover(tmp_path / "second.db", judge) == 3
    assert "already holds the replies" in capsys.readouterr().out
    assert fake_discovery["runs"] == 1


def test_a_relative_judge_folder_is_read_from_the_repo_root_as_the_judge_reads_it(
    tmp_path, fake_discovery, monkeypatch
):
    judge = tmp_path / "judge"
    judge.mkdir()
    monkeypatch.chdir(tmp_path)
    relative = os.path.relpath(judge, REPO_ROOT)
    assert discover(tmp_path / "first.db", relative) == 0
    assert fake_discovery["judge_dirs"] == [judge.resolve()]
    assert (judge / JUDGE_OWNER).exists()


def test_the_novelty_check_on_the_mock_backend_stops_with_a_message(tmp_path, monkeypatch, capsys):
    """The mock backend has no rewording script, so the check stops at its first call."""
    monkeypatch.setenv("ARENA_DB", str(tmp_path / "arena.db"))

    def first_call_runs_out(conn, *, backend, train_path):
        raise llm.MockExhausted("Mock script has no output left for step 'novelty.reword'.")

    monkeypatch.setattr(cli.novelty_check, "run", first_call_runs_out)
    assert cli.main(["discover", "novelty-check", "--backend", "mock"]) == 1
    assert "The check did not finish. Mock script has no output left" in capsys.readouterr().err
    assert (tmp_path / "novelty-check-mock.db").exists()


def test_the_novelty_check_findings_sit_beside_the_private_data_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("ARENA_PRIVATE_DATA", str(tmp_path / "private" / "data"))
    assert cli.novelty_check_out() == tmp_path / "private" / "findings" / "novelty-check.jsonl"


def test_a_run_that_stops_before_its_first_cycle_claims_no_judge_folder(
    db_path, built_judge, monkeypatch
):
    def fail(self):
        raise RuntimeError("stopped before the first cycle")

    monkeypatch.setattr(cli.Orchestrator, "run_cycle", fail)
    cli.main(["--db", db_path, "control", "start"])
    with pytest.raises(RuntimeError):
        cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"])
    assert not (built_judge / JUDGE_OWNER).exists()


def test_a_run_whose_backend_is_refused_claims_no_judge_folder(
    tmp_path, fake_discovery, monkeypatch
):
    """A database with cycles, refused a live backend, never starts the Judge on the new folder,
    so it leaves no claim that would turn the next database away from an unused folder."""
    monkeypatch.delenv("ARENA_ALLOW_LIVE", raising=False)
    used, fresh = tmp_path / "used", tmp_path / "fresh"
    used.mkdir()
    fresh.mkdir()
    assert discover(tmp_path / "first.db", used) == 0
    code = cli.main(
        ["--db", str(tmp_path / "first.db"), "discover", "run", "--run-id", "d", "--rounds", "1"]
        + ["--backend", "live", "--judge-dir", str(fresh)]
    )
    assert code == 1
    assert not (fresh / JUDGE_OWNER).exists()
    assert fake_discovery["judge_dirs"] == [used.resolve()]


def test_a_run_on_another_backends_database_stops_for_the_operator(db_path, capsys):
    cli.main(["--db", db_path, "control", "start"])
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "sim"]) == 0
    capsys.readouterr()
    assert cli.main(["--db", db_path, "run", "--cycles", "1", "--backend", "mock"]) == 3
    assert "not mock" in capsys.readouterr().err
    assert db.connect(Path(db_path)).execute("SELECT COUNT(*) FROM cycles").fetchone()[0] == 1


def test_a_discovery_run_on_another_backends_database_records_no_acknowledgement(
    tmp_path, monkeypatch, capsys
):
    class NoJudge:
        def __init__(self, judge_dir=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(judge_client, "JudgeClient", NoJudge)
    path = tmp_path / "discovery.db"
    cli.main(["--db", str(path), "control", "start"])
    conn = db.connect(path)
    with db.transaction(conn):
        db.log_event(conn, llm.BACKEND_EVENT, {"backend": "live"})
    conn.close()
    code = cli.main(
        ["--db", str(path), "discover", "run", "--run-id", "d", "--rounds", "1"]
        + ["--backend", "mock", "--judge-dir", str(tmp_path / "judge"), "--pilot-reviewed", "ok"]
    )
    assert code == cli.ExitCode.NEEDS_OPERATOR
    assert "pinned to live, not mock" in capsys.readouterr().err
    conn = db.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM memory_episodic").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM cycles").fetchone()[0] == 0
