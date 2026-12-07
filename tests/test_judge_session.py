"""The Judge session: one resolved Judge folder per command, and the claim that keeps a second
agent database off a folder holding another run's stored replies."""

import os
from pathlib import Path

import pytest

from arena import db, judge_client
from arena.config import REPO_ROOT
from arena.judge import process as judge_process
from arena.judge_client import JUDGE_OWNER, JudgeFolderClaimed, judge_folder, judge_session


@pytest.mark.parametrize("setting", [None, "", "/srv/judge", "private/judge"])
def test_the_default_folder_is_the_one_the_judge_reads(monkeypatch, setting):
    if setting is None:
        monkeypatch.delenv("ARENA_JUDGE_DIR", raising=False)
    else:
        monkeypatch.setenv("ARENA_JUDGE_DIR", setting)
    assert judge_folder() == (REPO_ROOT / judge_process.judge_dir()).resolve()


def test_a_relative_folder_is_read_from_the_repo_root_wherever_the_command_runs(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    assert judge_folder(Path("private/judge")) == (REPO_ROOT / "private" / "judge").resolve()


def add_cycle(conn) -> None:
    stamp = db.now()
    conn.execute(
        "INSERT INTO cycles (run_id, state, created_at, updated_at)"
        " VALUES ('r', 'committed', ?, ?)",
        (stamp, stamp),
    )
    conn.commit()


def test_a_session_claims_its_folder_once_the_database_has_a_cycle(conn, tmp_path, built_judge):
    agent_db = tmp_path / "arena.db"
    with judge_session(built_judge, conn=conn, agent_db=agent_db) as judge:
        assert judge.ping()
        add_cycle(conn)
    assert (built_judge / JUDGE_OWNER).read_text().strip() == str(agent_db.resolve())
    with judge_session(built_judge, conn=conn, agent_db=agent_db) as judge:
        assert judge.ping()


def test_a_session_whose_block_fails_still_claims_once_there_is_a_cycle(
    conn, tmp_path, built_judge
):
    agent_db = tmp_path / "arena.db"
    with pytest.raises(RuntimeError, match="stopped mid-cycle"):
        with judge_session(built_judge, conn=conn, agent_db=agent_db):
            add_cycle(conn)
            raise RuntimeError("stopped mid-cycle")
    assert (built_judge / JUDGE_OWNER).read_text().strip() == str(agent_db.resolve())


def test_a_folder_claimed_by_this_database_is_refused_once_its_cycles_are_gone(
    conn, tmp_path, built_judge
):
    """The same path made again starts from cycle 1, so it would be handed the old replies."""
    agent_db = tmp_path / "arena.db"
    (built_judge / JUDGE_OWNER).write_text(f"{agent_db.resolve()}\n")
    with pytest.raises(JudgeFolderClaimed):
        with judge_session(built_judge, conn=conn, agent_db=agent_db):
            pass


def test_a_judge_that_fails_to_start_raises_and_claims_nothing_without_a_cycle(
    conn, tmp_path, built_judge, monkeypatch
):
    def no_start(*args, **kwargs):
        raise OSError("no interpreter")

    monkeypatch.setattr(judge_client.subprocess, "Popen", no_start)
    with pytest.raises(OSError, match="no interpreter"):
        with judge_session(built_judge, conn=conn, agent_db=tmp_path / "arena.db"):
            pass
    assert not (built_judge / JUDGE_OWNER).exists()


def test_a_folder_claimed_by_another_database_is_refused_before_the_judge_starts(
    conn, tmp_path, built_judge, monkeypatch
):
    (built_judge / JUDGE_OWNER).write_text(f"{tmp_path / 'first.db'}\n")

    def no_start(*args, **kwargs):
        raise AssertionError("the Judge was started")

    monkeypatch.setattr(judge_client.subprocess, "Popen", no_start)
    with pytest.raises(JudgeFolderClaimed, match="already holds the replies"):
        with judge_session(built_judge, conn=conn, agent_db=tmp_path / "second.db"):
            pass
    assert (built_judge / JUDGE_OWNER).read_text().strip() == str(tmp_path / "first.db")


@pytest.mark.parametrize("half", ["conn", "agent_db"])
def test_a_session_takes_the_database_connection_and_path_together(
    conn, tmp_path, built_judge, half
):
    given = {"conn": conn} if half == "conn" else {"agent_db": tmp_path / "arena.db"}
    with pytest.raises(ValueError, match="together"):
        with judge_session(built_judge, **given):
            pass


def test_a_session_without_a_database_is_not_refused_by_a_claim(conn, tmp_path, built_judge):
    (built_judge / JUDGE_OWNER).write_text(f"{tmp_path / 'first.db'}\n")
    with judge_session(Path(os.path.relpath(built_judge, REPO_ROOT))) as judge:
        assert judge.ping()
    assert (built_judge / JUDGE_OWNER).read_text().strip() == str(tmp_path / "first.db")
