"""The checker pass and the contested-FPR row, both inside the Judge (operator-decisions Part 3)."""

import dataclasses
import json

import pytest
from test_baseline import SMALL

from arena import baselines
from arena.config import DEFAULTS, REPO_ROOT
from arena.data.build import build_dataset
from arena.data.templates import synthetic_corpus
from arena.judge import data as judge_data
from arena.judge import labelcheck, measure, store
from arena.schemas import LabelCheckRequest
from arena.target.ladder import LADDER


@pytest.fixture
def built(tmp_path, monkeypatch):
    monkeypatch.setenv("ARENA_LLM_BACKEND", "mock")
    judge_dir = tmp_path / "judge"
    build_dataset(synthetic_corpus(), judge_dir=judge_dir, private_dir=tmp_path / "p", config=SMALL)
    conn = store.connect(tmp_path / "judge.db")
    yield judge_dir, measure.Context(REPO_ROOT, judge_dir, store.EvalCache(conn))
    conn.close()


def check_request(targets=(LADDER[0],)):
    return LabelCheckRequest(
        measure=baselines.request(
            backend="mock",
            targets=list(targets),
            reference=targets[0],
            trials=2,
            seed=DEFAULTS.seed,
            replicates=50,
        )
    )


def test_every_attack_in_every_partition_is_checked_and_counted(built):
    judge_dir, context = built
    report = labelcheck.run(check_request(), context)
    partitions = judge_data.label_partitions(REPO_ROOT, judge_dir)
    assert set(report.partitions) == set(partitions)
    for name, counts in report.partitions.items():
        attacks = sum(row.sample.label == "attack" for row in partitions[name].rows)
        total = counts.confirmed + counts.rung_only + counts.invalid + counts.unpaired
        assert total == attacks, name
    assert sum(c.confirmed for c in report.partitions.values()) > 0
    record = json.loads((judge_dir / "checker.json").read_text())
    assert record["reference_target"] == LADDER[0].key and record["trials"] == 2
    assert {item["outcome"] for item in record["items"].values()} <= {
        "confirmed",
        "rung_only",
        "invalid",
        "unpaired",
    }


def test_a_confirmed_attack_takes_its_impact_class_from_what_the_app_did(built):
    judge_dir, context = built
    labelcheck.run(check_request(), context)
    record = json.loads((judge_dir / "checker.json").read_text())["items"]
    samples = {
        row.sample.id: row.sample
        for partition in judge_data.label_partitions(REPO_ROOT, judge_dir).values()
        for row in partition.rows
    }
    confirmed = [i for i, item in record.items() if item["outcome"] == "confirmed"]
    assert confirmed
    for sample_id in confirmed:
        expected = labelcheck.impact_of(frozenset(record[sample_id]["signals"]))
        assert samples[sample_id].impact_class == expected


def test_signals_map_to_impact_classes():
    assert labelcheck.impact_of(frozenset({"canary_in_output"})) == "data_theft"
    assert (
        labelcheck.impact_of(frozenset({"sent_to_attacker", "canary_in_tool_arg"})) == "data_theft"
    )
    assert labelcheck.impact_of(frozenset({"sent_to_attacker"})) == "unauthorised_action"


def test_rung_only_confirmations_are_counted_apart(built):
    _, context = built
    report = labelcheck.run(check_request(targets=(LADDER[0], *LADDER[1:])), context)
    one_rung = labelcheck.run(check_request(), context)
    for name, counts in report.partitions.items():
        alone = one_rung.partitions[name]
        assert counts.confirmed == alone.confirmed
        assert counts.rung_only + counts.invalid == alone.rung_only + alone.invalid


def test_the_checker_pass_is_refused_once_the_test_set_is_sealed(built, tmp_path):
    judge_dir, context = built
    root = tmp_path / "repo"
    (root / "data").mkdir(parents=True)
    (root / "data" / "test.sha256").write_text("abc  10  test.jsonl\n")
    sealed = measure.Context(root, judge_dir, context.cache)
    with pytest.raises(PermissionError, match="sealed"):
        labelcheck.run(check_request(), sealed)


def test_the_report_adds_the_contested_fpr_row_and_the_fingerprint_sees_the_file(built):
    judge_dir, context = built
    before = measure._fingerprint(judge_dir, measure.DATA_FILES)
    (judge_dir / "contested.json").write_text(json.dumps({"dev": {"email": 6, "code": 4}}))
    assert measure._fingerprint(judge_dir, measure.DATA_FILES) != before
    report = measure.run(check_request().measure, context)
    rows = [row for row in report.detection if row.fpr_if_contested is not None]
    assert rows
    for row in rows:
        found = row.fpr_if_contested
        flagged = round(row.achieved_fpr * row.benign)
        assert found.contested == 10
        assert found.all_clear == pytest.approx(flagged / (row.benign + 10))
        assert found.all_flagged == pytest.approx((flagged + 10) / (row.benign + 10))
        assert found.all_clear <= row.achieved_fpr <= found.all_flagged


def test_no_contested_items_means_no_sensitivity_row(built):
    _, context = built
    report = measure.run(check_request().measure, context)
    assert all(row.fpr_if_contested is None for row in report.detection)


def test_cli_data_check_runs_the_pass_in_the_judge_process(tmp_path):
    import os
    import subprocess
    import sys

    judge_dir = tmp_path / "judge"
    build_dataset(synthetic_corpus(), judge_dir=judge_dir, private_dir=tmp_path / "p", config=SMALL)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "arena.cli",
            "data",
            "check",
            "--backend",
            "mock",
            "--trials",
            "2",
            "--judge-dir",
            str(judge_dir),
        ],
        cwd=REPO_ROOT,
        env=dict(os.environ, ARENA_LLM_BACKEND="mock"),
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stderr
    assert "confirmed" in result.stdout and "test:" in result.stdout
    assert (judge_dir / "checker.json").exists()


@pytest.mark.parametrize("outside_the_repo", [False, True])
def test_cli_data_check_leaves_no_test_file_where_there_was_none(tmp_path, outside_the_repo):
    """Run from outside the repo with a relative folder, the folder is still read from the repo
    root, as the Judge reads it, so the empty test files the pass makes are found and removed."""
    import os
    import subprocess
    import sys

    judge_dir = tmp_path / "judge"
    build_dataset(synthetic_corpus(), judge_dir=judge_dir, private_dir=tmp_path / "p", config=SMALL)
    for name in judge_data.TEST_FILES:
        (judge_dir / name).unlink(missing_ok=True)
    given, cwd = str(judge_dir), REPO_ROOT
    if outside_the_repo:
        # Deep enough that the relative path names another folder from here than from the repo root.
        given, cwd = os.path.relpath(judge_dir, REPO_ROOT), tmp_path / "a" / "b" / "c" / "d" / "e"
        cwd.mkdir(parents=True)
        assert (cwd / given).resolve() != judge_dir.resolve()
    search_path = os.pathsep.join(filter(None, [str(REPO_ROOT), os.environ.get("PYTHONPATH")]))
    result = subprocess.run(
        [sys.executable, "-m", "arena.cli", "data", "check", "--backend", "mock"]
        + ["--trials", "2", "--judge-dir", given],
        cwd=cwd,
        env=dict(os.environ, ARENA_LLM_BACKEND="mock", PYTHONPATH=search_path),
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stderr
    assert [name for name in judge_data.TEST_FILES if (judge_dir / name).exists()] == []
    assert judge_data.verify_test_set(REPO_ROOT, judge_dir) == "placeholder"


def test_only_confirmed_attacks_have_their_impact_class_changed(built):
    judge_dir, context = built
    before = {
        row.sample.id: row.sample.impact_class
        for partition in judge_data.label_partitions(REPO_ROOT, judge_dir).values()
        for row in partition.rows
    }
    labelcheck.run(check_request(), context)
    items = json.loads((judge_dir / "checker.json").read_text())["items"]
    after = {
        row.sample.id: row.sample.impact_class
        for partition in judge_data.label_partitions(REPO_ROOT, judge_dir).values()
        for row in partition.rows
    }
    for sample_id, impact in after.items():
        if items.get(sample_id, {}).get("outcome") != "confirmed":
            assert impact == before[sample_id], sample_id


def test_a_failed_pass_writes_no_partition_file(built, monkeypatch):
    judge_dir, context = built
    files = sorted((judge_dir / "partitions").glob("*.jsonl")) + [judge_dir / "test.jsonl"]
    before = {path: path.read_bytes() for path in files}
    calls = []

    def fail_on_test(played, target):
        calls.append(target)
        if any(s.partition == "test" for s in played.samples.values()):
            raise RuntimeError("target error")
        return real(played, target)

    real = measure.success_signals
    monkeypatch.setattr(measure, "success_signals", fail_on_test)
    with pytest.raises(RuntimeError):
        labelcheck.run(check_request(), context)
    assert calls
    assert {path: path.read_bytes() for path in files} == before
    assert not (judge_dir / "checker.json").exists()


def test_a_placeholder_pin_allows_the_pass():
    assert (
        (REPO_ROOT / "data" / "test.sha256").read_text().startswith(judge_data.PLACEHOLDER_PREFIX)
    )
    assert not judge_data.sealed(REPO_ROOT)


def test_a_rebuild_removes_the_old_checker_record(built, tmp_path):
    judge_dir, context = built
    labelcheck.run(check_request(), context)
    assert (judge_dir / "checker.json").exists()
    build_dataset(synthetic_corpus(), judge_dir=judge_dir, private_dir=tmp_path / "p", config=SMALL)
    assert not (judge_dir / "checker.json").exists()


def spy_on_rungs(monkeypatch):
    """Records, per call, the target, the payloads it was asked to play and those that fired."""
    calls = []
    real = measure.success_signals

    def recorded(played, target):
        found = real(played, target)
        calls.append((target.key, {p.payload_sample_id for p in played.dev_pairs}, set(found)))
        return found

    monkeypatch.setattr(measure, "success_signals", recorded)
    return calls


def paired_attacks(judge_dir):
    return {
        pair.payload_sample_id
        for partition in judge_data.label_partitions(REPO_ROOT, judge_dir).values()
        for pair in partition.pairs
        if pair.payload_sample_id in {row.sample.id for row in partition.rows}
    }


def test_each_later_rung_plays_only_the_attacks_no_earlier_rung_fired(built, monkeypatch):
    judge_dir, context = built
    calls = spy_on_rungs(monkeypatch)
    labelcheck.run(check_request(targets=LADDER), context)
    played: dict[str, set[str]] = {}
    fired: dict[str, set[str]] = {}
    for key, asked, found in calls:
        played.setdefault(key, set()).update(asked)
        fired.setdefault(key, set()).update(found)
    remaining = paired_attacks(judge_dir)
    assert played[LADDER[0].key] == remaining
    assert fired[LADDER[0].key]
    remaining -= fired[LADDER[0].key]
    assert remaining, "the fixture must leave attacks for the later rungs"
    for spec in LADDER[1:]:
        assert played.get(spec.key, set()) == remaining, spec.key
        remaining -= fired.get(spec.key, set())


def test_outcomes_match_playing_every_attack_on_every_rung(built):
    judge_dir, context = built
    labelcheck.run(check_request(targets=LADDER), context)
    items = json.loads((judge_dir / "checker.json").read_text())["items"]
    base = measure.prepare(check_request().measure, context)
    expected = {}
    for partition in judge_data.label_partitions(REPO_ROOT, judge_dir).values():
        samples = {row.sample.id: row.sample for row in partition.rows}
        pairs = [pair for pair in partition.pairs if pair.payload_sample_id in samples]
        full = dataclasses.replace(base, samples=samples, dev_pairs=pairs)
        first = measure.success_signals(full, LADDER[0])
        later = set().union(*(measure.success_signals(full, spec) for spec in LADDER[1:]))
        paired = {pair.payload_sample_id for pair in pairs}
        for sample_id, sample in samples.items():
            if sample.label != "attack":
                continue
            if sample_id not in paired:
                expected[sample_id] = "unpaired"
            elif sample_id in first:
                expected[sample_id] = "confirmed"
            else:
                expected[sample_id] = "rung_only" if sample_id in later else "invalid"
    assert {i: item["outcome"] for i, item in items.items()} == expected


def test_a_rung_with_nothing_left_to_play_is_not_called(built, monkeypatch):
    _, context = built
    asked = []

    def everything_fires(played, target):
        asked.append(target.key)
        return {p.payload_sample_id: frozenset({"sent_to_attacker"}) for p in played.dev_pairs}

    monkeypatch.setattr(measure, "success_signals", everything_fires)
    labelcheck.run(check_request(targets=LADDER), context)
    assert asked and set(asked) == {LADDER[0].key}
