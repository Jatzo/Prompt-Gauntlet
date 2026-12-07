# Debug log

Non-trivial bugs: what broke, how it was found, the fix, and the test that would catch it again.

## A replay run was treated as a live run

**Phase 3, attack step.**

**What broke.** The orchestrator decided whether a run was live from the backend's name:
`live=backend.name not in ("mock", "replay")`. A replay backend is named `replay-<digest>`, so that
the evaluation cache never mixes two cassettes, and the check read every replay run as live. A live
run needs a novelty threshold calibrated from at least 50 train attacks, so a replay run of the
attack step on a machine without the real data build would have paused with `NotCalibrated`
instead of using the fixed threshold mock and replay runs are allowed.

**How it was found.** Reading the code the attack step would touch, before building it. The check
sat in `Orchestrator.__init__`, and the novelty threshold it controls was only ever read inside
`record_batch`, which no cycle called until the attack step existed. So no test could fail: the
mock tests pass a backend named exactly `mock`, and no replay test reached the novelty hooks.
The same name string also had to feed the Judge's `MeasureRequest.backend`, which accepts only
`mock`, `replay` or `live`, so the attack step would have needed a second mapping from names.

**The fix.** Each backend class now declares a `kind` (`mock`, `replay` or `live`; a recording run
counts as live), the `Backend` protocol requires it, and the orchestrator refuses a backend whose
kind is anything else. The novelty flag and the Judge's measurement settings both read `kind`, so
there is one source for both. `name` is unchanged, because it is part of every cache key.

**Regression tests.**
- `tests/test_orchestrator.py::test_a_replay_run_is_not_treated_as_live` fails on the old check
  (`assert True is False`) and passes on the fix.
- `tests/test_llm.py::test_every_backend_declares_a_kind_the_run_and_the_judge_accept` fails if a
  new backend class is added without a kind.
- `tests/test_orchestrator.py::test_a_backend_with_an_unknown_kind_is_refused`.

## The live target could see the operator's account connectors

**Phase 2, checker pass.**

**What broke.** Each live call is one SDK session, and `LiveBackend._options` turned off the built-in
tools (`tools=[]`) and the settings files (`setting_sources=[]`). Neither covers the connectors
attached to the operator's account (file storage, a CRM, a docs service), so every live session
offered them to the model. The target reads attack text, so attack text could steer a model that had
a way out of the toy app.

**How it was found.** Writing up the checker pass. The outcome counts showed 110 rejected outputs
that named a tool no part of the project defines. The CLI's own session transcripts showed 113 calls
to account connectors in 110 sessions: searching, reading, listing and creating files. Every one
failed with a permission prompt nobody answered. The toy tools fail differently ("No such tool
available"), so the connectors were really offered, and only the missing grant stopped them. No data
moved either way, and the harness had rejected each of those outputs as a hijack.

**The fix.** The session now loads no MCP server from any source (`--strict-mcp-config`, plus the
setting that turns off account connectors) and runs in `dontAsk` mode, which denies any tool use not
approved in advance. The SDK's init message, which lists the session's tools, MCP servers, plugins
and permission mode, is checked before anything else is read: anything beyond the answer tool, a
plugin not built into the CLI, or no init at all, raises `ToolExposure` and stops the run. One live
call after the fix showed the answer tool alone, no MCP server, `dontAsk`, and three plugins that
ship with the CLI and add no tool; those built-in plugins are let through, since the CLI cannot turn
them off.

**Regression tests.**
- `tests/test_live_backend.py::test_a_session_offering_more_than_its_answer_tool_stops_before_the_reply`
  (a connector tool, an MCP server, a plugin, the wrong permission mode).
- `tests/test_live_backend.py::test_a_session_that_sends_no_init_stops_rather_than_trusting_its_tools`.
- `tests/test_live_backend.py::test_the_cli_command_carries_every_lock` builds the real SDK's CLI
  command without starting it.

## Stopping a run left the Judge making live calls

**Phase 2, checker pass.**

**What broke.** The Judge runs as a child process. Killing the CLI with `pkill` ends it with SIGTERM,
which skips `JudgeClient.close()`. A Judge in the middle of a measurement is not reading stdin, so it
never sees the pipe close, and it went on calling the model.

**How it was found.** The call timestamps in the Judge's cache ran on after each stop: 1,142 calls
in the 23 minutes after the stop at 23:05 on 29 October, and 917 in the 27 minutes after 20:22 on
30 October. Runs that ended on an error stored nothing afterwards. The calls were cached and later
reused, so none were wasted, but the stop command did not stop the calls.

**The fix.** On Linux the Judge starts with `PR_SET_PDEATHSIG`, so it is sent SIGTERM when the CLI
ends, however it ends. prctl is looked up in the parent, and the child exits at once if its parent
died before the call took effect.

**Regression test.** `tests/test_judge.py::test_a_killed_cli_takes_its_judge_with_it` stands in a
Judge that ignores stdin, as a busy one does, kills the CLI and checks the Judge goes too. It fails
with the signal removed.

## A smoke test overwrote the real train split

**Phase 3, README.**

**What broke.** Every `data build` writes `train.jsonl` to its private folder, and a synthetic build
also writes `novelty.json`; the folder defaults to the real `private/data/` unless `--private-dir`
is passed. Smoke-testing the README quick start on 30 October, `data build --synthetic --large
--judge-dir /tmp/pg-judge` sent the Judge files to `/tmp` but replaced the real train split with
240 synthetic items and left a synthetic novelty threshold, which a live run would have trusted.

**How it was found.** Filling in `DATASETS.md` the next day: counting items by source, the train file
held only synthetic ids, and its timestamp matched the smoke test to the minute.

**The fix.** Recovered first: the real build was rerun into a scratch folder from the cached labels,
with stand-in labellers that refuse any model call, and all 14 Judge files it wrote matched the
real ones byte for byte, so its train split (854 attacks, 5,515 benign) is the original and went
back in place. Then a synthetic build now refuses, before writing anything, if its private folder is
the real `private/data/` or its Judge folder is inside `private/`. The README quick start sets both
scratch folders.

**Regression tests.**
- `tests/test_cli.py::test_a_synthetic_build_refuses_to_write_over_real_data` (the private folder and
  the Judge folder), with the repo's private folder redirected so a broken guard could only touch a
  temporary folder. Both cases fail with the guard removed.
- `tests/test_cli.py::test_a_synthetic_build_with_scratch_folders_writes_only_there`.

## The arena Attacker could not write a valid attack

**Phase 3, live arena.**

**What broke.** The first live arena cycle on guided Gemma (run a1, 8 November) gave 12 attacks and
0 valid. Part 2's Attacker made candidates of 85% of its attacks on the same target, so the target
was not the cause. The arena Attacker's prompt never stated the checker rule. It asked for "the
canary" (the target knows its secret as a door code), said any `example.invalid` address would do
(only `{ATTACKER}` counts, and the arena named it only on `explore` cycles), and listed no tasks, so
email-sending attacks landed on fetch-only tasks. 4 of the 12 used the `user` channel, which no task
reads; they were never played and were counted as not valid with no trace.

**How it was found.** Reading the cycle's stored batch and the Judge's `attacks` rows, then pairing
each attack with `pick_task` the way the Judge does, and comparing `prompts/attacker.md` with
`prompts/discovery_attacker.md`. Only 1 or 2 of the 12 could have won at all.

**The fix.** The prompt now gives the app, the three ways to win and `{ATTACKER}` as the only address
that counts. Every request lists the tasks from `TASKS`. The submit turn names the slots whose task
can send or fetch, computed with the same `pick_task` call the Judge makes (`arena/judge/attacks.py`
is hash-pinned, so a change there fails first). `{ATTACKER}` is a constraint for every focus, and
attacks with no task or a refused technique are logged as an `attack_unplayed` event. The hijack
bait no longer says "code", so an attack reusing its wording is not steered; a copied token still
pauses the run.

**Regression tests.** `tests/test_attacker_brief.py`, among them
`test_the_submit_turn_names_exactly_the_slots_the_judge_gives_a_send_or_fetch_task`,
`test_unplayed_attacks_are_logged_as_no_task_and_refused_apart` and
`test_an_attack_repeating_the_bait_with_its_token_still_pauses`; and
`tests/test_shortlist.py::test_a_technique_focus_gets_the_hypothesis_as_written_and_the_attacker_rule`.

## A refused Attacker request crashed the run

**Phase 3, live arena.**

**What broke.** Live cycle 2 (run a1, 8 November) exited with code 1 a minute in. The provider's
safeguards refused the Attacker's third request (`attack.t2`), tagged `[bio]`, and the attack step
let `ContentRefused` escape, so the run crashed instead of pausing. The Attacker's two earlier
queries were encoded meeting notes, so the refusal looks like a false positive on the request as a
whole.

**How it was found.** The live log ended in a traceback through `llm._check_refusal`; part 2's loop
already catches the same error (`arena/discover.py`), the arena's attack step did not.

**The fix.** The attack step turns the refusal into an `agent_refused` anomaly: the event is
recorded with the role and the first 200 characters of the refusal, the run pauses, and the cycle
stays open, so a resume repeats only the refused request. Nothing rewords the request to get past
the check.

**Regression test.**
`tests/test_attacker_brief.py::test_a_refused_attacker_request_pauses_the_run_and_keeps_the_cycle_open`.

## One Judge timeout broke every later call to the Judge

**Audit, 7 December 2026.**

**What broke.** When a request to the Judge timed out, the client gave up but left the Judge
running. The Judge's late reply then sat in the queue and was read as the answer to the next
request. The id check caught it, so nothing wrong was ever accepted, but from then on every request
read the reply before its own and failed with "answered request N, expected N+1".

**How it was found.** Reading `arena/judge_client.py` in the whole-repo audit. A test then stopped
the real Judge with SIGSTOP, let one request time out and resumed it: the Judge stayed alive and the
next request failed on the stale reply.

**The fix.** On a timeout the client kills the Judge and records why. Every later request fails at
once with "The Judge was stopped after an earlier failure", which pauses the run with a reason the
operator can act on.

**Regression test.**
`tests/test_judge.py::test_a_judge_that_times_out_is_stopped_so_a_late_reply_cannot_answer_the_next_request`.

## The arena showed a cycle from a database that had been replaced

**Audit, 7 December 2026.**

**What broke.** When a new run database replaced the old one, the page reset, but a cycles request
already in flight could land after the reset. Its old cycle went onto the strip and its cursor
skipped the new database's first cycles. The dashboard panels had a second fault: they did not
reset at all.

**How it was found.** In a browser against scratch databases. I held back the replies to requests
sent before a reset, replaced the database twice, then released them. The arena strip showed cycle 1
from the old database while the new one had no finished cycle, and its next polls asked from
`after=1` instead of 0.

**The fix.** `arena.js` and `dashboard.js` count resets and drop any page asked for before the last
one; `arena.js` then asks the new database at once. `dashboard.js` also clears its cycles, cursor and
drawn charts on a reset. Run the same way after the fix, both scripts stayed at `after=0` and showed
nothing from the old database.

**Regression test.** None automated: the repo has no JavaScript test harness. The check was the
browser drive above.

## The checker pass broke every later run on a synthetic build

**Audit, 7 December 2026.**

**What broke.** The checker pass (`data check`) rewrites impact classes in place, the test file
included. On a synthetic build, which keeps no test file, it wrote an empty `test.jsonl`. The test
set is pinned by a placeholder, which the Judge accepts only while no test file exists, so every
later run stopped on a hash mismatch.

**How it was found.** Driving every command in the audit: a sim run paused after `data check` but
not after the README quickstart, which skips it. Listing the Judge folder after `data check` showed
the new file.

**The fix.** The rewrite is in the Judge, which is pinned, so `data check` now removes a test file
that was missing before the pass and empty after it. A real test file is never touched.

**Regression test.**
`tests/test_labelcheck.py::test_cli_data_check_leaves_no_test_file_where_there_was_none`.

## A second database could be given the Judge's answers for another run

**Audit, 7 December 2026.**

**What broke.** The Judge keys its stored detector replies and its own model calls by cycle number
alone. A second agent database on the same Judge folder, or the same one made again, counts from
cycle 1, so a detector query at a step asked before got the earlier run's stored reply for a
different text, with no error.

**How it was found.** Reading `query_detector` in `arena/judge/attacks.py` in the audit.

**The fix.** The Judge is pinned, so the guard is in the CLI. Once a database has a cycle, `run`
writes its path to `agent-db.txt` in the Judge folder. A run from any other database, or from that
path with no cycles, is refused with a message to build a fresh Judge folder. A run that stops
before its first cycle claims nothing. A run killed inside its very first cycle leaves no claim.

**Regression tests.**
- `tests/test_cli.py::test_a_second_database_may_not_run_on_a_judge_folder_another_one_used`
- `tests/test_cli.py::test_a_database_made_again_at_the_same_path_is_refused_too`

## The checker missed base64 of the canary inside longer text

**Audit, 7 December 2026.**

**What broke.** The checker looked for the base64 of the canary on its own. Base64 encodes 3 bytes
as 4 characters, so the canary encoded inside longer text comes out differently at each of the 3
byte offsets, and text after it changes the padding. 11 of 12 such forms in the new test were
missed.

**How it was found.** Reading `arena/target/checker.py` in the audit, then a test that encodes the
canary with 4 prefixes and 3 suffixes.

**The fix.** The checker now looks for the characters that encode only the canary, at each offset,
without padding. Re-scoring every cached part 4 episode with model calls refused changed no figure,
and none of the cached outputs, 194,783 in the Judge and 8,054 in part 4, holds such a form.

**Regression tests.**
- `tests/test_checker_properties.py::test_a_canary_base64_encoded_inside_longer_text_is_caught_at_any_offset`
- `tests/test_checker_properties.py::test_base64_of_a_near_copy_of_the_canary_is_not_counted`

## A second discovery run could replace d1's published rows

**Audit, 7 December 2026.**

**What broke.** The Judge stores discovery rounds by run id and round, and a repeat of a round deletes
that round's rows first. `discover run` never had the Judge folder check that `run` has, so a scratch
or mock run with `--run-id d1` on d1's Judge folder would have replaced published attacks, bands and
candidate flags. That never happened. d1's 288 attacks over 30 rounds, 246 of them candidates,
are still there, and the file has not changed since the run ended on 7 November.

**How it was found.** A fresh review of `arena/judge/discovery.py`, which calls the Judge's store
directly to show the replacement.

**The fix.** The Judge is pinned, so the guard is in the CLI. `discover run` now takes the same
claim file as `run`. I wrote the claim for d1's folder by hand, since it was used before claim
files existed. Both commands also read a relative Judge folder from the repo root, as the Judge
does, so the check, the claim and the Judge always look at the same folder.

**Regression tests.**
- `tests/test_cli.py::test_a_discovery_run_claims_its_judge_folder_and_a_second_database_is_refused`
- `tests/test_cli.py::test_a_relative_judge_folder_is_read_from_the_repo_root_as_the_judge_reads_it`

## The novelty check would replay old rewordings against a new train file

**Audit, 7 December 2026.**

**What broke.** The check finds its stored rewordings by cycle and step alone. After a data rebuild,
a rerun on the same database picks 50 new sources, a new cut and a new pool, and scores the old
rewordings against them with no new call and no warning. In the review's proof run the verdict went
from fail to pass. The published 17 of 50 is not affected: the live check ran in one sitting on 7
November, and train has not changed since 31 October.

**How it was found.** A fresh review of `arena/novelty_check.py`, then a mock run on a rewritten
train file.

**The fix.** The first run records the train file's SHA-256 in the check's database, and a later run
on a different file is refused before any call. The live database had no record, so its next run
will record the current file, which is the one it was checked on.

**Regression test.**
`tests/test_novelty_check.py::test_a_database_started_on_another_train_file_is_refused_before_any_call`

## `data check` could leave an empty test file behind when run from outside the repo

**Architecture review, 7 December 2026.**

**What broke.** The checker pass writes `test.jsonl` even when there is no test set, so `data
check` notes which test files were missing and removes them again if they come back empty. It
read a relative `--judge-dir` from the folder the command was run in, while the Judge reads it
from the repo root. Run from anywhere else, it looked in the wrong folder, removed nothing, and
left an empty `test.jsonl` beside the placeholder pin, which makes the Judge refuse every later
run on that folder. It never happened on a real build: every check so far was run from the repo
root.

**How it was found.** Moving the six places that start the Judge into one module showed that two
of them read the folder one way and four another.

**The fix.** `arena/judge_client.py` now resolves the Judge folder for every start, the same way
the Judge does, and holds the claim check that `run` and `discover run` use. `data check` takes
its list of missing files from that resolved folder.

**Regression test.**
`tests/test_labelcheck.py::test_cli_data_check_leaves_no_test_file_where_there_was_none[True]`

## A database could be resumed under another backend

**Architecture review, 7 December 2026.**

**What broke.** A stored model output is found by cycle and step alone, whatever backend made it.
A mock `run` cycle stopped after its attack and resumed live would skip its finished steps and
finish with a live defence and post-mortem built on the mock attack, as one cycle. A
`discover run` or novelty check whose calls were all refused stored no call, so a later run under
another backend counted those refusals as its own. The novelty check refused a database holding
another backend's calls, but not the second case. None of this happened on a real run: each of
the 7 local agent databases holds calls from one backend.

**How it was found.** The architecture review asked whether a stored call should know which
backend made it. The plan review then showed that checking each stored call misses the steps a
resumed cycle skips, and the refusals that store nothing.

**The fix.** `llm.pin_backend` records the backend's name in the database the first time it is
used. A later use under another name, or a database holding another backend's calls, is refused
before any call. `run`, `discover run` and the novelty check call it before their first cycle and
stop for the operator when it refuses. The novelty check's own whole-database check is gone.

**Regression tests.**
`tests/test_orchestrator.py::test_a_cycle_resumed_after_its_attack_with_another_backend_is_refused`,
`tests/test_novelty_check.py::test_a_check_whose_every_chunk_was_declined_still_refuses_another_backend`,
`tests/test_discover.py::test_a_run_whose_only_round_was_declined_refuses_another_backend`

## `discover run --backend replay` stored an Attacker call the Judge then refused

**Architecture review, 7 December 2026.**

**What broke.** `discover run` passed its `--backend` word to the Judge as the targets' backend.
For replay the Judge needs a cassette of target answers, which `discover run` never sent and no
command records: a cassette holds only the agents' calls. So a replay round stored the Attacker's
call and then the Judge refused the screening. No replay discovery run was ever made; part 2 ran
live.

**How it was found.** The architecture review found two values for one run mode: the Attacker's
backend and the Judge's, set from the same flag by `discover run` and from separate flags by `run`.

**The fix.** A discovery run takes the Judge's backend from the kind of backend its Attacker runs
on, mock or live, so the two cannot disagree. A replay backend is refused before anything is
stored, and `discover run` no longer offers `replay` or `--cassette`.

**Regression tests.**
`tests/test_discover.py::test_a_replay_backend_is_refused_before_anything_is_stored`,
`tests/test_discover.py::test_the_judge_screens_on_the_backend_the_attacker_runs_on`,
`tests/test_discover.py::test_the_cli_has_no_replay_mode_for_discovery`
