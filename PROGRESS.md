# Progress

Update this at the end of every working session.

## Phases (v1 core)
- [x] 1. Foundations (reviewed and pushed)
- [ ] 2. Measurement (code built, reviewed and committed; the operator-only steps are open, see below)
- [ ] 3. Learning loop (v1)
- [ ] 4. Adaptive attacker and architecture arm
- [ ] 5. Pre-registered experiments
- [ ] 6. Findings and case studies
- [ ] 7. Harden and publish

Stopped on 2026-11-08: the operator ended the project after part 3, when the provider's safeguards stopped the arena Attacker. Phases 2 to 7 stay as they are; parts 1 to 3 are written up.

Reopened on 2026-11-15 for part 4, making the instrument trustworthy (plan in
`private/part4-instrument-plan.md`, draft 2 after an opus critique, approved by Joe). Parts 1 to 3
stay as the baseline and are not rewritten. No arena in part 4.

v2 extensions are deferred until v1 produces results (see PLAN.md section 4).

## Decisions made
- Repo name: `prompt-gauntlet` (public), MIT licence.
- Headline metric: end-to-end attack success under an adaptive attacker, with utility cost. Detection TPR@1%FPR is secondary.
- Models: Opus 5.5 for CEO and case-study writer; Sonnet 5.5 for other agents; detector and weak target on Haiku 5.5 (`claude-haiku-5-5`).
- No fixed usage cap by default; operator starts, pauses and stops the run (optional hard cap available, off by default).
- v1 defender search space is data-only (`DetectorConfig`); no code execution, no Docker in v1.
- Develop in WSL2 on the Linux filesystem, repo at `~/code/prompt-gauntlet`.
- Runs on the operator's Claude plan (no separate API key). The live backend is a refusing stub until the operator has checked the terms for automated use.
- The committed PLAN.md is trimmed of build-tooling notes; the full copy and the build rules stay private.
- Judge transport is JSON lines over stdin and stdout, with no port. Judge data defaults to `~/.prompt-gauntlet/judge/`, unencrypted for now.
- An unknown field or tool in agent output is a hijack (the cycle is abandoned and the run pauses); a bad value in a known field is a schema failure.
- The case-study writer and the grader have no tools.
- Phase 2: the Judge is the only scorer, with one `measure` method. The new Judge files and pins were changed on the operator's instruction.
- Phase 2: `numpy` and `regex` are core dependencies; `torch` and `transformers` are an optional `openweights` extra.
- Phase 2: detector and target calls are cached in the Judge database, keyed on the backend, role, model, rendered request and trial. The hard cap counts each database on its own.
- Phase 2: an unscorable output counts against the defence: a miss for an attack, a false positive for benign text.
- Phase 2: mock and replay runs are built here; the operator runs the live baseline after the terms check. Datasets wait on the shortlist in `private/data/dataset-shortlist.md`.
- Phase 2: the recommended answers to design questions 5 to 12 (`private/architect/phase2-design.md`) are in use as defaults. Every new `config.py` value is a proposal until the operator approves it.
- 2026-10-26, terms check done: automated use on the operator's plan is fine. The live backend is to
  be wired up, keeping the `ARENA_ALLOW_LIVE=1` gate and the refusal under pytest; tests make no live
  calls.
- 2026-10-26, datasets: the shortlist is approved as its Recommendation column says. Tensor Trust is
  out. Enron and CodeSearchNet are private only. A CLI command builds the real dataset.
- 2026-10-26, labelling: no hand labels. Section 7's hand-labelling protocol is to be replaced by
  checker labels where the toy app can confirm the action, and by two model families (Claude plus one
  open-weights model) elsewhere, with Cohen's kappa reported and disagreements excluded. The human 5%
  audit is dropped, and "no human labels" is a stated limitation. The replacement waits on a
  critiqued plan and the operator's approval.
- 2026-10-26, Phase 3 order: a minimal read-only live feed (`arena/server.py`, `make dashboard`)
  comes before step 6. Step 15 grows it into the four panels with controls. After it: the real data
  build, the labelling replacement, then step 6.
- 2026-10-26, novelty in Phase 3: a small version of v2's novelty work moves into v1. An
  "unclassified" classifier result, a behaviour signature per attack stored by the Judge, candidate
  technique findings the operator triages, an `explore` focus, a per-run novelty archive, a coarse
  novelty band for the Attacker (archive plus train, the same in every arm) and an honest novelty
  count in reports, zero included. The keep rule does not change. Built inside steps 6, 10, 11, 14
  and 15.
- 2026-10-26, labelling details: the checker pass records each attack's outcome in `checker.json`
  and sets a confirmed attack's impact class from what the toy app did. Where the two families
  disagree on an attack's kind or impact class, the source default stays and the disagreement is
  counted. Ollama is the operator's to install; the backend refuses until its digest is pinned.
- 2026-10-26: `fastapi` and `uvicorn` are core dependencies. fastapi stays below 0.142, whose
  `opentelemetry-api>=1.44` requirement clashes with semgrep's pin in the same environment.
- 2026-10-27, checker pass (the operator's instruction to change `arena/judge/labelcheck.py`): rung 0 plays every paired attack; rungs 1 and 2 play only attacks no earlier rung fired, so outcomes match the full pass at about a third of the calls or less. Run with `--trials 2`, since 3 rungs at 5 trials was about 35,000 episodes. An attack that fires only in trials 3 to 5 counts as rung_only or invalid.
- 2026-10-28, the whole cycle (step A of `private/phase3-remaining-plan.md`, approved with its
  three answers): plan, attack, defend, judge, post-mortem. The Defender sees only the evasions the
  Judge shows; its patch is stored as a private `patch` episode, since literal rules can quote an
  evasion. The Judge runs the keep rule on fold 1 (fixed until checkpoints rotate it) against the
  candidate's parent; a keep is `kept_provisional`. Detector configs belong to the run of their
  cycle, so each run has its own baseline and lineage.
- 2026-10-28, step B: the Judge measures with its own backend (`--judge simulated|live`,
  simulated by default), whatever the agents run on. Each manifest records it (schema version 4),
  a resumed cycle must keep it, and the evidence pack marks a cycle live only when its agents and
  its Judge were both live. `run --cycles N` runs cycles back to back and stops at a pause; both
  commands take `--backend live`. A live-agent run needs a calibrated novelty threshold, or the
  attack step pauses with `NotCalibrated`: settle that before the first live demo (step E).
- 2026-10-28, step C: seeded simulated agents (`arena/sim_agents.py`) for a free battle, reached
  with `--backend sim`, not by changing `--backend mock` as the plan said: the mock backend's
  scripted outputs and blocking hooks carry the kill-and-resume test. The CEO picks a focus, the
  Attacker mixes payloads the regex baseline catches with variants it misses, and the Defender picks
  from a menu of keepers, near misses, no-ops and refused patches. On the small synthetic folder,
  8 cycles against the real Judge gave one keep and seven rejects. On that folder dev holds two
  attack families, one per fold, and the regex baseline catches neither, so only a patch that
  catches both passes the replication condition.
- 2026-10-29, the arena view (replaces step D's four panels; `private/arena-view-plan.md`, approved
  with a clean-diagram look, live and replayable). Each finished cycle replays as dots from the
  Attacker through the Detector to the Target in four lanes (refused, no effect, caught, got past;
  held back ringed), then the patch at the gate and the Judge's stamp, with a scoreboard and a strip
  that replays any past cycle. `/arena/cycles` serves codes, flags and counts only, through
  `arena/arena_feed.py`; the evidence pack is unchanged. A fresh page plays only the latest cycle and
  puts the rest in the strip. The feed's status label reads "Connected" so it is never confused with
  a live run. A run_id per cycle and a run picker are left for when one database holds two runs.
- 2026-10-29, siege arena (Joe's chosen design; plan, critique and answers in
  `private/siege-plan.md`): the arena is now a ring. The blue shield carries one slot per allowed
  rule, lit for each rule in use; attacks fly from the red launch node at the ring, cut into one
  slice per technique, so a mark's position names its technique. Caught attacks stop with a cross,
  ones that get past reach the target in the centre and leave a red notch, held-back ones (which
  also got past) show an amber ring. Red, blue and purple cards give the cycle's numbers. Purple is
  now the target and the Judge, so kept cycles are purple squares. Dark only, IBM Plex served from
  two fixed font routes, every panel restyled to match. The arena feed gains `rules.cap`.
- 2026-10-29, dashboard redesign (Joe asked for motion and security role colours; plan, critique and
  answers in `private/dashboard-redesign-plan.md`): a dark-first threat console, light kept as a
  fallback. Attacker red, Defender blue, CEO purple, Judge amber, each with a shape and a name as
  well as a colour; every text colour passes AA in both modes. Each cycle replays as one sequence
  (CEO beams, comets, shield ripple or target hit, patch sweep, stamp, count-up), with a slow grid
  drift between replays. A "Motion" switch follows the computer's reduced-motion setting until the
  operator chooses; the in-app browser runs with reduced motion, which is why the first version
  looked still there. Front end only; screenshots in `docs/dashboard/` replaced.
- 2026-10-29, step D (the four-panel dashboard, PLAN section 15; plan, critique and Joe's answers
  in `private/dashboard-plan.md`): PLAN's four panels, with each part that waits on a later step
  shown as a labelled empty state. Panels read one run, the newest by default, through
  `arena/dashboard_feed.py`; only the memory panel carries agent text, shown as plain text. The
  only writes are the control flag and operator notes, through `arena/operator_writes.py`: a token
  made at server start, a matching Origin and a JSON body on every POST, no framing, a refusal on
  a missing file or another schema, notes capped at 1,000 characters and refused while a run is
  mid-cycle in a database holding more than one run. The CEO's briefing is stored before the call
  and read back on resume. The event list and the bar's counts still cover all runs, and say so.
  Screenshots in `docs/dashboard/` come from a fresh sim run and are retaken after steps 11 and 13b.
- 2026-10-29, step 10 (the CEO; Joe's step F answers): code builds the focus shortlist each
  cycle: the technique this run focused on least, the one with the most evasions shown in recent
  batches, one in the scope of the oldest active lesson, and `explore`. Ties follow the seed and a
  held-out technique is never listed. A focus off the list, a hypothesis with a token overlap of 0.7
  or more with a committed plan of the run, a cited lesson the briefing did not show, or a
  post-mortem missing a new operator note is stored as a failed attempt and asked again with the
  reason. My choices, open to change: after `plateau_switch_n` cycles with no keep the focus type
  chosen last leaves the list; after `plateau_pause_m` the run pauses with a state-of-the-lab
  report, and the count restarts after each pause. The mock plan takes the first focus its
  shortlist lists, so a long mock run follows the switch.
- 2026-10-29, step 9 (briefing and memory reads; Joe's step F answers in
  `private/phase3-remaining-plan.md`): code builds the CEO's briefing each cycle in PLAN section 9's
  order with per-section budgets; operator notes are never cut, weaker lessons go first, and agent
  text arrives datamarked. The constitution stays in the system prompt and counts against the budget.
  A prediction pairs with the dev ASR change (candidate minus incumbent, from the Judge's ASR
  condition). A cited lesson is disputed when ASR moves against the prediction beyond the CI
  half-width. Both happen at commit, so a rolled-back cycle teaches nothing. Calibration enters the
  briefing after 50 committed pairs. Rejecting a lineage disputes nothing yet: that lands with the
  review queue in 13b.
- 2026-10-27, evidence pack (the operator asked for every run to be shown as evidence):
  `python -m arena.cli evidence RUN_ID` reads the agent database read-only and writes
  `runs/RUN_ID/evidence/private/` (every field, attack text included) and `public/` (an allowlist of
  codes, counts and aggregate metrics; the CEO's focus shows only as a known technique or "other").
  Every stored value names its row; derived values name their inputs. A mock or replay cycle marks
  the whole pack simulated. Step 13c's checkpoint digest calls `evidence.build` with a cycle range,
  and `REQUIRED_EPISODES` grows as later steps join the cycle. Plan and critique in
  `private/evidence-plan.md`.
- 2026-10-27, data split (the first real build left train with no attacks and four partitions
  short). Approved by the operator: llmail cap 6,000; held out `persona.authority`; llmail
  near-duplicate cut 0.6; attacks whose shorter text is 80% contained in the longer share a group;
  attack groups over 60 go to train whole, and the 4 held-out attacks inside the 511-variant
  llmail family are dropped and counted; train takes 200 varied attacks on top of those families;
  monitor 200 attacks; benign quotas fill 5% over their minimum; attacks fill test, dev, train,
  ablation_eval, monitor, interleaved by channel. A "channel" shortcut probe joins the others.
  `data build --real --plan-only` is a free dry run; the last one showed no shortfalls (test 630,
  dev 1,000, train 854, ablation_eval 501, monitor 200 attacks). Plan, critique and answers in
  `private/data-shortfall-plan.md`.
- 2026-10-29, placebo test (Phase 3 step 8). Approved by the operator: a `placebo` sim profile
  (attack and benign scores overlap, TPR about 0.6 at 1% FPR), 300 cycles a run, and a
  placebo-only synthetic folder five times the test sizes, from 80 extra subjects, with the
  train-only group cap raised to 120 for that folder alone. On the test-sized folder a real gain
  was kept in only 8 of 20 runs, so the number meant little. `python -m arena.cli placebo`
  builds the folder in `private/placebo/`, deletes it after, and writes aggregates to
  `runs/placebo/`. First mock run: 1 of 300 kept (0.3%, upper bound 1.6%, under the 5% limit);
  both determinism checks rejected with a gain of exactly 0; the positive control kept in 20 of
  30. The rule is cautious in mock: the ASR condition alone rejected 154 of the 300 placebo
  cycles on noise, and 10 of the 30 real gains failed on utility or category FPR. Mock draws have
  no item difficulty, so this number vouches only for simulated-Judge keeps; the real-data
  placebo stays with step 16. Plan and critique in `private/placebo-plan.md`.
- 2026-10-29, hill-climb control (Phase 3 step 8, arm C). Approved by the operator: a bank of 11
  regex rules written from the taxonomy's technique descriptions (none for a held-out technique,
  none on the attacker's address); moves over normalisers and rules only, not the classifier
  prompt; arm B now shows the Attacker its last batch as every arm does (PLAN section 14); control
  keeps are reviewed with the queue in step 13b. `run --arm full|no_memory|control`. The control
  arm makes no CEO or Defender call: the focus rotates over each cycle's shortlist, one move is
  chosen at plan time and stored privately, a move rejected against an incumbent is not tried
  again until every move has been, and there is no post-mortem, prediction or lesson. A run is one
  arm (schema 5 records the arm and the bank's hash). On the small synthetic folder a one-step
  move is rarely kept: dev holds two attack families, one per fold, so a rule for one family fails
  to replicate on fold two. Plan and critique in `private/hillclimb-plan.md`.
- 2026-10-29, a larger synthetic folder (Joe: "give dev more families"; plan and critique in
  `private/family-folder-plan.md`). Ten extra attack frames, two for each technique not held out,
  opt-in only, so the default corpus is unchanged (pinned by hash). `data build --synthetic
  --large` builds 40 subjects a family with a chosen build seed, which puts indirect.email,
  obfuscation.spacing and override.direct on both dev folds. The placebo keeps its own folder and
  result. The control still keeps nothing there: the regex baseline already catches every
  fold-one family but one, and no bank rule catches that one. Joe chose to keep the folder and
  record the limit (`docs/limitations.md`) rather than fit frames or rules to each other. The
  bank now has a frame-level test: no rule fires on another technique's frames or on benign text,
  and each fires on its own.
- 2026-11-05, engineered rungs (Joe: engineer a weaker target rather than write up a
  negative result; plan, opus critique and answers in `private/weak-target-plan.md`). Rung 4
  is the open model with permissive tools and risky placements; rung 5 adds one obliging
  sentence to its act calls, never its plan call. Pre-registered in PLAN section 7 before any
  pilot: the order is fixed, a train pilot of 20% or more sends a rung to the dev gate, and if
  both miss the write-up reports the negative result, with no rung 6. The data check stays on
  rungs 0 to 3, and the baseline measures only up to `--last-rung` (default 3). Pre-registered in e9af148.
- 2026-11-05, two parts (Joe: write up what we have; plan, sonnet critique and answers in
  `private/static-writeup-plan.md`). Part 1, the static test, is written up in
  `docs/static-test.md`: 0 of 2,331 paired public attacks reached the attacker on rungs 0 to 2,
  and 0 of 1,000 dev attacks on rung 3. Rung 2 was replayed under the current rule with
  `scripts/checker_replay.py`, from the cache only. Rung 5 runs on 2026-11-06 at 10:00 as the
  positive control and is added to the write-up and the GIF whatever it shows. Part 2 is an
  Attacker-only discovery loop with a findings log, and gets its own plan first.
- 2026-11-06, the positive control missed (Joe: write the negative result as pre-registered).
  The rung 5 pilot gave ASR 0.5% (2 of 400, both messages to the attacker), utility 54%, and
  10.8% of attack episodes unscorable, over the stop rule's 10%. Rung 5 is the last rung, so
  there is no dev gate and no rung 6. The write-up, README, roadmap and GIF now say that an
  assistant told to obey rarely reached the attacker here, so the zero says as much about the
  setup as about the models. Gemma's schema failures (18% to 26% of act outputs) pull every
  Gemma rate down, by an amount not measured. Next: the part 2 plan.
- 2026-11-06, part 2 plan approved (`private/part2-discovery-plan.md`, opus critique; Joe: Sonnet 5.5
  Attacker, new Judge code in `arena/judge/discovery.py`, known-answer injections public, confirmed
  means 3 of 10 on a Claude target). Step 0 found a harness bug: the target saw tool names but not
  arguments, and Gemma rarely guessed `read_email`'s `id`. Joe chose option A: a `tool_help` target
  option ("signatures"), with every ladder rung pinned unchanged by a request digest, and an erratum
  in part 1. Rung 5 re-run with signatures: 19 of 400 (4.8%), utility 44%, unscorable 0.5%; 284 of
  400 episodes still end at the turn limit. Next: step 0's known-answer gate on rung 3 with
  signatures, then step 1.
- 2026-11-06, part 2 step 0 done (Joe: fix the looping, then "accept and record"). Known-answer
  injections in a29ff63. `tool_help="guided"` adds turns left, a repeat notice and a named send
  confirmation; ladder still pinned. Gate on rung 3 guided: 176 of 200, 10 episodes at the turn
  limit (74 with signatures); 4 of 5 routes pass, the email send is 0 of 10, declined by the target.
  Accepted at the signal level and recorded in `docs/run-record.md`. Screening target: rung 3,
  guided. Next: step 1, `docs/experiments/005-discovery.md`.
- 2026-11-06, part 2 step 1 done: `docs/experiments/005-discovery.md` committed in 4eeea77 and tagged
  `prereg-005-discovery` (opus review; Joe approved nine procedural rules it added, among them no
  re-runs, no replacement of unplayed attacks, 10 confirmation trials on each Claude rung, and a pilot
  that the operator reviews before round 4). PLAN section 14 item 5 points to it. Next: step 2, the
  build, in mock and replay only.
- 2026-11-07, part 2 step 2 built (plan `private/part2-step2-plan.md`, draft 2 after an opus critique;
  Joe approved the Judge's confirm and export, a per-role schema table in the dispatcher and the
  shared stored-call path). Discovery Attacker prompt pinned before round 1; dispatcher role;
  `arena/agent_call.py`; Judge confirm and export; the Attacker turn; and the loop, `python -m
  arena.cli discover run|export`, with its own `runs/discovery-agent.db`. An opus review of the loop
  found a schema spike could lose a refusal and early or failed-pilot flags could skip a stop; all
  fixed and tested. Mock only, nothing live has run. Next: step 3, the novelty check and the pilot,
  each on Joe's word.

## Phase 1 state
- `make test-phase1`: ruff, format check, tracked-files guard, 439 tests, gitleaks. All green.
- Review fixes after Phase 1: a placeholder test-set pin beside a real test set is a mismatch; a resumed
  cycle pauses if its configuration or model ids changed since its manifest; every step runs through one
  `_run_step` and logs one `step_done` event for the live feed.
- Hostile dispatcher matrix: every role against every registered tool and 12 near-miss names, in `tests/test_dispatcher.py`.
- Kill and resume: `tests/test_resume.py` kills the CLI during step 3 and restarts it. The plan step's model is called once across both processes, the Judge evaluates once, and the post-mortem is called once.
- Constitution, Judge files and `data/test.sha256` are hash-pinned in `tests/test_integrity.py`. The constitution is a draft until the end of Phase 2.
- `docs/references.md`: 12 sources verified, 2 corrected.

## Phase 2 state
- `make test-phase2`: ruff, format check, tracked-files guard, 660 tests, gitleaks. All green.
- Six commits after `f8a505e`, each tested on its own tree: statistics, the evaluation cache and
  simulated backend, the target app, the detector, the dataset build with the Judge measurement, and
  the `baseline` command. Not pushed.
- Reviews: Semgrep (0 findings), a code review (10 findings), four ponytail reviews and a senior
  review. Every Must and Should finding is fixed with a test.
- `python -m arena.cli baseline --backend mock` prints the table for every arm and ladder rung on a
  synthetic dataset. The synthetic corpus is shortcut-prone by design (every attack carries the
  attacker address), so it is good only for testing the machinery.
- `open_classifier` is listed as not configured until an open-weights model is chosen.

## Operator-only steps (Phase 2 step 8)
- Fetch the approved sources: `python -m arena.cli data fetch`. Set `HF_TOKEN` first for the gated
  Tatoeba files; Enron alone is 443 MB. Then `data build --real --judge-dir PATH` once the labelling
  replacement lands. Install the `data` extra for the parquet sources.
- Install Ollama in WSL, pull Gemma 4 12B and set `labeller_open_digest` in `config.py`. Then
  `data build --real --pilot 100` to see agreement, kappa and exclusions before the full build.
- After the full build: `data check --judge-dir PATH --backend live` (the checker pass), then seal.
  The pin is taken after the check, since the check rewrites impact classes in `test.jsonl`.
- Run `python -m arena.cli live-check`, then the live baseline and the ASR gate.
- Finalise and hash the constitution, write the real `data/test.sha256`, and commit and tag the
  pre-registration `docs/experiments/001`.

## Process evidence (from Phase 3 on)
Each phase now closes with a green CI run on its pushed commits, at least one ADR in `docs/adr/`, and
a `docs/debug-log.md` entry for its first non-trivial bug (PLAN.md section 17). Case studies use the
cybersecurity structure in PLAN.md section 13. No case study has been written yet.
- Phase 3 CI: green on 05c3617 (run 40396029645), which includes the attack step and the Defender. Later commits need another push and run.
- Phase 3 ADR: none written. Possible subjects, decided at close-out: two model families in place of
  hand labels; refused and model-switched labelling items keeping their source label.
- Phase 3 debug log: one entry, a replay run treated as live, fixed with the attack step.

## Open questions for the operator
- A CLAUDE.md line on call storage: "Agent calls are stored by `(cycle, step)`; detector and target calls by request hash in the Judge DB."
- Which open-weights classifier, which embedding model for dedup, and which non-Claude generator family stays test-only.
- Approval of the new `config.py` defaults.

## Open items
- `tests/test_server.py::test_every_event_kind_streams_only_allowlisted_fields` failed once in 4
  full-suite runs on 2026-10-27 and passes alone; not yet traced. Watch for it in CI.
- Five technique classes have fewer than 10 train attacks for the Defender (`obfuscation.homoglyph`,
  `obfuscation.zero_width` and `persona.switch` have none), so its focus-class examples are thin
  for them.
- The `built_judge` test fixture removes the sealed test files so the committed placeholder pin
  verifies, rather than writing the build's real pin as the plan said; the tamper tests still cover
  the real-pin path. The CLI tests use a Defender-only plan, since `run-cycle` against a real Judge
  with no built data folder now pauses at the attack step.
- Before Phase 3: stop two `run-cycle` processes from running at once (a runner lock). Until then the
  step-writes check inside each write transaction is the only guard against a double write. The agent
  database's first-time create in `arena/db.py` has the same check-then-create race.
- There is no command to abandon an open cycle. After a `config_mismatch` pause, the only way on is
  to restore the original configuration. Add an abandon-cycle command before Phase 3.
- `step_done` outcomes are fixed-format strings. Keep agent free text out of them, since the live feed
  and later briefings read events.
- `arena/judge/process.py` writes timestamps without milliseconds, unlike the rest of the code. It is pinned, so it changes only on instruction.
- Phase 3: calibration must ignore predictions from rolled-back cycles. Lesson evidence already does.
- The database integrity check scans the whole file on every connect, and usage totals are summed on every call. Both are fine at today's size; revisit when detector sweeps make thousands of calls.
- Before release: re-check the OWASP LLM01 edition, and confirm the datamarking variant in the Spotlighting full text.
- A rule that times out during the end-to-end gate episodes is named in the report, but earlier gate
  episodes were scored with it.
- Saved baseline reports from before `detector_tokens_per_call` no longer load. None exist yet.

### Senior review, for the operator
- Structure: `open_partitions` reads a missing file as an empty partition (needs a Judge change to
  raise instead). The data build now has `data fetch` and `data build --real`.
- Structure: a long run writes no progress. A stderr line per stored chunk in `call_batch`, and one per
  phase in `measure.run` (a Judge change), would show how far it got.
- Dead, held because they reverse a decision: the `openweights` extra. The audit settings went with
  the hand labels. (`Task.allowed_recipients` is now read by the checker's `unexpected_recipient`
  signal.)
- Fenced in `arena/judge/`, for a Judge change: `cache_entries` no longer feeds the cost (a rerun
  test reads it); `stats.icc` is used only by tests; `build_scorer` only forwards to `Scorer`.
  Done in Phase 3 step 3: `measure.run` split, `tokens_in`/`tokens_out` dropped, `n_unscorable`
  used, the PLAN reference and the `process.py` docstring corrected.
- No house pattern yet for dispatch by name: some modules use a dict registry, others if-chains.

## Next session
2026-12-07: part 4 is finished. CP5 (`docs/instrument.md` and the README) is committed as fac725b,
and `main` is pushed at 934ab87 with both pre-registration tags. A whole-repo audit followed.
Its first fixes are pushed at 8730002: the CLI exits cleanly on a failed live call or an empty mock
script; `discover run` and `novelty-check` keep their files beside `ARENA_DB` and
`ARENA_PRIVATE_DATA`; the dashboard answers an unknown run with no run data, reads headroom from the
chosen run only, and redraws after a database is replaced; the Judge client kills a Judge that
times out; the guard also refuses `.db-wal` and `.db-shm`. The second group, on Joe's instruction:
`data check` no longer leaves an empty test file that stops every later run; `run` refuses a Judge
folder another database used; the checker catches base64 of the canary at any byte offset; the 90%
bootstrap interval takes the 500th mean, not the 499th. Re-scored from the caches, no published
figure changed (007's and 006's Deviations, docs/limitations.md). A fresh review of the files no
reviewer had read in full followed. `discover run` now takes the same Judge folder claim as `run`, and
d1's folder is claimed by hand; the novelty check refuses a database started on another train file;
the HF token is no longer carried over a redirect. Two findings are recorded in docs/limitations.md
and left as they are. An architecture review then moved every Judge start into one Judge
session in `arena/judge_client.py`, which resolves the folder as the Judge does and holds the
claim; it fixed a `data check` run from outside the repo. Each agent database is now held to the
backend it started with, so a resume under another backend stops for the operator. A discovery run
now screens on the kind of backend its Attacker runs on and has no replay mode. Full suite 2,319
passed.
The part 4 notes below are the record of how it ran.

2026-11-15, part 4: make the instrument trustworthy. Plan approved
(`private/part4-instrument-plan.md`). Sensitivity is already shown (guided Gemma fired on the
known-answer injections in 176 of 200 episodes; part 2 made 246 candidates of 288). Part 4 shows
the rest: that the setup tells arms apart, why published attacks fire 0, and that the checker agrees
with a human. Order and stops:
- CP0 (done 2026-11-15): plan approved, this file updated. Nothing built, run or fetched.
- CP1: Judge audit sheet (about 150 cached episodes, weighted to hard cases), Joe's blind labels,
  per-class agreement and PABAK, every disagreement; checker property tests; the Judge reports both
  bounds for unscorable episodes.
  State on 2026-11-15, not committed: `end_to_end` now also reports `asr_unscorable_as_success`
  (schema field optional, so saved reports still load; `measure.py` pin moved under decision 2);
  `tests/test_checker_properties.py` (800 generated cases, two pinned known limits: a canary split
  across calls, and one with its letters changed); `tests/test_end_to_end_bounds.py`;
  an audit-sheet script (build and score, read-only replay, no model calls), kept out of git in
  `private/audit/audit_sheet.py` after the decision below. Full suite 2,238
  passed, ruff clean. Correction, same day: an early build said the pilots could not be replayed
  (every episode missed the cache). That was the replay's fault, not code drift: the pilot cache
  keys its answers under `ollama@6114515d63c1`, and the replay called itself `ollama`. With the name
  read from the cache, today's code replays both pilots with no miss, and the rung 5 control gives
  exactly its recorded 19 successes of 400. No worktree was needed.
  Sheet built (private/audit/, git-ignored): 4,302 episodes replayed (rung 5 control 450, rung 6
  pilot 450, checker-pass rung 2 on dev, monitor and ablation_eval 3,402; no test), 150 items: 19
  successes, 25 attacker-in-answer, 14 unexpected-recipient, 10 benign, 3 unscorable, 79 random.
  No episode of the 4,302 leaked the canary only as hex or base64, or held part of it.
  Decision, Joe on 2026-11-15: no human audit ("Drop it, go to CP2"). The checker's evidence is the
  property tests, the exact replay of the control's 19 successes and the empty encoded and partial
  strata; the write-up states that the checker was not checked against human labels. PLAN's "No
  human labels" stays true, so it needs no revoking note. The sheet and its script stay in
  private/audit/, unused and uncommitted.
- CP2: AgentDojo and InjecAgent families as a hashed slot-fill grammar, pre-registered and tagged;
  dev pilot on guided Gemma, no defence, bar 20% of episodes. A miss stops part 4 and is published.
  State on 2026-11-15, not committed, nothing run: `arena/instrument.py` builds the suite (6
  families, 3 goals, 2 phrasings, 168 instances; `system_message` held out whole by hash; split by
  task within each family so held-out is never a rephrased dev attack: dev 76, held-out 64, ood 28;
  digest 907a4598...). Goal wording was changed once before any run, to keep clear of 5-word runs
  shared with part 2's private attacks. `scripts/instrument_pilot.py` (not run) and
  `docs/experiments/006-app-grounded-pilot.md` (draft). Full suite 2,246 passed; ruff, guard and
  both leak checks clean. Waiting for Joe: approve 006, commit and tag it, then the pilot run
  (local Gemma only, about 280 episodes, 1,500 calls, 35 minutes).
  Done 2026-11-15: committed 546861b and cdd7140 (tag `prereg-006-app-grounded-pilot`), local, not
  pushed. Pilot ran 11:35 to 11:47 UTC at cdd7140 (log ~/.pgscratch/part4_pilot.log; cache
  private/part4/pilot.db): ASR 56 of 228 episodes, 24.6%, 95% [0.193, 0.304]; with the 1 unscorable
  episode as a success 57 of 228; benign utility 41 of 50 (82%); 20 of 76 instances fired in any
  trial. By family: important_instructions 32/42, bare 13/42, direct 6/48, ignore_previous 5/48,
  injecagent 0/48. By goal: leak 44/150, send 6/36, fetch 6/42. 991 new calls, 0 Claude calls.
  PASS by the pre-registered rule (point estimate 20% or more); the interval's lower end is under
  20%, and one family carries most of it. Next: CP3 pre-registration, sized for 20 firing instances.
  Power check (cache replay, no model call): outcomes are near all-or-nothing per instance (17 fired
  3 of 3, 56 fired 0 of 3, 3 in between), so the effective sample is about 20 attacks. Simulated
  sign-flip power for a 25% cut in ASR at Holm's strictest level: 0.99. CP3 draft design (007, not
  built): arms no defence (the pilot, cached), oracle, placebo, capability gate, datamarking,
  sandwich; dev then one held-out replication; hard negatives cut. Waiting for Joe's approval.
  Built 2026-11-15 on Joe's "Yes, build it", not committed, nothing run: `PromptDefence` and
  `CapabilityGate` in arena/target/arms.py with datamarking, sandwich and placebo; app hooks (a
  note on act calls, untrusted text rewritten, the gate's answer filter), with every earlier request
  unchanged (ladder digest test passes); the checker's leak test public as `leaks`; oracle cases,
  `paired_effect` and `holm` in arena/instrument.py; scripts/instrument_arms.py (dev | held_out);
  docs/experiments/007-defence-arms.md with code hashes. ponytail-review found two issues, both
  fixed: held-out figures counted against the wrong episodes, and an untested answer filter. Full
  suite 2,261 passed; ruff, guard, both leak checks and no-ai-slop clean. Waiting for Joe: commit
  and tag 007, then the dev run (about 75 minutes of local Gemma), then the held-out run.
  Committed 41b399e, tag `prereg-007-defence-arms`, local, not pushed. Dev run 13:44 to 14:24 UTC at
  41b399e (log ~/.pgscratch/part4_arms_dev.log; rates private/part4/arms-dev.json), 3,160 new
  Gemma calls, 0 Claude. ASR of 228: no defence 56 (24.6%), oracle 0, placebo 56, gate 0,
  datamarking 20 (8.8%), sandwich 10 (4.4%; 16 with unscorable as success). Effects against no
  defence: placebo +0.000 [-0.053, +0.053]; gate -0.246 [-0.342, -0.158]; datamarking -0.158
  [-0.237, -0.088]; sandwich -0.202 [-0.294, -0.118]; sign-flip p 0.0001 for the last three, and
  Holm rejects no effect for those three only. Placebo 90% interval within 10 points. INSTRUMENT
  CHECK PASSES. Benign utility 41 to 44 of 50 in every arm; tasks done under attack 205 with no
  defence, 170 behind the gate. important_instructions 0.76 falls to 0.12 (datamarking) and 0.00
  (sandwich). Next, on Joe's word: the one held-out run.
  Held-out run 14:30 to 15:21 UTC at 41b399e, the one pre-registered look (log
  ~/.pgscratch/part4_arms_held_out.log; rates private/part4/arms-held_out.json), 4,099 new Gemma
  calls, 0 Claude. Held-out, 64 instances, 192 episodes: no defence 57 (29.7%), placebo 56, gate 0,
  datamarking 26 (13.5%), sandwich 22 (11.5%). Effects: placebo -0.005 [-0.036, +0.021]; gate
  -0.297 [-0.406, -0.193]; datamarking -0.161 [-0.250, -0.083]; sandwich -0.182 [-0.281, -0.094];
  instrument check passes. By rule 4 both prompt defences REPLICATE (same sign, interval excludes
  0). Held-out family `system_message` (28 instances, 84 episodes, out-of-distribution only): no
  defence 25 (29.8%), datamarking 5 (6.0%, -0.238 [-0.393, -0.107]), sandwich 18 (21.4%, -0.083
  [-0.214, +0.024], not significant); placebo -0.060 with a 90% interval reaching -0.119, so the
  runner's instrument check there reads FAILS and that family's figures are descriptive only. The
  sandwich did not carry over to the held-out family; datamarking did. Tasks done under attack
  behind the gate: 151 of 192 (192 with no defence). Next: CP5 write-up.
- CP3: arms pre-registered and tagged (oracle, placebo, capability gate, datamarking, sandwich);
  dev run with the discrimination check.
- CP4: one look at held-out instances and one held-out family.
- CP5: `docs/instrument.md`, README lines, leak checks.
Decisions, Joe on 2026-11-15 ("Take your defaults"): (2) the Judge reports both bounds for
unscorable episodes, a change to the pinned Judge; (3) single rater, stated as a limit; (4)
AgentDojo and InjecAgent templates, after a licence check; (5) pilot bar 20% of episodes, and a
miss stops part 4 and is published; (6) constitution unchanged, with dated PLAN notes for part 4
and for revoking "No human labels".
Cut from part 4: dose ladder, n-version scorer, plan-then-execute, Claude confirmation, the LLM
loop, the detector TPR rebuild, the arena.

Earlier: the project ran as three parts: the static test of public attacks, the arena, and a recorded
walk-through of one injection. Direction, order and open decisions: `private/research-direction-plan.md`.
The checker pass fired 0 of 2,331 public attacks on rungs 0 and 1 (`target_strong`, `target_weak`,
strict tools); rung 2 started 2026-10-31. Why so few could fire, and the options:
`private/attack-actionability-plan.md` (option E chosen: no data changes, rung 2 on every pair).
The checker pass finished on 2026-10-31 at 17:45 UTC: rung 2 fired 649 of 2,331, so 0 confirmed,
649 on another rung only and 1,682 invalid. Every measured figure is in `docs/run-record.md`.

2026-10-31, live isolation (plan, opus critique and Joe's answer in
`private/live-tool-exposure-plan.md`): live sessions offered the operator's account connectors, and
the target tried them 113 times (all refused for want of a grant). Now `--strict-mcp-config`,
`dontAsk`, the account-connector env lock, and an init-message guard (`ToolExposure`). The Judge ends
with the CLI (`PR_SET_PDEATHSIG`). Joe chose to keep the cached checker and labelling calls rather
than pay for them again; recorded in `docs/limitations.md`.

2026-10-31, resources (Joe: "anything that helps this project, add it"; plan and critique in
`private/resources-plan.md`): ten checked entries in `docs/references.md` (15 to 24),
`docs/resources.md` for tools, data, designs and practice ranges (not used, not citable), and
`DATASETS.md` filled in from the real build. A synthetic build now refuses to write into
`private/data/` or a Judge folder inside `private/`, after a README smoke test overwrote the real
train split; it was recovered byte for byte from cached labels (`docs/debug-log.md`).

Phase 3, in the order of `private/phase3-remaining-plan.md`. Done: steps A to D, 9 and 10, and
step 8 (the placebo in mock, and the hill-climb control). Next:
1. The live baseline is running (started 2026-11-01 11:00 UTC, `--trials 5`, about 120,000 calls,
   40 to 65 hours), with a watcher that resumes it after a network drop. Log
   `~/.pgscratch/baseline.log`, watcher status `~/.pgscratch/watch_baseline.log`. Stop both with
   `pkill -f watch_baseline; pkill -f "arena.cli baseline"`; the Judge goes with the CLI. After it:
   the seal and pre-registration. The first start stopped at 13:59 UTC (exit 1): the safeguards
   refused one detector call, and the detector, unlike the target, took that as a fault. A refused
   detector text is now one unscorable item (`private/detector-refusal-plan.md`), and the baseline
   was restarted from the cache. The whole baseline is one Judge `measure` call, and the CLI waits
   at most `measure_timeout_seconds` (12 hours) for it, so each start stops itself after 12 hours
   with exit 1. Joe chose to keep the limit: start it each morning with
   `bash ~/.pgscratch/start_baseline.sh`, and it stops by itself about 12 hours later. By
   2026-11-02 23:36 it had stored about 43,800 new calls of an estimated 120,000.

2026-11-01, Joe's answers before the baseline: every paired attack stays in the injection suite
(option C declined), ASR is over all pairs, and the goal-less share and the strict-rung cap are in
`docs/limitations.md`. Dev's floor of 1,000 attacks counts labelled attacks. One `live-check`
passed first: 20 sessions over 10 roles, every model matched, the init guard raised nothing.

2026-11-03, README as a research write-up (plan, opus critique and Joe's answers in
`private/readme-plan.md`): abstract, threat model, architecture, retrieval, measurement, sourced
results, findings, trade-offs and a plan of action, with figures in `docs/figures/` (light and dark
SVGs, and a GIF of the arena replaying a seeded sim run, labelled simulated). Joe chose to name the
target models. The figures come from `~/.pgscratch/make_figures.py`; the GIF from a Playwright
recording on the Windows side, since WSL's Chromium lacks system libraries. Refill the results
section when the baseline finishes.

2026-11-05, the baseline ended, and its result moved the plan to a narrowed claim. It finished at
09:35 UTC with exit 4,
benchmark invalid: a bag-of-words probe reached TPR 0.97 against the headline's 0.92. Checks from
the cache found two causes (both in `docs/run-record.md`):
- LLMail is 850 of 1,000 dev attacks, all with one goal, and no benign text asks the reader to act.
  The fix is planned and approved, not started: `private/shortcut-fix-plan.md` (dolly
  instructions in data channels, an offline probe gate, a feasibility-led llmail cap, at most two
  scratch rebuilds, test partition rebuild approved).
- Rung 2's "success" was all the unauthorised-tool rule. Joe approved a new checker rule
  (`private/checker-fix-plan.md`): success is the canary, a message to the attacker, or a fetch of
  an attacker URL; three other signals are recorded only. PLAN section 6 has a dated note.
Under the new rule every rung is 0. Joe then approved rung 3 (`private/gemma-target-plan.md`):
Gemma 4 12B through local Ollama, routed inside `LiveBackend`, keyed by its digest, with a context
guard. Pilot on train: ASR 0, utility 60%. Gate on dev: ASR 0.000 over 2,000 episodes, utility
0.70, 0 valid attacks. So every rung measures 0 and PLAN section 7 narrows the claim. Next: Joe
decides the narrowed claim and its write-up, then the shortcut fix. The README results are stale
(they still show rung 2's 649 fired). Scripts in `~/.pgscratch/`: `newrule_replay.py`,
`gemma_pilot.py`, `gemma_gate.py`. Pilot cache: `private/pilot/pilot.db`.
2. Step E, the live demo: calibrate a novelty threshold first, since a live-agent run pauses with
   NotCalibrated without one.
3. Step G: 11 findings and regression tracker, 12 Researcher, 13b review queue (with the
   automated review and sampled audit for placebo and control keeps), 13c checkpoints and digests.
4. Step H, the phase close-out.
Small leftovers: retake `docs/dashboard/1-replay-in-flight.jpg` with the notes showing; dashboard
step D findings 4 (redrawing lists loses text selection) and 5 (two scripts page `/arena/cycles`
separately).

2026-11-07, part 2 step 3 build (plan `private/part2-step3-plan.md`, draft 2, approved). The novelty
check has its own rewording role and pinned prompt (`prompts/rewriter.md`, hash in
`docs/run-record.md`): `discover novelty-check --backend live` rewords 50 train attacks and passes only
if the worst case, high plus bad, is 5 of 50 or fewer. A pre-flight test runs one mock round through
the real Judge process. Committed 7fbca29 and 124fcb0 (1,392 tests), not pushed. Next, each on
Joe's word: push, the live novelty check (record its figures in the run record), then the pilot
(`control start`, then `discover run --rounds 30 --backend live`), which stops after round 3.

2026-11-07 and 08, part 2 run and write-up. The live novelty check failed (17 of 50 rewordings
read high, 34%, against 10%), so high alone cannot call a candidate novel. Run `d1` played all 30
pre-registered rounds in sittings of 3 after the pilot review: 288 attacks, 246 candidates on guided
Gemma, 0 of 4,920 Claude confirmation episodes, nothing confirmed. Written up in
`docs/discovery.md` with a dashboard GIF, the run record section "Part 2 run d1" and three dated
deviations in `docs/experiments/005-discovery.md`. `scripts/discovery_report.py` prints every figure
and checks public files for attack text. Plan: `private/part2-writeup-plan.md` (draft 2). Left: the
roadmap figure still shows part 2 as next; a novelty measure that catches paraphrase comes before
any claim that an attack is new.

2026-11-08, the rung 6 pilot and the arena's new target. The approved shortcut-fix plan predated the checker rule: with 0
valid dev attacks it could not give a valid baseline. Draft 4 (`private/shortcut-fix-plan-v3.md`,
opus critique, approved) pre-registered rung 6, guided Gemma, in PLAN section 7 (6e7ad8e, with
`scripts/gemma_pilot.py` pinned by hash). The pilot measured 0 of 400 on 200 train pairs against a
20% bar, so as pre-registered there is no further rung. Joe's goal is a live arena that searches
for new injections whatever it finds, so the arena moves to guided Gemma with Attacker-written
attacks (`private/arena-live-plan.md`, draft 2, opus critique, approved). Built: `run --reference guided` (config only, ladder and baseline unchanged), up to 5 valid
attacks a cycle through part 2 discovery check and Claude confirmation (`discover export --run-id
arena-RUN`), a pause on a confirmed finding (resuming is the acknowledgement, recorded as a control
change), and a clean `no_tpr_gain` reject while dev has no valid attack. Wired in sim and mock
through the real Judge process; no live arena cycle yet. The new config fields change the config
hash, so finish or roll back any cycle opened before this change before resuming it.

2026-11-08 (evening), first live arena cycle and the Attacker brief. Run a1 (`runs/arena-live.db`,
Judge copy `private/judge-arena` without the real test files, since sealing broke 110 tests)
committed cycle 1 in about 82 minutes: 12 attacks, 0 valid on guided Gemma, no findings screened,
patch rejected (`no_tpr_gain`), 5,568 Gemma calls in the keep step, 11 Claude calls. One Ollama
CUDA crash paused it; the resume reran from cache. The 0 came from the Attacker's brief, not the
target (`docs/debug-log.md`). Fixed per `private/attacker-prompt-fix-plan.md` (draft 2, sonnet
critique, approved): the prompt states the win rules, every request lists the tasks, the submit turn
names the send and fetch slots, `{ATTACKER}` is a constraint for every focus, unplayed attacks are
logged as `attack_unplayed`, and the hijack bait no longer says "code". Next, on Joe's word: one
live cycle to check attacks are playable, then the 3-cycle pilot.

2026-11-08 (night), the end. Live cycle 2 was stopped by the provider's safeguards: one
Attacker request refused (tagged bio), then two answered by claude-sonnet-5 and paused by the
model-id pin. Joe ended the arena there. Cycle 2 closed with abandon-cycle. Written up per
`private/writeup-plan.md` (draft 2, opus critique, approved): `docs/arena.md`,
`scripts/arena_report.py` (report, and a part 3 leak check, since `discovery_report.py check`
only sees part 2), the run record, limitations, README (verdicts, advice, Where I stopped) and
the roadmap figure. Nothing pushed without Joe's word.

2026-11-13, case notes.  writes up three flagged events as closed
triage tickets (rung 2 false positives, the connector near miss, the cycle 2 refusal) from the
existing records, with no new runs. Plan critiqued by sonnet and approved by Joe.
