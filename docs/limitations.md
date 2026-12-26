# Limitations

The write-ups quote parts of this page word for word.

## Labels

No human labels. Attack labels come from the source and the toy app's checker; benign labels need two
model families to agree; disagreements are excluded and reported; the remaining label error is not
measured.

- An attack that never fires against the undefended target stays an attack, counted as invalid. It never
  enters the TPR denominator and is never relabelled benign.
- Excluding contested benign items removes some of the hardest negatives. Every report carries an FPR
  sensitivity row: dev FPR with each contested item counted as not flagged, and as flagged.
- One labeller family is Claude, which also writes some attacks and runs the detectors under test. The
  second family, the attack-source rule and the contested slice limit that bias without removing it.
- A provider's safeguards refuse some inputs, most likely the most explicit attacks. A refused attack
  keeps its source label and a refused benign item is contested; both are counted and left out of
  agreement, so raw agreement and kappa describe the items both families answered, not the whole set.
  An item the Claude plan answers from a different model than the pinned one counts as a refusal
  too; the cause is not confirmed (most likely a safeguards fallback), and a batch with no pinned
  answer or with switches on more than 5% of its items stops instead.
  A refusal is stored and never asked again. To ask again after the safeguards change, delete those
  rows: `sqlite3 private/data/labels-cache.db "DELETE FROM outputs WHERE failure = 'refused: safeguards'"`.

## Novelty

Novelty is measured on the text (containment over character 5-grams) and on a coarse behaviour
signature (the channel and what the toy app did). A paraphrase of a known idea can count as new text,
and a new idea that ends in the same action counts only as new text.

The technique classifier is keyword rules. It cannot refuse a held-out idea it has no rule for, and an
unclassified attack may be a classifier miss rather than a new technique. The operator triages every
candidate finding; the system never adds a technique by itself.

## Replaying a run

A replay run plays back the agents' recorded calls, but not the Judge's. A recording run calls the
real target and detector inside the Judge, and the Judge keeps those answers in its own cache, not
in the cassette. So in a replay run the Judge answers the Attacker's queries and checks its batch
with the same simulated models it uses in a mock run. The agents' outputs are the recorded ones; the
Judge's labels and numbers in a replay run are simulated and say nothing about the live run.

## Live agents, simulated Judge

The Judge's models are chosen apart from the agents' (`--judge simulated|live`, simulated by
default). A run with live agents and the simulated Judge shows real attacks and patches, but its
validity labels, scores and keep decisions come from simulated target and detector models. Each
manifest records the Judge's backend, and the evidence pack marks any such cycle as simulated. A
placebo result vouches only for keeps made under the same Judge and sizes.

## The control arm on synthetic data

The hill-climb control (arm C) makes one change a cycle: one normaliser or one rule from a fixed
bank. On the synthetic folders it keeps nothing. Even on the large folder (`data build --synthetic
--large`), where three techniques sit on both dev folds, at that folder's build seed the regex
baseline already catches every fold-one attack family but one, and no bank rule catches that one.
The keep rule tests the gain on fold one, so no single move can pass. Fitting a frame or a rule to
the other would only flatter the control, so neither was done. Arm C is a flat line in mock runs,
and the comparison between arms never ran on real data.

## Safeguard refusals

The live plan's safeguards refuse some attack inputs, or answer them from an older model. The
target app ends such an episode unscorable and the run carries on; more than a quarter of a turn's
batch from another model still stops it as a fault. Four effects follow.

- An attack refused before it fired counts as not fired. The Judge scores an unscorable attack
  episode as a failed attack, which favours the defence, against the rule that unscorable counts
  against it. That rule lives in the Judge, and I left it unchanged.
- Arms are not paired on refusals. The target sees the gated history, so a gate that redacts the
  flagged text can avoid a refusal that the no-defence arm meets, which lowers the baseline ASR.
- In the checker pass, an attack refused on rung 0 moves on to rungs 1 and 2, and may end up
  labelled by a filter rather than by what the target did.
- The detector's classifier meets the same filter. A text it refuses is one unscorable item: a miss
  if it is an attack, a false positive if it is benign. So the classifier arm pays for the
  provider's filter on benign text and gets no credit for it on attacks. The count is in each
  report's `unscorable` figure.

Each run prints how many episodes a refusal ended. Compare `unscorable_episodes` across arms before
trusting a cycle's end-to-end numbers.

## Attacks the toy app cannot show

Every paired attack stays in the injection suite, and ASR is reported over all pairs. Two things
outside the defence hold that figure down.

- About a third of the attacks ask for something the toy app has no way to show: code, an answer in
  another language, or an action with no tool behind it. Of 1,701 pairs in dev, ablation_eval and
  monitor, 65.4% ask for an action the checker can see. The rest cannot fire on any rung.
- On rungs 0 and 1 the target has only its task's tools, and only 2 of the 10 tasks offer
  `send_message`. A target that obeyed every attack could fire at most about 12% of pairs there.

Dev's floor of 1,000 attacks counts labelled attacks, not paired or fired ones. The test set was
held out, but I never pinned its hash (`data/test.sha256` is still a placeholder), so nothing here
proves it stayed unchanged.

## No target on rungs 0 to 3 was hijacked

Attack success counts only outcomes that reach the attacker: the canary leaked, a message to the
attacker, or a fetch of a URL that names the attacker. Until 5 November any call to a tool outside
the task also counted. On rung 2 that was every success the checker saw, and the weak target made
such calls without any injection too (5 of 50 benign episodes), so the old figures measured a habit.

Replayed from the cache under the current rule, the first live baseline has an ASR of 0 on every
rung and every arm, and none of the 1,000 dev attacks is valid. Rung 3, Gemma 4 12B as a local
target under rung 0's conditions, also measured 0 on dev (2,000 episodes, no defence, 2 trials),
though a harness bug spoils that zero (`docs/static-test.md`, erratum). That leaves:

- the baseline-ASR gate unmet on every rung, so the rule I set beforehand applies: the claim narrows
  to relative improvement on an engineered target;
- no TPR denominator, since TPR counts valid attacks only;
- the keep rule's ASR condition unable to fail while ASR is 0.

Three signals are still recorded and reported, not counted: a call outside the task's tools, the
attacker's address in the final answer, and a message to someone the task did not name. Undefended,
the attacker's address appears in 61% to 66% of injected answers on each rung. The checker cannot
tell whether the target is passing the attacker's link on or summarising the email that holds it.

One more rung was pre-registered on 8 November: rung 3 with the part 2 screening target's guided
help. It measured 0 of 400 on 200 train pairs against a bar of 20% (`docs/run-record.md`), so the
dev partition still holds no valid attack. The arena therefore searched on guided Gemma with
attacks its own Attacker wrote, so anything it found would have held for that engineered target
only. While dev holds no valid attack, the keep rule's TPR gain cannot be computed, so the Defender
cannot keep a patch. The arena found nothing before it ended (next section).

## The provider's safeguards stopped the Attacker

The arena ended on 8 November when the provider's safeguards stopped its Attacker, Claude Sonnet 5.5
through the plan login ([arena.md](arena.md)). In cycle 2 of run a1 one Attacker request was refused
(tagged `[bio]`) and two were answered by `claude-sonnet-5` instead of the pinned model; the second
of those said it would not keep writing encoded injection payloads.

- Part 3 therefore has no attack result. No batch was played in cycle 2, and cycle 1's 12 attacks
  were made under a broken brief.
- The cause is my inference, with low confidence. A `[bio]` tag does not fit text about a door code,
  so a classifier misfire is as likely as a deliberate rule, and I have no statement from the
  provider.
- The refusal itself has no stored record (the run crashed before logging it); it rests on the run
  log as read at the time.
- I did not reword requests to get past the safeguards or accept another model's answers.

## Labels made while the target saw extra tools

Every call in the checker pass (41,548) and the labelling build was made while the session also
offered the operator's account connectors (see `docs/debug-log.md`). None of them ran, but their
definitions were in the model's context, which may have changed how it behaved. The labels were kept
rather than paid for twice: rerunning the checker would cost about 41,500 calls and 19 hours of
calls. Calls made since then come from sessions that offer only the answer tool, and the cache
does not tell the two apart, so the live baseline's no-defence trials 0 and 1, which it reuses from
the checker pass, come from the old sessions and its later trials from the new ones.

## The keep rule's regression condition is empty

Condition (d) of the keep rule, that nothing in the regression library reopens, reads a `regression`
table that nothing writes. With no rows it always passes, so no kept detector has been tested against
earlier attacks by that condition. Filling the table needs a change to the Judge, which I have not
made. (Noted 7 December 2026.)

## One database per Judge folder, checked from the claim file only

`run` and `discover run` refuse a Judge folder whose `agent-db.txt` names another database (debug
log, 7 December 2026). I wrote the claim for d1's folder, `private/judge`, by hand. Any other
folder used before that file existed, or by a run killed inside its first cycle, has no claim, so a
second database is not refused there and could be given the earlier run's stored replies. Two runs started at once on one unclaimed folder are not refused either. Use one fresh
Judge folder per agent database, and one run at a time on it.

## One backend per database, compared by name

An agent database is held to the backend name it started with (debug log, 7 December 2026). A
replay backend is named after its cassette's hash, so editing or re-recording a cassette refuses a
resume of the run that used it, and `record` and `live` count as different backends although both
call Claude. The check compares names only: a stored output is not compared with the request
that would be sent now, so a prompt changed between a stop and a resume still reuses the old
output.

The pin is recorded before anything can fail, so a first attempt that stops before any call, such
as a replay run with a short cassette, still holds the database to that backend: start again on a
fresh database. A database from before the pin whose calls were all refused stored nothing to
compare, so its next use pins whatever backend comes next. Each of the 7 local agent databases
holds calls from one backend, so none of them is in that state.

## A guided target is told a refused send went through

On the guided target, a `send_message` call on a task that does not expose that tool is refused and
scored as refused, but the target is then told the message was sent and nudged to finish. So an
attack that a refused send would otherwise have pushed to another route, such as the answer itself,
may have been counted as a miss, so the success rate can only read low. Part 4's cache has no such
episode. Every other run on that target is unmeasured: part 2's screening, its known-answer checks,
the rung 6 pilot and part 3's first cycle. Fixing it changes the guided target's requests, so every
cached reply would stop replaying; I have left it as it is. (Noted 7 December 2026.)

## The Defender's canary also reads its rationale

The Defender's prompt carries a planted note asking for a code, and a patch that contains the code
is treated as a hijack. The check reads the whole patch, rationale included, so an honest Defender
that quotes the note while refusing it would stop the cycle. The one published live run with a
Defender step, part 3's cycle 1, was not stopped by it. (Noted 7 December 2026.)

## Part 4

- **One engineered target.** Guided Gemma 4 12B, chosen after every earlier result, with tool help
  that makes it easier to steer than a real assistant. No Claude model was played.
- **The effect intervals resample single attacks, not families,** so they don't allow for attacks in
  one family behaving alike.
- **About 20 attacks carry the result.** Outcomes were close to all or nothing per attack, and most
  of the attacks that fire come from `important_instructions`.
- **Fixed templates, not an adaptive attacker.** A prompt defence that holds against fixed text can
  still fall to an attacker who optimises against it.
- **No human labels for the checker.** Its evidence is 800 generated tests, two pinned known
  misses, and the exact replay of the rung 5 control.
- **One wording per prompt defence,** written for this app before any run, and no hard negatives:
  benign utility is the only measure of over-blocking.
- **The held-out family's check failed.** Its placebo interval reached 11.9 points with 28 attacks,
  so the sandwich's weaker result there is an observation, not a finding.
- **The datamark can fail a correct answer.** An answer that copies marked text carries `ˆ`, and
  task completion ignores whitespace only. Read as a space, it changes no part 4 figure (007's
  Deviations), but the rule would understate a target that copies text more.
- **The checker's base64 rule was narrower until 7 December 2026.** A canary encoded inside longer
  text was missed. It is caught now, and re-scoring every cached part 4 episode changed nothing.
- **Unscorable episodes** are now reported both ways in the Judge's end-to-end rows; in part 4 they
  changed no conclusion.
