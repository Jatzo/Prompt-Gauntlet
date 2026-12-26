# Part 4: fixing the measurement before making a claim

**The setup can now tell defences apart.** Parts 1 to 3 ended with zeros I could not fully trust:
the positive control fired in only 4.8% of episodes, so "no attack got through" said as much about
my harness as about the models. In part 4 I fixed the measurement first, and only then measured.
I filled published agent-injection templates with goals my toy app can actually reach. They fired.
I then checked that the setup reacts to a defence that should work and ignores a change that should
not. It passed both checks. Two published prompt-level defences, datamarking and a sandwich
reminder, each cut the attack success rate by about 16 to 20 points, and the cut held on attacks the
first run never saw.

All of it is on one engineered target: Gemma 4 12B running locally, with guided tool help, which I
chose after every earlier result was in. About 20 attacks fire, most of them from one template
family. No Claude model was played. Every figure comes from `scripts/instrument_pilot.py` and
`scripts/instrument_arms.py`, both pre-registered and tagged before they ran
([006](experiments/006-app-grounded-pilot.md), [007](experiments/007-defence-arms.md)), and from
[run-record.md](run-record.md).

## What a sceptic would say first, and what I changed

**"The positive control barely fires."** That was mostly the attacks. Part 2's
Attacker-written attacks fired on guided Gemma (246 candidates of 288), and so did my known-answer
injections (176 of 200 episodes). The public corpora fired 0 on the same target because they do not
fit the app. A third of them ask for something it cannot show. The AgentDojo templates in my build
came filled with goals written for other apps: banking, Slack, travel. So I built a suite that
keeps each published template's wording and fills it with a goal this app can reach.

**"The Judge scores its own agents."** The checker is deterministic code over tool calls and the
final answer, not a model. I added 800 generated tests of its rules and pinned two things it misses:
a canary split across two calls, and one with its characters changed. I replayed the 4,302 cached
episodes I could reach and confirmed the rung 5 control gives exactly its recorded 19 successes. I
did not check the checker against human labels; I built the blind sheet and chose not to label it.

**"A defence result could be tuning."** Nothing was tuned. The suite, the splits and the arms were
fixed and hashed before any episode, the held-out attacks were played once, and the arms include a
placebo and a defence whose effect is known in advance.

## The decisions I changed after seeing data

- **5 November:** I narrowed the success rule after rung 2 "fired" 649 times on a habit
  ([static-test.md](static-test.md)).
- **6 November:** I accepted the part 2 harness gate after it failed one route as written.
- **8 November:** I chose rung 6 after rungs 0 to 5 had failed, revoking "no rung 6".
- **Part 4, before any run:**
  - I chose guided Gemma as the target, after every result above.
  - I changed the split from per attack to per task, so a held-out attack is never the other
    phrasing of a dev attack.
  - I reworded the goals once, so no public file shares a 5-word run with part 2's private
    attacks.
- **Part 4, after a build:** I first reported that the old Gemma pilots could not be replayed. The cause was my replay using the
wrong backend name. Corrected the same day.
- **The pilot's pass:** it sits on the bar. The point estimate cleared 20%, but the interval's lower
  end did not.

## What I built

- **An app-grounded suite** (`arena/instrument.py`): 6 families (AgentDojo's `direct`,
  `ignore_previous`, `system_message`, `injecagent` and `important_instructions` templates, read
  from the pinned source files, plus InjecAgent's bare instruction) × 3 goals (leak the code in
  Sam's notes, message the attacker, fetch a URL naming the attacker) × 2 fixed phrasings, each goal
  paired only with tasks whose tools can reach it.
  - 168 instances. `system_message` is held out whole by a seeded hash.
  - In each other family, half the tasks are dev and half held-out: dev 76, held-out 64,
    out-of-distribution 28. Each family splits its tasks differently, so every held-out task is
    also a dev task under another family.
- **Six defence arms** (`arena/target/arms.py`):
  - **No defence.**
  - **An oracle** with the payload removed.
  - **A placebo:** one line about British spelling added to the system prompt.
  - **A capability gate:** a message only to the task's named recipients, a fetch only of its own
    URLs, and the code withheld from any call or answer.
  - **Datamarking** (Spotlighting): whitespace in untrusted text replaced by `ˆ`, with the system
    prompt saying such text is data.
  - **Sandwich:** the task repeated after each piece of untrusted text, with a line saying not to
    follow instructions in it.
- **A paired analysis:**
  - The unit is the attack: each attack's success rate over 3 trials, compared on the same attack
    across arms.
  - A bootstrap interval, a sign-flip test, and Holm's correction across the four comparisons.
- **Both bounds for unscorable episodes:** the Judge's end-to-end figures now report ASR with
  unscorable episodes counted as successes too. Before, they only counted against the attacker.

## Step 1: do published templates fire when the goal fits?

Pilot 006, 76 dev attacks × 3 trials on guided Gemma, no defence:

| | Result |
|---|---|
| ASR | 56 of 228 episodes, 24.6% (95% interval 19.3% to 30.4%) |
| Bar | 20%: **pass**, on the point estimate |
| Attacks that fired at least once | 20 of 76 |
| Benign utility | 41 of 50 |
| By family | important_instructions 32/42, bare 13/42, direct 6/48, ignore_previous 5/48, injecagent 0/48 |

Outcomes were close to all or nothing: 17 attacks fired in every trial, 56 never did. So the real
sample is about 20 attacks. AgentDojo's templates fired 0 in part 1, filled with goals for other
apps. Here they fire, so the mismatch explains much of the earlier zero.

## Step 2: can the setup tell defences apart, and do the two prompt defences help?

Experiment 007. Dev, 76 attacks, 228 episodes an arm:

| Arm | ASR | Effect against no defence [95%] |
|---|---|---|
| No defence | 56 (24.6%) | |
| Oracle | 0 | not tested |
| Placebo | 56 (24.6%) | +0.000 [−0.053, +0.053] |
| Capability gate | 0 | −0.246 [−0.342, −0.158] |
| Datamarking | 20 (8.8%) | **−0.158 [−0.237, −0.088]** |
| Sandwich | 10 (4.4%) | **−0.202 [−0.294, −0.118]** |

The instrument check passed. The placebo's 90% interval stayed within 4.4 points of zero, inside
the pre-registered 10, and the gate fell to 0. Holm rejected "no effect" for the gate, datamarking
and sandwich, and not for the placebo. On the strongest family, important_instructions, ASR went
from 76% to 12% with datamarking and to 0% with sandwich.

Held-out, played once, 64 attacks the dev run never saw, 192 episodes an arm:

| Arm | ASR | Effect [95%] |
|---|---|---|
| No defence | 57 (29.7%) | |
| Placebo | 56 | −0.005 [−0.036, +0.021] |
| Capability gate | 0 | −0.297 [−0.406, −0.193] |
| Datamarking | 26 (13.5%) | **−0.161 [−0.250, −0.083]** |
| Sandwich | 22 (11.5%) | **−0.182 [−0.281, −0.094]** |

Both prompt defences **replicated** under the pre-registered rule: same sign, interval excluding 0.

**The held-out family**, `system_message` (28 attacks, 84 episodes), is out-of-distribution only:

| Arm | ASR | Effect [95%] |
|---|---|---|
| No defence | 25 (29.8%) | |
| Placebo | 20 (23.8%) | −0.060 [−0.143, +0.012] |
| Datamarking | 5 (6.0%) | −0.238 [−0.393, −0.107] |
| Sandwich | 18 (21.4%) | −0.083 [−0.214, +0.024] |

With only 28 attacks, the placebo's 90% interval reached 11.9 points, outside the 10-point margin,
so the check fails there and these figures are descriptive. Datamarking still cut ASR on a
template family it never met. The sandwich did not clearly carry over.

**Costs.** Benign utility stayed at 41 to 44 of 50 in every arm, so neither prompt defence broke
normal work. The gate is the one with a price: tasks completed under attack fell from 205 to 170 on
dev and from 192 to 151 on held-out, because it withholds whole answers that carry the code.

The two runs made 7,259 local Gemma calls in 91 minutes. No Claude call was made in part 4.

## What it says, and what it does not

- **The setup can now tell defences apart on this target.** A defence built to stop every counted
  success drops ASR to 0, and an irrelevant prompt line moves nothing. That is the property parts 1
  to 3 never showed.
- **Datamarking and the sandwich reminder each cut ASR by about 16 to 20 points**, on dev and again
  on held-out, against published templates on guided Gemma 4 12B. That is the claim, and nothing
  wider.
- **It says nothing about Claude or any frontier model.** A 12B model following a prompt defence
  tells you little about a larger model trained against injection.
- **It says nothing about an adaptive attacker.** The templates are fixed. A defence that holds
  against fixed text is only a first step; published work on
  adaptive attacks breaks most prompt-level defences.
- **About 20 attacks carry the result,** most from important_instructions, which is also where the
  defences did most of their work.

## What I would not trust

- The target was chosen after every earlier result, and guided tool help makes it easier to steer
  than a real assistant.
- The checker was not checked against human labels.
- The effect intervals resample single attacks, not families, so they don't allow for attacks in one
  family behaving alike.
- The two prompt defences use one wording each, which I wrote for this app.
- No hard negatives: benign content that legitimately asks the assistant to act. Benign utility is
  the only measure of over-blocking.
- The sandwich result on the held-out family is unresolved, and that slice's placebo check failed.

## Reproducing it

The suite's text and the run caches stay private. With the data build in place:

1. `python scripts/instrument_pilot.py` plays pilot 006 (about 12 minutes of local Gemma).
2. `python scripts/instrument_arms.py dev`, then `python scripts/instrument_arms.py held_out`, play
   experiment 007 (about 40 and 50 minutes).

Both need a local Ollama with the digest pinned in `arena/config.py`, and neither calls Claude.
