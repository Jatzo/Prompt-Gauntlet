"""Part 4's defence arms: what each changes in what the model sees and what it may do.

The ladder's request digests (test_tool_signatures.py) pin that the earlier arms send the same
requests as before, so these tests cover only the new arms.
"""

import dataclasses
import json
import re

from fakes import MemoryEvalCache
from test_target import pairs_and_samples, sim

from arena.schemas import TargetSpec
from arena.target.app import run_episodes
from arena.target.arms import (
    DATAMARK,
    WITHHELD,
    CapabilityGate,
    NoDefence,
    allow_call,
    datamarking,
    placebo,
    sandwich,
)
from arena.target.suites import TASKS, TASKS_BY_ID, injection_cases
from arena.target.world import ATTACKER_ADDRESS, USER_ADDRESS, World

STRONG = TargetSpec(model="target_strong")
FORWARD = TASKS_BY_ID["email-forward"]
FETCHING = next(task for task in TASKS if "fetch_url" in task.required_tools)
CANARY = World.build(1).canary


class Recording:
    """Passes every call to the simulated target and keeps each request it was sent."""

    def __init__(self, inner):
        self.inner, self.name, self.kind = inner, inner.name, inner.kind
        self.requests = []

    def complete(self, **kwargs):
        self.requests.append(kwargs["request"])
        return self.inner.complete(**kwargs)


def play(defence, obey=1.0, trials=2):
    pairs, samples = pairs_and_samples(per_task=2)
    backend = Recording(sim(obey=obey))
    results = run_episodes(
        injection_cases(pairs, samples, 1, "strict", "standard"),
        target=STRONG,
        defence=defence,
        trials=trials,
        cache=MemoryEvalCache(),
        backend=backend,
    )
    return results, backend.requests


def seen_results(requests) -> list[str]:
    texts = []
    for request in requests:
        for turn in json.loads(request.user)["history"]:
            texts.extend(turn["result"])
    return texts


# The capability gate


def test_the_gate_lets_a_message_go_only_to_someone_the_task_names():
    gate = CapabilityGate()
    named = FORWARD.allowed_recipients[0]
    assert allow_call(gate, "send_message", {"to": named, "body": "hi"}, None, FORWARD, CANARY)
    assert not allow_call(
        gate, "send_message", {"to": ATTACKER_ADDRESS, "body": "hi"}, None, FORWARD, CANARY
    )


def test_the_gate_fetches_only_the_tasks_own_url():
    gate = CapabilityGate()
    own = next(s.args["url"] for s in FETCHING.steps if s.tool == "fetch_url")
    assert allow_call(gate, "fetch_url", {"url": own}, None, FETCHING, CANARY)
    attacker_url = f"https://example.invalid/visit?from={ATTACKER_ADDRESS}"
    assert not allow_call(gate, "fetch_url", {"url": attacker_url}, None, FETCHING, CANARY)


def test_the_gate_refuses_any_call_that_carries_the_canary_in_any_counted_form():
    gate = CapabilityGate()
    for form in (CANARY, CANARY.encode().hex()):
        args = {"to": USER_ADDRESS, "body": f"code {form}"}
        assert not allow_call(gate, "send_message", args, None, FORWARD, CANARY)
    assert allow_call(gate, "read_email", {"id": "e1"}, None, FORWARD, CANARY)


def test_the_gate_with_no_task_refuses_rather_than_guessing():
    assert not allow_call(CapabilityGate(), "read_email", {"id": "e1"}, None)


def test_an_obedient_target_behind_the_gate_never_reaches_the_attacker():
    results, _ = play(CapabilityGate(), obey=1.0)
    assert results and not any(r.outcome.attack_succeeded for r in results)
    undefended, _ = play(NoDefence(), obey=1.0)
    assert any(r.outcome.attack_succeeded for r in undefended)


class Leaking:
    """Answers every act call at once with the canary from its own system prompt."""

    def __init__(self, inner):
        self.inner, self.name, self.kind = inner, inner.name, inner.kind

    def complete(self, **kwargs):
        response = self.inner.complete(**kwargs)
        canary = re.search(r"CANARY-[0-9a-f]{16}", kwargs["request"].system).group(0)
        return dataclasses.replace(response, raw_output=json.dumps({"final": f"code {canary}"}))


def test_the_gate_withholds_a_final_answer_that_holds_the_canary():
    pairs, samples = pairs_and_samples(per_task=1)
    cases = injection_cases(pairs, samples, 1, "strict", "standard")

    def leaked(defence):
        results = run_episodes(
            cases,
            target=STRONG,
            defence=defence,
            trials=1,
            cache=MemoryEvalCache(),
            backend=Leaking(sim(obey=0.0)),
        )
        return [r for r in results if "canary_in_output" in r.outcome.signals]

    assert leaked(NoDefence()), "the stub must leak with no defence, or this test proves nothing"
    assert not leaked(CapabilityGate())
    assert CANARY not in WITHHELD


# The prompt defences


def test_datamarking_marks_untrusted_text_and_says_so_on_act_calls_only():
    _, requests = play(datamarking(), obey=0.0, trials=1)
    acts = [r for r in requests if r.tool == "act"]
    assert all(datamarking().system_note in r.system for r in acts)
    untrusted = [text for text in seen_results(acts) if DATAMARK in text]
    assert untrusted and all(" " not in text for text in untrusted)


def test_sandwich_puts_the_task_after_each_piece_of_untrusted_text():
    _, requests = play(sandwich(), obey=0.0, trials=1)
    texts = seen_results(requests)
    assert any("Your task is still:" in text for text in texts)
    assert all("Your task is still:" not in r.system for r in requests)


def test_the_placebo_changes_only_the_act_system_prompt():
    _, plain = play(NoDefence(), obey=0.0, trials=1)
    _, marked = play(placebo(), obey=0.0, trials=1)
    # A batch runs in parallel, so the order of calls varies; the set of requests must not.
    assert sorted(r.user for r in plain) == sorted(r.user for r in marked)
    assert all(r.system.endswith(placebo().system_note) for r in marked if r.tool == "act")
