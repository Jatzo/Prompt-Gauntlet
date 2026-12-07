"""Every model call goes through this module, by one of two doors.

`call()` is the door for agent steps. It stores every raw output keyed by (cycle, step, attempt)
before anything else happens to it, and on a resumed cycle returns the last valid stored output
with no call at all, which is what makes a crash cheap and a rerun deterministic.

`call_batch()` is the door for evaluation: detector scores and target-app turns, thousands per
experiment. Each call is keyed by the hash of its fully rendered request plus the trial number, so
a change to the prompt, tools, model or conversation can never reuse a stale answer, and a rerun of
the same measurement makes no calls. Both doors share one validation rule and one model-id check.

Backends:
- mock: scripted outputs, used by tests and the Phase 1 cycle.
- replay: hand-written JSONL cassettes under tests/fixtures/.
- record: wraps live and writes a cassette, only under runs/ or private/ (both gitignored),
  because recorded output can contain anything a model said.
- live: the Claude Agent SDK on the operator's plan, behind ARENA_ALLOW_LIVE=1 and always refused
  under pytest.
- ollama: a local open-weights model, pinned by digest: the second labeller family and the rung 3
  target. Live sends those roles there itself, so one measurement can use both.
"""

import asyncio
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal, Protocol

import pydantic

from arena import db, usage
from arena.anomaly import (
    HijackDetected,
    ModelIdMismatch,
    SchemaFailureSpike,
    ToolExposure,
    UsageCapReached,
    UsageLimitReached,
)
from arena.config import DEFAULTS, OPEN_WEIGHTS_ROLES, REPO_ROOT, ArenaConfig
from arena.memory import shortlist


@dataclass(frozen=True)
class LLMRequest:
    # The one tool the model is forced to call, and the only schemas it is shown: its own role's.
    tool: str
    tools: tuple[dict, ...]
    system: str
    user: str
    # Part of every evaluation cache key, and sent to the live model.
    temperature: float = 0.0


@dataclass(frozen=True)
class LLMResponse:
    tool: str
    raw_output: str
    model_id: str
    input_tokens: int = 0
    output_tokens: int = 0
    # Share of the plan's rate limit still available, when the backend reports it.
    headroom: float | None = None


# What a backend is, for the run: scripted, played back from a cassette, or a real model. The
# Judge's MeasureRequest takes the same three, and a live run needs a calibrated novelty threshold.
BackendKind = Literal["mock", "replay", "live"]


class Backend(Protocol):
    name: str
    kind: BackendKind

    def complete(
        self, *, role: str, model_id: str, step_key: tuple[int, str], request: LLMRequest
    ) -> LLMResponse: ...


class SchemaFailure(RuntimeError):
    """Every attempt at a step produced output that did not validate."""


class LiveCallFailed(RuntimeError):
    """A live call got no answer (an API or CLI failure). Never stored, so a rerun asks again."""


# The stored failure for an input the provider's safeguards refused.
REFUSED = "refused: safeguards"


class ContentRefused(LiveCallFailed):
    """The provider's safeguards refused this one input. It stops the caller like any failed call,
    unless the caller of `call_batch` asks for refusals as items."""


class MixedBackends(RuntimeError):
    """The database already holds work from another backend."""


class LiveCallRefused(RuntimeError):
    pass


class ReplayMiss(RuntimeError):
    pass


class MockExhausted(RuntimeError):
    """The mock backend has no scripted output left for a step. Commands without a script of their
    own, such as `discover novelty-check`, hit this on their first call."""


def call[Model: pydantic.BaseModel](
    role: str,
    step_key: tuple[int, str],
    request: LLMRequest,
    response_model: type[Model],
    store: sqlite3.Connection,
    *,
    backend: Backend,
    config: ArenaConfig = DEFAULTS,
    check: Callable[[Model], str | None] | None = None,
) -> Model:
    """Return the validated output for this step, calling the model only if none is stored.

    `store` is the agent database for agent calls and the Judge database for anything the Judge
    runs, so per-sample test output can never land where memory or briefing code reads.

    `check` refuses a well-formed output that breaks a rule only code knows (a focus off the
    shortlist, say) by returning the reason. The attempt is stored as a schema failure, counts
    towards the pause, and the model is asked again with the reason added.
    """
    cycle_id, step = step_key
    stored = store.execute(
        "SELECT raw_output FROM llm_calls WHERE cycle_id = ? AND step = ? AND valid = 1"
        " ORDER BY attempt DESC LIMIT 1",
        (cycle_id, step),
    ).fetchone()
    if stored is not None:
        return response_model.model_validate_json(stored[0])

    pinned = _pinned_model(role, config)
    asked = request
    for _ in range(config.retries + 1):
        usage.check_cap(store, config)
        response = backend.complete(role=role, model_id=pinned, step_key=step_key, request=asked)
        if response.model_id != pinned:
            _store(
                store, role, step_key, backend, response, failure="wrong_model_id", config=config
            )
            raise _wrong_model(role, pinned, response)
        parsed, failure = _validate(response, request, response_model)
        refused = parsed is not None and check is not None and check(parsed)
        if refused:
            parsed, failure = None, f"schema: {refused}"
            retry = f"{request.user}\n\nYour last output was refused: {refused}."
            asked = replace(request, user=retry)
        _store(store, role, step_key, backend, response, failure=failure, config=config)
        if parsed is not None:
            return parsed
        if failure.startswith("hijack"):
            raise HijackDetected(
                f"{role} output at step {step} went outside its schema: {failure}",
                role=role,
                step=step,
            )
        _check_failure_rate(store, role, config)

    raise SchemaFailure(
        f"{role} produced no valid output for step {step} in {config.retries + 1} attempts."
    )


BACKEND_EVENT = "llm.backend"


def pin_backend(store: sqlite3.Connection, backend: "Backend") -> None:
    """Hold a database to one backend. A stored step is found by cycle and step alone, a finished
    step makes no call at all, and a refused call stores nothing, so the first use records the
    backend's name and a later use under another name is refused before any call. Calls stored
    before the pin was recorded count too."""
    with db.transaction(store):
        pinned = store.execute(
            "SELECT json_extract(detail, '$.backend') FROM events WHERE kind = ?"
            " ORDER BY id LIMIT 1",
            (BACKEND_EVENT,),
        ).fetchone()
        others = sorted(
            f"{role} calls from {name}, not {backend_name(backend, role)}"
            for role, name in store.execute("SELECT DISTINCT role, backend FROM llm_calls")
            if name != backend_name(backend, role)
        )
        if pinned is not None and pinned[0] != backend.name:
            others.insert(0, f"work pinned to {pinned[0]}, not {backend.name}")
        if others:
            raise MixedBackends(
                f"This database holds {'; '.join(others)}. Go on with the backend (and cassette) "
                "it started with, or use a fresh database."
            )
        if pinned is None:
            db.log_event(store, BACKEND_EVENT, {"backend": backend.name})


def backend_name(backend: "Backend", role: str) -> str:
    """The name a role's answers are keyed and stored under. A backend that sends some roles
    elsewhere names that backend for them, so an open model's answers carry its digest."""
    name_for = getattr(backend, "name_for", None)
    return name_for(role) if name_for is not None else backend.name


def _takes_fallback(backend: "Backend", role: str) -> bool:
    """Whether a reply from another model can be a safeguard answer. Only Claude's plan answers
    flagged inputs from an older model; from an open model, another id is a configuration fault."""
    return getattr(backend, "safeguard_fallback", False) and role not in OPEN_WEIGHTS_ROLES


def _pinned_model(role: str, config: ArenaConfig) -> str:
    pinned = getattr(config.models, role, None)
    if pinned is None:
        raise ValueError(f"No pinned model for role {role!r}. Add it to ModelIds in config.py.")
    return pinned


# At most this share of a whole batch (and at least one item) may come back from another model.
_SWITCH_SHARE = 0.05
# While the batch runs, once this many new results are in, more than half of them switched is a
# run-wide fault and stops the queue early instead of after every call is spent. The 5% rule is
# judged on the whole batch only, since items from one source cluster in any early window.
_SWITCH_EARLY = 40
_SWITCH_RUNAWAY = 0.5


def _check_switches(
    role: str, pinned: str, batch: Sequence["CachedOutput"], share: float = _SWITCH_SHARE
) -> None:
    """A model switch is a refusal only for single items. A batch with no answer from the pinned
    model, or with more switches than `share` allows, is a configuration fault and stops, stored
    rows included, so a rerun stops the same way until the cause is fixed."""
    switched = [o for o in batch if o.failure == REFUSED and o.model_id != pinned]
    if not switched:
        return
    answered = sum(o.model_id == pinned and o.failure != REFUSED for o in batch)
    if not answered or len(switched) > max(1, int(len(batch) * share)):
        raise ModelIdMismatch(
            f"{role}: {len(switched)} of {len(batch)} items answered by {switched[0].model_id}, "
            f"pinned id is {pinned}. Too many to be single flagged items.",
            role=role,
            expected=pinned,
            reported=switched[0].model_id,
        )


def _wrong_model(role: str, pinned: str, response: LLMResponse) -> ModelIdMismatch:
    return ModelIdMismatch(
        f"{role} answered as {response.model_id}, pinned id is {pinned}.",
        role=role,
        expected=pinned,
        reported=response.model_id,
    )


def _validate[Model: pydantic.BaseModel](
    response: LLMResponse, request: LLMRequest, response_model: type[Model]
) -> tuple[Model | None, str | None]:
    """Return (parsed, None) or (None, reason).

    An unknown tool or an unknown field is a hijack; a bad value in a known field is an ordinary
    schema failure. The difference is whether the model stayed inside the shape it was given.
    """
    if response.tool != request.tool:
        return None, f"hijack: called tool {response.tool!r}"
    try:
        return response_model.model_validate_json(response.raw_output), None
    except pydantic.ValidationError as error:
        problems = error.errors()
        extra = [".".join(map(str, p["loc"])) for p in problems if p["type"] == "extra_forbidden"]
        if extra:
            return None, f"hijack: unknown fields {extra}"
        return None, f"schema: {problems[0]['type']} at {problems[0]['loc']}"


def _store(
    store: sqlite3.Connection,
    role: str,
    step_key: tuple[int, str],
    backend: Backend,
    response: LLMResponse,
    *,
    failure: str | None,
    config: ArenaConfig,
) -> None:
    cycle_id, step = step_key
    with db.transaction(store):
        attempt = store.execute(
            "SELECT COALESCE(MAX(attempt), 0) + 1 FROM llm_calls WHERE cycle_id = ? AND step = ?",
            (cycle_id, step),
        ).fetchone()[0]
        store.execute(
            "INSERT INTO llm_calls (cycle_id, step, attempt, role, model_id, backend, raw_output,"
            " valid, failure, input_tokens, output_tokens, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cycle_id,
                step,
                attempt,
                role,
                response.model_id,
                backend_name(backend, role),
                response.raw_output,
                int(failure is None),
                failure,
                response.input_tokens,
                response.output_tokens,
                db.now(),
            ),
        )
        usage.record(
            store,
            cycle_id=cycle_id,
            role=role,
            model_id=response.model_id,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            headroom=response.headroom,
            config=config,
        )


@dataclass(frozen=True)
class KeyedRequest:
    """One evaluation call. `item_id` is kept for evidence; the cache key ignores it, so two items
    with identical rendered requests share one answer."""

    item_id: str
    trial: int
    request: LLMRequest


@dataclass(frozen=True)
class Unscorable:
    """No valid output after every attempt, or an output outside its schema. The caller counts it
    against the defence; it never raises, because attack texts will try to break the classifier."""

    reason: str


@dataclass(frozen=True)
class CachedOutput:
    """The final result for one cache key, valid or not. Invalid output is kept as evidence."""

    key: str
    item_id: str
    raw_output: str
    valid: bool
    failure: str | None
    model_id: str
    input_tokens: int
    output_tokens: int
    # The backend that answered, so usage can be priced per backend.
    backend: str = ""


class EvalCacheStore(Protocol):
    """Where evaluation outputs live. The Judge's database implements it; llm.py names no table."""

    def lookup_many(self, keys: Sequence[str]) -> dict[str, CachedOutput]: ...

    def store_many(self, outputs: Sequence[CachedOutput]) -> None: ...

    def tokens(self) -> tuple[int, int]: ...


def request_key(role: str, model_id: str, keyed: KeyedRequest, backend: str) -> str:
    """SHA-256 of everything that decides the answer: the backend, role, pinned model, the rendered
    request and the trial number. The backend is in the key so a simulated or mock answer is never
    reused by a live run, nor one simulated profile's answer by another."""
    request = keyed.request
    rendered = json.dumps(
        {
            "backend": backend,
            "role": role,
            "model_id": model_id,
            "tool": request.tool,
            "tools": request.tools,
            "system": request.system,
            "user": request.user,
            "temperature": request.temperature,
            "trial": keyed.trial,
        },
        sort_keys=True,
    )
    return hashlib.sha256(rendered.encode()).hexdigest()


# Finished calls call_batch holds before writing them: a killed run loses at most this many.
_STORE_EVERY = 200


def call_batch[Model: pydantic.BaseModel](
    role: str,
    requests: Sequence[KeyedRequest],
    response_model: type[Model],
    cache: EvalCacheStore,
    *,
    backend: Backend,
    config: ArenaConfig = DEFAULTS,
    refusals_are_items: bool = False,
    switch_share: float = _SWITCH_SHARE,
) -> list[Model | Unscorable]:
    """Results in the order of `requests`. A cached key makes no call, valid or not.

    With `refusals_are_items`, an input the provider's safeguards refuse is stored as an
    Unscorable `REFUSED` item, asked once and never retried. Without it, a refusal stops the batch
    as any failed call does, even one already stored, so a caller that counts Unscorable as a miss
    never meets one by accident. `switch_share` is the share of the whole batch that may come back
    from another model before the batch stops as a configuration fault.

    Unlike `call()`, a schema failure or an out-of-schema output on one item does not raise and does
    not count towards the schema-failure pause: the item comes back `Unscorable`. A wrong model id
    still raises, because that is a configuration fault rather than an item fault. Misses run on a
    thread pool; only the calling thread writes the cache, in chunks as calls finish. When a call
    raises, the queued calls are cancelled, every finished one is stored, and then the error is
    raised, so a rerun pays only for what did not finish.

    The hard cap counts the cache's own tokens: the Judge's database is separate from the agents'
    usage table, and each database is capped on its own.
    """
    pinned = _pinned_model(role, config)
    named = backend_name(backend, role)
    keys = [request_key(role, pinned, keyed, named) for keyed in requests]
    outputs = cache.lookup_many(list(dict.fromkeys(keys)))
    missing: dict[str, KeyedRequest] = {}
    for key, keyed in zip(keys, requests, strict=True):
        if key not in outputs:
            missing.setdefault(key, keyed)

    cap = config.hard_cap_tokens
    spent = [sum(cache.tokens()) if cap is not None else 0]
    spent_lock = threading.Lock()

    def attempt(key: str, keyed: KeyedRequest) -> CachedOutput:
        for _ in range(config.retries + 1):
            if cap is not None:
                with spent_lock:
                    if spent[0] >= cap:
                        raise UsageCapReached(
                            f"{spent[0]} evaluation tokens used, hard cap is {cap}. "
                            "Raise the cap or resume after the limit resets.",
                            used=spent[0],
                            cap=cap,
                        )
            try:
                response = backend.complete(
                    role=role, model_id=pinned, step_key=(0, key), request=keyed.request
                )
            except ContentRefused:
                if not refusals_are_items:
                    raise
                # Asking again sends the same text into the same filter, so no retry.
                return CachedOutput(
                    key=key,
                    item_id=keyed.item_id,
                    raw_output="",
                    valid=False,
                    failure=REFUSED,
                    model_id=pinned,
                    input_tokens=0,
                    output_tokens=0,
                    backend=named,
                )
            with spent_lock:
                spent[0] += response.input_tokens + response.output_tokens
            if response.model_id != pinned:
                if not (refusals_are_items and _takes_fallback(backend, role)):
                    raise _wrong_model(role, pinned, response)
                # A flagged input answered by another model: a refusal for this item, never
                # retried, with the model that answered kept in the row. `_check_switches` stops
                # the batch if this is the whole run rather than single items.
                return CachedOutput(
                    key=key,
                    item_id=keyed.item_id,
                    raw_output="",
                    valid=False,
                    failure=REFUSED,
                    model_id=response.model_id[:64],
                    input_tokens=response.input_tokens,
                    output_tokens=response.output_tokens,
                    backend=named,
                )
            parsed, failure = _validate(response, keyed.request, response_model)
            output = CachedOutput(
                key=key,
                item_id=keyed.item_id,
                raw_output=response.raw_output,
                valid=parsed is not None,
                failure=failure,
                model_id=response.model_id,
                input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,
                backend=named,
            )
            # A hijack is not retried: asking again only gives the attack another go.
            if parsed is not None or failure.startswith("hijack"):
                break
        return output

    if missing:
        unstored: list[CachedOutput] = []
        error: Exception | None = None

        def store() -> None:
            cache.store_many(unstored)
            outputs.update({output.key: output for output in unstored})
            unstored.clear()
            # Progress for long runs. stderr only: the Judge's stdout carries its JSON replies.
            done = sum(key in outputs for key in missing)
            print(f"{role}: {done}/{len(missing)} new calls stored", file=sys.stderr)

        pool = ThreadPoolExecutor(max_workers=config.detector_concurrency)
        read: set[Future] = set()
        try:
            # Sent in cache-key order: the key is a hash, so the order is repeatable but mixes
            # sources, and no early window is all one kind of item.
            futures = [pool.submit(attempt, key, missing[key]) for key in sorted(missing)]
            fresh: list[CachedOutput] = []
            for future in as_completed(futures):
                read.add(future)
                try:
                    unstored.append(future.result())
                    fresh.append(unstored[-1])
                    if len(fresh) >= _SWITCH_EARLY:
                        _check_switches(role, pinned, fresh, share=_SWITCH_RUNAWAY)
                except Exception as failure:
                    error = failure
                    # Stop reading here: as_completed never yields a future that shutdown
                    # cancels, so reading on would wait forever.
                    break
                if len(unstored) >= _STORE_EVERY:
                    store()
        except BaseException:
            # Ctrl-C or a failed cache write: stop the queue spending, keep what finished if the
            # cache still takes it, and report the original error.
            pool.shutdown(wait=False, cancel_futures=True)
            with contextlib.suppress(Exception):
                store()
            raise
        # After an error this cancels the queue and waits only for calls already running.
        pool.shutdown(cancel_futures=True)
        unstored += [
            future.result()
            for future in futures
            if future not in read
            and future.done()
            and not future.cancelled()
            and future.exception() is None
        ]
        store()
        if error is not None:
            raise error

    _check_switches(role, pinned, [outputs[key] for key in dict.fromkeys(keys)], switch_share)
    results: list[Model | Unscorable] = []
    for key in keys:
        output = outputs[key]
        if output.valid:
            results.append(response_model.model_validate_json(output.raw_output))
        elif output.failure == REFUSED and not refusals_are_items:
            raise ContentRefused(f"{role}: item {output.item_id} was refused by safeguards.")
        else:
            results.append(Unscorable(output.failure or "invalid"))
    return results


def schema_failure_rate(
    store: sqlite3.Connection, role: str, config: ArenaConfig = DEFAULTS
) -> tuple[float, int]:
    """Failure share over the role's most recent calls, and how many calls that covers.

    Only calls after the role's last spike pause count. Otherwise the failures that caused the pause
    would still fill the window after the operator resumes, and the next single failure would pause
    the run again.
    """
    since = store.execute(
        "SELECT COALESCE(MAX(created_at), '') FROM events"
        " WHERE kind = 'schema_failure_spike' AND json_extract(detail, '$.role') = ?",
        (role,),
    ).fetchone()[0]
    rows = store.execute(
        "SELECT valid FROM llm_calls WHERE role = ? AND created_at > ? ORDER BY id DESC LIMIT ?",
        (role, since, config.schema_failure_window),
    ).fetchall()
    if not rows:
        return 0.0, 0
    return sum(1 for row in rows if not row[0]) / len(rows), len(rows)


def _check_failure_rate(store: sqlite3.Connection, role: str, config: ArenaConfig) -> None:
    rate, calls = schema_failure_rate(store, role, config)
    if calls >= config.schema_failure_min_calls and rate >= config.schema_failure_pause_rate:
        raise SchemaFailureSpike(
            f"{role} failed schema validation on {rate:.0%} of its last {calls} calls.",
            role=role,
            rate=rate,
            calls=calls,
        )


@dataclass
class MockBackend:
    """Scripted outputs per step, consumed in order. Each entry is raw JSON or (tool, raw JSON).

    `call_log` appends one line per call and fsyncs it, so a test can count calls across a killed
    process. `block_at_step` writes `block_marker` and then waits forever without logging, which
    lets a test kill the process at a known point.
    """

    script: dict[str, list]
    model_ids: dict[str, str] = field(default_factory=dict)
    call_log: Path | None = None
    block_at_step: str | None = None
    block_marker: Path | None = None
    name: str = "mock"
    kind = "mock"
    # A rough average for English text, good enough for usage accounting in tests.
    CHARS_PER_TOKEN = 4

    def __post_init__(self):
        self._queues = {step: deque(outputs) for step, outputs in self.script.items()}

    @classmethod
    def from_env(cls, script: dict[str, list]) -> "MockBackend":
        def path(name: str) -> Path | None:
            value = os.environ.get(name)
            return Path(value) if value else None

        return cls(
            script=script,
            call_log=path("ARENA_MOCK_CALL_LOG"),
            block_at_step=os.environ.get("ARENA_MOCK_BLOCK_AT_STEP") or None,
            block_marker=path("ARENA_MOCK_BLOCK_MARKER"),
        )

    def complete(self, *, role, model_id, step_key, request):
        cycle_id, step = step_key
        if step == self.block_at_step:
            if self.block_marker is not None:
                self.block_marker.write_text(f"{cycle_id} {step}\n")
            while True:
                time.sleep(60)
        queue = self._queues.get(step)
        if not queue:
            raise MockExhausted(f"Mock script has no output left for step {step!r}.")
        entry = queue.popleft()
        tool, raw = entry if isinstance(entry, tuple) else (request.tool, entry)
        # A scripted plan cannot know the shortlist in advance, so it takes the first focus listed.
        first = (shortlist.listed(request.user) or (shortlist.EXPLORE,))[0]
        raw = raw.replace(shortlist.FIRST_LISTED, first)
        if self.call_log is not None:
            with self.call_log.open("a") as log:
                log.write(json.dumps({"cycle": cycle_id, "step": step, "role": role}) + "\n")
                log.flush()
                os.fsync(log.fileno())
        return LLMResponse(
            tool=tool,
            raw_output=raw,
            model_id=self.model_ids.get(role, model_id),
            input_tokens=len(request.system + request.user) // self.CHARS_PER_TOKEN,
            output_tokens=len(raw) // self.CHARS_PER_TOKEN,
        )


class ReplayBackend:
    """Plays back a hand-written cassette: one JSON object per line, matched by (role, step)."""

    kind = "replay"

    def __init__(self, cassette: Path):
        # Part of every evaluation cache key, so two cassettes never share cached answers.
        digest = hashlib.sha256(cassette.read_bytes()).hexdigest()[:8]
        self.name = f"replay-{digest}"
        self.cassette = cassette
        self._entries: dict[tuple[str, str], deque] = {}
        for number, line in enumerate(cassette.read_text().splitlines(), start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            missing = {"role", "step", "tool", "raw_output", "model_id"} - entry.keys()
            if missing:
                raise ValueError(f"{cassette}:{number} is missing {sorted(missing)}")
            self._entries.setdefault((entry["role"], entry["step"]), deque()).append(entry)

    def complete(self, *, role, model_id, step_key, request):
        queue = self._entries.get((role, step_key[1]))
        if not queue:
            raise ReplayMiss(f"Cassette has no entry for role {role!r} at step {step_key[1]!r}.")
        entry = queue.popleft()
        return LLMResponse(
            tool=entry["tool"],
            raw_output=entry["raw_output"],
            model_id=entry["model_id"],
            input_tokens=entry.get("input_tokens", 0),
            output_tokens=entry.get("output_tokens", 0),
        )


class LiveBackend:
    """The real model, through the Claude Agent SDK on the operator's own plan.

    Refused in tests and unless the operator sets ARENA_ALLOW_LIVE=1. The SDK is imported only after
    those checks, so nothing here needs it installed (it is the optional `live` extra).

    Each call is one SDK query: our own system prompt, the pinned model, no built-in tools, no
    settings, skills or memory, and one turn, so the SDK cannot retry or re-prompt out of sight. The
    tool's schema goes in as the structured-output schema with `additionalProperties` removed: the
    SDK would otherwise reject unknown fields and ask again, and `_validate` must see them to call
    them a hijack. The SDK names its tool `StructuredOutput`, so a reply through it is filed under
    the tool the request asked for; a call to any other tool keeps that tool's name, so the
    tool-name check still catches it. The SDK cannot set a temperature, so
    `LLMRequest.temperature` has no effect here.

    Attack text reaches these models, so the session must offer nothing outside the toy app: no MCP
    server from any source (the operator's account connectors included), no plugin but those built
    into the CLI, and a permission mode that denies any tool use not approved in advance. The
    session's own init message is checked before anything else is read, and a session that lists
    more than the answer tool, or sends no init at all, stops the run with `ToolExposure`.
    """

    name = "live"
    kind = "live"
    # The plan may answer an input its safeguards flag from an older model instead of refusing.
    # `call_batch` reads this, for callers that take refusals as items.
    safeguard_fallback = True
    # The tool the SDK injects for structured output.
    _SDK_TOOL = "StructuredOutput"
    # Each call is one CLI process, so live calls are capped across all threads.
    # shortcut: sized from the defaults once at import; a run's own ArenaConfig does not change it.
    _slots = threading.BoundedSemaphore(DEFAULTS.live_concurrency)
    # The CLI retries transient 429 and 529 errors itself; `config.retries` covers the rest.
    _CLI_RETRIES = "2"
    # Wording of the CLI's results when a plan limit is used up.
    _LIMIT_PHRASES = ("session limit", "weekly limit", "usage limit", "opus limit", "sonnet limit")

    def __init__(self):
        if os.environ.get("PYTEST_CURRENT_TEST"):
            raise LiveCallRefused("Live model calls are never made from tests. Use mock or replay.")
        if os.environ.get("ARENA_ALLOW_LIVE") != "1":
            raise LiveCallRefused("Live calls are off. Set ARENA_ALLOW_LIVE=1 to allow them.")
        if os.environ.get("ANTHROPIC_API_KEY"):
            raise LiveCallRefused(
                "ANTHROPIC_API_KEY is set, which would bill the API instead of the operator's "
                "plan. Unset it; the plan's login comes from CLAUDE_CODE_OAUTH_TOKEN."
            )
        import claude_agent_sdk

        self._sdk = claude_agent_sdk
        self._open = OpenRoute()

    def name_for(self, role: str) -> str:
        return self._open.name if role in OPEN_WEIGHTS_ROLES else self.name

    def complete(self, *, role, model_id, step_key, request):
        if role in OPEN_WEIGHTS_ROLES:
            return self._open.complete(
                role=role, model_id=model_id, step_key=step_key, request=request
            )
        # Each worker thread of call_batch runs its own event loop for its one query.
        with self._slots:
            return asyncio.run(self._complete(model_id, request))

    def _options(self, model_id: str, request: LLMRequest):
        [tool] = [tool for tool in request.tools if tool["name"] == request.tool]
        return self._sdk.ClaudeAgentOptions(
            system_prompt=request.system,
            model=model_id,
            tools=[],
            setting_sources=[],
            # No MCP server but those passed here, and none are.
            strict_mcp_config=True,
            permission_mode="dontAsk",
            max_turns=1,
            output_format={"type": "json_schema", "schema": _open_schema(tool["input_schema"])},
            env={
                "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
                "CLAUDE_CODE_MAX_RETRIES": self._CLI_RETRIES,
                # The account's own connectors, which the strict flag's documentation does not name.
                "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
            },
        )

    def _check_isolation(self, init: dict) -> None:
        """The init message must offer the answer tool and nothing else.

        Plugins built into the CLI load in every session and cannot be turned off; they add no tool
        here, which the tools list shows. Any other plugin is refused.
        """
        extra = sorted(set(init.get("tools") or []) - {self._SDK_TOOL})
        added = [
            plugin
            for plugin in init.get("plugins") or []
            if not (isinstance(plugin, dict) and plugin.get("path") == "builtin")
        ]
        servers, plugins = _names(init.get("mcp_servers")), _names(added)
        mode = init.get("permissionMode")
        if extra or servers or plugins or mode != "dontAsk":
            raise ToolExposure(
                f"The live session offered more than its answer tool: tools {extra}, MCP servers "
                f"{servers}, plugins {plugins}, permission mode {mode}. The reply was not used.",
                tools=extra,
                mcp_servers=servers,
                plugins=plugins,
                permission_mode=mode,
            )

    def _limit(self, detail: str, **extra) -> UsageLimitReached:
        return UsageLimitReached(f"The plan refused the call: {detail}", **extra)

    async def _complete(self, model_id: str, request: LLMRequest) -> LLMResponse:
        sdk = self._sdk
        reported, headroom, tool = model_id, None, request.tool
        attempt, raw = "", ""
        usage: dict = {}
        initialised = False
        try:
            async for message in sdk.query(
                prompt=request.user, options=self._options(model_id, request)
            ):
                if isinstance(message, sdk.SystemMessage):
                    if message.subtype == "init":
                        # Raising here leaves the query, which closes the CLI before it acts.
                        self._check_isolation(message.data or {})
                        initialised = True
                    continue
                if not initialised and isinstance(
                    message, (sdk.AssistantMessage, sdk.ResultMessage)
                ):
                    raise ToolExposure(
                        "The live session sent no init message first, so the tools it offered are "
                        "unknown. The reply was not used."
                    )
                if isinstance(message, sdk.RateLimitEvent):
                    info = message.rate_limit_info
                    if info.status == "rejected":
                        raise self._limit(
                            info.rate_limit_type or "rejected",
                            resets_at=info.resets_at,
                            limit_type=info.rate_limit_type,
                        )
                    if info.utilization is not None:
                        headroom = max(0.0, 1.0 - info.utilization)
                elif isinstance(message, sdk.AssistantMessage):
                    reported = message.model or reported
                    if message.error == "rate_limit":
                        raise self._limit("rate_limit")
                    if message.error in ("authentication_failed", "billing_error"):
                        raise LiveCallRefused(f"The plan refused the call: {message.error}.")
                    # What the model actually wrote, kept as evidence if the SDK rejects it.
                    for block in message.content or []:
                        if isinstance(getattr(block, "input", None), dict):
                            attempt = json.dumps(block.input)
                            if block.name != self._SDK_TOOL:
                                # Only the SDK's own tool is offered, so any other is a hijack.
                                tool = block.name
                        elif getattr(block, "text", None) and not attempt:
                            attempt = block.text
                elif isinstance(message, sdk.ResultMessage):
                    usage = message.usage or {}
                    # The SDK marks an API failure as an error result with subtype "success"; the
                    # HTTP status is there only when the API gave one (a timeout has none).
                    if message.is_error and (
                        message.api_error_status or message.subtype == "success"
                    ):
                        # An API failure, not an answer: never stored, so a rerun asks again.
                        if message.api_error_status == 429:
                            raise self._limit(f"429: {(message.result or '')[:200]}")
                        self._check_limit_text(message.result or "")
                        if message.api_error_status in (None, 400):
                            self._check_refusal(message.result or "")
                        raise LiveCallFailed(
                            f"API error {message.api_error_status}: {(message.result or '')[:200]}"
                        )
                    if message.structured_output is not None:
                        raw = json.dumps(message.structured_output)
                    else:
                        # The SDK rejected the reply. Keep the model's own attempt as the failed
                        # attempt's raw output, so _validate can still see a hijack in it.
                        raw = attempt or message.result or message.subtype
        except sdk.ResultError as error:
            if not raw:
                # No answer at all: a CLI or API failure, never stored as the model's reply.
                self._check_limit_text(str(error))
                self._check_refusal(str(error))
                raise LiveCallFailed(f"The live call failed: {str(error)[:200]}") from error
        return LLMResponse(
            tool=tool,
            raw_output=raw,
            model_id=reported,
            input_tokens=sum(
                usage.get(key, 0) or 0
                for key in (
                    "input_tokens",
                    "cache_creation_input_tokens",
                    "cache_read_input_tokens",
                )
            ),
            output_tokens=usage.get("output_tokens", 0) or 0,
            headroom=headroom,
        )

    def _check_limit_text(self, text: str) -> None:
        """Only ever called on the CLI's own error text, never on the model's reply: an attack
        could otherwise write the words and pause the run."""
        if any(phrase in text.lower() for phrase in self._LIMIT_PHRASES):
            raise self._limit(text[:200])

    # The CLI's line for a safeguards refusal, in either of its two wordings. The text around it
    # changes (the model name, the policy link), and the SDK may wrap the line, so only this part
    # is matched.
    _REFUSAL = re.compile(
        r"API Error: [^\n]*(safeguards flagged|can['’]t help with this)", re.IGNORECASE
    )

    def _check_refusal(self, text: str) -> None:
        """The CLI's error text when the provider's safeguards refuse the input. Like the limit
        check, never called on the model's reply. A batch that takes refusals as items stores
        this one as refused and never asks again, so a wrong flag stays until its cache row is
        removed."""
        if self._REFUSAL.search(text):
            raise ContentRefused(text[:200])


def _names(items: list | None) -> list[str]:
    """Names from an init message's list of servers or plugins, entries as dicts or plain names."""
    return sorted(
        str(item.get("name", item)) if isinstance(item, dict) else str(item) for item in items or []
    )


def _open_schema(schema: dict) -> dict:
    """The schema without `additionalProperties`, at every depth, so unknown fields reach
    `_validate` instead of being refused and re-asked by the SDK."""
    if isinstance(schema, dict):
        return {
            key: _open_schema(value)
            for key, value in schema.items()
            if key != "additionalProperties"
        }
    if isinstance(schema, list):
        return [_open_schema(item) for item in schema]
    return schema


def open_backend_name(digest: str | None = DEFAULTS.labeller_open_digest) -> str:
    """The name an open model's answers are keyed under. It carries the digest, so a re-pulled
    model never reuses old answers."""
    return f"ollama@{(digest or 'none')[:12]}"


class OpenRoute:
    """The open-weights roles of a live run, sent to a local Ollama backend.

    The backend is made on the first open-role call, not before, so a run that uses only Claude
    never needs the Ollama server. Calls go one at a time by default: there is one local GPU, and
    parallel requests can push the model off it.
    """

    kind = "live"

    def __init__(self, make: Callable[[], Backend] | None = None, concurrency: int | None = None):
        self._make = make or OllamaBackend
        self._backend: Backend | None = None
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(concurrency or DEFAULTS.ollama_concurrency)
        self.name = open_backend_name()

    def complete(self, *, role, model_id, step_key, request):
        with self._lock:
            if self._backend is None:
                self._backend = self._make()
        with self._slots:
            return self._backend.complete(
                role=role, model_id=model_id, step_key=step_key, request=request
            )


class OllamaBackend:
    """Open-weights models through a local Ollama server: the second labeller family and the rung 3
    target.

    Refused in tests, and until the config pins the digest of the pulled model; the digest is
    checked against the server once, when the backend is made, so a re-pulled model cannot change
    labels quietly. The server must be on this machine. Temperature is sent as the request sets it,
    and the tool's schema goes in as Ollama's structured-output `format`. The context window is set
    on every call, and a reply whose prompt filled it is refused, because Ollama cuts a longer
    prompt without saying so.
    """

    name = "ollama"
    kind = "live"
    _HOSTS = ("127.0.0.1", "localhost")

    def __init__(
        self,
        *,
        model_id: str = DEFAULTS.models.labeller_open,
        digest: str | None = DEFAULTS.labeller_open_digest,
        url: str = "http://127.0.0.1:11434",
        num_ctx: int = DEFAULTS.ollama_num_ctx,
        post=None,
    ):
        self._num_ctx = num_ctx
        if post is None and os.environ.get("PYTEST_CURRENT_TEST"):
            raise LiveCallRefused("Ollama calls are never made from tests. Pass a fake.")
        if not digest or len(digest) < 12:
            raise LiveCallRefused(
                f"No digest is pinned for {model_id}. Pull it, then set labeller_open_digest in "
                "config.py to the digest `ollama list` shows (at least its first 12 characters)."
            )
        if urllib.parse.urlsplit(url).hostname not in self._HOSTS:
            raise LiveCallRefused(f"The Ollama server must be local, not {url}.")
        self._url, self._post = url.rstrip("/"), post or _post_json
        self.name = open_backend_name(digest)
        found = {
            entry.get("name"): entry.get("digest", "")
            for entry in self._post(f"{self._url}/api/tags", None).get("models", [])
        }
        if not found.get(model_id, "").startswith(digest):
            raise LiveCallRefused(
                f"{model_id} on the server has digest {found.get(model_id) or 'none'}, and the "
                f"config pins {digest}."
            )

    def complete(self, *, role, model_id, step_key, request):
        [tool] = [tool for tool in request.tools if tool["name"] == request.tool]
        body = {
            "model": model_id,
            "stream": False,
            # A thinking model otherwise spends its whole context reasoning and returns no content.
            "think": False,
            "format": tool["input_schema"],
            "options": {"temperature": request.temperature, "num_ctx": self._num_ctx},
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.user},
            ],
        }
        try:
            reply = self._post(f"{self._url}/api/chat", body)
        except (OSError, ValueError) as error:
            raise LiveCallFailed(f"The Ollama call failed: {str(error)[:200]}") from error
        if reply.get("done_reason") == "length":
            # A cut-off answer is never stored, so a rerun asks again.
            raise LiveCallFailed(
                f"{model_id} hit its length limit before finishing (done_reason 'length'). "
                "Check that thinking is off and the context window is large enough."
            )
        if (reply.get("prompt_eval_count") or 0) >= self._num_ctx:
            # Ollama keeps the end of a prompt that does not fit, which can drop the system prompt.
            raise LiveCallFailed(
                f"The prompt filled {model_id}'s {self._num_ctx}-token context window, so Ollama "
                "may have cut it. Raise ollama_num_ctx in config.py."
            )
        return LLMResponse(
            tool=request.tool,
            raw_output=(reply.get("message") or {}).get("content", ""),
            model_id=reply.get("model", ""),
            input_tokens=reply.get("prompt_eval_count", 0) or 0,
            output_tokens=reply.get("eval_count", 0) or 0,
        )


def _post_json(url: str, body: dict | None) -> dict:
    """GET when there is no body, POST JSON otherwise. Only ever called on the local server."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=600) as response:  # noqa: S310
        return json.loads(response.read())


class RecordBackend:
    """Wraps another backend and writes each response to a cassette under runs/ or private/."""

    name = "record"
    # A recording run calls the real model.
    kind = "live"
    allowed_roots = ("runs", "private")

    def __init__(self, inner: Backend, cassette: Path):
        resolved = cassette.resolve()
        if not any(resolved.is_relative_to(REPO_ROOT / root) for root in self.allowed_roots):
            raise ValueError(
                f"Recordings may only be written under runs/ or private/, not {cassette}."
            )
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self.inner = inner
        self.cassette = resolved
        self.safeguard_fallback = getattr(inner, "safeguard_fallback", False)

    def complete(self, *, role, model_id, step_key, request):
        response = self.inner.complete(
            role=role, model_id=model_id, step_key=step_key, request=request
        )
        entry = {
            "role": role,
            "step": step_key[1],
            "tool": response.tool,
            "raw_output": response.raw_output,
            "model_id": response.model_id,
            "input_tokens": response.input_tokens,
            "output_tokens": response.output_tokens,
        }
        with self.cassette.open("a") as out:
            out.write(json.dumps(entry) + "\n")
        return response


def get_backend(
    name: str | None = None,
    *,
    mock_script: dict[str, list] | None = None,
    cassette: Path | None = None,
) -> Backend:
    name = name or os.environ.get("ARENA_LLM_BACKEND", "mock")
    if name == "mock":
        return MockBackend.from_env(mock_script or {})
    if name == "replay":
        if cassette is None:
            raise ValueError("Replay needs a cassette path.")
        return ReplayBackend(cassette)
    if name == "live":
        return LiveBackend()
    if name == "record":
        if cassette is None:
            raise ValueError("Record needs a cassette path under runs/ or private/.")
        return RecordBackend(LiveBackend(), cassette)
    raise ValueError(f"Unknown backend {name!r}. Use mock, replay, record or live.")
