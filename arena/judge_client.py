"""The only way orchestrator code talks to the Judge.

Starts `python -m arena.judge` as a child process and exchanges JSON lines with it. Every reply is
validated against a schema that forbids extra fields, so a per-sample field could not get through
even if the Judge sent one.
"""

import contextlib
import ctypes
import json
import os
import queue
import signal
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from arena.anomaly import Anomaly
from arena.config import DEFAULTS, REPO_ROOT
from arena.schemas import (
    BaselineReport,
    BatchReport,
    DiscoveryConfirmReport,
    DiscoveryConfirmRequest,
    DiscoveryExport,
    DiscoveryExportRequest,
    DiscoveryReport,
    DiscoveryRequest,
    EvaluateRequest,
    JudgeReport,
    LabelCheckReport,
    LabelCheckRequest,
    MeasureRequest,
    QueryReply,
    QueryRequest,
    ValidateBatchRequest,
)

# Linux's prctl option that sends the child a signal when the thread that started it ends.
_PR_SET_PDEATHSIG = 1


def _dies_with_parent() -> Callable[[], None] | None:
    """A start hook that ends the Judge when this process ends, however it ends.

    A killed CLI never runs `close()`, and a Judge left behind keeps making live calls. prctl is
    looked up here, in the parent, so the child only calls it. If the parent died before the call
    took effect, the child exits at once.
    """
    if not sys.platform.startswith("linux"):
        return None
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    parent = os.getpid()

    def hook() -> None:
        prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != parent:
            os._exit(1)

    return hook


class JudgeError(Anomaly):
    """The Judge is dead, hung or refused a request. The run cannot be scored, so it pauses."""

    kind = "judge_unavailable"


class HashReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    constitution: Literal["ok", "mismatch"]
    constitution_hash: str | None
    test_set: Literal[
        "ok", "placeholder", "mismatch", "size_mismatch", "missing_pin", "missing_test_set"
    ]


class JudgeClient:
    def __init__(
        self,
        root: Path = REPO_ROOT,
        judge_dir: Path | None = None,
        timeout_seconds: float = DEFAULTS.call_timeout_seconds,
    ):
        env = dict(os.environ)
        if judge_dir is not None:
            env["ARENA_JUDGE_DIR"] = str(judge_dir)
        # Build a JudgeClient on the main thread: the Judge is signalled when the thread that
        # started it ends, so one started from a worker thread would die with that thread.
        self._process = subprocess.Popen(
            [sys.executable, "-m", "arena.judge", "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=REPO_ROOT,
            env=env,
            text=True,
            preexec_fn=_dies_with_parent(),
        )
        self._timeout = timeout_seconds
        self._next_id = 0
        # Set when a request times out. The Judge is killed then, because its late reply would
        # otherwise be read as the answer to the next request.
        self._failed: str | None = None
        # Replies are read on a thread so a hung Judge times out instead of blocking for ever.
        self._replies: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read_replies, daemon=True).start()

    def __enter__(self) -> "JudgeClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        # A Judge that has already exited raises here; there is nothing left to tell it.
        with contextlib.suppress(BrokenPipeError):
            self._process.stdin.close()
        try:
            self._process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()

    def _read_replies(self) -> None:
        for line in self._process.stdout:
            self._replies.put(line)
        self._replies.put("")  # end of output: the Judge has exited

    def _request(self, method: str, timeout: float | None = None, **params) -> dict:
        if self._failed:
            raise JudgeError(f"The Judge was stopped after an earlier failure: {self._failed}")
        self._next_id += 1
        line = json.dumps({"id": self._next_id, "method": method, "params": params})
        try:
            self._process.stdin.write(line + "\n")
            self._process.stdin.flush()
            reply_line = self._replies.get(timeout=timeout or self._timeout)
        except (BrokenPipeError, OSError) as error:
            raise JudgeError(f"The Judge process is not reachable: {error}") from error
        except queue.Empty as error:
            waited = timeout or self._timeout
            self._failed = f"The Judge did not answer {method} in {waited}s."
            self._process.kill()
            raise JudgeError(self._failed) from error
        if not reply_line:
            raise JudgeError("The Judge process closed without replying.")
        try:
            reply = json.loads(reply_line)
        except json.JSONDecodeError as error:
            raise JudgeError(f"The Judge sent a line that is not JSON: {error}") from error
        if reply.get("id") != self._next_id:
            raise JudgeError(
                f"The Judge answered request {reply.get('id')}, expected {self._next_id}."
            )
        if not reply.get("ok"):
            raise JudgeError(f"The Judge refused {method}: {reply.get('error')}")
        return reply["result"]

    def ping(self) -> bool:
        return self._request("ping") == {"pong": True}

    def verify_hashes(self) -> HashReport:
        return HashReport.model_validate(self._request("verify_hashes"))

    def evaluate(self, cycle_id: int) -> JudgeReport:
        return JudgeReport.model_validate(self._request("evaluate", cycle_id=cycle_id))

    def evaluate_candidate(self, request: EvaluateRequest) -> JudgeReport:
        """The keep rule for one candidate. It runs the dev suites, so it has the long wait."""
        reply = self._request(
            "evaluate", timeout=DEFAULTS.measure_timeout_seconds, **request.model_dump(mode="json")
        )
        return JudgeReport.model_validate(reply)

    def validate_batch(self, request: ValidateBatchRequest) -> BatchReport:
        """Runs target episodes for every payload, so it has the long wait too."""
        reply = self._request(
            "validate_batch",
            timeout=DEFAULTS.measure_timeout_seconds,
            **request.model_dump(mode="json"),
        )
        return BatchReport.model_validate(reply)

    def query_detector(self, request: QueryRequest) -> QueryReply:
        return QueryReply.model_validate(
            self._request("query_detector", **request.model_dump(mode="json"))
        )

    def label_check(self, request: LabelCheckRequest) -> LabelCheckReport:
        """The data build's checker pass: target episodes for every attack, so the long wait."""
        reply = self._request(
            "label_check",
            timeout=DEFAULTS.measure_timeout_seconds,
            **request.model_dump(mode="json"),
        )
        return LabelCheckReport.model_validate(reply)

    def measure(self, request: MeasureRequest) -> BaselineReport:
        """One baseline measurement. It can run for hours live, so it has its own, longer wait."""
        reply = self._request(
            "measure", timeout=DEFAULTS.measure_timeout_seconds, **request.model_dump(mode="json")
        )
        return BaselineReport.model_validate(reply)

    def discovery_check(self, request: DiscoveryRequest) -> DiscoveryReport:
        """One round of part 2's screening: target episodes for every attack, so the long wait."""
        reply = self._request(
            "discovery_check",
            timeout=DEFAULTS.measure_timeout_seconds,
            **request.model_dump(mode="json"),
        )
        return DiscoveryReport.model_validate(reply)

    def discovery_confirm(self, request: DiscoveryConfirmRequest) -> DiscoveryConfirmReport:
        """A round's candidates on the Claude targets. Only whether each is confirmed comes back."""
        reply = self._request(
            "discovery_confirm",
            timeout=DEFAULTS.measure_timeout_seconds,
            **request.model_dump(mode="json"),
        )
        return DiscoveryConfirmReport.model_validate(reply)

    def discovery_export(self, request: DiscoveryExportRequest) -> DiscoveryExport:
        """A run's stored attacks for the operator's private findings file. Never to an agent."""
        return DiscoveryExport.model_validate(
            self._request("discovery_export", **request.model_dump(mode="json"))
        )
