"""The pipeline as a pure function: inspect → decide → filter → re-inspect.

`evaluate()` takes the raw request body and a policy and returns everything the gateway,
the `policy test` command and the tests need: findings, the decision, the filtered body and
a masked diff. It forwards nothing and waits for nobody; holding a request for approval is
the proxy's job.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .messages import RequestInfo, Segment, walk, walk_response
from .policy import ACTION_ORDER, CompiledRule, PolicyRuntime
from .redact import Redactor, mask, placeholder_spans

MAX_HUNKS = 40
MAX_ROWS = 80
LINE_CLIP = 260


class Memory(Protocol):
    """Earlier approval decisions, by finding fingerprint."""

    def recall(self, fingerprint: str) -> str | None: ...


@dataclass
class Finding:
    rule: str
    detector: str
    action: str  # the action in force for this finding (after escalation / approval memory)
    severity: str
    scope: str
    path: str
    start: int
    end: int
    masked: str
    note: str = ""
    label: str = ""
    value: str = field(default="", repr=False)  # never serialised
    mutable: bool = True
    allowlisted: str = ""
    remembered: str = ""
    fingerprint: str = ""
    stage: str = "inspect"

    def public(self) -> dict[str, Any]:
        """What may be shown and logged: no value."""
        out = {
            "rule": self.rule,
            "detector": self.detector,
            "action": self.action,
            "severity": self.severity,
            "scope": self.scope,
            "path": self.path,
            "masked": self.masked,
            "stage": self.stage,
        }
        for key in ("note", "allowlisted", "remembered"):
            if getattr(self, key):
                out[key] = getattr(self, key)
        return out


@dataclass
class Hunk:
    """One modified string, original and filtered side by side. Every match is masked."""

    path: str
    scope: str
    rows: list[dict[str, Any]]
    truncated: bool = False


@dataclass
class Evaluation:
    original: bytes
    decision: str = "release"  # release | approve | block
    action: str = "none"  # strictest action among the findings
    reasons: list[str] = field(default_factory=list)
    info: RequestInfo | None = None
    findings: list[Finding] = field(default_factory=list)
    allowed: list[Finding] = field(default_factory=list)
    pending: list[Finding] = field(default_factory=list)  # approve findings nobody decided yet
    filtered: bytes | None = None  # None: blocked before a filtered body existed
    modified: bool = False
    reinspected: bool = False
    reinspect: list[Finding] = field(default_factory=list)  # what still matched in the filtered body
    hunks: list[Hunk] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    policy_hash: str = ""

    @property
    def sha256_original(self) -> str:
        return hashlib.sha256(self.original).hexdigest()

    @property
    def sha256_filtered(self) -> str | None:
        return hashlib.sha256(self.filtered).hexdigest() if self.filtered is not None else None

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.findings:
            out[finding.action] = out.get(finding.action, 0) + 1
        return out


def _finding(rule: CompiledRule, segment: Segment, start: int, end: int, note: str, stage: str) -> Finding:
    value = segment.text[start:end]
    return Finding(
        rule=rule.id,
        detector=rule.type,
        action=rule.action,
        severity=rule.spec.severity,
        scope=segment.scope,
        path=segment.path,
        start=start,
        end=end,
        masked=mask(value) if segment.kind != "meta" else segment.text[:120],
        note=note,
        label=rule.label,
        value=value,
        mutable=segment.mutable,
        stage=stage,
    )


def inspect(
    runtime: PolicyRuntime, segments: list[Segment], stage: str = "inspect"
) -> tuple[list[Finding], list[Finding]]:
    """Runs every rule over every segment in its scopes. → (findings, allowlisted findings).

    A detector that raises produces a `block` finding: an inspection that could not be done
    is never treated as an inspection that found nothing.
    """
    findings: list[Finding] = []
    allowed: list[Finding] = []
    for segment in segments:
        exempt = placeholder_spans(segment.text) if segment.kind != "meta" else []
        for rule in runtime.rules:
            if segment.scope not in rule.scopes or segment.kind not in rule.detector.kinds:
                continue
            try:
                spans = rule.detector.find(segment)
            except Exception as err:  # noqa: BLE001 - fail closed on anything a detector throws
                broken = _finding(rule, segment, 0, 0, f"detector error: {type(err).__name__}: {err}", stage)
                broken.action, broken.masked, broken.detector = "block", "", f"{rule.type} (failed)"
                findings.append(broken)
                continue
            for span in spans:
                if any(lo <= span.start and span.end <= hi for lo, hi in exempt):
                    continue  # a placeholder this gateway wrote (the model quotes them back)
                finding = _finding(rule, segment, span.start, span.end, span.note, stage)
                finding.allowlisted = runtime.allowed(rule.id, finding.value, segment.files)
                (allowed if finding.allowlisted else findings).append(finding)
    return findings, allowed


def strictest(findings: list[Finding]) -> str:
    return max(
        (finding.action for finding in findings), key=lambda action: ACTION_ORDER[action], default="none"
    )


def _clip(line: str, focus: int = 0) -> str:
    if len(line) <= LINE_CLIP:
        return line
    start = max(0, min(focus - 60, len(line) - LINE_CLIP))
    return (
        ("…" if start else "")
        + line[start : start + LINE_CLIP]
        + ("…" if start + LINE_CLIP < len(line) else "")
    )


def _rows(left: str, right: str) -> tuple[list[dict[str, Any]], bool]:
    """Side-by-side rows of two texts, changed lines with two lines of context."""
    a, b = left.split("\n"), right.split("\n")
    rows: list[dict[str, Any]] = []
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    for group in matcher.get_grouped_opcodes(2):
        if rows:
            rows.append({"gap": True})
        for tag, a1, a2, b1, b2 in group:
            if tag == "equal":
                rows += [
                    {"n": a1 + k + 1, "l": _clip(a[a1 + k]), "r": _clip(a[a1 + k]), "c": False}
                    for k in range(a2 - a1)
                ]
                continue
            for k in range(max(a2 - a1, b2 - b1)):
                lhs = a[a1 + k] if a1 + k < a2 else None
                rhs = b[b1 + k] if b1 + k < b2 else None
                focus = 0
                if lhs is not None and rhs is not None:
                    while focus < min(len(lhs), len(rhs)) and lhs[focus] == rhs[focus]:
                        focus += 1
                rows.append(
                    {
                        "n": a1 + k + 1 if lhs is not None else None,
                        "l": _clip(lhs, focus) if lhs is not None else None,
                        "r": _clip(rhs, focus) if rhs is not None else None,
                        "c": True,
                    }
                )
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS


def _redact_segment(segment: Segment, findings: list[Finding], redactor: Redactor) -> Hunk | None:
    """Replaces the `redact` matches of one string. Overlapping matches become one span that
    takes the label of the earliest rule. Returns the masked before/after view."""
    spans: list[tuple[int, int, Finding, bool]] = []  # start, end, finding, redact?
    for finding in sorted(findings, key=lambda f: (f.start, -f.end)):
        if finding.end <= finding.start:
            continue
        redact = finding.action == "redact"
        if spans and finding.start < spans[-1][1]:
            start, end, first, was_redact = spans[-1]
            keep = first if was_redact or not redact else finding
            spans[-1] = (start, max(end, finding.end), keep, was_redact or redact)
        else:
            spans.append((finding.start, finding.end, finding, redact))
    if not any(redact for *_rest, redact in spans):
        return None
    text = segment.text
    new: list[str] = []
    left: list[str] = []
    right: list[str] = []
    cursor = 0
    for start, end, finding, redact in spans:
        between = text[cursor:start]
        value = text[start:end]
        placeholder = redactor.placeholder(finding.label, value)
        new += [between, placeholder if redact else value]
        left += [between, mask(value)]
        right += [between, placeholder if redact else mask(value)]
        cursor = end
    tail = text[cursor:]
    segment.write("".join(new) + tail)
    rows, truncated = _rows("".join(left) + tail, "".join(right) + tail)
    return Hunk(path=segment.path, scope=segment.scope, rows=rows, truncated=truncated)


def evaluate(
    runtime: PolicyRuntime, body: bytes, redactor: Redactor, memory: Memory | None = None
) -> Evaluation:
    """Stages 3–5 of the pipeline for one request body."""
    result = Evaluation(original=body, policy_hash=runtime.hash)
    clock = time.perf_counter()

    def lap(stage: str) -> None:
        nonlocal clock
        now = time.perf_counter()
        result.timings[stage] = round((now - clock) * 1000, 3)
        clock = now

    def block(reason: str) -> Evaluation:
        result.decision, result.filtered = "block", None
        result.reasons.append(reason)
        return result

    # ---- inspect
    try:
        doc = json.loads(body)
        segments, result.info = walk(doc, len(body))
    except (ValueError, RecursionError) as err:
        result.action = "block"
        lap("inspect")
        return block(f"the request body could not be parsed as a Messages API request ({type(err).__name__})")
    result.findings, result.allowed = inspect(runtime, segments)
    for finding in result.findings:
        if finding.action == "redact" and not finding.mutable:
            finding.action = "block"
            finding.note = (finding.note + "; " if finding.note else "") + (
                "redact escalated to block: thinking blocks are signed by the API and cannot be modified"
                if finding.path.endswith(".thinking")
                else "redact escalated to block: this content cannot be modified"
            )
        if finding.action == "approve":
            finding.fingerprint = redactor.fingerprint(finding.rule, finding.value)
            earlier = memory.recall(finding.fingerprint) if memory else None
            if earlier == "approved":
                finding.action, finding.remembered = "log", "approved earlier in this session"
            elif earlier == "denied":
                finding.action, finding.remembered = "block", "denied earlier in this session"
    # a match that a redaction replaces entirely never leaves the machine: nothing to approve
    redactions: dict[str, list[Finding]] = {}
    for finding in result.findings:
        if finding.action == "redact":
            redactions.setdefault(finding.path, []).append(finding)
    for finding in result.findings:
        if finding.action != "approve":
            continue
        cover = next(
            (
                r
                for r in redactions.get(finding.path, [])
                if r.start <= finding.start and finding.end <= r.end
            ),
            None,
        )
        if cover is not None:
            finding.action = "log"
            finding.note = (
                finding.note + "; " if finding.note else ""
            ) + f"no approval needed: the value is redacted by {cover.rule}"
    result.action = strictest(result.findings)
    lap("inspect")
    if result.action == "block":
        blocking = [f for f in result.findings if f.action == "block"]
        rules = ", ".join(dict.fromkeys(f.rule for f in blocking))
        return block(f"{len(blocking)} finding(s) with action block ({rules})")

    # ---- filter
    by_path: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_path.setdefault(finding.path, []).append(finding)
    for segment in segments:
        in_segment = by_path.get(segment.path)
        if not in_segment or not segment.mutable or not any(f.action == "redact" for f in in_segment):
            continue
        hunk = _redact_segment(segment, in_segment, redactor)
        if hunk:
            result.modified = True
            if len(result.hunks) < MAX_HUNKS:
                result.hunks.append(hunk)
    # an unmodified request is forwarded byte for byte
    result.filtered = (
        json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode() if result.modified else body
    )
    lap("filter")

    # ---- re-inspect what would actually be sent
    try:
        again, _info = walk(json.loads(result.filtered), len(result.filtered))
        remaining, _allowed = inspect(runtime, again, stage="reinspect")
    except Exception as err:  # noqa: BLE001 - fail closed
        lap("reinspect")
        return block(f"re-inspection failed ({type(err).__name__}: {err})")
    result.reinspected = True
    result.reinspect = [f for f in remaining if f.action in ("redact", "block")]
    lap("reinspect")
    if result.reinspect:
        rules = ", ".join(dict.fromkeys(f.rule for f in result.reinspect))
        return block(
            f"re-inspection: {len(result.reinspect)} finding(s) still match in the filtered request ({rules})"
        )

    result.pending = [f for f in result.findings if f.action == "approve"]
    if result.pending:
        result.decision = "approve"
        result.reasons.append(
            f"{len(result.pending)} finding(s) need approval ({', '.join(dict.fromkeys(f.rule for f in result.pending))})"
        )
    else:
        result.decision = "release"
    return result


def inspect_response(runtime: PolicyRuntime, content: list[dict[str, Any]]) -> list[Finding]:
    """Findings in what the agent receives. Logged only: nothing is modified or blocked."""
    findings, _allowed = inspect(runtime, walk_response(content), stage="response")
    return findings
