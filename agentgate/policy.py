"""The policy file: schema, loading, compiling detectors, hot reload."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .detectors import (
    BuiltinDetector,
    Detector,
    DetectorError,
    EntropyDetector,
    KeywordsDetector,
    PathDetector,
    PluginDetector,
    RegexDetector,
    SizeDetector,
    load_keywords,
)
from .messages import SCOPES

Action = Literal["log", "redact", "block", "approve"]
Mode = Literal["monitor", "enforce", "dry_run"]
Severity = Literal["info", "low", "medium", "high", "critical"]

#: strictness; the strictest action over all findings decides a request
ACTION_ORDER: dict[str, int] = {"log": 0, "redact": 1, "approve": 2, "block": 3}


class PolicyError(Exception):
    """The policy file cannot be used. The message is meant for the person editing it."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegexSpec(_Strict):
    type: Literal["regex"]
    pattern: str
    ignore_case: bool = False
    multiline: bool = False
    group: int | str = 0


class KeywordsSpec(_Strict):
    type: Literal["keywords"]
    file: str | None = None
    words: list[str] = Field(default_factory=list)
    case_insensitive: bool = False
    whole_word: bool = False

    @model_validator(mode="after")
    def _source(self) -> KeywordsSpec:
        if not self.file and not self.words:
            raise ValueError("give `file` or `words`")
        return self


class EntropySpec(_Strict):
    type: Literal["entropy"]
    min_length: int = Field(24, ge=8, le=4096)
    min_entropy: float = Field(4.2, gt=0, le=8)
    charset: Literal["base64", "hex", "alnum"] = "base64"
    require_mixed: bool = True


class PathSpec(_Strict):
    type: Literal["path"]
    globs: list[str] = Field(min_length=1)


class SizeSpec(_Strict):
    type: Literal["size"]
    max_request_kb: float | None = Field(None, gt=0)
    max_attachment_kb: float | None = Field(None, gt=0)


class BuiltinSpec(_Strict):
    type: Literal["builtin"]
    name: str


class PluginSpec(_Strict):
    type: Literal["plugin"]
    module: str
    function: str = "detect"


DetectorSpec = Annotated[
    RegexSpec | KeywordsSpec | EntropySpec | PathSpec | SizeSpec | BuiltinSpec | PluginSpec,
    Field(discriminator="type"),
]


class Rule(_Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9][\w.-]{0,63}$")
    description: str = ""
    detector: DetectorSpec
    scopes: list[str] | None = None
    action: Action | None = None
    severity: Severity = "medium"
    label: str | None = Field(None, pattern=r"^[\w.-]{1,48}$")
    enabled: bool = True

    @model_validator(mode="after")
    def _scopes(self) -> Rule:
        for scope in self.scopes or []:
            if scope != "all" and scope not in SCOPES:
                raise ValueError(f"unknown scope {scope!r} (known: all, {', '.join(SCOPES)})")
        return self


class AllowEntry(_Strict):
    rule: str
    value: str | None = None
    path_glob: str | None = None
    note: str = ""

    @model_validator(mode="after")
    def _one(self) -> AllowEntry:
        if (self.value is None) == (self.path_glob is None):
            raise ValueError("an allowlist entry needs exactly one of `value` and `path_glob`")
        return self


class Approval(_Strict):
    timeout_seconds: float = Field(120, gt=0, le=3600)
    on_timeout: Literal["block", "release"] = "block"
    remember: Literal["session", "never"] = "session"


class Policy(_Strict):
    mode: Mode = "enforce"
    default_action: Action = "log"
    approval: Approval = Field(default_factory=Approval)
    hmac_key_env: str = "AGENTGATE_HMAC_KEY"
    block_response: Literal["message", "error"] = "message"
    non_message_paths: Literal["pass", "block"] = "pass"
    store_bodies: bool = False
    body_key_env: str = "AGENTGATE_BODY_KEY"
    rules: list[Rule] = Field(default_factory=list)
    allowlist: list[AllowEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def _references(self) -> Policy:
        ids = [rule.id for rule in self.rules]
        duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule id: {', '.join(duplicates)}")
        for entry in self.allowlist:
            if entry.rule != "all" and entry.rule not in ids:
                raise ValueError(f"allowlist refers to unknown rule {entry.rule!r}")
        return self


#: scopes a rule covers when it names none
_DEFAULT_SCOPES: dict[str, frozenset[str]] = {
    "size": frozenset({"request", "image", "document"}),
    # the content of a matching file; add tool_use_input to also flag the call that names it
    "path": frozenset({"tool_result"}),
}


@dataclass
class CompiledRule:
    id: str
    spec: Rule
    detector: Detector
    scopes: frozenset[str]
    action: str
    label: str

    @property
    def type(self) -> str:
        return self.spec.detector.type


@dataclass
class PolicyRuntime:
    """A validated policy with its detectors built: what the engine runs."""

    policy: Policy
    rules: list[CompiledRule]
    hash: str
    source: Path | None = None
    files: tuple[Path, ...] = ()
    loaded_at: float = field(default_factory=time.time)

    def allowed(self, rule: str, value: str, files: tuple[str, ...]) -> str:
        """Why a finding is allowlisted, or '' when it is not."""
        from .globs import any_glob  # local: globs has no dependency on policy

        for entry in self.policy.allowlist:
            if entry.rule not in ("all", rule):
                continue
            if entry.value is not None and entry.value == value:
                return f"allowlisted value ({entry.rule})"
            if entry.path_glob is not None and any_glob((entry.path_glob,), files):
                return f"allowlisted path {entry.path_glob}"
        return ""


def _resolve(name: str, base: Path | None) -> Path:
    """A file a policy names: relative to the policy file first, then to the working directory."""
    path = Path(name).expanduser()
    if path.is_absolute() or base is None:
        return path
    return base / path if (base / path).exists() else path


def build_detector(spec: DetectorSpec, base: Path | None, files: list[Path]) -> Detector:
    if isinstance(spec, RegexSpec):
        return RegexDetector(spec.pattern, spec.ignore_case, spec.multiline, spec.group)
    if isinstance(spec, KeywordsSpec):
        words = list(spec.words)
        if spec.file:
            path = _resolve(spec.file, base)
            words += load_keywords(path)
            files.append(path)
        return KeywordsDetector(words, spec.case_insensitive, spec.whole_word)
    if isinstance(spec, EntropySpec):
        return EntropyDetector(spec.min_length, spec.min_entropy, spec.charset, spec.require_mixed)
    if isinstance(spec, PathSpec):
        return PathDetector(spec.globs)
    if isinstance(spec, SizeSpec):
        return SizeDetector(spec.max_request_kb, spec.max_attachment_kb)
    if isinstance(spec, BuiltinSpec):
        return BuiltinDetector(spec.name)
    return PluginDetector(spec.module, spec.function, search=tuple(p for p in (Path.cwd(), base) if p))


def _explain(err: ValidationError) -> str:
    lines = []
    for item in err.errors():
        where = ".".join(str(part) for part in item["loc"]) or "(top level)"
        lines.append(f"  {where}: {item['msg']}")
    return "\n".join(lines)


def compile_policy(
    policy: Policy, base: Path | None = None, source: Path | None = None, digest: str = ""
) -> PolicyRuntime:
    rules: list[CompiledRule] = []
    files: list[Path] = [source] if source else []
    for rule in policy.rules:
        if not rule.enabled:
            continue
        try:
            detector = build_detector(rule.detector, base, files)
        except DetectorError as err:
            raise PolicyError(f"rule {rule.id}: {err}") from err
        if rule.scopes is None:
            scopes = _DEFAULT_SCOPES.get(rule.detector.type, frozenset(SCOPES))
        else:
            scopes = frozenset(SCOPES) if "all" in rule.scopes else frozenset(rule.scopes)
        rules.append(
            CompiledRule(
                rule.id, rule, detector, scopes, rule.action or policy.default_action, rule.label or rule.id
            )
        )
    hasher = hashlib.sha256()
    for path in files:
        hasher.update(path.name.encode() + b"\x00" + path.read_bytes() + b"\x00")
    if not files:
        hasher.update((digest or policy.model_dump_json()).encode())
    return PolicyRuntime(
        policy=policy, rules=rules, hash=hasher.hexdigest(), source=source, files=tuple(files)
    )


def parse_policy(text: str) -> Policy:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as err:
        raise PolicyError(f"not valid YAML: {err}") from err
    if not isinstance(data, dict):
        raise PolicyError("the policy must be a YAML mapping")
    try:
        return Policy.model_validate(data)
    except ValidationError as err:
        raise PolicyError("the policy does not match the schema:\n" + _explain(err)) from err


def load_policy(path: str | Path) -> PolicyRuntime:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as err:
        raise PolicyError(f"{source}: {err.strerror or err}") from err
    return compile_policy(parse_policy(text), base=source.resolve().parent, source=source)


def policy_from_text(text: str) -> PolicyRuntime:
    """A policy given as a string (tests, embedding)."""
    return compile_policy(parse_policy(text), digest=text)


class PolicyWatcher:
    """Holds the active policy and replaces it when its files change and the new version is valid.

    An invalid new version never becomes active: the old one stays, and `last_error` says why.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.runtime = load_policy(self.path)  # raises: an invalid policy at start is fatal
        self.last_error = ""
        self._stamp = self._stat()

    def _stat(self) -> tuple[tuple[str, int, int], ...]:
        stamps = []
        for path in {self.path, *self.runtime.files}:
            try:
                info = path.stat()
                stamps.append((str(path), info.st_mtime_ns, info.st_size))
            except OSError:
                stamps.append((str(path), -1, -1))
        return tuple(sorted(stamps))

    def poll(self) -> str | None:
        """Checks the files. → 'reloaded', 'error' or None (nothing changed)."""
        stamp = self._stat()
        if stamp == self._stamp:
            return None
        self._stamp = stamp
        try:
            runtime = load_policy(self.path)
        except PolicyError as err:
            self.last_error = str(err)
            return "error"
        self.last_error = ""
        if runtime.hash == self.runtime.hash:
            return None
        self.runtime = runtime
        self._stamp = self._stat()
        return "reloaded"
