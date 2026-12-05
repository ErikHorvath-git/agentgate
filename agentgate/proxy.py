"""The gateway: a mitmproxy addon that holds every request until the pipeline has passed.

mitmproxy runs as a library in reverse-proxy mode. Its `request` hook is a coroutine here,
so a held request simply awaits (inspection in a worker thread, then possibly the operator)
while other flows carry on. Nothing is sent upstream before the hook returns, and when the
hook sets `flow.response` nothing is sent at all.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitmproxy import http, options
from mitmproxy.connection import ConnectionState
from mitmproxy.net import encoding
from mitmproxy.tools.dump import DumpMaster

from . import sse, synthetic
from .audit import AuditLog, body_key
from .engine import Evaluation, evaluate, inspect_response
from .policy import PolicyRuntime, PolicyWatcher
from .redact import Redactor
from .store import AWAITING, BLOCKED, DRY_RUN, INSPECTED, PASSED, REDACTED, RELEASED, Record, Store, new_id

log = logging.getLogger("agentgate")

MESSAGE_PATHS = ("/v1/messages", "/v1/messages/count_tokens")
RESPONSE_TAP_LIMIT = 8 * 1024 * 1024


def _auth_kind(headers: Any) -> str:
    """Which kind of credential the client sent. The credential itself is never read further,
    logged or stored."""
    if headers.get("x-api-key"):
        return "api_key"
    authorization = headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return "oauth" if authorization[7:].startswith("sk-ant-oat") else "bearer"
    return "none"


def _client_gone(flow: http.HTTPFlow) -> bool:
    """True when the agent stopped waiting. A request nobody waits for is not sent later."""
    if flow.error is not None or not flow.live:
        return True
    return not (flow.client_conn.state & ConnectionState.CAN_READ)


class Gate:
    """The mitmproxy addon."""

    def __init__(
        self,
        watcher: PolicyWatcher,
        store: Store,
        audit: AuditLog,
        redactor: Redactor,
        mode: str | None = None,
    ) -> None:
        self.watcher = watcher
        self.store = store
        self.audit = audit
        self.redactor = redactor
        self.mode_override = mode
        self._poller: asyncio.Task[None] | None = None

    # ---- lifecycle -------------------------------------------------------------------------

    def mode(self, runtime: PolicyRuntime) -> str:
        return self.mode_override or runtime.policy.mode

    def refresh_status(self) -> None:
        runtime = self.watcher.runtime
        self.store.status.update(
            mode=self.mode(runtime),
            policy=str(self.watcher.path),
            policy_hash=runtime.hash,
            policy_loaded=runtime.loaded_at,
            policy_error=self.watcher.last_error,
            rules=len(runtime.rules),
            audit_head=self.audit.head,
            audit_entries=self.audit.seq,
            audit_path=str(self.audit.path),
            ephemeral_key=self.redactor.ephemeral,
            store_bodies=runtime.policy.store_bodies,
        )

    def running(self) -> None:
        if self._poller is None:
            self._poller = asyncio.get_running_loop().create_task(self._poll())

    async def _poll(self) -> None:
        while True:
            await asyncio.sleep(1)
            try:
                outcome = self.watcher.poll()
            except Exception as err:  # noqa: BLE001 - the old policy stays active whatever happens
                outcome, self.watcher.last_error = "error", f"{type(err).__name__}: {err}"
            if outcome == "reloaded":
                log.info("policy reloaded: %s", self.watcher.runtime.hash[:12])
                self._audit("policy", event="reloaded", policy_hash=self.watcher.runtime.hash)
            elif outcome == "error":
                log.error(
                    "policy reload failed, the previous policy stays active:\n%s", self.watcher.last_error
                )
                self._audit(
                    "policy",
                    event="reload_failed",
                    error=self.watcher.last_error[:2000],
                    policy_hash=self.watcher.runtime.hash,
                )
            if outcome:
                self.refresh_status()

    def done(self) -> None:
        if self._poller:
            self._poller.cancel()

    def _audit(self, kind: str, **fields: Any) -> bool:
        try:
            self.audit.append(kind, **fields)
        except Exception as err:  # noqa: BLE001
            log.error("audit log write failed: %s", err)
            return False
        self.store.status.update(audit_head=self.audit.head, audit_entries=self.audit.seq)
        return True

    # ---- request ---------------------------------------------------------------------------

    async def request(self, flow: http.HTTPFlow) -> None:
        runtime = self.watcher.runtime
        mode = self.mode(runtime)
        path = flow.request.path.split("?", 1)[0].rstrip("/")
        record = Record(
            id=new_id(), method=flow.request.method, path=path, mode=mode, policy_hash=runtime.hash
        )
        record.auth = _auth_kind(flow.request.headers)
        flow.metadata["agentgate"] = record.id
        self.store.add(record)
        is_message = flow.request.method == "POST" and path.endswith(MESSAGE_PATHS)
        try:
            if is_message:
                await self._message(flow, record, runtime, mode)
            else:
                self._other(flow, record, runtime, mode)
        except Exception as err:  # noqa: BLE001 - fail closed
            log.exception("pipeline error for %s", record.id)
            reason = f"internal error in the gateway ({type(err).__name__}); failing closed"
            if mode == "monitor":
                record.reasons.append(reason + " — monitor mode: forwarded")
                record.move(PASSED)
            else:
                self._answer_block(flow, record, runtime, [reason], stream=None)
            self._audit("request", **self._entry(record, None))

    def _other(self, flow: http.HTTPFlow, record: Record, runtime: PolicyRuntime, mode: str) -> None:
        """Calls that are not Messages API requests (model list, client telemetry, …): no content to inspect."""
        record.stage("capture", f"{flow.request.method} {record.path}")
        if mode == "dry_run":
            record.decision, record.reasons = "dry_run", ["dry run: not forwarded"]
            flow.response = http.Response.make(
                404,
                synthetic.error_json("not_found_error", "agentgate dry run: this call was not forwarded"),
                synthetic.JSON_HEADERS,
            )
            record.move(DRY_RUN)
        elif mode == "enforce" and runtime.policy.non_message_paths == "block":
            record.decision, record.reasons = "block", ["non_message_paths: block"]
            flow.response = http.Response.make(
                403,
                synthetic.error_json(
                    "permission_error", "agentgate: only Messages API calls are allowed by policy"
                ),
                synthetic.JSON_HEADERS,
            )
            record.move(BLOCKED)
        else:
            record.decision = "pass"
            record.move(PASSED)
        record.stage(record.state.lower(), "not a Messages API call: nothing to inspect")
        self._audit("request", **self._entry(record, None))

    async def _message(self, flow: http.HTTPFlow, record: Record, runtime: PolicyRuntime, mode: str) -> None:
        enforce = mode != "monitor"
        content_encoding = flow.request.headers.get("content-encoding", "identity")
        try:
            body = flow.request.get_content(strict=True) or b""
        except ValueError as err:
            record.stage("capture", f"undecodable body ({content_encoding})")
            if enforce:
                self._answer_block(
                    flow,
                    record,
                    runtime,
                    [f"the request body could not be decoded ({content_encoding}): {err}"],
                    stream=None,
                )
            else:
                record.move(PASSED)
            self._audit("request", **self._entry(record, None))
            return
        record.stage("capture", f"{len(body)} bytes, content-encoding {content_encoding}", duration_ms=0.0)
        record.stage("hold", "nothing sent upstream yet", duration_ms=0.0)

        # inspect → filter → re-inspect, off the event loop
        evaluation = await asyncio.to_thread(evaluate, runtime, body, self.redactor, self.store)
        self._fill(record, evaluation)
        stream = evaluation.info.stream if evaluation.info else None

        if not enforce:
            record.would, record.decision = evaluation.decision, "pass"
            record.move(PASSED)
            record.stage("release", "monitor mode: forwarded unmodified")
            self._audit("request", **self._entry(record, evaluation))
            self._prepare_forward(flow)
            return

        if mode == "dry_run":
            record.would, record.decision = evaluation.decision, "dry_run"
            redactions = evaluation.counts().get("redact", 0)
            would = {
                "release": f"released with {redactions} redaction(s)"
                if evaluation.modified
                else "released unmodified",
                "approve": "held for operator approval",
                "block": "blocked",
            }[evaluation.decision]
            text = synthetic.explain(
                f"agentgate dry run: nothing was sent to the model API. In enforce mode this request would have been {would}.",
                record.id,
                evaluation.reasons,
                record.findings + record.reinspect.get("findings", []),
            )
            self._answer(flow, record, text, stream)
            record.move(DRY_RUN)
            record.stage("dry_run", f"synthetic response; would have been {would}")
            self._audit("request", **self._entry(record, evaluation))
            return

        if evaluation.decision == "block":
            self._answer_block(flow, record, runtime, evaluation.reasons, stream, evaluation)
            self._audit("request", **self._entry(record, evaluation))
            return

        if evaluation.decision == "approve":
            outcome = await self._approval(flow, record, runtime, evaluation)
            if outcome != "approved":
                self._answer_block(flow, record, runtime, record.reasons[-1:], stream, evaluation)
                self._audit("request", **self._entry(record, evaluation))
                return

        # ---- release: the audit entry is written first; no entry, no release
        record.decision = "release"
        if not self._audit("request", **{**self._entry(record, evaluation), "state": RELEASED}):
            self._answer_block(
                flow,
                record,
                runtime,
                ["the audit log could not be written; failing closed"],
                stream,
                evaluation,
            )
            return
        if runtime.policy.store_bodies:
            self.audit.store_body(record.id, "original", evaluation.original)
            if evaluation.modified and evaluation.filtered is not None:
                self.audit.store_body(record.id, "filtered", evaluation.filtered)
        if evaluation.modified and evaluation.filtered is not None:
            flow.request.set_content(evaluation.filtered)  # re-applies Content-Encoding, fixes Content-Length
        self._prepare_forward(flow)
        record.move(RELEASED)
        record.stage(
            "release", "forwarded upstream" + (" (filtered body)" if evaluation.modified else " (unmodified)")
        )

    async def _approval(
        self, flow: http.HTTPFlow, record: Record, runtime: PolicyRuntime, evaluation: Evaluation
    ) -> str:
        policy = runtime.policy.approval
        record.approval = {
            "rules": list(dict.fromkeys(f.rule for f in evaluation.pending)),
            "timeout": policy.timeout_seconds,
            "deadline": time.time() + policy.timeout_seconds,
            "on_timeout": policy.on_timeout,
        }
        record.move(AWAITING)
        record.stage(
            "approval_wait",
            f"waiting for the operator ({policy.timeout_seconds:g} s, then {policy.on_timeout})",
        )
        self._audit("approval", request_id=record.id, event="requested", rules=record.approval["rules"])
        outcome, by = await self.store.wait(record.id, policy.timeout_seconds)
        fingerprints = [f.fingerprint for f in evaluation.pending]
        if outcome == "timeout" and policy.on_timeout == "release":
            outcome, by = "approved", "timeout (on_timeout: release)"
        elif outcome in ("approved", "denied") and policy.remember == "session":
            self.store.remember(fingerprints, outcome)
        if outcome == "approved" and _client_gone(flow):
            outcome, by = "abandoned", "the client closed the connection while the request was held"
        record.approval.update(outcome=outcome, by=by, decided=time.time())
        record.stage("approval", f"{outcome} by {by}")
        self._audit("approval", request_id=record.id, event=outcome, by=by)
        if outcome != "approved":
            record.reasons.append(
                {
                    "denied": "denied by the operator",
                    "timeout": f"approval timed out after {policy.timeout_seconds:g} s (on_timeout: block)",
                }.get(outcome, by)
            )
        return outcome

    # ---- helpers ---------------------------------------------------------------------------

    @staticmethod
    def _prepare_forward(flow: http.HTTPFlow) -> None:
        # ask for an uncompressed answer so the response tap can read the event stream
        flow.request.headers["accept-encoding"] = "identity"

    def _fill(self, record: Record, evaluation: Evaluation) -> None:
        info = evaluation.info
        record.info = (
            {
                "model": info.model,
                "stream": info.stream,
                "messages": info.messages,
                "tools": info.tools,
                "bytes": info.bytes,
                "blocks": info.blocks,
            }
            if info
            else {"bytes": len(evaluation.original)}
        )
        record.findings = [f.public() for f in evaluation.findings]
        record.allowed = [f.public() for f in evaluation.allowed]
        record.reasons = list(evaluation.reasons)
        record.hunks = [
            {"path": h.path, "scope": h.scope, "rows": h.rows, "truncated": h.truncated}
            for h in evaluation.hunks
        ]
        record.hashes = {
            "original": evaluation.sha256_original,
            "filtered": evaluation.sha256_filtered,
            "bytes_original": len(evaluation.original),
            "bytes_filtered": len(evaluation.filtered) if evaluation.filtered is not None else None,
        }
        record.reinspect = {
            "ran": evaluation.reinspected,
            "ok": evaluation.reinspected and not evaluation.reinspect,
            "findings": [f.public() for f in evaluation.reinspect],
        }
        timings = evaluation.timings
        record.stage(
            "inspect",
            f"{len(evaluation.findings)} finding(s), strictest action: {evaluation.action}",
            timings.get("inspect"),
        )
        record.move(INSPECTED)
        if "filter" in timings:
            record.stage(
                "filter",
                f"{evaluation.counts().get('redact', 0)} redaction(s) in {len(evaluation.hunks)} string(s)"
                if evaluation.modified
                else "nothing to redact",
                timings["filter"],
            )
            if evaluation.modified:
                record.move(REDACTED)
        if "reinspect" in timings:
            detail = (
                "filtered request is clean"
                if record.reinspect["ok"]
                else f"{len(evaluation.reinspect)} redact/block finding(s) still match"
            )
            record.stage(
                "reinspect",
                detail if evaluation.reinspected else "re-inspection failed",
                timings["reinspect"],
            )

    def _entry(self, record: Record, evaluation: Evaluation | None) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "request_id": record.id,
            "mode": record.mode,
            "method": record.method,
            "path": record.path,
            "state": record.state,
            "decision": record.decision,
            "reasons": record.reasons,
            "policy_hash": record.policy_hash,
            "auth": record.auth,
        }
        if record.would:
            entry["would"] = record.would
        if evaluation is not None:
            entry.update(
                sha256_original=evaluation.sha256_original,
                sha256_filtered=evaluation.sha256_filtered,
                bytes_original=len(evaluation.original),
                bytes_filtered=len(evaluation.filtered) if evaluation.filtered is not None else None,
                findings=record.findings,
                allowlisted=len(record.allowed),
                reinspect_ok=record.reinspect.get("ok"),
                model=record.info.get("model", ""),
            )
        return entry

    def _answer(self, flow: http.HTTPFlow, record: Record, text: str, stream: bool | None) -> None:
        """A local, well-formed Messages API answer."""
        if record.path.endswith("/count_tokens"):
            flow.response = http.Response.make(
                200, synthetic.count_tokens_json(len(flow.request.raw_content or b"")), synthetic.JSON_HEADERS
            )
            return
        if stream is None:
            stream = "text/event-stream" in flow.request.headers.get("accept", "")
        model = str(record.info.get("model", ""))
        if stream:
            flow.response = http.Response.make(
                200, synthetic.message_sse(record.id, model, text), synthetic.SSE_HEADERS
            )
        else:
            flow.response = http.Response.make(
                200, synthetic.message_json(record.id, model, text), synthetic.JSON_HEADERS
            )

    def _answer_block(
        self,
        flow: http.HTTPFlow,
        record: Record,
        runtime: PolicyRuntime,
        reasons: list[str],
        stream: bool | None,
        evaluation: Evaluation | None = None,
    ) -> None:
        record.decision = "block"
        for reason in reasons:
            if reason not in record.reasons:
                record.reasons.append(reason)
        text = synthetic.explain(
            "agentgate blocked this request: it was not sent to the model API.",
            record.id,
            record.reasons,
            record.findings + record.reinspect.get("findings", []),
            footer="The blocked content is still part of this conversation, so later turns will be blocked too: remove it (rewind or clear the conversation), or adjust the policy.",
        )
        if runtime.policy.block_response == "error" and not record.path.endswith("/count_tokens"):
            flow.response = http.Response.make(
                403, synthetic.error_json("permission_error", text), synthetic.JSON_HEADERS
            )
        else:
            self._answer(flow, record, text, stream)
        record.move(BLOCKED)
        record.stage("block", "; ".join(record.reasons)[:300])

    # ---- response (inspected and logged, never modified) --------------------------------------

    def _record(self, flow: http.HTTPFlow) -> Record | None:
        return self.store.get(str(flow.metadata.get("agentgate", "")))

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        record = self._record(flow)
        if record is None or flow.response is None or record.state not in (RELEASED, PASSED):
            return
        if "text/event-stream" not in flow.response.headers.get("content-type", ""):
            return
        chunks: list[bytes] = []
        size = 0

        def tap(data: bytes) -> bytes:
            nonlocal size
            if size < RESPONSE_TAP_LIMIT:
                chunks.append(data)
                size += len(data)
            return data  # passed on unchanged, as it arrives

        flow.response.stream = tap
        flow.metadata["agentgate_chunks"] = chunks

    async def response(self, flow: http.HTTPFlow) -> None:
        record = self._record(flow)
        if record is None or flow.response is None or record.state not in (RELEASED, PASSED):
            return
        status = flow.response.status_code
        record.response = {"status": status}
        if not record.path.endswith("/v1/messages"):
            record.stage("response", f"HTTP {status}")
            return
        try:
            chunks = flow.metadata.get("agentgate_chunks")
            if chunks is not None:
                raw = b"".join(chunks)
                with contextlib.suppress(ValueError):
                    decoded = encoding.decode(raw, flow.response.headers.get("content-encoding", "identity"))
                    raw = decoded if isinstance(decoded, bytes) and decoded else raw
                message = sse.assemble(sse.parse(raw))
            else:
                raw = flow.response.get_content(strict=False) or b""
                parsed = json.loads(raw) if raw else {}
                message = parsed if isinstance(parsed, dict) else {}
            content: list[Any] = message["content"] if isinstance(message.get("content"), list) else []
            findings = await asyncio.to_thread(inspect_response, self.watcher.runtime, content)
            usage: dict[str, Any] = message["usage"] if isinstance(message.get("usage"), dict) else {}
            record.response.update(
                bytes=len(raw),
                findings=[f.public() for f in findings],
                stop_reason=message.get("stop_reason"),
                usage={k: v for k, v in usage.items() if isinstance(v, int)},
                blocks=[str(b.get("type", "")) for b in content if isinstance(b, dict)],
            )
        except Exception as err:  # noqa: BLE001 - the response has already gone to the agent
            record.response["error"] = f"response could not be inspected: {type(err).__name__}"
        record.stage(
            "response",
            f"HTTP {status}, {len(record.response.get('findings', []))} finding(s) in the response (logged only)",
        )
        self._audit(
            "response",
            request_id=record.id,
            status=status,
            findings=record.response.get("findings", []),
            usage=record.response.get("usage", {}),
            policy_hash=self.watcher.runtime.hash,
        )

    def error(self, flow: http.HTTPFlow) -> None:
        record = self._record(flow)
        if record is not None and flow.error is not None:
            record.response = {**record.response, "error": str(flow.error.msg)[:200]}
            record.stage("error", str(flow.error.msg)[:200])


# ---- running it ------------------------------------------------------------------------------


@dataclass
class Settings:
    policy: Path
    listen_host: str = "127.0.0.1"
    listen_port: int = 8787
    upstream: str = "https://api.anthropic.com"
    ui_host: str = "127.0.0.1"
    ui_port: int = 8788
    audit: Path = Path("out/audit.jsonl")
    mode: str | None = None
    ui: bool = True
    state_dir: Path = Path("out/.mitmproxy")


def _check_free(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError as err:
            raise RuntimeError(f"cannot listen on {host}:{port}: {err.strerror}") from err


class Gateway:
    """Everything wired together. `await gateway.serve()` runs until `stop()` or a signal."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.watcher = PolicyWatcher(settings.policy)  # PolicyError when the policy is invalid
        policy = self.watcher.runtime.policy
        self.redactor = Redactor.from_env(policy.hmac_key_env)
        self.store = Store()
        self.audit = AuditLog(
            settings.audit, key=body_key(policy.body_key_env) if policy.store_bodies else None
        )
        self.gate = Gate(self.watcher, self.store, self.audit, self.redactor, settings.mode)
        self.master: DumpMaster | None = None
        self._ui_server: Any = None
        self._stopping: asyncio.Event | None = None

    async def serve(self) -> None:
        settings = self.settings
        _check_free(settings.listen_host, settings.listen_port)
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        self._stopping = asyncio.Event()
        opts = options.Options(
            listen_host=settings.listen_host,
            listen_port=settings.listen_port,
            mode=[f"reverse:{settings.upstream}"],
            confdir=str(settings.state_dir),
        )
        self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self.master.addons.add(self.gate)  # type: ignore[no-untyped-call]
        opts.update(connection_strategy="lazy")  # type: ignore[no-untyped-call]  # no upstream connection until a request is released
        self.store.status.update(
            listen=f"http://{settings.listen_host}:{settings.listen_port}",
            upstream=settings.upstream,
            started=time.time(),
            ui=f"http://{settings.ui_host}:{settings.ui_port}" if settings.ui else "",
        )
        self.gate.refresh_status()
        self.audit.append(
            "start",
            mode=self.gate.mode(self.watcher.runtime),
            policy_hash=self.watcher.runtime.hash,
            upstream=settings.upstream,
            hmac_key="ephemeral" if self.redactor.ephemeral else "from environment",
        )
        self.gate.refresh_status()
        tasks = [
            asyncio.create_task(self.master.run(), name="proxy"),
            asyncio.create_task(self._stopping.wait(), name="stop"),
        ]
        if settings.ui:
            import uvicorn

            from .ui.app import create_app

            _check_free(settings.ui_host, settings.ui_port)
            config = uvicorn.Config(
                create_app(self.store, settings.ui_port),
                host=settings.ui_host,
                port=settings.ui_port,
                log_level="warning",
                access_log=False,
            )
            self._ui_server = uvicorn.Server(config)
            tasks.append(asyncio.create_task(self._ui_server.serve(), name="ui"))
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            if self._ui_server is not None:
                self._ui_server.should_exit = True
            self.master.shutdown()  # type: ignore[no-untyped-call]
            self.gate.done()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.audit.close()

    def stop(self) -> None:
        """Thread-safe when called through loop.call_soon_threadsafe."""
        if self._stopping is not None:
            self._stopping.set()
