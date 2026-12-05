"""Command line: run the gateway, test a policy against a request, verify an audit log."""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import os
import secrets
import signal
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .audit import AuditError, body_key, decrypt_body, verify
from .engine import Evaluation, evaluate
from .policy import PolicyError, load_policy
from .redact import Redactor

_COLOR = {
    "block": "31",
    "approve": "33",
    "redact": "35",
    "log": "2",
    "release": "32",
    "ok": "32",
    "bad": "31",
    "dim": "2",
    "bold": "1",
}


class _Paint:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, style: str) -> str:
        return f"\x1b[{_COLOR[style]}m{text}\x1b[0m" if self.enabled and style in _COLOR else text


def _split(target: str, default_port: int) -> tuple[str, int]:
    host, _, port = target.rpartition(":")
    return (host or "127.0.0.1", int(port)) if port.isdigit() else (target, default_port)


# ---- agentgate run ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace) -> int:
    from .proxy import Gateway, Settings  # mitmproxy is only needed to run the gateway

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S"
    )
    logging.getLogger("mitmproxy").setLevel(logging.WARNING)
    listen_host, listen_port = _split(args.listen, 8787)
    ui_host, ui_port = _split(args.ui, 8788)
    for name, host in (("--listen", listen_host), ("--ui", ui_host)):
        if host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
            print(
                f"{name} {host}: the gateway is a local tool and binds to loopback only (pass --allow-remote to override; the UI has no login)",
                file=sys.stderr,
            )
            return 2
    out = Path(args.out)
    settings = Settings(
        policy=Path(args.policy),
        listen_host=listen_host,
        listen_port=listen_port,
        upstream=args.upstream.rstrip("/"),
        ui_host=ui_host,
        ui_port=ui_port,
        audit=Path(args.audit) if args.audit else out / "audit.jsonl",
        mode=args.mode,
        ui=not args.no_ui,
        state_dir=out / ".mitmproxy",
    )
    try:
        gateway = Gateway(settings)
    except (PolicyError, AuditError) as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    runtime = gateway.watcher.runtime
    mode = settings.mode or runtime.policy.mode
    print(
        f"agentgate {__version__}  mode={mode}  policy={settings.policy} ({runtime.hash[:12]}, {len(runtime.rules)} rules)"
    )
    print(f"  gateway   http://{listen_host}:{listen_port}  →  {settings.upstream}")
    if settings.ui:
        print(f"  operator  http://{ui_host}:{ui_port}")
    print(f"  audit     {settings.audit}  (head {gateway.audit.head[:12]}, {gateway.audit.seq} entries)")
    if gateway.redactor.ephemeral:
        print(
            f"  note      ${runtime.policy.hmac_key_env} is not set: placeholders are stable for this run only"
        )
    print(f"\n  ANTHROPIC_BASE_URL=http://{listen_host}:{listen_port} claude\n", flush=True)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, gateway.stop)
        await gateway.serve()

    try:
        asyncio.run(main())
    except RuntimeError as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    print(f"stopped. audit head: {gateway.audit.head}  ({gateway.audit.seq} entries)")
    return 0


# ---- agentgate policy test / check --------------------------------------------------------------


def _print_evaluation(evaluation: Evaluation, paint: _Paint, show_allowed: bool) -> None:
    info = evaluation.info
    if info:
        print(
            paint(
                f"request   {info.bytes} bytes · model {info.model or '–'} · {info.messages} messages · {info.tools} tools · stream={info.stream}",
                "dim",
            )
        )
    print(paint(f"policy    {evaluation.policy_hash[:16]}", "dim"))
    print()
    if not evaluation.findings:
        print("no findings")
    for finding in evaluation.findings:
        print(
            f"  {paint(finding.action.upper().ljust(7), finding.action)} {paint(finding.rule, 'bold')}  [{finding.severity}]  {finding.scope}"
        )
        print(f"          at {finding.path}")
        extra = " · ".join(part for part in (finding.note, finding.remembered) if part)
        print(f"          match {finding.masked}" + (f"  ({extra})" if extra else ""))
    if evaluation.allowed:
        print(
            paint(
                f"\n  {len(evaluation.allowed)} allowlisted match(es)"
                + ("" if show_allowed else " (--show-allowed lists them)"),
                "dim",
            )
        )
        if show_allowed:
            for finding in evaluation.allowed:
                print(
                    paint(
                        f"          {finding.rule} at {finding.path}: {finding.masked} — {finding.allowlisted}",
                        "dim",
                    )
                )
    if evaluation.hunks:
        print(paint("\nredaction diff (matches are masked, never printed)", "bold"))
        for hunk in evaluation.hunks:
            print(paint(f"\n  @@ {hunk.path}  ({hunk.scope})", "dim"))
            for row in hunk.rows:
                if row.get("gap"):
                    print(paint("     ⋯", "dim"))
                elif row["c"]:
                    if row["l"] is not None:
                        print(paint(f"   - {row['l']}", "block"))
                    if row["r"] is not None:
                        print(paint(f"   + {row['r']}", "ok"))
                else:
                    print(paint(f"     {row['l']}", "dim"))
    print()
    if evaluation.reinspected:
        if evaluation.reinspect:
            print(
                paint(
                    f"re-inspection  ✗ {len(evaluation.reinspect)} redact/block finding(s) still match in the filtered request",
                    "bad",
                )
            )
        else:
            print(paint("re-inspection  ✓ the filtered request is clean", "ok"))
    label = {
        "release": "RELEASE" + (" (with redactions)" if evaluation.modified else ""),
        "approve": "HOLD FOR APPROVAL",
        "block": "BLOCK",
    }[evaluation.decision]
    print(
        f"decision       {paint(label, {'release': 'release', 'approve': 'approve', 'block': 'block'}[evaluation.decision])}"
    )
    for reason in evaluation.reasons:
        print(f"               {reason}")
    timings = " · ".join(f"{name} {ms:.1f} ms" for name, ms in evaluation.timings.items())
    print(paint(f"timing         {timings}", "dim"))


def cmd_policy_test(args: argparse.Namespace) -> int:
    try:
        runtime = load_policy(args.policy)
        body = sys.stdin.buffer.read() if args.request == "-" else Path(args.request).read_bytes()
    except (PolicyError, OSError) as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    evaluation = evaluate(runtime, body, Redactor.from_env(runtime.policy.hmac_key_env))
    if args.json:
        out: dict[str, Any] = {
            "decision": evaluation.decision,
            "action": evaluation.action,
            "reasons": evaluation.reasons,
            "modified": evaluation.modified,
            "findings": [f.public() for f in evaluation.findings],
            "allowlisted": [f.public() for f in evaluation.allowed],
            "reinspect_ok": evaluation.reinspected and not evaluation.reinspect,
            "sha256_original": evaluation.sha256_original,
            "sha256_filtered": evaluation.sha256_filtered,
            "policy_hash": evaluation.policy_hash,
            "timings_ms": evaluation.timings,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        _print_evaluation(
            evaluation,
            _Paint(sys.stdout.isatty() and not os.environ.get("NO_COLOR") or args.color),
            args.show_allowed,
        )
    if args.write_filtered and evaluation.filtered is not None:
        Path(args.write_filtered).write_bytes(evaluation.filtered)
    # exit status for scripts: 0 release, 3 approval needed, 4 block
    return {"release": 0, "approve": 3, "block": 4}[evaluation.decision]


def cmd_policy_check(args: argparse.Namespace) -> int:
    try:
        runtime = load_policy(args.policy)
    except PolicyError as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    policy = runtime.policy
    print(f"OK  {args.policy}  mode={policy.mode}  hash={runtime.hash[:16]}")
    for rule in runtime.rules:
        scopes = "all" if len(rule.scopes) >= 9 else ",".join(sorted(rule.scopes))
        print(f"  {rule.action:<7} {rule.id:<24} {rule.type:<9} scopes={scopes}")
    print(f"  {len(policy.allowlist)} allowlist entr{'y' if len(policy.allowlist) == 1 else 'ies'}")
    return 0


# ---- agentgate audit ---------------------------------------------------------------------------


def cmd_audit_verify(args: argparse.Namespace) -> int:
    try:
        report = verify(args.log, args.expect_head)
    except OSError as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    if report.ok:
        print(f"OK  {report.entries} entries, chain intact")
        print(f"head {report.head}")
        return 0
    print(f"FAILED at line {report.line}: {report.error}")
    print(f"{report.entries} entries verified before that; last good hash {report.head}")
    return 1


def cmd_audit_body(args: argparse.Namespace) -> int:
    try:
        key = body_key(args.key_env)
        path = Path(args.file)
        request_id, kind = path.name.split(".")[:2]
        sys.stdout.buffer.write(decrypt_body(key, request_id, kind, path.read_bytes()))
    except (AuditError, OSError, ValueError) as err:
        print(f"agentgate: {err}", file=sys.stderr)
        return 2
    except Exception:  # noqa: BLE001 - cryptography's InvalidTag carries no message
        print(
            "agentgate: the file does not decrypt with this key (wrong key, or the file was changed)",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_keygen(_args: argparse.Namespace) -> int:
    print("# keep these out of the repository (a .env file that is not committed, or a secret manager)")
    print(f"export AGENTGATE_HMAC_KEY={secrets.token_urlsafe(32)}")
    print(f"export AGENTGATE_BODY_KEY={base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}")
    return 0


def cmd_mock(args: argparse.Namespace) -> int:
    from .mock_upstream import serve_forever

    host, port = _split(args.listen, 8790)
    serve_forever(host, port, args.reply)
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="agentgate",
        description="Inspect-and-enforce gateway between an AI coding agent and the model API.",
    )
    top.add_argument("--version", action="version", version=f"agentgate {__version__}")
    sub = top.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the gateway")
    run.add_argument(
        "--policy", "-p", default="policies/default.yaml", help="policy file (default: %(default)s)"
    )
    run.add_argument(
        "--listen", default="127.0.0.1:8787", help="where the agent connects (default: %(default)s)"
    )
    run.add_argument(
        "--upstream", default="https://api.anthropic.com", help="the real API (default: %(default)s)"
    )
    run.add_argument("--ui", default="127.0.0.1:8788", help="operator UI address (default: %(default)s)")
    run.add_argument("--no-ui", action="store_true", help="do not start the operator UI")
    run.add_argument("--mode", choices=["monitor", "enforce", "dry_run"], help="override the policy's mode")
    run.add_argument(
        "--out", default="out", help="directory for the audit log and state (default: %(default)s)"
    )
    run.add_argument("--audit", help="audit log file (default: <out>/audit.jsonl)")
    run.add_argument("--allow-remote", action="store_true", help="allow binding to a non-loopback address")
    run.set_defaults(func=cmd_run)

    policy = sub.add_parser("policy", help="work on a policy file").add_subparsers(
        dest="policy_command", required=True
    )
    test = policy.add_parser(
        "test", help="show findings, decision and redaction diff for a request, without running the proxy"
    )
    test.add_argument("policy")
    test.add_argument("request", help="a Messages API request body (JSON file, or - for stdin)")
    test.add_argument("--json", action="store_true", help="machine-readable output")
    test.add_argument("--show-allowed", action="store_true", help="list allowlisted matches too")
    test.add_argument("--write-filtered", metavar="FILE", help="write the filtered request body to FILE")
    test.add_argument("--color", action="store_true", help="colour even when not a terminal")
    test.set_defaults(func=cmd_policy_test)
    check = policy.add_parser("check", help="validate a policy file and list its rules")
    check.add_argument("policy")
    check.set_defaults(func=cmd_policy_check)

    audit = sub.add_parser("audit", help="work with the audit log").add_subparsers(
        dest="audit_command", required=True
    )
    ver = audit.add_parser("verify", help="check the hash chain of an audit log")
    ver.add_argument("log")
    ver.add_argument(
        "--expect-head",
        metavar="HASH",
        help="also require the chain to end at this hash (detects a cut-off tail)",
    )
    ver.set_defaults(func=cmd_audit_verify)
    body = audit.add_parser("body", help="decrypt a stored body (store_bodies: true) to stdout")
    body.add_argument("file", help="out/bodies/<request id>.<original|filtered>.enc")
    body.add_argument("--key-env", default="AGENTGATE_BODY_KEY")
    body.set_defaults(func=cmd_audit_body)

    keygen = sub.add_parser("keygen", help="print fresh keys for AGENTGATE_HMAC_KEY and AGENTGATE_BODY_KEY")
    keygen.set_defaults(func=cmd_keygen)

    mock = sub.add_parser("mock-upstream", help="run the mock model API used by the demo and the tests")
    mock.add_argument("--listen", default="127.0.0.1:8790")
    mock.add_argument("--reply", default="Hello from the mock upstream.")
    mock.set_defaults(func=cmd_mock)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
