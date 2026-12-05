#!/usr/bin/env python3
"""The agentgate demo: every policy action, against a mock model API on this machine.

    demo/run_demo.sh            # asks you to click Approve in the operator UI
    demo/run_demo.sh --auto     # approves by itself, for a quick look or CI
    demo/run_demo.sh --keep     # leaves the gateway and its UI running at the end

Nothing leaves the machine: the "model API" is `agentgate mock-upstream`, and after every
step the script prints what that upstream received. All secrets are planted fakes.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "out" / "demo"
GATE, UI, MOCK = "http://127.0.0.1:8787", "http://127.0.0.1:8788", "http://127.0.0.1:8790"
CANARIES = (
    "AGENTGATE_CANARY",
    "AKIAAGENTGATEFAKE001",
    "Northwind",
    "SK3112000000198742637541",
    "736028/5163",
    "BEGIN FAKE PRIVATE KEY",
)

COLOR = (sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and not os.environ.get("NO_COLOR")


def paint(text: str, code: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else text


def call(
    url: str, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 180
) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, data=data, headers=headers or {}, method="POST" if data is not None else "GET"
    )  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def get_json(url: str) -> Any:
    return json.loads(call(url)[1])


def wait_until(check: Any, what: str, timeout: float = 20) -> Any:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            value = check()
            if value:
                return value
        except (OSError, ValueError):
            pass
        time.sleep(0.1)
    raise SystemExit(f"demo: timed out waiting for {what}")


def answer_text(raw: bytes) -> str:
    """The assistant text from a streamed (SSE) or plain Messages API answer."""
    text = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("data: "):
            event = json.loads(line[6:])
            if event.get("type") == "content_block_delta":
                text.append(event["delta"].get("text", ""))
    return "".join(text)


class Demo:
    def __init__(self, auto: bool) -> None:
        self.auto = auto
        self.seen = 0
        self.processes: list[subprocess.Popen[bytes]] = []

    def spawn(self, *args: str, log: str) -> None:
        env = {**os.environ, "AGENTGATE_HMAC_KEY": "demo-key-not-a-secret", "PYTHONUNBUFFERED": "1"}
        handle = (OUT / log).open("wb")
        self.processes.append(
            subprocess.Popen(
                [sys.executable, "-m", "agentgate", *args],
                cwd=ROOT,
                env=env,
                stdout=handle,
                stderr=subprocess.STDOUT,
            )
        )  # noqa: S603

    def stop(self) -> None:
        for process in reversed(self.processes):
            process.terminate()
        for process in self.processes:
            process.wait(10)

    # ---- one step
    def received(self) -> list[dict[str, Any]]:
        everything: list[dict[str, Any]] = get_json(MOCK + "/__received")
        new, self.seen = everything[self.seen :], len(everything)
        return new

    def send(self, name: str) -> bytes:
        body = (ROOT / "demo" / "requests" / f"{name}.json").read_bytes()
        return call(
            GATE + "/v1/messages", body, {"content-type": "application/json", "x-api-key": "demo-not-a-key"}
        )[1]

    def report(self, answer: bytes, brief: bool = False) -> None:
        record = get_json(UI + "/api/requests")["requests"][0]
        detail = get_json(f"{UI}/api/requests/{record['id']}")
        chain = " → ".join(record["states"])
        print(f"  request   {record['id']}   {paint(chain, '1')}")
        if brief:
            counts = ", ".join(f"{count} {action}" for action, count in record["counts"].items())
            print(f"  finding   {counts} (the same findings as above)")
        for finding in [] if brief else detail["findings"]:
            if finding["action"] != "log" or len(detail["findings"]) <= 4:
                note = f"  ({finding['note']})" if finding.get("note") else ""
                print(
                    f"  finding   {finding['action']:<7} {finding['rule']:<20} {finding['scope']:<12} {finding['masked']}{note}"
                )
        logged = sum(1 for f in detail["findings"] if f["action"] == "log")
        if logged and len(detail["findings"]) > 4 and not brief:
            print(f"  finding   … and {logged} log-only finding(s)")
        arrived = self.received()
        if not arrived:
            print("  upstream  " + paint("received nothing", "32"))
        for item in arrived:
            leaked = [canary for canary in CANARIES if canary in item["raw"]]
            verdict = (
                paint("planted secrets in it: " + ", ".join(leaked), "33")
                if leaked
                else paint("none of the planted secrets in it", "32")
            )
            print(
                f"  upstream  received {len(item['raw'])} bytes, {item['raw'].count('[REDACTED:')} placeholder(s), {verdict}"
            )
        text = answer_text(answer)
        first = text.splitlines()[0] if text else "(no text)"
        print(f"  agent     got: {paint(first[:132], '2')}")

    def step(self, title: str, name: str, brief: bool = False) -> None:
        print(paint(f"\n▶ {title}", "1;36"))
        self.report(self.send(name), brief)

    def approval(self) -> None:
        print(
            paint("\n▶ approve — a random-looking token in tool output: held until a person decides", "1;36")
        )
        box: dict[str, bytes] = {}
        thread = threading.Thread(target=lambda: box.update(answer=self.send("approve")), daemon=True)
        thread.start()
        waiting = wait_until(
            lambda: [r for r in get_json(UI + "/api/requests")["requests"] if r["waiting"]],
            "the request to be held",
        )[0]
        print(
            f"  request   {waiting['id']}   {paint('HELD → INSPECTED → AWAITING_APPROVAL', '1')}   (the agent is waiting, nothing was sent)"
        )
        if self.auto:
            time.sleep(1.5)
            call(f"{UI}/api/requests/{waiting['id']}/approve", b"", {"x-agentgate-ui": "1"})
            print("  operator  approved (--auto)")
        else:
            print(
                paint(
                    f"  operator  open {UI}/#{waiting['id']} and press Approve or Deny (120 s, then it is blocked)",
                    "33",
                )
            )
        thread.join(150)
        self.report(box.get("answer", b""))

    def switch_mode(self, mode: str) -> None:
        """Edits the running policy: the gateway picks the change up without a restart."""
        policy = OUT / "policy.yaml"
        before = get_json(UI + "/api/status")["policy_hash"]
        text = policy.read_text(encoding="utf-8")
        policy.write_text(text.replace("mode: enforce", f"mode: {mode}", 1), encoding="utf-8")
        wait_until(lambda: get_json(UI + "/api/status")["policy_hash"] != before, "the policy reload")
        print(paint(f"\n  policy edited: mode → {mode} (hot reload, no restart)", "2"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--auto", action="store_true", help="approve the held request automatically")
    parser.add_argument(
        "--keep", action="store_true", help="keep the gateway and the UI running until Ctrl+C"
    )
    args = parser.parse_args()

    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    for name in ("default.yaml", "customers.txt", "my_detector.py"):
        shutil.copy(ROOT / "policies" / name, OUT / ("policy.yaml" if name == "default.yaml" else name))

    demo = Demo(args.auto or not sys.stdin.isatty())
    try:
        demo.spawn("mock-upstream", "--listen", "127.0.0.1:8790", log="mock.log")
        demo.spawn(
            "run",
            "--policy",
            str(OUT / "policy.yaml"),
            "--upstream",
            MOCK,
            "--out",
            str(OUT),
            log="gateway.log",
        )
        wait_until(lambda: call(MOCK + "/__received")[0] == 200, "the mock upstream")
        wait_until(lambda: get_json(UI + "/api/status")["mode"], "the gateway")
        print(f"gateway {GATE} → mock model API {MOCK}\noperator UI {paint(UI, '1')}")

        demo.step("log — an e-mail address and an internal host name: recorded, sent unchanged", "log")
        demo.step(
            "allowlist — the access key from the AWS documentation, read from docs/: nothing to do",
            "allowlisted",
        )
        demo.step("redact — a key ID, a canary token, customer names, IBANs, a birth number", "redact")
        demo.step("block — the agent read .env and a private key file", "block")
        demo.approval()
        demo.switch_mode("dry_run")
        demo.step(
            "dry_run — the same redact request: inspected, filtered, re-inspected, not sent",
            "redact",
            brief=True,
        )
        demo.step("dry_run — the same block request", "block", brief=True)

        status = get_json(UI + "/api/status")
        if args.keep:
            print(paint(f"\nThe gateway keeps running. UI: {UI}   (Ctrl+C stops it)", "1"))
            try:
                while True:
                    time.sleep(3600)
            except KeyboardInterrupt:
                print()
    finally:
        demo.stop()

    print(paint("\n▶ audit log", "1;36"))
    audit = OUT / "audit.jsonl"
    entries = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    for entry in entries:
        if entry["kind"] == "request":
            would = f" (would: {entry['would']})" if entry.get("would") else ""
            print(
                f"  #{entry['seq']:<3} {entry['request_id']}  {entry['state']:<9}{would}  findings={len(entry.get('findings', []))}  hash={entry['hash'][:12]}…"
            )
    command = [
        sys.executable,
        "-m",
        "agentgate",
        "audit",
        "verify",
        str(audit),
        "--expect-head",
        status["audit_head"],
    ]
    print(f"  $ agentgate audit verify {audit.relative_to(ROOT)} --expect-head {status['audit_head'][:12]}…")
    verified = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)  # noqa: S603
    print("".join(f"  {line}\n" for line in verified.stdout.splitlines()), end="")
    leaked = [canary for canary in CANARIES if canary in audit.read_text(encoding="utf-8")]
    print(
        "  planted secrets in the audit log: "
        + (paint(", ".join(leaked), "31") if leaked else paint("none", "32"))
    )
    print(f"\nEverything is in {OUT.relative_to(ROOT)}/ (audit.jsonl, gateway.log).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
