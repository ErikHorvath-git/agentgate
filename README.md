# agentgate

[![CI](https://github.com/ErikHorvath-git/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/ErikHorvath-git/agentgate/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**An inspect-and-enforce gateway between an AI coding agent and the model API.**
A coding agent reads your files and sends what it read to a model provider. agentgate sits on
that connection: it holds every outgoing request, runs your policy over it (secrets, personal
data, files that must not leave, size), and then logs it, redacts it, blocks it, or waits for
you to approve it. Only after that is the request sent. Everything it decides goes into a
hash-chained audit log, and a small local UI shows what was found and exactly what was changed.
It is a proof of concept for Claude Code and the Anthropic Messages API, small enough to read
in an evening.

![The operator UI: original request on the left, what is sent upstream on the right](docs/img/ui-diff.png)

<sub>A request the agent made after reading a settings file and a customer list. Left: the original, with
every match masked. Right: what the model provider receives.</sub>

## Contents

- [How it works](#how-it-works)
- [Quickstart](#quickstart)
- [The demo](#the-demo)
- [Operator UI](#operator-ui)
- [Writing policies](#writing-policies)
- [Modes](#modes)
- [Audit log](#audit-log)
- [Does it work with real Claude Code?](#does-it-work-with-real-claude-code)
- [Threat model and limitations](#threat-model-and-limitations)
- [Development](#development)

## How it works

```mermaid
flowchart LR
    A["Coding agent<br/>(Claude Code)"] -->|"ANTHROPIC_BASE_URL"| C

    subgraph G["agentgate · 127.0.0.1"]
        direction LR
        C["1 Capture"] --> H["2 Hold<br/>state HELD"]
        H --> I["3 Inspect<br/>detectors → findings"]
        I --> F["4 Filter<br/>log · redact · block · approve"]
        F --> R["5 Re-inspect<br/>the filtered request"]
        R --> D{"decision"}
        D -->|"needs a person"| O["Operator<br/>Approve / Deny"]
        O -->|"approved"| REL["6 Release"]
        D -->|"clean"| REL
        D -->|"block · denied · timeout · any error"| S["Synthetic answer<br/>nothing is sent"]
    end

    REL --> U["Model API"]
    U -.->|"response: inspected and logged, not modified"| A
    S -.-> A
    F -.-> L[("Audit log<br/>hash-chained JSONL")]
    D -.-> L
```

1. **Capture.** The agent talks to `http://127.0.0.1:8787` instead of the API. mitmproxy runs
   as a library in reverse-proxy mode; agentgate is one addon.
2. **Hold.** The request gets an ID and the state `HELD`. The addon's `request` hook is a
   coroutine, so the request really waits there. Nothing is sent upstream before the hook returns.
3. **Inspect.** The body is parsed as a Messages API request and walked into *segments*: every
   string, with its JSON path and its scope (`system`, `tool_result`, …). Detectors run over the
   segments the rule's scopes select and produce *findings*.
4. **Filter.** Each finding carries its rule's action. The strictest one decides
   (`block > approve > redact > log`); redactions are applied even when the request is released.
5. **Re-inspect.** The filtered request is parsed and inspected again. If a `redact` or `block`
   rule still matches, the request is blocked. So is anything that goes wrong on the way: a
   detector that raises, a body that does not parse, an audit log that cannot be written.
6. **Release.** The audit entry is written first, then the request goes out.

A blocked or dry-run request is answered locally with a well-formed Messages API response
(streamed if the agent asked for a stream) that says what happened, so the agent shows the
explanation instead of crashing.

The design, with the state machine and the full list of fail-closed rules, is in
[DESIGN.md](DESIGN.md).

## Quickstart

Python 3.11 or newer. (mitmproxy 12 needs Python 3.12; on 3.11 pip picks mitmproxy 11.0, the last release for it. Both are tested.)

```bash
git clone https://github.com/ErikHorvath-git/agentgate && cd agentgate
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/agentgate run --policy policies/default.yaml
```

Then, in another terminal, in the project you work on:

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
```

Open the operator UI at <http://127.0.0.1:8788>. That is all: Claude Code keeps using its own
login, agentgate only sees the traffic pass.

Start with `--mode monitor` if you want to watch for a day before anything is redacted or
blocked, or `--mode dry_run` to see decisions without sending a single request to the provider.

```text
agentgate run [--policy FILE] [--mode monitor|enforce|dry_run] [--listen 127.0.0.1:8787]
              [--upstream https://api.anthropic.com] [--ui 127.0.0.1:8788] [--no-ui] [--out out]
agentgate policy test <policy.yaml> <request.json>    findings, decision and redaction diff, no proxy
agentgate policy check <policy.yaml>                  validate and list the rules
agentgate audit verify <audit.jsonl> [--expect-head HASH]
agentgate audit body <file.enc>                       decrypt a stored body (store_bodies: true)
agentgate keygen                                      fresh AGENTGATE_HMAC_KEY / AGENTGATE_BODY_KEY
agentgate mock-upstream                               the fake model API the demo and the tests use
```

## The demo

`demo/` holds a tiny repository full of **planted, fake** secrets (canary tokens, the access key
from the AWS documentation, a PEM block that is not a key, invented customers) and one recorded
agent request per policy action. The demo runs them through the gateway against a mock model API
on your machine and prints what that API received.

```bash
demo/run_demo.sh           # stops at the approval step until you press Approve in the UI
demo/run_demo.sh --auto    # approves by itself
demo/run_demo.sh --keep    # leaves the gateway and the UI running afterwards
```

![Output of the demo: one step per action, then audit verification](docs/img/demo-terminal.png)

## Operator UI

One HTML page, no build step, served on `127.0.0.1` only. It lists requests as they move through
`HELD → INSPECTED → (REDACTED) → (AWAITING_APPROVAL) → RELEASED / BLOCKED / DRY_RUN`, and for each
one shows the findings (rule, scope, JSON path, masked match), the side-by-side diff, the result
of the re-inspection, what came back, and a timeline with durations.

**Approval.** A request that matches an `approve` rule waits. The agent's HTTP call stays open;
nothing has been sent. Approve releases it, Deny (or the timeout) answers it locally. Keep
`approval.timeout_seconds` below the agent's own request timeout: if the agent gives up first,
the request is dropped, not sent late.

![A request waiting for the operator, with Approve and Deny buttons](docs/img/ui-approval.png)

**Blocked.** The agent read `.env` and a key file. Two `block` findings, no filtered request
exists, nothing was sent.

![A blocked request with its findings](docs/img/ui-blocked.png)

<details>
<summary>The diff view in the light theme (the page follows your system setting)</summary>

![The diff view, light theme](docs/img/ui-diff-light.png)

</details>

The page never receives a secret. The server sends masks (`AKIA… (20 chars)`: at most the first
four characters and the length), and the "original" side of the diff is built from those masks.
Values matched by `log` and `approve` rules are masked on the page too, in grey, although they
are sent as they are. Approve and Deny only work from the page itself: the server checks the
`Host` header (DNS rebinding), the `Origin`, and a custom header a foreign site cannot send, and
the page runs under a Content-Security-Policy that allows nothing but its own script.

## Writing policies

A policy is one YAML file. It is validated when it is loaded (unknown keys are errors), and it is
**hot-reloaded**: edit it while the gateway runs. If the new version is invalid, the old one stays
in force and the UI shows the error. A typo never switches enforcement off.

```yaml
mode: enforce            # monitor | enforce | dry_run
default_action: log      # for rules that name no action

approval:
  timeout_seconds: 120
  on_timeout: block      # block | release
  remember: session      # a decided value is not asked about again in this run | never

rules:
  - id: aws-access-key
    detector: { type: regex, pattern: '\b(?:AKIA|ASIA)[0-9A-Z]{16}\b' }
    scopes: [tool_result, user_text, tool_use_input]
    action: redact
    severity: high

  - id: env-files
    detector: { type: path, globs: ['**/.env', '**/.env.*', '**/secrets/**'] }
    action: block

allowlist:
  - { rule: aws-access-key, value: 'AKIAIOSFODNN7EXAMPLE' }
  - { rule: all, path_glob: 'docs/**' }
```

The complete, commented example is [`policies/default.yaml`](policies/default.yaml).

### Rules

| Key | Meaning |
| --- | --- |
| `id` | Name of the rule. It appears in findings, placeholders and the audit log. |
| `detector` | What to look for (below). |
| `scopes` | Where to look (below). Default: everywhere the detector type makes sense. |
| `action` | `log`, `redact`, `block` or `approve`. Default: `default_action`. |
| `severity` | `low`, `medium`, `high`, `critical`. Informational. |
| `label` | The name used inside the placeholder instead of the rule id. |
| `enabled` | `false` switches the rule off without deleting it. |

### Detector types

| Type | Options | Finds |
| --- | --- | --- |
| `regex` | `pattern`, `ignore_case`, `multiline`, `group` | Every match of a Python regular expression. `group` narrows the finding to one capture group, e.g. only the value in `password = (\S+)`. |
| `keywords` | `words` or `file`, `case_insensitive`, `whole_word` | Literal words or phrases. A `file` has one per line, `#` starts a comment. The file is watched and reloaded like the policy. |
| `entropy` | `min_length` (24), `min_entropy` (4.2), `charset` (`base64`, `hex`, `alnum`), `require_mixed` | Long random-looking tokens by Shannon entropy. Path-like strings are skipped. |
| `path` | `globs` | Content that came from a file whose path matches: the whole tool result of the call that named it (`Read`, or a path in a shell command). `**` crosses directories; a glob matches the end of a path, so `**/.env` and `docs/**` work for absolute paths. |
| `size` | `max_request_kb`, `max_attachment_kb` | Requests, images or documents above a size. |
| `builtin` | `name` | Validated patterns: `email`, `iban` (mod-97 and country length), `credit_card` (Luhn), `sk_rodne_cislo` (Slovak birth number: date and mod-11), `phone`. |
| `plugin` | `module`, `function` (`detect`) | Your own function `detect(text, context) -> spans`, imported from the policy's directory. See [`policies/my_detector.py`](policies/my_detector.py). A plugin runs inside the gateway: treat the policy directory as code. |

File names in a policy are looked up next to the policy file first.

### Scopes

| Scope | Part of the request |
| --- | --- |
| `system` | The system prompt (string or blocks). |
| `tools` | Tool definitions: names, descriptions, schemas. |
| `user_text` | Text the user typed (and what the agent adds to user turns). |
| `assistant_text` | Earlier assistant text, and `thinking` blocks. |
| `tool_use_input` | Arguments of tool calls the model made: commands, file paths, file content it wrote. |
| `tool_result` | What tools returned: file contents, command output. Most leaks are here. |
| `image`, `document` | Attachments. Only their metadata (type, size) is inspected. |
| `request` | The request as a whole (for `size`). |

`all` selects every scope. `path` rules default to `tool_result`, `size` rules to `request`,
`image` and `document`.

### Actions and precedence

| Action | Effect |
| --- | --- |
| `log` | Recorded, sent unchanged. |
| `redact` | The match is replaced with a placeholder such as `[REDACTED:aws-access-key:3f9a1c2e]`. |
| `approve` | The request waits for the operator. No answer within `timeout_seconds` means `on_timeout`. |
| `block` | Nothing is sent. The agent gets an explanation with masked findings. |

When several rules match one request, the strictest action decides:
**`block` > `approve` > `redact` > `log`**. Redactions are still applied when the request is
released, including after an approval. A value that a `redact` rule already removes does not ask
for approval as well.

**Placeholders are deterministic.** The suffix is an HMAC of the value, so the same secret becomes
the same placeholder on every turn. That matters for cost: an agent re-sends the whole
conversation each turn, and the provider's prompt cache only hits when that prefix is
byte-identical. It also lets the model tell two redacted values apart without learning either.
Set `AGENTGATE_HMAC_KEY` (`agentgate keygen`) to keep placeholders stable across restarts; without
it a random key is used for the run.

**Thinking blocks are never modified.** They are signed by the API, and a changed block would be
rejected. If a `redact` rule matches inside one, the action is escalated to `block` and the
finding says why.

### Allowlists

```yaml
allowlist:
  - { rule: aws-access-key, value: 'AKIAIOSFODNN7EXAMPLE', note: 'AWS documentation' }  # one exact value, one rule
  - { rule: all, path_glob: 'docs/**' }                                               # anything read from docs/
```

Allowlisted matches are not acted on, but they are still counted and shown, so an allowlist
entry that swallows more than you meant is visible.

### Tuning a policy with `policy test`

`agentgate policy test` runs the same engine as the gateway on a request body from a file and
prints findings, the decision and the redaction diff. No proxy, no network, and no secret values
on the terminal. Its exit status is `0` release, `3` approval needed, `4` block, so it works in a
script or a CI job.

```bash
agentgate policy test policies/default.yaml demo/requests/redact.json
agentgate policy test my-policy.yaml captured-request.json --show-allowed --json
```

![Output of agentgate policy test on the redact request](docs/img/policy-test.png)

To get real request bodies to tune against, run with `store_bodies: true` for a while (see
[Audit log](#audit-log)), decrypt one with `agentgate audit body`, and delete it when you are done.

## Modes

| Mode | Inspect | Modify | Send upstream | Use it to |
| --- | --- | --- | --- | --- |
| `monitor` | yes | no | the original | See what a policy would do before you enforce it. The decision is recorded as `would`. |
| `enforce` | yes | yes | the filtered request, or nothing | Normal operation. |
| `dry_run` | yes | yes | **never** | Try the tool or a new policy with no data leaving the machine. The agent gets a synthetic answer that says what would have happened. |

Calls that are not Messages API requests (Claude Code sends `HEAD /api/hello`, for example) carry
no content to inspect. They pass by default; `non_message_paths: block` refuses them.

## Audit log

`out/audit.jsonl`: one JSON object per line, append-only, each entry carrying the hash of the one
before it.

```json
{"seq":10,"ts":1796498777.716746,"kind":"request","request_id":"01M93TQSK8RA8GN6K1","mode":"enforce",
 "state":"RELEASED","decision":"release","policy_hash":"f11b1f2c…","auth":"oauth",
 "sha256_original":"a6fbe593…","sha256_filtered":"d5aabeb4…","bytes_original":63479,"bytes_filtered":63555,
 "findings":[{"rule":"aws-access-key","action":"redact","scope":"tool_result",
              "path":"messages[3].content[0].content","masked":"AKIA… (20 chars)"}, …],
 "prev_hash":"…","hash":"2e7a75c2…"}
```

<sub>An entry from the real Claude Code run, shortened (`…`) and wrapped for reading.</sub>

An entry has the timestamp, the request ID, SHA-256 of the original and of the filtered body, the
masked findings, the decision and the hash of the policy that made it. There are also entries for
approvals, responses, policy reloads and gateway starts.

```console
$ agentgate audit verify out/audit.jsonl
OK  35 entries, chain intact
head b7a3d746fbe5b9b0e5183758c0f4438eb0d36024e85c345be816dcb2a968afb1
```

`verify` recomputes the chain and reports the first line that was modified, removed, inserted or
reordered. Cutting entries off the end leaves a valid shorter chain, so note the head somewhere
else (the gateway prints it when it stops) and pass it as `--expect-head`.

What is **not** in the log: request bodies, matched values, and credentials. The `Authorization`
and `x-api-key` headers are forwarded and never read beyond telling which kind was sent
(`auth: api_key | oauth | none`).

Bodies are stored only with `store_bodies: true`, and then encrypted (AES-256-GCM, key from
`AGENTGATE_BODY_KEY`, each file bound to its request ID) under `out/bodies/`.

## Does it work with real Claude Code?

Yes. Claude Code 2.1.337 was run headless through the gateway against the real API, on a copy of
`demo/sample-repo`, once per action. The full record is in [docs/EVIDENCE.md](docs/EVIDENCE.md).

| Scenario | What happened |
| --- | --- |
| log / allowlist | Released unchanged. |
| redact | The model answered with the placeholders: asked to quote the key, it replied `[REDACTED:aws-access-key:a2edd41f]`. It never saw the value. |
| block | Claude Code printed agentgate's explanation as the answer and exited normally. |
| approve | The call waited until it was approved in the UI, then completed. |
| dry run | Claude Code showed the synthetic answer. No request reached the API. |
| prompt caching | Still hits after redaction: on each turn the cache-read token count grew by exactly the previous turn's cache write. |

![The operator UI during the real Claude Code run](docs/img/e2e-claude-code.png)

**Subscription login (OAuth): works.** The run above used a claude.ai subscription login. Claude
Code honours `ANTHROPIC_BASE_URL` and sends its bearer token through the gateway like any header.

**API key: expected to work, not verified against the real API.** No API key was available for
the test. The code path is the same (headers are passed through untouched) and the integration
tests check that an `x-api-key` header reaches the upstream and is stored nowhere, but that is a
mock upstream, not Anthropic's.

## Threat model and limitations

agentgate is for the honest-but-careless case: an agent that reads more than it should and sends
it along, on a developer's own machine. It gives you a place to see that traffic, a policy that
stops the obvious leaks, and a record. It is not a security boundary against an adversary.

- **It only sees what goes through `ANTHROPIC_BASE_URL`.** Anything else leaves untouched: other
  providers (Bedrock, Vertex), MCP servers that call out themselves, web fetches the agent's tools
  make, telemetry. An agent with a shell can `curl` a file anywhere. A transparent mode (network
  namespace or firewall rule that forces all egress through the gateway) is future work.
- **It is cooperative.** It works because the client lets its base URL be changed and speaks plain
  HTTP to a local port. A future client that pins the provider's TLS certificate or ignores the
  variable would bypass it or stop working.
- **Regex and entropy miss things and flag things.** A secret that is base64-encoded, split
  across two lines, or just not in your rules passes. A hash or a UUID trips the entropy rule.
  Expect to tune; `policy test` and `monitor` mode are there for it. The `phone` and `email`
  builtins are loose on purpose and belong on `log`.
- **Only string values are inspected.** Images and documents are judged by type and size; there
  is no OCR and no PDF parsing. Keys of JSON objects in tool input are not scanned.
- **Thinking blocks can only be blocked**, not redacted, because they are signed.
- **A blocked secret stays in the conversation.** The agent re-sends its history every turn, so
  after a block every later turn is blocked too, until you rewind or clear the conversation. That
  is the correct outcome, and it is annoying.
- **Redaction changes what the model sees.** It may reason about a placeholder as if it were the
  value, or write the placeholder into a file.
- **Responses are inspected and logged, not filtered.** They are streamed to the agent as they
  arrive. agentgate does nothing against prompt injection or a model that asks the agent to do
  something harmful.
- **The audit log is tamper-evident, not tamper-proof.** The chain shows edits; someone who can
  rewrite the whole file can also recompute it. Anchor the head elsewhere if that matters.
- **Local trust.** The gateway and the UI listen on loopback without authentication. Any process
  or user on the same machine can use the gateway, and with some effort press Approve. Do not run
  it on a shared host.
- **Whole requests are buffered** and parsed in memory. Inspecting a 60 kB Claude Code request
  with the example policy takes a few milliseconds; very large uploads will take proportionally
  longer.
- **Anthropic Messages API only**, tested with one Claude Code version. The request format is
  walked defensively (unknown block types are still scanned), but a format change can reduce what
  is seen.
- **Not a DLP product.** No central management, no user identities, no classification engine, no
  support. A proof of concept to learn from and build on.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest             # 181 tests, about 25 s
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy               # strict
```

```text
agentgate/
  messages.py      walks a Messages API request into segments (path, scope, mutability)
  detectors/       regex, keywords, entropy, path, size, builtin validators, plugin
  policy.py        YAML schema (pydantic), compilation, hot reload
  redact.py        HMAC placeholders, masking
  engine.py        inspect → filter → re-inspect → decision; no I/O, no proxy
  proxy.py         the mitmproxy addon and the runner
  store.py         request records, pending approvals, approval memory
  audit.py         hash-chained JSONL, verification, encrypted bodies
  synthetic.py     the answers the agent gets when nothing is forwarded
  ui/              FastAPI app and the single HTML page
  mock_upstream.py a fake /v1/messages with SSE that records what it receives
  cli.py           run, policy test, policy check, audit verify, keygen
policies/          the example policy, a keyword list, a plugin detector
demo/              sample repository with fake secrets, recorded requests, run_demo.sh
tests/             unit tests per module, end-to-end tests against the mock upstream
```

The gateway tests start mitmproxy in front of the mock upstream on free ports and assert on what
the upstream **received**. That is the property that matters: not what the engine decided, but
what would have reached the provider.

```python
def test_blocked_request_never_reaches_the_upstream(start):
    gate = start()
    response = gate.post(block_request())
    assert "agentgate blocked this request" in answer_text(response)
    assert gate.mock.received == []
```

Covered: every detector and its checksum validator, the policy loader and hot reload, deterministic
redaction, the thinking-block escalation, and the fail-closed paths (detector exception, invalid
policy edit, approval timeout, re-inspection still matching, audit log not writable, a client that
gave up while held). CI runs ruff, mypy and pytest on Python 3.11, 3.12 and 3.13, and gitleaks over the
full history.

All secrets in this repository are fake, marked as such, and shaped so that they cannot be real:
the planted key ID contains the digits 0 and 1, which AWS key IDs never do, and the body of the
PEM block is base64 for `FAKE-CANARY`. `out/`, audit logs, keys and `.env`
files are ignored by git; never commit captured traffic.

## License

MIT. See [LICENSE](LICENSE).
