# agentgate — design

A local gateway between an AI coding agent and the model API. Every request the agent sends
is captured, held, inspected against a policy, filtered, inspected again, and only then
released. This document fixes the architecture before the code; the README is the user
manual.

## 1. Components

```
agent (Claude Code)                          agentgate process                         upstream
┌──────────────────┐   HTTP    ┌───────────────────────────────────────────────┐  HTTPS  ┌─────────────────┐
│ ANTHROPIC_BASE_  │──────────▶│ mitmproxy (library, reverse mode) + Gate addon │────────▶│ api.anthropic.com│
│ URL=127.0.0.1:   │◀──────────│   async request hook = the pipeline            │◀────────│ (or mock upstream)│
│ 8787             │   SSE     │                                                │   SSE   └─────────────────┘
└──────────────────┘           │  engine      walk → detect → decide → redact   │
                               │  policy      YAML → pydantic, hot reload       │
                               │  store       request records, approvals        │
                               │  audit       hash-chained JSONL                │
                               │  ui          FastAPI on 127.0.0.1:8788         │
                               └───────────────────────────────────────────────┘
```

One process, one asyncio loop: the mitmproxy master and the uvicorn server for the operator
UI run side by side, so an Approve click resolves the future a held request is awaiting.

| Module | Responsibility |
| :-- | :-- |
| `agentgate/messages.py` | Walks a Messages API request and yields *segments*: every string the request carries, with its JSON path, scope and whether it may be modified. Correlates `tool_use` → `tool_result` and the file paths a tool call names. |
| `agentgate/detectors/` | `regex`, `keywords`, `entropy`, `path`, `size`, `builtin` (email, IBAN, credit card, Slovak rodné číslo, phone), `plugin`. A detector maps a segment (or the whole request) to spans. |
| `agentgate/policy.py` | The policy schema (pydantic), loader, hot reload, policy hash. |
| `agentgate/engine.py` | `inspect()` → findings, `decide()`, `redact()`, `evaluate()` = the whole capture-to-decision pipeline as a pure function. The proxy, `policy test` and the tests all call the same function. |
| `agentgate/redact.py` | Deterministic placeholders (HMAC). |
| `agentgate/proxy.py` | The mitmproxy addon: hold, approval wait, release, synthetic responses, response tap. |
| `agentgate/synthetic.py`, `sse.py` | Well-formed Anthropic responses (SSE and JSON) made locally; parsing upstream SSE for response inspection. |
| `agentgate/store.py` | In-memory request records for the UI (masked data only), approval futures, approval memory. |
| `agentgate/audit.py` | Append-only hash-chained JSONL, `verify`, optional encrypted bodies. |
| `agentgate/ui/` | FastAPI app and one static HTML page. |
| `agentgate/mock_upstream.py` | A fake `/v1/messages` that records what it received. Tests and the demo assert against it. |

## 2. Request lifecycle

```
            ┌────────┐ inspect ┌───────────┐ strictest action
 capture ──▶│  HELD  │────────▶│ INSPECTED │───────────────┬─────────────────────────────┐
            └────────┘         └───────────┘               │ block                       │ log / redact / approve
                                                           ▼                             ▼
                                                      ┌─────────┐   filter (redact) ┌──────────┐
                                                      │ BLOCKED │◀──────────────────│ REDACTED │ (only if something changed)
                                                      └─────────┘  re-inspect fails └──────────┘
                                                           ▲                             │ re-inspect passes
                                                           │ deny / timeout              ▼
                                                           │                    ┌───────────────────┐
                                                           └────────────────────│ AWAITING_APPROVAL │ (only with `approve` findings)
                                                                                └───────────────────┘
                                                                                         │ approved
                                                           mode = dry_run                ▼
                                                      ┌─────────┐◀───────────────── release gate ─────────────▶ ┌──────────┐
                                                      │ DRY_RUN │                                               │ RELEASED │
                                                      └─────────┘                                               └──────────┘
```

Order of the stages, each timestamped in the record's timeline:

1. **capture** – the async `request` hook gets the complete request (mitmproxy has buffered
   and decoded the body: gzip, br, zstd, deflate). Nothing has been sent upstream; with
   `connection_strategy=lazy` no upstream connection even exists yet.
2. **hold** – a record with a ULID-like ID and state `HELD` is created.
3. **inspect** – `engine.inspect(original)` → findings. Runs in a worker thread so a large
   request does not stall other flows.
4. **filter** – the strictest action decides (`block` > `approve` > `redact` > `log`).
   `block` ends here. Otherwise every `redact` finding is replaced by its placeholder.
5. **re-inspect** – the *filtered* body is serialised, parsed again and scanned with the same
   detectors. Any surviving finding whose action is `redact` or `block` blocks the request.
6. **approval** – if there are `approve` findings the request waits (state
   `AWAITING_APPROVAL`) for the operator or the timeout. The operator sees the filtered
   request, i.e. exactly what would leave the machine.
7. **release** – the filtered body replaces the request content; mitmproxy fixes
   `Content-Length` and re-applies the original `Content-Encoding`. The audit entry is written
   before the request is released.

In `dry_run` stages 1–5 run as above, then the request ends in state `DRY_RUN` whatever the
decision was (including a would-be block, and without waiting for an approval); the audit entry
and the synthetic answer say what `enforce` would have done (`would: release | approve | block`).

An `approve` finding whose value a `redact` finding in the same string already replaces is
downgraded to `log`: the value does not leave the machine, so there is nothing to approve.

### Modes

| Mode | Inspect | Modify / block | Forward |
| :-- | :-- | :-- | :-- |
| `monitor` | yes | never (the audit log records what *would* have happened) | always, unmodified |
| `enforce` | yes | yes | only after the pipeline passes |
| `dry_run` | yes | computed, shown in UI and audit | never; the agent gets a synthetic answer |

### What the agent receives when nothing is forwarded

A blocked or dry-run request is answered locally with a well-formed Messages API response:
an SSE stream (`message_start` … `message_stop`) when the request had `stream: true`, a
JSON message otherwise, `{"input_tokens": n}` for `count_tokens`. The text says which rules
matched where (masked). `block_response: error` switches blocks to an HTTP 403 in Anthropic's
error format for setups that prefer a hard failure.

### Responses

Streamed through untouched. A tap copies the SSE chunks, rebuilds the content blocks and
runs the same detectors over them (`assistant_text`, `tool_use_input`). Findings are logged
and shown; the response is never modified in this PoC.

## 3. Segments, scopes and what may be modified

| Where | JSON path example | Scope | Modifiable |
| :-- | :-- | :-- | :-- |
| `system` string or text blocks | `system[1].text` | `system` | yes |
| tool definitions (name, description, schema strings) | `tools[4].description` | `tools` | yes |
| user text | `messages[0].content[0].text` | `user_text` | yes |
| assistant text | `messages[1].content[0].text` | `assistant_text` | yes |
| `tool_use.input`, every string leaf | `messages[1].content[1].input.command` | `tool_use_input` | yes (values only) |
| `tool_result` string or nested text blocks | `messages[2].content[0].content[0].text` | `tool_result` | yes |
| `thinking` | `messages[1].content[0].thinking` | `assistant_text` | **no** |
| `redacted_thinking` | — | — | not scanned (opaque ciphertext), never touched |
| `image`, `document` | `messages[0].content[1]` | `image`, `document` | **no** (metadata only: media type, size) |
| whole request | `$` | `request` | no (size rules) |

Rules that follow from the API:

- `thinking` blocks carry a signature over their text; `redacted_thinking` is ciphertext.
  Neither is ever modified. A `redact` finding inside a non-modifiable segment is
  **escalated to `block`** and the finding says why.
- Redaction only replaces substrings inside string values. Block types, order, `tool_use.id`,
  `tool_use_id`, `cache_control` and all non-string values are left as they are; unknown keys
  and unknown block types are passed through untouched (and their string leaves are scanned
  under the scope of the message role, so a new block type cannot smuggle text past the
  detectors).
- `signature` fields and base64 `data` of images/documents are not scanned.

## 4. Deterministic redaction

`placeholder = "[REDACTED:" + label + ":" + hex(HMAC-SHA256(key, label ‖ 0x00 ‖ value))[:8] + "]"`

- `label` is the rule's `label`, or its `id`.
- `key` comes from the environment variable named by `hmac_key_env`; if it is unset a random
  key is generated for the run (placeholders then change after a restart).
- The agent re-sends the whole conversation on every turn, and the gateway redacts it again
  on every turn. Because the same value always becomes the same placeholder, the bytes of the
  already-sent prefix do not change between turns, and the provider's prompt cache keeps
  hitting. A random placeholder per request would invalidate the cache on every turn.
- The HMAC is keyed so a placeholder cannot be brute-forced back to a low-entropy secret
  (a phone number, a rodné číslo) by someone who only sees the redacted conversation.
- Text matching `\[REDACTED:[\w.-]+:[0-9a-f]{8}\]` is never reported as a finding: the model
  will quote placeholders back, and they must not trip rules on later turns.
- Overlapping findings in one string are merged into one span and get the placeholder of the
  rule that comes first in the policy.

## 5. Policy

YAML, validated by pydantic (`extra="forbid"`, so a typo is an error, not a silently ignored
key). See `policies/default.yaml` and the README for the full reference.

- `mode`, `default_action`, `approval {timeout_seconds, on_timeout, remember}`,
  `hmac_key_env`, `block_response`, `non_message_paths`, `store_bodies`, `body_key_env`,
  `rules[]`, `allowlist[]`.
- A rule: `id`, `description`, `detector {type, …}`, `scopes` (default: all, except `path` → `tool_result` and `size` → `request`, `image`, `document`), `action`
  (default `default_action`), `severity`, `label`.
- Allowlist entries remove findings: `{rule, value}` (exact match text) and
  `{rule, path_glob}` (the finding sits in a tool call or tool result for a file matching the
  glob). `rule: all` applies to every rule.
- File names in a policy (keyword lists, plugin modules) are resolved next to the policy file
  first, then in the working directory.
- **Policy hash** = SHA-256 over the policy file and every file it references (keyword
  lists). It is written into every audit entry.
- **Hot reload**: the files are polled once a second. A new version is parsed, validated and
  its detectors are compiled *before* it replaces the active policy. Any error keeps the old
  policy active, is logged, written to the audit log and shown in the UI.
- **Approval memory**: with `remember: session` (default) an approved or denied finding is
  remembered by `HMAC(rule ‖ value)` for the lifetime of the process. Without it the same
  tool result would ask again on every later turn, because the agent re-sends it.

## 6. Fail-closed rules

| Situation | `enforce` / `dry_run` | `monitor` |
| :-- | :-- | :-- |
| Policy file invalid at start | gateway does not start | same |
| Policy file invalid on reload | old policy stays active, error logged | same |
| Body is not valid JSON on a Messages path | block | logged, forwarded |
| A detector raises | block: a finding for that rule with action `block` and the exception type in its note | logged, forwarded |
| `redact` matches in a non-modifiable segment | block | logged |
| Re-inspection still finds a `redact`/`block` match | block | — |
| Approval timeout | `on_timeout` (default `block`) | — |
| The client closed the connection while the request was held | block: an approval that arrives later does not send a request nobody waits for | — |
| Any other exception in the pipeline | block (HTTP 500-style synthetic answer is *not* used; the request is answered as blocked) | logged, forwarded |
| Audit log cannot be written | block | logged, forwarded |
| Paths other than `/v1/messages*` | `non_message_paths`: `pass` (default) or `block`; never forwarded in `dry_run` | forwarded |

`monitor` never interferes by definition; it exists to tune a policy before enforcing it.

## 7. Audit log

One JSON object per line:

```
seq, ts, kind (start | request | response | approval | policy), request_id, mode, method, path,
sha256_original, sha256_filtered, bytes_original, bytes_filtered, findings[] (rule, action,
scope, path, masked, severity), decision, state, reason, policy_hash, prev_hash, hash
```

`hash = SHA-256(canonical JSON of the entry without "hash")`, `prev_hash` is the previous
entry's `hash`, the first entry uses 64 zeros. `agentgate audit verify` recomputes the chain
and reports the first line where `seq`, `prev_hash` or `hash` does not fit: an edited entry, a
removed entry and a reordered entry are all detected. Truncating the *tail* is only
detectable against a head hash kept elsewhere: the gateway prints it, the UI shows it, and
`verify --expect-head <hash>` checks it.

No header values, no secrets and no bodies are written. With `audit.store_bodies: true` the
original and filtered bodies are stored next to the log, each encrypted with AES-256-GCM
under the key in `body_key_env`; enabling it without a key is a policy error.

## 8. Operator UI

FastAPI on `127.0.0.1` only. The page polls `/api/requests`. The server holds no bodies: at
inspection time the engine produces *display hunks* (the changed strings, before and after,
with every match masked to its first four characters), and only those are kept. State
changes go through `POST /api/requests/{id}/approve|deny`, which require a same-origin
`Origin`, a loopback `Host` and a custom header, so a web page open in the same browser
cannot approve a request.

## 9. Out of scope for the PoC

Response modification, re-hydrating placeholders in tool calls, OCR of images, transparent
(netns/TUN) capture of traffic that does not use `ANTHROPIC_BASE_URL`, other providers'
wire formats, multi-user operation.

## 10. Deviations from the brief

The brief's Python 3.11+ holds: mitmproxy 12 needs 3.12, so on 3.11 the dependency range
resolves to mitmproxy 11.0, and the test suite passes on both.

- **Rule set of the example policy.** `policies/default.yaml` follows the example in the brief
  and adds a `canary` rule (the demo's planted tokens), IBAN and credit-card rules, and an
  e-mail rule on `log`. The keyword rule is called `customer-names` because the list holds
  names; e-mail addresses are covered by the builtin.
- **`path` rules act on tool results by default**, not on the tool call that names the file:
  redacting or blocking the path string itself protects nothing. Add `tool_use_input` to the
  rule's scopes to flag the call as well.
- **Two states beyond the brief's list**: `AWAITING_APPROVAL` (visible while a request waits
  for the operator) and `PASSED` (monitor mode, and calls that are not Messages API requests).
