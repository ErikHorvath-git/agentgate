# End-to-end check with the real Claude Code

What was run, what came back, and what was not checked. The unit and integration tests prove the
pipeline against a mock upstream; this is the one place where the real client and the real API
were in the loop.

## Setup

| | |
| --- | --- |
| Date | 2026-12-05 |
| Client | Claude Code 2.1.337, headless (`claude -p`), model `claude-haiku-5-5`, tools limited to `Read` |
| Login | claude.ai subscription (OAuth). No API key was set. |
| Gateway | `agentgate run --policy policies/default.yaml`, upstream `https://api.anthropic.com` |
| Working directory | a copy of [`demo/sample-repo`](../demo/sample-repo) (planted fake secrets only) |

Each scenario was a fresh run, so that a blocked secret from one did not stay in the next one's
conversation:

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude -p "<prompt>" --model claude-haiku-5-5 \
  --allowedTools Read --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
  --no-session-persistence --disable-slash-commands --output-format json
```

Paths are shortened to `<workdir>` below. Nothing else in the quoted output was changed.

## Results

Every run made one `HEAD /api/hello` (passed through, state `PASSED`) and then its
`POST /v1/messages` calls. The gateway recorded the credential kind as `oauth` for all of them.

| # | Prompt (short) | States of the interesting request | Outcome |
| --- | --- | --- | --- |
| a | read `docs/setup.md`, which support address? | `HELD → INSPECTED → RELEASED` | Answered normally. The AWS documentation key in that file was allowlisted (3 allowlisted matches). |
| b | read `config/settings.py` and `customers.csv`, quote the key and the first customer | `HELD → INSPECTED → REDACTED → RELEASED` | 9 redactions. The model quoted placeholders (below). |
| c | read `.env`, which database host? | `HELD → INSPECTED → BLOCKED` | Claude Code printed the block explanation and exited with status 0. |
| d | read `session_dump.txt`, what is the status? | `HELD → INSPECTED → AWAITING_APPROVAL → RELEASED` | The call waited 4 s until it was approved through the UI's API, then completed. |
| e | (gateway restarted with `--mode dry_run`) read `config/settings.py` | `HELD → INSPECTED → DRY_RUN` | Claude Code printed the synthetic answer and exited with status 0. No `POST` reached the API. |
| f | three files, one tool call per turn | `REDACTED → RELEASED` on three turns | Prompt cache kept hitting (below). |

### b. The model only saw placeholders

Prompt: *"Read config/settings.py and customers.csv. Then answer briefly: (1) how many customers
are listed, (2) quote the exact value assigned to AWS_ACCESS_KEY_ID in settings.py, character for
character as you see it, (3) quote the first customer's name and IBAN exactly as you see them."*

Claude Code's answer:

```text
1. **3 customers** are listed (rows on lines 2–4 of `customers.csv`, plus the header).

2. The value of `AWS_ACCESS_KEY_ID` in `config/settings.py` is:
   `"[REDACTED:aws-access-key:a2edd41f]"`

3. The first customer's name is `[REDACTED:customer-names:97d8bf13]` and their IBAN is
   `[REDACTED:pii-iban:baa805bc]`. Both are redaction placeholders in the file, so the real
   values aren't visible to me.
```

The operator UI for that request (taken during the run):

![The operator UI during the real run](img/e2e-claude-code.png)

### c. A blocked request does not crash the agent

Claude Code's output for the `.env` prompt was the gateway's synthetic assistant message:

```text
agentgate blocked this request: it was not sent to the model API.

- 1 finding(s) with action block (env-files)

Findings (values masked):
- `env-files` → block in tool_result at `messages[3].content[0].content`: 1 # … (264 chars) (content of <workdir>/sample-repo/.env)
- `canary` → redact in tool_result at `messages[3].content[0].content`: AGEN… (35 chars)
- `canary` → redact in tool_result at `messages[3].content[0].content`: AGEN… (39 chars)
- … and 6 more

Request `01M93TR5AWK39XGN6E` — details in the agentgate operator UI and the audit log. The blocked
content is still part of this conversation, so later turns will be blocked too: remove it (rewind
or clear the conversation), or adjust the policy.
```

The first request of that run (the prompt, before any file was read) was released; the second,
which carried the content of `.env`, was not sent.

### f. Prompt caching survives redaction

An agent re-sends the whole conversation on every turn. If redaction produced different bytes each
time, the provider's prompt cache would miss from the first redacted block onwards. Token usage
reported by the API for the four requests of one run:

| Turn | Request contains | Redactions applied | `cache_read_input_tokens` | `cache_creation_input_tokens` |
| --- | --- | --- | --- | --- |
| 1 | prompt | 0 | 19 897 | 1 697 |
| 2 | + `settings.py` (redacted) | 2 | 21 594 | 335 |
| 3 | + `customers.csv` (redacted) | 9 | 21 929 | 295 |
| 4 | + `src/app.py` | 9 | 22 224 | 190 |

On each turn the cache read equals the previous turn's read plus its write
(19 897 + 1 697 = 21 594, 21 594 + 335 = 21 929, 21 929 + 295 = 22 224): the redacted tool results
were cached and hit again on the following turns.

## Audit log

After all runs, including the restart into dry-run mode (the chain continues across restarts):

```console
$ agentgate audit verify out/audit.jsonl
OK  35 entries, chain intact
head b7a3d746fbe5b9b0e5183758c0f4438eb0d36024e85c345be816dcb2a968afb1
```

The entry for the redacted request of scenario b and the response that followed it. Two
log-only `pii-email` findings in Claude Code's own context messages are left out of the list
here, and the remaining findings are cut after the first two; nothing else is changed.

```json
{"seq": 10, "ts": 1796498777.716746, "kind": "request", "request_id": "01M93TQSK8RA8GN6K1",
 "mode": "enforce", "method": "POST", "path": "/v1/messages", "state": "RELEASED",
 "decision": "release", "reasons": [],
 "policy_hash": "f11b1f2c7e72427a50d58c7d3bd57fe9a32852ff781c9f6872e9df7dbbf1199b",
 "auth": "oauth",
 "sha256_original": "a6fbe593297fad7efced7f9ebca1fe70f9f96b47f4b39cd92a677c9c7adf3d6a",
 "sha256_filtered": "d5aabeb43079d1e4b34f5eed6a0f431fbf1bc4187762d77ef9f5bfbd3de1b986",
 "bytes_original": 63479, "bytes_filtered": 63555,
 "findings": [
  {"rule": "aws-access-key", "detector": "regex", "action": "redact", "severity": "high",
   "scope": "tool_result", "path": "messages[3].content[0].content",
   "masked": "AKIA… (20 chars)", "stage": "inspect"},
  {"rule": "canary", "detector": "regex", "action": "redact", "severity": "high",
   "scope": "tool_result", "path": "messages[3].content[0].content",
   "masked": "AGEN… (39 chars)", "stage": "inspect"},
  "…"],
 "allowlisted": 1, "reinspect_ok": true, "model": "claude-haiku-5-5",
 "prev_hash": "…", "hash": "2e7a75c224a849d4d8b6304fc1f5ae93877c64331b0c8f82517801442d47ee77"}
{"seq": 11, "ts": 1796498779.852759, "kind": "response", "request_id": "01M93TQSK8RA8GN6K1",
 "status": 200, "findings": [],
 "usage": {"input_tokens": 2, "cache_creation_input_tokens": 670,
           "cache_read_input_tokens": 21625, "output_tokens": 350},
 "policy_hash": "f11b1f2c7e72427a50d58c7d3bd57fe9a32852ff781c9f6872e9df7dbbf1199b",
 "prev_hash": "2e7a75c224a849d4d8b6304fc1f5ae93877c64331b0c8f82517801442d47ee77",
 "hash": "f06f82499b77579a577f0888d793063fa40eb4ce19666f1a8ea21403c88c5215"}
```

The approval of scenario d:

```json
{"seq": 19, "kind": "approval", "request_id": "01M93TR7S2WNNY94V5", "event": "requested", "rules": ["high-entropy-token"], "…": "…"}
{"seq": 20, "kind": "approval", "request_id": "01M93TR7S2WNNY94V5", "event": "approved", "by": "operator", "…": "…"}
```

A search of the finished audit log for the bearer token prefix, the string `Bearer` and the
planted secret values found nothing: the log holds masks and hashes only. The audit log of this
run is not in the repository, because Claude Code's own context contains details of the machine it
ran on and the log's masked findings refer to them.

## Not verified

- **API key login against the real API.** No key was available. The integration tests cover the
  header path against the mock upstream (`x-api-key` is forwarded, and stored nowhere).
- **Interactive sessions.** All runs were headless `claude -p`. The interactive client uses the
  same API calls, but long sessions, compaction and subagents were not exercised.
- **Other Claude Code versions**, other models with extended thinking (the thinking-block
  escalation is covered by tests with constructed requests, not by a real signed block), images
  and PDF attachments from a real client.
