# Secret Mask Guardrail for LiteLLM — Design

A custom LiteLLM guardrail that removes credentials (API keys / tokens / private
keys / connection strings) from LLM traffic using `betterleaks` as the detection
engine.

- Package: `litellm_guardrail_secret_mask`
- Guardrail class: `SecretMaskGuardrail`
- Target LiteLLM: `>=1.102` (hook contract checked against 1.102.4)
- Detection engine: `betterleaks >= 1.10` (v1.x report dialect) with v2 report
  envelopes also accepted

---

## 1. Background

### 1.1 Why the LiteLLM layer

A harness-side `PreToolUse` hook (the agent-guard / secret-guard approach) guards
"before the agent reads a file". Traffic routed through LiteLLM leaves paths that
no client hook can see:

| Path | Covered by a PreToolUse hook? |
|---|---|
| `Read` tool file access | Yes |
| `Bash` running `cat .env` | Yes, when the command pattern matches |
| A key the user pasted straight into a prompt | **No** (`UserPromptSubmit` blocks only) |
| Tool results returned by an MCP server | **No** (outside the hook) |
| A leak in the model's own response | **No** (no post-call equivalent) |
| Indirect reads via sub-agents / swarm | Partially |

LiteLLM sits at the single point every provider call crosses. Placing the
guardrail there covers the outbound (prompt) and inbound (response) halves of the
table above regardless of which client is calling: jcode, Codex, or any other
OpenAI-compatible client.

### 1.2 The built-in `hide-secrets` integration is unusable

`litellm/types/guardrails.py` defines
`SupportedGuardrailIntegrations.HIDE_SECRETS = "hide-secrets"`, but
`guardrail_initializers.py` gates it behind the Enterprise package:

```python
try:
    from litellm_enterprise.enterprise_callbacks.secret_detection import (
        _ENTERPRISE_SecretDetection,
    )
except ImportError:
    raise Exception("Trying to use Secret Detection" + CommonProxyErrors.missing_enterprise_package.value)
```

The detectors live under
`enterprise/litellm_enterprise/enterprise_callbacks/secrets_plugins/`, one module
per vendor, tuned through `LitellmParams.detect_secrets_config`. The OSS
distribution ships none of it, so a self-contained guardrail that shells out to
betterleaks is the only option.

### 1.3 Template

The layout follows `impure0xntk/LiteLLM-Guardrail-Codex-MCP`, already vendored
into nixos-reactor at
`submodules/nix-pkgs/pkgs/tree/litellm-guardrail-codex-mcp/default.nix`, so the
build and wiring path is proven.

---

## 2. Threat model

### 2.1 What is protected

Request bodies sent to LLM providers (OpenRouter / Anthropic / OpenAI / GitHub
Copilot and others) and the response bodies coming back.

### 2.2 Explicitly out of scope

- Secrets already written to on-disk `~/.claude` / `~/.jcode` transcripts
  (that is `slhck/scrub-claude-sessions` / `selan-ai/whatileaked` territory)
- Secrets already committed to git history (pre-commit hooks / CI territory)
- Display on the client terminal, i.e. the agent harness's own transcript
- Metadata written into LiteLLM's own database and logs
  (`logging_only` is not usable here; see §7.3)

### 2.3 Assumption

betterleaks is a scanner with false negatives. This guardrail is **one layer of
defense-in-depth**, not the only wall. As the agent-guard README states, it is
not a vault, DLP, EDR or credential rotator.

---

## 3. Detection engine: the betterleaks contract

### 3.1 Command

```bash
betterleaks stdin \
  --no-banner \
  --log-level fatal \
  --exit-code 0 \
  --report-format json \
  --report-path - \
  --config <betterleaks.toml>
```

The body arrives on stdin and the JSON report comes back on stdout, so no temp
file is involved and the scan target never reaches a shell argument list where
quoting and length limits both bite.

| Flag | Reason |
|---|---|
| `stdin` subcommand | The mode that reads the scan target from stdin and writes the report to stdout |
| `--exit-code 0` | Keeps detection (exit 1) from masquerading as tool failure. The verdict comes from the report |
| `--no-banner --log-level fatal` | Silences stderr completely so stdout stays pure JSON. `-v` alone still leaves `INF scanned ~42 bytes` |
| `--report-format json` | Machine readable; the replacement source is `.Secret` |
| `--report-path -` | Writes the report to stdout instead of a file |
| `--config <toml>` | Optional; omitted means the config bundled in the package |

`--redact` is deliberately **not** passed. It flattens `.Secret` and `.Match`
to `REDACTED`, destroying both the value and the position the splice needs.

### 3.2 Report shapes

betterleaks v1.x writes a bare JSON array:

```json
[{
  "RuleID": "generic-api-key",
  "Description": "Detected a Generic API Key, ...",
  "StartLine": 201, "EndLine": 201,
  "StartColumn": 9, "EndColumn": 71,
  "Match": "OPENAI_API_KEY = \"sk-...\"",
  "Secret": "sk-...",
  "File": "",
  "Entropy": 5.186704,
  "Fingerprint": "stdin:generic-api-key:201"
}]
```

v2 wraps the same data in an object envelope with snake_case keys and nests the
secret under `match.value`:

```json
{"schema_version": "2", "findings": [{
  "rule_id": "generic-api-key",
  "match": {"value": "sk-...", "fingerprint": "stdin:generic-api-key:201"}
}], "scan": {}}
```

`SecretScanner.parse_report` accepts both and normalises them, so the guardrail
works against either major version. A report that is neither a bare array nor an
object carrying a `findings` list is a `bad_report`.

No detection writes `[]` — an empty array, not `null` and not an object.

Fields consumed:

- `.Secret` / `match.value` — the replacement source. Empty strings are dropped
- `.RuleID` / `rule_id` — the placeholder text, audit logging, `deny_rule_ids`
- `.Fingerprint` — cache key, contains no secret material
- positions — `.StartColumn`/`.EndColumn`, or `match.start`/`match.end`

Unused: `.Match`, `.File`. Line/column data is kept only for logs.

### Column conventions differ between the two dialects

v1 columns are 1-based and **inclusive at both ends**: `StartColumn` is the first
character of the match and `EndColumn` is the last. Converting to a 0-based
half-open span therefore shifts only the start; `EndColumn` is already the value
an exclusive end looks like. v2 `match.start`/`match.end` are already 0-based and
half-open, so they are used as reported. Getting the v1 end wrong by one silently
drops the last character of every match, and the splice then rejects the finding
because the offsets no longer describe the text.

### 3.3 Measured latency (i7-14700F, betterleaks 8.30.1)

| Input | Duration |
|---|---|
| 22 KB (1 finding) | 34–36 ms |
| 1 MB (0 findings) | 133–134 ms |

Process spawn plus config load dominates. Spawning per hook invocation would cost
35 ms or more on every serialised request, which is what §6 exists to avoid.

---

## 4. LiteLLM integration point

### 4.1 Available hooks

`litellm/types/guardrails.py`:

```python
class GuardrailEventHooks(str, Enum):
    pre_call = "pre_call"
    post_call = "post_call"
    during_call = "during_call"
    logging_only = "logging_only"
    pre_mcp_call = "pre_mcp_call"
    during_mcp_call = "during_mcp_call"
    post_mcp_call = "post_mcp_call"
    realtime_input_transcription = "realtime_input_transcription"
```

Implemented here:

| Hook | Purpose |
|---|---|
| `async_pre_call_hook` | Outbound. Masks prompt / content-part text |
| `async_post_call_success_hook` | Inbound. Masks non-streaming responses |
| `async_post_call_streaming_iterator_hook` | Inbound. Masks SSE chunks |

`SUPPORTED_EVENT_HOOKS` lists `pre_call` and `post_call`. The streaming iterator
hook is armed by `post_call`, so it is not declared separately.
`_coerce_event_hook` forces both hooks into the configured `mode` even when the
operator lists only one, because a single-sided config silently loses half the
coverage.

`pre_mcp_call` / `post_mcp_call` guard the MCP tool call itself and are deferred
(§10).

### 4.2 Base class contract

`litellm.integrations.custom_guardrail.CustomGuardrail` is subclassed. The
constructor arguments that matter:

```python
guardrail_name: str | None = None
supported_event_hooks: list[GuardrailEventHooks] | None = None
event_hook: GuardrailEventHooks | list[GuardrailEventHooks] | Mode | None = None
default_on: bool = False
mask_request_content: bool = False
mask_response_content: bool = False
on_violation: str | None = None
on_sensitive_data: str | None = None  # "block" (default) | "route"
sensitive_data_route_to_model: str | None = None
run_in_parallel: bool = False
only_scan_new_messages: bool = False
timeout: float | None = None
```

**`default_on=True` is mandatory.** With `False`, `should_run_guardrail()`
returns `False` and no hook ever fires. `initialize_guardrail` therefore defaults
it to `True`.

`supported_event_hooks` must be set as an instance attribute, not only via
`get_supported_event_hooks()`: `CustomGuardrail.__init__` validates the
configured `mode` against the attribute, while the classmethod only feeds the
admin UI.

`only_scan_new_messages` is unusable here.
`filter_new_texts_for_session()` falls back to a full scan whenever masking is
on:

```python
if self.mask_request_content or self.mask_response_content:
    verbose_logger.warning(
        "Guardrail %s: only_scan_new_messages not supported with masking; scanning full context.",
        self.guardrail_name,
    )
    return None
```

This guardrail always masks, so the option is fixed to `False`.

### 4.3 Masking versus blocking

`custom_guardrail.py` defines:

```python
GuardrailRaisedException  # generic; fails the request with 400
BlockedPiiEntityError     # PII detection
ModifyResponseException   # passthrough-mode violation
```

The default behaviour is **mask and forward**; no exception is raised.
`on_detection = "block"`, or any finding whose rule is in `deny_rule_ids`,
raises `GuardrailRaisedException` with status 400.

---

## 5. Components

```
litellm-guardrail-secret-mask/
├── flake.nix
├── pyproject.toml
├── README.md
├── LICENSE
├── nix/
│   ├── package.nix
│   └── tests.nix
├── src/litellm_guardrail_secret_mask/
│   ├── __init__.py          # PEP 562 lazy export
│   ├── config.py            # Pydantic config model
│   ├── guardrail.py         # SecretMaskGuardrail + initialize_guardrail
│   ├── scanner.py           # betterleaks invocation + report parsing
│   ├── masking.py           # replacement algorithm
│   ├── allowlist.py         # false-positive filtering
│   └── audit.py             # JSONL audit sink
├── config/
│   └── betterleaks.toml
├── examples/
│   └── config.example.yaml
└── tests/
    ├── conftest.py
    ├── test_scanner.py
    ├── test_masking.py
    ├── test_allowlist.py
    ├── test_pre_call.py
    ├── test_post_call.py
    ├── test_streaming.py
    ├── test_real_betterleaks.py
    └── fixtures/
        └── mock-betterleaks    # stub standing in for the real binary
```

### 5.1 `scanner.py` — betterleaks invocation

Responsibilities:

- Spawn `betterleaks stdin` through `asyncio.create_subprocess_exec`
  (`subprocess.run` blocks the event loop and is banned in an async hook)
- Feed the joined body on stdin, read the JSON report from stdout
- Reduce the report to `Finding` values
- Collapse timeout / missing binary / malformed report into `ScanError`

```python
@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    secret: str
    fingerprint: str
```

`ScanError` carries a `kind` (`missing_binary`, `timeout`, `nonzero_exit`,
`missing_report`, `bad_report`) so callers make one fail-open/closed decision
instead of switching on exception types. The message never contains secret
material.

Binary resolution order, in `resolve_betterleaks_binary`:

1. the explicit `betterleaks_binary` config value, when it is not the bare
   default name
2. the `BETTERLEAKS_BINARY` environment variable
3. the store path recorded at build time in `_betterleaks_path.py`
4. `PATH`

An explicit absolute path that does not exist is honoured as-is, so a
misconfigured deployment keeps reporting `missing_binary` instead of silently
becoming whatever `PATH` happens to point at.

`check_binary()` runs `betterleaks version` once and raises `missing_binary` when
that fails, so an absent scanner is a startup failure rather than a per-request
surprise.

Empty secrets are dropped at parse time. betterleaks occasionally emits empty
matches and replacing on `""` would insert the token between every character.

### 5.2 `masking.py` — replacement

Replacement is a positional splice, never regex: a real secret routinely
contains `$`, `{`, `\` and `|`, and escaping each one is slower and more
error-prone than cutting the string at known offsets. The module makes no
detection decision — betterleaks said which substring a secret is and where it
sits, and everything below that is offset arithmetic.

Three invariants:

1. **Longest secret first.** Applying `abcd` before `abcd-long` turns the longer
   value into `[REDACTED]-long` and leaves a detectable remainder. The plan is
   sorted by `len(secret)` descending.
2. **Drop empty secrets.** Replacing on `""` inserts the token everywhere.
3. **Splice right-to-left**, so earlier offsets stay valid while later ones move.

Splicing rather than replacing by value is what makes a value that occurs twice
safe: it is removed only where betterleaks reported it, not everywhere it
happens to appear. Findings the report gave no position for fall back to
replacement by value, which is why that path still exists.

Two placeholder styles:

| Mode | Token | Purpose |
|---|---|---|
| `irreversible` | `[REDACTED:generic-api-key]` | Default. Names the rule that fired |
| `reversible` | `<SECRET_1>` | Collapses one secret to one token; restored via §7.2 |

`reversible` mirrors Presidio's `pii_tokens`
(`_finalize_presidio_anonymize_numbered_tokens`):

- The map lives in `data["metadata"]["secret_tokens"]`, **per request**. A global
  dict collides across concurrent requests and hands one caller another caller's
  secret.
- Numbers are allocated from `max(len(tokens), len(findings)) + 1`, skipping any
  number already bound to a different value (Presidio's spare-number rule).

`build_mask_plan` returns `(secret, placeholder)` pairs; `mask_text_with_plan`
applies them and returns a `MaskResult` whose `texts` map (original → masked)
lets the caller write each masked run back onto the exact message or chunk it
came from. `MaskResult.tokens` is the reversible map and is the one piece that
must never reach a log sink.

### 5.3 `allowlist.py` — false positives

Two layers. `config/betterleaks.toml` carries anchored `[[allowlists]]` regexes,
and Python drops what TOML cannot express:

- candidates shorter than `min_secret_length`
- a single character repeated (`0000000`, `xxxxxxx`)
- placeholders: `changeme`, `your-api-key`, `${VAR}`, `{{ SECRET }}`,
  `%ENV%`, `<password>`, `****`

Anchoring is the point. `(?i)^[a-z0-9]*example[_-]?(token|key|secret|password)[a-z0-9]*$`
excludes a candidate only when the **whole** value is placeholder-shaped.
Substring matching would let a genuine token containing `example` through.

### 5.4 `config.py` — configuration model

```python
class SecretMaskGuardrailConfigModel(GuardrailConfigModel):
    enabled: bool = True
    scan_scope: Literal["input", "output", "both"] = "both"
    token_mode: Literal["irreversible", "reversible"] = "irreversible"
    on_detection: Literal["mask", "block"] = "mask"
    deny_rule_ids: list[str] = []          # these rules block, never mask
    target_models: list[str] | None = None # fnmatch patterns
    betterleaks_binary: str = "betterleaks"
    betterleaks_config: str | None = None  # None = bundled TOML
    betterleaks_timeout_seconds: float = 5.0
    scan_timeout_behavior: Literal["open", "closed"] = "closed"
    verify_after_mask: bool = True
    max_scan_bytes: int = 262144
    max_stream_buffer_bytes: int = 65536
    cache_findings: bool = True
    min_secret_length: int = 4
    logging: bool = False
    audit_log_path: str | None = None
    streaming: bool = True
```

`scan_timeout_behavior` defaults to **closed** (§8.2). `GuardrailConfigModel` is
imported defensively because the import path moved between litellm versions; the
fallback is a plain `BaseModel` so a type-only import never breaks the module.

The constructor takes the same fields plus `enable_logging` (mapped from the
config's `logging`) and an injectable `scanner` for tests. Every value goes
through a coercion helper: YAML hands over `"false"` and `"off"` as truthy
strings and `~` as `None`, and plain Python truthiness would leave a flag on when
the operator meant the opposite.

### 5.5 `guardrail.py` — hooks

#### `async_pre_call_hook`

```python
async def async_pre_call_hook(
    self,
    user_api_key_dict: Any,
    cache: Any,
    data: dict,
    call_type: Any = None,
) -> None:
```

Scanned text, via `_iter_message_text`:

- `data["messages"][*]["content"]` when it is a `str`
- content-part lists, restricted to `type` in
  `{"text", "input_text", "output_text"}`. An `image_url` part must never be
  string-replaced; rewriting base64 destroys the payload
- Responses API `input` / `output` text blocks

Rewriting `data` in place is what reaches the upstream request body:
`ProxyLogging.pre_call_hook` → `_process_guardrail_callback` rebinds the dict
returned by `process_pre_call_hook_response` and `/v1/responses` keeps using that
same dict.

All messages are joined into one scan target so betterleaks spawns once per
request. Findings come back with offsets into that joined body, so
`join_scan_text_spans` returns each text's span and the findings are rebased onto
the text they actually belong to before splicing. Skipping that rebasing puts a
finding from the second message at an offset inside the first.

The reversible token map is stored under `data["metadata"]["secret_tokens"]` and
read back by the streaming hook from the same `request_data["metadata"]`.

#### `async_post_call_success_hook`

`_response_texts` / `_apply_to_response` walk `choices[*].message.content`,
handling both typed objects and plain mappings, and write masked content back
into whichever shape is present.

#### `async_post_call_streaming_iterator_hook`

```python
async def async_post_call_streaming_iterator_hook(
    self,
    user_api_key_dict: Any,
    response: Any,
    request_data: dict,
) -> AsyncGenerator[Any]:
```

The difficulty Presidio's `_coalesce_first_sse_frame` /
`_flush_unmaskable_buffer` documents: **a secret split across a chunk boundary
is invisible to per-chunk scanning.** `sk-proj-` in one chunk and the tail in the
next both slip through.

Behaviour:

- Buffer deltas until a flush boundary before scanning: a chunk ending in
  `\n`, a `finish_reason` chunk, or a non-text chunk (usage, tool calls).
  Buffered text is delivered masked on a carrier copy whose `finish_reason`
  is cleared, always before the boundary chunk. Text must never ride the
  finish chunk or follow it: a client that stops reading at `finish_reason`
  discards it and the turn reads as empty. The finish chunk itself goes out
  with its delta text stripped, since the text already left masked.
- Exceeding `max_stream_buffer_bytes` (64 KB, matching Presidio's
  `_MAX_FIRST_SSE_FRAME_BYTES`) without a boundary **blocks** rather than
  flushing text a half-secret may sit inside
- `bytes` chunks (Anthropic native SSE framing) are not safely decodable and
  pass through untouched
- A trailing buffer with no terminator is masked rather than dropped, so the tail
  of the response survives

Presidio's `_flush_unmaskable_buffer` chooses "forward unmasked if it cannot be
restored". This guardrail chooses **fail-closed**: a secret is better late or
failed than missed.

---

## 6. Performance

### 6.1 Targets

From §3.3, a naive implementation costs 35 ms or more per request.

| Condition | Added latency |
|---|---|
| Cache hit (same digest) | < 1 ms |
| Short-term rescan | < 5 ms |
| Cold (betterleaks runs) | < 60 ms |

### 6.2 Techniques

1. **One spawn per request.** `join_scan_text` concatenates per-message texts
   with newlines into a single scan target. Positional fields are unused, so the
   join loses nothing and spawn count stops scaling with message count.
2. **Whole-text caches.** `SecretScanner` keeps a negative cache (SHA-256 of the
   joined text → no findings) and a positive cache (digest → findings), so a
   retry or stream resume of the same body skips the spawn entirely. A
   `DualCache` handed in by litellm is used when present. Secrets are never
   cached; fingerprints and digests do not contain them.
3. **Cheap prefilter.** `looks_like_secret` mirrors betterleaks' own keyword
   pass. Text carrying none of `key`, `token`, `secret`, `password`, `AKIA`,
   `sk-`, `ghp_`, `-----begin`, `postgres://` and friends never spawns a process.
4. **Async spawn.** `asyncio.create_subprocess_exec` throughout.
5. **Size ceiling.** `max_scan_bytes` (256 KB default) truncates the joined
   text. At 1 MB the measured cost is 134 ms; 256 KB lands near the 22 KB figure.

### 6.3 Streaming

First-frame coalescing is capped at `max_stream_buffer_bytes` (64 KB).

---

## 7. Operational decisions

### 7.1 Static or reversible placeholders

| | irreversible | reversible |
|---|---|---|
| Token | `[REDACTED:generic-api-key]` | `<SECRET_1>` |
| Model learns the kind | Yes | No |
| Restoring the value | Impossible | Possible |
| Implementation cost | Low | Medium (per-request map) |
| Leak risk | Low | A broken map leaks |

Default is `irreversible`. For agent use, knowing *which kind* of secret was
present is enough; restoring the value is not needed. `reversible` exists for the
Cloakroom / secretgate behaviour of writing real values back into files the agent
produced, and is off by default.

### 7.2 The danger of restoration

`reversible` carries the same risk as Presidio's `pii_tokens`: the map rides on
request metadata, so the moment metadata flows into a log, DB row or callback the
plaintext is recoverable. `audit.py` exposes `redact_metadata`, which strips
`secret_tokens` before anything else writes metadata out.

### 7.3 `logging_only` mode

`CustomGuardrail.accepts_logging_only_mode()` returns True only when
`apply_guardrail` is overridden. This guardrail implements hooks directly and
never uses `apply_guardrail`, so `logging_only` is unavailable. For
audit-without-masking, use `on_detection = "mask"` plus `audit_log_path`.

### 7.4 Audit log

One JSON object per line. Like agent-guard's `SECRET_GUARD_FINDINGS_JSON`, it
**never** contains the secret value or the `Match` line:

```json
{"ts":"2026-10-28T14:20:26Z","session_id":"...","request_id":"...",
 "direction":"input","rule_id":"generic-api-key","fingerprint":"...",
 "count":1,"action":"mask","elapsed_ms":34}
```

`action` is one of `detected`, `mask`, `block`, `mask_failed`, `scan_error`,
`fail_open`, `fail_closed`. Writes are lock-guarded and an `OSError` is logged
rather than raised: the audit sink must never break a request.

---

## 8. Failure behaviour

### 8.1 fail-open versus fail-closed

The distinction secret-guard's `core/scan.sh` states in comments:

- **fail-open is acceptable** when betterleaks *did not run*, so the presence of
  secrets is **unknown**
- **fail-closed is required** when betterleaks ran and **detected** something but
  replacement failed. Opening here erases the reason the guardrail exists

### 8.2 Defaults

| Situation | Default | Key |
|---|---|---|
| betterleaks binary absent | **block** (warn at startup) | — |
| Timeout | **block** | `scan_timeout_behavior = "closed"` |
| Malformed report | **block** | same |
| Secret survives masking | **block** | `verify_after_mask = true` |
| 0 findings | forward | — |

agent-guard defaults its Claude Code / Codex plugins to open, but LiteLLM is the
one point that does not pick a client, so closed is the default here. With open,
nobody notices that betterleaks disappeared.

`initialize_guardrail` builds the callback and `verify_binary()` awaits
`check_binary()`, so a missing scanner raises at proxy boot rather than degrading
every later request (the same shape as Presidio raising when
`PRESIDIO_ANALYZER_API_BASE` is absent).

### 8.3 Post-mask verification

Masked text is scanned again and any surviving finding blocks. It doubles scan
cost and it is the only reliable way to catch a replacement miss, so
`verify_after_mask` defaults to `True`.

---

## 9. Configuration example

```yaml
model_list:
  - model_name: codex-openrouter
    litellm_params:
      model: openrouter/anthropic/claude-sonnet-4.5
      api_key: os.environ/OPENROUTER_API_KEY

guardrails:
  - guardrail_name: secret-mask
    litellm_params:
      guardrail: litellm_guardrail_secret_mask.SecretMaskGuardrail
      mode: [pre_call, post_call]   # both required; post_call arms streaming
      default_on: true              # required; without it no hook runs
      scan_scope: both              # input | output | both
      on_detection: mask            # mask | block
      token_mode: irreversible      # irreversible | reversible
      deny_rule_ids:
        - private-key               # never mask a private key, block it
      betterleaks_binary: betterleaks
      betterleaks_timeout_seconds: 5.0
      scan_timeout_behavior: closed
      verify_after_mask: true
      max_scan_bytes: 262144
      cache_findings: true
      logging: false
      audit_log_path: /var/log/litellm/secret-mask.jsonl

general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
```

`mode: [pre_call, post_call]` needs both entries. Without `post_call` the
streaming iterator hook is never armed, for the same reason Presidio's
`__init__` extends `event_hook` to `post_call` when `output_parse_pii` is set.

---

## 10. Implementation order

| Stage | Content | Done when |
|---|---|---|
| v0.1 | `scanner.py` + `masking.py` + tests | 22 KB / 1 MB measurements reproduce |
| v0.2 | `async_pre_call_hook`, irreversible | `sk-proj-...` in a prompt becomes `[REDACTED:...]` |
| v0.3 | `async_post_call_success_hook` | Non-streaming responses are masked |
| v0.4 | `async_post_call_streaming_iterator_hook` | A split secret blocks the stream |
| v0.5 | Caches + post-mask verification | §6.1 targets met |
| v0.6 | nix package + nixos-reactor wiring | `nixos-rebuild build` passes |
| v1.0 | reversible / audit / MCP hooks | — |

Deferred beyond v1:

- scanning `data["tools"][*]["function"]["parameters"]`
- scanning `tool_calls[*].function.arguments`
- `pre_mcp_call` / `post_mcp_call`
- structured JSON leaf-walking replacement
  (agent-guard's `JQ_SHAPE_SAFE_WALK`, which avoids mangling keys like `type`)

---

## 11. Nix packaging

`nix/package.nix` is a thin `buildPythonPackage` over the hatchling wheel with
`litellm` and `betterleaks` as propagated inputs. `betterleaks` is propagated
rather than dev-only because the consuming litellm environment must resolve the
binary at runtime.

`postInstall` writes the resolved store path next to the module:

```nix
postInstall = ''
  cat > "$out/${python.sitePackages}/litellm_guardrail_secret_mask/_betterleaks_path.py" <<'EOF'
BETTERLEAKS_BINARY = "${betterleaks}/bin/betterleaks"
EOF
'';
```

`resolve_betterleaks_binary` reads that module when the environment variable is
unset, which is step 3 of §5.1.

`nix/tests.nix` runs the suite inside the store with an absolute
`BETTERLEAKS_BINARY`, which is also what turns on
`tests/test_real_betterleaks.py` (it skips without a binary). The flake source is
the git tree, so the `tests/fixtures/mock-betterleaks` stub is regenerated in
`preCheck` with an explicit interpreter shebang
(`#!${python3}/bin/python3`): `#!/usr/bin/env python3` cannot resolve `python3`
in the build sandbox's PATH and fails with `ENOENT`, which the scanner reports as
`missing_binary`.

Wiring into nixos-reactor means injecting the package into litellm's Python
environment:

```nix
services.litellm = {
  package = pkgs.unstable.litellm.override {
    # add the guardrail to litellm's propagatedBuildInputs
  };
  # or replace the pythonEnv wholesale
};
```

The Codex MCP guardrail's `nix/package.nix` already shows how a plugin is mixed
into litellm; use the same route. Set `BETTERLEAKS_BINARY` in the systemd unit's
`environment` to the store path so nothing depends on `PATH`:

```nix
environment = {
  # ...
  BETTERLEAKS_BINARY = "${pkgs.betterleaks}/bin/betterleaks";
};
```

---

## 12. References

| Subject | Source | What is borrowed |
|---|---|---|
| Hook layout / nix packaging | `impure0xntk/LiteLLM-Guardrail-Codex-MCP` | File split, registry registration, proof that in-place `data` rewriting works |
| betterleaks invocation | `gramatr/secret-guard` `core/scan.sh` | stdin → betterleaks → JSON → string replacement, the fail-open definition |
| deny + mask view | `JeongJaeSoon/agent-guard` | Longest-first replacement, anchored `betterleaks.toml` allowlists |
| Reversible tokens | litellm `presidio.py` | Per-request `pii_tokens` and number allocation |
| Stream boundaries | litellm `presidio.py` | `_coalesce_first_sse_frame` and its 64 KB ceiling |
