# LiteLLM Guardrail: Secret Mask

A [LiteLLM](https://github.com/BerriAI/litellm) custom guardrail that detects and
masks secrets in LLM traffic using [betterleaks](https://github.com/betterleaks/betterleaks).

LiteLLM sits at the single point every provider call crosses, so it covers paths a
client-side hook structurally cannot:

- a key a user pasted straight into a prompt,
- tool results an MCP server returned,
- a credential leaked in the model's own response.

## Why not the built-in integration

LiteLLM's `hide-secrets` integration is Enterprise-only: its initializer imports
from `litellm_enterprise`, which the OSS distribution does not ship. This package
calls betterleaks directly instead.

## Install

```bash
pip install litellm-guardrail-secret-mask   # or: nix build
```

Requires `betterleaks >= 1.10` on `PATH`, or point at it:

- `betterleaks_binary` in the guardrail config,
- the `BETTERLEAKS_BINARY` environment variable,
- the nix-store path recorded at build time.

## Configure

```yaml
guardrails:
  - guardrail_name: secret-mask
    litellm_params:
      guardrail: litellm_guardrail_secret_mask.SecretMaskGuardrail
      mode: [pre_call, post_call]
      default_on: true          # required; without it the hooks never run
      scan_scope: both          # input | output | both
      on_detection: mask        # mask | block
      audit_log_path: /var/log/litellm/secret-mask.jsonl
      betterleaks_config: /etc/litellm/betterleaks.toml # optional custom TOML config
```

See [`examples/config.example.yaml`](examples/config.example.yaml) for every option.

## Behaviour

| Setting | Default | Notes |
|---|---|---|
| `on_detection` | `mask` | Replace the secret and let the request through. `block` raises 400. |
| `token_mode` | `irreversible` | `[REDACTED:generic-api-key]`. `reversible` emits `<SECRET_N>` and keeps a per-request map. |
| `deny_rule_ids` | `[]` | These rules always block, even in `mask` mode. For example `private-key`. |
| `scan_timeout_behavior` | `closed` | Missing binary, timeout or malformed report blocks rather than forwarding. |
| `verify_after_mask` | `true` | Re-scans the masked text and blocks if anything survived. |
| `betterleaks_config` | `null` | Path to a custom betterleaks TOML config file. |
| `target_models` | `null` | Model names or patterns (e.g., `openrouter/*`) this guardrail applies to. |
| `min_secret_length` | `4` | Discard findings shorter than this length (near-certain false positives). |
| `max_scan_bytes` | `262144` | Joined text length ceiling (256 KB) before scanning. |
| `cache_findings` | `true` | Cache detection results by fingerprint and whole-text digest. |
| `logging` | `false` | When true, emits an INFO line per request (counts and rule IDs only). |

### Fail closed by default

A guardrail that silently stops working is worse than an outage, so anything that
makes the verdict untrustworthy blocks the request. Set
`scan_timeout_behavior: open` to forward instead.

### betterleaks v1 and v2

Both report dialects are accepted, so the guardrail works against either major
version:

* `config/betterleaks.toml` is the v1.x (Gitleaks TOML dialect) config shipped
  and used by default; nixpkgs provides betterleaks 1.10.1.
* betterleaks v2 uses a different config format. Pass one with
  `betterleaks_config`; the parser detects the v2 JSON envelope
  (`{"schema_version", "findings", "scan"}`) automatically.

### Masking via betterleaks --redact

In the default `irreversible` mode the scanner passes `--redact` to betterleaks
(100%). betterleaks replaces every occurrence of each secret in the report's
`Match`/`Line` fields with `REDACTED` before writing JSON, and the guardrail
uses that redacted `Match` directly as the masked text. Masking is therefore
done by betterleaks itself and cannot miss an occurrence the way substring
replacement can. `reversible` mode needs the original value, so the scanner is
constructed with `redact=False` and falls back to substring replacement.

### Numeric and domain-only rules

betterleaks 1.10.x unconditionally discards findings whose match is only digits
and dots (`12345` fires, `[IP_ADDRESS]` does not). RE2 has no lookaround, and
`secretGroup`/character-class workarounds do not help. The only escape is to
end the regex with a letter (`...\.[0-9]{1,3}[a-zA-Z]`). The guardrail warns
once at startup when the detected betterleaks version is in the affected range.
Custom rules with numeric/domain-only matches should account for this in their
regex, or document that bare IPs will not be masked.

### Keyword matching is betterleaks' job

The guardrail keeps no keyword prefilter. A text a custom rule targets reaches
betterleaks regardless of its shape, so `keywords = ["ntkinstance.dpdns.org"]`
in a custom rule is the only place keywords need declaring. The only pre-scan
gate left is `min_secret_length`, which drops text too short for any rule to
match.

### False positives

Two layers, both anchored so a real credential that merely contains a placeholder
word is still masked:

- `config/betterleaks.toml` allowlist regexes, which must span the whole candidate,
- `allowlist.py`, which drops repeated characters and obvious placeholders that
  TOML cannot anchor on.

## Audit log

One JSON object per line. Contains the rule ID, the betterleaks fingerprint (which
holds no secret material) and timing — never the secret or its match:

```json
{"ts":"2026-10-28T14:20:26Z","request_id":"...","direction":"input",
 "rule_id":"generic-api-key","fingerprint":"...","count":1,"action":"mask","elapsed_ms":34}
```

In `reversible` mode the token map is plaintext-recoverable, so `audit.py` strips
`secret_tokens` from metadata before anything else writes it out.

## Scope

This is one layer of defense-in-depth, not a DLP replacement. betterleaks misses
things. It does not protect secrets already written to transcripts, git history,
or LiteLLM's own logs.

## Development

```bash
nix develop          # provides betterleaks, pytest, ruff
uv sync --all-extras
pytest               # pass BETTERLEAKS_BINARY to include the integration tests
nix flake check
```

## License

Apache-2.0
