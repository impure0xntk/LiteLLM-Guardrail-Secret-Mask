"""Configuration model for the secret-mask guardrail.

Mirrors the lean-ctx / codex-mcp guardrail layout so the litellm-proxy UI
accepts the same field style under a different integration name.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

try:  # pragma: no cover - import path varies across litellm versions
    from litellm.types.proxy.guardrails.guardrail_hooks.base import GuardrailConfigModel
except Exception:  # pragma: no cover - keep import lazy for type-only use
    GuardrailConfigModel = BaseModel  # type: ignore[assignment,misc]


__all__ = [
    "DEFAULT_BETTERLEAKS_CONFIG",
    "SecretMaskGuardrailConfigModel",
]

# Default ceiling on the joined text handed to betterleaks. Measured on an
# i7-14700F with betterleaks 8.30.1: 22 KB costs ~35 ms and 1 MB costs ~134 ms,
# and the process spawn dominates. 256 KB keeps the cold path near the 22 KB
# figure instead of scaling toward the 1 MB one.
DEFAULT_MAX_SCAN_BYTES = 262144

# Coalesce ceiling for the first SSE frame, mirroring litellm's Presidio
# `_MAX_FIRST_SSE_FRAME_BYTES`.
DEFAULT_MAX_STREAM_BUFFER_BYTES = 65536

DEFAULT_BETTERLEAKS_TIMEOUT_SECONDS = 5.0

DEFAULT_BETTERLEAKS_CONFIG = "betterleaks"


class SecretMaskGuardrailConfigModel(GuardrailConfigModel):  # type: ignore[misc,unsupported-base]
    """Configuration schema exposed to the litellm-proxy admin UI."""

    enabled: bool = Field(
        default=True,
        description="When False the guardrail is installed but never scans or rewrites a request.",
    )
    scan_scope: Literal["input", "output", "both"] = Field(
        default="both",
        description=(
            "Which direction to scan. 'input' runs the pre-call hook only, 'output' runs "
            "the post-call hooks only, 'both' runs every implemented hook."
        ),
    )
    token_mode: Literal["irreversible", "reversible"] = Field(
        default="irreversible",
        description=(
            "Placeholder style. 'irreversible' emits [REDACTED:<rule-id>]; 'reversible' emits "
            "<SECRET_N> and keeps a per-request map. Reversible is off by default because the "
            "map lets plaintext come back and can reach logs through metadata."
        ),
    )
    on_detection: Literal["mask", "block"] = Field(
        default="mask",
        description=(
            "'mask' replaces each secret and lets the request through; 'block' raises a 400. "
            "Rules listed in deny_rule_ids always block regardless of this value."
        ),
    )
    deny_rule_ids: list[str] = Field(
        default_factory=list,
        description=(
            "betterleaks rule IDs that are never masked, only blocked. Intended for "
            "'private-key': a leaked private key has no legitimate reason to cross a proxy."
        ),
    )
    target_models: list[str] | None = Field(
        default=None,
        description=(
            "Model names or fnmatch patterns (e.g. 'openrouter/*') this guardrail applies to. "
            "None means every route the guardrail is attached to."
        ),
    )
    betterleaks_binary: str = Field(
        default="betterleaks",
        description=(
            "Path or name of the betterleaks binary. Resolved in order: this value, the "
            "BETTERLEAKS_BINARY environment variable, then the nix-store path recorded at build time."
        ),
    )
    betterleaks_config: str | None = Field(
        default=None,
        description="Path to a betterleaks TOML config. None uses the config bundled with the package.",
    )
    betterleaks_timeout_seconds: float = Field(
        default=DEFAULT_BETTERLEAKS_TIMEOUT_SECONDS,
        description="Per-scan timeout. On expiry the guardrail follows scan_timeout_behavior.",
    )
    scan_timeout_behavior: Literal["open", "closed"] = Field(
        default="closed",
        description=(
            "'closed' blocks when betterleaks cannot produce a trustworthy verdict (missing binary, "
            "timeout, malformed report). 'open' forwards untouched. "
            "Closed is the default: an absent scanner is otherwise silent. "
            "Secrets surviving a mask are remasked by value and forwarded instead of blocking; "
            "only on_detection='block' or deny_rule_ids block on detection."
        ),
    )
    verify_after_mask: bool = Field(
        default=True,
        description=(
            "Re-scan masked text and remask any survivor by value instead of blocking. Doubles scan "
            "cost; this is the catch for a replacement miss (for example a shifted offset), so it "
            "stays on by default."
        ),
    )
    max_scan_bytes: int = Field(
        default=DEFAULT_MAX_SCAN_BYTES,
        description="Joined text longer than this is truncated before scanning.",
    )
    max_stream_buffer_bytes: int = Field(
        default=DEFAULT_MAX_STREAM_BUFFER_BYTES,
        description=(
            "Maximum buffered bytes held back while waiting for a flush boundary (a newline-terminated "
            "chunk, a finish_reason chunk, or a non-text chunk). Exceeding it blocks rather than flushing "
            "text a split secret may sit in the middle of."
        ),
    )
    cache_findings: bool = Field(
        default=True,
        description=(
            "Cache detection results by fingerprint and by whole-text digest. Secrets themselves "
            "are never cached; only values that do not contain them."
        ),
    )
    min_secret_length: int = Field(
        default=4,
        description="Discard findings shorter than this. Near-certain false positives.",
    )
    logging: bool = Field(
        default=False,
        description=(
            "When True, emits an INFO line per request (counts and rule IDs only, never secret "
            "values, matches or prompts) to stdout. The package logger always writes to stdout "
            "at INFO level, so startup, warnings and errors are visible there too."
        ),
    )
    audit_log_path: str | None = Field(
        default=None,
        description=(
            "Path to a JSONL audit sink. One line per finding: timestamp, request id, rule id, "
            "fingerprint and elapsed time. Never contains the secret itself."
        ),
    )
    streaming: bool = Field(
        default=True,
        description="When True, the streaming iterator hook masks SSE chunks.",
    )

    @staticmethod
    def ui_friendly_name() -> str:
        return "SecretMask"
