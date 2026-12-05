"""LiteLLM custom guardrail that masks secrets in LLM traffic with betterleaks.

LiteLLM sits at the single point every provider call crosses, so it covers the
paths a client-side ``PreToolUse`` hook structurally cannot:

* a key a user pasted straight into a prompt,
* tool results an MCP server returned,
* a leaked credential in the model's own response.

The guardrail ships one class, :class:`SecretMaskGuardrail`, which scans with
betterleaks (``>=8.30``) and replaces detections before the request leaves the
proxy.
"""

from __future__ import annotations

__all__ = [
    "Finding",
    "ScanError",
    "SecretMaskGuardrail",
    "SecretMaskGuardrailConfigModel",
    "SecretScanner",
    "guardrail_class_registry",
    "guardrail_initializer_registry",
    "initialize_guardrail",
    "register",
]


def __getattr__(name: str):  # PEP 562 lazy attribute access.
    # Importing ``guardrail`` at module load pulls in ``litellm``; keep that
    # deferred so importing the package stays cheap.
    if name in __all__:
        from . import guardrail as _guardrail

        value = getattr(_guardrail, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module 'litellm_guardrail_secret_mask' has no attribute {name!r}")
