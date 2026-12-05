"""End-to-end masking against a real betterleaks binary.

Skipped when no binary is present so the default suite stays runnable. These
cover what the fake-scanner tests structurally cannot: whether the bundled
betterleaks.toml actually matches, and whether the allowlist reaches the real
pipeline instead of only its own unit tests.
"""

from __future__ import annotations

import asyncio
import os
import shutil

import pytest

from litellm_guardrail_secret_mask.guardrail import SecretMaskGuardrail

# Syntactically valid test values, not real credentials.
SAMPLE_SECRET = "sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd"
AWS_KEY = "AKIA3SDFGBHJUYTREWQ2"
GITHUB_TOKEN = "ghp_9pQrStUvWxYz1234567890abcdefghijklmn"

pytestmark = pytest.mark.skipif(
    shutil.which("betterleaks") is None and not os.environ.get("BETTERLEAKS_BINARY"),
    reason="betterleaks binary not installed",
)


def mask_via_hook(content: str) -> str:
    """Run the real pre-call hook over one prompt and return the masked text."""
    data = {"model": "gpt-5", "messages": [{"role": "user", "content": content}]}
    guardrail = SecretMaskGuardrail(
        guardrail_name="secret-mask-e2e",
        event_hook=["pre_call", "post_call"],
        default_on=True,
        verify_after_mask=True,
    )
    asyncio.run(guardrail.async_pre_call_hook({}, None, data, None))
    return data["messages"][0]["content"]


def test_real_detection_masks_secret() -> None:
    masked = mask_via_hook(f"my key is {SAMPLE_SECRET}")
    assert SAMPLE_SECRET not in masked
    assert "[REDACTED:" in masked


def test_real_scan_detects_aws_and_github_tokens() -> None:
    """The bundled ruleset, not just the generic one, must actually fire."""
    assert AWS_KEY not in mask_via_hook(f"aws {AWS_KEY}")
    assert GITHUB_TOKEN not in mask_via_hook(f"github {GITHUB_TOKEN}")


@pytest.mark.parametrize(
    "text",
    ["token = <your-api-key>", "password = changeme", "api_key: 0000000000"],
)
def test_placeholders_survive_real_scan(text: str) -> None:
    """An allowlisted candidate must not reach the replacement step."""
    assert mask_via_hook(text) == text
