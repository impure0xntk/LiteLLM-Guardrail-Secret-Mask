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


def test_real_detection_keeps_surrounding_text() -> None:
    """Only the matched span is replaced, not the whole line."""
    masked = mask_via_hook(f"before {SAMPLE_SECRET} after")
    assert masked == "before [REDACTED:openai-api-key] after"


MIXED = "10.0.0.1 192.168.10.1 172.20.10.1 vpn-bot.ntkinstance.dpdns.org"


def test_real_masks_internal_addresses_and_domain() -> None:
    """Regression: every internal address on one line must be masked.

    The bundled config carries private-ipv4 and internal-domain rules, and the
    Python layer must not drop text a rule targets before betterleaks sees it.
    """
    masked = mask_via_hook(MIXED)
    for secret in ("10.0.0.1", "192.168.10.1", "172.20.10.1", "vpn-bot.ntkinstance.dpdns.org"):
        assert secret not in masked
    assert masked.count("[REDACTED:") == 4


def test_real_masks_ipv6() -> None:
    masked = mask_via_hook("printer at fd00::1 and link fe80::abcd")
    assert "fd00::1" not in masked
    assert "fe80::abcd" not in masked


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
