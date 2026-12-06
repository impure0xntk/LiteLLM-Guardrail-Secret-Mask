"""``async_pre_call_hook``: outbound masking."""

from __future__ import annotations

import pytest

from litellm_guardrail_secret_mask.guardrail import SecretMaskGuardrail
from litellm_guardrail_secret_mask.scanner import ScanError
from tests.conftest import (
    SAMPLE_SECRET,
    SECOND_SECRET,
    FakeScanner,
    build_guardrail,
    chat_request,
    make_finding,
    multipart_request,
    positioned_finding,
)

pytestmark = pytest.mark.asyncio


async def test_masks_plain_string_content() -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request(f"please use {SAMPLE_SECRET} for the call")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET not in data["messages"][0]["content"]
    assert "[REDACTED:generic-api-key]" in data["messages"][0]["content"]


async def test_leaves_clean_prompt_untouched() -> None:
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("explain diffing algorithms")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["messages"][0]["content"] == "explain diffing algorithms"


async def test_masks_every_message_in_one_scan() -> None:
    """One spawn per request, not one per message."""
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner)
    data = chat_request("first message")
    data["messages"] = [
        {"role": "system", "content": f"system has {SAMPLE_SECRET}"},
        {"role": "user", "content": f"user also repeats {SAMPLE_SECRET}"},
    ]
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET not in data["messages"][0]["content"]
    assert SAMPLE_SECRET not in data["messages"][1]["content"]
    # Body scan only: verification is off in build_guardrail.
    assert len(scanner.calls) == 1


async def test_masks_multiple_distinct_secrets_in_one_prompt() -> None:
    """Every secret in a single prompt is redacted, each with its own rule.

    The values repeat shapes the default scanner reports together: an API key,
    a second key value, and a bare IPv4 address. Offsets are rebased onto the
    joined scan target first (as the real scanner reports them), so this also
    pins the per-message splice against shifted positions.
    """
    first = f"openai {SAMPLE_SECRET}"
    second = f"github {SECOND_SECRET} office 10.0.0.1"
    joined = f"{first}\n{second}"
    scanner = FakeScanner(
        (
            positioned_finding(joined, SAMPLE_SECRET, "openai-api-key"),
            positioned_finding(joined, SECOND_SECRET, "github-pat"),
            positioned_finding(joined, "10.0.0.1", "private-ipv4"),
        )
    )
    guardrail = build_guardrail(scanner=scanner, verify_after_mask=True)
    data = chat_request("first message")
    data["messages"] = [
        {"role": "system", "content": first},
        {"role": "user", "content": second},
    ]
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["messages"][0]["content"] == "openai [REDACTED:openai-api-key]"
    assert data["messages"][1]["content"] == ("github [REDACTED:github-pat] office [REDACTED:private-ipv4]")
    joined_out = "\n".join(message["content"] for message in data["messages"])
    for secret in (SAMPLE_SECRET, SECOND_SECRET, "10.0.0.1"):
        assert secret not in joined_out
    assert joined_out.count("[REDACTED:") == 3


async def test_masks_text_parts_only() -> None:
    """image_url parts must be left alone: replacement corrupts base64."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = multipart_request(
        [
            {"type": "text", "text": f"attached: {SAMPLE_SECRET}"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}},
        ]
    )
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    parts = data["messages"][0]["content"]
    assert SAMPLE_SECRET not in parts[0]["text"]
    assert parts[1]["image_url"]["url"] == "data:image/png;base64,iVBORw0KGgo="


async def test_block_mode_raises() -> None:
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)), on_detection="block")
    data = chat_request(f"here {SAMPLE_SECRET}")
    with pytest.raises(GuardrailRaisedException):
        await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    # Nothing must be rewritten when the request is refused.
    assert SAMPLE_SECRET in data["messages"][0]["content"]


async def test_deny_rule_blocks_even_in_mask_mode() -> None:
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(
        scanner=FakeScanner((make_finding(secret=SECOND_SECRET, rule_id="private-key"),)),
        on_detection="mask",
        deny_rule_ids=["private-key"],
    )
    data = chat_request("-----BEGIN PRIVATE KEY-----")
    with pytest.raises(GuardrailRaisedException):
        await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)


async def test_scan_error_blocks_by_default() -> None:
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(
        scanner=FakeScanner(error=ScanError("betterleaks timed out", kind="timeout")),
        scan_timeout_behavior="closed",
    )
    data = chat_request(f"maybe {SAMPLE_SECRET}")
    with pytest.raises(GuardrailRaisedException):
        await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)


async def test_scan_error_can_fail_open() -> None:
    guardrail = build_guardrail(
        scanner=FakeScanner(error=ScanError("betterleaks timed out", kind="timeout")),
        scan_timeout_behavior="open",
    )
    data = chat_request(f"maybe {SAMPLE_SECRET}")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    # betterleaks never ran, so secrets presence is unknown; body is forwarded.
    assert data["messages"][0]["content"] == f"maybe {SAMPLE_SECRET}"


async def test_untargeted_model_skipped() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, target_models=["openrouter/*"])
    data = chat_request(f"secret {SAMPLE_SECRET}", model="openai/gpt-5")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET in data["messages"][0]["content"]
    assert scanner.calls == []


async def test_disabled_guardrail_skipped() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, enabled=False)
    data = chat_request(f"secret {SAMPLE_SECRET}")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET in data["messages"][0]["content"]


async def test_output_only_scope_skips_pre_call() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, scan_scope="output")
    data = chat_request(f"secret {SAMPLE_SECRET}")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET in data["messages"][0]["content"]
    assert scanner.calls == []


async def test_no_messages_is_noop() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner)
    data = {"model": "gpt-5"}
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert scanner.calls == []


async def test_verification_remasks_survivor_instead_of_blocking() -> None:
    """A surviving secret is remasked by value and the request is forwarded.

    Detection in mask mode means replace and forward: the verification
    re-scan reports the exact value that slipped the splice (for example a
    shifted offset), so it is replaced by value. Only an explicit block
    policy raises.
    """
    scanner = FakeScanner(
        (make_finding(),),
        verify_findings=(make_finding(secret="survivor-secret-value"),),
    )
    guardrail = build_guardrail(scanner=scanner, verify_after_mask=True)
    data = chat_request(f"secret {SAMPLE_SECRET} survivor-secret-value")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert "survivor-secret-value" not in data["messages"][0]["content"]
    assert "[REDACTED:generic-api-key]" in data["messages"][0]["content"]


async def test_reversible_stores_per_request_tokens() -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)), token_mode="reversible")
    data = chat_request(f"secret {SAMPLE_SECRET}")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    tokens = data["metadata"]["secret_tokens"]
    assert list(tokens.values()) == [SAMPLE_SECRET]
    assert "<SECRET_" in data["messages"][0]["content"]


async def test_default_on_is_set() -> None:
    """should_run_guardrail returns False without this, so hooks never fire."""
    guardrail: SecretMaskGuardrail = build_guardrail()
    assert guardrail.default_on is True


async def test_correlation_id_stored() -> None:
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello there")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["secret_mask_correlation_id"]


async def test_irreversible_splices_at_reported_offset() -> None:
    """Only the matched span is replaced; the rest of the line survives."""
    original = f'key = "{SAMPLE_SECRET}"'
    guardrail = build_guardrail(
        scanner=FakeScanner((positioned_finding(original, SAMPLE_SECRET),)),
        token_mode="irreversible",
    )
    data = chat_request(original)
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["messages"][0]["content"] == 'key = "[REDACTED:generic-api-key]"'
    assert SAMPLE_SECRET not in data["messages"][0]["content"]


async def test_irreversible_falls_back_without_offsets() -> None:
    """Findings without offsets use substring replacement."""
    guardrail = build_guardrail(
        scanner=FakeScanner((make_finding(),)),
        token_mode="irreversible",
    )
    data = chat_request(f"secret {SAMPLE_SECRET}")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert SAMPLE_SECRET not in data["messages"][0]["content"]
    assert "[REDACTED:generic-api-key]" in data["messages"][0]["content"]


async def test_each_message_spliced_at_its_own_offset() -> None:
    """Offsets are joined-body absolute; each message is spliced locally."""
    first = f"system {SAMPLE_SECRET}"
    second = f"user {SECOND_SECRET}"
    scanner = FakeScanner(
        (
            positioned_finding(f"{first}\n{second}", SAMPLE_SECRET),
            positioned_finding(f"{first}\n{second}", SECOND_SECRET, "github-pat"),
        )
    )
    guardrail = build_guardrail(scanner=scanner)
    data = chat_request("first message")
    data["messages"] = [
        {"role": "system", "content": first},
        {"role": "user", "content": second},
    ]
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["messages"][0]["content"] == "system [REDACTED:generic-api-key]"
    assert data["messages"][1]["content"] == "user [REDACTED:github-pat]"


async def test_domain_only_rule_text_is_masked() -> None:
    """Regression: a custom rule's target text must reach betterleaks.

    The guardrail keeps no keyword prefilter, so a bare domain that only a
    config-declared rule targets is scanned and spliced.
    """
    text = "vpn-bot.example.com"
    scanner = FakeScanner((positioned_finding(text, text, "internal-domain"),))
    guardrail = build_guardrail(scanner=scanner, token_mode="irreversible")
    data = chat_request(text)
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    assert data["messages"][0]["content"] == "[REDACTED:internal-domain]"
