"""``async_post_call_success_hook``: masking non-streaming responses."""

from __future__ import annotations

import pytest

from tests.conftest import (
    SAMPLE_SECRET,
    FakeScanner,
    ModelResponse,
    build_guardrail,
    chat_request,
    make_finding,
)

pytestmark = pytest.mark.asyncio


async def test_masks_response_content() -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    response = ModelResponse([f"your key is {SAMPLE_SECRET}"])
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    assert SAMPLE_SECRET not in response.choices[0].message.content
    assert "[REDACTED:generic-api-key]" in response.choices[0].message.content


async def test_clean_response_untouched() -> None:
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")
    response = ModelResponse(["all good here"])
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    assert response.choices[0].message.content == "all good here"


async def test_dict_response_supported() -> None:
    """The proxy hands the guardrail objects, but dicts appear in direct use."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    response = {"choices": [{"message": {"content": f"leaked {SAMPLE_SECRET}"}}]}
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    assert SAMPLE_SECRET not in response["choices"][0]["message"]["content"]


async def test_input_only_scope_skips_response() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, scan_scope="input")
    data = chat_request("hello")
    response = ModelResponse([f"leaked {SAMPLE_SECRET}"])
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    assert SAMPLE_SECRET in response.choices[0].message.content
    assert scanner.calls == []


async def test_multiple_choices_masked() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner)
    data = chat_request("hello")
    response = ModelResponse([f"a {SAMPLE_SECRET}", f"b {SAMPLE_SECRET}"])
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    for choice in response.choices:
        assert SAMPLE_SECRET not in choice.message.content
    # One scan across all choices, not one per choice.
    assert len(scanner.calls) == 1


async def test_empty_response_is_noop() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner)
    data = chat_request("hello")
    response = ModelResponse([""])
    await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=None, response=response)
    assert scanner.calls == []


async def test_returns_response_object() -> None:
    """The hook must return the response: litellm uses the return value."""
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")
    response = ModelResponse(["ok"])
    result = await guardrail.async_post_call_success_hook(
        data=data, user_api_key_dict=None, response=response
    )
    assert result is response
