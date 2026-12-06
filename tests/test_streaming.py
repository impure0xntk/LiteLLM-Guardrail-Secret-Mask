"""``async_post_call_streaming_iterator_hook``: masking SSE chunks.

The failure a per-chunk scan cannot catch is a secret split across a chunk
boundary, so buffering to a frame edge is the behaviour under test here.
"""

from __future__ import annotations

import pytest

from litellm_guardrail_secret_mask.scanner import ScanError
from tests.conftest import (
    SAMPLE_SECRET,
    FakeScanner,
    StreamChunk,
    build_guardrail,
    chat_request,
    make_finding,
)

pytestmark = pytest.mark.asyncio


async def chunks(*contents: str | None):
    for content in contents:
        yield StreamChunk(content)


async def test_masks_streamed_secret() -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    stream = chunks(f"here is {SAMPLE_SECRET}\n")
    out = [
        chunk
        async for chunk in guardrail.async_post_call_streaming_iterator_hook(
            user_api_key_dict=None, response=stream, request_data=data
        )
    ]
    assert len(out) == 1
    assert SAMPLE_SECRET not in out[0].choices[0].delta.content
    assert "[REDACTED:generic-api-key]" in out[0].choices[0].delta.content


async def test_buffers_across_chunk_boundary() -> None:
    """`sk-proj-` in one chunk and its tail in the next must still be caught."""
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner)
    data = chat_request("hello")
    head, tail = SAMPLE_SECRET[:9], SAMPLE_SECRET[9:]
    stream = chunks(head, f"{tail}\n")
    out = [
        c
        async for c in guardrail.async_post_call_streaming_iterator_hook(
            user_api_key_dict=None, response=stream, request_data=data
        )
    ]
    # Buffered until the newline, then flushed as the chunk that ended it.
    text = "".join(c.choices[0].delta.content for c in out)
    assert SAMPLE_SECRET not in text
    assert "[REDACTED:generic-api-key]" in text
    assert any(SAMPLE_SECRET in call for call in scanner.calls)


async def test_trailing_text_without_newline_is_masked() -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    stream = chunks(f"tail {SAMPLE_SECRET}")
    scanner_guardrail = guardrail.scanner
    await _collect(guardrail, stream, data)
    assert isinstance(scanner_guardrail, FakeScanner)
    assert scanner_guardrail.calls  # a scan happened for the unterminated tail


async def test_trailing_frame_without_newline_is_delivered_masked() -> None:
    """The unterminated tail must reach the client masked, not be dropped."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    out = await _collect(guardrail, chunks(f"tail {SAMPLE_SECRET}"), data)
    text = "".join(c.choices[0].delta.content for c in out)
    assert SAMPLE_SECRET not in text
    assert text == "tail [REDACTED:generic-api-key]"


async def test_clean_trailing_frame_without_newline_is_delivered() -> None:
    """No finding: the tail still arrives, carried by a copy of its chunk."""
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")
    out = await _collect(guardrail, chunks("tail text"), data)
    text = "".join(c.choices[0].delta.content for c in out)
    assert text == "tail text"


async def test_trailing_frame_across_chunks_is_delivered_masked() -> None:
    """A tail split across chunks arrives whole on the copied carrier."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")
    head, tail = SAMPLE_SECRET[:9], SAMPLE_SECRET[9:]
    out = await _collect(guardrail, chunks(head, tail), data)
    text = "".join(c.choices[0].delta.content for c in out)
    assert SAMPLE_SECRET not in text
    assert "[REDACTED:generic-api-key]" in text


async def test_trailing_frame_verify_survivor_is_remasked_and_delivered() -> None:
    """Delivering the tail must not soften verify: a survivor is remasked."""
    guardrail = build_guardrail(
        scanner=FakeScanner((make_finding(),), verify_findings=(make_finding(),)),
        verify_after_mask=True,
    )
    data = chat_request("hello")
    out = await _collect(guardrail, chunks(f"tail {SAMPLE_SECRET}"), data)
    text = "".join(c.choices[0].delta.content for c in out)
    assert SAMPLE_SECRET not in text
    assert "[REDACTED:generic-api-key]" in text


async def _collect(guardrail, stream, data) -> list:
    return [
        c
        async for c in guardrail.async_post_call_streaming_iterator_hook(
            user_api_key_dict=None, response=stream, request_data=data
        )
    ]


async def test_oversized_buffer_blocks() -> None:
    """Deferred text beyond the ceiling is blocked, not flushed."""
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)), max_stream_buffer_bytes=16)
    data = chat_request("hello")
    # No newline anywhere and no configured finding: buffer keeps growing.
    stream = chunks("x" * 8, "y" * 8, "z" * 8)
    with pytest.raises(GuardrailRaisedException):
        await _collect(guardrail, stream, data)


async def test_clean_stream_passes_through() -> None:
    """No finding, no newline: full text still arrives before the finish chunk.

    Most OpenAI-compatible deltas carry no newline, so the whole reply used
    to sit in the buffer until the finish chunk -- and then ride it, where a
    client that stops at ``finish_reason`` discards it as an empty turn.
    """
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")
    out = await _collect(guardrail, chunks("hello ", "world"), data)
    text = "".join(c.choices[0].delta.content or "" for c in out)
    assert text == "hello world"
    assert all(c.choices[0].finish_reason is None for c in out)


async def test_finish_chunk_without_newline_delivers_text_before_finish() -> None:
    """Buffered text precedes the finish chunk; the finish chunk stays empty.

    The reported failure: newline-less deltas buffered to the end, the finish
    chunk (``finish_reason='stop'``, empty delta) became the flush carrier,
    and the client discarded everything at its terminator, seeing an empty
    turn.
    """
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")

    async def stream():
        yield StreamChunk("Hello ")
        yield StreamChunk("world")
        yield StreamChunk(None, finish_reason="stop")

    out = await _collect(guardrail, stream(), data)
    assert len(out) == 2
    assert out[0].choices[0].delta.content == "Hello world"
    assert out[0].choices[0].finish_reason is None
    assert out[-1].choices[0].finish_reason == "stop"
    assert not out[-1].choices[0].delta.content


async def test_finish_chunk_carrying_text_is_masked_and_stripped() -> None:
    """Text on the finish chunk itself is masked onto a carrier, never raw."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")

    async def stream():
        yield StreamChunk(f"tail {SAMPLE_SECRET}", finish_reason="stop")

    out = await _collect(guardrail, stream(), data)
    text = "".join(c.choices[0].delta.content or "" for c in out if c.choices[0].finish_reason is None)
    assert SAMPLE_SECRET not in text
    assert text == "tail [REDACTED:generic-api-key]"
    assert out[-1].choices[0].finish_reason == "stop"
    assert SAMPLE_SECRET not in (out[-1].choices[0].delta.content or "")
    assert not out[-1].choices[0].delta.content


async def test_non_text_chunk_flushes_before_it_without_carrying_text() -> None:
    """Usage/tool chunks must not become the carrier for buffered text."""
    guardrail = build_guardrail(scanner=FakeScanner(()))
    data = chat_request("hello")
    finish = StreamChunk(None, finish_reason="stop")

    async def stream():
        yield StreamChunk("buffered ")
        yield StreamChunk("text")
        yield finish

    out = await _collect(guardrail, stream(), data)
    assert out[0] is not finish
    assert out[0].choices[0].delta.content == "buffered text"
    assert out[0].choices[0].finish_reason is None
    assert out[-1].choices[0].finish_reason == "stop"


async def test_real_litellm_stream_types() -> None:
    """Real ``ModelResponseStream`` chunks: text lands on a finish-free carrier.

    litellm's ``Delta`` keeps ``content`` in ``__pydantic_extra__``, so a
    carrier that only passes the fake chunk's attribute check can still come
    back empty in ``model_dump`` -- which is what the SSE layer serializes.
    """
    from litellm.types.utils import Delta, ModelResponseStream, StreamingChoices

    def real(content: str | None, finish_reason: str | None = None) -> ModelResponseStream:
        return ModelResponseStream(
            choices=[StreamingChoices(index=0, delta=Delta(content=content), finish_reason=finish_reason)]
        )

    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request("hello")

    async def stream():
        yield real(f"head {SAMPLE_SECRET[:9]}")
        yield real(f"{SAMPLE_SECRET[9:]} tail")
        yield real(None, finish_reason="stop")

    out = await _collect(guardrail, stream(), data)
    dumped_text = "".join(
        (chunk.model_dump(exclude_none=True)["choices"][0].get("delta", {}).get("content") or "")
        for chunk in out
    )
    assert SAMPLE_SECRET not in dumped_text
    assert "tail" in dumped_text
    finishes = [c.choices[0].finish_reason for c in out]
    assert finishes[-1] == "stop"
    assert all(f is None for f in finishes[:-1])


async def test_streaming_disabled_passes_through() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, streaming=False)
    data = chat_request("hello")
    stream = chunks(f"secret {SAMPLE_SECRET}\n")
    out = await _collect(guardrail, stream, data)
    assert SAMPLE_SECRET in out[0].choices[0].delta.content
    assert scanner.calls == []


async def test_non_text_chunks_pass_through() -> None:
    """bytes chunks (Anthropic native SSE) are not safely decodable here."""
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))

    async def mixed():
        yield b"raw-bytes"
        yield StreamChunk("text\n")

    data = chat_request("hello")
    out = [
        c
        async for c in guardrail.async_post_call_streaming_iterator_hook(
            user_api_key_dict=None, response=mixed(), request_data=data
        )
    ]
    assert out[0] == b"raw-bytes"


async def test_stream_block_mode_raises() -> None:
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)), on_detection="block")
    data = chat_request("hello")
    stream = chunks(f"leak {SAMPLE_SECRET}\n")
    with pytest.raises(GuardrailRaisedException):
        await _collect(guardrail, stream, data)


async def test_stream_scan_error_blocks_by_default() -> None:
    from litellm.exceptions import GuardrailRaisedException

    guardrail = build_guardrail(
        scanner=FakeScanner(error=ScanError("timeout", kind="timeout")),
        scan_timeout_behavior="closed",
    )
    data = chat_request("hello")
    stream = chunks("anything\n")
    with pytest.raises(GuardrailRaisedException):
        await _collect(guardrail, stream, data)


async def test_stream_scan_error_can_fail_open() -> None:
    guardrail = build_guardrail(
        scanner=FakeScanner(error=ScanError("timeout", kind="timeout")),
        scan_timeout_behavior="open",
    )
    data = chat_request("hello")
    stream = chunks(f"anything {SAMPLE_SECRET}\n")
    out = await _collect(guardrail, stream, data)
    assert SAMPLE_SECRET in out[0].choices[0].delta.content


async def test_input_scope_skips_stream() -> None:
    scanner = FakeScanner((make_finding(),))
    guardrail = build_guardrail(scanner=scanner, scan_scope="input")
    data = chat_request("hello")
    stream = chunks(f"leak {SAMPLE_SECRET}\n")
    out = await _collect(guardrail, stream, data)
    assert SAMPLE_SECRET in out[0].choices[0].delta.content
    assert scanner.calls == []
