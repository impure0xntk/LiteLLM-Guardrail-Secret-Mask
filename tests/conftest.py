"""Shared fixtures for the secret-mask guardrail tests.

Most tests never spawn real betterleaks: ``fake_scanner`` reports findings
directly, which keeps the suite fast and runnable in environments without the
binary. ``mock-betterleaks`` covers the subprocess contract (argv, report file,
exit code) that those tests stub out.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest

from litellm_guardrail_secret_mask.guardrail import SecretMaskGuardrail
from litellm_guardrail_secret_mask.scanner import Finding, ScanError, SecretScanner

# A realistic-looking OpenAI project key. Not a real credential; it exists only
# so tests can assert it disappeared from masked output.
SAMPLE_SECRET = "sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd"

SECOND_SECRET = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"

FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


class FakeScanner(SecretScanner):
    """Scanner that returns preset findings instead of spawning betterleaks.

    Counts scans so tests can assert the single-spawn-per-request optimization
    (a scan for the body plus one verification pass, not one per message).
    """

    def __init__(
        self,
        findings: tuple[Finding, ...] = (),
        error: ScanError | None = None,
        # Findings reported on verification passes: an empty default means
        # "masking succeeded", which is the normal case.
        verify_findings: tuple[Finding, ...] = (),
        verify_error: ScanError | None = None,
    ) -> None:
        super().__init__(binary="fake-betterleaks", cache_enabled=False)
        self.findings = findings
        self.error = error
        self.verify_findings = verify_findings
        self.verify_error = verify_error
        self.calls: list[str] = []

    async def scan(self, text: str) -> tuple[Finding, ...]:
        self.calls.append(text)
        # First call scans the body; subsequent calls are verification passes
        # over already-masked text, so they must not find anything again.
        if len(self.calls) > 1:
            if self.verify_error is not None:
                raise self.verify_error
            return self.verify_findings
        if self.error is not None:
            raise self.error
        return self.findings


def make_finding(
    secret: str = SAMPLE_SECRET,
    rule_id: str = "generic-api-key",
    start: int = -1,
    end: int = -1,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        secret=secret,
        fingerprint=f"{rule_id}:{secret[:4]}",
        start=start,
        end=end,
    )


def positioned_finding(text: str, secret: str, rule_id: str = "generic-api-key") -> Finding:
    """A finding with the offsets betterleaks would have reported for ``text``."""
    start = text.index(secret)
    return make_finding(secret=secret, rule_id=rule_id, start=start, end=start + len(secret))


@pytest.fixture
def fake_scanner() -> FakeScanner:
    return FakeScanner()


def build_guardrail(
    *,
    scanner: SecretScanner | None = None,
    **overrides: Any,
) -> SecretMaskGuardrail:
    """Construct a guardrail wired to a fake scanner by default."""
    scanner = scanner or FakeScanner()
    kwargs: dict[str, Any] = {
        "guardrail_name": "secret-mask-test",
        "event_hook": ["pre_call", "post_call"],
        "default_on": True,
        "scanner": scanner,
        "verify_after_mask": False,
        "audit_log_path": None,
    }
    kwargs.update(overrides)
    return SecretMaskGuardrail(**kwargs)


def chat_request(content: str, **extra: Any) -> dict[str, Any]:
    """Build a minimal /v1/chat/completions request body."""
    data: dict[str, Any] = {
        "model": "openrouter/anthropic/claude-sonnet-4.5",
        "messages": [{"role": "user", "content": content}],
    }
    data.update(extra)
    return data


def multipart_request(parts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "model": "gpt-5",
        "messages": [{"role": "user", "content": parts}],
    }


class Choice:
    __slots__ = ("message",)

    def __init__(self, content: str) -> None:
        self.message = Message(content)


class Message:
    __slots__ = ("content",)

    def __init__(self, content: str) -> None:
        self.content = content


class ModelResponse:
    """Minimal stand-in for litellm's ModelResponse."""

    __slots__ = ("choices",)

    def __init__(self, contents: list[str]) -> None:
        self.choices = [Choice(content) for content in contents]


class Delta:
    __slots__ = ("content",)

    def __init__(self, content: str | None) -> None:
        self.content = content


class StreamChoice:
    __slots__ = ("delta", "finish_reason")

    def __init__(self, content: str | None, finish_reason: str | None = None) -> None:
        self.delta = Delta(content)
        self.finish_reason = finish_reason


class StreamChunk:
    """Minimal stand-in for litellm's ModelResponseStream."""

    __slots__ = ("choices",)

    def __init__(self, content: str | None, finish_reason: str | None = None) -> None:
        self.choices = [StreamChoice(content, finish_reason=finish_reason)]


async def collect(agen: AsyncIterator[Any]) -> list[Any]:
    return [chunk async for chunk in agen]


def run(coro: Any) -> Any:
    return asyncio.run(coro)
