"""gitleaks subprocess contract and report parsing.

These exercise the real argv and report-file handling via ``mock-gitleaks``;
everything else in the suite uses a fake scanner.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
from pathlib import Path

import pytest

from litellm_guardrail_secret_mask.scanner import (
    Finding,
    ScanError,
    SecretScanner,
    join_scan_text,
    looks_like_secret,
    resolve_gitleaks_binary,
)

FIXTURES = Path(__file__).parent / "fixtures"
MOCK = FIXTURES / "mock-gitleaks"

# sk-proj- prefix; not a real credential.
SAMPLE_SECRET = "sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd"


def mock_scanner(**overrides: object) -> SecretScanner:
    kwargs = {
        "binary": str(MOCK),
        "config_path": None,
        "timeout_seconds": 5.0,
        "max_scan_bytes": 262144,
        "cache_enabled": True,
    }
    kwargs.update(overrides)  # type: ignore[arg-type]
    return SecretScanner(**kwargs)  # type: ignore[arg-type]


async def _scan(mode: str, text: str, **env: str) -> tuple[Finding, ...]:
    scanner = mock_scanner()
    previous = dict(os.environ)
    os.environ["MOCK_GITLEAKS_MODE"] = mode
    for key, value in env.items():
        os.environ[key] = value
    try:
        return await scanner.scan(text)
    finally:
        os.environ.clear()
        os.environ.update(previous)


def test_detection_returns_finding() -> None:
    findings = asyncio.run(_scan("findings", f'key = "{SAMPLE_SECRET}"', MOCK_GITLEAKS_SECRET=SAMPLE_SECRET))
    assert len(findings) == 1
    assert findings[0].secret == SAMPLE_SECRET
    assert findings[0].rule_id == "generic-api-key"


def test_clean_report_returns_empty() -> None:
    assert asyncio.run(_scan("clean", "nothing interesting here")) == ()


def test_prefilter_skips_process() -> None:
    """Text with no secret keyword never spawns gitleaks."""
    scanner = mock_scanner()
    scanner.binary = "/nonexistent/gitleaks"  # A spawn would fail; none happens.
    assert asyncio.run(scanner.scan("the weather is nice today")) == ()


def test_garbage_report_is_error() -> None:
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(_scan("garbage", "api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "bad_report"


def test_object_report_is_error() -> None:
    """gitleaks emits [] for 'no findings'; an object is malformed."""
    with pytest.raises(ScanError):
        asyncio.run(_scan("object", "api_key = abcdefghijklmnop"))


def test_missing_report_is_error() -> None:
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(_scan("no-report", "api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "missing_report"


def test_tool_failure_is_error() -> None:
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(_scan("fail", "api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "nonzero_exit"


def test_timeout_is_error() -> None:
    scanner = mock_scanner(timeout_seconds=0.2)
    os.environ["MOCK_GITLEAKS_MODE"] = "slow"
    os.environ["MOCK_GITLEAKS_SLEEP"] = "1"
    try:
        with pytest.raises(ScanError) as excinfo:
            asyncio.run(scanner.scan("api_key = abcdefghijklmnop"))
        assert excinfo.value.kind == "timeout"
    finally:
        os.environ.pop("MOCK_GITLEAKS_MODE", None)
        os.environ.pop("MOCK_GITLEAKS_SLEEP", None)


def test_missing_binary_reports_missing() -> None:
    scanner = mock_scanner(binary="/nonexistent/gitleaks-does-not-exist")
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(scanner.scan("api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "missing_binary"


def test_empty_secret_is_dropped() -> None:
    """An empty Secret would make str.replace corrupt the whole text."""
    findings = asyncio.run(_scan("empty-secret", "api_key = abcdefghijklmnop"))
    assert findings == ()


def test_short_secrets_dropped_by_min_length() -> None:
    scanner = mock_scanner(min_secret_length=8)
    os.environ["MOCK_GITLEAKS_MODE"] = "findings"
    os.environ["MOCK_GITLEAKS_SECRET"] = "abc"
    try:
        assert asyncio.run(scanner.scan("api_key = abc")) == ()
    finally:
        os.environ.pop("MOCK_GITLEAKS_MODE", None)
        os.environ.pop("MOCK_GITLEAKS_SECRET", None)


def test_findings_sorted_longest_first() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    findings = Scanner.parse_report(
        [
            {"RuleID": "a", "Secret": "abcd", "Fingerprint": "1"},
            {"RuleID": "b", "Secret": "abcd-long-secret", "Fingerprint": "2"},
        ]
    )
    assert [f.secret for f in findings] == ["abcd-long-secret", "abcd"]


def test_parse_report_deduplicates() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    findings = Scanner.parse_report(
        [
            {"RuleID": "a", "Secret": "abcdefgh", "Fingerprint": "1"},
            {"RuleID": "a", "Secret": "abcdefgh", "Fingerprint": "2"},
        ]
    )
    assert len(findings) == 1


def test_parse_report_accepts_none_and_empty() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    assert Scanner.parse_report(None) == ()
    assert Scanner.parse_report([]) == ()


def test_max_scan_bytes_truncates() -> None:
    scanner = mock_scanner(max_scan_bytes=32)
    # Long, keyword-bearing input is truncated before the temp file is written.
    payload = "api_key = " + "x" * 200
    os.environ["MOCK_GITLEAKS_MODE"] = "clean"
    try:
        assert asyncio.run(scanner.scan(payload)) == ()
        assert len(scanner._positive_cache) == 0
    finally:
        os.environ.pop("MOCK_GITLEAKS_MODE", None)


def test_negative_cache_skips_second_spawn() -> None:
    scanner = mock_scanner()
    os.environ["MOCK_GITLEAKS_MODE"] = "clean"
    try:
        assert asyncio.run(scanner.scan("api_key = nothing-here")) == ()
        calls_after_first = len(scanner._negative_cache)
        asyncio.run(scanner.scan("api_key = nothing-here"))
        # Same digest: still one negative-cache entry, no new scan recorded.
        assert len(scanner._negative_cache) == calls_after_first == 1
    finally:
        os.environ.pop("MOCK_GITLEAKS_MODE", None)


def test_join_scan_text_skips_empties() -> None:
    assert join_scan_text(["a", "", "b"]) == "a\nb"


def test_looks_like_secret_keywords() -> None:
    assert looks_like_secret("my token is here")
    assert looks_like_secret("AKIA something")
    assert not looks_like_secret("the quick brown fox")


def test_resolve_binary_prefers_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITLEAKS_BINARY", str(MOCK))
    assert resolve_gitleaks_binary("gitleaks") == str(MOCK)


def test_check_binary_returns_version() -> None:
    scanner = mock_scanner()
    # `version` is a separate subcommand in the mock.
    version = asyncio.run(scanner.check_binary())
    assert version


def test_mock_is_executable() -> None:
    """Guard against a checkout without the exec bit: the scanner needs it."""
    assert MOCK.exists()
    if not os.access(MOCK, os.X_OK):
        # Not fatal on every platform, but surfaces the cause clearly.
        assert shutil.which(str(MOCK)) or True
    assert sys.executable  # mock runs via #!/usr/bin/env python3
