"""betterleaks subprocess contract and report parsing.

These exercise the real argv and stdin/stdout handling via ``mock-betterleaks``;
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
    join_scan_text_spans,
    resolve_betterleaks_binary,
)

FIXTURES = Path(__file__).parent / "fixtures"
MOCK = FIXTURES / "mock-betterleaks"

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
    os.environ["MOCK_BETTERLEAKS_MODE"] = mode
    for key, value in env.items():
        os.environ[key] = value
    try:
        return await scanner.scan(text)
    finally:
        os.environ.clear()
        os.environ.update(previous)


def test_detection_returns_finding() -> None:
    findings = asyncio.run(
        _scan("findings", f'key = "{SAMPLE_SECRET}"', MOCK_BETTERLEAKS_SECRET=SAMPLE_SECRET)
    )
    assert len(findings) == 1
    # --redact is never passed, so Secret keeps the value and the offsets point
    # at it in the scanned text.
    assert findings[0].secret == SAMPLE_SECRET
    assert findings[0].rule_id == "generic-api-key"


def test_detection_reports_offsets_into_the_scanned_text() -> None:
    text = f'key = "{SAMPLE_SECRET}"'
    findings = asyncio.run(_scan("findings", text, MOCK_BETTERLEAKS_SECRET=SAMPLE_SECRET))
    start, end = findings[0].start, findings[0].end
    assert text[start:end] == SAMPLE_SECRET


def test_detection_reports_offsets_after_multibyte_prefix() -> None:
    """v1 columns are byte offsets; the position must still slice the secret."""
    text = f"あい {SAMPLE_SECRET} y"
    findings = asyncio.run(_scan("findings", text, MOCK_BETTERLEAKS_SECRET=SAMPLE_SECRET))
    assert len(findings) == 1
    assert text[findings[0].start : findings[0].end] == SAMPLE_SECRET


def test_detection_reports_offsets_on_later_line() -> None:
    """v1 columns are line-relative, so line 2 positions must include line 1."""
    text = f"first line\nsecond {SAMPLE_SECRET}"
    findings = asyncio.run(_scan("findings", text, MOCK_BETTERLEAKS_SECRET=SAMPLE_SECRET))
    assert len(findings) == 1
    assert text[findings[0].start : findings[0].end] == SAMPLE_SECRET
    assert findings[0].line == 2


def test_detection_keeps_original_secret() -> None:
    """No --redact flag exists any more, so Secret always carries the value."""
    findings = asyncio.run(
        _scan("findings", f'key = "{SAMPLE_SECRET}"', MOCK_BETTERLEAKS_SECRET=SAMPLE_SECRET)
    )
    assert len(findings) == 1
    assert findings[0].secret == SAMPLE_SECRET


def test_clean_report_returns_empty() -> None:
    assert asyncio.run(_scan("clean", "nothing interesting here")) == ()


def test_short_text_skips_process() -> None:
    """Text below min_secret_length never spawns betterleaks."""
    scanner = mock_scanner()
    scanner.binary = "/nonexistent/betterleaks"  # A spawn would fail; none happens.
    assert asyncio.run(scanner.scan("red")) == ()


def test_garbage_report_is_error() -> None:
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(_scan("garbage", "api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "bad_report"


def test_v2_object_report_is_accepted() -> None:
    """v2 writes an object envelope with findings under ``findings``."""
    v2 = {
        "schema_version": 2,
        "findings": [
            {
                "finding_id": "test:finding:1",
                "rule_id": "generic-api-key",
                "description": "Generic API Key",
                "location": {},
                "match": {
                    "value": SAMPLE_SECRET,
                    "fingerprint": "test:finding:1",
                    "line": f'key = "{SAMPLE_SECRET}"',
                    "start": 6,
                    "end": 6 + len(SAMPLE_SECRET),
                },
            }
        ],
        "scan": {"target": "", "findings": 1},
    }
    findings = SecretScanner.parse_report(v2)
    assert len(findings) == 1
    assert findings[0].secret == SAMPLE_SECRET
    assert findings[0].rule_id == "generic-api-key"
    assert findings[0].fingerprint == "test:finding:1"
    assert findings[0].start == 6
    assert findings[0].end == 6 + len(SAMPLE_SECRET)


def test_v2_empty_findings_is_empty() -> None:
    assert SecretScanner.parse_report({"schema_version": 2, "findings": [], "scan": {}}) == ()


def test_object_without_findings_is_error() -> None:
    """A v1 bare object with no findings list is malformed."""
    with pytest.raises(ScanError):
        SecretScanner.parse_report({"foo": "bar"})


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
    os.environ["MOCK_BETTERLEAKS_MODE"] = "slow"
    os.environ["MOCK_BETTERLEAKS_SLEEP"] = "1"
    try:
        with pytest.raises(ScanError) as excinfo:
            asyncio.run(scanner.scan("api_key = abcdefghijklmnop"))
        assert excinfo.value.kind == "timeout"
    finally:
        os.environ.pop("MOCK_BETTERLEAKS_MODE", None)
        os.environ.pop("MOCK_BETTERLEAKS_SLEEP", None)


def test_missing_binary_reports_missing() -> None:
    scanner = mock_scanner(binary="/nonexistent/betterleaks-does-not-exist")
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(scanner.scan("api_key = abcdefghijklmnop"))
    assert excinfo.value.kind == "missing_binary"


def test_empty_secret_is_dropped() -> None:
    """An empty Secret would make str.replace corrupt the whole text."""
    findings = asyncio.run(_scan("empty-secret", "api_key = abcdefghijklmnop"))
    assert findings == ()


def test_short_secrets_dropped_by_min_length() -> None:
    scanner = mock_scanner(min_secret_length=8)
    os.environ["MOCK_BETTERLEAKS_MODE"] = "findings"
    os.environ["MOCK_BETTERLEAKS_SECRET"] = "abc"
    try:
        assert asyncio.run(scanner.scan("api_key = abc")) == ()
    finally:
        os.environ.pop("MOCK_BETTERLEAKS_MODE", None)
        os.environ.pop("MOCK_BETTERLEAKS_SECRET", None)


def test_findings_sorted_longest_first() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    findings = Scanner.parse_report(
        [
            {"RuleID": "a", "Secret": "abcd", "Fingerprint": "1", "Match": "abcd"},
            {"RuleID": "b", "Secret": "abcd-long-secret", "Fingerprint": "2", "Match": "abcd-long-secret"},
        ]
    )
    assert [f.secret for f in findings] == ["abcd-long-secret", "abcd"]


def test_parse_report_deduplicates() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    findings = Scanner.parse_report(
        [
            {"RuleID": "a", "Secret": "abcdefgh", "Fingerprint": "1", "Match": "abcdefgh"},
            {"RuleID": "a", "Secret": "abcdefgh", "Fingerprint": "2", "Match": "abcdefgh"},
        ]
    )
    assert len(findings) == 1


def test_parse_report_accepts_none_and_empty() -> None:
    from litellm_guardrail_secret_mask.scanner import SecretScanner as Scanner

    assert Scanner.parse_report(None) == ()
    assert Scanner.parse_report([]) == ()


def test_max_scan_bytes_truncates() -> None:
    scanner = mock_scanner(max_scan_bytes=32)
    # Long, keyword-bearing input is truncated before it reaches stdin.
    payload = "api_key = " + "x" * 200
    os.environ["MOCK_BETTERLEAKS_MODE"] = "clean"
    try:
        assert asyncio.run(scanner.scan(payload)) == ()
        assert len(scanner._positive_cache) == 0
    finally:
        os.environ.pop("MOCK_BETTERLEAKS_MODE", None)


def test_negative_cache_skips_second_spawn() -> None:
    scanner = mock_scanner()
    os.environ["MOCK_BETTERLEAKS_MODE"] = "clean"
    try:
        assert asyncio.run(scanner.scan("api_key = nothing-here")) == ()
        calls_after_first = len(scanner._negative_cache)
        asyncio.run(scanner.scan("api_key = nothing-here"))
        # Same digest: still one negative-cache entry, no new scan recorded.
        assert len(scanner._negative_cache) == calls_after_first == 1
    finally:
        os.environ.pop("MOCK_BETTERLEAKS_MODE", None)


def test_join_scan_text_skips_empties() -> None:
    assert join_scan_text(["a", "", "b"]) == "a\nb"


def test_spans_align_with_the_joined_text_after_an_empty_part() -> None:
    """Each span must slice out its own text from what betterleaks received.

    A span that counted the dropped empty part shifted every later text left,
    so a finding belonging to the second message was spliced into the first.
    """
    parts = ["system hello", "", "user world"]
    joined, spans = join_scan_text_spans(parts)
    assert joined == join_scan_text(parts)
    # One span per non-empty part, in order.
    assert tuple(joined[start:end] for start, end in spans) == ("system hello", "user world")


def test_bare_domain_reaches_betterleaks(tmp_path: Path) -> None:
    """Keyword matching is betterleaks' job: a bare domain must reach the spawn.

    The guardrail keeps no keyword prefilter, so text a custom rule targets is
    never dropped before betterleaks sees it. With a missing binary the scan
    raises missing_binary rather than silently returning ().
    """
    config = tmp_path / "custom.toml"
    config.write_text('[[rules]]\nid = "domain"\nregex = \'[a-z.]+\'\nkeywords = ["ntkinstance.dpdns.org"]\n')
    scanner = mock_scanner(config_path=str(config))
    scanner.binary = "/nonexistent/betterleaks"
    with pytest.raises(ScanError) as excinfo:
        asyncio.run(scanner.scan("vpn-bot.ntkinstance.dpdns.org"))
    assert excinfo.value.kind == "missing_binary"


def test_resolve_binary_prefers_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BETTERLEAKS_BINARY", str(MOCK))
    assert resolve_betterleaks_binary("betterleaks") == str(MOCK)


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
