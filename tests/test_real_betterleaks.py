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
from litellm_guardrail_secret_mask.scanner import SecretScanner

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


MIXED = "10.0.0.1 192.168.10.1 172.20.10.1 vpn-bot.example.com"


def test_real_masks_internal_addresses_and_domain() -> None:
    """Regression: every internal address on one line must be masked.

    The bundled config carries private-ipv4 and internal-domain rules, and the
    Python layer must not drop text a rule targets before betterleaks sees it.
    """
    masked = mask_via_hook(MIXED)
    for secret in ("10.0.0.1", "192.168.10.1", "172.20.10.1", "vpn-bot.example.com"):
        assert secret not in masked
    assert masked.count("[REDACTED:") == 4


MULTIPLE_SECRETS = (
    "aws=[REDACTED:AWS key] github=[REDACTED:API key param] office=10.0.0.1 server=vpn-bot.example.com"
)


def test_real_masks_multiple_distinct_secrets_in_one_prompt() -> None:
    """Every distinct secret in one prompt is redacted by the real scanner.

    The bundled ruleset reports several findings for one joined scan target;
    each must splice to its own placeholder and none may survive, including
    the ones after the first. The values are the shapes the existing suite
    already proves the bundled rules match: an AWS access key id, a GitHub
    token, a private IPv4 address and the internal domain.
    """
    masked = mask_via_hook(MULTIPLE_SECRETS)
    for secret in (
        AWS_KEY,
        GITHUB_TOKEN,
        "10.0.0.1",
        "vpn-bot.example.com",
    ):
        assert secret not in masked
    assert "[REDACTED:" in masked
    assert masked.count("[REDACTED:") == 4
    assert masked.startswith("aws=")
    assert " office=" in masked


MULTILINE_MULTIBYTE_PROMPT = (
    "接続情報です。\n"
    f"日本語: OpenAIキーは{SAMPLE_SECRET}です。\n"
    f"GitHubトークンは{GITHUB_TOKEN}で、社内アドレスは10.0.0.1です。\n"
    f"サーバーはvpn-bot.example.comです。AWSキーは{AWS_KEY}です。\n"
)


def test_real_masks_multibyte_multiline_multiple_secrets() -> None:
    """Multibyte prefixes, multiple secrets and multiple lines together.

    Regression combination for the byte-column bug: the v1 columns are
    line-relative UTF-8 byte offsets, so a Japanese prefix on line 2 shifts
    every later byte column past its character offset. With five findings
    spread over three lines, a character-offset reading splices each one off
    its secret (or drops it) and verify then blocks the whole prompt. The
    hook is called directly, so a GuardrailRaisedException fails the test.

    Expected placeholders are named by the rule that fired; surrounding
    Japanese text and line breaks must survive unchanged.
    """
    masked = mask_via_hook(MULTILINE_MULTIBYTE_PROMPT)
    for secret in (
        SAMPLE_SECRET,
        GITHUB_TOKEN,
        AWS_KEY,
        "10.0.0.1",
        "vpn-bot.example.com",
    ):
        assert secret not in masked
    assert masked.count("[REDACTED:") == 5
    assert "[REDACTED:openai-api-key]" in masked
    assert "[REDACTED:github-pat]" in masked
    assert "[REDACTED:private-ipv4]" in masked
    assert "[REDACTED:internal-domain]" in masked
    assert "[REDACTED:aws-access-token]" in masked
    lines = masked.splitlines()
    assert len(lines) == 4
    assert lines[0] == "接続情報です。"
    assert lines[1].startswith("日本語: OpenAIキーは")
    assert lines[1].endswith("です。")
    assert "社内アドレスは" in lines[2]
    assert lines[3].startswith("サーバーは")
    assert "AWSキーは" in lines[3]


def test_real_masks_ipv4_after_multibyte_prefix() -> None:
    """betterleaks columns are byte offsets; a Japanese prefix must not shift the mask.

    Regression: the v1 StartColumn/EndColumn were read as character offsets,
    so a multibyte prefix moved the splice off the secret, the finding was
    silently dropped, and verify blocked the whole response. The hook is
    called directly here, so a GuardrailRaisedException fails the test
    instead of being masked by the harness.
    """
    masked = mask_via_hook("アドレスは10.0.0.1です")
    assert "10.0.0.1" not in masked
    assert "[REDACTED:private-ipv4]" in masked


def test_real_streaming_masks_iblock_after_multibyte_prefix() -> None:
    """今回の例外経路: streaming応答でも非ASCII文脈のIPv4を例外なくマスクする。"""
    from tests.conftest import StreamChunk

    async def gen():
        yield StreamChunk("アドレスは10.0.0.1です")

    guardrail = SecretMaskGuardrail(
        guardrail_name="secret-mask-e2e",
        event_hook=["pre_call", "post_call"],
        default_on=True,
        verify_after_mask=True,
    )
    data = {"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]}

    async def collect() -> str:
        parts = [
            c.choices[0].delta.content
            async for c in guardrail.async_post_call_streaming_iterator_hook(None, gen(), data)
        ]
        return "".join(p or "" for p in parts)

    masked = asyncio.run(collect())
    assert "10.0.0.1" not in masked
    assert "[REDACTED:private-ipv4]" in masked


def test_real_masks_domain_after_multibyte_prefix() -> None:
    masked = mask_via_hook("パスワード vpn-bot.example.com")
    assert "example.com" not in masked


def test_real_masks_secret_on_later_line_after_multibyte_prefix() -> None:
    """v1 columns are line-relative: a secret on line 2 sits at a small column."""
    masked = mask_via_hook(f"1行目です\nアドレスは{SAMPLE_SECRET}です")
    assert SAMPLE_SECRET not in masked
    assert "[REDACTED:" in masked


def test_real_scanner_positions_finding_inside_multibyte_line() -> None:
    """The converted offsets must slice the secret out of the scanned text."""
    text = "あい sk-abcd1234 y"
    findings = SecretScanner.parse_report(
        [
            {
                "RuleID": "x",
                "Secret": "sk-abcd1234",
                "Fingerprint": "1",
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 8,
                "EndColumn": 18,
            }
        ],
        scanned_text=text,
    )
    assert len(findings) == 1
    assert text[findings[0].start : findings[0].end] == "sk-abcd1234"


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
