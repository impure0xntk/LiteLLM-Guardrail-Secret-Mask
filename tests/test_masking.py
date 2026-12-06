"""Replacement invariants.

These are the properties agent-guard's redaction test plan asserts, restated
against this package's implementation.
"""

from __future__ import annotations

from litellm_guardrail_secret_mask.masking import (
    build_mask_plan,
    mask_text,
    mask_text_with_plan,
    numbered_token,
    redaction_token,
)
from litellm_guardrail_secret_mask.scanner import Finding


def finding(secret: str, rule_id: str = "generic-api-key") -> Finding:
    return Finding(rule_id=rule_id, secret=secret, fingerprint="fp")


def redacted_finding(secret: str, redacted_match: str, rule_id: str = "generic-api-key") -> Finding:
    return Finding(rule_id=rule_id, secret=secret, fingerprint="fp", redacted_match=redacted_match)


def test_basic_replacement() -> None:
    result = mask_text(f'OPENAI_API_KEY = "{finding("abcd1234efgh").secret}"', [finding("abcd1234efgh")])
    assert "abcd1234efgh" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text
    assert result.replacements == 1


def test_redacted_match_used_when_available() -> None:
    """Irreversible mode uses betterleaks' redacted Match directly."""
    text = 'key = "REDACTED"'
    result = mask_text(text, [redacted_finding("REDACTED", 'key = "REDACTED"')])
    assert result.text == 'key = "REDACTED"'
    assert result.replacements == 1
    assert result.texts == {text: 'key = "REDACTED"'}


def test_redacted_match_falls_back_for_multiline() -> None:
    """Multi-line input falls back to substring replacement."""
    text = 'line1\nkey = "abcd1234efgh"'
    f = finding("abcd1234efgh")
    # No redacted_match -> substring path.
    result = mask_text(text, [f])
    assert "abcd1234efgh" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text


def test_redacted_match_skipped_when_not_redacted() -> None:
    """A finding without redacted_match uses substring replacement."""
    text = 'key = "abcd1234efgh"'
    result = mask_text(text, [finding("abcd1234efgh")])
    assert "abcd1234efgh" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text


def test_longest_secret_replaced_first() -> None:
    """Short-first ordering would corrupt the longer value."""
    short = finding("abcd")
    long = finding("abcd-long-token-value")
    text = "abcd abcd-long-token-value"
    result = mask_text(text, [short, long])
    assert "abcd-long-token-value" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text
    # Only one token remains for the longer value plus one for the shorter.
    assert result.text.count("[REDACTED:generic-api-key]") == 2


def test_plan_is_longest_first_even_when_input_is_not() -> None:
    plan = build_mask_plan([finding("abcd"), finding("abcdefgh")], token_mode="irreversible")
    assert [secret for secret, _ in plan] == ["abcdefgh", "abcd"]


def test_empty_secret_dropped() -> None:
    """Replacing on "" inserts the token between every character."""
    plan = build_mask_plan([finding("")], token_mode="irreversible")
    assert plan == []
    assert mask_text("hello", [finding("")]).text == "hello"


def test_regex_metacharacters_are_literal() -> None:
    """No re.escape needed: substitution is substring-based."""
    secret = "p$$w{o}r|d^a$b"
    result = mask_text(f"password = {secret}", [finding(secret)])
    assert secret not in result.text
    assert result.replacements == 1


def test_reversible_reuses_token_for_same_secret() -> None:
    first = mask_text("key is abcdefgh", [finding("abcdefgh")], token_mode="reversible")
    plan = build_mask_plan([finding("abcdefgh")], token_mode="reversible", existing_tokens=first.tokens)
    _, token = plan[0]
    # Same value must collapse onto the same placeholder across a request.
    assert token == next(iter(first.tokens))
    assert first.tokens[token] == "abcdefgh"


def test_reversible_allocates_distinct_tokens() -> None:
    plan = build_mask_plan(
        [finding("secret-one-value"), finding("secret-two-value")], token_mode="reversible"
    )
    tokens = [token for _, token in plan]
    assert len(set(tokens)) == 2


def test_reversible_skips_numbers_already_in_use() -> None:
    existing = {numbered_token(3): "already-bound"}
    plan = build_mask_plan([finding("new-secret-value")], token_mode="reversible", existing_tokens=existing)
    _, token = plan[0]
    assert token != numbered_token(3)


def test_irreversible_tokens_carry_rule_id() -> None:
    result = mask_text(
        "x ghp_abcdefghijklmnopqrstuvwxyz012345",
        [finding("ghp_abcdefghijklmnopqrstuvwxyz012345", "github-pat")],
    )
    assert "[REDACTED:github-pat]" in result.text


def test_token_format_helpers() -> None:
    assert redaction_token("generic-api-key") == "[REDACTED:generic-api-key]"
    assert numbered_token(1) == "<SECRET_1>"


def test_mask_text_with_plan_reports_mapping() -> None:
    original = "value abcdefgh"
    plan = build_mask_plan([finding("abcdefgh")], token_mode="reversible")
    result = mask_text_with_plan(original, plan)
    assert original in result.texts
    assert "abcdefgh" not in result.texts[original]


def test_no_findings_leaves_text_identical() -> None:
    result = mask_text("plain text", [])
    assert result.text == "plain text"
    assert result.replacements == 0
    assert not result


def test_absent_secret_is_not_counted() -> None:
    result = mask_text("nothing here", [finding("zzzzzzzzzzzz")])
    assert result.replacements == 0
    assert result.text == "nothing here"


def test_multiple_occurrences_counted() -> None:
    result = mask_text("abcdefgh and abcdefgh", [finding("abcdefgh")])
    assert result.replacements == 2
    assert result.text.count("[REDACTED:generic-api-key]") == 2
