"""Replacement invariants.

The Python layer decides nothing about what a secret is; these tests pin the one
thing it does do, which is splice a placeholder in exactly where betterleaks
reported a match.
"""

from __future__ import annotations

from litellm_guardrail_secret_mask.masking import (
    build_mask_plan,
    mask_text,
    mask_text_with_plan,
    numbered_token,
    redaction_token,
    splice_findings,
)
from litellm_guardrail_secret_mask.scanner import Finding


def finding(secret: str, rule_id: str = "generic-api-key", start: int = -1) -> Finding:
    end = start + len(secret) if start >= 0 else -1
    return Finding(rule_id=rule_id, secret=secret, fingerprint="fp", start=start, end=end)


def positioned(text: str, secret: str, rule_id: str = "generic-api-key") -> Finding:
    return finding(secret, rule_id, start=text.index(secret))


def test_basic_replacement() -> None:
    text = f'OPENAI_API_KEY = "{finding("abcd1234efgh").secret}"'
    result = mask_text(text, [positioned(text, "abcd1234efgh")])
    assert "abcd1234efgh" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text
    assert result.replacements == 1


def test_splice_keeps_surrounding_text() -> None:
    """The whole line used to be replaced by REDACTED; only the match is now."""
    text = "before 10.0.0.1 after"
    result = mask_text(text, [positioned(text, "10.0.0.1", "private-ipv4")])
    assert result.text == "before [REDACTED:private-ipv4] after"


def test_every_occurrence_reported_is_replaced() -> None:
    """Four findings on one line produce four placeholders, not one."""
    text = "10.0.0.1 192.168.10.1 172.20.10.1 vpn-bot.example.com"
    secrets = ["10.0.0.1", "192.168.10.1", "172.20.10.1", "vpn-bot.example.com"]
    findings = [positioned(text, secret, "private-ipv4") for secret in secrets]
    result = mask_text(text, findings)
    assert result.replacements == 4
    for secret in secrets:
        assert secret not in result.text
    assert result.text.count("[REDACTED:private-ipv4]") == 4


def test_multiple_distinct_secrets_all_replaced() -> None:
    """Distinct secrets in one prompt each become their own placeholder.

    Findings arrive reversed; an offset splice that applied them left to right
    would shift the later spans and leave a survivor. The surviving text
    between them must stay byte-for-byte intact. Each finding is positioned
    with ``text.index(secret, cursor)`` rather than ``text.index(secret)``:
    the local ``positioned`` helper finds the first occurrence, so reusing
    one helper value twice would hand both findings the first span.
    """
    secrets = [
        ("[REDACTED:API key param]", "openai-api-key"),
        ("[REDACTED:API key param]", "github-pat"),
        ("10.0.0.1", "private-ipv4"),
        ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws-secret-key"),
        ("vpn-bot.example.com", "internal-domain"),
    ]
    text = " | ".join(secret for secret, _ in secrets)
    findings: list[Finding] = []
    cursor = 0
    for secret, rule in secrets:
        start = text.index(secret, cursor)
        findings.append(
            Finding(rule_id=rule, secret=secret, fingerprint="fp", start=start, end=start + len(secret))
        )
        cursor = start + len(secret)
    findings.reverse()
    result = mask_text(text, findings)
    expected = " | ".join(f"[REDACTED:{rule}]" for _, rule in secrets)
    assert result.text == expected
    assert result.replacements == len(secrets)
    for secret, _ in secrets:
        assert secret not in result.text


def test_multibyte_multiline_multiple_secrets_all_replaced() -> None:
    """Multibyte prefixes, three lines and five secrets in one text.

    Character offsets are computed over the decoded text, so a finding on
    line 3 starts after every multibyte character on lines 1-2. Findings
    arrive reversed; the splice must still land each placeholder on its own
    secret and leave the Japanese text and line breaks untouched.
    """
    secrets = [
        ("[REDACTED:API key param]", "openai-api-key"),
        ("[REDACTED:API key param]", "github-pat"),
        ("10.0.0.1", "private-ipv4"),
        ("vpn-bot.example.com", "internal-domain"),
        ("[REDACTED:AWS key]", "aws-access-token"),
    ]
    text = (
        "接続情報です。\n"
        f"日本語: OpenAIキーは{secrets[0][0]}です。\n"
        f"GitHubトークンは{secrets[1][0]}で、社内アドレスは{secrets[2][0]}です。\n"
        f"サーバーは{secrets[3][0]}です。AWSキーは{secrets[4][0]}です。"
    )
    findings: list[Finding] = []
    cursor = 0
    for secret, rule in secrets:
        start = text.index(secret, cursor)
        findings.append(
            Finding(rule_id=rule, secret=secret, fingerprint="fp", start=start, end=start + len(secret))
        )
        cursor = start + len(secret)
    findings.reverse()
    result = mask_text(text, findings)
    expected = (
        "接続情報です。\n"
        "日本語: OpenAIキーは[REDACTED:openai-api-key]です。\n"
        "GitHubトークンは[REDACTED:github-pat]で、社内アドレスは[REDACTED:private-ipv4]です。\n"
        "サーバーは[REDACTED:internal-domain]です。AWSキーは[REDACTED:aws-access-token]です。"
    )
    assert result.text == expected
    assert result.replacements == len(secrets)
    for secret, _ in secrets:
        assert secret not in result.text


def test_repeated_value_replaced_only_where_reported() -> None:
    """A value occurring twice is spliced at its own offset, not globally."""
    text = "abcd1234 and abcd1234"
    result = mask_text(text, [positioned(text, "abcd1234")])
    assert result.text == "[REDACTED:generic-api-key] and abcd1234"


def test_offsets_that_do_not_match_fall_back_to_value_replacement() -> None:
    """A shifted offset must still mask the reported value, never leak it.

    The byte-column regression in betterleaks' v1 report made the splice miss
    the secret entirely; replacing the exact value needs no offset, so the
    mismatched finding falls back to value replacement instead of stopping
    the request.
    """
    text = "nothing to see abcd1234 here"
    result = mask_text(text, [finding("abcd1234", start=2)])
    assert "abcd1234" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text
    assert result.replacements == 1


def test_substring_fallback_without_offsets() -> None:
    text = 'key = "abcd1234efgh"'
    result = mask_text(text, [finding("abcd1234efgh")])
    assert "abcd1234efgh" not in result.text
    assert "[REDACTED:generic-api-key]" in result.text


def test_longest_secret_replaced_first() -> None:
    """Short-first ordering would corrupt the longer value."""
    text = "abcd abcd-long-token-value"
    result = mask_text(text, [positioned(text, "abcd"), positioned(text, "abcd-long-token-value")])
    assert "abcd-long-token-value" not in result.text
    assert result.text.count("[REDACTED:generic-api-key]") == 2


def test_nested_finding_keeps_the_longer_value() -> None:
    """A finding inside a longer one loses, positionally."""
    text = "token abcdefghijk end"
    inner = positioned(text, "abcdefgh")
    outer = positioned(text, "abcdefghijk")
    result = mask_text(text, [inner, outer])
    assert result.text == "token [REDACTED:generic-api-key] end"


def test_plan_is_longest_first_even_when_input_is_not() -> None:
    plan = build_mask_plan([finding("abcd"), finding("abcdefgh")], token_mode="irreversible")
    assert [secret for secret, _ in plan] == ["abcdefgh", "abcd"]


def test_empty_secret_dropped() -> None:
    """Replacing on "" inserts the token between every character."""
    plan = build_mask_plan([finding("")], token_mode="irreversible")
    assert plan == []
    assert mask_text("hello", [finding("")]).text == "hello"


def test_regex_metacharacters_are_literal() -> None:
    """No re.escape needed: the splice is offset-based."""
    secret = "p$$w{o}r|d^a$b"
    text = f"password = {secret}"
    result = mask_text(text, [positioned(text, secret)])
    assert secret not in result.text
    assert result.replacements == 1


def test_reversible_reuses_token_for_same_secret() -> None:
    text = "key is abcdefgh"
    first = mask_text(text, [positioned(text, "abcdefgh")], token_mode="reversible")
    second_text = "again abcdefgh"
    second = mask_text(
        second_text,
        [positioned(second_text, "abcdefgh")],
        token_mode="reversible",
    )
    # A fresh call allocates independently; the reuse contract is per request,
    # exercised through splice_findings' existing_tokens.
    reused = splice_findings(
        second_text,
        [positioned(second_text, "abcdefgh")],
        token_mode="reversible",
        existing_tokens=first.tokens,
    )
    token = next(iter(reused.tokens))
    assert first.tokens[token] == second.tokens[next(iter(second.tokens))] == "abcdefgh"
    assert reused.text == f"again {token}"


def test_reversible_allocates_distinct_tokens() -> None:
    text = "secret-one-value secret-two-value"
    result = mask_text(
        text,
        [positioned(text, "secret-one-value"), positioned(text, "secret-two-value")],
        token_mode="reversible",
    )
    tokens = list(result.tokens)
    assert len(set(tokens)) == 2


def test_reversible_skips_numbers_already_in_use() -> None:
    existing = {numbered_token(3): "already-bound"}
    result = splice_findings(
        "new-secret-value",
        [positioned("new-secret-value", "new-secret-value")],
        token_mode="reversible",
        existing_tokens=existing,
    )
    assert numbered_token(3) not in result.tokens


def test_irreversible_tokens_carry_rule_id() -> None:
    text = "x ghp_abcdefghijklmnopqrstuvwxyz012345"
    result = mask_text(text, [positioned(text, "ghp_abcdefghijklmnopqrstuvwxyz012345", "github-pat")])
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


def test_multiple_occurrences_counted_by_the_substring_path() -> None:
    result = mask_text("abcdefgh and abcdefgh", [finding("abcdefgh")])
    assert result.replacements == 2
    assert result.text.count("[REDACTED:generic-api-key]") == 2


def test_positioned_and_unpositioned_findings_all_go() -> None:
    """A report may mix the two; taking the splice path must not drop one.

    The unpositioned value still has to go after the splice, otherwise a backend
    that omits offsets for some rules leaks those values outright.
    """
    text = "splice abcdefgh then replace zzzzzzzzzzzz"
    result = mask_text(text, [positioned(text, "abcdefgh"), finding("zzzzzzzzzzzz")])
    assert "abcdefgh" not in result.text
    assert "zzzzzzzzzzzz" not in result.text
    assert result.replacements == 2
