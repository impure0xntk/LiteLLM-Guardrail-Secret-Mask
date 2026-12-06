"""Secret replacement.

This module makes no detection decision. betterleaks said which substring is a
secret and where it sits; the only job here is to splice a placeholder in at
that position. Everything below is offset arithmetic.

Two invariants:

1. Replace longest secret first. Applying ``abcd`` before ``abcd-long`` turns
   the longer value into ``[REDACTED]-long``, leaving a detectable remainder.
2. Drop empty secrets. Replacing on "" inserts the token between every
   character.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from .scanner import Finding

__all__ = [
    "MaskResult",
    "build_mask_plan",
    "mask_text",
    "mask_text_with_plan",
    "numbered_token",
    "redaction_token",
    "splice_findings",
]

_TOKEN_PREFIX = "<SECRET_"
_REDACTED_PREFIX = "[REDACTED:"


class MaskResult:
    """Outcome of masking one text run.

    ``tokens`` maps placeholder -> original value and exists only in reversible
    mode; it is the piece that must never reach a log sink.
    ``texts`` maps original -> masked text, letting the caller write each
    masked run back onto the exact message or chunk it came from.
    """

    __slots__ = ("replacements", "text", "texts", "tokens")

    def __init__(
        self,
        text: str,
        *,
        replacements: int = 0,
        tokens: dict[str, str] | None = None,
        texts: dict[str, str] | None = None,
    ) -> None:
        self.text = text
        self.replacements = replacements
        self.tokens: dict[str, str] = tokens or {}
        self.texts: dict[str, str] = texts or {}

    def __bool__(self) -> bool:
        return self.replacements > 0


def redaction_token(rule_id: str) -> str:
    """Irreversible placeholder naming the rule that fired."""
    return f"{_REDACTED_PREFIX}{rule_id}]"


def numbered_token(index: int) -> str:
    """Reversible placeholder following Presidio's ``<SECRET_N>`` convention."""
    return f"{_TOKEN_PREFIX}{index}>"


def build_mask_plan(
    findings: Sequence[Finding],
    *,
    token_mode: str,
    existing_tokens: Mapping[str, str] | None = None,
) -> list[tuple[str, str]]:
    """Return ``(secret, placeholder)`` pairs ordered longest-secret-first.

    Reversible mode reuses the placeholder already bound to a secret so the
    same value collapses to the same token across a request, and allocates from
    above the highest existing index so two rules matching different secrets
    cannot collide on one number.
    """
    plan: list[tuple[str, str]] = []
    tokens = dict(existing_tokens or {})

    # secret -> token, used only in reversible mode to keep values stable.
    secret_to_token: dict[str, str] = {}
    if token_mode == "reversible":
        secret_to_token = {value: key for key, value in tokens.items()}
        next_index = max((len(tokens), len(findings))) + 1
        # Any already-used number must stay bound to its own value.
        used = {key for key in tokens}
    for finding in findings:
        secret = finding.secret
        if not secret:
            continue  # Would insert the token between every character.
        if token_mode == "reversible":
            token = secret_to_token.get(secret)
            if token is None:
                # Presidio's spare-number rule: prefer max(len(tokens),
                # len(findings)) + 1, then skip numbers already spoken for.
                while numbered_token(next_index) in used:
                    next_index += 1
                token = numbered_token(next_index)
                used.add(token)
                secret_to_token[secret] = token
                tokens[token] = secret
        else:
            token = redaction_token(finding.rule_id)
        plan.append((secret, token))

    # Longest first so a shorter secret that prefixes a longer one cannot
    # corrupt the longer value before it gets its own replacement.
    plan.sort(key=lambda pair: len(pair[0]), reverse=True)
    return plan


def mask_text(text: str, findings: Iterable[Finding], *, token_mode: str = "irreversible") -> MaskResult:
    """Replace every finding in ``text`` and report what changed.

    Findings that carry offsets are spliced in one pass, so a value appearing
    twice is replaced exactly where betterleaks reported it. Findings without
    offsets (hand-built in tests, or a backend that omits them) fall back to
    substring replacement.
    """
    findings = list(findings)
    if any(f.start >= 0 and f.end >= f.start for f in findings):
        return splice_findings(text, findings, token_mode=token_mode)
    pairs = build_mask_plan(findings, token_mode=token_mode)
    return mask_text_with_plan(text, pairs)


def splice_findings(
    text: str,
    findings: Sequence[Finding],
    *,
    token_mode: str = "irreversible",
    existing_tokens: Mapping[str, str] | None = None,
) -> MaskResult:
    """Splice placeholders into ``text`` at the offsets betterleaks reported.

    Offsets are character offsets into the scanned text. The splice runs
    right-to-left so earlier offsets stay valid, and overlapping findings keep
    only the longest one, which is the same precedence the substring path gives
    a value that contains another value.
    """
    positioned = tuple(f for f in findings if f.start >= 0 and f.end >= f.start)
    if not positioned:
        # No offsets means nothing to splice at: betterleaks told us the value
        # but not where, so replacement by value is all there is.
        return mask_text_with_plan(
            text,
            build_mask_plan(findings, token_mode=token_mode, existing_tokens=existing_tokens),
        )

    if not text:
        return MaskResult(text)

    if token_mode == "reversible":
        # Start above every number already spoken for, including ones the
        # caller bound earlier in this request, so two values never share one.
        bound: dict[str, str] = {value: key for key, value in (existing_tokens or {}).items()}
        next_index = max((len(existing_tokens or {}), len(findings))) + 1
        used = set(existing_tokens or {})
    else:
        bound = {}
        next_index = 1
        used = set()
    tokens: dict[str, str] = {}

    spans: list[tuple[int, int, str]] = []
    mismatched: list[Finding] = []
    for finding in positioned:
        start, end = finding.start, finding.end
        if not finding.secret or end > len(text):
            # No trustworthy offset, but betterleaks still reported the exact
            # value: fall back to value replacement below rather than leaking it.
            mismatched.append(finding)
            continue
        if text[start:end] != finding.secret:
            # The offsets do not describe this text (a truncated scan, or a
            # caller passing findings from another body). Splicing here would
            # corrupt the text, so fall back to replacing the reported value
            # itself: the value is what must not pass through.
            mismatched.append(finding)
            continue
        if token_mode == "reversible":
            token = bound.get(finding.secret)
            if token is None:
                while numbered_token(next_index) in used:
                    next_index += 1
                token = numbered_token(next_index)
                used.add(token)
                bound[finding.secret] = token
            # Reported because this text now carries it, whether just bound or
            # reused from earlier in the request.
            tokens[token] = finding.secret
        else:
            token = redaction_token(finding.rule_id)
        spans.append((start, end, token))

    if not spans and not mismatched:
        return MaskResult(text)

    if spans:
        # Longest first, then leftmost: a finding nested inside a longer one loses,
        # which is what "replace the longest value first" means positionally.
        spans.sort(key=lambda span: (-(span[1] - span[0]), span[0]))
        kept: list[tuple[int, int, str]] = []
        for start, end, token in spans:
            if any(start < other_end and other_start < end for other_start, other_end, _ in kept):
                continue
            kept.append((start, end, token))
    else:
        kept = []

    masked = text
    replaced = 0
    if kept:
        kept_sorted = sorted(kept, key=lambda span: span[0], reverse=True)
        for start, end, token in kept_sorted:
            masked = masked[:start] + token + masked[end:]
            replaced += 1

    unpositioned = tuple(f for f in findings if f.start < 0 or f.end < f.start)
    fallback = mismatched + list(unpositioned)
    if fallback:
        # Values the report gave no usable position for still have to go, and
        # after the splice the text is shorter but every remaining occurrence
        # is still a real one, so they are replaced by value on the spliced
        # result. The same fallback covers positioned findings whose offsets
        # did not slice the secret out of this text.
        known = dict(existing_tokens or {}) if token_mode == "reversible" else {}
        known.update(tokens)
        plan = build_mask_plan(fallback, token_mode=token_mode, existing_tokens=known)
        follow = mask_text_with_plan(masked, plan)
        if follow.replacements:
            masked = follow.text
            replaced += follow.replacements
            tokens.update(follow.tokens)

    if not replaced:
        return MaskResult(text)
    return MaskResult(masked, replacements=replaced, tokens=tokens, texts={text: masked})


def mask_text_with_plan(text: str, pairs: Sequence[tuple[str, str]]) -> MaskResult:
    """Apply an already-ordered plan, accumulating the reversible token map."""
    if not pairs:
        return MaskResult(text)

    original = text
    replacements = 0
    tokens: dict[str, str] = {}
    for secret, token in pairs:
        if not secret or secret not in text:
            continue
        replacements += text.count(secret)
        text = text.replace(secret, token)
        if token.startswith(_TOKEN_PREFIX):
            tokens[token] = secret
    texts = {original: text} if replacements else {}
    return MaskResult(text, replacements=replacements, tokens=tokens, texts=texts)
