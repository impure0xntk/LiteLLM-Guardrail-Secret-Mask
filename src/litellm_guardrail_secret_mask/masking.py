"""Secret replacement.

Substring replacement only, never regex: a real secret routinely contains
``$``, ``{``, ``\\`` and ``|``, and escaping every one of them is slower and
more error-prone than ``str.replace``.

Two invariants carry over from agent-guard's redaction tests:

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
]

_TOKEN_PREFIX = "<SECRET_"
_REDACTED_PREFIX = "[REDACTED:"
# betterleaks --redact replaces the secret with this literal in Match/Line.
_BETTERLEAKS_REDACTED = "REDACTED"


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
        if secret == _BETTERLEAKS_REDACTED:
            # Irreversible mode with --redact: the original value is gone, so
            # the redacted_match is the masked text and no substring replacement
            # is possible. Skip the plan entry; mask_text handles this case via
            # _mask_from_redacted. Reversible mode never sees REDACTED because
            # the scanner runs with redact=False.
            continue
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

    When every finding carries a ``redacted_match`` (betterleaks ran with
    ``--redact``), the redacted Match is used directly as the masked text for
    irreversible mode: betterleaks has already replaced every occurrence, so
    this cannot miss one the way substring replacement can. Reversible mode
    and findings without a redacted Match fall back to substring replacement.
    """
    findings = list(findings)
    if token_mode == "irreversible" and findings and all(f.redacted_match for f in findings):
        return _mask_from_redacted(text, findings)
    pairs = build_mask_plan(findings, token_mode=token_mode)
    return mask_text_with_plan(text, pairs)


def _mask_from_redacted(text: str, findings: Sequence[Finding]) -> MaskResult:
    """Build masked text from betterleaks' redacted Match fields.

    Each finding's ``redacted_match`` is the original Match with every secret
    occurrence replaced by ``REDACTED``. For a single-line scan target that
    equals the masked text. For multi-line input or multiple findings the
    redacted Match only covers one line, so this falls back to substring
    replacement to avoid dropping the rest of the body.
    """
    if len(findings) != 1:
        return mask_text_with_plan(text, build_mask_plan(findings, token_mode="irreversible"))
    redacted = findings[0].redacted_match
    if redacted == text:
        # Input is already the redacted text (e.g. re-scan of masked output).
        return MaskResult(text, replacements=1, texts={text: redacted})
    if "\n" in text:
        # Multi-line: Match covers one line only, so use substring replacement.
        return mask_text_with_plan(text, build_mask_plan(findings, token_mode="irreversible"))
    return MaskResult(redacted, replacements=1, texts={text: redacted})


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
