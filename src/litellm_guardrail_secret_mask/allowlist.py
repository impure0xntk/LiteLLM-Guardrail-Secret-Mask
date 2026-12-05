"""False-positive filtering.

Two layers, because betterleaks' own TOML allowlist cannot express "the whole
candidate looks like placeholder text" without also allowing a real token that
happens to contain the same substring:

* ``config/betterleaks.toml`` carries anchored regex allowlists, where the pattern
  must span the entire candidate (agent-guard's approach).
* :func:`looks_like_placeholder` drops candidates Python-side for shapes TOML
  struggles with: single repeated characters, obvious placeholders, minimum
  length.

Anchoring matters. Excluding on a substring lets a genuine token that merely
contains ``example`` slip straight through the guardrail.
"""

from __future__ import annotations

import re

__all__ = [
    "PLACEHOLDER_PATTERNS",
    "is_allowed",
    "looks_like_placeholder",
]

# Anchored: the entire candidate must be a placeholder. A real credential that
# merely contains one of these words stays a finding.
PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^[a-z0-9]*example[_-]?(api[_-]?key|token|key|secret|password|pwd|value)[a-z0-9]*$"),
    re.compile(r"(?i)^[a-z0-9]*dummy[_-]?(api[_-]?key|token|key|secret|password|pwd|value)[a-z0-9]*$"),
    re.compile(r"(?i)^[a-z0-9]*sample[_-]?(api[_-]?key|token|key|secret|password|pwd|value)[a-z0-9]*$"),
    re.compile(r"(?i)^[a-z0-9]*dummy[_-]?data[a-z0-9]*$"),
    re.compile(r"(?i)^(changeme|change_me|placeholder|redacted|xxxx+|yyyy+|zzzz+)$"),
    re.compile(r"(?i)^(your|my|the)[-_ ]?(api[-_]?key|token|secret|password)$"),
    re.compile(r"(?i)^<[^>]+>$"),  # <your-api-key>, <password>
    re.compile(r"^\$\{[^}]+\}$"),  # ${ENV_VAR}
    re.compile(r"^\{\{[^}]+\}\}$"),  # {{ SECRET }}
    re.compile(r"^%[A-Z_]+%$"),  # %ENV_VAR%
    re.compile(r"^[*]+$"),  # ********
)

# A single character repeated is never a credential.
_REPEATED = re.compile(r"^(.)\1+$")


def looks_like_placeholder(candidate: str, *, min_secret_length: int = 4) -> bool:
    """True when the candidate should be treated as a false positive."""
    if not candidate:
        return True
    if len(candidate) < min_secret_length:
        return True
    if _REPEATED.match(candidate):
        return True
    return any(pattern.match(candidate) for pattern in PLACEHOLDER_PATTERNS)


def is_allowed(candidate: str, *, min_secret_length: int = 4) -> bool:
    """Alias kept for readability at the call site in the scanner pipeline."""
    return looks_like_placeholder(candidate, min_secret_length=min_secret_length)
