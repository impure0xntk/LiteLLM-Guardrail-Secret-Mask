"""False-positive filtering.

Every pattern is anchored: an unanchored exclusion would also drop a real
credential that merely contains the placeholder word.
"""

from __future__ import annotations

import pytest

from litellm_guardrail_secret_mask.allowlist import is_allowed, looks_like_placeholder


@pytest.mark.parametrize(
    "candidate",
    [
        "changeme",
        "your-api-key",
        "my_token",
        "<your-api-key>",
        "<password>",
        "${OPENAI_API_KEY}",
        "{{ SECRET }}",
        "%ENV_VAR%",
        "********",
        "example_token",
        "dummy-api-key",
        "sample_secret",
        "0000000",
        "xxxxxxxxxx",
        "abc",
        "",
    ],
)
def test_placeholders_allowed(candidate: str) -> None:
    assert looks_like_placeholder(candidate)
    assert is_allowed(candidate)


@pytest.mark.parametrize(
    "candidate",
    [
        "sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd",
        "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
        "AKIAIOSFODNN7EXAMPLE",
        "example_company_real_token_value_9f8e7d",
    ],
)
def test_real_credentials_not_allowed(candidate: str) -> None:
    """A real value survives even when it contains a placeholder-ish word."""
    assert not looks_like_placeholder(candidate)


def test_anchoring_matters() -> None:
    """The last case above is the point: containing 'example' is not enough."""
    assert not looks_like_placeholder("not-an-example_token-really-9f8e7d6c5b")


def test_min_length_respected() -> None:
    assert looks_like_placeholder("ab")
    assert not looks_like_placeholder("wxyz", min_secret_length=4)
