"""Standard-output logging: ``guardrail.logger`` writes to stdout."""

from __future__ import annotations

import logging
import sys

import pytest

from litellm_guardrail_secret_mask import guardrail as guardrail_module
from litellm_guardrail_secret_mask.guardrail import _ensure_stdout_logging
from tests.conftest import SAMPLE_SECRET, FakeScanner, build_guardrail, chat_request, make_finding

pytestmark = pytest.mark.asyncio


def _stdout_handler(pkg_logger: logging.Logger) -> logging.Handler | None:
    return next(
        (h for h in pkg_logger.handlers if getattr(h, "_secret_mask_stdout", False)),
        None,
    )


def test_stdout_logging_configures_package_logger(capsys: pytest.CaptureFixture[str]) -> None:
    pkg_logger = logging.getLogger("litellm_guardrail_secret_mask")
    before = list(pkg_logger.handlers)
    pkg_logger.setLevel(logging.WARNING)
    pkg_logger.propagate = True
    try:
        _ensure_stdout_logging()
        handler = _stdout_handler(pkg_logger)
        assert handler is not None
        assert isinstance(handler, logging.StreamHandler)
        assert handler.stream is sys.stdout
        assert pkg_logger.level == logging.INFO
        assert pkg_logger.propagate is False
        # The guardrail and scanner loggers emit through the package logger.
        assert guardrail_module.logger.isEnabledFor(logging.INFO)
        pkg_logger.info("stdout-check-marker")
        captured = capsys.readouterr()
        assert "stdout-check-marker" in captured.out
        assert "stdout-check-marker" not in captured.err
    finally:
        pkg_logger.handlers[:] = before
        pkg_logger.setLevel(logging.NOTSET)
        pkg_logger.propagate = True


def test_stdout_logging_second_call_reuses_handler(capsys: pytest.CaptureFixture[str]) -> None:
    pkg_logger = logging.getLogger("litellm_guardrail_secret_mask")
    before = list(pkg_logger.handlers)
    try:
        _ensure_stdout_logging()
        handler = _stdout_handler(pkg_logger)
        assert handler is not None
        _ensure_stdout_logging()
        assert _stdout_handler(pkg_logger) is handler
        assert sum(1 for h in pkg_logger.handlers if getattr(h, "_secret_mask_stdout", False)) == 1
    finally:
        pkg_logger.handlers[:] = before
        pkg_logger.setLevel(logging.NOTSET)
        pkg_logger.propagate = True


async def test_detection_logs_to_stdout_when_logging_enabled(capsys: pytest.CaptureFixture[str]) -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)), enable_logging=True)
    data = chat_request(f"please use {SAMPLE_SECRET} for the call")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    captured = capsys.readouterr()
    assert "detected" in captured.out
    assert "mask" in captured.out
    assert SAMPLE_SECRET not in captured.out


async def test_detection_stays_quiet_when_logging_disabled(capsys: pytest.CaptureFixture[str]) -> None:
    guardrail = build_guardrail(scanner=FakeScanner((make_finding(),)))
    data = chat_request(f"please use {SAMPLE_SECRET} for the call")
    await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    captured = capsys.readouterr()
    assert "detected" not in captured.out
    assert "mask" not in captured.out


async def test_scan_error_logs_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    from litellm.exceptions import GuardrailRaisedException

    from litellm_guardrail_secret_mask.scanner import ScanError

    guardrail = build_guardrail(
        scanner=FakeScanner(error=ScanError("boom", kind="timeout")),
        scan_timeout_behavior="closed",
    )
    capsys.readouterr()  # Drop anything emitted while constructing.
    data = chat_request("anything")
    with pytest.raises(GuardrailRaisedException):
        await guardrail.async_pre_call_hook(user_api_key_dict=None, cache=None, data=data)
    captured = capsys.readouterr()
    assert "scan failed" in captured.out
    assert "blocking" in captured.out


def test_guardrail_init_configures_stdout_logging(capsys: pytest.CaptureFixture[str]) -> None:
    pkg_logger = logging.getLogger("litellm_guardrail_secret_mask")
    before = list(pkg_logger.handlers)
    try:
        build_guardrail(scanner=FakeScanner(()))
        assert _stdout_handler(pkg_logger) is not None
        assert pkg_logger.propagate is False
    finally:
        pkg_logger.handlers[:] = before
        pkg_logger.setLevel(logging.NOTSET)
        pkg_logger.propagate = True
