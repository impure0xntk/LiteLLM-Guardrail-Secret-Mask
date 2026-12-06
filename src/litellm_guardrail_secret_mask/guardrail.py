"""Main ``SecretMaskGuardrail`` class and its litellm-proxy wiring.

Runs betterleaks over request and response bodies and replaces anything it finds.

Three hooks, mirroring the design's threat model:

* ``async_pre_call_hook`` masks outbound prompts (the path a PreToolUse hook
  cannot see: pasted keys, MCP results relayed by the client).
* ``async_post_call_success_hook`` masks non-streaming responses.
* ``async_post_call_streaming_iterator_hook`` masks SSE chunks.

Hooks mutate the request/response objects in place. Verified for
``async_pre_call_hook`` on the codex-mcp guardrail: ``ProxyLogging.pre_call_hook``
-> ``_process_guardrail_callback`` rebinds the dict returned by
``process_pre_call_hook_response`` and the proxy keeps using that same dict.

Signature contract checked against litellm 1.102.4.
"""

from __future__ import annotations

import fnmatch
import logging
import sys
import time
import uuid
from collections.abc import AsyncGenerator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, ClassVar

from litellm.exceptions import GuardrailRaisedException
from litellm.integrations.custom_guardrail import CustomGuardrail
from litellm.types.guardrails import GuardrailEventHooks

from .audit import SECRET_TOKENS_KEY, AuditLogger, redact_metadata
from .config import (
    DEFAULT_MAX_SCAN_BYTES,
    DEFAULT_MAX_STREAM_BUFFER_BYTES,
    SecretMaskGuardrailConfigModel,
)
from .masking import MaskResult, build_mask_plan, mask_text_with_plan, splice_findings
from .scanner import (
    Finding,
    ScanError,
    SecretScanner,
    join_scan_text,
    join_scan_text_spans,
    resolve_betterleaks_binary,
)

if TYPE_CHECKING:
    from litellm.types.guardrails import Guardrail, LitellmParams

try:  # pragma: no cover - litellm 1.102 exposes UserAPIKeyAuth in proxy types
    from litellm.types.proxy.auth.user_api_key_auth import UserAPIKeyAuth
    from litellm.types.proxy.guardrails.guardrail_hooks.base import GuardrailConfigModel

except Exception:  # pragma: no cover - type-only import
    UserAPIKeyAuth = Any  # type: ignore[assignment,misc]
    GuardrailConfigModel = None  # type: ignore[assignment,misc]


__all__ = [
    "GUARDRAIL_PROVIDER_NAME",
    "INTEGRATION_KEY",
    "SecretMaskGuardrail",
    "SecretMaskGuardrailConfigModel",
    "guardrail_class_registry",
    "guardrail_initializer_registry",
    "initialize_guardrail",
    "register",
]

logger = logging.getLogger(__name__)


def _ensure_stdout_logging() -> logging.Logger:
    """Route this package's logs to stdout at INFO level.

    Without a handler of its own, ``logger.*`` calls here only reach
    logging's last-resort stderr handler at WARNING and above, so the
    startup line and the per-request lines (when ``logging`` is enabled)
    vanish under a proxy that never configures this package. Configuring
    the parent package logger covers the ``scanner`` and ``audit``
    children too, and ``propagate = False`` keeps litellm's root handlers
    from printing a second copy. Rebinding ``stream`` on every call keeps
    the handler pointed at the current ``sys.stdout``.
    """
    package_logger = logging.getLogger(__package__ or "litellm_guardrail_secret_mask")
    handler = next(
        (h for h in package_logger.handlers if getattr(h, "_secret_mask_stdout", False)),
        None,
    )
    if handler is None:
        handler = logging.StreamHandler(sys.stdout)
        handler._secret_mask_stdout = True  # type: ignore[attr-defined]
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        package_logger.addHandler(handler)
    else:
        handler.stream = sys.stdout
    package_logger.setLevel(logging.INFO)
    package_logger.propagate = False
    return package_logger


GUARDRAIL_PROVIDER_NAME = "secret-mask"
INTEGRATION_KEY = "secret-mask"

# Text content lives under these message/content-part shapes. Anything else
# (notably image_url parts) must not be string-replaced: base64 payloads get
# destroyed by replacement even when no secret is involved.
_TEXT_PART_TYPES: ClassVar[frozenset[str]] = frozenset({"text", "input_text", "output_text"})

_CORRELATION_KEY = "secret_mask_correlation_id"

# Declared on the instance too, not just via get_supported_event_hooks():
# CustomGuardrail.__init__ only validates `mode` when the attribute is set.
# post_call also arms the streaming iterator hook, so both directions are needed.
SUPPORTED_EVENT_HOOKS: list[GuardrailEventHooks] = [
    GuardrailEventHooks.pre_call,
    GuardrailEventHooks.post_call,
]

# Request ids litellm carries under different names across versions.
_REQUEST_ID_KEYS: ClassVar[tuple[str, ...]] = (
    "litellm_trace_id",
    "litellm_call_id",
    "request_id",
)


def _coerce_bool(value: Any, *, default: bool) -> bool:
    """Normalize a config value into a real bool.

    Config arrives from YAML, so ``"false"`` and ``"off"`` reach here as truthy
    strings while ``~`` arrives as None. Plain Python truthiness would leave a
    flag enabled when the operator meant the opposite.
    """
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, str):
        token = value.strip().lower()
        if token in {"true", "yes", "on", "1"}:
            return True
        if token in {"false", "no", "off", "0"}:
            return False
    return default


def _coerce_float(value: Any, *, default: float) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return default
    return default


def _coerce_int(value: Any, *, default: int) -> int:
    return int(_coerce_float(value, default=float(default)))


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item]
    return []


def _coerce_event_hook(mode: Any) -> list[str] | str:
    """Normalize litellm's ``mode`` into an ``event_hook`` value.

    Both directions matter for this guardrail: outbound masking needs pre_call,
    inbound needs post_call, and post_call is also what arms the streaming
    iterator hook. A config that lists only one silently loses the other half,
    so both are forced present.
    """
    if mode is None:
        return ["pre_call", "post_call"]
    if isinstance(mode, str):
        values = [mode]
    elif isinstance(mode, (list, tuple, set)):
        values = [str(m) for m in mode]
    else:
        values = [str(mode)]

    for hook in ("pre_call", "post_call"):
        if hook not in values:
            values.append(hook)
    return values


def _iter_message_text(message: Any) -> tuple[str, ...]:
    """Yield the scannable text of one message.

    Handles three shapes: plain string content, OpenAI content-part lists (only
    text parts, since rewriting an image_url corrupts base64), and Responses API
    ``input`` / ``output`` text blocks.
    """
    if not isinstance(message, Mapping):
        return ()
    texts: list[str] = []
    content = message.get("content")
    if isinstance(content, str):
        if content:
            texts.append(content)
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, Mapping) and part.get("type") in _TEXT_PART_TYPES:
                text = part.get("text")
                if isinstance(text, str) and text:
                    texts.append(text)
    return tuple(texts)


def _set_message_text(message: Any, replacements: Mapping[str, str]) -> None:
    """Write masked text back onto the message, preserving its shape."""
    if not isinstance(message, Mapping):
        return
    content = message.get("content")
    if isinstance(content, str):
        message["content"] = replacements.get(content, content)
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, Mapping) and part.get("type") in _TEXT_PART_TYPES:
                text = part.get("text")
                if isinstance(text, str):
                    part["text"] = replacements.get(text, text)


def _response_texts(response: Any) -> tuple[str, ...]:
    """Collect scannable text from a (possibly typed) chat completion."""
    texts: list[str] = []
    choices = getattr(response, "choices", None)
    if choices is None and isinstance(response, Mapping):
        choices = response.get("choices")
    if not choices:
        return ()
    for choice in choices:
        message = getattr(choice, "message", None)
        if message is None and isinstance(choice, Mapping):
            message = choice.get("message")
        text = getattr(message, "content", None)
        if text is None and isinstance(message, Mapping):
            text = message.get("content")
        if isinstance(text, str) and text:
            texts.append(text)
    return tuple(texts)


def _apply_to_response(response: Any, replacements: Mapping[str, str]) -> None:
    """Write masked content back into a response object or dict."""
    choices = getattr(response, "choices", None)
    if choices is None and isinstance(response, Mapping):
        choices = response.get("choices")
    if not choices:
        return
    for choice in choices:
        message = getattr(choice, "message", None)
        if message is None and isinstance(choice, Mapping):
            message = choice.get("message")
        if message is None:
            continue
        text = getattr(message, "content", None)
        is_mapping = isinstance(message, Mapping)
        if text is None and is_mapping:
            text = message.get("content")
        if isinstance(text, str) and text in replacements:
            if hasattr(message, "content"):
                try:
                    message.content = replacements[text]
                    continue
                except Exception:  # pragma: no cover - frozen pydantic model
                    pass
            if is_mapping:
                message["content"] = replacements[text]


def _localise(findings: Sequence[Finding], span_start: int, span_end: int) -> tuple[Finding, ...]:
    """Rebase findings from the joined scan target onto one text.

    betterleaks reports offsets into the joined body; the replacement happens
    per text, so each finding's offsets are shifted by the text's own start and
    findings outside the text are dropped. Findings the report gave no position
    for are passed through unchanged so the substring fallback still applies.
    """
    local: list[Finding] = []
    for finding in findings:
        if finding.start < 0:
            local.append(finding)
            continue
        if finding.start < span_start or finding.end > span_end:
            continue
        local.append(
            Finding(
                rule_id=finding.rule_id,
                secret=finding.secret,
                fingerprint=finding.fingerprint,
                start=finding.start - span_start,
                end=finding.end - span_start,
                line=finding.line,
                column=finding.column,
            )
        )
    return tuple(local)


class SecretMaskGuardrail(CustomGuardrail):
    """Detect secrets with betterleaks and replace them before they leave."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        scan_scope: str = "both",
        token_mode: str = "irreversible",
        on_detection: str = "mask",
        deny_rule_ids: Sequence[str] | None = None,
        target_models: Sequence[str] | None = None,
        betterleaks_binary: str = "betterleaks",
        betterleaks_config: str | None = None,
        betterleaks_timeout_seconds: float = 5.0,
        scan_timeout_behavior: str = "closed",
        verify_after_mask: bool = True,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        max_stream_buffer_bytes: int = DEFAULT_MAX_STREAM_BUFFER_BYTES,
        cache_findings: bool = True,
        min_secret_length: int = 4,
        enable_logging: bool = False,
        audit_log_path: str | None = None,
        streaming: bool = True,
        scanner: SecretScanner | None = None,
        **kwargs: Any,
    ) -> None:
        self.enabled = _coerce_bool(enabled, default=True)
        self.scan_scope = scan_scope if scan_scope in {"input", "output", "both"} else "both"
        self.token_mode = token_mode if token_mode in {"irreversible", "reversible"} else "irreversible"
        self.on_detection = on_detection if on_detection in {"mask", "block"} else "mask"
        self.deny_rule_ids = tuple(_coerce_str_list(deny_rule_ids))
        self.target_models = list(target_models) if target_models else None
        self.betterleaks_binary = betterleaks_binary or "betterleaks"
        self.betterleaks_config = betterleaks_config
        self.betterleaks_timeout_seconds = _coerce_float(betterleaks_timeout_seconds, default=5.0)
        self.scan_timeout_behavior = (
            scan_timeout_behavior if scan_timeout_behavior in {"open", "closed"} else "closed"
        )
        self.verify_after_mask = _coerce_bool(verify_after_mask, default=True)
        self.max_scan_bytes = _coerce_int(max_scan_bytes, default=DEFAULT_MAX_SCAN_BYTES)
        self.max_stream_buffer_bytes = _coerce_int(
            max_stream_buffer_bytes, default=DEFAULT_MAX_STREAM_BUFFER_BYTES
        )
        self.cache_findings = _coerce_bool(cache_findings, default=True)
        self.min_secret_length = _coerce_int(min_secret_length, default=4)
        self.enable_logging = _coerce_bool(enable_logging, default=False)
        _ensure_stdout_logging()
        self.streaming = _coerce_bool(streaming, default=True)
        self.audit = AuditLogger(audit_log_path)

        self.scanner = scanner or SecretScanner(
            binary=self.betterleaks_binary,
            config_path=self.betterleaks_config,
            timeout_seconds=self.betterleaks_timeout_seconds,
            max_scan_bytes=self.max_scan_bytes,
            min_secret_length=self.min_secret_length,
            cache_enabled=self.cache_findings,
        )

        kwargs.setdefault("mask_request_content", False)
        # Attribute form is what validates the configured `mode` at startup;
        # get_supported_event_hooks() only feeds the admin UI. Both must agree.
        kwargs.setdefault("supported_event_hooks", SUPPORTED_EVENT_HOOKS)
        super().__init__(**kwargs)

    @classmethod
    def get_config_model(cls) -> type[GuardrailConfigModel] | None:
        """Expose the config schema to the litellm-proxy admin UI."""
        return SecretMaskGuardrailConfigModel

    @classmethod
    def get_supported_event_hooks(cls) -> list[GuardrailEventHooks] | None:
        """Declare the hooks this guardrail implements.

        Declaring them validates the configured ``mode`` at startup instead of
        letting a hook silently never fire, and renders the UI correctly. The
        streaming iterator hook is armed by post_call, so it is not listed
        separately.
        """
        return SUPPORTED_EVENT_HOOKS

    # ------------------------------------------------------------------
    # Startup validation
    # ------------------------------------------------------------------

    async def verify_binary(self) -> str:
        """Confirm betterleaks runs, raising when it does not.

        Exposed separately from ``__init__`` because ``__init__`` cannot await.
        ``initialize_guardrail`` calls it so a missing scanner fails at proxy
        boot rather than silently degrading every request later.
        """
        version = await self.scanner.check_binary()
        logger.info("secret_mask: using betterleaks at %s (%s)", self.scanner.binary, version)
        return version

    # ------------------------------------------------------------------
    # Targeting helpers
    # ------------------------------------------------------------------

    def _scans_input(self) -> bool:
        return self.scan_scope in {"input", "both"}

    def _scans_output(self) -> bool:
        return self.scan_scope in {"output", "both"}

    def _model_is_targeted(self, model: Any) -> bool:
        if self.target_models is None:
            return True
        if not isinstance(model, str) or not model:
            return False
        return any(fnmatch.fnmatch(model, pattern) for pattern in self.target_models)

    def _in_scope(self, data: Mapping[str, Any]) -> bool:
        if not self.enabled:
            return False
        return self._model_is_targeted(data.get("model"))

    def _request_id(self, data: Mapping[str, Any]) -> str:
        for key in _REQUEST_ID_KEYS:
            value = data.get(key)
            if isinstance(value, str) and value:
                return value
        existing = data.get(_CORRELATION_KEY)
        if isinstance(existing, str) and existing:
            return existing
        generated = uuid.uuid4().hex[:16]
        if isinstance(data, dict):
            data[_CORRELATION_KEY] = generated
        return generated

    # ------------------------------------------------------------------
    # Decision helpers
    # ------------------------------------------------------------------

    def _deny_hit(self, findings: Sequence[Finding]) -> Finding | None:
        """Return the first finding whose rule must block rather than mask."""
        if not self.deny_rule_ids:
            return None
        for finding in findings:
            if finding.rule_id in self.deny_rule_ids:
                return finding
        return None

    def _should_block(self, findings: Sequence[Finding]) -> bool:
        if self._deny_hit(findings) is not None:
            return True
        return self.on_detection == "block"

    def _on_scan_error(self, error: ScanError, *, direction: str, request_id: str) -> bool:
        """Handle an untrustworthy verdict. Returns True when the caller must fail closed."""
        if self.scan_timeout_behavior == "open":
            logger.warning(
                "secret_mask: %s scan unavailable (%s), forwarding unmodified (fail-open)",
                direction,
                error,
            )
            self.audit.write(
                direction=direction,
                rule_id="",
                fingerprint="",
                count=0,
                action="fail_open",
                elapsed_ms=0.0,
                request_id=request_id,
            )
            return False  # betterleaks never ran: presence of secrets is unknown.
        # betterleaks absent or unable to answer is exactly the state where
        # forwarding turns this guardrail into decoration.
        logger.error("secret_mask: %s scan failed (%s), blocking", direction, error)
        self.audit.write(
            direction=direction,
            rule_id="",
            fingerprint="",
            count=0,
            action="fail_closed",
            elapsed_ms=0.0,
            request_id=request_id,
        )
        return True

    def _block(self, direction: str, request_id: str, rule_id: str = "") -> None:
        self.audit.write(
            direction=direction,
            rule_id=rule_id,
            fingerprint="",
            count=0,
            action="block",
            elapsed_ms=0.0,
            request_id=request_id,
        )
        raise GuardrailRaisedException(
            guardrail_name=self.guardrail_name or GUARDRAIL_PROVIDER_NAME,
            status_code=400,
            message=(
                "Blocked by secret-mask guardrail: a credential was detected in this "
                f"{direction} and this deployment blocks on detection."
            ),
        )

    def _record(
        self, findings: Sequence[Finding], *, direction: str, action: str, elapsed_ms: float, request_id: str
    ) -> None:
        if not findings:
            return
        grouped: dict[str, int] = {}
        fingerprints: dict[str, str] = {}
        for finding in findings:
            grouped[finding.rule_id] = grouped.get(finding.rule_id, 0) + 1
            if finding.rule_id not in fingerprints:
                fingerprints[finding.rule_id] = finding.fingerprint
        for rule_id, count in grouped.items():
            self.audit.write(
                direction=direction,
                rule_id=rule_id,
                fingerprint=fingerprints[rule_id],
                count=count,
                action=action,
                elapsed_ms=elapsed_ms,
                request_id=request_id,
            )
        if self.enable_logging:
            logger.info(
                "secret_mask: %s %s %d finding(s) rules=%s in %.3fms",
                request_id,
                action,
                len(findings),
                sorted(grouped),
                elapsed_ms,
            )

    def _metadata_tokens(self, data: Mapping[str, Any]) -> dict[str, str]:
        """Read the per-request reversible token map, if any."""
        metadata = data.get("metadata")
        if isinstance(metadata, Mapping):
            tokens = metadata.get(SECRET_TOKENS_KEY)
            if isinstance(tokens, Mapping):
                return {str(k): str(v) for k, v in tokens.items()}
        return {}

    def _store_tokens(self, data: dict[str, Any], tokens: Mapping[str, str]) -> None:
        """Attach the reversible token map to this request only.

        Per-request by construction: a shared dict would cross-assign tokens
        between concurrent requests and hand one caller another caller's secret.
        """
        if self.token_mode != "reversible" or not tokens:
            return
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            data["metadata"] = metadata
        merged = dict(self._metadata_tokens(data))
        merged.update(tokens)
        metadata[SECRET_TOKENS_KEY] = merged

    # ------------------------------------------------------------------
    # Core masking
    # ------------------------------------------------------------------

    async def _mask_texts(
        self,
        texts: Sequence[str],
        *,
        direction: str,
        request_id: str,
        existing_tokens: Mapping[str, str] | None = None,
    ) -> MaskResult:
        """Scan the joined texts once, then splice placeholders back per text.

        Joining keeps betterleaks to a single spawn per request. Findings carry
        offsets into the joined text, so each one is mapped back onto the text
        it came from and spliced there; nothing is decided in Python beyond
        that mapping.
        """
        joined, spans = join_scan_text_spans(texts)
        # join_scan_text_spans drops empty texts, so its spans already pair with
        # the non-empty ones in order.
        targeted = list(zip((t for t in texts if t), spans, strict=False))
        started = time.perf_counter()
        try:
            findings = await self.scanner.scan(joined)
        except ScanError as error:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.audit.write(
                direction=direction,
                rule_id="",
                fingerprint="",
                count=0,
                action="scan_error",
                elapsed_ms=elapsed_ms,
                request_id=request_id,
            )
            if self._on_scan_error(error, direction=direction, request_id=request_id):
                self._block(direction, request_id)
            return MaskResult("")
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        if not findings:
            return MaskResult("")

        self._record(
            findings, direction=direction, action="detected", elapsed_ms=elapsed_ms, request_id=request_id
        )
        if self._should_block(findings):
            # Detection happened and policy says deny: an unmasked secret must
            # never leave, so this is a block, not a mask.
            self._block(direction, request_id, rule_id=findings[0].rule_id)

        replacements: dict[str, str] = {}
        total = 0
        tokens: dict[str, str] = {}
        for text, (span_start, span_end) in targeted:
            local = _localise(findings, span_start, span_end)
            if not local:
                continue
            result = splice_findings(text, local, token_mode=self.token_mode, existing_tokens=existing_tokens)
            if result.replacements:
                replacements[text] = result.text
                total += result.replacements
                tokens.update(result.tokens)

        if self.verify_after_mask and replacements:
            known_tokens = dict(existing_tokens or {})
            known_tokens.update(tokens)
            replacements, extra_tokens, extra_count = await self._verify_and_remask(
                replacements,
                direction=direction,
                request_id=request_id,
                existing_tokens=known_tokens,
            )
            tokens.update(extra_tokens)
            total += extra_count

        self._record(
            findings, direction=direction, action="mask", elapsed_ms=elapsed_ms, request_id=request_id
        )
        return MaskResult("", replacements=total, tokens=tokens, texts=replacements)

    async def _verify_and_remask(
        self,
        replacements: dict[str, str],
        *,
        direction: str,
        request_id: str,
        existing_tokens: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], int]:
        """Re-scan masked text; remask survivors by value instead of blocking."""
        joined = join_scan_text(list(replacements.values()))
        try:
            remaining = await self.scanner.scan(joined)
        except ScanError as error:
            if self._on_scan_error(error, direction=direction, request_id=request_id):
                self._block(direction, request_id)
            return replacements, {}, 0
        if not remaining:
            return replacements, {}, 0
        logger.warning(
            "secret_mask: %s still had %d secret(s) after masking, remasking by value",
            request_id,
            len(remaining),
        )
        self._record(
            remaining, direction=direction, action="mask_failed", elapsed_ms=0.0, request_id=request_id
        )
        # Offsets from the re-scan refer to the joined masked texts, not to
        # each original text, so replace by exact value per text.
        known = dict(existing_tokens or {}) if self.token_mode == "reversible" else {}
        plan = build_mask_plan(remaining, token_mode=self.token_mode, existing_tokens=known)
        updated: dict[str, str] = {}
        extra_tokens: dict[str, str] = {}
        extra_count = 0
        for original, masked in replacements.items():
            follow = mask_text_with_plan(masked, plan)
            updated[original] = follow.text if follow.replacements else masked
            extra_tokens.update(follow.tokens)
            extra_count += follow.replacements
        return updated, extra_tokens, extra_count

    # ------------------------------------------------------------------
    # Pre-call: outbound
    # ------------------------------------------------------------------

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict,
        call_type: Any = None,
    ) -> None:
        if not isinstance(data, dict) or not self._in_scope(data) or not self._scans_input():
            return None

        messages = data.get("messages")
        if not isinstance(messages, list) or not messages:
            return None

        request_id = self._request_id(data)
        texts = [text for message in messages for text in _iter_message_text(message)]
        if not texts:
            return None

        existing = self._metadata_tokens(data)
        await self._apply_masking(
            data, texts, messages, direction="input", request_id=request_id, existing_tokens=existing
        )
        return None

    async def _apply_masking(
        self,
        data: dict,
        texts: list[str],
        messages: list[Any],
        *,
        direction: str,
        request_id: str,
        existing_tokens: Mapping[str, str],
    ) -> None:
        result = await self._mask_texts(
            texts, direction=direction, request_id=request_id, existing_tokens=existing_tokens
        )
        if not result.replacements:
            return
        for message in messages:
            _set_message_text(message, result.texts)
        self._store_tokens(data, result.tokens)
        self._add_standard_logging(
            data, masked=result.replacements, direction=direction, request_id=request_id
        )

    def _add_standard_logging(self, data: dict, *, masked: int, direction: str, request_id: str) -> None:
        payload = {
            "action": "mask",
            "direction": direction,
            "replacements": masked,
            "token_mode": self.token_mode,
            "correlation_id": request_id,
        }
        try:
            self.add_standard_logging_guardrail_information_to_request_data(
                guardrail_json_response=payload,
                request_data=data,
                guardrail_status="success",
                guardrail_provider=GUARDRAIL_PROVIDER_NAME,
                event_type=GuardrailEventHooks.pre_call,
            )
        except Exception:  # pragma: no cover - logging must never break a request
            logger.debug("secret_mask: could not attach guardrail metadata", exc_info=True)

    # ------------------------------------------------------------------
    # Post-call: non-streaming inbound
    # ------------------------------------------------------------------

    async def async_post_call_success_hook(
        self,
        data: dict,
        user_api_key_dict: Any,
        response: Any,
    ) -> Any:
        if not isinstance(data, dict) or not self._in_scope(data) or not self._scans_output():
            return response

        texts = _response_texts(response)
        if not texts:
            return response

        request_id = self._request_id(data)
        existing = self._metadata_tokens(data)
        result = await self._mask_texts(
            texts, direction="output", request_id=request_id, existing_tokens=existing
        )
        if not result.replacements:
            return response

        _apply_to_response(response, result.texts)
        self._store_tokens(data, result.tokens)
        return response

    # ------------------------------------------------------------------
    # Streaming inbound
    # ------------------------------------------------------------------

    async def async_post_call_streaming_iterator_hook(
        self,
        user_api_key_dict: Any,
        response: Any,
        request_data: dict,
    ) -> AsyncGenerator[Any]:
        """Mask SSE chunks, holding text back until a flush boundary.

        A secret split across chunk boundaries is invisible to any per-chunk
        scan -- ``sk-proj-`` in one chunk and the tail in the next both slip
        through. Buffering to a boundary closes that gap; when the buffer
        outgrows the ceiling we block rather than flush text that may
        contain a half-secret.

        Boundaries are a newline-terminated chunk, a ``finish_reason``
        chunk, and any non-text chunk (usage, tool-call deltas). Buffered
        text is always delivered on a carrier copy whose ``finish_reason``
        is None, before the boundary chunk: a client that has seen
        ``finish_reason`` discards later text, so text riding the finish
        chunk (or following it) reads downstream as an empty turn.
        """
        if (
            not isinstance(request_data, dict)
            or not self.streaming
            or not self._in_scope(request_data)
            or not self._scans_output()
        ):
            async for chunk in response:
                yield chunk
            return

        request_id = self._request_id(request_data)
        existing = self._metadata_tokens(request_data)
        buffer: list[str] = []
        last_text_chunk: Any = None

        async for chunk in response:
            text = _chunk_text(chunk)
            if text is None:
                # Non-text chunks (usage, tool-call deltas, raw bytes) pass
                # through, but buffered text goes first, on its own carrier:
                # this chunk may carry finish_reason or tool calls and must
                # not become the text carrier.
                if buffer:
                    for flushed in await self._flush(buffer, last_text_chunk, request_id, existing):
                        yield flushed
                    buffer = []
                    last_text_chunk = None
                yield chunk
                continue

            if text:
                buffer.append(text)
                last_text_chunk = chunk

            if _chunk_finish_reason(chunk) is not None:
                # Final chunk: deliver buffered text -- including any text
                # this chunk itself carried -- on a finish-free carrier
                # first, then the finish chunk with its delta text stripped,
                # so the raw tail never rides the terminator chunk.
                if buffer:
                    for flushed in await self._flush(buffer, last_text_chunk, request_id, existing):
                        yield flushed
                    buffer = []
                    last_text_chunk = None
                stripped = _chunk_without_text(chunk)
                if stripped is None:
                    logger.error(
                        "secret_mask: %s cannot strip text from the finish chunk, blocking",
                        request_id,
                    )
                    raise GuardrailRaisedException(
                        guardrail_name=self.guardrail_name or GUARDRAIL_PROVIDER_NAME,
                        status_code=500,
                        message=(
                            "Blocked by secret-mask guardrail: streaming text could not be "
                            "delivered safely before the finish chunk."
                        ),
                    )
                yield stripped
                continue

            if text.endswith("\n"):
                for flushed in await self._flush(buffer, chunk, request_id, existing):
                    yield flushed
                buffer = []
                last_text_chunk = None
                continue

            buffered = sum(len(part) for part in buffer)
            if buffered >= self.max_stream_buffer_bytes:
                # No boundary in sight and we are at the ceiling. Flushing would
                # emit text that may hold a half-secret, and a per-chunk scan
                # cannot see one, so hold the line and block instead.
                logger.error(
                    "secret_mask: %s stream buffer exceeded %d bytes without a flush boundary, blocking",
                    request_id,
                    self.max_stream_buffer_bytes,
                )
                self._block("output", request_id)
            # No boundary yet: keep buffering.

        if buffer:
            # Trailing text without a terminator: mask it and deliver it on a
            # finish-free carrier rather than dropping the tail of the
            # response or letting it ride a chunk the client already closed.
            for flushed in await self._flush(buffer, last_text_chunk, request_id, existing):
                yield flushed

    async def _flush(
        self,
        buffer: list[str],
        template: Any,
        request_id: str,
        existing: Mapping[str, str],
    ) -> list[Any]:
        """Mask buffered text and return one finish-free carrier chunk.

        ``template`` is the last text chunk seen (its shape survives); the
        chunk actually yielded is a copy with the masked text written onto a
        choice whose ``finish_reason`` was cleared, so a client never has to
        look past its terminator for the text. The scan always runs, even
        with no usable template, so an unanswerable scan under fail-closed
        policy still blocks.
        """
        if not buffer:
            return []
        joined = "".join(buffer)
        result = await self._mask_texts(
            [joined], direction="output", request_id=request_id, existing_tokens=existing
        )
        masked = result.texts.get(joined, joined)
        carrier = _chunk_with_text(template, masked)
        if carrier is None:
            logger.error("secret_mask: %s cannot build a carrier for buffered text, blocking", request_id)
            raise GuardrailRaisedException(
                guardrail_name=self.guardrail_name or GUARDRAIL_PROVIDER_NAME,
                status_code=500,
                message=(
                    "Blocked by secret-mask guardrail: streaming text could not be "
                    "delivered safely."
                ),
            )
        return [carrier]


def _chunk_text(chunk: Any) -> str | None:
    """Extract text delta from a streaming chunk, or None if it carries none."""
    # bytes chunks (Anthropic native SSE framing) are not safely decodable
    # here, so they pass through untouched.
    if isinstance(chunk, (bytes, bytearray)):
        return None
    if isinstance(chunk, str):
        return chunk

    choices = getattr(chunk, "choices", None)
    if choices is None and isinstance(chunk, Mapping):
        choices = chunk.get("choices")
    if choices:
        delta = getattr(choices[0], "delta", None)
        if delta is None and isinstance(choices[0], Mapping):
            delta = choices[0].get("delta")
        text = getattr(delta, "content", None)
        if text is None and isinstance(delta, Mapping):
            text = delta.get("content")
        if isinstance(text, str):
            return text
    return None


def _choices_of(chunk: Any) -> list[Any] | None:
    """Best-effort choices list of a streaming chunk, or None."""
    choices = getattr(chunk, "choices", None)
    if choices is None and isinstance(chunk, Mapping):
        choices = chunk.get("choices")
    return choices if isinstance(choices, list) and choices else None


def _chunk_finish_reason(chunk: Any) -> str | None:
    """Finish reason of a streaming chunk's first choice, or None."""
    if isinstance(chunk, (bytes, bytearray, str)):
        return None
    choices = _choices_of(chunk)
    if not choices:
        return None
    finish = getattr(choices[0], "finish_reason", None)
    if finish is None and isinstance(choices[0], Mapping):
        finish = choices[0].get("finish_reason")
    return finish if isinstance(finish, str) and finish else None


def _chunk_without_text(chunk: Any) -> Any:
    """Copy of a finish chunk with its delta text stripped.

    The text itself was already delivered masked on a carrier, so the finish
    chunk must go out empty: carrying the raw delta would re-leak it, and a
    client that stops reading at ``finish_reason`` would discard it anyway.
    A copy keeps the upstream chunk untouched. Returns None when the copy
    cannot be verified empty, so the caller blocks instead of forwarding a
    malformed or leaking terminator.
    """
    if isinstance(chunk, str):
        return ""
    copied = _copy_chunk(chunk)
    if copied is None:
        return None
    _set_chunk_text(copied, "")
    if _chunk_text(copied) != "":
        return None
    return copied


def _chunk_with_text(template: Any, text: str) -> Any:
    """Return a finish-free chunk like ``template`` carrying ``text``.

    The copy's ``finish_reason`` is cleared before the text is written: a
    chunk that also signals the end of the turn is exactly where a client
    stops looking for visible output. Strings are immutable, so the text
    itself is the chunk. Returns None when the template cannot be copied or
    the write cannot be verified, leaving the caller to block rather than
    drop or re-leak the buffered text.
    """
    if isinstance(template, str):
        return text
    if template is None:
        return None
    copied = _copy_chunk(template)
    if copied is None:
        return None
    _clear_finish_reason(copied)
    _set_chunk_text(copied, text)
    if _chunk_text(copied) != text or _chunk_finish_reason(copied) is not None:
        return None
    return copied


def _clear_finish_reason(chunk: Any) -> None:
    """Clear ``finish_reason`` on a chunk copy so it can carry text."""
    choices = _choices_of(chunk)
    if not choices:
        return
    choice = choices[0]
    try:
        choice.finish_reason = None
    except Exception:  # pragma: no cover - frozen choice model
        if isinstance(choice, dict):
            choice["finish_reason"] = None
    if isinstance(choice, dict):
        choice["finish_reason"] = None


def _copy_chunk(chunk: Any) -> Any:
    """Best-effort deep copy of a streaming chunk, or None when it cannot be."""
    model_copy = getattr(chunk, "model_copy", None)
    if callable(model_copy):
        try:
            return model_copy(deep=True)
        except Exception:  # pragma: no cover - exotic chunk shapes
            pass
    try:
        import copy

        return copy.deepcopy(chunk)
    except Exception:  # pragma: no cover - exotic chunk shapes
        return None


def _set_chunk_text(chunk: Any, masked: str) -> None:
    """Write masked content back onto a streaming chunk."""
    if isinstance(chunk, str):
        return  # Immutable; caller re-yields the original string.
    choices = getattr(chunk, "choices", None)
    if choices is None and isinstance(chunk, Mapping):
        choices = chunk.get("choices")
    if not choices:
        return
    delta = getattr(choices[0], "delta", None)
    if delta is None and isinstance(choices[0], Mapping):
        delta = choices[0].get("delta")
    if delta is None:
        return
    try:
        delta.content = masked
    except Exception:  # pragma: no cover - frozen pydantic model
        if isinstance(choices[0], dict):
            delta["content"] = masked
            return
        # litellm's Delta stores content in __pydantic_extra__ (extra='allow'),
        # where plain attribute writes can be shadowed on readback; the dict
        # is the storage model_dump and the attribute reader both consult.
        extra = getattr(delta, "__pydantic_extra__", None)
        if isinstance(extra, dict):
            extra["content"] = masked


def initialize_guardrail(
    litellm_params: LitellmParams,
    guardrail: Guardrail,
) -> SecretMaskGuardrail:
    """litellm-proxy callback: build and register a ``SecretMaskGuardrail``."""
    import litellm

    callback = SecretMaskGuardrail(
        enabled=getattr(litellm_params, "enabled", True),
        scan_scope=getattr(litellm_params, "scan_scope", "both"),
        token_mode=getattr(litellm_params, "token_mode", "irreversible"),
        on_detection=getattr(litellm_params, "on_detection", "mask"),
        deny_rule_ids=getattr(litellm_params, "deny_rule_ids", None),
        target_models=getattr(litellm_params, "target_models", None),
        betterleaks_binary=getattr(litellm_params, "betterleaks_binary", "betterleaks"),
        betterleaks_config=getattr(litellm_params, "betterleaks_config", None),
        betterleaks_timeout_seconds=getattr(litellm_params, "betterleaks_timeout_seconds", 5.0),
        scan_timeout_behavior=getattr(litellm_params, "scan_timeout_behavior", "closed"),
        verify_after_mask=getattr(litellm_params, "verify_after_mask", True),
        max_scan_bytes=getattr(litellm_params, "max_scan_bytes", DEFAULT_MAX_SCAN_BYTES),
        max_stream_buffer_bytes=getattr(
            litellm_params, "max_stream_buffer_bytes", DEFAULT_MAX_STREAM_BUFFER_BYTES
        ),
        cache_findings=getattr(litellm_params, "cache_findings", True),
        min_secret_length=getattr(litellm_params, "min_secret_length", 4),
        enable_logging=getattr(litellm_params, "logging", False),
        audit_log_path=getattr(litellm_params, "audit_log_path", None),
        streaming=getattr(litellm_params, "streaming", True),
        guardrail_name=guardrail["guardrail_name"],
        event_hook=_coerce_event_hook(getattr(litellm_params, "mode", None)),
        # Default-on is what makes the proxy actually invoke this guardrail;
        # without it should_run_guardrail returns False and the hooks never run.
        default_on=getattr(litellm_params, "default_on", True),
    )

    litellm.logging_callback_manager.add_litellm_callback(callback)
    return callback


guardrail_class_registry: dict[str, type[SecretMaskGuardrail]] = {
    INTEGRATION_KEY: SecretMaskGuardrail,
}

guardrail_initializer_registry: dict[str, Any] = {
    INTEGRATION_KEY: initialize_guardrail,
}


def register() -> None:
    """Register this guardrail in litellm's global registries."""
    import litellm

    litellm.guardrail_class_registry.update(guardrail_class_registry)
    litellm.guardrail_initializer_registry.update(guardrail_initializer_registry)


__all__ += [
    "Finding",
    "ScanError",
    "SecretScanner",
    "redact_metadata",
    "resolve_betterleaks_binary",
]
