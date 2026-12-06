"""betterleaks invocation and report parsing.

The scan target is a tool-call body, not a git history, so betterleaks runs as
``betterleaks stdin``: the body goes in on stdin and the JSON report comes back
on stdout, which removes the temp file entirely. Every failure mode collapses
into :class:`ScanError` so callers make one fail-open/closed decision instead
of switching on exception types.

Division of labour, which is the whole point of this module: betterleaks decides
*what* is a secret and *where* it sits, and this module only translates that
answer. Nothing here classifies, filters by keyword, or rewrites match text.

Contract verified against betterleaks 1.10.1 (nixpkgs) and 2.0.0-rc.17:

* ``--exit-code 0`` keeps a detection from masquerading as a tool failure.
* ``--no-banner --log-level fatal`` silences stderr, keeping stdout pure JSON.
* ``--report-format json --report-path -`` writes the report to stdout. v1.x
  emits a bare array; v2 emits an object envelope, which :meth:`parse_report`
  unwraps.
* ``--redact`` is never passed. It flattens ``Secret`` and ``Match`` to
  ``REDACTED``, which destroys both the value and the line the value sat on.
  Without it the report carries ``Secret`` (what to remove) and
  ``StartColumn``/``EndColumn`` (where), which is all the replacement needs.
  The v1 columns are 1-based UTF-8 byte offsets within their line, not
  character offsets, so :meth:`parse_report` converts them against the scanned
  text before a finding is positioned.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "Finding",
    "ScanError",
    "SecretScanner",
    "default_betterleaks_config_path",
    "resolve_betterleaks_binary",
]

logger = logging.getLogger(__name__)

_ENV_BINARY_VAR = "BETTERLEAKS_BINARY"

# betterleaks 1.10.x unconditionally discards findings whose match is only digits
# and dots (e.g. bare IPv4). A match ending in a letter (e.g. ``...com``) survives.
# The guardrail cannot change betterleaks' behaviour, so a version in the affected
# range gets a one-time warning at startup pointing at the bundled-config caveat.
_NUMERIC_FINDING_DROP_MAJOR = 1
_NUMERIC_FINDING_DROP_LAST_MINOR = 10  # 1.10.x drops; 1.11+ assumed fixed


def _version_tuple(raw: str) -> tuple[int, ...] | None:
    """Parse a leading ``major.minor.patch`` out of a version string."""
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _drops_numeric_findings(version: str) -> bool:
    """True when this betterleaks version discards digit/dot-only findings."""
    parsed = _version_tuple(version)
    if parsed is None:
        return False
    major, minor, _ = parsed
    if major != _NUMERIC_FINDING_DROP_MAJOR:
        return False
    return minor <= _NUMERIC_FINDING_DROP_LAST_MINOR


def _as_int(value: Any) -> int | None:
    """Return ``value`` as an int, or None when it is not a usable number."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def _v2_secret(entry: Mapping[str, Any]) -> Any:
    """Return the secret value from a v2 finding (``match.value``)."""
    match = entry.get("match")
    if isinstance(match, Mapping):
        return match.get("value")
    return None


def _v2_fingerprint(entry: Mapping[str, Any]) -> Any:
    """Return the value-free fingerprint from a v2 finding."""
    match = entry.get("match")
    if isinstance(match, Mapping):
        return match.get("fingerprint")
    return None


def _v1_char_range(
    scanned_bytes: bytes,
    line_byte_starts: tuple[int, ...],
    *,
    secret: str,
    start_line: int | None,
    start_column: int | None,
    end_line: int | None,
    end_column: int | None,
) -> tuple[int, int]:
    """Convert v1 line-relative byte columns to character offsets.

    ``start_column``/``end_column`` are 1-based byte positions within their
    line (end inclusive), relative to a UTF-8 encoding of the scanned text.
    Returns ``(-1, -1)`` when the columns do not slice the secret out of that
    text: a position that cannot be trusted stays unpositioned rather than
    being guessed at.
    """
    if end_line is None:
        end_line = start_line
    if (
        start_line is None
        or start_column is None
        or end_line is None
        or end_column is None
        or start_line < 1
        or start_column < 1
        or end_line < start_line
        or end_column < start_column
        or end_line > len(line_byte_starts)
    ):
        return -1, -1
    byte_start = line_byte_starts[start_line - 1] + (start_column - 1)
    byte_end = line_byte_starts[end_line - 1] + end_column
    if byte_end < byte_start or byte_end > len(scanned_bytes):
        return -1, -1
    try:
        fragment = scanned_bytes[byte_start:byte_end].decode("utf-8")
        char_start = len(scanned_bytes[:byte_start].decode("utf-8"))
    except UnicodeDecodeError:
        return -1, -1
    if fragment != secret:
        return -1, -1
    return char_start, char_start + len(fragment)


class ScanError(RuntimeError):
    """A scan could not produce a trustworthy verdict.

    Carries no secret material; the message is safe to log.
    """

    def __init__(self, message: str, *, kind: str = "unknown") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class Finding:
    """One betterleaks detection, reduced to what the replacement step needs.

    ``secret`` is the exact substring betterleaks matched. ``start``/``end`` are
    its character offsets in the scanned text and are what makes replacement
    exact: a value that occurs twice, or that contains another finding, is
    still replaced only where betterleaks said it was. ``line``/``column`` are
    the report's own 1-based position, kept for logs. ``fingerprint`` is a
    value-free cache key.

    """

    rule_id: str
    secret: str
    fingerprint: str
    start: int = -1
    end: int = -1
    line: int = 0
    column: int = 0


def resolve_betterleaks_binary(explicit: str | None = None) -> str | None:
    """Resolve the betterleaks binary.

    Order: explicit config, ``BETTERLEAKS_BINARY``, the store path recorded by
    nix/package.nix, then ``PATH``. Returns None when nothing resolves so the
    caller can fail closed with a clear message instead of an OSError.
    """
    candidates: list[str] = []
    if explicit and explicit != "betterleaks":
        candidates.append(explicit)
    env = os.environ.get(_ENV_BINARY_VAR)
    if env:
        candidates.append(env)
    if explicit == "betterleaks":
        candidates.append("betterleaks")

    for candidate in candidates:
        resolved = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if resolved and os.path.exists(resolved):
            return resolved

    try:
        from ._betterleaks_path import BETTERLEAKS_BINARY  # type: ignore[attr-defined]

        if BETTERLEAKS_BINARY and os.path.exists(BETTERLEAKS_BINARY):
            return str(BETTERLEAKS_BINARY)
    except ImportError:
        pass  # Not running from a nix-built package; PATH is the last resort.

    return shutil.which("betterleaks")


def default_betterleaks_config_path() -> Path | None:
    """Return the betterleaks config bundled with the package, when present."""
    bundled = Path(__file__).parent / "data" / "betterleaks.toml"
    if bundled.exists():
        return bundled
    # Editable installs keep the config at the repo root instead of in data/.
    repo_config = Path(__file__).resolve().parents[2] / "config" / "betterleaks.toml"
    if repo_config.exists():
        return repo_config
    return None


def resolve_scan_binary(configured: str | None) -> str | None:
    """Pick the binary to spawn, preferring a resolution that exists.

    An explicit absolute path is honoured even when missing, so a wrong one
    keeps reporting ``missing_binary`` instead of silently becoming whatever
    ``BETTERLEAKS_BINARY`` or PATH happens to point at.
    """
    if configured and Path(configured).is_absolute() and not Path(configured).exists():
        return configured
    return resolve_betterleaks_binary(configured)


def join_scan_text(parts: Sequence[str]) -> str:
    """Concatenate per-message texts into one scan target.

    One betterleaks spawn per request keeps the fixed process cost from scaling
    with message count. Callers that need to map findings back onto the
    individual texts use :func:`join_scan_text_spans` instead.
    """
    return "\n".join(part for part in parts if part)


def join_scan_text_spans(parts: Sequence[str]) -> tuple[str, tuple[tuple[int, int], ...]]:
    """Join texts and return one ``(start, end)`` span per input part.

    Findings carry absolute offsets, so the caller needs the inverse mapping to
    know which text a finding belongs to and where inside it. The result is
    index-aligned with ``parts``, including the empty ones, so a caller can zip
    the two together.
    """
    chunks: list[str] = []
    spans: list[tuple[int, int]] = []
    offset = 0
    emitted = 0
    for part in parts:
        if not part:
            continue  # join_scan_text drops it, so it contributes no span.
        if emitted:
            chunks.append("\n")
            offset += 1  # The newline between two kept parts.
        start = offset
        chunks.append(part)
        offset += len(part)
        spans.append((start, offset))
        emitted += 1
    return "".join(chunks), tuple(spans)


class SecretScanner:
    """Runs betterleaks asynchronously and turns the report into findings."""

    def __init__(
        self,
        *,
        binary: str | None = None,
        config_path: str | None = None,
        timeout_seconds: float = 5.0,
        max_scan_bytes: int = 262144,
        min_secret_length: int = 4,
        cache: Any | None = None,
        cache_enabled: bool = True,
    ) -> None:
        self.binary = binary
        self.config_path = config_path
        self.timeout_seconds = timeout_seconds
        self.max_scan_bytes = max_scan_bytes
        self.min_secret_length = min_secret_length
        self.cache = cache if cache_enabled else None
        # Whole-text caches keyed by digest. The digest is over the exact text
        # handed to betterleaks; a scan truncated at max_scan_bytes stores under
        # a truncated-text key so a later full-length retry cannot hit it.
        self._negative_cache: dict[str, bool] = {}
        self._positive_cache: dict[str, tuple[Finding, ...]] = {}
        self._numeric_drop_warned = False

    async def check_binary(self) -> str:
        """Return the resolved binary path, raising :class:`ScanError` if absent.

        Called at init so a missing scanner is a startup failure rather than a
        per-request surprise that quietly opens the guardrail.
        """
        resolved = resolve_betterleaks_binary(self.binary)
        if resolved is None:
            raise ScanError(
                "betterleaks binary not found; set betterleaks_binary or BETTERLEAKS_BINARY",
                kind="missing_binary",
            )
        try:
            proc = await asyncio.create_subprocess_exec(
                resolved,
                "version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=self.timeout_seconds)
        except (TimeoutError, OSError) as exc:
            raise ScanError(
                f"betterleaks not executable at {resolved}: {exc}", kind="missing_binary"
            ) from exc
        version = (stdout or b"").decode("utf-8", "replace").strip()
        self.binary = resolved
        self._maybe_warn_numeric_findings(version)
        return version or "unknown"

    def _maybe_warn_numeric_findings(self, version: str) -> None:
        """Warn once when the detected betterleaks drops digit/dot-only findings."""
        if self._numeric_drop_warned or not _drops_numeric_findings(version):
            return
        self._numeric_drop_warned = True
        logger.warning(
            "secret_mask: betterleaks %s discards findings whose match is only digits "
            "and dots (e.g. bare IPv4); numeric/domain rules must end their regex with "
            "a letter to survive. See README 'Numeric and domain-only rules'.",
            version,
        )

    async def scan(self, text: str) -> tuple[Finding, ...]:
        """Return findings for ``text``, empty when nothing was detected."""
        if not text:
            return ()
        if len(text) < self.min_secret_length:
            return ()

        # Offsets in the report refer to the bytes betterleaks received, so the
        # scan target is truncated once, here, and both the digest and the
        # offsets are computed against that same string.
        payload = text.encode("utf-8")
        if len(payload) > self.max_scan_bytes:
            text = payload[: self.max_scan_bytes].decode("utf-8", "ignore")

        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if self._negative_cache.get(digest):
            return ()
        cached = self._positive_cache.get(digest)
        if cached is not None:
            return cached

        report = await self._run_betterleaks(text)
        findings = self.parse_report(
            report, scanned_text=text, min_secret_length=self.min_secret_length
        )

        if findings:
            self._positive_cache[digest] = findings
        else:
            self._negative_cache[digest] = True
        return findings

    async def _run_betterleaks(self, text: str) -> Any:
        """Spawn betterleaks once and return its parsed JSON report."""
        # check_binary() may never have run, leaving self.binary as the bare
        # configured name, so resolution happens here too.
        binary = resolve_scan_binary(self.binary)
        if binary is None:
            raise ScanError(
                "betterleaks binary not found; set betterleaks_binary or BETTERLEAKS_BINARY",
                kind="missing_binary",
            )

        config = self.config_path or default_betterleaks_config_path()
        # betterleaks reads the body from stdin and writes the JSON report to
        # stdout, so no temp file is involved and no scan target ever reaches
        # the shell argument list, where quoting and length limits both bite.
        argv: list[str] = [
            binary,
            "stdin",
            "--no-banner",
            "--log-level",
            "fatal",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]
        if config is not None:
            argv.extend(["--config", str(config)])

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(text.encode("utf-8")), timeout=self.timeout_seconds
            )
        except TimeoutError as exc:
            raise ScanError(f"betterleaks timed out after {self.timeout_seconds}s", kind="timeout") from exc
        except OSError as exc:
            raise ScanError(f"betterleaks could not be executed: {exc}", kind="missing_binary") from exc

        # A non-zero status here is a tool failure, not a detection:
        # --exit-code 0 forces 0 even when something matched.
        if proc.returncode != 0:
            detail = (stderr or b"").decode("utf-8", "replace").strip()
            raise ScanError(f"betterleaks exited {proc.returncode}: {detail[:200]}", kind="nonzero_exit")

        # No findings at all still writes an empty array; empty stdout means the
        # run never completed.
        if not stdout.strip():
            raise ScanError("betterleaks produced no report", kind="missing_report")

        raw = stdout.decode("utf-8", "replace")

        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ScanError(f"betterleaks report is not valid JSON: {exc}", kind="bad_report") from exc

    @staticmethod
    def parse_report(
        report: Any,
        *,
        scanned_text: str | None = None,
        min_secret_length: int = 4,
    ) -> tuple[Finding, ...]:
        """Reduce a betterleaks report to positioned findings.

        Two report shapes are accepted. betterleaks v1.x writes a bare JSON array;
        v2 writes an object envelope ``{"schema_version", "findings", "scan"}`` whose
        findings use snake_case keys and nest the secret under ``match.value``. Both are
        normalised here so the guardrail works against either backend.

        An absent or empty report means "nothing detected"; any other shape is
        malformed. Findings without a usable secret or position are dropped: the
        caller replaces by offset, and an offset it cannot trust is worse than a
        finding it never saw, because the verification pass would still block.

        ``scanned_text`` is the exact string handed to betterleaks. The v1
        reporter writes line-relative byte columns, so without it (hand-built
        reports in tests) a v1 finding comes back unpositioned; :meth:`scan`
        always passes it. v2 offsets are already whole-target character
        offsets and need no conversion.
        """
        if report is None:
            return ()
        if isinstance(report, list):
            entries: Iterable[Any] = report
            v2 = False
        elif isinstance(report, Mapping):
            # v2 wraps findings in an object; v1 never writes a bare object.
            raw_entries = report.get("findings")
            if not isinstance(raw_entries, list):
                raise ScanError(
                    "betterleaks report object had no findings list, expected v1 array or v2 envelope",
                    kind="bad_report",
                )
            entries = raw_entries
            v2 = True
        else:
            raise ScanError(
                f"betterleaks report had unexpected type {type(report).__name__}", kind="bad_report"
            )

        findings: list[Finding] = []
        seen: set[tuple[str, int, int]] = set()
        # Byte offset of each line start in the scanned text, computed once so
        # every v1 finding converts against the same table.
        scanned_bytes = scanned_text.encode("utf-8") if scanned_text is not None else None
        line_byte_starts: tuple[int, ...] = ()
        if scanned_bytes is not None:
            starts = [0]
            starts.extend(index + 1 for index, byte in enumerate(scanned_bytes) if byte == 0x0A)
            line_byte_starts = tuple(starts)
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if v2:
                secret = _v2_secret(entry)
                rule_id = entry.get("rule_id")
                fingerprint = _v2_fingerprint(entry)
                match = entry.get("match")
                source = match if isinstance(match, Mapping) else {}
                # v2 offsets are 0-based character offsets into the target.
                start = _as_int(source.get("start"))
                end = _as_int(source.get("end"))
                line = _as_int(source.get("start_line"))
                column = _as_int(source.get("start_column"))
                if start is not None and start >= 0:
                    column = start + 1
            else:
                secret = entry.get("Secret")
                rule_id = entry.get("RuleID")
                fingerprint = entry.get("Fingerprint")
                # v1 columns are 1-based byte offsets within their line and
                # inclusive at both ends. They are not offsets into the joined
                # target, and a non-ASCII prefix makes byte and character
                # positions disagree, so the conversion needs the scanned
                # text; see _v1_char_range.
                start_column = _as_int(entry.get("StartColumn"))
                end_column = _as_int(entry.get("EndColumn"))
                line = _as_int(entry.get("StartLine"))
                column = start_column
                start = end = -1
                if scanned_bytes is not None and isinstance(secret, str) and secret:
                    start, end = _v1_char_range(
                        scanned_bytes,
                        line_byte_starts,
                        secret=secret,
                        start_line=line,
                        start_column=start_column,
                        end_line=_as_int(entry.get("EndLine")),
                        end_column=end_column,
                    )
            if not isinstance(secret, str) or not secret:
                continue  # Empty match would replace between every character.
            if len(secret) < min_secret_length:
                continue
            rule = rule_id if isinstance(rule_id, str) else "unknown"
            if start is None or end is None or start < 0 or end < start:
                start = end = -1
            key = (rule, start, end)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule,
                    secret=secret,
                    fingerprint=fingerprint if isinstance(fingerprint, str) else "",
                    start=start,
                    end=end,
                    line=line or 0,
                    column=column or 0,
                )
            )
        # Longest first: replacing "abcd" before "abcd-long" would corrupt the
        # longer value and leave it detectable downstream.
        findings.sort(key=lambda f: len(f.secret), reverse=True)
        return tuple(findings)
