"""betterleaks invocation and report parsing.

The scan target is a tool-call body, not a git history, so betterleaks runs as
``betterleaks stdin``: the body goes in on stdin and the JSON report comes back
on stdout, which removes the temp file entirely. Every failure mode collapses
into :class:`ScanError` so callers make one fail-open/closed decision instead
of switching on exception types.

Contract verified against betterleaks 1.10.1 (nixpkgs) and 2.0.0-rc.17:

* ``--exit-code 0`` keeps a detection from masquerading as a tool failure.
* ``--no-banner --log-level fatal`` silences stderr, keeping stdout pure JSON.
* ``--report-format json --report-path -`` writes the report to stdout. v1.x
  emits a bare array; v2 emits an object envelope, which :meth:`parse_report`
  unwraps.
* ``--redact`` (100%) makes betterleaks replace every secret occurrence in the
  report's ``Match``/``Line`` fields with ``REDACTED`` before writing JSON. The
  guardrail uses that redacted ``Match`` as the masked text for irreversible
  mode, so masking is done by betterleaks itself and cannot miss an occurrence
  the way substring replacement can. ``Secret`` is also flattened to
  ``REDACTED``, so reversible mode (which needs the original value) is only
  available when the scanner was constructed with ``redact=False``.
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

from .allowlist import is_allowed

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


class ScanError(RuntimeError):
    """A scan could not produce a trustworthy verdict.

    Carries no secret material; the message is safe to log.
    """

    def __init__(self, message: str, *, kind: str = "unknown") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class Finding:
    """One betterleaks detection, reduced to the fields this guardrail uses.

    ``fingerprint`` is a value-free cache key. ``secret`` is the captured value
    (flattened to ``REDACTED`` when betterleaks ran with ``--redact``).
    ``redacted_match`` is the report's ``Match`` field after betterleaks applied
    ``--redact``; for irreversible mode it is the masked text source and is
    empty when redaction was disabled. ``Match``/line/column data and ``File``
    are otherwise dropped: the scan target is always stdin and replacement is
    substring-based, so positional data has no consumer.
    """

    rule_id: str
    secret: str
    fingerprint: str
    redacted_match: str = ""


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
    with message count. Positional fields are unused, so joining loses nothing.
    """
    return "\n".join(part for part in parts if part)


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
        redact: bool = True,
    ) -> None:
        self.binary = binary
        self.config_path = config_path
        self.timeout_seconds = timeout_seconds
        self.max_scan_bytes = max_scan_bytes
        self.min_secret_length = min_secret_length
        self.cache = cache if cache_enabled else None
        # Local negative cache so retries of the same body skip the spawn even
        # when litellm hands us no DualCache instance.
        self._negative_cache: dict[str, bool] = {}
        self._positive_cache: dict[str, tuple[Finding, ...]] = {}
        self._numeric_drop_warned = False
        # When False, --redact is omitted so Secret keeps the original value.
        # Irreversible masking uses betterleaks' own redacted Match and does not
        # need this; reversible mode does.
        self.redact = redact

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
        if len(text.encode("utf-8")) > self.max_scan_bytes:
            text = text.encode("utf-8")[: self.max_scan_bytes].decode("utf-8", "ignore")
        if len(text) < self.min_secret_length:
            return ()

        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if self._negative_cache.get(digest):
            return ()
        cached = self._positive_cache.get(digest)
        if cached is not None:
            return cached

        report = await self._run_betterleaks(text)
        findings = self.parse_report(report, min_secret_length=self.min_secret_length)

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
            # 100% redact: betterleaks replaces every secret occurrence in
            # Match/Line with REDACTED before writing JSON. Irreversible mode
            # uses that redacted Match as the masked text; reversible mode
            # needs the original Secret and is served by redact=False.
            "--redact",
        ]
        if not self.redact:
            # Drop the flag (and its optional value) so Secret stays original.
            argv = argv[:-1]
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
        min_secret_length: int = 4,
    ) -> tuple[Finding, ...]:
        """Reduce a betterleaks report to deduplicated findings.

                Two report shapes are accepted. betterleaks v1.x writes a bare JSON array;
        v2 writes an object envelope ``{"schema_version", "findings", "scan"}`` whose
        findings use snake_case keys and nest the secret under ``match.value``. Both are
        normalised here so the guardrail works against either backend.

                An absent or empty report means "nothing detected"; any other shape is
                malformed. Findings with an empty secret are dropped: betterleaks emits
                them occasionally and replacing on "" corrupts the text.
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
        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if v2:
                secret = _v2_secret(entry)
                rule_id = entry.get("rule_id")
                fingerprint = _v2_fingerprint(entry)
                match = entry.get("match")
                redacted_match = match.get("line") if isinstance(match, Mapping) else None
            else:
                secret = entry.get("Secret")
                rule_id = entry.get("RuleID")
                fingerprint = entry.get("Fingerprint")
                redacted_match = entry.get("Match")
            if not isinstance(secret, str) or not secret:
                continue  # Empty match would replace between every character.
            # With --redact, Secret is flattened to "REDACTED"; the original
            # value is unrecoverable, so only the redacted Match is usable.
            if secret == "REDACTED" and isinstance(redacted_match, str) and redacted_match:
                findings.append(
                    Finding(
                        rule_id=rule_id if isinstance(rule_id, str) else "unknown",
                        secret=secret,
                        fingerprint=fingerprint if isinstance(fingerprint, str) else "",
                        redacted_match=redacted_match,
                    )
                )
                continue
            if is_allowed(secret, min_secret_length=min_secret_length):
                # TOML allowlist only anchors what betterleaks captured; the Python
                # layer also drops repeats and obvious placeholders.
                continue
            if len(secret) < min_secret_length:
                continue
            key = f"{secret}:{rule_id}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id if isinstance(rule_id, str) else "unknown",
                    secret=secret,
                    fingerprint=fingerprint if isinstance(fingerprint, str) else "",
                    redacted_match=redacted_match if isinstance(redacted_match, str) else "",
                )
            )
        # Longest first: replacing "abcd" before "abcd-long" would corrupt the
        # longer value and leave it detectable downstream.
        findings.sort(key=lambda f: len(f.secret), reverse=True)
        return tuple(findings)
