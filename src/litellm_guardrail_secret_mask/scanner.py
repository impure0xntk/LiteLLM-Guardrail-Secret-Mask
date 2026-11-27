"""gitleaks invocation and report parsing.

The scan target is a tool-call body, not a git history, so gitleaks runs in
``--no-git`` mode against a temp file and the verdict comes from the JSON
report rather than the exit code. Every failure mode collapses into
:class:`ScanError` so callers make one fail-open/closed decision instead of
switching on exception types.

Contract verified against gitleaks 8.30.1:

* ``--exit-code 0`` keeps a detection from masquerading as a tool failure.
* ``--no-banner --log-level fatal`` silences stderr; ``-v`` alone still leaves
  ``INF scanned ~42 bytes`` behind.
* ``--redact`` is deliberately *not* passed: it flattens ``Secret`` and
  ``Match`` to ``REDACTED``, and ``Secret`` is the replacement source.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .allowlist import is_allowed

__all__ = [
    "Finding",
    "ScanError",
    "SecretScanner",
    "default_gitleaks_config_path",
    "looks_like_secret",
    "resolve_gitleaks_binary",
]

# Cheap prefilter mirroring gitleaks' own keyword pass. A text carrying none of
# these cannot match the bundled rules, so the process never spawns.
_SECRET_KEYWORDS: tuple[str, ...] = (
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "auth",
    "bearer",
    "private",
    "akia",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "npm_",
    "sgkey-",
    "-----begin",
    "postgres://",
    "mysql://",
    "mongodb",
    "amqp://",
    "apikey",
    "api_key",
    "access_key",
    "client_secret",
)

_ENV_BINARY_VAR = "GITLEAKS_BINARY"


class ScanError(RuntimeError):
    """A scan could not produce a trustworthy verdict.

    Carries no secret material; the message is safe to log.
    """

    def __init__(self, message: str, *, kind: str = "unknown") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class Finding:
    """One gitleaks detection, reduced to the fields this guardrail uses.

    ``fingerprint`` is a value-free cache key. ``Match``, line/column data and
    ``File`` are dropped: the scan target is always a temp file and replacement
    is substring-based, so positional data has no consumer.
    """

    rule_id: str
    secret: str
    fingerprint: str


def resolve_gitleaks_binary(explicit: str | None = None) -> str | None:
    """Resolve the gitleaks binary.

    Order: explicit config, ``GITLEAKS_BINARY``, the store path recorded by
    nix/package.nix, then ``PATH``. Returns None when nothing resolves so the
    caller can fail closed with a clear message instead of an OSError.
    """
    candidates: list[str] = []
    if explicit and explicit != "gitleaks":
        candidates.append(explicit)
    env = os.environ.get(_ENV_BINARY_VAR)
    if env:
        candidates.append(env)
    if explicit == "gitleaks":
        candidates.append("gitleaks")

    for candidate in candidates:
        resolved = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if resolved and os.path.exists(resolved):
            return resolved

    try:
        from ._gitleaks_path import GITLEAKS_BINARY  # type: ignore[attr-defined]

        if GITLEAKS_BINARY and os.path.exists(GITLEAKS_BINARY):
            return str(GITLEAKS_BINARY)
    except ImportError:
        pass  # Not running from a nix-built package; PATH is the last resort.

    return shutil.which("gitleaks")


def default_gitleaks_config_path() -> Path | None:
    """Return the gitleaks config bundled with the package, when present."""
    bundled = Path(__file__).parent / "data" / "gitleaks.toml"
    if bundled.exists():
        return bundled
    # Editable installs keep the config at the repo root instead of in data/.
    repo_config = Path(__file__).resolve().parents[2] / "config" / "gitleaks.toml"
    if repo_config.exists():
        return repo_config
    return None


def resolve_scan_binary(configured: str | None) -> str | None:
    """Pick the binary to spawn, preferring a resolution that exists.

    An explicit absolute path is honoured even when missing, so a wrong one
    keeps reporting ``missing_binary`` instead of silently becoming whatever
    ``GITLEAKS_BINARY`` or PATH happens to point at.
    """
    if configured and Path(configured).is_absolute() and not Path(configured).exists():
        return configured
    return resolve_gitleaks_binary(configured)


def looks_like_secret(text: str) -> bool:
    """Cheap prefilter: True when the text could plausibly contain a secret."""
    lowered = text.lower()
    return any(keyword in lowered for keyword in _SECRET_KEYWORDS)


def join_scan_text(parts: Sequence[str]) -> str:
    """Concatenate per-message texts into one scan target.

    One gitleaks spawn per request keeps the fixed process cost from scaling
    with message count. Positional fields are unused, so joining loses nothing.
    """
    return "\n".join(part for part in parts if part)


class SecretScanner:
    """Runs gitleaks asynchronously and turns the report into findings."""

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
        # Local negative cache so retries of the same body skip the spawn even
        # when litellm hands us no DualCache instance.
        self._negative_cache: dict[str, bool] = {}
        self._positive_cache: dict[str, tuple[Finding, ...]] = {}

    async def check_binary(self) -> str:
        """Return the resolved binary path, raising :class:`ScanError` if absent.

        Called at init so a missing scanner is a startup failure rather than a
        per-request surprise that quietly opens the guardrail.
        """
        resolved = resolve_gitleaks_binary(self.binary)
        if resolved is None:
            raise ScanError(
                "gitleaks binary not found; set gitleaks_binary or GITLEAKS_BINARY",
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
            raise ScanError(f"gitleaks not executable at {resolved}: {exc}", kind="missing_binary") from exc
        version = (stdout or b"").decode("utf-8", "replace").strip()
        self.binary = resolved
        return version or "unknown"

    async def scan(self, text: str) -> tuple[Finding, ...]:
        """Return findings for ``text``, empty when nothing was detected."""
        if not text:
            return ()
        if len(text.encode("utf-8")) > self.max_scan_bytes:
            text = text.encode("utf-8")[: self.max_scan_bytes].decode("utf-8", "ignore")
        if len(text) < self.min_secret_length or not looks_like_secret(text):
            return ()

        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if self._negative_cache.get(digest):
            return ()
        cached = self._positive_cache.get(digest)
        if cached is not None:
            return cached

        report = await self._run_gitleaks(text)
        findings = self.parse_report(report, min_secret_length=self.min_secret_length)

        if findings:
            self._positive_cache[digest] = findings
        else:
            self._negative_cache[digest] = True
        return findings

    async def _run_gitleaks(self, text: str) -> Any:
        """Spawn gitleaks once and return its parsed JSON report."""
        # check_binary() may never have run, leaving self.binary as the bare
        # configured name, so resolution happens here too.
        binary = resolve_scan_binary(self.binary)
        if binary is None:
            raise ScanError(
                "gitleaks binary not found; set gitleaks_binary or GITLEAKS_BINARY",
                kind="missing_binary",
            )

        config = self.config_path or default_gitleaks_config_path()
        # gitleaks reads only from a path, never stdin, so the body goes to a
        # temp file. NamedTemporaryFile keeps the scan target off the shell
        # argument list, where quoting and length limits both bite.
        with tempfile.TemporaryDirectory(prefix="secret-mask-") as workdir:
            target = Path(workdir) / "body.txt"
            report_path = Path(workdir) / "report.json"
            target.write_text(text, encoding="utf-8")

            argv: list[str] = [
                binary,
                "detect",
                "--no-git",
                "--no-banner",
                "--log-level",
                "fatal",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "-s",
                str(target),
            ]
            if config is not None:
                argv.extend(["--config", str(config)])

            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout_seconds)
            except TimeoutError as exc:
                raise ScanError(f"gitleaks timed out after {self.timeout_seconds}s", kind="timeout") from exc
            except OSError as exc:
                raise ScanError(f"gitleaks could not be executed: {exc}", kind="missing_binary") from exc

            # A non-zero status here is a tool failure, not a detection:
            # --exit-code 0 forces 0 even when something matched.
            if proc.returncode != 0:
                detail = (stderr or b"").decode("utf-8", "replace").strip()
                raise ScanError(f"gitleaks exited {proc.returncode}: {detail[:200]}", kind="nonzero_exit")

            if not report_path.exists():
                # No findings at all still writes an empty array; a missing file
                # means the run never completed.
                raise ScanError("gitleaks produced no report", kind="missing_report")

            try:
                raw = report_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ScanError(f"gitleaks report unreadable: {exc}", kind="missing_report") from exc

        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ScanError(f"gitleaks report is not valid JSON: {exc}", kind="bad_report") from exc

    @staticmethod
    def parse_report(
        report: Any,
        *,
        min_secret_length: int = 4,
    ) -> tuple[Finding, ...]:
        """Reduce a gitleaks report to deduplicated findings.

        An absent or empty report means "nothing detected"; an object or any
        other shape is malformed. Findings with an empty ``Secret`` are dropped:
        gitleaks emits them occasionally and replacing on "" corrupts the text.
        """
        if report is None:
            return ()
        if isinstance(report, list):
            entries: Iterable[Any] = report
        elif isinstance(report, Mapping):
            # gitleaks writes [] for "no findings"; a lone object is malformed.
            raise ScanError("gitleaks report was an object, expected a list", kind="bad_report")
        else:
            raise ScanError(f"gitleaks report had unexpected type {type(report).__name__}", kind="bad_report")

        findings: list[Finding] = []
        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            secret = entry.get("Secret")
            if not isinstance(secret, str) or not secret:
                continue  # Empty match would replace between every character.
            if is_allowed(secret, min_secret_length=min_secret_length):
                # TOML allowlist only anchors what gitleaks captured; the Python
                # layer also drops repeats and obvious placeholders.
                continue
            if len(secret) < min_secret_length:
                continue
            rule_id = entry.get("RuleID")
            fingerprint = entry.get("Fingerprint")
            key = f"{secret}:{rule_id}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id if isinstance(rule_id, str) else "unknown",
                    secret=secret,
                    fingerprint=fingerprint if isinstance(fingerprint, str) else "",
                )
            )
        # Longest first: replacing "abcd" before "abcd-long" would corrupt the
        # longer value and leave it detectable downstream.
        findings.sort(key=lambda f: len(f.secret), reverse=True)
        return tuple(findings)
