"""Audit logging.

One JSON object per line, never per-secret content. The log carries the rule
id, the betterleaks fingerprint (which contains no secret material) and timing
exactly so an operator can answer "did something fire, and which rule" without
the log itself becoming the leak.

Reversible mode puts a plaintext-recoverable map on request metadata, so
:func:`redact_metadata` exists to strip ``secret_tokens`` before anything else
writes that metadata out.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "SECRET_TOKENS_KEY",
    "AuditLogger",
    "redact_metadata",
]

logger = logging.getLogger(__name__)

# Metadata key holding the reversible-mode token map. Name is stable because
# both the pre-call and streaming hooks must agree on it.
SECRET_TOKENS_KEY = "secret_tokens"


def redact_metadata(metadata: Any) -> Any:
    """Return metadata with the reversible token map removed.

    The map is plaintext-recoverable by construction; dropping it here is what
    keeps a reversible deployment from writing credentials into every log,
    spend row and callback that already records request metadata.
    """
    if not isinstance(metadata, dict) or SECRET_TOKENS_KEY not in metadata:
        return metadata
    cleaned = dict(metadata)
    cleaned.pop(SECRET_TOKENS_KEY, None)
    return cleaned


class AuditLogger:
    """Append-only JSONL sink for guardrail decisions."""

    def __init__(self, path: str | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def write(
        self,
        *,
        direction: str,
        rule_id: str,
        fingerprint: str,
        count: int,
        action: str,
        elapsed_ms: float,
        request_id: str | None = None,
        session_id: str | None = None,
    ) -> None:
        """Record one finding.

        Deliberately excludes the secret value and the betterleaks ``Match`` line;
        both would turn the audit trail into a second copy of the leak.
        """
        if not self.enabled:
            return
        record = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_id": session_id or "",
            "request_id": request_id or "",
            "direction": direction,
            "rule_id": rule_id,
            "fingerprint": fingerprint,
            "count": count,
            "action": action,
            "elapsed_ms": round(elapsed_ms, 3),
        }
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        try:
            with self._lock:
                assert self.path is not None
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        except OSError:  # pragma: no cover - audit must never break a request
            logger.warning("secret_mask: audit log write failed", exc_info=True)
