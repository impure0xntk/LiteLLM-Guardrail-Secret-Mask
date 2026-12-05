{
  # Runs the suite inside the nix store, with betterleaks on PATH so the
  # integration tests exercise the real scanner rather than skipping.
  source ? ../.,
  lib,
  buildPythonPackage,
  hatchling,
  litellm,
  betterleaks,
  pytestCheckHook,
  pytest-asyncio,
  python3,
}:

buildPythonPackage {
  pname = "litellm-guardrail-secret-mask-tests";
  version = "0.1.0";
  format = "pyproject";

  src = source;

  build-system = [ hatchling ];

  propagatedBuildInputs = [
    litellm
    betterleaks
  ];

  nativeCheckInputs = [
    pytestCheckHook
    pytest-asyncio
    python3
  ];

  dontConfigure = true;

  # Absolute store path keeps the guardrail independent of operator PATH and
  # turns on tests/test_real_betterleaks.py, which skips without a binary.
  preCheck = ''
    export BETTERLEAKS_BINARY="${betterleaks}/bin/betterleaks"
    mkdir -p tests/fixtures
    cat > tests/fixtures/mock-betterleaks <<'MOCK_EOF'
#!${python3}/bin/python3
"""Test double for the betterleaks CLI (kept in sync with tests/fixtures)."""
from __future__ import annotations

import json
import os
import sys
import time

MODE = os.environ.get("MOCK_BETTERLEAKS_MODE", "clean")


def _flag(argv: list[str], name: str) -> str | None:
    for index, token in enumerate(argv):
        if token == name and index + 1 < len(argv):
            return argv[index + 1]
    return None


def main(argv: list[str]) -> int:
    if not argv:
        return 2
    if argv[0] == "version":
        sys.stdout.write("1.10.1 (mock)\n")
        return 0
    if argv[0] != "stdin":
        return 2
    if MODE == "fail":
        sys.stderr.write("mock betterleaks configured to fail\n")
        return 1
    if MODE == "slow":
        time.sleep(float(os.environ.get("MOCK_BETTERLEAKS_SLEEP", "2")))
    source = sys.stdin.read()
    report_path = _flag(argv, "--report-path")
    if MODE == "no-report" or report_path != "-":
        return 0
    if MODE == "garbage":
        sys.stdout.write("{not json")
        return 0
    findings: list[dict[str, object]] = []
    if MODE == "findings":
        secret = os.environ.get("MOCK_BETTERLEAKS_SECRET", "")
        rule = os.environ.get("MOCK_BETTERLEAKS_RULE", "generic-api-key")
        findings.append(
            {
                "RuleID": rule,
                "Description": "mock finding",
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 1,
                "EndColumn": len(secret) + 1,
                "Match": f'key = "{secret}"',
                "Secret": secret,
                "File": "",
                "Entropy": 5.0,
                "Fingerprint": f"mock:{rule}",
            }
        )
    elif MODE == "empty-secret":
        findings.append({"RuleID": "generic-api-key", "Secret": "", "Fingerprint": "mock:empty"})
    json.dump(findings, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
MOCK_EOF
    chmod +x tests/fixtures/mock-betterleaks
  '';

  pytestFlags = [ "tests" ];

  meta = {
    description = "Test suite for the litellm secret-mask guardrail.";
    platforms = lib.platforms.unix;
  };
}