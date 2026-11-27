{
  # Runs the suite inside the nix store, with gitleaks on PATH so the
  # integration tests exercise the real scanner rather than skipping.
  lib,
  buildPythonPackage,
  hatchling,
  litellm,
  gitleaks,
  pytestCheckHook,
  pytest-asyncio,
}:

buildPythonPackage {
  pname = "litellm-guardrail-secret-mask-tests";
  version = "0.1.0";
  format = "pyproject";

  src = lib.cleanSource ../.;

  build-system = [ hatchling ];

  propagatedBuildInputs = [
    litellm
    gitleaks
  ];

  nativeCheckInputs = [
    pytestCheckHook
    pytest-asyncio
  ];

  dontConfigure = true;

  # Absolute store path keeps the guardrail independent of operator PATH and
  # turns on tests/test_real_gitleaks.py, which skips without a binary.
  preCheck = ''
    export GITLEAKS_BINARY="${gitleaks}/bin/gitleaks"
  '';

  pytestFlagsArray = [ "tests" ];

  meta = {
    description = "Test suite for the litellm secret-mask guardrail.";
    platforms = lib.platforms.unix;
  };
}
