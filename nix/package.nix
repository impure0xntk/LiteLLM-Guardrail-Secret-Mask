{
  # Derivation for `litellm-guardrail-secret-mask`.
  #
  # Mirrors pyproject.toml: hatchling-built wheel with `litellm>=1.102`
  # as the single runtime dependency. Kept here so flake.nix stays a
  # thin composition layer.
  #
  # betterleaks is a runtime requirement of the guardrail itself, so it is a
  # propagated build input rather than a devShell-only convenience: the
  # consuming litellm environment must be able to resolve the binary.
  lib,
  buildPythonPackage,
  hatchling,
  litellm,
  betterleaks,
  python,
}:

buildPythonPackage rec {
  pname = "litellm-guardrail-secret-mask";
  version = "0.1.0";

  src = lib.cleanSource ../.;

  pyproject = true;

  build-system = [ hatchling ];

  buildInputs = [ ];

  propagatedBuildInputs = [
    litellm
    betterleaks
  ];

  dontConfigure = true;

  # Test deps (pytest, pytest-asyncio, pyyaml) are dev-only and are
  # pulled by `uv sync` in the dev shell, not by the published wheel.
  doCheck = false;

  # Record the resolved binary next to the module so a deployment that does not
  # set BETTERLEAKS_BINARY still resolves betterleaks from the nix store.
  postInstall = ''
    cat > "$out/${python.sitePackages}/litellm_guardrail_secret_mask/_betterleaks_path.py" <<'EOF'
BETTERLEAKS_BINARY = "${betterleaks}/bin/betterleaks"
EOF
  '';

  pythonImportsCheck = [ "litellm_guardrail_secret_mask" ];

  meta = {
    description = "LiteLLM custom guardrail that detects and masks secrets in LLM traffic using betterleaks.";
    homepage = "https://github.com/impure0xntk/LiteLLM-Guardrail-Secret-Mask";
    license = lib.licenses.asl20;
    platforms = lib.platforms.unix;
  };
}
