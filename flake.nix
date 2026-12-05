{
  description = "litellm custom guardrail that detects and masks secrets in LLM traffic using betterleaks";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        python = pkgs.python313;
        pythonPackages = pkgs.python313Packages;
        guardrailPkg = pkgs.python313Packages.callPackage ./nix/package.nix { };
      in
      {
        packages.default = guardrailPkg;

        checks = {
          tests = pkgs.python313Packages.callPackage ./nix/tests.nix {
            python3 = pkgs.python313;
          };
        };

        devShells.default = pkgs.mkShell {
          name = "litellm-guardrail-secret-mask";

          packages = with pkgs; [
            python
            uv
            betterleaks
            pythonPackages.pytest
            pythonPackages.pytest-asyncio
            pythonPackages.ruff
            stdenv.cc.cc.lib
          ];

          shellHook = ''
            export PYTHONDONTWRITEBYTECODE=1
            export PYTHONUNBUFFERED=1
            export LD_LIBRARY_PATH="${pkgs.stdenv.cc.cc.lib}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            # Absolute store path: keep the guardrail independent of operator PATH.
            export BETTERLEAKS_BINARY="${pkgs.betterleaks}/bin/betterleaks"
            uv sync --all-extras
          '';

          UV_PYTHON = "${python}/bin/python3";
        };

        apps = {
          lint = {
            type = "app";
            program = "${pythonPackages.ruff}/bin/ruff";
            args = [ "check" "src" "tests" ];
          };
          format = {
            type = "app";
            program = "${pythonPackages.ruff}/bin/ruff";
            args = [ "format" "src" "tests" ];
          };
        };
      });
}
