{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      flake-utils,
      rust-overlay,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
        inherit (pkgs.leanPackages) buildLakePackage lean4 mathlib;
        allocatorProofs = buildLakePackage {
          pname = "allocatorProofs";
          version = "0";
          src = ./proofs/allocator;
          leanDeps = [ mathlib ];
        };
        # Same override list `buildLakePackage` passes to `lake --packages`,
        # exported so `lake build` also works inside the dev shell.
        lakePackages = pkgs.writeText "lake-overrides.json" (
          builtins.toJSON {
            schemaVersion = "1.2.0";
            packages = map (dep: {
              type = "path";
              name = dep.passthru.lakePackageName or dep.pname;
              inherited = false;
              dir = "${dep}";
            }) allocatorProofs.allLeanDeps;
          }
        );
      in
      {
        packages.allocator-proofs = allocatorProofs;
        checks.allocator-proofs = allocatorProofs;

        # `nix develop .#lean`, then `lake build --packages=$LAKE_PACKAGES`
        # in proofs/allocator.
        devShells.lean = pkgs.mkShell {
          packages = [ lean4 ];
          buildInputs = [ mathlib ];
          LAKE_PACKAGES = lakePackages;
          LAKE_NO_CACHE = "1";
          RESERVOIR_API_URL = "";
        };

        devShells.default = pkgs.mkShell {
          packages = [
            (pkgs.rust-bin.nightly.latest.default.override {
              targets = [ "aarch64-unknown-none-softfloat" "aarch64-unknown-uefi" ];
              extensions = [ "rust-src" "llvm-tools-preview" ];
            })
            pkgs.qemu
            pkgs.dtc
            pkgs.cargo-binutils
            pkgs.gdb
            pkgs.mtools
          ];
        };
      }
    );
}
