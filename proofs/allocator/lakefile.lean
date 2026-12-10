import Lake
open Lake DSL

package allocatorProofs

-- Mathlib is supplied by Nix (`nix develop .#lean`, `nix build .#allocator-proofs`)
-- through `lake --packages`, so the manifest stays empty and nothing is cloned.
require "leanprover-community" / "mathlib" @ git "v4.35.0"

@[default_target] lean_lib AllocatorProofs
