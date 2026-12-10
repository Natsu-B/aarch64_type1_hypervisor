# Allocator proofs

Lean 4 models of the `allocator` crate and machine-checked proofs of its
memory-safety invariants. The models are written by hand from the Rust source;
each file starts with a section that maps its definitions to the Rust code and
lists what it abstracts.

## Checking the proofs

```sh
nix build --accept-flake-config .#allocator-proofs   # from the repository root
```

To work on them:

```sh
nix develop --accept-flake-config .#lean
cd proofs/allocator
lake build --packages=$LAKE_PACKAGES
```

Lean and Mathlib come from nixpkgs (`leanPackages`), so nothing is cloned and
Mathlib is not rebuilt. `lean-toolchain` only tells editors which Lean to
expect.

## What is proved

| File | Rust code | Main theorems |
| --- | --- | --- |
| `Buddy.lean` | `buddy_allocator.rs` | `alloc_spec`, `dealloc_spec`, `all_free_coalesced`, `Inv.live_disjoint`, `Ledger.alloc`, `Ledger.dealloc` |
| `RangeList/Basic.lean` | `MemoryRegions`, `RegionEdit` | `WF.splice`, `cut_spec`, `WF.interval_in_region` |
| `RangeList/Plan.lean` | `plan_insert`, `plan_reserved_removal` | `planInsert_spec`, `planReservedRemoval_spec` |
| `RangeList/Alloc.lean` | `plan_allocation` | `planAllocation_spec`, `planAllocation_none` |
| `RangeList/Block.lean` | `allocate_region`, `try_deallocate_region`, `overflow_wrapping` | `allocateRegion_spec`, `tryDeallocateRegion_spec`, `overflowWrapping_spec`, `deallocate_whole_ok` |
| `RangeList/Boot.lean` | `add_region_internal`, `check_regions`, `trim_for_boot` | `addRegion_spec`, `checkRegions_spec`, `trimForBoot_spec` |
| `RangeList/Dynamic.lean` | `add_reserved_region_dynamic` | `addReservedDynamic_spec` |
| `TwoTier.lean` | `lib.rs` | `refill_heapOK`, `refill_backed`, `Backed.dealloc`, `buddy_request_fits` |

Buddy allocator, for a state whose free and live blocks partition the managed
memory (`Buddy.Inv`):

* `alloc` never panics. The block it returns was not live, is aligned to its
  size, is large enough for the layout, and overlaps no other live block.
* `dealloc` of a live block with its original layout keeps the partition.
* A free block's buddy is never free as well, so once nothing is live every
  block is back on the top level (`all_free_coalesced`).
* `allocated` equals the total size of the live blocks; `saturating_sub` never
  saturates.

Range-list allocator, for well-formed lists (`WF`: sorted, separated by a gap,
no empty entry, no overflow):

* `plan_insert` yields the union, `plan_reserved_removal` removes exactly a
  range that lies inside one reserved entry, and `plan_allocation` moves exactly
  an aligned free range to the reserved list. `plan_allocation` fails only when
  no free region fits.
* After `finalize`, the free list is the available memory minus the reserved
  memory.
* `allocate_region` and `try_deallocate_region` never panic, keep the free and
  reserved lists disjoint and well formed, and neither create nor lose memory.
  Metadata growth takes its new block from free memory.
* `array length + deallocation_credits <= capacity` holds for both arrays, and
  releasing a whole live allocation therefore always succeeds without growing
  the metadata (`deallocate_whole_ok`). This is the `expect` in
  `deallocate_region` and the `panic!` in `GlobalAlloc::dealloc`.
* `trim_for_boot` never panics and leaves only the reserve chunk free.

## What is not proved

* The link between the models and the Rust source is by inspection. Nothing
  checks it mechanically; a change to the Rust code needs a matching change
  here.
* Memory contents. The intrusive list nodes written into free blocks and the
  raw copy in `overflow_wrapping` are represented by the lists they encode. The
  proofs show the addresses involved are free at that point, not that the
  pointer code is sound.
* Integer wrap-around in the buddy allocator. Addresses there are natural
  numbers; the proofs show every address stays inside a managed block. The
  range-list model keeps the checked arithmetic on new inputs.
* Locking, `OnceCell`, the `GlobalAlloc` plumbing and `aligned_box.rs`.
* The state `check_regions` leaves behind when it returns an error.
