import AllocatorProofs.Buddy
import AllocatorProofs.RangeList.Dynamic

/-!
# The two tiers together

`allocator/src/lib.rs` sends a layout with `max(size, align) > MAX_ALLOCATABLE_BYTES`
to the range-list allocator and every other layout to the buddy allocator, which
refills itself from the range-list allocator. `alloc` and `dealloc` apply the same
test and the same `range_request` rounding to the same layout, so a block is
always released to the tier, and with the size, it was taken from.

This file proves what the two tiers assume about each other:

* the buddy tier never rejects a layout routed to it as too large;
* the range tier's rounded request covers the layout;
* a buddy refill taken from the range-list allocator satisfies `Buddy.HeapOK`,
  and buddy memory stays reserved in the range-list allocator.

The spin locks and `OnceCell`s around the two allocators are not modelled: each
operation here is one critical section.
-/

namespace AllocatorProofs.TwoTier

open Buddy RangeList

/-! ## Routing and rounding -/

/-- A layout routed to the buddy tier fits its largest block, so `alloc` never
returns `"allocation exceeds buddy block size"` for it. -/
theorem buddy_request_fits {m L size align : ℕ}
    (hroute : max size align ≤ maxBytes m L) : requiredSize m size align ≤ maxBytes m L := by
  unfold requiredSize
  refine max_le hroute ?_
  unfold maxBytes blockSize
  exact Nat.pow_le_pow_right (by norm_num) (by omega)

/-- `range_request`: the size is rounded up to whole buddy pages. -/
theorem rangeRequest_size {M size : ℕ} (hM : 0 < M) :
    size ≤ nextMul size M ∧ M ∣ nextMul size M := by
  obtain ⟨h1, h2, -, -⟩ := nextMul_spec (v := size) hM
  exact ⟨h2, h1⟩

/-- `range_request`: the alignment `max(align, MAX)` satisfies both the layout
and the buddy page size, as both are powers of two. -/
theorem rangeRequest_align (a b : ℕ) : 2 ^ a ∣ max (2 ^ a) (2 ^ b) ∧ 2 ^ b ∣ max (2 ^ a) (2 ^ b) := by
  rcases le_total a b with h | h
  · rw [max_eq_right (Nat.pow_le_pow_right (by norm_num) h)]
    exact ⟨pow_dvd_pow 2 h, dvd_refl _⟩
  · rw [max_eq_left (Nat.pow_le_pow_right (by norm_num) h)]
    exact ⟨dvd_refl _, pow_dvd_pow 2 h⟩

/-! ## Buddy memory comes from, and stays reserved in, the range-list allocator -/

/-- Every top-level block the buddy allocator manages is reserved in the
range-list allocator. -/
def Backed (m L : ℕ) (tops : Set ℕ) (s : RangeList.State) : Prop :=
  ∀ t ∈ tops, Set.Ico t (t + maxBytes m L) ⊆ den s.reserved

/-- **A refill is valid.** What `alloc_for_buddy_allocator` returns (a range-list
allocation of `blocks` buddy pages, aligned to the page size) is exactly what the
buddy allocator requires of its refill callback. -/
theorem refill_heapOK {m L : ℕ} {p : Params} {s s' : RangeList.State} {tops : Set ℕ}
    {a blocks : ℕ} (hI : RangeList.Inv p s) (hb : Backed m L tops s)
    (ht : Took s s' a (maxBytes m L * blocks)) (hd : maxBytes m L ∣ a) (hpos : 0 < blocks) :
    HeapOK m L tops (some (a, maxBytes m L * blocks)) := by
  have hM := maxBytes_pos m L
  intro hp hsz he
  simp only [Option.some.injEq, Prod.mk.injEq] at he
  obtain ⟨rfl, rfl⟩ := he
  refine ⟨hd, Nat.le_mul_of_pos_right _ hpos, ?_⟩
  rw [Nat.mul_div_cancel_left _ hM]
  intro i hi hmem
  have h1 : a + i * maxBytes m L ∈ den s.reserved := hb _ hmem ⟨le_rfl, by omega⟩
  have h2 : a + i * maxBytes m L ∈ den s.regions := ht.wasFree ⟨by omega, by
    have : (i + 1) * maxBytes m L ≤ blocks * maxBytes m L := Nat.mul_le_mul_right _ (by omega)
    rw [Nat.add_mul, Nat.one_mul] at this
    rw [Nat.mul_comm (maxBytes m L) blocks]
    omega⟩
  exact Set.disjoint_left.mp hI.disj h2 h1

/-- After a refill, the old and the new buddy blocks are all reserved. -/
theorem refill_backed {m L : ℕ} {s s' : RangeList.State} {tops tops' : Set ℕ} {a blocks : ℕ}
    (hb : Backed m L tops s) (ht : Took s s' a (maxBytes m L * blocks))
    (hnew : ∀ t ∈ tops', t ∈ tops ∨ ∃ i < blocks, t = a + i * maxBytes m L) :
    Backed m L tops' s' := by
  intro t htm x hx
  rcases hnew t htm with h | ⟨i, hi, rfl⟩
  · exact ht.reservedGrows (hb t h hx)
  · refine ht.nowReserved ⟨by have := hx.1; omega, ?_⟩
    have : (i + 1) * maxBytes m L ≤ blocks * maxBytes m L := Nat.mul_le_mul_right _ (by omega)
    rw [Nat.add_mul, Nat.one_mul] at this
    rw [Nat.mul_comm (maxBytes m L) blocks]
    have := hx.2
    omega

/-- A range-tier allocation leaves buddy memory reserved. -/
theorem Backed.alloc {m L : ℕ} {s s' : RangeList.State} {tops : Set ℕ} {a size : ℕ}
    (hb : Backed m L tops s) (ht : Took s s' a size) : Backed m L tops s' :=
  fun t htm => (hb t htm).trans ht.reservedGrows

/-- A release keeps everything outside the released range reserved. -/
theorem Gave.stillReserved {p : Params} {s s' : RangeList.State} {a size : ℕ}
    (hc : Core p s) (hg : Gave s s' a size) {x : ℕ} (hx : x ∈ den s.reserved)
    (hout : x ∉ Set.Ico a (a + size)) : x ∈ den s'.reserved := by
  have : x ∈ den s'.regions ∪ den s'.reserved := by
    rw [hg.conserve]; exact Or.inr hx
  rcases this with h | h
  · rcases hg.freeOnly h with h' | h'
    · exact absurd hx (Set.disjoint_left.mp hc.disj h')
    · exact absurd h' hout
  · exact h

/-- A range-tier release of memory that is not buddy memory leaves buddy memory
reserved. -/
theorem Backed.dealloc {m L : ℕ} {p : Params} {s s' : RangeList.State} {tops : Set ℕ}
    {a size : ℕ} (hb : Backed m L tops s) (hc : Core p s) (hg : Gave s s' a size)
    (hsep : ∀ t ∈ tops, Disjoint (Set.Ico t (t + maxBytes m L)) (Set.Ico a (a + size))) :
    Backed m L tops s' :=
  fun t htm _ hx =>
    Gave.stillReserved hc hg (hb t htm hx) (Set.disjoint_left.mp (hsep t htm) hx)

end AllocatorProofs.TwoTier
