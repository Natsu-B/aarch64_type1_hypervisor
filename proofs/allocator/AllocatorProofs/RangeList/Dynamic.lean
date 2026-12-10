import AllocatorProofs.RangeList.Boot

/-!
# Range-list allocator: `add_reserved_region_dynamic`

A model of the pre-finalization search for a reserved range, and the proof that
the range it picks is aligned, lies in available memory and inside the requested
window, and overlaps nothing reserved before.

`probe` is the inner `loop` for one free region: `found` is `break region_start`,
`next` is `continue 'regions`, and `fail` is the `"requested size overflow"`
error.
-/

namespace AllocatorProofs.RangeList

theorem alignUp_some {U v a r : ℕ} (h : alignUp U v a = some r) :
    a ∣ r ∧ v ≤ r ∧ r ≤ U := by
  unfold alignUp at h
  split at h
  · simp at h
  · rename_i ha
    split at h
    · rename_i hU
      simp only [Option.some.injEq] at h
      subst h
      obtain ⟨n1, n2, -, -⟩ := nextMul_spec (v := v) (Nat.pos_of_ne_zero ha)
      exact ⟨n1, n2, hU⟩
    · simp at h

/-- Outcome of the search inside one free region. -/
inductive Probe where
  | found (a : ℕ)
  | next
  | fail

-- The named hypotheses are what the termination proof reads from its context.
set_option linter.unusedVariables false in
/-- The inner `loop` of `add_reserved_region_dynamic`. -/
def probe (U : ℕ) (reserved : List Region) (size align regEnd cursor : ℕ) : Probe :=
  match h : alignUp U cursor align with
  | none => .next
  | some a =>
    if U < a + size then .fail
    else if hfit : regEnd < a + size then .next
    else
      match predOf reserved (pp (fun r => decide (r.addr < a + size)) reserved) with
      | some c =>
        if hc : a < c.stop then probe U reserved size align regEnd c.stop else .found a
      | none => .found a
termination_by regEnd + 1 - cursor
decreasing_by
  have := (alignUp_some h).2.1
  omega

/-- `range_end < reg_addr`: the window lies below this and every later region. -/
def rangeBelow (range : Option (ℕ × ℕ)) (addr : ℕ) : Bool :=
  match range with
  | some w => decide (w.2 < addr)
  | none => false

/-- `cursor = max(cursor, range_start)`. -/
def rangeStart (range : Option (ℕ × ℕ)) (addr : ℕ) : ℕ :=
  match range with
  | some w => max addr w.1
  | none => addr

/-- `reg_end = min(reg_end, range_end)`. -/
def rangeEnd (range : Option (ℕ × ℕ)) (stop : ℕ) : ℕ :=
  match range with
  | some w => min stop w.2
  | none => stop

/-- `range_start.checked_add(range_size)` overflows. -/
def rangeOverflows (U : ℕ) (allocRange : Option (ℕ × ℕ)) : Bool :=
  match allocRange with
  | some w => decide (U < w.1 + w.2)
  | none => false

theorem rangeStart_spec (range : Option (ℕ × ℕ)) (addr : ℕ) :
    addr ≤ rangeStart range addr ∧ ∀ w, range = some w → w.1 ≤ rangeStart range addr := by
  cases range with
  | none => exact ⟨le_rfl, by simp⟩
  | some w => exact ⟨le_max_left _ _, by rintro w' h; cases h; exact le_max_right _ _⟩

theorem rangeEnd_spec (range : Option (ℕ × ℕ)) (stop : ℕ) :
    rangeEnd range stop ≤ stop ∧ ∀ w, range = some w → rangeEnd range stop ≤ w.2 := by
  cases range with
  | none => exact ⟨le_rfl, by simp⟩
  | some w => exact ⟨min_le_left _ _, by rintro w' h; cases h; exact min_le_right _ _⟩

/-- The `'regions` loop of `add_reserved_region_dynamic`. The outer `none` is an
`Err`, the inner `none` is `Ok(None)`. -/
def dynGo (U : ℕ) (reserved : List Region) (size align : ℕ) (range : Option (ℕ × ℕ)) :
    List Region → Option (Option ℕ)
  | [] => some none
  | reg :: rest =>
    if rangeBelow range reg.addr = true then some none
    else
      match probe U reserved size align (rangeEnd range reg.stop) (rangeStart range reg.addr) with
      | .found a => some (some a)
      | .next => dynGo U reserved size align range rest
      | .fail => none

/-- `add_reserved_region_dynamic`. -/
def addReservedDynamic (p : Params) (s : State) (size : ℕ) (align : Option ℕ)
    (allocRange : Option (ℕ × ℕ)) : Option (Option (ℕ × State)) :=
  if s.allocatable then none
  else if size = 0 then some none
  else if rangeOverflows p.U allocRange = true then none
  else
    match dynGo p.U s.reserved size (max (align.getD 1) 1)
        (allocRange.map fun w => (w.1, w.1 + w.2)) s.regions with
    | none => none
    | some none => some none
    | some (some a) =>
      match addRegion p.U s.reserved s.reservedCap ⟨a, size⟩ with
      | none => none
      | some l => some (some (a, { s with reserved := l }))

theorem probe_spec {U : ℕ} {reserved : List Region} {size align regEnd : ℕ}
    (hres : WF U reserved) (n : ℕ) :
    ∀ cursor a, regEnd + 1 - cursor = n →
      probe U reserved size align regEnd cursor = .found a →
      align ∣ a ∧ cursor ≤ a ∧ a + size ≤ regEnd ∧
        ∀ x ∈ den reserved, ¬ (a ≤ x ∧ x < a + size) := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro cursor a hn h
    rw [probe] at h
    split at h
    · simp at h
    rename_i a0 ha0
    obtain ⟨hdvd, hle, -⟩ := alignUp_some ha0
    split at h
    · simp at h
    split at h
    · simp at h
    rename_i hU hfit
    obtain ⟨A, B, hl, hlen, hA, hB⟩ :=
      pp_spec (fun r => decide (r.addr < a0 + size)) reserved
    subst hl
    have hBge : ∀ b ∈ B, a0 + size ≤ b.addr := by
      have hwB : WF U B := hres.of_append_right
      cases B with
      | nil => simp
      | cons b0 B =>
        have h0 : a0 + size ≤ b0.addr := by simpa using hB b0 (by simp)
        intro b hb
        rcases List.mem_cons.mp hb with rfl | hb
        · exact h0
        · have := (List.pairwise_cons.mp hwB.sep).1 b hb
          unfold Region.stop at this; omega
    have hfound : (∀ c ∈ A, c.stop ≤ a0) → Probe.found a0 = Probe.found a →
        align ∣ a ∧ cursor ≤ a ∧ a + size ≤ regEnd ∧
          ∀ x ∈ den (A ++ B), ¬ (a ≤ x ∧ x < a + size) := by
      intro hAle he
      simp only [Probe.found.injEq] at he
      subst he
      refine ⟨hdvd, hle, by omega, ?_⟩
      rintro x hx ⟨h1, h2⟩
      simp only [den_append, Set.mem_union] at hx
      rcases hx with ⟨c, hc, -, h4⟩ | ⟨b, hb, h3, -⟩
      · have := hAle c hc; omega
      · have := hBge b hb; omega
    rw [← hlen] at h
    rcases eq_nil_or_snoc A with rfl | ⟨A', c, rfl⟩
    · rw [predOf_nil_append] at h
      exact hfound (by simp) h
    · rw [predOf_concat] at h
      dsimp only at h
      split at h
      · rename_i hc
        obtain ⟨i1, i2, i3, i4⟩ := ih (regEnd + 1 - c.stop) (by omega) c.stop a rfl h
        exact ⟨i1, by omega, i3, i4⟩
      · rename_i hc
        refine hfound ?_ h
        intro q hq
        rcases List.mem_append.mp hq with hq | hq
        · have hsep := hres.sep
          rw [List.append_assoc, List.pairwise_append] at hsep
          have := hsep.2.2 q hq c (by simp)
          have hcs : c.addr ≤ c.stop := by unfold Region.stop; omega
          omega
        · rw [List.mem_singleton.mp hq]; omega

theorem dynGo_spec {U : ℕ} {reserved : List Region} {size align : ℕ} {range : Option (ℕ × ℕ)}
    (hres : WF U reserved) :
    ∀ (free : List Region) (a : ℕ), dynGo U reserved size align range free = some (some a) →
      align ∣ a ∧ (∃ reg ∈ free, reg.addr ≤ a ∧ a + size ≤ reg.stop) ∧
      (∀ w, range = some w → w.1 ≤ a ∧ a + size ≤ w.2) ∧
      ∀ x ∈ den reserved, ¬ (a ≤ x ∧ x < a + size) := by
  intro free
  induction free with
  | nil => intro a h; simp [dynGo] at h
  | cons reg rest ih =>
    intro a h
    unfold dynGo at h
    split at h
    · simp at h
    split at h
    · rename_i a0 hp
      simp only [Option.some.injEq] at h
      subst h
      obtain ⟨p1, p2, p3, p4⟩ := probe_spec hres _ _ _ rfl hp
      obtain ⟨s1, s2⟩ := rangeStart_spec range reg.addr
      obtain ⟨e1, e2⟩ := rangeEnd_spec range reg.stop
      exact ⟨p1, ⟨reg, by simp, le_trans s1 p2, le_trans p3 e1⟩,
        fun w hw => ⟨le_trans (s2 w hw) p2, le_trans p3 (e2 w hw)⟩, p4⟩
    · obtain ⟨i1, ⟨r, hr, i2⟩, i3, i4⟩ := ih a h
      exact ⟨i1, ⟨r, List.mem_cons_of_mem _ hr, i2⟩, i3, i4⟩
    · simp at h

/-- **`add_reserved_region_dynamic` picks a valid range.** The range is aligned,
lies inside one available region and inside the requested window, and overlaps
nothing that was already reserved; the reserved list gains exactly that range. -/
theorem addReservedDynamic_spec {p : Params} {s s' : State} {size a : ℕ} {align : Option ℕ}
    {allocRange : Option (ℕ × ℕ)} (h : Pre p s)
    (he : addReservedDynamic p s size align allocRange = some (some (a, s'))) :
    0 < size ∧ max (align.getD 1) 1 ∣ a ∧
    (∃ reg ∈ s.regions, reg.addr ≤ a ∧ a + size ≤ reg.stop) ∧
    (∀ w, allocRange = some w → w.1 ≤ a ∧ a + size ≤ w.1 + w.2) ∧
    Disjoint (Set.Ico a (a + size)) (den s.reserved) ∧
    den s'.reserved = den s.reserved ∪ Set.Ico a (a + size) ∧
    s'.regions = s.regions ∧ Pre p s' ∧
    (s.reserved.length ≤ s.reservedCap → s'.reserved.length ≤ s'.reservedCap) := by
  unfold addReservedDynamic at he
  split at he
  · simp at he
  split at he
  · simp at he
  rename_i hsz
  split at he
  · simp at he
  split at he
  · simp at he
  · simp at he
  rename_i a0 hgo
  split at he
  · simp at he
  rename_i l hadd
  simp only [Option.some.injEq, Prod.mk.injEq] at he
  obtain ⟨rfl, rfl⟩ := he
  obtain ⟨g1, g2, g3, g4⟩ := dynGo_spec h.wfRes _ _ hgo
  obtain ⟨w, d, len⟩ := addRegion_spec h.wfRes hadd
  refine ⟨by omega, g1, g2, ?_, ?_, d, rfl, ⟨h.wfFree, w, h.capFree, h.noCredits⟩, len⟩
  · rintro w rfl
    exact g3 _ rfl
  · rw [Set.disjoint_left]
    intro x hx hx'
    exact g4 x hx' hx

end AllocatorProofs.RangeList
