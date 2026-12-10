import AllocatorProofs.RangeList.Block

/-!
# Range-list allocator: setup, finalization and boot handoff

Models of `add_region_internal`, `check_regions` (with
`subtract_reserved_segment`) and `trim_for_boot`.

## Correspondence with the Rust code

* `subLoop` is the `while cursor < reserved_end` loop of `check_regions` for one
  reserved entry. The array and `region_idx` are represented as the entries
  before the index (`pre`) and from the index on (`rest`); the four arms of
  `subtract_reserved_segment` are the four innermost branches.
* `check_regions` keeps a `processed` flag and returns
  `"invalid reserved region: located outside of all available regions"` when the
  loop ends with `cursor < reserved_end`. Every exit of the loop leaves
  `cursor >= reserved_end`, so that error cannot occur and the model omits it.
* `check_regions` edits the array in place, so when it fails (the free array is
  full and a split is needed) the Rust state is partly updated. The model
  returns `none` there and makes no claim about that state.
* `trim_for_boot` also fails when the output buffer is too small or the layout
  is invalid. Those checks happen before any change and are not modelled.
-/

namespace AllocatorProofs.RangeList

/-! ## `add_region_internal` -/

/-- `add_region_internal` on one of the two arrays. `none` is an `Err`. -/
def addRegion (U : ℕ) (l : List Region) (cap : ℕ) (r : Region) : Option (List Region) :=
  if r.size = 0 then some l
  else
    match planInsert U l r with
    | none => none
    | some e => if cap < e.newLen l.length then none else some (e.apply l)

/-- Adding a region yields the union and never exceeds the capacity. -/
theorem addRegion_spec {U cap : ℕ} {l l' : List Region} {r : Region} (h : WF U l)
    (he : addRegion U l cap r = some l') :
    WF U l' ∧ den l' = den l ∪ Set.Ico r.addr r.stop ∧ (l.length ≤ cap → l'.length ≤ cap) := by
  unfold addRegion at he
  split at he
  · rename_i hz
    simp only [Option.some.injEq] at he
    subst he
    refine ⟨h, ?_, id⟩
    have : r.stop = r.addr := by unfold Region.stop; omega
    rw [this, Set.Ico_self, Set.union_empty]
  · rename_i hz
    split at he
    · simp at he
    · rename_i e hplan
      split at he
      · simp at he
      · rename_i hcap
        simp only [Option.some.injEq] at he
        subst he
        obtain ⟨w, d, len, -⟩ := (planInsert_spec h (by omega)).2 e hplan
        exact ⟨w, d, fun _ => by rw [len]; omega⟩

/-! ## `check_regions` -/

/-- The inner loop of `check_regions`: subtract `[cursor, E)` from the free list,
which is `pre` (already passed) followed by `rest`. `none` is the
`"region buffer overflow after splitting"` error. -/
def subLoop (cap E : ℕ) (pre rest : List Region) (cursor : ℕ) :
    Option (List Region × List Region) :=
  match rest with
  | [] => some (pre, [])
  | r :: rest' =>
    if E ≤ cursor then some (pre, r :: rest')
    else if r.stop ≤ cursor then subLoop cap E (pre ++ [r]) rest' cursor
    else if E ≤ r.addr then some (pre, r :: rest')
    else if min E r.stop ≤ max cursor r.addr then
      subLoop cap E pre (r :: rest') (min E r.stop)
    else if r.addr = max cursor r.addr then
      if r.stop = min E r.stop then subLoop cap E pre rest' (min E r.stop)
      else subLoop cap E pre (⟨min E r.stop, r.stop - min E r.stop⟩ :: rest') (min E r.stop)
    else if r.stop = min E r.stop then
      subLoop cap E pre (⟨r.addr, max cursor r.addr - r.addr⟩ :: rest') (min E r.stop)
    else if cap < pre.length + (r :: rest').length + 1 then none
    else
      subLoop cap E (pre ++ [⟨r.addr, max cursor r.addr - r.addr⟩])
        (⟨min E r.stop, r.stop - min E r.stop⟩ :: rest') (min E r.stop)
termination_by (rest.length, E - cursor)
decreasing_by
  all_goals simp_wf
  all_goals omega

/-- The outer loop of `check_regions` over the reserved entries. -/
def checkLoop (cap : ℕ) : List Region → List Region → List Region → Option (List Region)
  | pre, rest, [] => some (pre ++ rest)
  | pre, rest, res :: more =>
    match subLoop cap res.stop pre rest res.addr with
    | none => none
    | some (pre', rest') => checkLoop cap pre' rest' more

/-- `check_regions`. -/
def checkRegions (s : State) : Option State :=
  match checkLoop s.regionCap [] s.regions s.reserved with
  | none => none
  | some l => some { s with regions := l, reserved := [], allocatable := true }

theorem subLoop_spec {U cap E : ℕ} (n : ℕ) :
    ∀ (pre rest : List Region) (cursor : ℕ) (pre' rest' : List Region),
      rest.length * (E + 1) + (E - cursor) = n →
      WF U (pre ++ rest) → (∀ p ∈ pre, p.stop ≤ cursor) → cursor ≤ E →
      subLoop cap E pre rest cursor = some (pre', rest') →
      WF U (pre' ++ rest') ∧ den (pre' ++ rest') = den (pre ++ rest) \ Set.Ico cursor E ∧
        (∀ p ∈ pre', p.stop ≤ E) ∧
        ((pre ++ rest).length ≤ cap → (pre' ++ rest').length ≤ cap) := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro pre rest cursor pre' rest' hn hwf hpre hcE h
    have hpreden : ∀ x ∈ den pre, x < cursor := by
      rintro x ⟨p, hp, -, h2⟩
      exact lt_of_lt_of_le h2 (hpre p hp)
    cases rest with
    | nil =>
      rw [subLoop] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      refine ⟨hwf, ?_, fun p hp => le_trans (hpre p hp) hcE, id⟩
      ext x
      simp only [List.append_nil, Set.mem_sdiff, Set.mem_Ico]
      exact ⟨fun hx => ⟨hx, fun hc => by have := hpreden x hx; omega⟩, fun hx => hx.1⟩
    | cons r rest0 =>
      have hsep := hwf.sep
      rw [List.pairwise_append] at hsep
      have hrpos : 0 < r.size := hwf.pos r (by simp)
      have hrs : r.addr < r.stop := by unfold Region.stop; omega
      have hrest : ∀ x ∈ den rest0, r.stop < x := by
        rintro x ⟨q, hq, h1, -⟩
        exact lt_of_lt_of_le ((List.pairwise_cons.mp hsep.2.1).1 q hq) h1
      have hlow : ∀ x ∈ den (pre ++ r :: rest0), cursor ≤ x → r.addr ≤ x := by
        intro x hx hc
        simp only [den_append, den_cons, Set.mem_union, Set.mem_Ico] at hx
        rcases hx with hx | hx | hx
        · have := hpreden x hx; omega
        · exact hx.1
        · have := hrest x hx; omega
      have hasis : (E ≤ cursor ∨ E ≤ r.addr) →
          WF U (pre ++ r :: rest0) ∧
          den (pre ++ r :: rest0) = den (pre ++ r :: rest0) \ Set.Ico cursor E ∧
          (∀ p ∈ pre, p.stop ≤ E) ∧
          ((pre ++ r :: rest0).length ≤ cap → (pre ++ r :: rest0).length ≤ cap) := by
        intro hc
        refine ⟨hwf, ?_, fun p hp => le_trans (hpre p hp) hcE, id⟩
        ext x
        simp only [Set.mem_sdiff, Set.mem_Ico]
        refine ⟨fun hx => ⟨hx, fun hx' => ?_⟩, fun hx => hx.1⟩
        have := hlow x hx hx'.1
        omega
      -- the common shape of the four `subtract_reserved_segment` arms
      have hcut : ¬ E ≤ cursor → ¬ r.stop ≤ cursor → ¬ E ≤ r.addr →
          ∀ pre1 rest1 : List Region,
            pre1 ++ rest1 = pre ++ pieces r (max cursor r.addr) (min E r.stop) ++ rest0 →
            (∀ p ∈ pre1, p.stop ≤ min E r.stop) → rest1.length ≤ rest0.length + 1 →
            ((pre ++ r :: rest0).length ≤ cap → (pre1 ++ rest1).length ≤ cap) →
            subLoop cap E pre1 rest1 (min E r.stop) = some (pre', rest') →
            WF U (pre' ++ rest') ∧
            den (pre' ++ rest') = den (pre ++ r :: rest0) \ Set.Ico cursor E ∧
            (∀ p ∈ pre', p.stop ≤ E) ∧
            ((pre ++ r :: rest0).length ≤ cap → (pre' ++ rest').length ≤ cap) := by
        intro h1 h2 h3 pre1 rest1 heq hp1 hlen1 hcap1 hsub
        obtain ⟨c1, c2⟩ := cut_spec (P := pre) (S := rest0) (reg := r)
          (a := max cursor r.addr) (e := min E r.stop) (by simpa using hwf)
          (le_max_right _ _) (by omega) (min_le_right _ _)
        have hmeas : rest1.length * (E + 1) + (E - min E r.stop) < n := by
          have := Nat.mul_le_mul_right (E + 1) hlen1
          simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at hn this
          omega
        obtain ⟨i1, i2, i3, i4⟩ := ih _ hmeas pre1 rest1 (min E r.stop) pre' rest' rfl
          (by rw [heq]; exact c1) hp1 (min_le_left _ _) hsub
        refine ⟨i1, ?_, i3, fun hc => i4 (hcap1 hc)⟩
        rw [i2, heq, c2]
        ext x
        simp only [Set.mem_sdiff, Set.mem_Ico]
        have e : pre ++ [r] ++ rest0 = pre ++ r :: rest0 := by simp
        rw [e]
        constructor
        · rintro ⟨⟨hx, h4⟩, h5⟩
          exact ⟨hx, fun h6 => by have := hlow x hx h6.1; omega⟩
        · rintro ⟨hx, h4⟩
          exact ⟨⟨hx, fun h6 => by omega⟩, fun h6 => by omega⟩
      rw [subLoop] at h
      split at h
      · rename_i hc
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact hasis (Or.inl hc)
      rename_i hE
      split at h
      · rename_i hskip
        have hmeas : rest0.length * (E + 1) + (E - cursor) < n := by
          simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at hn
          omega
        obtain ⟨i1, i2, i3, i4⟩ := ih _ hmeas (pre ++ [r]) rest0 cursor pre' rest' rfl
          (by simpa using hwf)
          (by
            intro p hp
            rcases List.mem_append.mp hp with hp | hp
            · exact hpre p hp
            · rw [List.mem_singleton.mp hp]; exact hskip)
          hcE h
        refine ⟨i1, by rw [i2]; simp, i3, fun hc => i4 (by simpa using hc)⟩
      rename_i hskip
      split at h
      · rename_i hc
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact hasis (Or.inr hc)
      rename_i hbrk
      split at h
      · rename_i hdead
        omega
      rename_i hlive
      have hpre1 : ∀ p ∈ pre, p.stop ≤ min E r.stop := fun p hp => by
        have := hpre p hp; omega
      split at h
      · rename_i hs
        split at h
        · rename_i he
          exact hcut hE hskip hbrk pre rest0
            (by simp [pieces, show ¬ r.addr < max cursor r.addr by omega,
              show ¬ min E r.stop < r.stop by omega])
            hpre1 (by omega) (fun hc => by simp at hc ⊢; omega) h
        · rename_i he
          exact hcut hE hskip hbrk pre (⟨min E r.stop, r.stop - min E r.stop⟩ :: rest0)
            (by simp [pieces, show ¬ r.addr < max cursor r.addr by omega,
              show min E r.stop < r.stop by omega])
            hpre1 (by simp) (fun hc => by simpa using hc) h
      · rename_i hs
        split at h
        · rename_i he
          exact hcut hE hskip hbrk pre (⟨r.addr, max cursor r.addr - r.addr⟩ :: rest0)
            (by simp [pieces, show r.addr < max cursor r.addr by omega,
              show ¬ min E r.stop < r.stop by omega])
            hpre1 (by simp) (fun hc => by simpa using hc) h
        · rename_i he
          split at h
          · simp at h
          · rename_i hcap
            exact hcut hE hskip hbrk (pre ++ [⟨r.addr, max cursor r.addr - r.addr⟩])
              (⟨min E r.stop, r.stop - min E r.stop⟩ :: rest0)
              (by simp [pieces, show r.addr < max cursor r.addr by omega,
                show min E r.stop < r.stop by omega])
              (by
                intro p hp
                rcases List.mem_append.mp hp with hp | hp
                · exact hpre1 p hp
                · rw [List.mem_singleton.mp hp]
                  show r.addr + (max cursor r.addr - r.addr) ≤ min E r.stop
                  omega)
              (by simp) (fun _ => by simp at hcap ⊢; omega) h

theorem checkLoop_spec {U cap : ℕ} :
    ∀ (reserved pre rest l : List Region), WF U (pre ++ rest) → WF U reserved →
      (∀ p ∈ pre, ∀ res ∈ reserved, p.stop ≤ res.addr) →
      checkLoop cap pre rest reserved = some l →
      WF U l ∧ den l = den (pre ++ rest) \ den reserved ∧
        ((pre ++ rest).length ≤ cap → l.length ≤ cap) := by
  intro reserved
  induction reserved with
  | nil =>
    intro pre rest l hwf _ _ h
    simp only [checkLoop, Option.some.injEq] at h
    subst h
    exact ⟨hwf, by simp, id⟩
  | cons res more ih =>
    intro pre rest l hwf hres hpre h
    unfold checkLoop at h
    split at h
    · simp at h
    rename_i pre' rest' hsub
    have hrs : res.addr ≤ res.stop := by unfold Region.stop; omega
    obtain ⟨s1, s2, s3, s4⟩ := subLoop_spec (U := U) _ pre rest res.addr pre' rest' rfl hwf
      (fun p hp => hpre p hp res (by simp)) hrs hsub
    have hsep := List.pairwise_cons.mp hres.sep
    obtain ⟨i1, i2, i3⟩ := ih pre' rest' l s1 (hres.of_append_right (l₁ := [res]))
      (fun p hp q hq => le_trans (s3 p hp) (hsep.1 q hq).le) h
    refine ⟨i1, ?_, fun hc => i3 (s4 hc)⟩
    rw [i2, s2]
    ext x
    simp only [Set.mem_sdiff, den_cons, Set.mem_union]
    tauto

/-- The allocator before `finalize`: both lists well formed, the free list within
its capacity, and no allocation made yet. -/
structure Pre (p : Params) (s : State) : Prop where
  wfFree : WF p.U s.regions
  wfRes : WF p.U s.reserved
  capFree : s.regions.length ≤ s.regionCap
  noCredits : s.credits = 0

/-- **`check_regions` (finalize) is correct.** On success the free list is exactly
the available memory minus the reserved memory, the reserved list is empty, and
the post-finalization invariant holds. -/
theorem checkRegions_spec {p : Params} {s s' : State} (h : Pre p s)
    (he : checkRegions s = some s') :
    Inv p s' ∧ s'.allocatable = true ∧ s'.reserved = [] ∧
      den s'.regions = den s.regions \ den s.reserved := by
  unfold checkRegions at he
  split at he
  · simp at he
  rename_i l hl
  simp only [Option.some.injEq] at he
  subst he
  obtain ⟨w, d, len⟩ := checkLoop_spec (U := p.U) s.reserved [] s.regions l
    (by simpa using h.wfFree) h.wfRes (by simp) hl
  refine ⟨⟨⟨w, WF.nil _, by simp⟩, ?_, ?_⟩, rfl, rfl, by simpa using d⟩
  · show l.length + s.credits ≤ s.regionCap
    have := len (by simpa using h.capFree)
    have := h.noCredits
    omega
  · show ([] : List Region).length + s.credits ≤ s.reservedCap
    have := h.noCredits
    simp [this]

/-! ## `trim_for_boot` -/

/-- `trim_for_boot`: the result is the reserved list handed to the next stage,
taken while the reserve chunk is still allocated. -/
def trimForBoot (p : Params) (s : State) (reserve align : ℕ) : Grow (List Region) :=
  if s.allocatable then
    if reserve = 0 then .ok s.reserved { s with regions := [] }
    else
      match allocateRegion p s reserve align with
      | .ok a s₁ =>
        match tryDeallocateRegion p { s₁ with regions := [] } a reserve true with
        | .ok () s₂ => .ok s₁.reserved s₂
        | _ => .panic
      | .err => .err
      | .panic => .panic
  else .err

/-- **`trim_for_boot` is safe.** It never panics (the `expect` in
`deallocate_region` always holds), and afterwards the only free memory is the
aligned reserve chunk, which was free before. -/
theorem trimForBoot_spec {p : Params} {s : State} {reserve align : ℕ} (hI : Inv p s) :
    trimForBoot p s reserve align ≠ .panic ∧
    ∀ out s', trimForBoot p s reserve align = .ok out s' →
      Inv p s' ∧ den s'.regions ⊆ den s.regions ∧
      (reserve = 0 → den s'.regions = ∅) ∧
      (0 < reserve → ∃ a, align ∣ a ∧ den s'.regions = Set.Ico a (a + reserve)) := by
  unfold trimForBoot
  split
  swap
  · exact ⟨by simp, by simp⟩
  rename_i hal
  split
  · rename_i hz
    refine ⟨by simp, ?_⟩
    intro out s' he
    simp only [Grow.ok.injEq] at he
    obtain ⟨-, rfl⟩ := he
    refine ⟨⟨⟨WF.nil _, hI.wfRes, by simp⟩, ?_, hI.capRes⟩, by simp, fun _ => by simp,
      fun h => by omega⟩
    show ([] : List Region).length + s.credits ≤ s.regionCap
    have := hI.capFree
    simp; omega
  rename_i hnz
  obtain ⟨hnp, hok⟩ := allocateRegion_spec (size := reserve) (align := align) hI
  split
  · rename_i a s₁ halloc
    obtain ⟨hI₁, hpos, hdvd, ht, hcr, hal₁⟩ := hok a s₁ halloc
    have hI₁' : Inv p { s₁ with regions := [] } :=
      ⟨⟨WF.nil _, hI₁.wfRes, by simp⟩, by
        show ([] : List Region).length + s₁.credits ≤ s₁.regionCap
        have := hI₁.capFree
        simp; omega, hI₁.capRes⟩
    obtain ⟨s₂, hde, -, -, -⟩ := deallocate_whole_ok (addr := a) (size := reserve) hI₁' hal₁ hpos
      (by show 1 ≤ s₁.credits; omega)
      (hI₁.wfRes.interval_in_region (by omega) ht.nowReserved)
    rw [hde]
    refine ⟨by simp, ?_⟩
    intro out s' he
    simp only [Grow.ok.injEq] at he
    obtain ⟨-, rfl⟩ := he
    obtain ⟨hI₂, hg, -⟩ := (tryDeallocateRegion_spec hI₁' hpos).2 s₂ hde
    have hfree : den s₂.regions = Set.Ico a (a + reserve) := by
      refine Set.Subset.antisymm ?_ hg.nowFree
      have := hg.freeOnly
      simpa using this
    exact ⟨hI₂, by rw [hfree]; exact ht.wasFree, fun h => by omega, fun _ => ⟨a, hdvd, hfree⟩⟩
  · exact ⟨by simp, by simp⟩
  · rename_i hp
    exact absurd hp hnp

end AllocatorProofs.RangeList
