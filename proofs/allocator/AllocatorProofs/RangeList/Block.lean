import AllocatorProofs.RangeList.Alloc

/-!
# Range-list allocator: `MemoryBlock` after finalization

Models of `allocate_region`, `try_deallocate_region`, `allocate_with_headroom`,
`ensure_deallocation_headroom` and `overflow_wrapping`, and the proof that they
keep the free and reserved lists a partition of the same memory.
-/

namespace AllocatorProofs.RangeList

/-- Machine limits. -/
structure Params where
  /-- `usize::MAX` -/
  U : ℕ
  /-- `u32::MAX` -/
  C : ℕ
  /-- `isize::MAX` -/
  I : ℕ
  /-- `size_of::<MemoryRegions>()` -/
  B : ℕ

/-- `MemoryBlock`, each array as its live prefix. -/
structure State where
  regions : List Region
  reserved : List Region
  regionCap : ℕ
  reservedCap : ℕ
  allocatable : Bool
  credits : ℕ

/-- Outcome of an operation that may grow the metadata. `err` leaves the
allocator as it was; `panic` is the `expect` in `overflow_wrapping`. -/
inductive Grow (α : Type) where
  | ok (a : α) (s : State)
  | err
  | panic

/-- `commit_plan`. -/
def commitPlan (s : State) (plan : Plan) : State :=
  { s with
    regions := plan.free.apply s.regions
    reserved := plan.reserved.apply s.reserved }

/-- `ensure_overflow_headroom` succeeds. -/
def Headroom (s : State) (plan : Plan) (credits : ℕ) : Prop :=
  plan.free.newLen s.regions.length + credits ≤ s.regionCap ∧
    plan.reserved.newLen s.reserved.length + credits ≤ s.reservedCap

instance (s : State) (plan : Plan) (credits : ℕ) : Decidable (Headroom s plan credits) := by
  unfold Headroom; infer_instance

/-- `allocate_region_internal`. -/
def allocateRegionInternal (p : Params) (s : State) (size align : ℕ) : Option (ℕ × State) :=
  match planAllocation p.U s.regions s.reserved size align with
  | none => none
  | some plan =>
    if plan.free.newLen s.regions.length ≤ s.regionCap ∧
        plan.reserved.newLen s.reserved.length ≤ s.reservedCap then
      some (plan.address, commitPlan s plan)
    else none

/-- `allocate_with_headroom`. -/
def allocateWithHeadroom (p : Params) (s : State) (size align : ℕ) : Option (ℕ × State) :=
  match planAllocation p.U s.regions s.reserved size align with
  | none => none
  | some plan =>
    if s.credits + 1 ≤ p.C ∧ Headroom s plan (s.credits + 1) then
      some (plan.address, { commitPlan s plan with credits := s.credits + 1 })
    else none

/-- `allocate_size` in `overflow_wrapping`. -/
def metaBytes (p : Params) (s : State) : ℕ := (2 * s.regionCap + 2 * s.reservedCap) * p.B

/-- `overflow_wrapping`. -/
def overflowWrapping {α : Type} (p : Params) (s : State) (op : State → Option (α × State)) :
    Grow α :=
  if 2 * s.regionCap ≤ p.C ∧ 2 * s.reservedCap ≤ p.C ∧ metaBytes p s ≤ p.I then
    match planAllocation p.U s.regions s.reserved (metaBytes p s) 4096 with
    | none => .err
    | some plan =>
      if 2 * s.regionCap < plan.free.newLen s.regions.length ∨
          2 * s.reservedCap < plan.reserved.newLen s.reserved.length then .err
      else
        match allocateRegionInternal p
            { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap }
            (metaBytes p s) 4096 with
        | none => .panic
        | some (_, s₂) =>
          match op s₂ with
          | some (v, s₃) => .ok v s₃
          | none => .err
  else .err

/-- `allocate_region`. -/
def allocateRegion (p : Params) (s : State) (size align : ℕ) : Grow ℕ :=
  if s.allocatable then
    match planAllocation p.U s.regions s.reserved size align with
    | none => .err
    | some plan =>
      if s.credits + 1 ≤ p.C then
        if Headroom s plan (s.credits + 1) then
          .ok plan.address { commitPlan s plan with credits := s.credits + 1 }
        else overflowWrapping p s fun b => allocateWithHeadroom p b size align
      else .err
  else .err

/-- The credit count after a release, as `ensure_deallocation_headroom` computes it:
a whole or exact release returns a credit, a release from the middle of an entry
takes one for the extra piece, and a release from one end keeps the count. -/
def releaseCredits (p : Params) (s : State) (whole : Bool) (res : Edit) : Option ℕ :=
  if whole = true ∨ res.first.isNone = true then
    if 1 ≤ s.credits then some (s.credits - 1) else none
  else if res.second.isSome = true then
    if s.credits + 1 ≤ p.C then some (s.credits + 1) else none
  else some s.credits

/-- `ensure_deallocation_headroom`: the release plan and the credit count after it. -/
def deallocPlan (p : Params) (s : State) (addr size : ℕ) (whole : Bool) : Option (Plan × ℕ) :=
  if addr + size ≤ p.U then
    match planReservedRemoval p.U s.reserved addr size with
    | none => none
    | some res =>
      match releaseCredits p s whole res with
      | none => none
      | some c => (planInsert p.U s.regions ⟨addr, size⟩).map fun fr => (⟨fr, res, addr⟩, c)
  else none

/-- The closure `try_deallocate_region` runs after growing the metadata. -/
def deallocCommit (p : Params) (s : State) (addr size : ℕ) (whole : Bool) :
    Option (Unit × State) :=
  match deallocPlan p s addr size whole with
  | none => none
  | some (plan, c) =>
    if Headroom s plan c then some ((), { commitPlan s plan with credits := c }) else none

/-- `try_deallocate_region`, for `layout.size() = size`. -/
def tryDeallocateRegion (p : Params) (s : State) (addr size : ℕ) (whole : Bool) : Grow Unit :=
  if s.allocatable then
    if size = 0 then .ok () s
    else
      match deallocPlan p s addr size whole with
      | none => .err
      | some (plan, c) =>
        if Headroom s plan c then .ok () { commitPlan s plan with credits := c }
        else overflowWrapping p s fun b => deallocCommit p b addr size whole
  else .err

/-! ## Invariants -/

/-- The free and reserved lists are well formed and describe disjoint memory. -/
structure Core (p : Params) (s : State) : Prop where
  wfFree : WF p.U s.regions
  wfRes : WF p.U s.reserved
  disj : Disjoint (den s.regions) (den s.reserved)

/-- `Core`, plus the release-credit bound stated on `deallocation_credits`:
every outstanding credit has a spare slot in both arrays. -/
structure Inv (p : Params) (s : State) : Prop extends Core p s where
  capFree : s.regions.length + s.credits ≤ s.regionCap
  capRes : s.reserved.length + s.credits ≤ s.reservedCap

/-- What a step that reserves `[a, a + size)` does to the address sets. -/
structure Took (s s' : State) (a size : ℕ) : Prop where
  /-- The range was free, so it overlapped nothing reserved. -/
  wasFree : Set.Ico a (a + size) ⊆ den s.regions
  nowReserved : Set.Ico a (a + size) ⊆ den s'.reserved
  /-- Nothing reserved became free. -/
  freeShrinks : den s'.regions ⊆ den s.regions
  reservedGrows : den s.reserved ⊆ den s'.reserved
  /-- No address entered or left the allocator. -/
  conserve : den s'.regions ∪ den s'.reserved = den s.regions ∪ den s.reserved

/-- What a step that releases `[a, a + size)` does to the address sets. -/
structure Gave (s s' : State) (a size : ℕ) : Prop where
  wasReserved : Set.Ico a (a + size) ⊆ den s.reserved
  nowFree : Set.Ico a (a + size) ⊆ den s'.regions
  /-- Only the released range became free. -/
  freeOnly : den s'.regions ⊆ den s.regions ∪ Set.Ico a (a + size)
  conserve : den s'.regions ∪ den s'.reserved = den s.regions ∪ den s.reserved

theorem Took.trans {s s₂ s₃ : State} {m msize a size : ℕ} (h₁ : Took s s₂ m msize)
    (h₂ : Took s₂ s₃ a size) : Took s s₃ a size :=
  ⟨h₂.wasFree.trans h₁.freeShrinks, h₂.nowReserved, h₂.freeShrinks.trans h₁.freeShrinks,
    h₁.reservedGrows.trans h₂.reservedGrows, h₂.conserve.trans h₁.conserve⟩

/-- Committing an allocation plan. -/
theorem commit_alloc {p : Params} {s : State} {size align : ℕ} {plan : Plan} (hc : Core p s)
    (h : planAllocation p.U s.regions s.reserved size align = some plan) :
    Core p (commitPlan s plan) ∧ 0 < size ∧ align ∣ plan.address ∧
      Took s (commitPlan s plan) plan.address size ∧
      (commitPlan s plan).regions.length = plan.free.newLen s.regions.length ∧
      (commitPlan s plan).reserved.length = plan.reserved.newLen s.reserved.length ∧
      plan.free.newLen s.regions.length ≤ s.regions.length + 1 ∧
      plan.reserved.newLen s.reserved.length ≤ s.reserved.length + 1 := by
  obtain ⟨hs, hal, hsub, w1, d1, l1, n1, w2, d2, l2, n2⟩ :=
    planAllocation_spec hc.wfFree hc.wfRes h
  have hdisj := hc.disj
  refine ⟨⟨w1, w2, ?_⟩, hs, hal, ⟨hsub, ?_, ?_, ?_, ?_⟩, l1, l2, n1, n2⟩
  · show Disjoint (den (plan.free.apply s.regions)) (den (plan.reserved.apply s.reserved))
    rw [d1, d2, Set.disjoint_left]
    rintro x ⟨hx1, hx2⟩ (hx3 | hx3)
    · exact Set.disjoint_left.mp hdisj hx1 hx3
    · exact hx2 hx3
  · show _ ⊆ den (plan.reserved.apply s.reserved)
    rw [d2]; exact Set.subset_union_right
  · show den (plan.free.apply s.regions) ⊆ _
    rw [d1]; exact Set.sdiff_subset
  · show _ ⊆ den (plan.reserved.apply s.reserved)
    rw [d2]; exact Set.subset_union_left
  · show den (plan.free.apply s.regions) ∪ den (plan.reserved.apply s.reserved) = _
    rw [d1, d2]
    ext x
    simp only [Set.mem_union, Set.mem_sdiff]
    constructor
    · rintro (⟨h1, -⟩ | h1 | h1)
      · exact Or.inl h1
      · exact Or.inr h1
      · exact Or.inl (hsub h1)
    · rintro (h1 | h1)
      · by_cases hx : x ∈ Set.Ico plan.address (plan.address + size)
        · exact Or.inr (Or.inr hx)
        · exact Or.inl ⟨h1, hx⟩
      · exact Or.inr (Or.inl h1)

theorem allocateWithHeadroom_spec {p : Params} {s s' : State} {size align a : ℕ}
    (hc : Core p s) (h : allocateWithHeadroom p s size align = some (a, s')) :
    Inv p s' ∧ 0 < size ∧ align ∣ a ∧ Took s s' a size ∧ s'.credits = s.credits + 1 ∧
      s'.allocatable = s.allocatable := by
  unfold allocateWithHeadroom at h
  split at h
  · simp at h
  · rename_i plan hplan
    split at h
    · rename_i hh
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      obtain ⟨c, hs, hal, ht, l1, l2, -, -⟩ := commit_alloc hc hplan
      refine ⟨⟨⟨c.wfFree, c.wfRes, c.disj⟩, ?_, ?_⟩, hs, hal,
        ⟨ht.wasFree, ht.nowReserved, ht.freeShrinks, ht.reservedGrows, ht.conserve⟩, rfl, rfl⟩
      · show (commitPlan s plan).regions.length + (s.credits + 1) ≤ s.regionCap
        rw [l1]; exact hh.2.1
      · show (commitPlan s plan).reserved.length + (s.credits + 1) ≤ s.reservedCap
        rw [l2]; exact hh.2.2
    · simp at h

/-- **Metadata growth is safe.** `overflow_wrapping` never hits its `expect`; when
it succeeds, the operation ran on a state that differs from the original only by
the new metadata block, which was taken from free memory. -/
theorem overflowWrapping_spec {α : Type} {p : Params} {s : State} (hc : Core p s)
    (op : State → Option (α × State)) :
    overflowWrapping p s op ≠ .panic ∧
    ∀ v s₃, overflowWrapping p s op = .ok v s₃ →
      ∃ s₂ m, Core p s₂ ∧ Took s s₂ m (metaBytes p s) ∧ s₂.credits = s.credits ∧
        s₂.allocatable = s.allocatable ∧ op s₂ = some (v, s₃) := by
  unfold overflowWrapping
  split
  swap
  · exact ⟨by simp, by simp⟩
  split
  · exact ⟨by simp, by simp⟩
  rename_i plan hplan
  split
  · exact ⟨by simp, by simp⟩
  rename_i hfit
  have hint : allocateRegionInternal p
      { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap }
      (metaBytes p s) 4096 =
      some (plan.address,
        commitPlan { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap }
          plan) := by
    unfold allocateRegionInternal
    simp only [hplan]
    split
    · rfl
    · rename_i hno
      exact absurd ⟨by show _ ≤ 2 * s.regionCap; omega, by show _ ≤ 2 * s.reservedCap; omega⟩ hno
  rw [hint]
  simp only
  have hc₁ : Core p { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap } :=
    ⟨hc.wfFree, hc.wfRes, hc.disj⟩
  obtain ⟨c, -, -, ht, -⟩ := commit_alloc (s :=
    { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap }) hc₁ hplan
  have ht' : Took s (commitPlan
      { s with regionCap := 2 * s.regionCap, reservedCap := 2 * s.reservedCap } plan)
      plan.address (metaBytes p s) :=
    ⟨ht.wasFree, ht.nowReserved, ht.freeShrinks, ht.reservedGrows, ht.conserve⟩
  split
  · rename_i v s₃ hop
    refine ⟨by simp, ?_⟩
    intro v' s₃' he
    simp only [Grow.ok.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    exact ⟨_, plan.address, c, ht', rfl, rfl, hop⟩
  · exact ⟨by simp, by simp⟩

/-- **`allocate_region` is safe.** It never panics. On success the returned range
is aligned, was free, is now reserved, and holds a release credit; the lists stay
a well-formed partition of the same memory. -/
theorem allocateRegion_spec {p : Params} {s : State} {size align : ℕ} (hI : Inv p s) :
    allocateRegion p s size align ≠ .panic ∧
    ∀ a s', allocateRegion p s size align = .ok a s' →
      Inv p s' ∧ 0 < size ∧ align ∣ a ∧ Took s s' a size ∧ s'.credits = s.credits + 1 ∧
        s'.allocatable = true := by
  unfold allocateRegion
  split
  swap
  · exact ⟨by simp, by simp⟩
  rename_i hal
  split
  · exact ⟨by simp, by simp⟩
  rename_i plan hplan
  split
  swap
  · exact ⟨by simp, by simp⟩
  split
  · rename_i hh
    refine ⟨by simp, ?_⟩
    intro a s' he
    simp only [Grow.ok.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    obtain ⟨c, hs, hal', ht, l1, l2, -, -⟩ := commit_alloc hI.toCore hplan
    refine ⟨⟨⟨c.wfFree, c.wfRes, c.disj⟩, ?_, ?_⟩, hs, hal',
      ⟨ht.wasFree, ht.nowReserved, ht.freeShrinks, ht.reservedGrows, ht.conserve⟩, rfl, hal⟩
    · show (commitPlan s plan).regions.length + (s.credits + 1) ≤ s.regionCap
      rw [l1]; exact hh.1
    · show (commitPlan s plan).reserved.length + (s.credits + 1) ≤ s.reservedCap
      rw [l2]; exact hh.2
  · obtain ⟨hnp, hok⟩ := overflowWrapping_spec hI.toCore
      (fun b => allocateWithHeadroom p b size align)
    refine ⟨hnp, ?_⟩
    intro a s' he
    obtain ⟨s₂, m, c₂, ht₂, hcr, ha₂, hop⟩ := hok a s' he
    obtain ⟨hinv, hs, hal', ht, hcr', ha'⟩ := allocateWithHeadroom_spec c₂ hop
    exact ⟨hinv, hs, hal', ht₂.trans ht, by rw [hcr', hcr], by rw [ha', ha₂, hal]⟩

/-! ## Release -/

/-- Committing a release plan. -/
theorem deallocPlan_spec {p : Params} {s : State} {addr size c : ℕ} {whole : Bool} {plan : Plan}
    (hc : Core p s) (hs : 0 < size) (h : deallocPlan p s addr size whole = some (plan, c)) :
    Core p (commitPlan s plan) ∧ Gave s (commitPlan s plan) addr size ∧
      (commitPlan s plan).regions.length = plan.free.newLen s.regions.length ∧
      (commitPlan s plan).reserved.length = plan.reserved.newLen s.reserved.length := by
  unfold deallocPlan at h
  split at h
  swap
  · simp at h
  split at h
  · simp at h
  rename_i res hres
  split at h
  · simp at h
  rcases hfr : planInsert p.U s.regions ⟨addr, size⟩ with _ | fr
  · rw [hfr] at h; simp at h
  rw [hfr] at h
  simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨rfl, rfl⟩ := h
  obtain ⟨reg, hreg, h1, h2, -, -, -, w2, d2, l2⟩ :=
    (planReservedRemoval_spec hc.wfRes hs).2 _ hres
  obtain ⟨w1, d1, l1, -⟩ := (planInsert_spec hc.wfFree (r := ⟨addr, size⟩) hs).2 _ hfr
  have d1' : den (fr.apply s.regions) = den s.regions ∪ Set.Ico addr (addr + size) := d1
  have hsub : Set.Ico addr (addr + size) ⊆ den s.reserved := fun x hx =>
    ⟨reg, hreg, le_trans h1 hx.1, lt_of_lt_of_le hx.2 h2⟩
  have hdisj := hc.disj
  refine ⟨⟨w1, w2, ?_⟩, ⟨hsub, ?_, ?_, ?_⟩, l1, l2⟩
  · show Disjoint (den (fr.apply s.regions)) (den (res.apply s.reserved))
    rw [d1', d2, Set.disjoint_left]
    rintro x (hx1 | hx1) ⟨hx2, hx3⟩
    · exact Set.disjoint_left.mp hdisj hx1 hx2
    · exact hx3 hx1
  · show _ ⊆ den (fr.apply s.regions)
    rw [d1']; exact Set.subset_union_right
  · show den (fr.apply s.regions) ⊆ _
    rw [d1']
  · show den (fr.apply s.regions) ∪ den (res.apply s.reserved) = _
    rw [d1', d2]
    ext x
    simp only [Set.mem_union, Set.mem_sdiff]
    constructor
    · rintro ((h1 | h1) | ⟨h1, -⟩)
      · exact Or.inl h1
      · exact Or.inr (hsub h1)
      · exact Or.inr h1
    · rintro (h1 | h1)
      · exact Or.inl (Or.inl h1)
      · by_cases hx : x ∈ Set.Ico addr (addr + size)
        · exact Or.inl (Or.inr hx)
        · exact Or.inr ⟨h1, hx⟩

theorem deallocCommit_spec {p : Params} {s s' : State} {addr size : ℕ} {whole : Bool}
    (hc : Core p s) (hs : 0 < size) (h : deallocCommit p s addr size whole = some ((), s')) :
    Inv p s' ∧ Gave s s' addr size ∧ s'.allocatable = s.allocatable := by
  unfold deallocCommit at h
  split at h
  · simp at h
  rename_i plan c hplan
  split at h
  swap
  · simp at h
  rename_i hh
  simp only [Option.some.injEq, Prod.mk.injEq, true_and] at h
  subst h
  obtain ⟨c', hg, l1, l2⟩ := deallocPlan_spec hc hs hplan
  refine ⟨⟨⟨c'.wfFree, c'.wfRes, c'.disj⟩, ?_, ?_⟩,
    ⟨hg.wasReserved, hg.nowFree, hg.freeOnly, hg.conserve⟩, rfl⟩
  · show (commitPlan s plan).regions.length + c ≤ s.regionCap
    rw [l1]; exact hh.1
  · show (commitPlan s plan).reserved.length + c ≤ s.reservedCap
    rw [l2]; exact hh.2

/-- **`try_deallocate_region` is safe.** It never panics. On success exactly the
given range, which was reserved, became free; the lists stay a well-formed
partition of the same memory and the credit bound still holds. -/
theorem tryDeallocateRegion_spec {p : Params} {s : State} {addr size : ℕ} {whole : Bool}
    (hI : Inv p s) (hs : 0 < size) :
    tryDeallocateRegion p s addr size whole ≠ .panic ∧
    ∀ s', tryDeallocateRegion p s addr size whole = .ok () s' →
      Inv p s' ∧ Gave s s' addr size ∧ s'.allocatable = true := by
  unfold tryDeallocateRegion
  split
  swap
  · exact ⟨by simp, by simp⟩
  rename_i hal
  simp only [show ¬ size = 0 by omega, ↓reduceIte]
  split
  · exact ⟨by simp, by simp⟩
  rename_i plan c hplan
  obtain ⟨c', hg, l1, l2⟩ := deallocPlan_spec hI.toCore hs hplan
  split
  · rename_i hh
    refine ⟨by simp, ?_⟩
    intro s' he
    simp only [Grow.ok.injEq, true_and] at he
    subst he
    refine ⟨⟨⟨c'.wfFree, c'.wfRes, c'.disj⟩, ?_, ?_⟩,
      ⟨hg.wasReserved, hg.nowFree, hg.freeOnly, hg.conserve⟩, hal⟩
    · show (commitPlan s plan).regions.length + c ≤ s.regionCap
      rw [l1]; exact hh.1
    · show (commitPlan s plan).reserved.length + c ≤ s.reservedCap
      rw [l2]; exact hh.2
  · obtain ⟨hnp, hok⟩ := overflowWrapping_spec hI.toCore
      (fun b => deallocCommit p b addr size whole)
    refine ⟨hnp, ?_⟩
    intro s' he
    obtain ⟨s₂, m, c₂, ht₂, -, ha₂, hop⟩ := hok () s' he
    obtain ⟨hinv, hg₂, ha'⟩ := deallocCommit_spec c₂ hs hop
    refine ⟨hinv, ⟨hg.wasReserved, hg₂.nowFree, ?_, hg₂.conserve.trans ht₂.conserve⟩,
      by rw [ha', ha₂, hal]⟩
    exact hg₂.freeOnly.trans (Set.union_subset_union_left _ ht₂.freeShrinks)

/-- A zero-sized release does nothing. -/
theorem tryDeallocateRegion_zero {p : Params} {s : State} {addr : ℕ} {whole : Bool}
    (hal : s.allocatable = true) : tryDeallocateRegion p s addr 0 whole = .ok () s := by
  simp [tryDeallocateRegion, hal]

/-- **Releasing a whole live allocation cannot fail.** This is the `expect` in
`deallocate_region` and the `panic!` in `GlobalAlloc::dealloc`: a range that lies
in one reserved entry, released with a credit in hand, is always accepted, and
without growing the metadata. -/
theorem deallocate_whole_ok {p : Params} {s : State} {addr size : ℕ} (hI : Inv p s)
    (hal : s.allocatable = true) (hs : 0 < size) (hcred : 1 ≤ s.credits)
    (hin : ∃ reg ∈ s.reserved, reg.addr ≤ addr ∧ addr + size ≤ reg.stop) :
    ∃ s', tryDeallocateRegion p s addr size true = .ok () s' ∧
      s'.credits = s.credits - 1 ∧ s'.regionCap = s.regionCap ∧
      s'.reservedCap = s.reservedCap := by
  obtain ⟨hsome, hspec⟩ := planReservedRemoval_spec (U := p.U) (addr := addr) hI.wfRes hs
  obtain ⟨res, hres⟩ := Option.isSome_iff_exists.mp (hsome.mpr hin)
  obtain ⟨reg, hreg, h1, h2, hins, hrem, hremle, -, -, -⟩ := hspec res hres
  have hU : addr + size ≤ p.U := le_trans h2 (hI.wfRes.bound reg hreg)
  obtain ⟨fr, hfr⟩ := Option.isSome_iff_exists.mp
    ((planInsert_spec hI.wfFree (r := ⟨addr, size⟩) hs).1.mpr hU)
  obtain ⟨-, -, -, hfrlen⟩ := (planInsert_spec hI.wfFree (r := ⟨addr, size⟩) hs).2 _ hfr
  have hcr : releaseCredits p s true res = some (s.credits - 1) := by
    simp [releaseCredits, hcred]
  have hplan : deallocPlan p s addr size true = some (⟨fr, res, addr⟩, s.credits - 1) := by
    simp [deallocPlan, hU, hres, hcr, hfr]
  have hreslen : res.newLen s.reserved.length ≤ s.reserved.length + 1 := by
    have := pieces_length reg addr (addr + size)
    simp only [Edit.newLen, hins, hrem]
    omega
  have hh : Headroom s ⟨fr, res, addr⟩ (s.credits - 1) := by
    have := hI.capFree
    have := hI.capRes
    exact ⟨by show fr.newLen s.regions.length + (s.credits - 1) ≤ s.regionCap; omega,
      by show res.newLen s.reserved.length + (s.credits - 1) ≤ s.reservedCap; omega⟩
  refine ⟨{ commitPlan s ⟨fr, res, addr⟩ with credits := s.credits - 1 }, ?_, rfl, rfl, rfl⟩
  simp [tryDeallocateRegion, hal, show ¬ size = 0 by omega, hplan, hh]

end AllocatorProofs.RangeList
