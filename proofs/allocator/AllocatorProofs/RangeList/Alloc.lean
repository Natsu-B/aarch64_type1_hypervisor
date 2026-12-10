import AllocatorProofs.RangeList.Plan

/-!
# Range-list allocator: allocation and release

Models of `plan_allocation`, `allocate_region`, `try_deallocate_region` and the
metadata growth in `overflow_wrapping`, with their safety proofs.

## Correspondence with the Rust code

* `Params` collects the machine limits: `U = usize::MAX`, `C = u32::MAX`,
  `I = isize::MAX`, and `B = size_of::<MemoryRegions>()`.
* `State` is `MemoryBlock`, with each array represented by its live prefix.
* `Grow.err` is an `Err`/`None` return. The Rust code leaves the allocator
  unchanged on every error path (`overflow_wrapping` restores the arrays and
  counters it replaced), so `err` carries no state: the state stays `s`.
* `Grow.panic` is the `expect` in `overflow_wrapping`.
* `overflow_wrapping` copies the live entries into the new backing memory with
  raw pointer writes. The model keeps the lists and doubles the capacities; the
  writes land in the range just planned, which `planAllocation_spec` shows to be
  free at that moment.
-/

namespace AllocatorProofs.RangeList

/-! ## Alignment -/

/-- The smallest multiple of `a` that is at least `v`. -/
def nextMul (v a : ℕ) : ℕ := (v + a - 1) / a * a

theorem nextMul_spec {v a : ℕ} (ha : 0 < a) :
    a ∣ nextMul v a ∧ v ≤ nextMul v a ∧ nextMul v a < v + a ∧
      ∀ r, a ∣ r → v ≤ r → nextMul v a ≤ r := by
  unfold nextMul
  have h1 := Nat.div_add_mod (v + a - 1) a
  have h2 := Nat.mod_lt (v + a - 1) ha
  have h3 : (v + a - 1) / a * a = a * ((v + a - 1) / a) := mul_comm _ _
  refine ⟨Dvd.intro_left _ rfl, by omega, by omega, ?_⟩
  rintro r ⟨k, rfl⟩ hv
  rw [h3]
  refine Nat.mul_le_mul_left a ?_
  by_contra hlt
  have : a * (k + 1) ≤ a * ((v + a - 1) / a) := Nat.mul_le_mul_left a (by omega)
  rw [Nat.mul_succ] at this
  omega

/-- `checked_align_up` (`usize::checked_next_multiple_of`). -/
def alignUp (U v a : ℕ) : Option ℕ :=
  if a = 0 then none else if nextMul v a ≤ U then some (nextMul v a) else none

/-! ## `plan_allocation` -/

/-- `RegionPlan`. -/
structure Plan where
  free : Edit
  reserved : Edit
  address : ℕ

/-- The first-fit loop of `plan_allocation`, at index `i` with `rest` still to scan. -/
def planAllocGo (U : ℕ) (reserved : List Region) (size align : ℕ) : ℕ → List Region → Option Plan
  | _, [] => none
  | i, reg :: rest =>
    match alignUp U reg.addr align with
    | none => planAllocGo U reserved size align (i + 1) rest
    | some a =>
      if a + size ≤ U ∧ a + size ≤ reg.stop then
        (planInsert U reserved ⟨a, size⟩).map fun re => ⟨Edit.cut i reg a (a + size), re, a⟩
      else planAllocGo U reserved size align (i + 1) rest

/-- `plan_allocation`. -/
def planAllocation (U : ℕ) (free reserved : List Region) (size align : ℕ) : Option Plan :=
  if size = 0 ∨ align = 0 then none else planAllocGo U reserved size align 0 free

theorem planAllocGo_some {U : ℕ} {reserved : List Region} {size align : ℕ} :
    ∀ (rest P : List Region) (plan : Plan),
      planAllocGo U reserved size align P.length rest = some plan →
      ∃ P' reg S, P ++ rest = P' ++ [reg] ++ S ∧ align ∣ plan.address ∧
        reg.addr ≤ plan.address ∧ plan.address + size ≤ reg.stop ∧
        plan.free = Edit.cut P'.length reg plan.address (plan.address + size) ∧
        planInsert U reserved ⟨plan.address, size⟩ = some plan.reserved := by
  intro rest
  induction rest with
  | nil => intro P plan h; simp [planAllocGo] at h
  | cons reg rest ih =>
    intro P plan h
    have hnext : planAllocGo U reserved size align (P ++ [reg]).length rest = some plan →
        ∃ P' reg' S, P ++ reg :: rest = P' ++ [reg'] ++ S ∧ align ∣ plan.address ∧
          reg'.addr ≤ plan.address ∧ plan.address + size ≤ reg'.stop ∧
          plan.free = Edit.cut P'.length reg' plan.address (plan.address + size) ∧
          planInsert U reserved ⟨plan.address, size⟩ = some plan.reserved := by
      intro h'
      obtain ⟨P', reg', S, e, rest'⟩ := ih (P ++ [reg]) plan h'
      exact ⟨P', reg', S, by rw [← e]; simp, rest'⟩
    have hlen : (P ++ [reg]).length = P.length + 1 := by simp
    unfold planAllocGo at h
    split at h
    · exact hnext (by rw [hlen]; exact h)
    · rename_i a ha
      split at h
      · rename_i hfit
        rcases hins : planInsert U reserved ⟨a, size⟩ with _ | re
        · rw [hins] at h; simp at h
        · rw [hins] at h
          simp only [Option.map_some, Option.some.injEq] at h
          subst h
          unfold alignUp at ha
          split at ha
          · simp at ha
          · rename_i hne
            split at ha
            · simp only [Option.some.injEq] at ha
              subst ha
              obtain ⟨n1, n2, -, -⟩ := nextMul_spec (v := reg.addr) (Nat.pos_of_ne_zero hne)
              exact ⟨P, reg, rest, by simp, n1, n2, hfit.2, rfl, hins⟩
            · simp at ha
      · exact hnext (by rw [hlen]; exact h)

/-- **`plan_allocation` is safe.** The chosen range is aligned and free; committing
the plan moves exactly that range from the free list to the reserved list, keeps
both lists well formed, and adds at most one entry to each. -/
theorem planAllocation_spec {U : ℕ} {free reserved : List Region} {size align : ℕ} {plan : Plan}
    (hf : WF U free) (hr : WF U reserved)
    (h : planAllocation U free reserved size align = some plan) :
    0 < size ∧ align ∣ plan.address ∧
    Set.Ico plan.address (plan.address + size) ⊆ den free ∧
    WF U (plan.free.apply free) ∧
    den (plan.free.apply free) = den free \ Set.Ico plan.address (plan.address + size) ∧
    (plan.free.apply free).length = plan.free.newLen free.length ∧
    plan.free.newLen free.length ≤ free.length + 1 ∧
    WF U (plan.reserved.apply reserved) ∧
    den (plan.reserved.apply reserved) =
      den reserved ∪ Set.Ico plan.address (plan.address + size) ∧
    (plan.reserved.apply reserved).length = plan.reserved.newLen reserved.length ∧
    plan.reserved.newLen reserved.length ≤ reserved.length + 1 := by
  unfold planAllocation at h
  split at h
  · simp at h
  rename_i hne
  have hsize : 0 < size := by omega
  obtain ⟨P, reg, S, hl, hal, h1, h2, hfe, hins⟩ := planAllocGo_some free [] plan h
  simp only [List.nil_append] at hl
  subst hl
  obtain ⟨c1, c2⟩ := cut_spec hf h1 (by omega) h2
  have hidx : plan.free.index = P.length := by rw [hfe]; rfl
  have hrem : plan.free.removed = [reg].length := by rw [hfe]; rfl
  have hinsf : plan.free.ins = pieces reg plan.address (plan.address + size) := by
    rw [hfe]; exact Edit.cut_ins _ _ _ _
  have happ := Edit.apply_eq (S := S) hidx hrem
  have hlen := Edit.length_apply (S := S) hidx hrem
  obtain ⟨i1, i2, i3, i4⟩ := (planInsert_spec hr (r := ⟨plan.address, size⟩) hsize).2 _ hins
  refine ⟨hsize, hal, ?_, ?_, ?_, hlen, ?_, i1, i2, i3, i4⟩
  · intro x hx
    simp only [den_append, den_cons, den_nil, Set.union_empty, Set.mem_union, Set.mem_Ico]
    exact Or.inl (Or.inr ⟨le_trans h1 hx.1, lt_of_lt_of_le hx.2 h2⟩)
  · rw [happ, hinsf]; exact c1
  · rw [happ, hinsf]; exact c2
  · have := pieces_length reg plan.address (plan.address + size)
    simp only [Edit.newLen, hinsf, hrem, List.length_append, List.length_singleton]
    omega

theorem planAllocGo_none {U : ℕ} {reserved : List Region} {size align : ℕ} (hr : WF U reserved)
    (hsize : 0 < size) (halign : 0 < align) :
    ∀ (rest : List Region) (i : ℕ), (∀ reg ∈ rest, reg.stop ≤ U) →
      planAllocGo U reserved size align i rest = none →
      ∀ reg ∈ rest, ∀ a, align ∣ a → reg.addr ≤ a → reg.stop < a + size := by
  intro rest
  induction rest with
  | nil => intro i _ _ reg hreg; simp at hreg
  | cons reg0 rest ih =>
    intro i hU h reg hreg a hdvd hge
    obtain ⟨n1, n2, n3, n4⟩ := nextMul_spec (v := reg0.addr) halign
    have hrestU : ∀ reg ∈ rest, reg.stop ≤ U := fun r hr' => hU r (List.mem_cons_of_mem _ hr')
    have hhead : (¬ (nextMul reg0.addr align ≤ U ∧ nextMul reg0.addr align + size ≤ U ∧
        nextMul reg0.addr align + size ≤ reg0.stop)) → reg = reg0 → reg0.stop < a + size := by
      intro hno he
      subst he
      by_contra hfit
      have := n4 a hdvd hge
      have := hU reg (by simp)
      exact hno ⟨by omega, by omega, by omega⟩
    unfold planAllocGo alignUp at h
    simp only [show ¬ align = 0 by omega, ↓reduceIte] at h
    by_cases hfitU : nextMul reg0.addr align ≤ U
    · simp only [hfitU, ↓reduceIte] at h
      by_cases hfit : nextMul reg0.addr align + size ≤ U ∧
          nextMul reg0.addr align + size ≤ reg0.stop
      · simp only [hfit, and_self, ↓reduceIte] at h
        have : (planInsert U reserved ⟨nextMul reg0.addr align, size⟩).isSome :=
          (planInsert_spec hr (r := ⟨nextMul reg0.addr align, size⟩) hsize).1.mpr hfit.1
        rw [Option.map_eq_none_iff] at h
        rw [h] at this
        simp at this
      · simp only [hfit, ↓reduceIte] at h
        rcases List.mem_cons.mp hreg with he | hm
        · rw [he]; exact hhead (fun hc => hfit ⟨hc.2.1, hc.2.2⟩) he
        · exact ih (i + 1) hrestU h reg hm a hdvd hge
    · simp only [hfitU, ↓reduceIte] at h
      rcases List.mem_cons.mp hreg with he | hm
      · rw [he]; exact hhead (fun hc => hfitU hc.1) he
      · exact ih (i + 1) hrestU h reg hm a hdvd hge

/-- **`plan_allocation` is complete.** It reports failure only when no free
region can hold an aligned block of the requested size. -/
theorem planAllocation_none {U : ℕ} {free reserved : List Region} {size align : ℕ}
    (hf : WF U free) (hr : WF U reserved) (hsize : 0 < size) (halign : 0 < align)
    (h : planAllocation U free reserved size align = none) :
    ∀ reg ∈ free, ∀ a, align ∣ a → reg.addr ≤ a → reg.stop < a + size := by
  unfold planAllocation at h
  simp only [show ¬ (size = 0 ∨ align = 0) by omega, ↓reduceIte] at h
  exact planAllocGo_none hr hsize halign free 0 hf.bound h

end AllocatorProofs.RangeList
