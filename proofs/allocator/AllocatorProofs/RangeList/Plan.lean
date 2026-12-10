import AllocatorProofs.RangeList.Basic

/-!
# Range-list allocator: planning edits

Models of `plan_insert`, `plan_reserved_removal` and `plan_allocation`, with the
effect of committing each plan.
-/

namespace AllocatorProofs.RangeList

theorem eq_nil_or_snoc (A : List Region) : A = [] ∨ ∃ A' a, A = A' ++ [a] := by
  rcases List.eq_nil_or_concat A with h | ⟨A', a, h⟩
  · exact Or.inl h
  · exact Or.inr ⟨A', a, by rw [h, List.concat_eq_append]⟩

/-! ## `plan_insert` -/

/-- The `while` loop of `plan_insert`: how many entries the union absorbs, and
where it ends. -/
def absorb (stop : ℕ) : List Region → ℕ × ℕ
  | [] => (0, stop)
  | a :: l =>
    if a.addr ≤ stop then
      ((absorb (max stop a.stop) l).1 + 1, (absorb (max stop a.stop) l).2)
    else (0, stop)

theorem absorb_spec {U : ℕ} (lo : ℕ) :
    ∀ (M : List Region) (stop : ℕ), WF U M → lo ≤ stop → stop ≤ U → (∀ b ∈ M, lo ≤ b.addr) →
      (absorb stop M).1 ≤ M.length ∧ stop ≤ (absorb stop M).2 ∧ (absorb stop M).2 ≤ U ∧
      (∀ x, lo ≤ x → (x < (absorb stop M).2 ↔
        x < stop ∨ ∃ b ∈ M.take (absorb stop M).1, b.addr ≤ x ∧ x < b.stop)) ∧
      (∀ b ∈ M.drop (absorb stop M).1, (absorb stop M).2 < b.addr) := by
  intro M
  induction M with
  | nil => intro stop _ _ hU _; simp [absorb, hU]
  | cons a M ih =>
    intro stop h hlo hU hM
    have hsep := h.sep
    rw [List.pairwise_cons] at hsep
    have hM' : WF U M := h.of_append_right (l₁ := [a])
    unfold absorb
    split
    · rename_i hc
      obtain ⟨i1, i2, i3, i4, i5⟩ := ih (max stop a.stop) hM' (le_max_of_le_left hlo)
        (max_le hU (h.bound a (by simp))) (fun b hb => hM b (List.mem_cons_of_mem _ hb))
      refine ⟨by simp; omega, le_trans (le_max_left _ _) i2, i3, ?_, ?_⟩
      · intro x hx
        simp only [List.take_succ_cons, List.mem_cons]
        rw [i4 x hx]
        constructor
        · rintro (h1 | ⟨b, hb, h1⟩)
          · rcases lt_max_iff.mp h1 with h1 | h1
            · exact Or.inl h1
            · by_cases h2 : x < stop
              · exact Or.inl h2
              · exact Or.inr ⟨a, Or.inl rfl, by omega, h1⟩
          · exact Or.inr ⟨b, Or.inr hb, h1⟩
        · rintro (h1 | ⟨b, rfl | hb, h1⟩)
          · exact Or.inl (lt_max_of_lt_left h1)
          · exact Or.inl (lt_max_of_lt_right h1.2)
          · exact Or.inr ⟨b, hb, h1⟩
      · simpa using i5
    · rename_i hc
      refine ⟨by simp, le_rfl, hU, fun x _ => by simp, ?_⟩
      intro b hb
      simp only [List.drop_zero, List.mem_cons] at hb
      rcases hb with rfl | hb
      · omega
      · have := hsep.1 b hb
        unfold Region.stop at this
        omega

/-- Insert `[start, stop)` after the prefix `P`, absorbing what it touches in `M`. -/
theorem insert_core {U : ℕ} {P M : List Region} {start stop : ℕ} (h : WF U (P ++ M))
    (hss : start < stop) (hU : stop ≤ U) (hP : ∀ p ∈ P, p.stop < start)
    (hM : ∀ b ∈ M, start ≤ b.addr) (e : Edit)
    (he : e = ⟨P.length, (absorb stop M).1, some ⟨start, (absorb stop M).2 - start⟩, none⟩) :
    WF U (e.apply (P ++ M)) ∧ den (e.apply (P ++ M)) = den (P ++ M) ∪ Set.Ico start stop ∧
      (e.apply (P ++ M)).length = e.newLen (P ++ M).length ∧
      e.newLen (P ++ M).length ≤ (P ++ M).length + 1 := by
  obtain ⟨a1, a2, a3, a4, a5⟩ := absorb_spec (U := U) start M stop h.of_append_right hss.le hU hM
  set n := (absorb stop M).1 with hn
  set en := (absorb stop M).2 with hen
  have hsplit : P ++ M = P ++ M.take n ++ M.drop n := by simp
  have hidx : e.index = P.length := by rw [he]
  have hrem : e.removed = (M.take n).length := by rw [he]; simp [a1]
  have hins : e.ins = [⟨start, en - start⟩] := by rw [he]; rfl
  have happ := Edit.apply_eq (S := M.drop n) hidx hrem
  have hlen := Edit.length_apply (S := M.drop n) hidx hrem
  rw [← hsplit] at happ hlen
  have hwfN : WF U [⟨start, en - start⟩] :=
    ⟨by simp, fun r hr => by rw [List.mem_singleton.mp hr]; show 0 < en - start; omega,
      fun r hr => by rw [List.mem_singleton.mp hr]; show start + (en - start) ≤ U; omega⟩
  refine ⟨?_, ?_, hlen, ?_⟩
  · rw [happ, hins]
    rw [hsplit] at h
    exact h.splice hwfN start en hP a5 (fun n hn => by
      rw [List.mem_singleton.mp hn]
      exact ⟨le_rfl, by show start + (en - start) ≤ en; omega⟩)
  · rw [happ, hins]
    conv_rhs => rw [hsplit]
    simp only [den_append, den_cons, den_nil, Set.union_empty]
    ext x
    simp only [Set.mem_union, Set.mem_Ico, Region.stop]
    have hx := a4 x
    have htake : x ∈ den (M.take n) ↔ ∃ b ∈ M.take n, b.addr ≤ x ∧ x < b.stop := Iff.rfl
    have hge : x ∈ den (M.take n) → start ≤ x := by
      rintro ⟨b, hb, h1, -⟩
      exact le_trans (hM b (List.mem_of_mem_take hb)) h1
    constructor
    · rintro ((h1 | ⟨h1, h2⟩) | h1)
      · exact Or.inl (Or.inl (Or.inl h1))
      · rcases (hx h1).mp (by omega) with h3 | h3
        · exact Or.inr ⟨h1, h3⟩
        · exact Or.inl (Or.inl (Or.inr (htake.mpr h3)))
      · exact Or.inl (Or.inr h1)
    · rintro (((h1 | h1) | h1) | ⟨h1, h2⟩)
      · exact Or.inl (Or.inl h1)
      · have h3 := hge h1
        exact Or.inl (Or.inr ⟨h3, by have := (hx h3).mpr (Or.inr (htake.mp h1)); omega⟩)
      · exact Or.inr h1
      · exact Or.inl (Or.inr ⟨h1, by have := (hx h1).mpr (Or.inl h2); omega⟩)
  · rw [he]; simp only [Edit.newLen, Edit.ins]; simp

/-- The entry just before index `i` (`regions[index - 1]` guarded by `index > 0`). -/
def predOf (l : List Region) (i : ℕ) : Option Region := if i = 0 then none else l[i - 1]?

/-- Where the union starts: `(index, start, end)` before the absorbing loop. -/
def insertStart (r : Region) (i0 : ℕ) : Option Region → ℕ × ℕ × ℕ
  | some pr =>
    if r.addr ≤ pr.stop then (i0 - 1, pr.addr, max r.stop pr.stop) else (i0, r.addr, r.stop)
  | none => (i0, r.addr, r.stop)

/-- `plan_insert`. -/
def planInsert (U : ℕ) (l : List Region) (r : Region) : Option Edit :=
  if r.stop ≤ U then
    let i0 := pp (fun x => decide (x.addr < r.addr)) l
    let t := insertStart r i0 (predOf l i0)
    some ⟨t.1, (absorb t.2.2 (l.drop t.1)).1,
      some ⟨t.2.1, (absorb t.2.2 (l.drop t.1)).2 - t.2.1⟩, none⟩
  else none

theorem predOf_nil_append (B : List Region) : predOf ([] ++ B) ([] : List Region).length = none := by
  simp [predOf]

theorem predOf_concat (A B : List Region) (pr : Region) :
    predOf (A ++ [pr] ++ B) (A ++ [pr]).length = some pr := by
  simp [predOf]

/-- **`plan_insert` computes a union.** It fails only when the new region
overflows; committing its edit keeps the list well formed, adds exactly the new
addresses, and grows the list by at most one entry. -/
theorem planInsert_spec {U : ℕ} {l : List Region} {r : Region} (h : WF U l) (hr : 0 < r.size) :
    ((planInsert U l r).isSome ↔ r.stop ≤ U) ∧
    ∀ e, planInsert U l r = some e →
      WF U (e.apply l) ∧ den (e.apply l) = den l ∪ Set.Ico r.addr r.stop ∧
      (e.apply l).length = e.newLen l.length ∧ e.newLen l.length ≤ l.length + 1 := by
  refine ⟨by unfold planInsert; split <;> simp [*], ?_⟩
  intro e he
  unfold planInsert at he
  split at he
  swap
  · simp at he
  rename_i hU
  simp only [Option.some.injEq] at he
  obtain ⟨A, B, rfl, hlen, hA, hB⟩ := pp_spec (fun x => decide (x.addr < r.addr)) l
  rw [← hlen] at he
  have hrs : r.addr < r.stop := by unfold Region.stop; omega
  have hBge : ∀ b ∈ B, r.addr ≤ b.addr := by
    cases B with
    | nil => simp
    | cons b0 B =>
      have h0 : r.addr ≤ b0.addr := by simpa using hB b0 (by simp)
      intro b hb
      rcases List.mem_cons.mp hb with rfl | hb
      · exact h0
      · have := (List.pairwise_cons.mp h.of_append_right.sep).1 b hb
        unfold Region.stop at this; omega
  rcases eq_nil_or_snoc A with rfl | ⟨A', pr, rfl⟩
  · rw [predOf_nil_append] at he
    simp only [insertStart, List.length_nil, List.nil_append, List.drop_zero] at he
    exact insert_core (P := []) h hrs hU (by simp) hBge e he.symm
  · have hpr : pr.addr < r.addr := by simpa using hA pr (by simp)
    have hsep := h.sep
    rw [List.append_assoc, List.pairwise_append] at hsep
    have hA'pr : ∀ p ∈ A', p.stop < pr.addr := fun p hp => hsep.2.2 p hp pr (by simp)
    rw [predOf_concat] at he
    simp only [insertStart] at he
    by_cases hc : r.addr ≤ pr.stop
    · simp only [hc, ite_true, List.length_append, List.length_singleton, Nat.add_sub_cancel] at he
      have hdrop : (A' ++ [pr] ++ B).drop A'.length = pr :: B := by
        rw [List.append_assoc, List.drop_left' rfl]; rfl
      rw [hdrop] at he
      have hl' : A' ++ [pr] ++ B = A' ++ (pr :: B) := by simp
      rw [hl'] at h ⊢
      have hprU : pr.stop ≤ U := h.bound pr (by simp)
      obtain ⟨c1, c2, c3, c4⟩ := insert_core (P := A') (M := pr :: B) (start := pr.addr)
        (stop := max r.stop pr.stop) h (lt_max_of_lt_left (by omega)) (max_le hU hprU) hA'pr
        (by
          intro b hb
          rcases List.mem_cons.mp hb with rfl | hb
          · exact le_rfl
          · exact le_trans hpr.le (hBge b hb)) e he.symm
      refine ⟨c1, ?_, c3, c4⟩
      rw [c2]
      ext x
      simp only [den_append, den_cons, Set.mem_union, Set.mem_Ico]
      constructor
      · rintro (h1 | ⟨h1, h2⟩)
        · exact Or.inl h1
        · by_cases h3 : x < pr.stop
          · exact Or.inl (Or.inr (Or.inl ⟨h1, h3⟩))
          · exact Or.inr ⟨by omega, by rcases lt_max_iff.mp h2 with h | h <;> omega⟩
      · rintro (h1 | ⟨h1, h2⟩)
        · exact Or.inl h1
        · exact Or.inr ⟨by omega, lt_max_of_lt_left h2⟩
    · simp only [hc, ite_false] at he
      have hdrop : (A' ++ [pr] ++ B).drop (A' ++ [pr]).length = B := List.drop_left' rfl
      rw [hdrop] at he
      refine insert_core (P := A' ++ [pr]) h hrs hU ?_ hBge e he.symm
      intro p hp
      rcases List.mem_append.mp hp with hp | hp
      · have := hA'pr p hp; omega
      · rw [List.mem_singleton.mp hp]; omega

/-! ## `plan_reserved_removal` -/

/-- `plan_reserved_removal`. -/
def planReservedRemoval (U : ℕ) (reserved : List Region) (addr size : ℕ) : Option Edit :=
  if addr + size ≤ U then
    let next := pp (fun r => decide (r.addr ≤ addr)) reserved
    match predOf reserved next with
    | none => none
    | some reg =>
      if reg.stop < addr + size then none
      else some (Edit.cut (next - 1) reg addr (addr + size))
  else none

/-- **`plan_reserved_removal` only releases reserved memory.** A plan exists
exactly when the whole range lies in one reserved entry; committing it keeps the
list well formed, removes exactly the range, and adds at most one entry. -/
theorem planReservedRemoval_spec {U : ℕ} {l : List Region} {addr size : ℕ} (h : WF U l)
    (hs : 0 < size) :
    ((planReservedRemoval U l addr size).isSome ↔
      ∃ reg ∈ l, reg.addr ≤ addr ∧ addr + size ≤ reg.stop) ∧
    ∀ e, planReservedRemoval U l addr size = some e →
      ∃ reg ∈ l, reg.addr ≤ addr ∧ addr + size ≤ reg.stop ∧
        e.ins = pieces reg addr (addr + size) ∧ e.removed = 1 ∧ e.removed ≤ l.length ∧
        WF U (e.apply l) ∧ den (e.apply l) = den l \ Set.Ico addr (addr + size) ∧
        (e.apply l).length = e.newLen l.length := by
  obtain ⟨A, B, rfl, hlen, hA, hB⟩ := pp_spec (fun r => decide (r.addr ≤ addr)) l
  have hBgt : ∀ b ∈ B, addr < b.addr := by
    cases B with
    | nil => simp
    | cons b0 B =>
      have h0 : addr < b0.addr := by simpa using hB b0 (by simp)
      intro b hb
      rcases List.mem_cons.mp hb with rfl | hb
      · exact h0
      · have := (List.pairwise_cons.mp h.of_append_right.sep).1 b hb
        unfold Region.stop at this; omega
  have main : ∀ e, planReservedRemoval U (A ++ B) addr size = some e →
      ∃ reg ∈ A ++ B, reg.addr ≤ addr ∧ addr + size ≤ reg.stop ∧
        e.ins = pieces reg addr (addr + size) ∧ e.removed = 1 ∧ e.removed ≤ (A ++ B).length ∧
        WF U (e.apply (A ++ B)) ∧
        den (e.apply (A ++ B)) = den (A ++ B) \ Set.Ico addr (addr + size) ∧
        (e.apply (A ++ B)).length = e.newLen (A ++ B).length := by
    intro e he
    unfold planReservedRemoval at he
    split at he
    swap
    · simp at he
    dsimp only at he
    rw [← hlen] at he
    rcases eq_nil_or_snoc A with rfl | ⟨A', reg, rfl⟩
    · rw [predOf_nil_append] at he; simp at he
    · rw [predOf_concat] at he
      simp only at he
      split at he
      · simp at he
      · rename_i hstop
        simp only [Option.some.injEq, List.length_append, List.length_singleton,
          Nat.add_sub_cancel] at he
        subst he
        have hra : reg.addr ≤ addr := by simpa using hA reg (by simp)
        have hidx : (Edit.cut A'.length reg addr (addr + size)).index = A'.length := rfl
        have hrem : (Edit.cut A'.length reg addr (addr + size)).removed = [reg].length := rfl
        obtain ⟨c1, c2⟩ := cut_spec h hra (by omega) (by omega : addr + size ≤ reg.stop)
        refine ⟨reg, by simp, hra, by omega, Edit.cut_ins _ _ _ _, rfl, by simp [Edit.cut]; omega, ?_, ?_,
          Edit.length_apply hidx hrem⟩
        · rw [Edit.apply_eq hidx hrem, Edit.cut_ins]; exact c1
        · rw [Edit.apply_eq hidx hrem, Edit.cut_ins]; exact c2
  refine ⟨⟨fun hsome => ?_, ?_⟩, main⟩
  · obtain ⟨e, he⟩ := Option.isSome_iff_exists.mp hsome
    obtain ⟨reg, hreg, h1, h2, -⟩ := main e he
    exact ⟨reg, hreg, h1, h2⟩
  · rintro ⟨reg, hreg, h1, h2⟩
    have hU : addr + size ≤ U := le_trans h2 (h.bound reg hreg)
    have hregA : reg ∈ A := by
      rcases List.mem_append.mp hreg with hm | hm
      · exact hm
      · have := hBgt reg hm; omega
    rcases eq_nil_or_snoc A with rfl | ⟨A', last, rfl⟩
    · simp at hregA
    · have hla : last.addr ≤ addr := by simpa using hA last (by simp)
      have hsep := h.sep
      rw [List.append_assoc, List.pairwise_append] at hsep
      have : reg = last := by
        rcases List.mem_append.mp hregA with hm | hm
        · have := hsep.2.2 reg hm last (by simp); omega
        · exact List.mem_singleton.mp hm
      subst this
      unfold planReservedRemoval
      have hns : ¬ reg.stop < addr + size := by omega
      simp only [hU, ↓reduceIte, ← hlen, predOf_concat, hns, Option.isSome_some]

end AllocatorProofs.RangeList
