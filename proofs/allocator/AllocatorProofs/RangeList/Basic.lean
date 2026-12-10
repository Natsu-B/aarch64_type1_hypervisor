import Mathlib

/-!
# Range-list allocator: region lists and edits

A model of the metadata arrays in `allocator/src/range_list_allocator.rs` and of
`RegionEdit`.

## Correspondence with the Rust code

* A `List Region` is the live prefix `regions[..len]` of a metadata array.
  Slots beyond `len` hold `EMPTY_REGION` and are never read.
* `Edit.apply` is `RegionEdit::commit`: the `copy_within` / assignment / `fill`
  sequence replaces `removed` entries at `index` by `first` and `second`.
  Every plan in the Rust code has `second = None` whenever `first = None`.
* `pp` is `slice::partition_point`. The standard library returns the length of
  the prefix satisfying the predicate when the slice is partitioned by it; the
  lists here are sorted (`WF.sep`), so they are partitioned by every predicate
  used.
* Stored regions never overflow (`WF.bound`), so every `end_checked()` on a
  stored region succeeds. The model keeps the overflow checks on new inputs and
  omits the ones on stored regions; `WF` is shown to be preserved throughout.
-/

namespace AllocatorProofs.RangeList

/-- `MemoryRegions`. -/
structure Region where
  addr : ℕ
  size : ℕ
deriving DecidableEq

/-- One past the last address of the region (`end_checked`). -/
def Region.stop (r : Region) : ℕ := r.addr + r.size

/-- The addresses described by a region list. -/
def den (l : List Region) : Set ℕ := {x | ∃ r ∈ l, r.addr ≤ x ∧ x < r.stop}

@[simp] theorem den_nil : den [] = ∅ := by ext; simp [den]

@[simp] theorem den_cons (a : Region) (l : List Region) :
    den (a :: l) = Set.Ico a.addr a.stop ∪ den l := by
  ext x; simp [den]

@[simp] theorem den_append (l₁ l₂ : List Region) : den (l₁ ++ l₂) = den l₁ ∪ den l₂ := by
  ext x; simp only [den, List.mem_append, Set.mem_ofPred_eq, Set.mem_union]
  constructor
  · rintro ⟨r, hr | hr, h⟩
    · exact Or.inl ⟨r, hr, h⟩
    · exact Or.inr ⟨r, hr, h⟩
  · rintro (⟨r, hr, h⟩ | ⟨r, hr, h⟩)
    · exact ⟨r, Or.inl hr, h⟩
    · exact ⟨r, Or.inr hr, h⟩

/-- A well-formed region list: sorted, with a gap between consecutive regions,
no empty region, and no region reaching past `U` (`usize::MAX`). -/
structure WF (U : ℕ) (l : List Region) : Prop where
  sep : l.Pairwise (fun a b => a.stop < b.addr)
  pos : ∀ r ∈ l, 0 < r.size
  bound : ∀ r ∈ l, r.stop ≤ U

theorem WF.nil (U : ℕ) : WF U [] := ⟨List.Pairwise.nil, by simp, by simp⟩

theorem WF.of_append_left {U : ℕ} {l₁ l₂ : List Region} (h : WF U (l₁ ++ l₂)) : WF U l₁ :=
  ⟨(List.pairwise_append.mp h.sep).1, fun r hr => h.pos r (List.mem_append_left _ hr),
    fun r hr => h.bound r (List.mem_append_left _ hr)⟩

theorem WF.of_append_right {U : ℕ} {l₁ l₂ : List Region} (h : WF U (l₁ ++ l₂)) : WF U l₂ :=
  ⟨(List.pairwise_append.mp h.sep).2.1, fun r hr => h.pos r (List.mem_append_right _ hr),
    fun r hr => h.bound r (List.mem_append_right _ hr)⟩

/-- Replace a middle section `M` by `N`, where `N` stays inside a window that
clears the neighbours on both sides. -/
theorem WF.splice {U : ℕ} {P M S N : List Region} (h : WF U (P ++ M ++ S)) (hN : WF U N)
    (lo hi : ℕ) (hP : ∀ p ∈ P, p.stop < lo) (hS : ∀ s ∈ S, hi < s.addr)
    (hNb : ∀ n ∈ N, lo ≤ n.addr ∧ n.stop ≤ hi) : WF U (P ++ N ++ S) := by
  have hPM := h.of_append_left
  have hPS : ∀ p ∈ P, ∀ s ∈ S, p.stop < s.addr := fun p hp s hs =>
    (List.pairwise_append.mp h.sep).2.2 p (List.mem_append_left _ hp) s hs
  refine ⟨?_, ?_, ?_⟩
  · rw [List.append_assoc, List.pairwise_append]
    refine ⟨hPM.of_append_left.sep, ?_, ?_⟩
    · rw [List.pairwise_append]
      exact ⟨hN.sep, h.of_append_right.sep, fun n hn s hs =>
        lt_of_le_of_lt (hNb n hn).2 (hS s hs)⟩
    · intro p hp x hx
      rcases List.mem_append.mp hx with hx | hx
      · exact lt_of_lt_of_le (hP p hp) (hNb x hx).1
      · exact hPS p hp x hx
  · intro r hr
    simp only [List.mem_append] at hr
    rcases hr with (hr | hr) | hr
    · exact hPM.of_append_left.pos r hr
    · exact hN.pos r hr
    · exact h.of_append_right.pos r hr
  · intro r hr
    simp only [List.mem_append] at hr
    rcases hr with (hr | hr) | hr
    · exact hPM.of_append_left.bound r hr
    · exact hN.bound r hr
    · exact h.of_append_right.bound r hr

theorem pairwise_mem_cases {R : Region → Region → Prop} {l : List Region} (h : l.Pairwise R)
    {a b : Region} (ha : a ∈ l) (hb : b ∈ l) : a = b ∨ R a b ∨ R b a := by
  induction l with
  | nil => simp at ha
  | cons x l ih =>
    rw [List.pairwise_cons] at h
    rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
    · exact Or.inl rfl
    · exact Or.inr (Or.inl (h.1 _ hb'))
    · exact Or.inr (Or.inr (h.1 _ ha'))
    · exact ih h.2 ha' hb'

/-- In a well-formed list, an interval inside the denotation lies inside one region. -/
theorem WF.interval_in_region {U : ℕ} {l : List Region} (h : WF U l) {a e : ℕ} (hae : a < e)
    (hsub : Set.Ico a e ⊆ den l) : ∃ r ∈ l, r.addr ≤ a ∧ e ≤ r.stop := by
  obtain ⟨r, hr, hra, har⟩ := hsub ⟨le_rfl, hae⟩
  refine ⟨r, hr, hra, ?_⟩
  by_contra hlt
  push Not at hlt
  obtain ⟨r', hr', h1, h2⟩ := hsub ⟨har.le, hlt⟩
  have hne : r ≠ r' := by rintro rfl; omega
  have hpw := h.sep
  have key : r.stop < r'.addr ∨ r'.stop < r.addr := by
    rcases pairwise_mem_cases hpw hr hr' with h | h | h
    · exact absurd h hne
    · exact Or.inl h
    · exact Or.inr h
  unfold Region.stop at *
  omega

/-- `slice::partition_point` on a slice partitioned by `p`. -/
def pp (p : Region → Bool) : List Region → ℕ
  | [] => 0
  | a :: l => if p a then pp p l + 1 else 0

theorem pp_spec (p : Region → Bool) (l : List Region) :
    ∃ A B, l = A ++ B ∧ A.length = pp p l ∧ (∀ a ∈ A, p a = true) ∧
      (∀ b ∈ B.head?, p b = false) := by
  induction l with
  | nil => exact ⟨[], [], rfl, rfl, by simp, by simp⟩
  | cons a l ih =>
    obtain ⟨A, B, hl, hlen, hA, hB⟩ := ih
    by_cases hp : p a = true
    · refine ⟨a :: A, B, by rw [hl]; rfl, by simp [pp, hp, hlen], ?_, hB⟩
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hp
      · exact hA x hx
    · exact ⟨[], a :: l, rfl, by simp [pp, hp], by simp, by simpa using hp⟩

/-- `RegionEdit`. -/
structure Edit where
  index : ℕ
  removed : ℕ
  first : Option Region
  second : Option Region

/-- The entries an edit writes. -/
def Edit.ins (e : Edit) : List Region := e.first.toList ++ e.second.toList

/-- `RegionEdit::new_len`. -/
def Edit.newLen (e : Edit) (len : ℕ) : ℕ := len - e.removed + e.ins.length

/-- `RegionEdit::commit`. -/
def Edit.apply (e : Edit) (l : List Region) : List Region :=
  l.take e.index ++ e.ins ++ l.drop (e.index + e.removed)

theorem Edit.apply_eq {e : Edit} {P M S : List Region} (hi : e.index = P.length)
    (hr : e.removed = M.length) : e.apply (P ++ M ++ S) = P ++ e.ins ++ S := by
  unfold Edit.apply
  rw [hi, hr, List.append_assoc P M S, List.take_left' rfl, ← List.append_assoc,
    show P.length + M.length = (P ++ M).length by simp, List.drop_left' rfl]

theorem Edit.length_apply {e : Edit} {P M S : List Region} (hi : e.index = P.length)
    (hr : e.removed = M.length) :
    (e.apply (P ++ M ++ S)).length = e.newLen (P ++ M ++ S).length := by
  rw [Edit.apply_eq hi hr]
  simp only [Edit.newLen, List.length_append, hr]
  omega

/-- What is left of `reg` after cutting `[a, e)` out of it. -/
def pieces (reg : Region) (a e : ℕ) : List Region :=
  (if reg.addr < a then [⟨reg.addr, a - reg.addr⟩] else []) ++
    (if e < reg.stop then [⟨e, reg.stop - e⟩] else [])

/-- The edit `plan_allocation` and `plan_reserved_removal` build: replace entry
`index` by its `left` and `right` remainders. -/
def Edit.cut (index : ℕ) (reg : Region) (a e : ℕ) : Edit :=
  let left : Option Region := if reg.addr < a then some ⟨reg.addr, a - reg.addr⟩ else none
  let right : Option Region := if e < reg.stop then some ⟨e, reg.stop - e⟩ else none
  ⟨index, 1, left.or right, if left.isSome then right else none⟩

theorem Edit.cut_ins (index : ℕ) (reg : Region) (a e : ℕ) :
    (Edit.cut index reg a e).ins = pieces reg a e := by
  unfold Edit.cut Edit.ins pieces
  by_cases h1 : reg.addr < a <;> by_cases h2 : e < reg.stop <;> simp [h1, h2]

theorem pieces_length (reg : Region) (a e : ℕ) : (pieces reg a e).length ≤ 2 := by
  unfold pieces; split <;> split <;> simp

theorem pieces_wf {U : ℕ} {reg : Region} {a e : ℕ} (hreg : reg.stop ≤ U) (ha : reg.addr ≤ a)
    (hae : a < e) (he : e ≤ reg.stop) :
    WF U (pieces reg a e) ∧ (∀ n ∈ pieces reg a e, reg.addr ≤ n.addr ∧ n.stop ≤ reg.stop) ∧
      den (pieces reg a e) = Set.Ico reg.addr reg.stop \ Set.Ico a e := by
  unfold pieces
  by_cases h1 : reg.addr < a <;> by_cases h2 : e < reg.stop <;>
    simp only [h1, h2, ite_true, ite_false, List.append_nil, List.nil_append, List.singleton_append]
  all_goals refine ⟨⟨?_, ?_, ?_⟩, ?_, ?_⟩
  all_goals first
    | (ext x; simp [Region.stop] at *; omega)
    | (simp [Region.stop] at *; omega)
    | simp

/-- Cut `[a, e)` out of the entry `reg`: the list stays well formed and loses
exactly those addresses. -/
theorem cut_spec {U : ℕ} {P S : List Region} {reg : Region} {a e : ℕ}
    (h : WF U (P ++ [reg] ++ S)) (ha : reg.addr ≤ a) (hae : a < e) (he : e ≤ reg.stop) :
    WF U (P ++ pieces reg a e ++ S) ∧
      den (P ++ pieces reg a e ++ S) = den (P ++ [reg] ++ S) \ Set.Ico a e := by
  have hreg : reg.stop ≤ U := h.bound reg (by simp)
  obtain ⟨hw, hb, hd⟩ := pieces_wf hreg ha hae he
  have hsep := h.sep
  rw [List.append_assoc, List.pairwise_append] at hsep
  have hP : ∀ p ∈ P, p.stop < reg.addr := fun p hp => hsep.2.2 p hp reg (by simp)
  have hS : ∀ s ∈ S, reg.stop < s.addr := fun s hs => by
    have := hsep.2.1
    rw [List.singleton_append, List.pairwise_cons] at this
    exact this.1 s hs
  refine ⟨h.splice hw reg.addr reg.stop hP hS hb, ?_⟩
  simp only [den_append, hd, den_cons, den_nil, Set.union_empty]
  ext x
  simp only [Set.mem_union, Set.mem_sdiff, Set.mem_Ico, den, Set.mem_ofPred_eq]
  constructor
  · rintro ((⟨p, hp, h1, h2⟩ | ⟨h1, h2⟩) | ⟨s, hs, h1, h2⟩)
    · have := hP p hp
      exact ⟨Or.inl (Or.inl ⟨p, hp, h1, h2⟩), by omega⟩
    · exact ⟨Or.inl (Or.inr h1), h2⟩
    · have := hS s hs
      exact ⟨Or.inr ⟨s, hs, h1, h2⟩, by omega⟩
  · rintro ⟨(h1 | h1) | h1, h2⟩
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr ⟨h1, h2⟩)
    · exact Or.inr h1

end AllocatorProofs.RangeList
