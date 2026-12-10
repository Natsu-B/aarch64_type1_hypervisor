import Mathlib

/-!
# Buddy allocator

A model of `allocator/src/buddy_allocator.rs` and proofs of its memory-safety
invariants.

## Correspondence with the Rust code

* `m` is `MINIMUM_ALLOCATABLE_BYTES.trailing_zeros()`, `L` is `LEVELS`, and
  `maxBytes m L` is `MAX_ALLOCATABLE_BYTES` (`VALID_PARAMETERS` forces
  `MAX = 2 ^ (m + L - 1)`).
* `State.free l` is the intrusive list `free_list[l]`, as the list of node
  addresses from head to tail. `push` is `cons`, `push_back` is `· ++ [p]`,
  `pop` takes the head, `remove_if` is `List.erase`, and `add_with_sort` is
  `insertSorted`.
* Addresses are natural numbers. `dealloc`'s `ptr - block_size` is truncated
  subtraction here; `buddy_spec` shows the subtrahend never exceeds `ptr`.
  Every address the model produces lies inside a managed top-level block
  (`Inv.wf`), so no `usize` addition wraps as long as the managed blocks
  themselves lie below `2 ^ 64`.
* A Rust panic (`unwrap` on `None`) is the outcome `Res.panic`.
-/

namespace AllocatorProofs.Buddy

open Function

/-- Outcome of an operation; `panic` models a Rust panic. -/
inductive Res (α : Type) where
  | ok (a : α)
  | err
  | panic

/-- `BuddyAllocator`: the free lists and the two counters. -/
structure State where
  free : ℕ → List ℕ
  totalSize : ℕ
  allocated : ℕ

/-- `IntrusiveLinkedList::add_with_sort`: insert before the first larger node. -/
def insertSorted (p : ℕ) : List ℕ → List ℕ
  | [] => [p]
  | a :: l => if p < a then p :: a :: l else a :: insertSorted p l

theorem mem_insertSorted {p q : ℕ} {l : List ℕ} : q ∈ insertSorted p l ↔ q = p ∨ q ∈ l := by
  induction l with
  | nil => simp [insertSorted]
  | cons a l ih =>
    unfold insertSorted
    split
    · simp
    · simp only [List.mem_cons, ih]; tauto

theorem nodup_insertSorted {p : ℕ} {l : List ℕ} (hp : p ∉ l) (hl : l.Nodup) :
    (insertSorted p l).Nodup := by
  induction l with
  | nil => simp [insertSorted]
  | cons a l ih =>
    unfold insertSorted
    simp only [List.mem_cons, not_or] at hp
    rw [List.nodup_cons] at hl
    split
    · simp [hp.1, hp.2, hl.1, hl.2]
    · rw [List.nodup_cons, mem_insertSorted]
      exact ⟨by rintro (h | h); exacts [hp.1 h.symm, hl.1 h], ih hp.2 hl.2⟩

section Model

variable (m L : ℕ)

/-- `level2size`. -/
def blockSize (l : ℕ) : ℕ := 2 ^ (l + m)

/-- `MAX_ALLOCATABLE_BYTES`. -/
def maxBytes : ℕ := blockSize m (L - 1)

/-- `required_size`, from the layout's size and alignment. -/
def requiredSize (size align : ℕ) : ℕ := max (max size align) (2 ^ m)

/-- `size2level_next_power`: `next_power_of_two` is `2 ^ clog 2 ·`. -/
def levelOf (req : ℕ) : ℕ := Nat.clog 2 req - m

/-- The buddy address computed in `dealloc`. -/
def buddy (p l : ℕ) : ℕ :=
  if blockSize m (l + 1) ∣ p then p + blockSize m l else p - blockSize m l

/-- The `for` loop of `set_memory`: append `n` top-level blocks. -/
def pushTops (free : ℕ → List ℕ) (ptr : ℕ) : ℕ → ℕ → List ℕ
  | 0 => free
  | n + 1 => pushTops (update free (L - 1) (free (L - 1) ++ [ptr])) (ptr + maxBytes m L) n

/-- `set_memory`. -/
def setMemory (s : State) (ptr size : ℕ) : State :=
  { s with
    free := pushTops m L s.free ptr (size / maxBytes m L)
    totalSize := s.totalSize + size }

/-- The search loop in `alloc`: the first non-empty level at or above `lvl`, or `L`. -/
def findFree (free : ℕ → List ℕ) (lvl : ℕ) : ℕ :=
  if lvl < L ∧ free lvl = [] then findFree free (lvl + 1) else lvl
termination_by L - lvl

/-- One iteration of the split loop with `i = j + 1`. `none` is the `unwrap` panic. -/
def splitStep (free : ℕ → List ℕ) (j : ℕ) : Option (ℕ → List ℕ) :=
  match free (j + 1) with
  | [] => none
  | b :: rest =>
    some (update (update free (j + 1) rest) j (b :: (b + blockSize m j) :: free j))

/-- The split loop `for i in (level + 1..=free_level).rev()`, with `d = free_level - level`. -/
def splitLoop (free : ℕ → List ℕ) (level : ℕ) : ℕ → Option (ℕ → List ℕ)
  | 0 => some free
  | d + 1 => (splitStep m free (level + d)).bind fun f => splitLoop f level d

/-- `alloc`. `req` is `required_size(layout)`. `heap` is what the refill callback
returns if it is called (`none` also covers the absence of a callback). -/
def alloc (s : State) (req : ℕ) (heap : Option (ℕ × ℕ)) : Res (ℕ × State) :=
  if maxBytes m L < req then .err
  else
    let level := levelOf m req
    let fl := findFree L s.free level
    let pre : Option (State × ℕ) :=
      if fl = L then heap.map fun h => (setMemory m L s h.1 h.2, L - 1) else some (s, fl)
    match pre with
    | none => .err
    | some (s₁, fl) =>
      match splitLoop m s₁.free level (fl - level) with
      | none => .panic
      | some f =>
        match f level with
        | [] => .panic
        | p :: rest =>
          .ok (p, { s₁ with
            free := update f level rest
            allocated := s₁.allocated + 2 ^ Nat.clog 2 req })

/-- The merge loop of `dealloc`. -/
def deallocLoop (free : ℕ → List ℕ) (ptr level : ℕ) : ℕ → List ℕ :=
  if level + 1 < L then
    if buddy m ptr level ∈ free level then
      deallocLoop (update free level ((free level).erase (buddy m ptr level)))
        (min ptr (buddy m ptr level)) (level + 1)
    else update free level (insertSorted ptr (free level))
  else update free level (free level ++ [ptr])
termination_by L - level

/-- `dealloc`. Truncated subtraction is `saturating_sub`. -/
def dealloc (s : State) (ptr req : ℕ) : State :=
  { s with
    allocated := s.allocated - 2 ^ Nat.clog 2 req
    free := deallocLoop m L s.free ptr (levelOf m req) }

/-! ## Arithmetic of aligned blocks -/

theorem blockSize_pos (l : ℕ) : 0 < blockSize m l := by unfold blockSize; positivity

theorem blockSize_succ (l : ℕ) : blockSize m (l + 1) = 2 * blockSize m l := by
  unfold blockSize; rw [show l + 1 + m = (l + m) + 1 by omega, pow_succ]; ring

theorem blockSize_dvd {l l' : ℕ} (h : l ≤ l') : blockSize m l ∣ blockSize m l' :=
  pow_dvd_pow 2 (by omega)

theorem blockSize_dvd_max {l : ℕ} (h : l < L) : blockSize m l ∣ maxBytes m L :=
  blockSize_dvd m (by omega)

/-- Aligned blocks are laminar: a block that meets a larger aligned block lies inside it. -/
theorem aligned_nest {s S a p x : ℕ} (hsS : s ∣ S) (ha : s ∣ a) (hp : S ∣ p)
    (h1 : a ≤ x) (h2 : x < a + s) (h3 : p ≤ x) (h4 : x < p + S) :
    p ≤ a ∧ a + s ≤ p + S := by
  obtain ⟨i, rfl⟩ := ha
  obtain ⟨c, rfl⟩ := hsS
  obtain ⟨j, rfl⟩ := hp
  have hs : 0 < s := by
    rcases Nat.eq_zero_or_pos s with h | h
    · subst h; omega
    · exact h
  have e1 : s * c * j = s * (c * j) := by ring
  have e2 : s * c * j + s * c = s * (c * j + c) := by ring
  have e3 : s * i + s = s * (i + 1) := by ring
  rw [e1] at h3
  rw [e2] at h4
  rw [e3] at h2
  have hji : c * j < i + 1 := Nat.lt_of_mul_lt_mul_left (lt_of_le_of_lt h3 h2)
  have hik : i < c * j + c := Nat.lt_of_mul_lt_mul_left (lt_of_le_of_lt h1 h4)
  exact ⟨by rw [e1]; exact Nat.mul_le_mul_left s (by omega),
    by rw [e2, e3]; exact Nat.mul_le_mul_left s (by omega)⟩

/-- Two aligned blocks of the same size that share an address are the same block. -/
theorem aligned_eq {s a p x : ℕ} (ha : s ∣ a) (hp : s ∣ p)
    (h1 : a ≤ x) (h2 : x < a + s) (h3 : p ≤ x) (h4 : x < p + s) : a = p := by
  have := aligned_nest (dvd_refl s) ha hp h1 h2 h3 h4
  have := aligned_nest (dvd_refl s) hp ha h3 h4 h1 h2
  omega

/-- Base address of the top-level block containing `p`. -/
def topOf (p : ℕ) : ℕ := p / maxBytes m L * maxBytes m L

theorem maxBytes_pos : 0 < maxBytes m L := blockSize_pos m _

theorem topOf_le (p : ℕ) : topOf m L p ≤ p := Nat.div_mul_le_self _ _

theorem lt_topOf_add (p : ℕ) : p < topOf m L p + maxBytes m L :=
  Nat.lt_div_mul_add (maxBytes_pos m L)

theorem topOf_eq_of_mem {t x : ℕ} (ht : maxBytes m L ∣ t) (h1 : t ≤ x)
    (h2 : x < t + maxBytes m L) : topOf m L x = t := by
  obtain ⟨k, rfl⟩ := ht
  unfold topOf
  have : x / maxBytes m L = k :=
    Nat.div_eq_of_lt_le (by rw [mul_comm]; exact h1) (by rw [mul_comm]; linarith)
  rw [this, mul_comm]

/-- An aligned block lies inside a single top-level block. -/
theorem block_in_top {l p : ℕ} (hl : l < L) (hp : blockSize m l ∣ p) :
    topOf m L p ≤ p ∧ p + blockSize m l ≤ topOf m L p + maxBytes m L :=
  aligned_nest (blockSize_dvd_max m L hl) hp (Dvd.intro_left _ rfl) le_rfl
    (by have := blockSize_pos m l; omega) (topOf_le m L p) (lt_topOf_add m L p)

theorem topOf_eq_of_covers {l p x : ℕ} (hl : l < L) (hp : blockSize m l ∣ p)
    (h1 : p ≤ x) (h2 : x < p + blockSize m l) : topOf m L x = topOf m L p := by
  have := block_in_top m L hl hp
  exact topOf_eq_of_mem m L (Dvd.intro_left _ rfl) (by omega) (by omega)

/-- What `dealloc` relies on when it merges `p` with `buddy p l`. -/
theorem buddy_spec {l p : ℕ} (hp : blockSize m l ∣ p) :
    blockSize m l ∣ buddy m p l ∧
    blockSize m (l + 1) ∣ min p (buddy m p l) ∧
    (¬ blockSize m (l + 1) ∣ p → blockSize m l ≤ p) ∧
    (∀ x, (min p (buddy m p l) ≤ x ∧ x < min p (buddy m p l) + blockSize m (l + 1)) ↔
      (p ≤ x ∧ x < p + blockSize m l) ∨
      (buddy m p l ≤ x ∧ x < buddy m p l + blockSize m l)) ∧
    buddy m p l ≠ p ∧ buddy m (buddy m p l) l = p := by
  have hs := blockSize_pos m l
  have h2 := blockSize_succ m l
  generalize blockSize m (l + 1) = S at *
  subst h2
  unfold buddy
  simp only [blockSize_succ]
  generalize blockSize m l = s at *
  by_cases hd : 2 * s ∣ p
  · have hn : ¬ 2 * s ∣ p + s := fun h => by
      have : 2 * s ∣ s := (Nat.dvd_add_right hd).mp h
      have := Nat.le_of_dvd hs this
      omega
    simp only [hd, ite_true, hn, ite_false]
    refine ⟨Dvd.dvd.add hp (dvd_refl s), ?_, ?_, ?_, ?_, ?_⟩
    · rw [min_eq_left (by omega)]; exact hd
    · intro h; exact absurd trivial h
    · intro x; rw [min_eq_left (by omega)]; omega
    · omega
    · omega
  · have hps : s ≤ p := by
      rcases Nat.eq_zero_or_pos p with h | h
      · subst h; exact absurd (dvd_zero _) hd
      · exact Nat.le_of_dvd h hp
    have hq : 2 * s ∣ p - s := by
      obtain ⟨k, rfl⟩ := hp
      rcases Nat.even_or_odd' k with ⟨j, rfl | rfl⟩
      · exact absurd ⟨j, by ring⟩ hd
      · exact ⟨j, by rw [show s * (2 * j + 1) = 2 * s * j + s by ring]; omega⟩
    simp only [hd, ite_false, hq, ite_true]
    refine ⟨Nat.dvd_sub hp (dvd_refl s), ?_, ?_, ?_, ?_, ?_⟩
    · rw [min_eq_right (by omega)]; exact hq
    · intro _; exact hps
    · intro x; rw [min_eq_right (by omega)]; omega
    · omega
    · omega

/-! ## The invariant -/

/-- The addresses of block `b = (base, level)`. -/
def Covers (b : ℕ × ℕ) (x : ℕ) : Prop := b.1 ≤ x ∧ x < b.1 + blockSize m b.2

/-- `b` is a block the allocator knows about: free, or handed out and still live. -/
def Blk (free : ℕ → List ℕ) (live : Finset (ℕ × ℕ)) (b : ℕ × ℕ) : Prop :=
  b.1 ∈ free b.2 ∨ b ∈ live

/-- The free and live blocks exactly partition the managed top-level blocks `tops`.

`live` is ghost state: the blocks returned by `alloc` and not yet passed to `dealloc`. -/
structure Inv (free : ℕ → List ℕ) (tops : Set ℕ) (live : Finset (ℕ × ℕ)) : Prop where
  /-- No free list holds a node twice. -/
  nodup : ∀ l, (free l).Nodup
  /-- Every block has a valid level, is aligned to its size, and is managed. -/
  wf : ∀ b, Blk free live b → b.2 < L ∧ blockSize m b.2 ∣ b.1 ∧ topOf m L b.1 ∈ tops
  /-- A live block is not on a free list. -/
  freeLive : ∀ b ∈ live, b.1 ∉ free b.2
  /-- Blocks sharing an address are the same block. -/
  disj : ∀ b₁ b₂, Blk free live b₁ → Blk free live b₂ →
    ∀ x, Covers m b₁ x → Covers m b₂ x → b₁ = b₂
  /-- Every managed address belongs to some block. -/
  cover : ∀ x, topOf m L x ∈ tops → ∃ b, Blk free live b ∧ Covers m b x

/-- Below the top level, a free block's buddy is never free as well:
`dealloc` coalesces eagerly. -/
def NoPair (free : ℕ → List ℕ) : Prop :=
  ∀ l p, l + 1 < L → p ∈ free l → buddy m p l ∉ free l

variable {m L}

/-- Replace the blocks `R` by blocks `N` covering the same addresses. -/
theorem Inv.replace {free free' : ℕ → List ℕ} {tops : Set ℕ} {live live' : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) (R N : ℕ × ℕ → Prop)
    (hnodup : ∀ l, (free' l).Nodup)
    (hfl : ∀ b ∈ live', b.1 ∉ free' b.2)
    (hblk : ∀ b, Blk free' live' b → (Blk free live b ∧ ¬ R b) ∨ N b)
    (hkeep : ∀ b, Blk free live b → ¬ R b → Blk free' live' b)
    (hnew : ∀ b, N b → Blk free' live' b)
    (hN : ∀ b, N b → b.2 < L ∧ blockSize m b.2 ∣ b.1 ∧ topOf m L b.1 ∈ tops)
    (hNd : ∀ b₁ b₂, N b₁ → N b₂ → ∀ x, Covers m b₁ x → Covers m b₂ x → b₁ = b₂)
    (hRN : ∀ x, (∃ b, R b ∧ Blk free live b ∧ Covers m b x) ↔ (∃ b, N b ∧ Covers m b x)) :
    Inv m L free' tops live' where
  nodup := hnodup
  wf b hb := by
    rcases hblk b hb with ⟨hb, _⟩ | hb
    · exact h.wf b hb
    · exact hN b hb
  freeLive := hfl
  disj b₁ b₂ h₁ h₂ x c₁ c₂ := by
    rcases hblk b₁ h₁ with ⟨o₁, n₁⟩ | n₁ <;> rcases hblk b₂ h₂ with ⟨o₂, n₂⟩ | n₂
    · exact h.disj b₁ b₂ o₁ o₂ x c₁ c₂
    · obtain ⟨r, hr, hrb, hrc⟩ := (hRN x).mpr ⟨b₂, n₂, c₂⟩
      exact absurd (h.disj b₁ r o₁ hrb x c₁ hrc ▸ hr) n₁
    · obtain ⟨r, hr, hrb, hrc⟩ := (hRN x).mpr ⟨b₁, n₁, c₁⟩
      exact absurd (h.disj b₂ r o₂ hrb x c₂ hrc ▸ hr) n₂
    · exact hNd b₁ b₂ n₁ n₂ x c₁ c₂
  cover x hx := by
    obtain ⟨b, hb, hc⟩ := h.cover x hx
    by_cases hr : R b
    · obtain ⟨n, hn, hnc⟩ := (hRN x).mp ⟨b, hr, hb, hc⟩
      exact ⟨n, hnew n hn, hnc⟩
    · exact ⟨b, hkeep b hb hr, hc⟩

/-! ## Elementary steps -/

theorem topOf_self {t : ℕ} (ht : maxBytes m L ∣ t) : topOf m L t = t :=
  topOf_eq_of_mem m L ht le_rfl (by have := maxBytes_pos m L; omega)

/-- `pop` a free block and hand it out. -/
theorem Inv.take {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) {l p : ℕ} {rest : List ℕ} (hf : free l = p :: rest) :
    (p, l) ∉ live ∧ Inv m L (update free l rest) tops (insert (p, l) live) := by
  have hnd := h.nodup l
  rw [hf, List.nodup_cons] at hnd
  have hnl : (p, l) ∉ live := fun hl => h.freeLive _ hl (by simp [hf])
  refine ⟨hnl, h.replace (fun _ => False) (fun _ => False) ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_⟩
  · intro k
    by_cases hk : k = l
    · subst hk; simpa using hnd.2
    · simpa [hk] using h.nodup k
  · intro b hb
    rw [Finset.mem_insert] at hb
    by_cases hk : b.2 = l
    · rw [hk, update_self]
      rcases hb with rfl | hb
      · exact hnd.1
      · intro hm
        exact h.freeLive b hb (by rw [hk, hf]; exact List.mem_cons_of_mem _ hm)
    · rw [update_of_ne hk]
      rcases hb with rfl | hb
      · exact absurd rfl hk
      · exact h.freeLive b hb
  · rintro b (hb | hb)
    · left
      refine ⟨Or.inl ?_, not_false⟩
      by_cases hk : b.2 = l
      · rw [hk, update_self] at hb; rw [hk, hf]; exact List.mem_cons_of_mem _ hb
      · rwa [update_of_ne hk] at hb
    · rw [Finset.mem_insert] at hb
      rcases hb with rfl | hb
      · exact Or.inl ⟨Or.inl (by simp [hf]), not_false⟩
      · exact Or.inl ⟨Or.inr hb, not_false⟩
  · rintro b (hb | hb) _
    · by_cases hk : b.2 = l
      · rw [hk, hf, List.mem_cons] at hb
        rcases hb with hb | hb
        · exact Or.inr (Finset.mem_insert.mpr (Or.inl (Prod.ext hb hk)))
        · exact Or.inl (by rw [hk, update_self]; exact hb)
      · exact Or.inl (by rwa [update_of_ne hk])
    · exact Or.inr (Finset.mem_insert_of_mem hb)
  · exact fun _ hb => hb.elim
  · exact fun _ hb => hb.elim
  · exact fun _ _ hb => hb.elim
  · intro x
    constructor <;> rintro ⟨_, hb, _⟩ <;> exact hb.elim

/-- Put a live block back on its free list, at any position. -/
theorem Inv.give {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)} {l p : ℕ}
    (hnl : (p, l) ∉ live) (h : Inv m L free tops (insert (p, l) live)) {v : List ℕ}
    (hv : ∀ q, q ∈ v ↔ q = p ∨ q ∈ free l) (hvn : v.Nodup) :
    Inv m L (update free l v) tops live := by
  refine h.replace (fun _ => False) (fun _ => False) ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_
  · intro k
    by_cases hk : k = l
    · subst hk; simpa using hvn
    · simpa [hk] using h.nodup k
  · intro b hb
    by_cases hk : b.2 = l
    · rw [hk, update_self, hv]
      rintro (hq | hq)
      · exact hnl (by rwa [← hk, ← hq])
      · exact h.freeLive b (Finset.mem_insert_of_mem hb) (hk ▸ hq)
    · rw [update_of_ne hk]
      exact h.freeLive b (Finset.mem_insert_of_mem hb)
  · rintro b (hb | hb)
    · left
      refine ⟨?_, not_false⟩
      by_cases hk : b.2 = l
      · rw [hk, update_self, hv] at hb
        rcases hb with hb | hb
        · exact Or.inr (Finset.mem_insert.mpr (Or.inl (Prod.ext hb hk)))
        · exact Or.inl (hk ▸ hb)
      · rw [update_of_ne hk] at hb; exact Or.inl hb
    · exact Or.inl ⟨Or.inr (Finset.mem_insert_of_mem hb), not_false⟩
  · rintro b (hb | hb) _
    · by_cases hk : b.2 = l
      · exact Or.inl (by rw [hk, update_self, hv]; exact Or.inr (hk ▸ hb))
      · exact Or.inl (by rwa [update_of_ne hk])
    · rw [Finset.mem_insert] at hb
      rcases hb with rfl | hb
      · exact Or.inl (by rw [update_self, hv]; exact Or.inl rfl)
      · exact Or.inr hb
  · exact fun _ hb => hb.elim
  · exact fun _ hb => hb.elim
  · exact fun _ _ hb => hb.elim
  · intro x
    constructor <;> rintro ⟨_, hb, _⟩ <;> exact hb.elim

/-- One iteration of the split loop keeps the partition. -/
theorem Inv.split {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) {j b : ℕ} {rest : List ℕ} (hf : free (j + 1) = b :: rest) :
    Inv m L (update (update free (j + 1) rest) j (b :: (b + blockSize m j) :: free j))
      tops live := by
  have hB : Blk free live (b, j + 1) := Or.inl (by simp [hf])
  obtain ⟨hjL, hdvd, htop⟩ := h.wf _ hB
  simp only at hjL hdvd htop
  have hs := blockSize_pos m j
  have h2 := blockSize_succ m j
  have hdj : blockSize m j ∣ b := (blockSize_dvd m (Nat.le_succ j)).trans hdvd
  have hnd := h.nodup (j + 1)
  rw [hf, List.nodup_cons] at hnd
  -- no existing block may sit at `b` or `b + s` on level `j`
  have hfresh : ∀ c, Blk free live c → c.2 = j → c.1 ≠ b ∧ c.1 ≠ b + blockSize m j := by
    intro c hc hcj
    constructor <;> intro hcb
    · have := h.disj c (b, j + 1) hc hB b (by unfold Covers; rw [hcj, hcb]; omega)
        (by unfold Covers; simp only; omega)
      rw [this] at hcj; simp at hcj
    · have := h.disj c (b, j + 1) hc hB (b + blockSize m j)
        (by unfold Covers; rw [hcj, hcb]; omega) (by unfold Covers; simp only; omega)
      rw [this] at hcj; simp at hcj
  have hj1 : j ≠ j + 1 := by omega
  refine h.replace (fun c => c = (b, j + 1))
    (fun c => c = (b, j) ∨ c = (b + blockSize m j, j)) ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_
  · intro k
    by_cases hk : k = j
    · subst hk
      rw [update_self]
      have f1 := hfresh (b, k)
      have f2 := hfresh (b + blockSize m k, k)
      refine List.nodup_cons.mpr ⟨?_, List.nodup_cons.mpr ⟨?_, h.nodup k⟩⟩
      · simp only [List.mem_cons, not_or]
        exact ⟨by omega, fun hm => (f1 (Or.inl hm) rfl).1 rfl⟩
      · exact fun hm => (f2 (Or.inl hm) rfl).2 rfl
    · rw [update_of_ne hk]
      by_cases hk' : k = j + 1
      · subst hk'; simpa using hnd.2
      · simpa [hk'] using h.nodup k
  · intro c hc
    by_cases hk : c.2 = j
    · rw [hk, update_self]
      have f := hfresh c (Or.inr hc) hk
      simp only [List.mem_cons, not_or]
      exact ⟨f.1, f.2, hk ▸ h.freeLive c hc⟩
    · rw [update_of_ne hk]
      by_cases hk' : c.2 = j + 1
      · rw [hk', update_self]
        intro hm
        exact h.freeLive c hc (by rw [hk', hf]; exact List.mem_cons_of_mem _ hm)
      · rw [update_of_ne hk']; exact h.freeLive c hc
  · rintro c (hc | hc)
    · by_cases hk : c.2 = j
      · rw [hk, update_self] at hc
        simp only [List.mem_cons] at hc
        rcases hc with hc | hc | hc
        · exact Or.inr (Or.inl (Prod.ext hc hk))
        · exact Or.inr (Or.inr (Prod.ext hc hk))
        · exact Or.inl ⟨Or.inl (hk ▸ hc), fun e => by rw [e] at hk; simp at hk⟩
      · rw [update_of_ne hk] at hc
        by_cases hk' : c.2 = j + 1
        · rw [hk', update_self] at hc
          refine Or.inl ⟨Or.inl (by rw [hk', hf]; exact List.mem_cons_of_mem _ hc), fun e => ?_⟩
          rw [e] at hc; exact hnd.1 hc
        · rw [update_of_ne hk'] at hc
          exact Or.inl ⟨Or.inl hc, fun e => by rw [e] at hk'; exact hk' rfl⟩
    · refine Or.inl ⟨Or.inr hc, fun e => ?_⟩
      rw [e] at hc; exact h.freeLive _ hc (by simp [hf])
  · rintro c (hc | hc) hne
    · by_cases hk : c.2 = j
      · exact Or.inl (by rw [hk, update_self]; simp [hk ▸ hc])
      · by_cases hk' : c.2 = j + 1
        · rw [hk', hf, List.mem_cons] at hc
          rcases hc with hc | hc
          · exact absurd (Prod.ext hc hk') hne
          · exact Or.inl (by rw [update_of_ne hk, hk', update_self]; exact hc)
        · exact Or.inl (by rwa [update_of_ne hk, update_of_ne hk'])
    · exact Or.inr hc
  · rintro c (rfl | rfl) <;> exact Or.inl (by simp)
  · rintro c (rfl | rfl)
    · exact ⟨by omega, hdj, htop⟩
    · refine ⟨by omega, Dvd.dvd.add hdj (dvd_refl _), ?_⟩
      simp only
      rw [topOf_eq_of_covers m L hjL hdvd (by omega) (by omega)]; exact htop
  · rintro c₁ c₂ (rfl | rfl) (rfl | rfl) x hc₁ hc₂
    · rfl
    · unfold Covers at hc₁ hc₂; simp only at hc₁ hc₂; omega
    · unfold Covers at hc₁ hc₂; simp only at hc₁ hc₂; omega
    · rfl
  · intro x
    constructor
    · rintro ⟨c, rfl, -, hc⟩
      unfold Covers at hc; simp only at hc
      by_cases hx : x < b + blockSize m j
      · exact ⟨_, Or.inl rfl, by unfold Covers; simp only; omega⟩
      · exact ⟨_, Or.inr rfl, by unfold Covers; simp only; omega⟩
    · rintro ⟨c, rfl | rfl, hc⟩ <;>
        exact ⟨_, rfl, hB, by unfold Covers at hc ⊢; simp only at hc ⊢; omega⟩

/-- One iteration of the merge loop: the freed block and its free buddy become
their parent, which is now the block in hand. -/
theorem Inv.merge {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)} {l p : ℕ}
    (hnl : (p, l) ∉ live) (h : Inv m L free tops (insert (p, l) live)) (hl : l + 1 < L)
    (hq : buddy m p l ∈ free l) :
    (min p (buddy m p l), l + 1) ∉ live ∧
    Inv m L (update free l ((free l).erase (buddy m p l))) tops
      (insert (min p (buddy m p l), l + 1) live) := by
  have hP : Blk free (insert (p, l) live) (p, l) := Or.inr (Finset.mem_insert_self _ _)
  have hQ : Blk free (insert (p, l) live) (buddy m p l, l) := Or.inl hq
  obtain ⟨-, hdp, htp⟩ := h.wf _ hP
  obtain ⟨-, -, htq⟩ := h.wf _ hQ
  simp only at hdp htp htq
  obtain ⟨-, hdP, -, hcov, hne, -⟩ := buddy_spec m hdp
  set q := buddy m p l with hqdef
  have hpf : p ∉ free l := h.freeLive _ (Finset.mem_insert_self _ _)
  have hs := blockSize_pos m l
  -- any old block at level `l + 1` or elsewhere that equals the parent would overlap `p`
  have hfresh : ∀ c, Blk free (insert (p, l) live) c → c ≠ (min p q, l + 1) := by
    rintro c hc rfl
    have := h.disj _ _ hc hP p ((hcov p).mpr (Or.inl ⟨le_rfl, by omega⟩))
      (by unfold Covers; simp only; omega)
    simp at this
  have hPl : (min p q, l + 1) ∉ live := fun hm =>
    hfresh _ (Or.inr (Finset.mem_insert_of_mem hm)) rfl
  have hll : l ≠ l + 1 := by omega
  refine ⟨hPl, h.replace (fun c => c = (p, l) ∨ c = (q, l)) (fun c => c = (min p q, l + 1))
    ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_⟩
  · intro k
    by_cases hk : k = l
    · subst hk; rw [update_self]; exact (h.nodup k).erase _
    · simpa [hk] using h.nodup k
  · intro c hc
    rw [Finset.mem_insert] at hc
    rcases hc with rfl | hc
    · rw [update_of_ne (by simp)]
      exact fun hm => hfresh _ (Or.inl hm) rfl
    · have := h.freeLive c (Finset.mem_insert_of_mem hc)
      by_cases hk : c.2 = l
      · rw [hk, update_self]; exact fun hm => this (hk ▸ List.mem_of_mem_erase hm)
      · rwa [update_of_ne hk]
  · rintro c (hc | hc)
    · by_cases hk : c.2 = l
      · rw [hk, update_self] at hc
        have hmem := List.mem_of_mem_erase hc
        refine Or.inl ⟨Or.inl (hk ▸ hmem), ?_⟩
        rintro (rfl | rfl)
        · exact hpf hmem
        · exact (List.Nodup.mem_erase_iff (h.nodup l)).mp hc |>.1 rfl
      · rw [update_of_ne hk] at hc
        refine Or.inl ⟨Or.inl hc, ?_⟩
        rintro (rfl | rfl) <;> exact hk rfl
    · rw [Finset.mem_insert] at hc
      rcases hc with rfl | hc
      · exact Or.inr rfl
      · refine Or.inl ⟨Or.inr (Finset.mem_insert_of_mem hc), ?_⟩
        rintro (rfl | rfl)
        · exact hnl hc
        · exact h.freeLive _ (Finset.mem_insert_of_mem hc) hq
  · rintro c (hc | hc) hne'
    · by_cases hk : c.2 = l
      · refine Or.inl ?_
        rw [hk, update_self, List.Nodup.mem_erase_iff (h.nodup l)]
        exact ⟨fun e => hne' (Or.inr (Prod.ext e hk)), hk ▸ hc⟩
      · exact Or.inl (by rwa [update_of_ne hk])
    · rw [Finset.mem_insert] at hc
      rcases hc with rfl | hc
      · exact absurd (Or.inl rfl) hne'
      · exact Or.inr (Finset.mem_insert_of_mem hc)
  · rintro c rfl; exact Or.inr (Finset.mem_insert_self _ _)
  · rintro c rfl
    refine ⟨hl, hdP, ?_⟩
    simp only
    rcases min_choice p q with e | e <;> rw [e] <;> assumption
  · rintro c₁ c₂ rfl rfl _ _ _; rfl
  · intro x
    constructor
    · rintro ⟨c, rfl | rfl, -, hc⟩
      · exact ⟨_, rfl, (hcov x).mpr (Or.inl hc)⟩
      · exact ⟨_, rfl, (hcov x).mpr (Or.inr hc)⟩
    · rintro ⟨c, rfl, hc⟩
      rcases (hcov x).mp hc with hc | hc
      · exact ⟨_, Or.inl rfl, hP, hc⟩
      · exact ⟨_, Or.inr rfl, hQ, hc⟩

/-- One iteration of `set_memory`: a fresh top-level block joins the partition. -/
theorem Inv.addTop {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) (hL : 0 < L) {t : ℕ} (ht : maxBytes m L ∣ t) (hnt : t ∉ tops) :
    Inv m L (update free (L - 1) (free (L - 1) ++ [t])) (insert t tops) live := by
  have htt := topOf_self (m := m) (L := L) ht
  have hold : ∀ c, Blk free live c → c ≠ (t, L - 1) := by
    rintro c hc rfl
    have := (h.wf _ hc).2.2
    simp only [htt] at this
    exact hnt this
  have hblk : ∀ c, Blk (update free (L - 1) (free (L - 1) ++ [t])) live c →
      Blk free live c ∨ c = (t, L - 1) := by
    rintro c (hc | hc)
    · by_cases hk : c.2 = L - 1
      · rw [hk, update_self, List.mem_append, List.mem_singleton] at hc
        rcases hc with hc | hc
        · exact Or.inl (Or.inl (hk ▸ hc))
        · exact Or.inr (Prod.ext hc hk)
      · rw [update_of_ne hk] at hc; exact Or.inl (Or.inl hc)
    · exact Or.inl (Or.inr hc)
  have hkeep : ∀ c, Blk free live c → Blk (update free (L - 1) (free (L - 1) ++ [t])) live c := by
    rintro c (hc | hc)
    · by_cases hk : c.2 = L - 1
      · exact Or.inl (by rw [hk, update_self]; exact List.mem_append_left _ (hk ▸ hc))
      · exact Or.inl (by rwa [update_of_ne hk])
    · exact Or.inr hc
  have hcovT : ∀ c x, Blk free live c → Covers m c x → topOf m L x ≠ t := by
    intro c x hc hx e
    obtain ⟨h1, h2, h3⟩ := h.wf c hc
    rw [← topOf_eq_of_covers m L h1 h2 hx.1 hx.2, e] at h3
    exact hnt h3
  have hcovN : ∀ x, Covers m (t, L - 1) x → topOf m L x = t := fun x hx =>
    topOf_eq_of_mem m L ht hx.1 hx.2
  constructor
  · intro k
    by_cases hk : k = L - 1
    · subst hk
      rw [update_self]
      refine List.Nodup.append (h.nodup _) (List.nodup_singleton t) ?_
      intro a ha hb
      rw [List.mem_singleton] at hb
      subst hb
      exact hold (a, L - 1) (Or.inl ha) rfl
    · simpa [hk] using h.nodup k
  · intro c hc
    rcases hblk c hc with hc | rfl
    · obtain ⟨h1, h2, h3⟩ := h.wf c hc
      exact ⟨h1, h2, Set.mem_insert_of_mem _ h3⟩
    · exact ⟨by omega, ht, by simp only [htt]; exact Set.mem_insert _ _⟩
  · intro c hc
    by_cases hk : c.2 = L - 1
    · rw [hk, update_self, List.mem_append, List.mem_singleton]
      rintro (hm | hm)
      · exact h.freeLive c hc (hk ▸ hm)
      · exact hold c (Or.inr hc) (Prod.ext hm hk)
    · rw [update_of_ne hk]; exact h.freeLive c hc
  · intro c₁ c₂ h₁ h₂ x x₁ x₂
    rcases hblk c₁ h₁ with o₁ | rfl <;> rcases hblk c₂ h₂ with o₂ | rfl
    · exact h.disj c₁ c₂ o₁ o₂ x x₁ x₂
    · exact absurd (hcovN x x₂) (hcovT c₁ x o₁ x₁)
    · exact absurd (hcovN x x₁) (hcovT c₂ x o₂ x₂)
    · rfl
  · intro x hx
    rcases hx with hx | hx
    · exact ⟨(t, L - 1), Or.inl (by simp), by
        unfold Covers; simp only
        have := topOf_le m L x
        have := lt_topOf_add m L x
        rw [hx] at *
        exact ⟨by assumption, by assumption⟩⟩
    · obtain ⟨c, hc, hcx⟩ := h.cover x hx
      exact ⟨c, hkeep c hc, hcx⟩

/-! ## `set_memory` -/

/-- What the refill callback must return: an aligned run of at least one whole
top-level block, none of which the buddy allocator manages yet. In `lib.rs` this
is a fresh range-list allocation of `MAX_ALLOCATABLE_BYTES * blocks` bytes. -/
def HeapOK (m L : ℕ) (tops : Set ℕ) (heap : Option (ℕ × ℕ)) : Prop :=
  ∀ p sz, heap = some (p, sz) →
    maxBytes m L ∣ p ∧ maxBytes m L ≤ sz ∧ ∀ i < sz / maxBytes m L, p + i * maxBytes m L ∉ tops

theorem pushTops_spec (hL : 0 < L) (n : ℕ) :
    ∀ (free : ℕ → List ℕ) (tops : Set ℕ) (live : Finset (ℕ × ℕ)) (ptr : ℕ),
      Inv m L free tops live → maxBytes m L ∣ ptr →
      (∀ i < n, ptr + i * maxBytes m L ∉ tops) →
      ∃ tops' added, tops ⊆ tops' ∧ Inv m L (pushTops m L free ptr n) tops' live ∧
        (∀ l, l ≠ L - 1 → pushTops m L free ptr n l = free l) ∧
        pushTops m L free ptr n (L - 1) = free (L - 1) ++ added ∧ added.length = n ∧
        ∀ t ∈ tops', t ∈ tops ∨ ∃ i < n, t = ptr + i * maxBytes m L := by
  induction n with
  | zero =>
    intro free tops live ptr h _ _
    exact ⟨tops, [], subset_rfl, h, fun _ _ => rfl, by simp [pushTops], rfl, fun t ht => Or.inl ht⟩
  | succ n ih =>
    intro free tops live ptr h hd hfresh
    have h0 : ptr ∉ tops := by simpa using hfresh 0 (by omega)
    have h1 := h.addTop hL hd h0
    have hM := maxBytes_pos m L
    obtain ⟨tops', added, hsub, hinv, hsame, htop, hlen, hnew⟩ :=
      ih _ _ live (ptr + maxBytes m L) h1 (Dvd.dvd.add hd (dvd_refl _)) (by
        intro i hi
        have := hfresh (i + 1) (by omega)
        rw [show ptr + (i + 1) * maxBytes m L = ptr + maxBytes m L + i * maxBytes m L by ring]
          at this
        rintro (he | hm)
        · have : 0 < (i + 1) * maxBytes m L := by positivity
          nlinarith
        · exact this hm)
    refine ⟨tops', ptr :: added, (Set.subset_insert _ _).trans hsub, hinv, ?_, ?_,
      by simp [hlen], ?_⟩
    · intro l hl
      show pushTops m L _ _ n l = free l
      rw [hsame l hl, update_of_ne hl]
    · show pushTops m L _ _ n (L - 1) = _
      rw [htop, update_self]; simp
    · intro t ht
      rcases hnew t ht with (rfl | ht) | ⟨i, hi, rfl⟩
      · exact Or.inr ⟨0, by omega, by simp⟩
      · exact Or.inl ht
      · exact Or.inr ⟨i + 1, by omega, by ring⟩

/-! ## `alloc` -/

theorem findFree_spec (free : ℕ → List ℕ) (lvl : ℕ) :
    lvl ≤ findFree L free lvl ∧ (lvl ≤ L → findFree L free lvl ≤ L) ∧
    (∀ j, lvl ≤ j → j < findFree L free lvl → free j = []) ∧
    (findFree L free lvl < L → free (findFree L free lvl) ≠ []) := by
  induction hn : L - lvl using Nat.strong_induction_on generalizing lvl with
  | _ n ih =>
    rw [findFree]
    split
    · rename_i hc
      obtain ⟨a, b, c, d⟩ := ih (L - (lvl + 1)) (by omega) (lvl + 1) rfl
      refine ⟨by omega, fun _ => b (by omega), ?_, d⟩
      intro j hj hj'
      rcases Nat.eq_or_lt_of_le hj with rfl | hlt
      · exact hc.2
      · exact c j hlt hj'
    · rename_i hc
      refine ⟨le_rfl, id, fun j hj hj' => by omega, fun hl he => hc ⟨hl, he⟩⟩

/-- The split loop: it cannot panic, keeps the partition, and leaves exactly one
block `b + 2 ^ j` on each level it passes through. -/
theorem splitLoop_spec {tops : Set ℕ} {live : Finset (ℕ × ℕ)} (level b : ℕ) (d : ℕ) :
    ∀ (free : ℕ → List ℕ) (rest : List ℕ), Inv m L free tops live →
      free (level + d) = b :: rest → (∀ j, level ≤ j → j < level + d → free j = []) →
      ∃ f, splitLoop m free level d = some f ∧ Inv m L f tops live ∧
        (∃ r, f level = b :: r ∧ (d = 0 → r = rest) ∧ (0 < d → r = [b + blockSize m level])) ∧
        (∀ j, level < j → j < level + d → f j = [b + blockSize m j]) ∧
        (0 < d → f (level + d) = rest) ∧
        (∀ j, j < level ∨ level + d < j → f j = free j) := by
  induction d with
  | zero =>
    intro free rest h hf _
    exact ⟨free, rfl, h, ⟨rest, hf, fun _ => rfl, fun h => absurd h (lt_irrefl _)⟩,
      fun j h1 h2 => by omega, fun h => absurd h (lt_irrefl _), fun _ _ => rfl⟩
  | succ d ih =>
    intro free rest h hf hempty
    have hf' : free (level + d + 1) = b :: rest := hf
    have he : free (level + d) = [] := hempty _ (by omega) (by omega)
    have hne : level + d ≠ level + d + 1 := by omega
    obtain ⟨f, hfeq, hinv, ⟨r, hr, hr0, hr1⟩, hmid, htop, hout⟩ :=
      ih _ [b + blockSize m (level + d)] (h.split hf') (by rw [update_self, he])
        (by
          intro j h1 h2
          rw [update_of_ne (by omega), update_of_ne (by omega)]
          exact hempty j h1 (by omega))
    refine ⟨f, ?_, hinv, ⟨r, hr, by omega, ?_⟩, ?_, ?_, ?_⟩
    · rw [he] at hfeq
      simp only [splitLoop, splitStep, hf', he, Option.bind_some]
      exact hfeq
    · intro _
      rcases Nat.eq_zero_or_pos d with rfl | hd
      · simpa using hr0 rfl
      · exact hr1 hd
    · intro j h1 h2
      rcases Nat.lt_or_ge j (level + d) with hlt | hge
      · exact hmid j h1 hlt
      · have : j = level + d := by omega
        subst this
        exact htop (by omega)
    · intro _
      show f (level + d + 1) = rest
      rw [hout _ (Or.inr (by omega)), update_of_ne (by omega), update_self]
    · intro j hj
      rw [hout j (by omega), update_of_ne (by omega), update_of_ne (by omega)]

theorem NoPair.mono {free free' : ℕ → List ℕ} (hnp : NoPair m L free)
    (hsub : ∀ l, l + 1 < L → ∀ p ∈ free' l, p ∈ free l) : NoPair m L free' :=
  fun l p hl hp hb => hnp l p hl (hsub l hl p hp) (hsub l hl _ hb)

/-- `NoPair` survives any update that shrinks a level or leaves it with one block. -/
theorem NoPair.of_shrink {free free' : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (hnp : NoPair m L free) (hinv : Inv m L free' tops live)
    (hsh : ∀ l, l + 1 < L → (∀ p ∈ free' l, p ∈ free l) ∨ ∃ a, free' l = [a]) :
    NoPair m L free' := by
  intro l p hl hp hb
  rcases hsh l hl with hsub | ⟨a, ha⟩
  · exact hnp l p hl (hsub p hp) (hsub _ hb)
  · rw [ha, List.mem_singleton] at hp hb
    subst hp
    exact (buddy_spec m (hinv.wf (p, l) (Or.inl (by simp [ha]))).2.1).2.2.2.2.1 hb

/-- Everything `alloc` does once a non-empty level `level + d` has been found. -/
theorem alloc_tail {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) (hnp : NoPair m L free) {level d b : ℕ} {rest : List ℕ}
    (hf : free (level + d) = b :: rest) (hempty : ∀ j, level ≤ j → j < level + d → free j = []) :
    ∃ f r, splitLoop m free level d = some f ∧ f level = b :: r ∧
      (b, level) ∉ live ∧ Inv m L (update f level r) tops (insert (b, level) live) ∧
      NoPair m L (update f level r) := by
  obtain ⟨f, hfeq, hinv, ⟨r, hr, hr0, hr1⟩, hmid, htop, hout⟩ :=
    splitLoop_spec level b d free rest h hf hempty
  obtain ⟨hnl, hinv'⟩ := hinv.take hr
  refine ⟨f, r, hfeq, hr, hnl, hinv', hnp.of_shrink hinv' ?_⟩
  intro l _
  by_cases hk : l = level
  · subst hk
    rw [update_self]
    rcases Nat.eq_zero_or_pos d with rfl | hd
    · left; intro p hp
      have hf0 : free l = b :: rest := hf
      rw [hr0 rfl] at hp; rw [hf0]; exact List.mem_cons_of_mem _ hp
    · exact Or.inr ⟨_, hr1 hd⟩
  · rw [update_of_ne hk]
    rcases Nat.lt_or_ge l level with h1 | h1
    · left; intro p hp; rwa [hout l (Or.inl h1)] at hp
    · rcases Nat.lt_trichotomy l (level + d) with h2 | h2 | h2
      · exact Or.inr ⟨_, hmid l (by omega) h2⟩
      · left; intro p hp
        rw [h2, htop (by omega)] at hp; rw [h2, hf]; exact List.mem_cons_of_mem _ hp
      · left; intro p hp; rwa [hout l (Or.inr h2)] at hp

theorem levelOf_lt (hL : 0 < L) {req : ℕ} (hreq : req ≤ maxBytes m L) : levelOf m req < L := by
  have : Nat.clog 2 req ≤ L - 1 + m := Nat.clog_le_of_le_pow hreq
  unfold levelOf; omega

/-- The block size of the chosen level is `required_size.next_power_of_two()`. -/
theorem blockSize_levelOf {req : ℕ} (hreq : 2 ^ m ≤ req) :
    blockSize m (levelOf m req) = 2 ^ Nat.clog 2 req := by
  have : m ≤ Nat.clog 2 req :=
    (Nat.pow_le_pow_iff_right (by norm_num)).mp (hreq.trans (Nat.le_pow_clog (by norm_num) req))
  unfold blockSize levelOf
  congr 1; omega

/-- **`alloc` is safe.** Starting from a valid partition it never panics, and on
success it returns a block that was not live, keeps the partition (with the new
block live), keeps buddies coalesced, and accounts for the block. The managed
memory grows only by what the refill callback returned. -/
theorem alloc_spec (hL : 0 < L) {s : State} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L s.free tops live) (hnp : NoPair m L s.free) {req : ℕ}
    {heap : Option (ℕ × ℕ)} (hheap : HeapOK m L tops heap) :
    alloc m L s req heap ≠ .panic ∧
    ∀ p s', alloc m L s req heap = .ok (p, s') →
      req ≤ maxBytes m L ∧ (p, levelOf m req) ∉ live ∧
      s'.allocated = s.allocated + 2 ^ Nat.clog 2 req ∧
      ∃ tops', tops ⊆ tops' ∧ Inv m L s'.free tops' (insert (p, levelOf m req) live) ∧
        NoPair m L s'.free ∧
        ∀ t ∈ tops', t ∈ tops ∨ ∃ hp hsz i, heap = some (hp, hsz) ∧
          i < hsz / maxBytes m L ∧ t = hp + i * maxBytes m L := by
  unfold alloc
  split
  · exact ⟨by simp, by simp⟩
  · rename_i hreq
    have hreq : req ≤ maxBytes m L := by omega
    have hlv := levelOf_lt hL hreq
    obtain ⟨f1, f2, f3, f4⟩ := findFree_spec (L := L) s.free (levelOf m req)
    dsimp only
    by_cases hfl : findFree L s.free (levelOf m req) = L
    · simp only [hfl, ↓reduceIte]
      rcases heap with _ | ⟨hp, hsz⟩
      · exact ⟨by simp, by simp⟩
      · obtain ⟨hd, hsize, hfresh⟩ := hheap hp hsz rfl
        obtain ⟨tops', added, hsub, hinv, hsame, htop, hlen, hnew⟩ :=
          pushTops_spec hL _ s.free tops live hp h hd hfresh
        have hn : 0 < hsz / maxBytes m L := Nat.div_pos hsize (maxBytes_pos m L)
        obtain ⟨b, rest, rfl⟩ : ∃ b rest, added = b :: rest := by
          cases added with
          | nil => simp at hlen; omega
          | cons b rest => exact ⟨b, rest, rfl⟩
        have hlast : s.free (L - 1) = [] := f3 (L - 1) (by omega) (by omega)
        have hnp1 : NoPair m L (pushTops m L s.free hp (hsz / maxBytes m L)) :=
          hnp.mono fun l hl p hp' => by rwa [hsame l (by omega)] at hp'
        obtain ⟨f, r, hsplit, hfr, hnl, hinv', hnp'⟩ :=
          alloc_tail (level := levelOf m req) (d := L - 1 - levelOf m req) hinv hnp1
            (by rw [show levelOf m req + (L - 1 - levelOf m req) = L - 1 by omega, htop, hlast]
                rfl)
            (by intro j h1 h2; rw [hsame j (by omega)]; exact f3 j h1 (by omega))
        simp only [Option.map_some, setMemory, hsplit, hfr]
        refine ⟨by simp, ?_⟩
        intro p s' heq
        simp only [Res.ok.injEq, Prod.mk.injEq] at heq
        obtain ⟨rfl, rfl⟩ := heq
        refine ⟨hreq, hnl, rfl, tops', hsub, hinv', hnp', fun t ht => ?_⟩
        rcases hnew t ht with ht | ⟨i, hi, rfl⟩
        · exact Or.inl ht
        · exact Or.inr ⟨hp, hsz, i, rfl, hi, rfl⟩
    · simp only [hfl, ↓reduceIte]
      have hlt : findFree L s.free (levelOf m req) < L :=
        lt_of_le_of_ne (f2 (by omega)) hfl
      obtain ⟨b, rest, hb⟩ : ∃ b rest, s.free (findFree L s.free (levelOf m req)) = b :: rest := by
        cases hc : s.free (findFree L s.free (levelOf m req)) with
        | nil => exact absurd hc (f4 hlt)
        | cons b rest => exact ⟨b, rest, rfl⟩
      obtain ⟨f, r, hsplit, hfr, hnl, hinv', hnp'⟩ :=
        alloc_tail (level := levelOf m req)
          (d := findFree L s.free (levelOf m req) - levelOf m req) h hnp
          (by rw [show levelOf m req + (findFree L s.free (levelOf m req) - levelOf m req) =
                findFree L s.free (levelOf m req) by omega]
              exact hb)
          (by intro j h1 h2; exact f3 j h1 (by omega))
      simp only [hsplit, hfr]
      refine ⟨by simp, ?_⟩
      intro p s' heq
      simp only [Res.ok.injEq, Prod.mk.injEq] at heq
      obtain ⟨rfl, rfl⟩ := heq
      exact ⟨hreq, hnl, rfl, tops, subset_rfl, hinv', hnp', fun t ht => Or.inl ht⟩

/-! ## `dealloc` -/

theorem deallocLoop_spec {tops : Set ℕ} (n : ℕ) :
    ∀ (free : ℕ → List ℕ) (ptr level : ℕ) (live : Finset (ℕ × ℕ)), L - level = n →
      (ptr, level) ∉ live → Inv m L free tops (insert (ptr, level) live) → NoPair m L free →
      Inv m L (deallocLoop m L free ptr level) tops live ∧
        NoPair m L (deallocLoop m L free ptr level) := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
    intro free ptr level live hn hnl h hnp
    have hP : Blk free (insert (ptr, level) live) (ptr, level) :=
      Or.inr (Finset.mem_insert_self _ _)
    obtain ⟨-, hdp, -⟩ := h.wf _ hP
    simp only at hdp
    have hpf : ptr ∉ free level := h.freeLive _ (Finset.mem_insert_self _ _)
    rw [deallocLoop]
    split
    · rename_i hl
      split
      · rename_i hq
        obtain ⟨hnl', hinv'⟩ := Inv.merge hnl h hl hq
        refine ih (L - (level + 1)) (by omega) _ _ _ live rfl hnl' hinv' (hnp.mono ?_)
        intro l _ p hp
        by_cases hk : l = level
        · rw [hk, update_self] at hp; rw [hk]; exact List.mem_of_mem_erase hp
        · rwa [update_of_ne hk] at hp
      · rename_i hq
        have hinv' := Inv.give hnl h (v := insertSorted ptr (free level))
          (fun q => mem_insertSorted) (nodup_insertSorted hpf (h.nodup level))
        refine ⟨hinv', ?_⟩
        intro l p hl' hp hb
        by_cases hk : l = level
        · rw [hk] at hp hb hl'
          rw [update_self, mem_insertSorted] at hp hb
          rcases hp with rfl | hp
          · rcases hb with hb | hb
            · exact (buddy_spec m hdp).2.2.2.2.1 hb
            · exact hq hb
          · have hdp' := (h.wf (p, level) (Or.inl hp)).2.1
            rcases hb with hb | hb
            · have := (buddy_spec m hdp').2.2.2.2.2
              rw [hb] at this
              exact hq (this ▸ hp)
            · exact hnp level p hl' hp hb
        · rw [update_of_ne hk] at hp hb; exact hnp l p hl' hp hb
    · rename_i hl
      have hinv' := Inv.give hnl h (v := free level ++ [ptr])
        (by intro q; simp [or_comm])
        (List.Nodup.append (h.nodup level) (List.nodup_singleton _)
          (fun a ha hb => hpf (List.mem_singleton.mp hb ▸ ha)))
      exact ⟨hinv', hnp.mono fun l hl' p hp => by rwa [update_of_ne (by omega)] at hp⟩

/-- **`dealloc` is safe.** Releasing a live block with the layout it was allocated
with keeps the partition (the block is no longer live) and keeps buddies coalesced. -/
theorem dealloc_spec {s : State} {tops : Set ℕ} {live : Finset (ℕ × ℕ)} {ptr req : ℕ}
    (hnl : (ptr, levelOf m req) ∉ live)
    (h : Inv m L s.free tops (insert (ptr, levelOf m req) live)) (hnp : NoPair m L s.free) :
    Inv m L (dealloc m L s ptr req).free tops live ∧ NoPair m L (dealloc m L s ptr req).free :=
  deallocLoop_spec _ _ _ _ _ rfl hnl h hnp

/-! ## Consequences -/

/-- Two distinct live allocations never share an address. -/
theorem Inv.live_disjoint {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) {b₁ b₂ : ℕ × ℕ} (h₁ : b₁ ∈ live) (h₂ : b₂ ∈ live)
    (hne : b₁ ≠ b₂) (x : ℕ) : ¬ (Covers m b₁ x ∧ Covers m b₂ x) :=
  fun ⟨c₁, c₂⟩ => hne (h.disj b₁ b₂ (Or.inr h₁) (Or.inr h₂) x c₁ c₂)

/-- A live allocation lies inside the memory given to the allocator, and its
addresses are not on any free list. -/
theorem Inv.live_managed {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) {b : ℕ × ℕ} (hb : b ∈ live) {x : ℕ} (hx : Covers m b x) :
    topOf m L x ∈ tops ∧ ∀ l p, p ∈ free l → ¬ Covers m (p, l) x := by
  obtain ⟨h1, h2, h3⟩ := h.wf b (Or.inr hb)
  refine ⟨by rw [topOf_eq_of_covers m L h1 h2 hx.1 hx.2]; exact h3, fun l p hp hc => ?_⟩
  have := h.disj (p, l) b (Or.inl hp) (Or.inr hb) x hc hx
  subst this
  exact h.freeLive _ hb hp

/-- The returned block is aligned to its own size. -/
theorem Inv.live_aligned {free : ℕ → List ℕ} {tops : Set ℕ} {live : Finset (ℕ × ℕ)}
    (h : Inv m L free tops live) {b : ℕ × ℕ} (hb : b ∈ live) : blockSize m b.2 ∣ b.1 :=
  (h.wf b (Or.inr hb)).2.1

/-- The block is large enough for the layout. -/
theorem size_le_blockSize (size align : ℕ) :
    size ≤ blockSize m (levelOf m (requiredSize m size align)) := by
  rw [blockSize_levelOf (show 2 ^ m ≤ requiredSize m size align from le_max_right _ _)]
  exact (le_max_left _ _).trans ((le_max_left _ _).trans (Nat.le_pow_clog (by norm_num) _))

/-- The block size is a multiple of the layout's (power-of-two) alignment, so an
address aligned to the block size is aligned for the layout. -/
theorem align_dvd_blockSize (size a : ℕ) :
    2 ^ a ∣ blockSize m (levelOf m (requiredSize m size (2 ^ a))) := by
  rw [blockSize_levelOf (show 2 ^ m ≤ requiredSize m size (2 ^ a) from le_max_right _ _)]
  refine pow_dvd_pow 2 ((Nat.pow_le_pow_iff_right (a := 2) (by norm_num)).mp ?_)
  exact (le_max_right _ _).trans ((le_max_left _ _).trans (Nat.le_pow_clog (by norm_num) _))

/-- **Full coalescing.** When nothing is live, every block is back on the top
level: no memory stays fragmented. -/
theorem all_free_coalesced {free : ℕ → List ℕ} {tops : Set ℕ}
    (h : Inv m L free tops ∅) (hnp : NoPair m L free) : ∀ l, l + 1 < L → free l = [] := by
  intro l
  induction l using Nat.strong_induction_on with
  | _ l ih =>
    intro hl
    by_contra hne
    obtain ⟨p, hp⟩ := List.exists_mem_of_ne_nil _ hne
    have hB : Blk free ∅ (p, l) := Or.inl hp
    obtain ⟨-, hdp, htp⟩ := h.wf _ hB
    simp only at hdp htp
    obtain ⟨hdq, hdP, -, hcov, -, -⟩ := buddy_spec m hdp
    have hs := blockSize_pos m l
    have hpP := (hcov p).mpr (Or.inl ⟨le_rfl, by omega⟩)
    have hqP := (hcov (buddy m p l)).mpr (Or.inr ⟨le_rfl, by omega⟩)
    have htq : topOf m L (buddy m p l) ∈ tops := by
      rw [topOf_eq_of_covers m L hl hdP hqP.1 hqP.2,
        ← topOf_eq_of_covers m L hl hdP hpP.1 hpP.2]
      exact htp
    obtain ⟨c, hc, hcq⟩ := h.cover _ htq
    have hcf : c.1 ∈ free c.2 := by
      rcases hc with hc | hc
      · exact hc
      · simp at hc
    obtain ⟨hcL, hdc, -⟩ := h.wf c hc
    rcases Nat.lt_trichotomy c.2 l with hlt | heq | hgt
    · rw [ih c.2 hlt (by omega)] at hcf; simp at hcf
    · rw [heq] at hdc
      unfold Covers at hcq; rw [heq] at hcq
      have : c.1 = buddy m p l := aligned_eq hdc hdq hcq.1 hcq.2 le_rfl (by omega)
      rw [heq, this] at hcf
      exact hnp l p hl hp hcf
    · have hnest := aligned_nest (blockSize_dvd m (show l + 1 ≤ c.2 by omega)) hdP hdc
        hqP.1 hqP.2 hcq.1 hcq.2
      have := h.disj c (p, l) hc hB p ⟨by omega, by omega⟩ ⟨le_rfl, by simp only; omega⟩
      rw [this] at hgt
      simp at hgt

/-! ## The `allocated` counter -/

/-- `allocated` is the total size of the live blocks. -/
def Ledger (m : ℕ) (s : State) (live : Finset (ℕ × ℕ)) : Prop :=
  s.allocated = ∑ b ∈ live, blockSize m b.2

theorem Ledger.alloc {s s' : State} {live : Finset (ℕ × ℕ)} {p req : ℕ} (hreq : 2 ^ m ≤ req)
    (hled : Ledger m s live) (hnl : (p, levelOf m req) ∉ live)
    (hs : s'.allocated = s.allocated + 2 ^ Nat.clog 2 req) :
    Ledger m s' (insert (p, levelOf m req) live) := by
  unfold Ledger at *
  rw [Finset.sum_insert hnl, hs, hled, blockSize_levelOf hreq]; ring

/-- `dealloc`'s `saturating_sub` never saturates, and the counter stays exact. -/
theorem Ledger.dealloc {s : State} {live : Finset (ℕ × ℕ)} {ptr req : ℕ} (hreq : 2 ^ m ≤ req)
    (hnl : (ptr, levelOf m req) ∉ live) (hled : Ledger m s (insert (ptr, levelOf m req) live)) :
    2 ^ Nat.clog 2 req ≤ s.allocated ∧ Ledger m (dealloc m L s ptr req) live := by
  unfold Ledger at *
  rw [Finset.sum_insert hnl, blockSize_levelOf hreq] at hled
  exact ⟨by omega, by show s.allocated - 2 ^ Nat.clog 2 req = _; omega⟩

end Model

end AllocatorProofs.Buddy
