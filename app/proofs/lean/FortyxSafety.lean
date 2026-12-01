/-
  FORTYX NETWORK — minimal machine-checked safety lemmas (Lean 4 core, no Mathlib).
  2026-11-17. SCOPE (read this): these are ABSTRACT MODELS written by hand.
  They are NOT extracted from, and NOT mechanically linked to, the Python
  implementation (fortress/core.py, fortress/bft.py) or the Rust FORTE VM.
  They do not prove the FORTE VM, the BFT protocol's liveness, networking,
  cryptography, or the absence of implementation bugs. They are NOT an audit.
-/

namespace Fortyx

/-! ## 1. BFT quorum intersection (arithmetic core)
  core.min_quorum(n) = (2*n)//3 + 1. For two quorums A, B drawn from n
  validators, inclusion–exclusion gives |A∩B| = |A| + |B| - |A∪B| with
  |A∪B| ≤ n. With n = 3f+1 the intersection has ≥ f+1 members, hence at
  least one honest validator when at most f are Byzantine. -/

def minQuorum (n : Nat) : Nat := (2 * n) / 3 + 1

theorem quorum_intersection_bft (f a b u i : Nat)
    (hA : a ≥ minQuorum (3 * f + 1)) (hB : b ≥ minQuorum (3 * f + 1))
    (hU : u ≤ 3 * f + 1) (hIE : a + b = u + i) :
    i ≥ f + 1 := by
  unfold minQuorum at hA hB
  omega

/-- For the 4-validator devnet: quorum is 3 and two quorums share ≥ 2 nodes. -/
theorem quorum_four : minQuorum 4 = 3 := by decide

theorem quorum_intersection_four (a b u i : Nat)
    (hA : a ≥ 3) (hB : b ≥ 3) (hU : u ≤ 4) (hIE : a + b = u + i) : i ≥ 2 := by
  omega

/-! ## 2. Native transfer: supply conservation and atomic rejection
  Model of a validated transfer with fee into fee_pool (fortress/core.py). -/

structure St where
  bal  : Nat → Nat
  nonce : Nat → Nat
  pool : Nat

def upd (g : Nat → Nat) (k v : Nat) : Nat → Nat := fun x => if x = k then v else g x

/-- Accepted only if the nonce matches and funds cover amount + fee. -/
def accepts (s : St) (snd _rcv amt fee n : Nat) : Prop :=
  n = s.nonce snd ∧ s.bal snd ≥ amt + fee

def step (s : St) (snd rcv amt fee : Nat) : St :=
  if snd = rcv then
    { bal := upd s.bal snd (s.bal snd - fee),
      nonce := upd s.nonce snd (s.nonce snd + 1), pool := s.pool + fee }
  else
    { bal := upd (upd s.bal snd (s.bal snd - amt - fee)) rcv (s.bal rcv + amt),
      nonce := upd s.nonce snd (s.nonce snd + 1), pool := s.pool + fee }

theorem transfer_conserves (s : St) (snd rcv amt fee n : Nat)
    (h : accepts s snd rcv amt fee n) (hne : snd ≠ rcv) :
    let t := step s snd rcv amt fee
    t.bal snd + t.bal rcv + t.pool = s.bal snd + s.bal rcv + s.pool := by
  obtain ⟨_, hf⟩ := h
  have : rcv ≠ snd := fun e => hne e.symm
  simp [step, hne, upd]
  omega

theorem self_transfer_conserves (s : St) (a amt fee n : Nat)
    (h : accepts s a a amt fee n) :
    let t := step s a a amt fee
    t.bal a + t.pool = s.bal a + s.pool := by
  obtain ⟨_, hf⟩ := h
  simp [step, upd]
  omega

/-- Other accounts are untouched. -/
theorem transfer_frame (s : St) (snd rcv amt fee x : Nat)
    (hx1 : x ≠ snd) (hx2 : x ≠ rcv) :
    (step s snd rcv amt fee).bal x = s.bal x := by
  by_cases h : snd = rcv <;> simp [step, h, upd, hx1, hx2]

/-! ## 3. No replay: the same (sender, nonce) cannot be accepted twice. -/
theorem step_nonce (s : St) (snd rcv amt fee : Nat) :
    (step s snd rcv amt fee).nonce snd = s.nonce snd + 1 := by
  by_cases hsr : snd = rcv <;> simp [step, hsr, upd]

theorem no_replay (s : St) (snd rcv amt fee n : Nat)
    (h : accepts s snd rcv amt fee n) :
    ¬ accepts (step s snd rcv amt fee) snd rcv amt fee n := by
  intro h2
  have hn := h.1
  have hn2 := h2.1
  rw [step_nonce] at hn2
  omega

/-! ## 4. EIP-1559 subledger fee rule used by FORTYX (price = min(cap, 1+tip)). -/
def price (cap tip : Nat) : Nat := min cap (1 + tip)

theorem fee_bounded_by_cap (cap tip : Nat) : 21000 * price cap tip ≤ 21000 * cap := by
  unfold price; exact Nat.mul_le_mul_left _ (Nat.min_le_left _ _)

end Fortyx
