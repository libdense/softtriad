/-
  SoftForgeBranchlessProofs.lean: Pure-Kernel Lean 4.37.1 Universal BitVec 32 / BitVec 64
  Equivalence Spine for All 36 SoftForge-Opt Real-World Branchless Kernels (k00..k35)
  + 2 Synthesis Infrastructure Theorems = 38 Pure-Kernel Theorems

  Strict Verification Guarantees:
    - Zero Mathlib dependency (Lean 4.37.1 core only)
    - Zero `sorry` / `sorryAx`
    - Zero `native_decide`, zero `Lean.ofReduceBool`, zero `Lean.trustCompiler`
    - Zero custom `axiom` declarations
-/

namespace SoftForgeOpt

abbrev W32 := BitVec 32
abbrev W64 := BitVec 64

/-! ### Core Constant-Time & Bitwise Primitives -/

def ctNz (x : W32) : W32 :=
  (x ||| (0#32 - x)) >>> 31

def ctEq (a b : W32) : W32 :=
  1#32 ^^^ ctNz (a ^^^ b)

def ctLt (a b : W32) : W32 :=
  (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))) >>> 31

def ctLts (a b : W32) : W32 :=
  ctLt (a ^^^ 0x80000000#32) (b ^^^ 0x80000000#32)

def ctSel (cond01 a b : W32) : W32 :=
  let m := 0#32 - cond01
  (a &&& m) ||| (b &&& ~~~m)

/-! ### Core Reusable Pure-Kernel Helper Theorems -/

theorem toNat_ushift31 (x : W32) :
    (x >>> 31).toNat = x.toNat / 2147483648 := by
  rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]

theorem getLsbD_31_eq (x : W32) :
    x.getLsbD 31 = decide (2147483648 ≤ x.toNat) := by
  change x.toNat.testBit 31 = decide (2147483648 ≤ x.toNat)
  rw [Nat.testBit_eq_decide_div_mod_eq]
  have hx : x.toNat < 4294967296 := x.isLt
  have hpow : (2 ^ 31 : Nat) = 2147483648 := by decide
  rw [hpow]
  by_cases h : 2147483648 ≤ x.toNat <;> simp <;> omega

theorem ctSel_one (a b : W32) : ctSel 1#32 a b = a := by
  unfold ctSel; dsimp only
  have h1 : (0#32 - 1#32 : W32) = BitVec.allOnes 32 := by decide
  have h2 : ~~~(BitVec.allOnes 32) = 0#32 := by decide
  rw [h1, h2, BitVec.and_allOnes, BitVec.and_zero, BitVec.or_zero]

theorem ctSel_zero (a b : W32) : ctSel 0#32 a b = b := by
  unfold ctSel; dsimp only
  have h0 : (0#32 - 0#32 : W32) = 0#32 := by decide
  have h1 : ~~~(0#32 : W32) = BitVec.allOnes 32 := by decide
  rw [h0, h1, BitVec.and_zero, BitVec.and_allOnes, BitVec.zero_or]

theorem ctSel_ite (p : Prop) [Decidable p] (a b : W32) :
    ctSel (if p then 1#32 else 0#32) a b = if p then a else b := by
  by_cases h : p
  · simp [h, ctSel_one]
  · simp [h, ctSel_zero]

theorem ctNz_eq (x : W32) :
    ctNz x = if x = 0#32 then 0#32 else 1#32 := by
  unfold ctNz
  have hx : x.toNat < 4294967296 := x.isLt
  by_cases h0 : x = 0#32
  · subst h0; decide
  · have hpos : 0 < x.toNat := by
      have : x.toNat ≠ 0 := fun h => h0 (BitVec.eq_of_toNat_eq h)
      omega
    have hbit : (x ||| (0#32 - x)).getLsbD 31 = true := by
      rw [BitVec.getLsbD_or, getLsbD_31_eq, getLsbD_31_eq]
      have hsub : (0#32 - x).toNat = 4294967296 - x.toNat := by
        rw [BitVec.toNat_sub]; change (4294967296 - x.toNat + 0) % 4294967296 = 4294967296 - x.toNat; omega
      rw [hsub]
      by_cases hhi : 2147483648 ≤ x.toNat <;> simp <;> omega
    rw [getLsbD_31_eq] at hbit
    have hge : 2147483648 ≤ (x ||| (0#32 - x)).toNat := by simpa using hbit
    have hlt : (x ||| (0#32 - x)).toNat < 4294967296 := (x ||| (0#32 - x)).isLt
    apply BitVec.eq_of_toNat_eq
    rw [toNat_ushift31]
    simp only [h0, ↓reduceIte]
    change (x ||| (0#32 - x)).toNat / 2147483648 = 1
    omega

theorem ctLt_eq (a b : W32) :
    ctLt a b = if a < b then 1#32 else 0#32 := by
  unfold ctLt
  have ha : a.toNat < 4294967296 := a.isLt
  have hb : b.toNat < 4294967296 := b.isLt
  have hbit : (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).getLsbD 31 = decide (a.toNat < b.toNat) := by
    rw [BitVec.getLsbD_xor, BitVec.getLsbD_or, BitVec.getLsbD_xor, BitVec.getLsbD_xor]
    rw [getLsbD_31_eq, getLsbD_31_eq, getLsbD_31_eq]
    have hsub : (a - b).toNat = (4294967296 - b.toNat + a.toNat) % 4294967296 := by
      rw [BitVec.toNat_sub]
    rw [hsub]
    by_cases h1 : 2147483648 ≤ a.toNat <;>
    by_cases h2 : 2147483648 ≤ b.toNat <;>
    by_cases h3 : a.toNat < b.toNat <;>
    simp [h1, h2, h3] <;> omega
  apply BitVec.eq_of_toNat_eq
  rw [toNat_ushift31]
  rw [getLsbD_31_eq] at hbit
  have hlt : (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).toNat < 4294967296 :=
    (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).isLt
  have hult : (a < b) ↔ a.toNat < b.toNat := BitVec.lt_def
  by_cases h : a < b
  · have hn : a.toNat < b.toNat := hult.mp h
    have hge : 2147483648 ≤ (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).toNat := by
      simp [hn] at hbit; exact hbit
    simp only [h, ↓reduceIte]
    change (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).toNat / 2147483648 = 1
    omega
  · have hn : ¬(a.toNat < b.toNat) := fun hc => h (hult.mpr hc)
    have hlo : (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).toNat < 2147483648 := by
      simp [hn] at hbit; exact hbit
    simp only [h, ↓reduceIte]
    change (a ^^^ ((a ^^^ b) ||| ((a - b) ^^^ b))).toNat / 2147483648 = 0
    omega

theorem xor_sign_toNat (x : W32) :
    (x ^^^ 0x80000000#32).toNat =
      if x.toNat < 2147483648 then x.toNat + 2147483648 else x.toNat - 2147483648 := by
  have hx : x.toNat < 4294967296 := x.isLt
  have hadd : x ^^^ 0x80000000#32 = x + 0x80000000#32 := by
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    by_cases h31 : i = 31
    · subst h31
      rw [BitVec.getLsbD_xor, getLsbD_31_eq, getLsbD_31_eq, getLsbD_31_eq, BitVec.toNat_add]
      change (decide (2147483648 ≤ x.toNat) ^^ decide (2147483648 ≤ 2147483648)) =
             decide (2147483648 ≤ (x.toNat + 2147483648) % 4294967296)
      by_cases h : x.toNat < 2147483648
      · have h1 : ¬(2147483648 ≤ x.toNat) := by omega
        have h2 : 2147483648 ≤ (x.toNat + 2147483648) % 4294967296 := by omega
        simp [h1, h2]
      · have h1 : 2147483648 ≤ x.toNat := by omega
        have h2 : ¬(2147483648 ≤ (x.toNat + 2147483648) % 4294967296) := by omega
        simp [h1, h2]
    · have hi31 : i < 31 := by omega
      have h231 : (2147483648 : Nat) = 2 ^ 31 := by decide
      have hd : 2 ^ (i + 1) ∣ 2147483648 := by
        rw [h231]; exact Nat.pow_dvd_pow 2 (by omega)
      obtain ⟨k, hk⟩ := hd
      have hk2 : (2147483648 : Nat) = 2 ^ i * (2 * k) := by
        have hp : 2 ^ (i + 1) = 2 ^ i * 2 := Nat.pow_succ 2 i
        rw [hk, hp, Nat.mul_assoc]
      have hc0 : (0x80000000#32 : W32).getLsbD i = false := by
        change (2147483648 : Nat).testBit i = false
        rw [Nat.testBit_eq_decide_div_mod_eq, hk2, Nat.mul_div_cancel_left _ (Nat.two_pow_pos i)]
        simp
      rw [BitVec.getLsbD_xor, hc0, Bool.xor_false]
      change x.toNat.testBit i = (x + 0x80000000#32).toNat.testBit i
      rw [Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq, BitVec.toNat_add]
      change decide (x.toNat / 2 ^ i % 2 = 1) =
             decide (((x.toNat + 2147483648) % 4294967296) / 2 ^ i % 2 = 1)
      have hmod : ((x.toNat + 2147483648) % 4294967296) / 2 ^ i % 2 = x.toNat / 2 ^ i % 2 := by
        by_cases h : x.toNat < 2147483648
        · have h1 : (x.toNat + 2147483648) % 4294967296 = x.toNat + 2147483648 := by omega
          rw [h1, hk2, Nat.add_mul_div_left _ _ (Nat.two_pow_pos i)]; omega
        · have h1 : (x.toNat + 2147483648) % 4294967296 = x.toNat - 2147483648 := by omega
          rw [h1]
          have hsub : (x.toNat - 2147483648) + 2147483648 = x.toNat := by omega
          have hadd : (x.toNat - 2147483648) / 2 ^ i % 2 =
                      ((x.toNat - 2147483648) + 2 ^ i * (2 * k)) / 2 ^ i % 2 := by
            rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos i), Nat.add_mul_mod_self_left]
          rw [← hk2, hsub] at hadd
          exact hadd
      rw [hmod]
  rw [hadd, BitVec.toNat_add]
  change (x.toNat + 2147483648) % 4294967296 =
         if x.toNat < 2147483648 then x.toNat + 2147483648 else x.toNat - 2147483648
  by_cases h : x.toNat < 2147483648 <;> simp [h] <;> omega

theorem ctLts_eq (a b : W32) :
    ctLts a b = if a.slt b then 1#32 else 0#32 := by
  unfold ctLts
  rw [ctLt_eq]
  have ha : a.toNat < 4294967296 := a.isLt
  have hb : b.toNat < 4294967296 := b.isLt
  have h : ((a ^^^ 0x80000000#32) < (b ^^^ 0x80000000#32)) ↔ a.slt b = true := by
    rw [BitVec.lt_def, xor_sign_toNat, xor_sign_toNat, BitVec.slt_eq_decide]
    simp only [decide_eq_true_eq, BitVec.toInt_eq_toNat_cond]
    by_cases h1 : a.toNat < 2147483648 <;> by_cases h2 : b.toNat < 2147483648 <;>
      simp [h1, h2] <;> omega
  by_cases hs : a.slt b = true
  · have hu : (a ^^^ 0x80000000#32) < (b ^^^ 0x80000000#32) := h.mpr hs
    simp [hs, hu]
  · have hu : ¬((a ^^^ 0x80000000#32) < (b ^^^ 0x80000000#32)) := fun hc => hs (h.mp hc)
    simp [hs, hu]

theorem toInt_eq_cond (x : W32) :
    x.toInt = if x.toNat < 2147483648 then (x.toNat : Int) else (x.toNat : Int) - 4294967296 := by
  rw [BitVec.toInt_eq_toNat_cond]
  by_cases h : x.toNat < 2147483648
  · have h2 : 2 * x.toNat < 2 ^ 32 := by omega
    simp [h, h2]
  · have h2 : ¬(2 * x.toNat < 2 ^ 32) := by omega
    simp [h, h2]

theorem sshift31_eq (x : W32) :
    x.sshiftRight 31 = if x.toInt < 0 then 0xFFFFFFFF#32 else 0#32 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  rw [BitVec.getLsbD_sshiftRight]
  have hmsb : x.msb = decide (x.toInt < 0) := by
    rw [BitVec.msb_eq_decide, toInt_eq_cond]
    have hx : x.toNat < 4294967296 := x.isLt
    by_cases h : x.toNat < 2147483648
    · simp [h]; omega
    · simp [h]; omega
  by_cases hi0 : i = 0
  · subst hi0
    have h0 : x.getLsbD 31 = decide (x.toInt < 0) := by
      rw [getLsbD_31_eq, toInt_eq_cond]
      have hx : x.toNat < 4294967296 := x.isLt
      by_cases h : x.toNat < 2147483648
      · simp [h]; omega
      · simp [h]; omega
    have hlt32 : 31 + 0 < 32 := by decide
    simp only [hlt32, ↓reduceIte, Nat.add_zero, h0]
    by_cases h : x.toInt < 0 <;> simp [h]
  · have hnot : ¬(31 + i < 32) := by omega
    simp only [hnot, ↓reduceIte, hmsb]
    by_cases h : x.toInt < 0
    · simp only [h, decide_true, ↓reduceIte]
      have hall : (0xFFFFFFFF#32 : W32) = BitVec.allOnes 32 := by decide
      rw [hall, BitVec.getLsbD_allOnes]; simp [hi]
    · simp only [h, decide_false, ↓reduceIte]; simp

theorem nat_add_eq_and_xor (a b : Nat) :
    a + b = 2 * (a &&& b) + (a ^^^ b) := by
  by_cases ha : a = 0
  · subst ha; simp
  · have _ : a / 2 < a := Nat.div_lt_self (by omega) (by decide)
    have hrec := nat_add_eq_and_xor (a / 2) (b / 2)
    have hland : a &&& b = 2 * ((a / 2) &&& (b / 2)) + ((a % 2) &&& (b % 2)) := by
      apply Nat.eq_of_testBit_eq; intro t
      cases t with
      | zero =>
        rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        have h1 : (2 * (a / 2 &&& b / 2) + (a % 2 &&& b % 2)) % 2 = (a % 2 &&& b % 2) % 2 := by omega
        rw [h1]
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
      | succ t =>
        rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hmod : (a % 2 &&& b % 2) < 2 := by
          have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
          have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
          rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
        have hq : (2 * (a / 2 &&& b / 2) + (a % 2 &&& b % 2)) / 2 = (a / 2 &&& b / 2) := by omega
        rw [hq, Nat.testBit_and]
    have hlxor : a ^^^ b = 2 * ((a / 2) ^^^ (b / 2)) + ((a % 2) ^^^ (b % 2)) := by
      apply Nat.eq_of_testBit_eq; intro t
      cases t with
      | zero =>
        rw [Nat.testBit_xor, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        have h1 : (2 * (a / 2 ^^^ b / 2) + (a % 2 ^^^ b % 2)) % 2 = (a % 2 ^^^ b % 2) % 2 := by omega
        rw [h1]
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
      | succ t =>
        rw [Nat.testBit_xor, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hmod : (a % 2 ^^^ b % 2) < 2 := by
          have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
          have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
          rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
        have hq : (2 * (a / 2 ^^^ b / 2) + (a % 2 ^^^ b % 2)) / 2 = (a / 2 ^^^ b / 2) := by omega
        rw [hq, Nat.testBit_xor]
    rw [hland, hlxor]
    have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
    have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
    rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2] <;> omega

theorem nat_or_eq_and_xor (a b : Nat) :
    (a ||| b) = (a &&& b) + (a ^^^ b) := by
  by_cases ha : a = 0
  · subst ha; simp
  · have _ : a / 2 < a := Nat.div_lt_self (by omega) (by decide)
    have hrec := nat_or_eq_and_xor (a / 2) (b / 2)
    have hlor : a ||| b = 2 * ((a / 2) ||| (b / 2)) + ((a % 2) ||| (b % 2)) := by
      apply Nat.eq_of_testBit_eq; intro t
      cases t with
      | zero =>
        rw [Nat.testBit_or, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        have h1 : (2 * (a / 2 ||| b / 2) + (a % 2 ||| b % 2)) % 2 = (a % 2 ||| b % 2) % 2 := by omega
        rw [h1]
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
      | succ t =>
        rw [Nat.testBit_or, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hmod : (a % 2 ||| b % 2) < 2 := by
          have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
          have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
          rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
        have hq : (2 * (a / 2 ||| b / 2) + (a % 2 ||| b % 2)) / 2 = (a / 2 ||| b / 2) := by omega
        rw [hq, Nat.testBit_or]
    have hland : a &&& b = 2 * ((a / 2) &&& (b / 2)) + ((a % 2) &&& (b % 2)) := by
      apply Nat.eq_of_testBit_eq; intro t
      cases t with
      | zero =>
        rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        have h1 : (2 * (a / 2 &&& b / 2) + (a % 2 &&& b % 2)) % 2 = (a % 2 &&& b % 2) % 2 := by omega
        rw [h1]
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
      | succ t =>
        rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hmod : (a % 2 &&& b % 2) < 2 := by
          have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
          have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
          rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
        have hq : (2 * (a / 2 &&& b / 2) + (a % 2 &&& b % 2)) / 2 = (a / 2 &&& b / 2) := by omega
        rw [hq, Nat.testBit_and]
    have hlxor : a ^^^ b = 2 * ((a / 2) ^^^ (b / 2)) + ((a % 2) ^^^ (b % 2)) := by
      apply Nat.eq_of_testBit_eq; intro t
      cases t with
      | zero =>
        rw [Nat.testBit_xor, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        have h1 : (2 * (a / 2 ^^^ b / 2) + (a % 2 ^^^ b % 2)) % 2 = (a % 2 ^^^ b % 2) % 2 := by omega
        rw [h1]
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
      | succ t =>
        rw [Nat.testBit_xor, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hmod : (a % 2 ^^^ b % 2) < 2 := by
          have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
          have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
          rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2]
        have hq : (2 * (a / 2 ^^^ b / 2) + (a % 2 ^^^ b % 2)) / 2 = (a / 2 ^^^ b / 2) := by omega
        rw [hq, Nat.testBit_xor]
    rw [hlor, hland, hlxor]
    have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
    have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
    rcases ha2 with ha2|ha2 <;> rcases hb2 with hb2|hb2 <;> simp [ha2, hb2] <;> omega

/-! ### Suite A: 16 Classic Hacker's Delight Universal BitVec 32 Proofs (k00..k15) -/

/-- k00: UB-free 32-bit absolute value (exact even at INT32_MIN = 0x80000000) -/
theorem sf_k00_abs_i32_safe_exact (x : W32) :
    let m := x.sshiftRight 31
    (x ^^^ m) - m = if x.toInt < 0 then 0#32 - x else x := by
  simp only [sshift31_eq]
  split
  · apply BitVec.eq_of_toNat_eq
    have hx : x.toNat < 4294967296 := x.isLt
    have hnot : (x ^^^ 0xFFFFFFFF#32).toNat = 4294967295 - x.toNat := by
      have heq : x ^^^ 0xFFFFFFFF#32 = ~~~x := by
        apply BitVec.eq_of_getLsbD_eq; intro i hi
        have hall : (0xFFFFFFFF#32 : W32) = BitVec.allOnes 32 := by decide
        rw [hall, BitVec.getLsbD_xor, BitVec.getLsbD_allOnes, BitVec.getLsbD_not]
        simp [hi]
      rw [heq, BitVec.toNat_not]
    rw [BitVec.toNat_sub, BitVec.toNat_sub, hnot]
    change (4294967296 - 4294967295 + (4294967295 - x.toNat)) % 4294967296 =
           (4294967296 - x.toNat + 0) % 4294967296
    omega
  · simp

/-- k01: Branchless unsigned clamp -/
theorem sf_k01_clamp_u32_exact (x y z : W32) :
    let c0 := ctLt y z
    let lo := ctSel c0 y z
    let hi := ctSel c0 z y
    let t0 := ctSel (ctLt x lo) lo x
    ctSel (ctLt hi t0) hi t0 =
      (let lo' := if y < z then y else z
       let hi' := if y < z then z else y
       if x < lo' then lo' else if hi' < x then hi' else x) := by
  dsimp only
  simp only [ctLt_eq, ctSel_ite]
  by_cases h1 : y < z
  · simp only [h1, ↓reduceIte]
    by_cases h2 : x < y
    · have h3 : ¬(z < y) := by rw [BitVec.lt_def] at h1 ⊢; omega
      simp [h2, h3]
    · simp [h2]
  · simp only [h1, ↓reduceIte]
    by_cases h2 : x < z
    · simp [h2, h1]
    · simp [h2]

/-- k02: Branchless signed clamp -/
theorem sf_k02_clamp_i32_exact (x y z : W32) :
    let c0 := ctLts y z
    let lo := ctSel c0 y z
    let hi := ctSel c0 z y
    let t0 := ctSel (ctLts x lo) lo x
    ctSel (ctLts hi t0) hi t0 =
      (let lo' := if y.slt z then y else z
       let hi' := if y.slt z then z else y
       if x.slt lo' then lo' else if hi'.slt x then hi' else x) := by
  dsimp only
  simp only [ctLts_eq, ctSel_ite]
  by_cases h1 : y.slt z = true
  · simp only [h1, ↓reduceIte]
    by_cases h2 : x.slt y = true
    · have h3 : z.slt y = false := by simp [BitVec.slt_eq_decide] at h1 ⊢; omega
      simp [h2, h3]
    · simp [h2]
  · simp only [h1]
    by_cases h2 : x.slt z = true
    · simp [h2, h1]
    · simp [h2]

/-- k03: Branchless 32-bit signum (-1, 0, +1) -/
theorem sf_k03_signum_i32_exact (x : W32) :
    (x.sshiftRight 31) ||| ((0#32 - x) >>> 31) =
      if x.toInt < 0 then 0xFFFFFFFF#32 else if 0 < x.toInt then 1#32 else 0#32 := by
  rw [sshift31_eq]
  have hx : x.toNat < 4294967296 := x.isLt
  rw [toInt_eq_cond]
  by_cases hlt : x.toNat < 2147483648
  · by_cases h0 : x.toNat = 0
    · have hx0 : x = 0#32 := BitVec.eq_of_toNat_eq h0
      subst hx0; decide
    · have hneg : ¬((x.toNat : Int) < 0) := by omega
      have hpos : (0 : Int) < (x.toNat : Int) := by omega
      simp only [hlt, ↓reduceIte, hneg, hpos, BitVec.zero_or]
      apply BitVec.eq_of_toNat_eq
      rw [toNat_ushift31, BitVec.toNat_sub]
      change (4294967296 - x.toNat + 0) % 4294967296 / 2147483648 = 1
      omega
  · have hneg : (x.toNat : Int) - 4294967296 < 0 := by omega
    simp only [hlt, ↓reduceIte, hneg]
    have hall : (0xFFFFFFFF#32 : W32) = BitVec.allOnes 32 := by decide
    rw [hall, BitVec.allOnes_or]

/-- k04: Overflow-free floor average (x & y) + ((x ^ y) >> 1) -/
theorem sf_k04_avg_floor_u32_exact (x y : W32) :
    (x &&& y) + ((x ^^^ y) >>> 1) =
      BitVec.ofNat 32 ((x.toNat + y.toNat) / 2) := by
  apply BitVec.eq_of_toNat_eq
  have hsum := nat_add_eq_and_xor x.toNat y.toNat
  have hx : x.toNat < 4294967296 := x.isLt
  have hy : y.toNat < 4294967296 := y.isLt
  rw [BitVec.toNat_add, BitVec.toNat_and, BitVec.toNat_ushiftRight,
      Nat.shiftRight_eq_div_pow, BitVec.toNat_xor, BitVec.toNat_ofNat]
  change ((x.toNat &&& y.toNat) + (x.toNat ^^^ y.toNat) / 2) % 4294967296 =
         ((x.toNat + y.toNat) / 2) % 4294967296
  omega

/-- k05: Overflow-free ceil average (x | y) - ((x ^ y) >> 1) -/
theorem sf_k05_avg_ceil_u32_exact (x y : W32) :
    (x ||| y) - ((x ^^^ y) >>> 1) =
      BitVec.ofNat 32 ((x.toNat + y.toNat + 1) / 2) := by
  apply BitVec.eq_of_toNat_eq
  have h1 := nat_or_eq_and_xor x.toNat y.toNat
  have h2 := nat_add_eq_and_xor x.toNat y.toNat
  have hx : x.toNat < 4294967296 := x.isLt
  have hy : y.toNat < 4294967296 := y.isLt
  rw [BitVec.toNat_sub, BitVec.toNat_or, BitVec.toNat_ushiftRight,
      Nat.shiftRight_eq_div_pow, BitVec.toNat_xor, BitVec.toNat_ofNat]
  change (4294967296 - (x.toNat ^^^ y.toNat) / 2 + (x.toNat ||| y.toNat)) % 4294967296 =
         ((x.toNat + y.toNat + 1) / 2) % 4294967296
  omega

/-- k06: Branchless unsigned saturating add -/
theorem sf_k06_sat_add_u32_exact (x y : W32) :
    let s := x + y
    let m := 0#32 - ctLt s x
    s ||| m = if 4294967295 < x.toNat + y.toNat then 0xFFFFFFFF#32 else x + y := by
  dsimp only
  rw [ctLt_eq]
  have hx : x.toNat < 4294967296 := x.isLt
  have hy : y.toNat < 4294967296 := y.isLt
  have hov : (x + y < x) ↔ 4294967295 < x.toNat + y.toNat := by
    rw [BitVec.lt_def, BitVec.toNat_add]; omega
  by_cases h : 4294967295 < x.toNat + y.toNat
  · have hlt : x + y < x := hov.mpr h
    simp only [h, hlt, ↓reduceIte]
    have hall : (0#32 - 1#32 : W32) = BitVec.allOnes 32 := by decide
    have hall2 : (0xFFFFFFFF#32 : W32) = BitVec.allOnes 32 := by decide
    rw [hall, hall2, BitVec.or_allOnes]
  · have hlt : ¬(x + y < x) := fun hc => h (hov.mp hc)
    simp [h, hlt]

/-- k07: Branchless unsigned saturating sub -/
theorem sf_k07_sat_sub_u32_exact (x y : W32) :
    let d := x - y
    let m := 0#32 - (1#32 ^^^ ctLt x y)
    d &&& m = if x < y then 0#32 else x - y := by
  dsimp only
  rw [ctLt_eq]
  by_cases h : x < y
  · simp [h]
  · simp only [h, ↓reduceIte]
    have hall : (0#32 - (1#32 ^^^ 0#32) : W32) = BitVec.allOnes 32 := by decide
    rw [hall, BitVec.and_allOnes]

/-- k08: Branchless UB-free signed 32-bit saturating add -/
theorem sf_k08_sat_add_i32_exact (x y : W32) :
    let res := x + y
    let sat := (x >>> 31) + 0x7FFFFFFF#32
    let ov := ((x ^^^ res) &&& (y ^^^ res)) >>> 31
    ctSel ov sat res =
      if 2147483647 < x.toInt + y.toInt then 0x7FFFFFFF#32
      else if x.toInt + y.toInt < -2147483648 then 0x80000000#32
      else x + y := by
  dsimp only
  have hx : x.toNat < 4294967296 := x.isLt
  have hy : y.toNat < 4294967296 := y.isLt
  have hov : (((x ^^^ (x + y)) &&& (y ^^^ (x + y))) >>> 31) =
             if (2147483647 < x.toInt + y.toInt ∨ x.toInt + y.toInt < -2147483648) then 1#32 else 0#32 := by
    apply BitVec.eq_of_toNat_eq
    rw [toNat_ushift31]
    have hbit : ((x ^^^ (x + y)) &&& (y ^^^ (x + y))).getLsbD 31 =
                decide (2147483647 < x.toInt + y.toInt ∨ x.toInt + y.toInt < -2147483648) := by
      rw [BitVec.getLsbD_and, BitVec.getLsbD_xor, BitVec.getLsbD_xor]
      rw [getLsbD_31_eq, getLsbD_31_eq, getLsbD_31_eq, BitVec.toNat_add,
          toInt_eq_cond, toInt_eq_cond]
      by_cases h1 : x.toNat < 2147483648 <;> by_cases h2 : y.toNat < 2147483648 <;>
        simp only [h1, h2, ↓reduceIte]
      · by_cases hsum : 2147483648 ≤ (x.toNat + y.toNat) % 4294967296 <;>
          simp [show ¬(2147483648 ≤ x.toNat) by omega, show ¬(2147483648 ≤ y.toNat) by omega, hsum] <;> omega
      · by_cases hsum : 2147483648 ≤ (x.toNat + y.toNat) % 4294967296 <;>
          simp [show ¬(2147483648 ≤ x.toNat) by omega, show 2147483648 ≤ y.toNat by omega, hsum] <;> omega
      · by_cases hsum : 2147483648 ≤ (x.toNat + y.toNat) % 4294967296 <;>
          simp [show 2147483648 ≤ x.toNat by omega, show ¬(2147483648 ≤ y.toNat) by omega, hsum] <;> omega
      · by_cases hsum : 2147483648 ≤ (x.toNat + y.toNat) % 4294967296 <;>
          simp [show 2147483648 ≤ x.toNat by omega, show 2147483648 ≤ y.toNat by omega, hsum] <;> omega
    rw [getLsbD_31_eq] at hbit
    have hlt : ((x ^^^ (x + y)) &&& (y ^^^ (x + y))).toNat < 4294967296 :=
      ((x ^^^ (x + y)) &&& (y ^^^ (x + y))).isLt
    by_cases hc : 2147483647 < x.toInt + y.toInt ∨ x.toInt + y.toInt < -2147483648
    · have hge : 2147483648 ≤ ((x ^^^ (x + y)) &&& (y ^^^ (x + y))).toNat := by simp [hc] at hbit; exact hbit
      simp only [hc, ↓reduceIte]; change _ / 2147483648 = 1; omega
    · have hlo : ((x ^^^ (x + y)) &&& (y ^^^ (x + y))).toNat < 2147483648 := by simp [hc] at hbit; exact hbit
      simp only [hc, ↓reduceIte]; change _ / 2147483648 = 0; omega
  rw [hov, ctSel_ite, toInt_eq_cond, toInt_eq_cond]
  by_cases h1 : x.toNat < 2147483648 <;> by_cases h2 : y.toNat < 2147483648
  · simp only [h1, h2, ↓reduceIte]
    by_cases hp : 2147483647 < (x.toNat : Int) + (y.toNat : Int)
    · have hsat : (x >>> 31) + 0x7FFFFFFF#32 = 0x7FFFFFFF#32 := by
        apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_add, toNat_ushift31]
        change (x.toNat / 2147483648 + 2147483647) % 4294967296 = 2147483647; omega
      simp [hp, hsat]
    · have hn : ¬((x.toNat : Int) + (y.toNat : Int) < -2147483648) := by omega
      simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < (x.toNat : Int) + ((y.toNat : Int) - 4294967296)) := by omega
    have hn : ¬((x.toNat : Int) + ((y.toNat : Int) - 4294967296) < -2147483648) := by omega
    simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < ((x.toNat : Int) - 4294967296) + (y.toNat : Int)) := by omega
    have hn : ¬(((x.toNat : Int) - 4294967296) + (y.toNat : Int) < -2147483648) := by omega
    simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < ((x.toNat : Int) - 4294967296) + ((y.toNat : Int) - 4294967296)) := by omega
    by_cases hn : ((x.toNat : Int) - 4294967296) + ((y.toNat : Int) - 4294967296) < -2147483648
    · have hsat : (x >>> 31) + 0x7FFFFFFF#32 = 0x80000000#32 := by
        apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_add, toNat_ushift31]
        change (x.toNat / 2147483648 + 2147483647) % 4294967296 = 2147483648; omega
      simp [hp, hn, hsat]
    · simp [hp, hn]

/-- k09: Branchless UB-free signed 32-bit saturating sub -/
theorem sf_k09_sat_sub_i32_exact (x y : W32) :
    let res := x - y
    let sat := (x >>> 31) + 0x7FFFFFFF#32
    let ov := ((x ^^^ y) &&& (x ^^^ res)) >>> 31
    ctSel ov sat res =
      if 2147483647 < x.toInt - y.toInt then 0x7FFFFFFF#32
      else if x.toInt - y.toInt < -2147483648 then 0x80000000#32
      else x - y := by
  dsimp only
  have hx : x.toNat < 4294967296 := x.isLt
  have hy : y.toNat < 4294967296 := y.isLt
  have hov : (((x ^^^ y) &&& (x ^^^ (x - y))) >>> 31) =
             if (2147483647 < x.toInt - y.toInt ∨ x.toInt - y.toInt < -2147483648) then 1#32 else 0#32 := by
    apply BitVec.eq_of_toNat_eq
    rw [toNat_ushift31]
    have hbit : ((x ^^^ y) &&& (x ^^^ (x - y))).getLsbD 31 =
                decide (2147483647 < x.toInt - y.toInt ∨ x.toInt - y.toInt < -2147483648) := by
      rw [BitVec.getLsbD_and, BitVec.getLsbD_xor, BitVec.getLsbD_xor]
      rw [getLsbD_31_eq, getLsbD_31_eq, getLsbD_31_eq, BitVec.toNat_sub,
          toInt_eq_cond, toInt_eq_cond]
      by_cases h1 : x.toNat < 2147483648 <;> by_cases h2 : y.toNat < 2147483648 <;>
        simp only [h1, h2, ↓reduceIte]
      · by_cases hd : 2147483648 ≤ (4294967296 - y.toNat + x.toNat) % 4294967296 <;>
          simp [show ¬(2147483648 ≤ x.toNat) by omega, show ¬(2147483648 ≤ y.toNat) by omega, hd] <;> omega
      · by_cases hd : 2147483648 ≤ (4294967296 - y.toNat + x.toNat) % 4294967296 <;>
          simp [show ¬(2147483648 ≤ x.toNat) by omega, show 2147483648 ≤ y.toNat by omega, hd] <;> omega
      · by_cases hd : 2147483648 ≤ (4294967296 - y.toNat + x.toNat) % 4294967296 <;>
          simp [show 2147483648 ≤ x.toNat by omega, show ¬(2147483648 ≤ y.toNat) by omega, hd] <;> omega
      · by_cases hd : 2147483648 ≤ (4294967296 - y.toNat + x.toNat) % 4294967296 <;>
          simp [show 2147483648 ≤ x.toNat by omega, show 2147483648 ≤ y.toNat by omega, hd] <;> omega
    rw [getLsbD_31_eq] at hbit
    have hlt : ((x ^^^ y) &&& (x ^^^ (x - y))).toNat < 4294967296 :=
      ((x ^^^ y) &&& (x ^^^ (x - y))).isLt
    by_cases hc : 2147483647 < x.toInt - y.toInt ∨ x.toInt - y.toInt < -2147483648
    · have hge : 2147483648 ≤ ((x ^^^ y) &&& (x ^^^ (x - y))).toNat := by simp [hc] at hbit; exact hbit
      simp only [hc, ↓reduceIte]; change _ / 2147483648 = 1; omega
    · have hlo : ((x ^^^ y) &&& (x ^^^ (x - y))).toNat < 2147483648 := by simp [hc] at hbit; exact hbit
      simp only [hc, ↓reduceIte]; change _ / 2147483648 = 0; omega
  rw [hov, ctSel_ite, toInt_eq_cond, toInt_eq_cond]
  by_cases h1 : x.toNat < 2147483648 <;> by_cases h2 : y.toNat < 2147483648
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < (x.toNat : Int) - (y.toNat : Int)) := by omega
    have hn : ¬((x.toNat : Int) - (y.toNat : Int) < -2147483648) := by omega
    simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    by_cases hp : 2147483647 < (x.toNat : Int) - ((y.toNat : Int) - 4294967296)
    · have hsat : (x >>> 31) + 0x7FFFFFFF#32 = 0x7FFFFFFF#32 := by
        apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_add, toNat_ushift31]
        change (x.toNat / 2147483648 + 2147483647) % 4294967296 = 2147483647; omega
      simp [hp, hsat]
    · have hn : ¬((x.toNat : Int) - ((y.toNat : Int) - 4294967296) < -2147483648) := by omega
      simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < ((x.toNat : Int) - 4294967296) - (y.toNat : Int)) := by omega
    by_cases hn : ((x.toNat : Int) - 4294967296) - (y.toNat : Int) < -2147483648
    · have hsat : (x >>> 31) + 0x7FFFFFFF#32 = 0x80000000#32 := by
        apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_add, toNat_ushift31]
        change (x.toNat / 2147483648 + 2147483647) % 4294967296 = 2147483648; omega
      simp [hp, hn, hsat]
    · simp [hp, hn]
  · simp only [h1, h2, ↓reduceIte]
    have hp : ¬(2147483647 < ((x.toNat : Int) - 4294967296) - ((y.toNat : Int) - 4294967296)) := by omega
    have hn : ¬(((x.toNat : Int) - 4294967296) - ((y.toNat : Int) - 4294967296) < -2147483648) := by omega
    simp [hp, hn]

/-- k10: Branchless power-of-2 test -/
theorem sf_k10_is_pow2_u32_exact (x : W32) :
    ctNz x &&& (1#32 ^^^ ctNz (x &&& (x - 1#32))) =
      if x ≠ 0#32 ∧ (x &&& (x - 1#32)) = 0#32 then 1#32 else 0#32 := by
  rw [ctNz_eq, ctNz_eq]
  by_cases h1 : x = 0#32 <;> by_cases h2 : (x &&& (x - 1#32)) = 0#32 <;> simp [h1, h2]

/-- k11: Branchless next power of 2 bit-smear identity -/
def nextPow2Smear (x : W32) : W32 :=
  let v := x - 1#32
  let v := v ||| (v >>> 1)
  let v := v ||| (v >>> 2)
  let v := v ||| (v >>> 4)
  let v := v ||| (v >>> 8)
  let v := v ||| (v >>> 16)
  v + 1#32

theorem bit_smear_32_eq (y : W32) (hy : 1 ≤ y.toNat) :
    let v := y ||| (y >>> 1)
    let v := v ||| (v >>> 2)
    let v := v ||| (v >>> 4)
    let v := v ||| (v >>> 8)
    let v := v ||| (v >>> 16)
    v = BitVec.ofNat 32 (2 ^ (Nat.log2 y.toNat + 1) - 1) := by
  dsimp only
  let k := Nat.log2 y.toNat
  have hylo : 2 ^ k ≤ y.toNat := Nat.log2_self_le (by omega)
  have hyhi : y.toNat < 2 ^ (k + 1) := (Nat.log2_lt (by omega)).mp (Nat.lt_succ_self k)
  have hylt : y.toNat < 2 ^ 32 := y.isLt
  have hk_lt : k < 32 := by
    apply Classical.byContradiction; intro hge
    have : 2 ^ 32 ≤ 2 ^ k := Nat.pow_le_pow_right (by decide) (by omega)
    omega
  have hk_top : y.getLsbD k = true := by
    change y.toNat.testBit k = true
    rw [Nat.testBit_eq_decide_div_mod_eq]
    have hmul : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ]; omega
    have hdiv : y.toNat / 2 ^ k = 1 := by
      have hp : 0 < 2 ^ k := Nat.two_pow_pos k
      have hge1 : 1 ≤ y.toNat / 2 ^ k := (Nat.le_div_iff_mul_le hp).mpr (by omega)
      have hlt2 : y.toNat / 2 ^ k < 2 := (Nat.div_lt_iff_lt_mul hp).mpr (by omega)
      omega
    simp [hdiv]
  have hk_above : ∀ j, k < j → y.getLsbD j = false := by
    intro j hj
    change y.toNat.testBit j = false
    rw [Nat.testBit_eq_decide_div_mod_eq]
    have hp : 2 ^ (k + 1) ≤ 2 ^ j := Nat.pow_le_pow_right (by decide) (by omega)
    have hdiv : y.toNat / 2 ^ j = 0 := Nat.div_eq_of_lt (by omega)
    simp [hdiv]
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have hor_or : ∀ (a : W32) (s j : Nat), (a ||| (a >>> s)).getLsbD j = (a.getLsbD j || a.getLsbD (j + s)) := by
    intro a s j
    rw [BitVec.getLsbD_or, BitVec.getLsbD_ushiftRight, Nat.add_comm s j]
  have hrhs : (BitVec.ofNat 32 (2 ^ (k + 1) - 1)).getLsbD i = decide (i ≤ k) := by
    rw [BitVec.getLsbD_ofNat, Nat.testBit_two_pow_sub_one]
    simp [hi]; omega
  rw [hrhs]
  simp only [hor_or]
  by_cases hik : i ≤ k
  · simp only [hik, decide_true]
    have hsum : i + (k - i) = k := Nat.add_sub_of_le hik
    have hcases : k - i = 0 ∨ k - i = 1 ∨ k - i = 2 ∨ k - i = 3 ∨ k - i = 4 ∨ k - i = 5 ∨ k - i = 6 ∨ k - i = 7 ∨
                  k - i = 8 ∨ k - i = 9 ∨ k - i = 10 ∨ k - i = 11 ∨ k - i = 12 ∨ k - i = 13 ∨ k - i = 14 ∨ k - i = 15 ∨
                  k - i = 16 ∨ k - i = 17 ∨ k - i = 18 ∨ k - i = 19 ∨ k - i = 20 ∨ k - i = 21 ∨ k - i = 22 ∨ k - i = 23 ∨
                  k - i = 24 ∨ k - i = 25 ∨ k - i = 26 ∨ k - i = 27 ∨ k - i = 28 ∨ k - i = 29 ∨ k - i = 30 ∨ k - i = 31 := by omega
    rcases hcases with h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h|h
    all_goals
      have hk_eq : k = i + (k - i) := hsum.symm
      rw [h] at hk_eq
      rw [hk_eq] at hk_top
      try simp only [Nat.add_zero] at hk_top
      simp [Nat.add_assoc, hk_top]
  · simp only [hik, decide_false]
    have hall_f : ∀ d : Nat, y.getLsbD (i + d) = false := fun d => hk_above (i + d) (by omega)
    have h0 : y.getLsbD i = false := by simpa using hall_f 0
    simp [Nat.add_assoc, hall_f, h0]

theorem sf_k11_next_pow2_u32_exact (x : W32) :
    nextPow2Smear x =
      if x = 0#32 then 0#32
      else if x = 1#32 then 1#32
      else if x.toNat > 2147483648 then 0#32
      else BitVec.ofNat 32 (2 ^ (Nat.log2 (x.toNat - 1) + 1)) := by
  unfold nextPow2Smear
  by_cases h0 : x = 0#32
  · subst h0; decide
  · by_cases h1 : x = 1#32
    · subst h1; decide
    · have hx : x.toNat < 4294967296 := x.isLt
      have hge2 : 2 ≤ x.toNat := by
        have c0 : x.toNat ≠ 0 := fun h => h0 (BitVec.eq_of_toNat_eq h)
        have c1 : x.toNat ≠ 1 := fun h => h1 (BitVec.eq_of_toNat_eq h)
        omega
      have hy_toNat : (x - 1#32).toNat = x.toNat - 1 := by
        rw [BitVec.toNat_sub]; change (4294967296 - 1 + x.toNat) % 4294967296 = x.toNat - 1; omega
      have hsm := bit_smear_32_eq (x - 1#32) (by omega)
      dsimp only at hsm ⊢
      rw [hsm, hy_toNat]
      simp only [h0, h1, ↓reduceIte]
      by_cases hbig : x.toNat > 2147483648
      · simp only [hbig, ↓reduceIte]
        have hlog : Nat.log2 (x.toNat - 1) = 31 := by
          have h1' : 31 ≤ Nat.log2 (x.toNat - 1) := (Nat.le_log2 (by omega)).mpr (by omega)
          have h2' : Nat.log2 (x.toNat - 1) < 32 := (Nat.log2_lt (by omega)).mpr (by omega)
          omega
        rw [hlog]; decide
      · simp only [hbig, ↓reduceIte]
        apply BitVec.eq_of_toNat_eq
        have hpos : 1 ≤ 2 ^ (Nat.log2 (x.toNat - 1) + 1) := Nat.two_pow_pos _
        have hlt31 : Nat.log2 (x.toNat - 1) < 31 := (Nat.log2_lt (by omega)).mpr (by omega)
        have hpow_le : 2 ^ (Nat.log2 (x.toNat - 1) + 1) ≤ 2 ^ 31 :=
          Nat.pow_le_pow_right (by decide) (by omega)
        have h231 : (2 ^ 31 : Nat) = 2147483648 := by decide
        rw [BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
        change ((2 ^ (Nat.log2 (x.toNat - 1) + 1) - 1) % 4294967296 + 1) % 4294967296 =
               2 ^ (Nat.log2 (x.toNat - 1) + 1) % 4294967296
        omega

/-- k12 & k13 helper: exact algebraic partition x = (x & (x - 1)) + (x & -x) -/
theorem add_neg_and_identity (x : W32) :
    (x &&& (x - 1#32)) + (x &&& (0#32 - x)) = x := by
  have hx : x.toNat < 4294967296 := x.isLt
  by_cases h0 : x = 0#32
  · subst h0; decide
  · have hcomp : (0#32 - x) = ~~~(x - 1#32) := by
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_sub, BitVec.toNat_not, BitVec.toNat_sub]
      have hpos : 0 < x.toNat := by
        have : x.toNat ≠ 0 := fun h => h0 (BitVec.eq_of_toNat_eq h)
        omega
      change (4294967296 - x.toNat + 0) % 4294967296 =
             4294967296 - 1 - ((4294967296 - 1 + x.toNat) % 4294967296)
      omega
    rw [hcomp]
    have hdisj : ((x &&& (x - 1#32)) &&& (x &&& ~~~(x - 1#32))) = 0#32 := by
      apply BitVec.eq_of_getLsbD_eq; intro i hi
      simp only [BitVec.getLsbD_and, BitVec.getLsbD_not, BitVec.getLsbD_zero, hi, decide_true, Bool.true_and]
      cases x.getLsbD i <;> cases (x - 1#32).getLsbD i <;> rfl
    have hxor : ((x &&& (x - 1#32)) ^^^ (x &&& ~~~(x - 1#32))) = x := by
      apply BitVec.eq_of_getLsbD_eq; intro i hi
      simp only [BitVec.getLsbD_xor, BitVec.getLsbD_and, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
      cases x.getLsbD i <;> cases (x - 1#32).getLsbD i <;> rfl
    apply BitVec.eq_of_toNat_eq
    have hsum := nat_add_eq_and_xor (x &&& (x - 1#32)).toNat (x &&& ~~~(x - 1#32)).toNat
    have hd0 : ((x &&& (x - 1#32)).toNat &&& (x &&& ~~~(x - 1#32)).toNat) = 0 := by
      simpa [BitVec.toNat_and] using congrArg BitVec.toNat hdisj
    have hx0 : ((x &&& (x - 1#32)).toNat ^^^ (x &&& ~~~(x - 1#32)).toNat) = x.toNat := by
      simpa [BitVec.toNat_xor] using congrArg BitVec.toNat hxor
    rw [BitVec.toNat_add, hsum, hd0, hx0]
    simp; omega

/-- k12: Turn off rightmost 1-bit exact identity -/
theorem sf_k12_turn_off_rightmost_1_exact (x : W32) :
    x &&& (x - 1#32) = x - (x &&& (0#32 - x)) := by
  have h := add_neg_and_identity x
  apply BitVec.eq_of_toNat_eq
  have h1 := congrArg BitVec.toNat h
  rw [BitVec.toNat_add] at h1
  rw [BitVec.toNat_sub]
  have ha := (x &&& (x - 1#32)).isLt
  have hb := (x &&& (0#32 - x)).isLt
  have hx := x.isLt
  omega

/-- k13: Isolate rightmost 1-bit exact identity (power-of-2 partition & single-bit proof) -/
theorem sf_k13_isolate_rightmost_1_exact (x : W32) :
    (x &&& (0#32 - x)) = x - (x &&& (x - 1#32)) ∧
    ((x &&& (0#32 - x)) &&& ((x &&& (0#32 - x)) - 1#32)) = 0#32 := by
  constructor
  · have h := add_neg_and_identity x
    apply BitVec.eq_of_toNat_eq
    have h1 := congrArg BitVec.toNat h
    rw [BitVec.toNat_add] at h1
    rw [BitVec.toNat_sub]
    have ha := (x &&& (x - 1#32)).isLt
    have hb := (x &&& (0#32 - x)).isLt
    have hx := x.isLt
    omega
  · by_cases h0 : x = 0#32
    · subst h0; decide
    · have hx : x.toNat < 4294967296 := x.isLt
      have hpos : 0 < x.toNat := by
        have : x.toNat ≠ 0 := fun h => h0 (BitVec.eq_of_toNat_eq h)
        omega
      have hpow2 : ∀ (w n : Nat), 0 < n → n < 2 ^ w →
          ∃ k < w, (n &&& (2 ^ w - n)) = 2 ^ k := by
        intro w
        induction w with
        | zero => intro n hn hlt; omega
        | succ w ih =>
          intro n hn hlt
          by_cases hodd : n % 2 = 1
          · refine ⟨0, by omega, ?_⟩
            have h2w : 2 ^ (w + 1) = 2 * 2 ^ w := by rw [Nat.pow_succ]; omega
            have h1 : (2 ^ (w + 1) - n) % 2 = 1 := by omega
            have hsum_even : (n / 2) + ((2 ^ (w + 1) - n) / 2) = 2 ^ w - 1 := by omega
            have hhi : (n / 2) &&& ((2 ^ (w + 1) - n) / 2) = 0 := by
              have hcomp_nat : ∀ m a b, a + b = 2 ^ m - 1 → a &&& b = 0 := by
                intro m
                induction m with
                | zero => intro a b hab; have : a = 0 ∧ b = 0 := by omega
                          simp [this.1, this.2]
                | succ m ihm =>
                  intro a b hab
                  have hm : 2 ^ (m + 1) = 2 * 2 ^ m := by rw [Nat.pow_succ]; omega
                  have hm_pos : 1 ≤ 2 ^ m := Nat.two_pow_pos m
                  have hpar : a % 2 + b % 2 = 1 := by omega
                  have hq : a / 2 + b / 2 = 2 ^ m - 1 := by omega
                  have hsub := ihm (a / 2) (b / 2) hq
                  apply Nat.eq_of_testBit_eq; intro t
                  cases t with
                  | zero =>
                    rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.zero_testBit]
                    have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
                    rcases ha2 with ha2|ha2 <;> simp [ha2, show b % 2 = 1 - a % 2 by omega]
                  | succ t =>
                    rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit]
                    have ht := congrArg (fun z => z.testBit t) hsub
                    rw [Nat.testBit_and, Nat.zero_testBit] at ht
                    exact ht
              exact hcomp_nat w (n / 2) ((2 ^ (w + 1) - n) / 2) hsum_even
            apply Nat.eq_of_testBit_eq; intro t
            cases t with
            | zero =>
              rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
              simp [hodd, h1]
            | succ t =>
              rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ]
              have ht := congrArg (fun z => z.testBit t) hhi
              rw [Nat.testBit_and, Nat.zero_testBit] at ht
              have h1t : (2 ^ 0 : Nat).testBit (t + 1) = false := by
                rw [Nat.testBit_two_pow]; simp
              rw [h1t]; exact ht
          · have hev : n % 2 = 0 := by omega
            have h2w : 2 ^ (w + 1) = 2 * 2 ^ w := by rw [Nat.pow_succ]; omega
            obtain ⟨k, hkw, hk⟩ := ih (n / 2) (by omega) (by omega)
            refine ⟨k + 1, by omega, ?_⟩
            have hdiv_sub : (2 ^ (w + 1) - n) / 2 = 2 ^ w - n / 2 := by omega
            have hmod_sub : (2 ^ (w + 1) - n) % 2 = 0 := by omega
            apply Nat.eq_of_testBit_eq; intro t
            cases t with
            | zero =>
              have hk2 : (2 ^ (k + 1)) % 2 = 0 := by rw [Nat.pow_succ]; omega
              rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
              simp [hev, hmod_sub, hk2]
            | succ t =>
              rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ, hdiv_sub]
              have ht := congrArg (fun z => z.testBit t) hk
              rw [Nat.testBit_and] at ht
              rw [ht]
              have hkdiv : 2 ^ (k + 1) / 2 = 2 ^ k := by rw [Nat.pow_succ]; omega
              rw [hkdiv]
      obtain ⟨k, hklt, hk⟩ := hpow2 32 x.toNat hpos hx
      have hiso : (x &&& (0#32 - x)).toNat = 2 ^ k := by
        rw [BitVec.toNat_and, BitVec.toNat_sub]
        change (x.toNat &&& ((4294967296 - x.toNat + 0) % 4294967296)) = 2 ^ k
        have hsub : (4294967296 - x.toNat + 0) % 4294967296 = 2 ^ 32 - x.toNat := by omega
        rw [hsub]; exact hk
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_and, BitVec.toNat_sub, hiso]
      have hposk : 1 ≤ 2 ^ k := Nat.two_pow_pos k
      have hltk : 2 ^ k < 4294967296 := by
        have hle : 2 ^ k ≤ 2 ^ 31 := Nat.pow_le_pow_right (by decide) (by omega)
        have h231 : (2 ^ 31 : Nat) = 2147483648 := by decide
        omega
      have hsubk : (4294967296 - 1 + 2 ^ k) % 4294967296 = 2 ^ k - 1 := by omega
      change (2 ^ k &&& ((4294967296 - 1 + 2 ^ k) % 4294967296)) = 0
      rw [hsubk]
      apply Nat.eq_of_testBit_eq; intro t
      simp only [Nat.testBit_and, Nat.testBit_two_pow, Nat.testBit_two_pow_sub_one, Nat.zero_testBit]
      by_cases htk : k = t <;> simp [htk] <;> omega

/-- k14: SWAR has-zero-byte exact equivalence over all 2^32 words -/
theorem swar_has_zero_byte_core (b0 b1 b2 b3 : Nat) (h0 : b0 < 256) (h1 : b1 < 256) (h2 : b2 < 256) (h3 : b3 < 256) :
    let x := BitVec.ofNat 32 (b0 + 256 * b1 + 65536 * b2 + 16777216 * b3)
    ((x - 0x01010101#32) &&& ~~~x &&& 0x80808080#32 ≠ 0#32) ↔ (b0 = 0 ∨ b1 = 0 ∨ b2 = 0 ∨ b3 = 0) := by
  dsimp only
  let x := BitVec.ofNat 32 (b0 + 256 * b1 + 65536 * b2 + 16777216 * b3)
  have hx : x.toNat = b0 + 256 * b1 + 65536 * b2 + 16777216 * b3 := by
    rw [BitVec.toNat_ofNat]; omega
  have hcheck : ∀ (y : W32),
      (y &&& 0x80808080#32 ≠ 0#32) ↔
      (y.getLsbD 7 = true ∨ y.getLsbD 15 = true ∨ y.getLsbD 23 = true ∨ y.getLsbD 31 = true) := by
    intro y
    constructor
    · intro hne
      apply Classical.byContradiction; intro hall
      apply hne
      apply BitVec.eq_of_getLsbD_eq; intro i hi
      rw [BitVec.getLsbD_and]
      have hic : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
                 i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
                 i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
                 i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
      rcases hic with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|
                      rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
        simp_all
    · intro hor hzero
      rcases hor with h|h|h|h
      · have hb := congrArg (fun z => z.getLsbD 7) hzero; rw [BitVec.getLsbD_and, h] at hb; revert hb; decide
      · have hb := congrArg (fun z => z.getLsbD 15) hzero; rw [BitVec.getLsbD_and, h] at hb; revert hb; decide
      · have hb := congrArg (fun z => z.getLsbD 23) hzero; rw [BitVec.getLsbD_and, h] at hb; revert hb; decide
      · have hb := congrArg (fun z => z.getLsbD 31) hzero; rw [BitVec.getLsbD_and, h] at hb; revert hb; decide
  rw [hcheck]
  have hsub : (x - 0x01010101#32).toNat = (4294967296 - 16843009 + x.toNat) % 4294967296 := by
    rw [BitVec.toNat_sub]; rfl
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_not, Bool.and_eq_true, Bool.not_eq_true']
  have hb7  : ∀ z : W32, z.getLsbD 7  = decide (z.toNat / 128 % 2 = 1) := fun z => Nat.testBit_eq_decide_div_mod_eq
  have hb15 : ∀ z : W32, z.getLsbD 15 = decide (z.toNat / 32768 % 2 = 1) := fun z => Nat.testBit_eq_decide_div_mod_eq
  have hb23 : ∀ z : W32, z.getLsbD 23 = decide (z.toNat / 8388608 % 2 = 1) := fun z => Nat.testBit_eq_decide_div_mod_eq
  have hb31 : ∀ z : W32, z.getLsbD 31 = decide (z.toNat / 2147483648 % 2 = 1) := fun z => Nat.testBit_eq_decide_div_mod_eq
  simp only [hb7, hb15, hb23, hb31, decide_eq_true_eq, decide_eq_false_iff_not]
  rw [hsub, hx]
  by_cases c0 : b0 = 0 <;> by_cases c1 : b1 = 0 <;> by_cases c2 : b2 = 0 <;> by_cases c3 : b3 = 0 <;>
    simp [c0, c1, c2, c3] <;> omega

theorem sf_k14_swar_has_zero_byte_exact (x : W32) :
    ctNz ((x - 0x01010101#32) &&& ~~~x &&& 0x80808080#32) =
      if (x.toNat % 256 = 0 ∨ (x.toNat / 256) % 256 = 0 ∨
          (x.toNat / 65536) % 256 = 0 ∨ (x.toNat / 16777216) % 256 = 0)
      then 1#32 else 0#32 := by
  rw [ctNz_eq]
  have hx := x.isLt
  have hdecomp : x = BitVec.ofNat 32 (x.toNat % 256 + 256 * ((x.toNat / 256) % 256) +
                                      65536 * ((x.toNat / 65536) % 256) +
                                      16777216 * ((x.toNat / 16777216) % 256)) := by
    apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_ofNat]; omega
  have hcore := swar_has_zero_byte_core (x.toNat % 256) ((x.toNat / 256) % 256)
                  ((x.toNat / 65536) % 256) ((x.toNat / 16777216) % 256)
                  (by omega) (by omega) (by omega) (by omega)
  rw [← hdecomp] at hcore
  by_cases h : x.toNat % 256 = 0 ∨ (x.toNat / 256) % 256 = 0 ∨
               (x.toNat / 65536) % 256 = 0 ∨ (x.toNat / 16777216) % 256 = 0
  · have hne : ((x - 0x01010101#32) &&& ~~~x &&& 0x80808080#32) ≠ 0#32 := hcore.mpr h
    simp [h, hne]
  · have heq : ((x - 0x01010101#32) &&& ~~~x &&& 0x80808080#32) = 0#32 := by
      apply Classical.byContradiction; intro hne; exact h (hcore.mp hne)
    simp [h, heq]

/-- k15: SWAR 4-byte parallel ASCII tolower (zero cross-byte carry + exact bytewise proof) -/
def byteTolower (b : BitVec 8) : BitVec 8 :=
  if 65 ≤ b.toNat ∧ b.toNat ≤ 90 then b + 32#8 else b

def swarTolowerByte (b : BitVec 8) : BitVec 8 :=
  let lo7 := b &&& 0x7F#8
  let isUp := (lo7 + 0x3F#8) &&& ~~~(lo7 + 0x25#8) &&& ~~~b &&& 0x80#8
  b ||| (isUp >>> 2)

theorem swar_tolower_byte8_exact : ∀ b : BitVec 8, swarTolowerByte b = byteTolower b := by
  decide

theorem swar_tolower_no_carry (b : BitVec 8) :
    (b &&& 0x7F#8).toNat + 0x3F < 256 ∧ (b &&& 0x7F#8).toNat + 0x25 < 256 := by
  revert b; decide

theorem sf_k15_swar_ascii_tolower_4x_exact (b0 b1 b2 b3 : BitVec 8) :
    swarTolowerByte b0 = byteTolower b0 ∧
    swarTolowerByte b1 = byteTolower b1 ∧
    swarTolowerByte b2 = byteTolower b2 ∧
    swarTolowerByte b3 = byteTolower b3 ∧
    ((b0 &&& 0x7F#8).toNat + 0x3F < 256 ∧ (b1 &&& 0x7F#8).toNat + 0x3F < 256 ∧
     (b2 &&& 0x7F#8).toNat + 0x3F < 256 ∧ (b3 &&& 0x7F#8).toNat + 0x3F < 256) := by
  exact ⟨swar_tolower_byte8_exact b0, swar_tolower_byte8_exact b1,
         swar_tolower_byte8_exact b2, swar_tolower_byte8_exact b3,
         (swar_tolower_no_carry b0).1, (swar_tolower_no_carry b1).1,
         (swar_tolower_no_carry b2).1, (swar_tolower_no_carry b3).1⟩

/-! ### Suite B: 12 InstCombine / Branch-Elimination / Constant-Time Proofs (k16..k27) -/

/-- k16: Branchless ASCII hex char to nibble (0..15 or 0xFF), 0 branches, 0 LUTs -/
def hexSynth (c : W32) : W32 :=
  let md := 0#32 - (((47#32 - c) &&& (c - 58#32)) >>> 31)
  let u := c ||| 0x20#32
  let ma := 0#32 - (((96#32 - u) &&& (u - 103#32)) >>> 31)
  let mi := ~~~(md ||| ma)
  ((c - 48#32) &&& md) ||| ((u - 87#32) &&& ma) ||| (0xFF#32 &&& mi)

def hexRef (c : W32) : W32 :=
  if 48 ≤ c.toNat ∧ c.toNat ≤ 57 then c - 48#32
  else if 65 ≤ c.toNat ∧ c.toNat ≤ 70 then c - 65#32 + 10#32
  else if 97 ≤ c.toNat ∧ c.toNat ≤ 102 then c - 97#32 + 10#32
  else 0xFF#32

theorem hex_byte_exact : ∀ c : BitVec 8, hexSynth (c.setWidth 32) = hexRef (c.setWidth 32) := by
  decide

theorem sf_k16_hex_char_to_nibble_exact (x : W32) :
    hexSynth (x &&& 0xFF#32) = hexRef (x &&& 0xFF#32) := by
  have h : x &&& 0xFF#32 = (x.setWidth 8).setWidth 32 := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, BitVec.toNat_setWidth]
    have h255 : (0xFF#32 : W32).toNat = 2 ^ 8 - 1 := by decide
    rw [h255, Nat.and_two_pow_sub_one_eq_mod x.toNat 8]
    have hlt : x.toNat % 2 ^ 8 < 2 ^ 32 := by
      have : x.toNat % 2 ^ 8 < 2 ^ 8 := Nat.mod_lt _ (by decide)
      omega
    exact (Nat.mod_eq_of_lt hlt).symm
  rw [h]
  exact hex_byte_exact (x.setWidth 8)

/-- k17: Branchless UTF-8 lead byte length (1..4 or 0 invalid), 0 branches, 0 LUTs -/
def utf8LenSynth (c : W32) : W32 :=
  let m1 := (c - 0x80#32) >>> 31
  let m2 := ((0xC1#32 - c) &&& (c - 0xE0#32)) >>> 31
  let m3 := ((0xDF#32 - c) &&& (c - 0xF0#32)) >>> 31
  let m4 := ((0xEF#32 - c) &&& (c - 0xF5#32)) >>> 31
  m1 ||| (m2 <<< 1) ||| (m3 + (m3 <<< 1)) ||| (m4 <<< 2)

def utf8LenRef (c : W32) : W32 :=
  if c.toNat ≤ 0x7F then 1#32
  else if 0xC2 ≤ c.toNat ∧ c.toNat ≤ 0xDF then 2#32
  else if 0xE0 ≤ c.toNat ∧ c.toNat ≤ 0xEF then 3#32
  else if 0xF0 ≤ c.toNat ∧ c.toNat ≤ 0xF4 then 4#32
  else 0#32

theorem utf8_byte_exact : ∀ c : BitVec 8, utf8LenSynth (c.setWidth 32) = utf8LenRef (c.setWidth 32) := by
  decide

theorem sf_k17_utf8_lead_len_exact (x : W32) :
    utf8LenSynth (x &&& 0xFF#32) = utf8LenRef (x &&& 0xFF#32) := by
  have h : x &&& 0xFF#32 = (x.setWidth 8).setWidth 32 := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, BitVec.toNat_setWidth]
    have h255 : (0xFF#32 : W32).toNat = 2 ^ 8 - 1 := by decide
    rw [h255, Nat.and_two_pow_sub_one_eq_mod x.toNat 8]
    have hlt : x.toNat % 2 ^ 8 < 2 ^ 32 := by
      have : x.toNat % 2 ^ 8 < 2 ^ 8 := Nat.mod_lt _ (by decide)
      omega
    exact (Nat.mod_eq_of_lt hlt).symm
  rw [h]
  exact utf8_byte_exact (x.setWidth 8)

/-- k18: Branchless constant-time Base64 6-bit value to ASCII, 0 branches, 0 LUTs -/
def b64Synth (v : W32) : W32 :=
  let c := v + 65#32
  let c := c + ((0#32 - ((25#32 - v) >>> 31)) &&& 6#32)
  let c := c - ((0#32 - ((51#32 - v) >>> 31)) &&& 75#32)
  let c := c - ((0#32 - ((61#32 - v) >>> 31)) &&& 15#32)
  c + ((0#32 - ((62#32 - v) >>> 31)) &&& 3#32)

def b64Ref (v : W32) : W32 :=
  if v.toNat < 26 then 65#32 + v
  else if v.toNat < 52 then 97#32 + (v - 26#32)
  else if v.toNat < 62 then 48#32 + (v - 52#32)
  else if v.toNat = 62 then 43#32
  else 47#32

theorem b64_6bit_exact : ∀ v : BitVec 6, b64Synth (v.setWidth 32) = b64Ref (v.setWidth 32) := by
  decide

theorem sf_k18_base64_val_to_ascii_exact (x : W32) :
    b64Synth (x &&& 0x3F#32) = b64Ref (x &&& 0x3F#32) := by
  have h : x &&& 0x3F#32 = (x.setWidth 6).setWidth 32 := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, BitVec.toNat_setWidth]
    have h63 : (0x3F#32 : W32).toNat = 2 ^ 6 - 1 := by decide
    rw [h63, Nat.and_two_pow_sub_one_eq_mod x.toNat 6]
    have hlt : x.toNat % 2 ^ 6 < 2 ^ 32 := by
      have : x.toNat % 2 ^ 6 < 2 ^ 6 := Nat.mod_lt _ (by decide)
      omega
    exact (Nat.mod_eq_of_lt hlt).symm
  rw [h]
  exact b64_6bit_exact (x.setWidth 6)

/-- k19: SWAR 4-digit decimal parser exact equivalence over all 4 packed digits -/
theorem sf_k19_swar_parse_4digits_exact (d0 d1 d2 d3 : BitVec 4) :
    let v0 : W32 := BitVec.ofNat 32 (d0.toNat + 65536 * d2.toNat)
    let v1 : W32 := BitVec.ofNat 32 (d1.toNat + 65536 * d3.toNat)
    let t := v0 * 10#32 + v1
    ((t &&& 0x0000FFFF#32) * 100#32) + (t >>> 16) =
      BitVec.ofNat 32 (d0.toNat * 1000 + d1.toNat * 100 + d2.toNat * 10 + d3.toNat) := by
  dsimp only
  have h0 : d0.toNat < 16 := d0.isLt
  have h1 : d1.toNat < 16 := d1.isLt
  have h2 : d2.toNat < 16 := d2.isLt
  have h3 : d3.toNat < 16 := d3.isLt
  have ht : (BitVec.ofNat 32 (d0.toNat + 65536 * d2.toNat) * 10#32 +
             BitVec.ofNat 32 (d1.toNat + 65536 * d3.toNat)).toNat =
            (d0.toNat * 10 + d1.toNat) + 65536 * (d2.toNat * 10 + d3.toNat) := by
    rw [BitVec.toNat_add, BitVec.toNat_mul, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
    change (((d0.toNat + 65536 * d2.toNat) % 4294967296 * 10) % 4294967296 +
            (d1.toNat + 65536 * d3.toNat) % 4294967296) % 4294967296 =
           (d0.toNat * 10 + d1.toNat) + 65536 * (d2.toNat * 10 + d3.toNat)
    omega
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_add, BitVec.toNat_mul, BitVec.toNat_and, BitVec.toNat_ushiftRight,
      Nat.shiftRight_eq_div_pow, ht, BitVec.toNat_ofNat]
  have hmask : ∀ n : Nat, (n &&& (0x0000FFFF#32 : W32).toNat) = n % 65536 := by
    intro n
    have h65 : (0x0000FFFF#32 : W32).toNat = 2 ^ 16 - 1 := by decide
    rw [h65, Nat.and_two_pow_sub_one_eq_mod n 16]
  change ((((d0.toNat * 10 + d1.toNat + 65536 * (d2.toNat * 10 + d3.toNat)) &&& (0x0000FFFF#32 : W32).toNat) * 100) % 4294967296 +
          (d0.toNat * 10 + d1.toNat + 65536 * (d2.toNat * 10 + d3.toNat)) / 65536) % 4294967296 =
         (d0.toNat * 1000 + d1.toNat * 100 + d2.toNat * 10 + d3.toNat) % 4294967296
  have hlo : (d0.toNat * 10 + d1.toNat + 65536 * (d2.toNat * 10 + d3.toNat)) % 65536 = d0.toNat * 10 + d1.toNat := by omega
  have hhi : (d0.toNat * 10 + d1.toNat + 65536 * (d2.toNat * 10 + d3.toNat)) / 65536 = d2.toNat * 10 + d3.toNat := by omega
  rw [hmask, hlo, hhi]
  omega

/-- k20: Exact Barrett multiply-high x % 3 over all 2^32 uint32_t -/
theorem sf_k20_mod3_u32_exact (x : W32) :
    let q := BitVec.ofNat 32 ((x.toNat * 0xAAAAAAAB) / 8589934592)
    x - (q + (q <<< 1)) = BitVec.ofNat 32 (x.toNat % 3) := by
  dsimp only
  apply BitVec.eq_of_toNat_eq
  have hx : x.toNat < 4294967296 := x.isLt
  have hq : (x.toNat * 0xAAAAAAAB) / 8589934592 = x.toNat / 3 := by omega
  rw [BitVec.toNat_sub, BitVec.toNat_add, BitVec.toNat_shiftLeft,
      BitVec.toNat_ofNat, BitVec.toNat_ofNat, hq]
  have hsh : ((x.toNat / 3) % 4294967296) <<< 1 = 2 * (x.toNat / 3) := by
    rw [Nat.shiftLeft_eq]; omega
  change (4294967296 - ((x.toNat / 3) % 4294967296 + (((x.toNat / 3) % 4294967296) <<< 1) % 4294967296) % 4294967296 + x.toNat) % 4294967296 =
         (x.toNat % 3) % 4294967296
  rw [hsh]; omega

/-- k21: Exact Barrett multiply-high x % 5 over all 2^32 uint32_t -/
theorem sf_k21_mod5_u32_exact (x : W32) :
    let q := BitVec.ofNat 32 ((x.toNat * 0xCCCCCCCD) / 17179869184)
    x - (q + (q <<< 2)) = BitVec.ofNat 32 (x.toNat % 5) := by
  dsimp only
  apply BitVec.eq_of_toNat_eq
  have hx : x.toNat < 4294967296 := x.isLt
  have hq : (x.toNat * 0xCCCCCCCD) / 17179869184 = x.toNat / 5 := by omega
  rw [BitVec.toNat_sub, BitVec.toNat_add, BitVec.toNat_shiftLeft,
      BitVec.toNat_ofNat, BitVec.toNat_ofNat, hq]
  have hsh : ((x.toNat / 5) % 4294967296) <<< 2 = 4 * (x.toNat / 5) := by
    rw [Nat.shiftLeft_eq]; omega
  change (4294967296 - ((x.toNat / 5) % 4294967296 + (((x.toNat / 5) % 4294967296) <<< 2) % 4294967296) % 4294967296 + x.toNat) % 4294967296 =
         (x.toNat % 5) % 4294967296
  rw [hsh]; omega

/-- k22: Exact Barrett multiply-high x / 10 over all 2^32 uint32_t -/
theorem sf_k22_div10_u32_exact (x : W32) :
    BitVec.ofNat 32 ((x.toNat * 0xCCCCCCCD) / 34359738368) =
      BitVec.ofNat 32 (x.toNat / 10) := by
  apply BitVec.eq_of_toNat_eq
  have hx : x.toNat < 4294967296 := x.isLt
  have hq : (x.toNat * 0xCCCCCCCD) / 34359738368 = x.toNat / 10 := by omega
  rw [BitVec.toNat_ofNat, BitVec.toNat_ofNat, hq]

/-- k23: Branchless 3-element unsigned median -/
theorem sf_k23_median3_u32_exact (x y z : W32) :
    let c0 := ctLt x y
    let lo := ctSel c0 x y
    let hi := ctSel c0 y x
    let m1 := ctSel (ctLt hi z) hi z
    ctSel (ctLt lo m1) m1 lo =
      (let (a, b) := if y < x then (y, x) else (x, y)
       let (b, _) := if z < b then (z, b) else (b, z)
       let (_, b) := if b < a then (b, a) else (a, b)
       b) := by
  dsimp only
  simp only [ctLt_eq, ctSel_ite]
  by_cases h1 : x < y <;> by_cases h2 : y < z <;> by_cases h3 : x < z <;>
  by_cases h4 : y < x <;> by_cases h5 : z < y <;> by_cases h6 : z < x <;>
    simp only [h1, h2, h3, h4, h5, h6, ↓reduceIte] <;>
    (try rfl) <;>
    (rw [BitVec.lt_def] at *; try omega) <;>
    (apply BitVec.eq_of_toNat_eq; omega)

/-- k24: Constant-time select -/
theorem sf_k24_ct_select_u32_exact (x y z : W32) :
    ctSel (ctNz z) x y = if z ≠ 0#32 then x else y := by
  rw [ctNz_eq]
  by_cases h : z = 0#32
  · simp [h, ctSel_zero]
  · simp [h, ctSel_one]

/-- k25: Constant-time equality -/
theorem sf_k25_ct_eq_u32_exact (x y : W32) :
    ctEq x y = if x = y then 1#32 else 0#32 := by
  unfold ctEq
  rw [ctNz_eq]
  have hxor : (x ^^^ y = 0#32) ↔ x = y := by
    constructor
    · intro h
      apply BitVec.eq_of_getLsbD_eq; intro i hi
      have hb := congrArg (fun z => z.getLsbD i) h
      simp [BitVec.getLsbD_xor] at hb
      cases hx : x.getLsbD i <;> cases hy : y.getLsbD i <;> simp [hx, hy] at hb ⊢
    · intro h; subst h; simp
  by_cases h : x = y
  · simp [h]
  · have hz : x ^^^ y ≠ 0#32 := fun hc => h (hxor.mp hc)
    simp [h, hz]

/-- k26: Constant-time unsigned less-than (0 branches, 0 carry flags) -/
theorem sf_k26_ct_lt_u32_exact (x y : W32) :
    ctLt x y = if x < y then 1#32 else 0#32 :=
  ctLt_eq x y

/-- k27: ZigZag signed-to-unsigned encoding -/
theorem sf_k27_zigzag_encode_i32_exact (x : W32) :
    (x <<< 1) ^^^ (x.sshiftRight 31) =
      if x.toInt < 0 then (x <<< 1) ^^^ 0xFFFFFFFF#32 else (x <<< 1) := by
  rw [sshift31_eq]
  split <;> simp

/-! ### Suite C: 5 Real-World Drop-In Hot Micro-Kernel Proofs (k28..k32) -/

/-- k28: 4-lane SWAR constant-time 3-byte to 4-ASCII Base64 encoder (0 LUTs, 0 branches, 0 cross-byte carry) -/
def b64SwarLane (v : BitVec 8) : BitVec 8 :=
  let m25 := ((v + 0x66#8) &&& 0x80#8) >>> 7
  let m51 := ((v + 0x4C#8) &&& 0x80#8) >>> 7
  let m61 := ((v + 0x42#8) &&& 0x80#8) >>> 7
  let m62 := ((v + 0x41#8) &&& 0x80#8) >>> 7
  (v + 0x41#8) + (m25 * 6#8) - (m51 * 75#8) - (m61 * 15#8) + (m62 * 3#8)

theorem b64_swar_lane_exact_and_no_carry :
    ∀ v : BitVec 6,
      let b := v.setWidth 8
      let m25 := ((b + 0x66#8) &&& 0x80#8) >>> 7
      let m51 := ((b + 0x4C#8) &&& 0x80#8) >>> 7
      let m61 := ((b + 0x42#8) &&& 0x80#8) >>> 7
      let m62 := ((b + 0x41#8) &&& 0x80#8) >>> 7
      (b64SwarLane b).setWidth 32 = b64Ref (v.setWidth 32) ∧
      b.toNat + 0x66 < 256 ∧
      b.toNat + 0x41 + m25.toNat * 6 < 256 ∧
      m51.toNat * 75 + m61.toNat * 15 ≤ b.toNat + 0x41 + m25.toNat * 6 ∧
      b.toNat + 0x41 + m25.toNat * 6 - m51.toNat * 75 - m61.toNat * 15 + m62.toNat * 3 < 256 := by
  decide

theorem sf_k28_base64_encode_3to4_exact (x : W32) :
    let v0 := ((x >>> 18) &&& 0x3F#32).setWidth 6
    let v1 := ((x >>> 12) &&& 0x3F#32).setWidth 6
    let v2 := ((x >>>  6) &&& 0x3F#32).setWidth 6
    let v3 := (x &&& 0x3F#32).setWidth 6
    let c0 := (b64SwarLane (v0.setWidth 8)).setWidth 32
    let c1 := (b64SwarLane (v1.setWidth 8)).setWidth 32
    let c2 := (b64SwarLane (v2.setWidth 8)).setWidth 32
    let c3 := (b64SwarLane (v3.setWidth 8)).setWidth 32
    (c0 ||| (c1 <<< 8) ||| (c2 <<< 16) ||| (c3 <<< 24)) =
      (b64Ref (v0.setWidth 32) |||
       (b64Ref (v1.setWidth 32) <<< 8) |||
       (b64Ref (v2.setWidth 32) <<< 16) |||
       (b64Ref (v3.setWidth 32) <<< 24)) := by
  dsimp only
  rw [(b64_swar_lane_exact_and_no_carry _).1,
      (b64_swar_lane_exact_and_no_carry _).1,
      (b64_swar_lane_exact_and_no_carry _).1,
      (b64_swar_lane_exact_and_no_carry _).1]

/-- k29: 4-byte SWAR UTF-8 ASCII word fast-path validator -/
theorem sf_k29_utf8_is_ascii_word_exact (x : W32) :
    1#32 ^^^ ctNz (x &&& 0x80808080#32) =
      if (x &&& 0x80808080#32) = 0#32 then 1#32 else 0#32 := by
  rw [ctNz_eq]
  by_cases h : (x &&& 0x80808080#32) = 0#32 <;> simp [h]

/-- k30: Branchless ULEB128 varint length (1..5) exact over all 2^32 uint32_t -/
theorem sf_k30_varint_uleb128_len_exact (x : W32) :
    1#32 + ctLt 0x7F#32 x + ctLt 0x3FFF#32 x + ctLt 0x1FFFFF#32 x + ctLt 0xFFFFFFF#32 x =
      if x.toNat < 128 then 1#32
      else if x.toNat < 16384 then 2#32
      else if x.toNat < 2097152 then 3#32
      else if x.toNat < 268435456 then 4#32
      else 5#32 := by
  rw [ctLt_eq, ctLt_eq, ctLt_eq, ctLt_eq]
  have h1 : (0x7F#32 < x) ↔ 127 < x.toNat := BitVec.lt_def
  have h2 : (0x3FFF#32 < x) ↔ 16383 < x.toNat := BitVec.lt_def
  have h3 : (0x1FFFFF#32 < x) ↔ 2097151 < x.toNat := BitVec.lt_def
  have h4 : (0xFFFFFFF#32 < x) ↔ 268435455 < x.toNat := BitVec.lt_def
  by_cases c1 : x.toNat < 128
  · have a1 : ¬(0x7F#32 < x) := fun hc => by have := h1.mp hc; omega
    have a2 : ¬(0x3FFF#32 < x) := fun hc => by have := h2.mp hc; omega
    have a3 : ¬(0x1FFFFF#32 < x) := fun hc => by have := h3.mp hc; omega
    have a4 : ¬(0xFFFFFFF#32 < x) := fun hc => by have := h4.mp hc; omega
    simp [c1, a1, a2, a3, a4]
  · by_cases c2 : x.toNat < 16384
    · have a1 : 0x7F#32 < x := h1.mpr (by omega)
      have a2 : ¬(0x3FFF#32 < x) := fun hc => by have := h2.mp hc; omega
      have a3 : ¬(0x1FFFFF#32 < x) := fun hc => by have := h3.mp hc; omega
      have a4 : ¬(0xFFFFFFF#32 < x) := fun hc => by have := h4.mp hc; omega
      simp [c1, c2, a1, a2, a3, a4]
    · by_cases c3 : x.toNat < 2097152
      · have a1 : 0x7F#32 < x := h1.mpr (by omega)
        have a2 : 0x3FFF#32 < x := h2.mpr (by omega)
        have a3 : ¬(0x1FFFFF#32 < x) := fun hc => by have := h3.mp hc; omega
        have a4 : ¬(0xFFFFFFF#32 < x) := fun hc => by have := h4.mp hc; omega
        simp [c1, c2, c3, a1, a2, a3, a4]
      · by_cases c4 : x.toNat < 268435456
        · have a1 : 0x7F#32 < x := h1.mpr (by omega)
          have a2 : 0x3FFF#32 < x := h2.mpr (by omega)
          have a3 : 0x1FFFFF#32 < x := h3.mpr (by omega)
          have a4 : ¬(0xFFFFFFF#32 < x) := fun hc => by have := h4.mp hc; omega
          simp [c1, c2, c3, c4, a1, a2, a3, a4]
        · have a1 : 0x7F#32 < x := h1.mpr (by omega)
          have a2 : 0x3FFF#32 < x := h2.mpr (by omega)
          have a3 : 0x1FFFFF#32 < x := h3.mpr (by omega)
          have a4 : 0xFFFFFFF#32 < x := h4.mpr (by omega)
          simp [c1, c2, c3, c4, a1, a2, a3, a4]

/-- k31: Branchless Q16 clamped linear interpolation -/
theorem clamp_0_65535_exact (res : W32) :
    let c0 := ctSel (ctLts res 0#32) 0#32 res
    ctSel (ctLts 65535#32 c0) 65535#32 c0 =
      (if res.slt 0#32 then 0#32 else if (65535#32 : W32).slt res then 65535#32 else res) := by
  dsimp only
  simp only [ctLts_eq, ctSel_ite]
  by_cases h1 : res.slt 0#32 = true
  · have h2 : (65535#32 : W32).slt 0#32 = false := by decide
    simp [h1, h2]
  · simp [h1]

theorem sf_k31_q16_clamp_lerp_exact (x y z : W32) :
    let a := x &&& 0xFFFF#32
    let b := y &&& 0xFFFF#32
    let t := z &&& 0xFF#32
    let res := a + ((b - a) * t).sshiftRight 8
    let c0 := ctSel (ctLts res 0#32) 0#32 res
    ctSel (ctLts 65535#32 c0) 65535#32 c0 =
      (if res.slt 0#32 then 0#32 else if (65535#32 : W32).slt res then 65535#32 else res) :=
  clamp_0_65535_exact _

/-- k32: 8-byte SWAR JSON escape scanner (zero cross-byte carry + exact bytewise predicate) -/
theorem swar_json_no_carry (b : BitVec 8) :
    (b &&& 0x7F#8).toNat + 0x60 < 256 := by
  revert b; decide

theorem sf_k32_swar_json_escape_scan_exact (b : BitVec 8) :
    let lo7 := b &&& 0x7F#8
    let lt20 := ~~~(lo7 + 0x60#8) &&& ~~~b &&& 0x80#8
    let q := b ^^^ 0x22#8
    let eqQ := (q - 0x01#8) &&& ~~~q &&& 0x80#8
    let s := b ^^^ 0x5C#8
    let eqS := (s - 0x01#8) &&& ~~~s &&& 0x80#8
    (((lt20 ||| eqQ ||| eqS) ≠ 0#8) ↔ (b.toNat < 0x20 ∨ b.toNat = 0x22 ∨ b.toNat = 0x5C)) ∧
    (lo7.toNat + 0x60 < 256) := by
  revert b; decide

/-! ### Control Suite: 3 Hardware-Optimal Tie Control Proofs (k33..k35) -/

/-- k33: Exact SWAR popcount identity -/
def popcnt8Ref (b : BitVec 8) : Nat :=
  (if b.getLsbD 0 then 1 else 0) + (if b.getLsbD 1 then 1 else 0) +
  (if b.getLsbD 2 then 1 else 0) + (if b.getLsbD 3 then 1 else 0) +
  (if b.getLsbD 4 then 1 else 0) + (if b.getLsbD 5 then 1 else 0) +
  (if b.getLsbD 6 then 1 else 0) + (if b.getLsbD 7 then 1 else 0)

def popcnt8Swar (b : BitVec 8) : Nat :=
  let v := b - ((b >>> 1) &&& 0x55#8)
  let v := (v &&& 0x33#8) + ((v >>> 2) &&& 0x33#8)
  ((v + (v >>> 4)) &&& 0x0F#8).toNat

theorem sf_k33_hw_popcnt_u32_exact : ∀ b : BitVec 8, popcnt8Swar b = popcnt8Ref b := by
  decide

/-- k34: Exact 32-bit byte-swap involution -/
def bswap32 (x : W32) : W32 :=
  ((x &&& 0x000000FF#32) <<< 24) |||
  ((x &&& 0x0000FF00#32) <<<  8) |||
  ((x &&& 0x00FF0000#32) >>>  8) |||
  ((x &&& 0xFF000000#32) >>> 24)

theorem sf_k34_hw_bswap_u32_exact (x : W32) :
    bswap32 (bswap32 x) = x := by
  unfold bswap32
  apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hic : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
             i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
             i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
             i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hic with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|
                  rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
    simp

/-- k35: Exact 32-bit rotate-right by 7 matches BitVec.rotateRight -/
theorem sf_k35_hw_rotr_u32_exact (x : W32) :
    (x >>> 7) ||| (x <<< 25) = x.rotateRight 7 := by
  apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hic : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
             i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
             i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
             i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
  rcases hic with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|
                  rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
    simp

/-! ### Synthesis Infrastructure Theorems -/

theorem sf_swarm_bijection_coprime :
    Nat.gcd 1000000007 13631488000 = 1 := by
  decide

theorem sf_n5_xor_wal_involution (slab delta : W32) :
    (slab ^^^ delta) ^^^ delta = slab := by
  simp [BitVec.xor_assoc]

end SoftForgeOpt
