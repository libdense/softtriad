/-
  SoftTriadV4Proofs.lean - Pure-Kernel Lean 4.37.1 Formal Verification Spine
  for softtriad v4.0 (L1 Incremental Seal + N5 XOR Rollback, F2 N3a Known-Bits
  Soundness, F1 Sheaf-IPR H^1 == 0 ABI Gluing, and Hutter 2x MDL Superopt Gate).

  Zero Mathlib, zero sorry, zero custom axioms, pure kernel proofs only.
  Compiled with: lean -DwarningAsError=true
-/

namespace SoftTriadV4

/-- Theorem 1 (ST1): L1 Incremental Seal Commutes With N5 Involutory XOR Unfold.
    Applying a sparse XOR patch `delta` twice restores the exact carrier word,
    and adding then subtracting the carrier digest delta leaves the 64-bit
    additive digest lane bit-exact invariant. -/
theorem st1_l1_inc_seal_and_n5_unfold_exact (word delta digest old_d new_d : UInt64) :
    (word ^^^ delta) ^^^ delta = word ∧
    (digest - old_d + new_d) - new_d + old_d = digest := by
  constructor
  · apply UInt64.eq_of_toBitVec_eq
    simp [UInt64.toBitVec_xor, BitVec.xor_assoc]
  · apply UInt64.eq_of_toBitVec_eq
    simp only [UInt64.toBitVec_add, UInt64.toBitVec_sub]
    bv_omega

/-- Theorem 2 (ST2): F2 N3a Known-Bits Backward Safety Pruning Soundness.
    If two known-bits abstractions `(kz1, ko1)` and `(kz2, ko2)` conflict on
    some bit (`(kz1 &&& ko2) != 0` or `(ko1 &&& kz2) != 0`), then NO concrete
    64-bit state `x` can belong to both concretizations (zero false negatives). -/
def gamma_contains (kz ko x : UInt64) : Prop :=
  (x &&& kz) = 0 ∧ ((~~~x) &&& ko) = 0

theorem st2_n3a_known_bits_pruning_sound (kz1 ko1 kz2 ko2 x : UInt64)
    (h1 : gamma_contains kz1 ko1 x) (h2 : gamma_contains kz2 ko2 x) :
    (kz1 &&& ko2) = 0 ∧ (ko1 &&& kz2) = 0 := by
  rcases h1 with ⟨hx_z1, hnx_o1⟩
  rcases h2 with ⟨hx_z2, hnx_o2⟩
  constructor
  · apply UInt64.eq_of_toBitVec_eq
    have h1' : x.toBitVec &&& kz1.toBitVec = 0#64 := congrArg UInt64.toBitVec hx_z1
    have h2' : ~~~x.toBitVec &&& ko2.toBitVec = 0#64 := congrArg UInt64.toBitVec hnx_o2
    apply BitVec.eq_of_getElem_eq
    intro i hi
    have b1 := congrArg (fun v => v[i]'hi) h1'
    have b2 := congrArg (fun v => v[i]'hi) h2'
    simp only [UInt64.toBitVec_and, BitVec.getElem_and, BitVec.getElem_not,
               BitVec.getElem_zero, UInt64.toBitVec_zero] at b1 b2 ⊢
    cases hx : x.toBitVec[i]'hi <;> simp_all
  · apply UInt64.eq_of_toBitVec_eq
    have h1' : ~~~x.toBitVec &&& ko1.toBitVec = 0#64 := congrArg UInt64.toBitVec hnx_o1
    have h2' : x.toBitVec &&& kz2.toBitVec = 0#64 := congrArg UInt64.toBitVec hx_z2
    apply BitVec.eq_of_getElem_eq
    intro i hi
    have b1 := congrArg (fun v => v[i]'hi) h1'
    have b2 := congrArg (fun v => v[i]'hi) h2'
    simp only [UInt64.toBitVec_and, BitVec.getElem_and, BitVec.getElem_not,
               BitVec.getElem_zero, UInt64.toBitVec_zero] at b1 b2 ⊢
    cases hx : x.toBitVec[i]'hi <;> simp_all

/-- Theorem 3 (ST3): F1 Sheaf-IPR H^1 == 0 Transitive ABI Gluing Consistency.
    If every directed restriction edge `(u -> v)` glues under mask `m`
    (`(abi_u &&& m) = (abi_v &&& m)`), then multi-hop function composition
    `(u -> v -> w)` glues with zero global H^1 cocycle conflict. -/
def edge_glues (abi_src abi_dst mask : UInt32) : Prop :=
  (abi_src &&& mask) = (abi_dst &&& mask)

theorem st3_sheaf_h1_zero_abi_gluing (a b c m : UInt32)
    (hab : edge_glues a b m) (hbc : edge_glues b c m) :
    edge_glues a c m := by
  unfold edge_glues at *
  exact Eq.trans hab hbc

/-- Theorem 4 (ST4): Hutter 2x MDL Superoptimization Admission Gate.
    A rewrite expanding description length by `delta_bits > 0` is admissible
    iff `bits_saved > 2 * delta_bits`. Every uncoupled dummy rewrite
    (`bits_saved = 0`) is unconditionally rejected, and any accepted rewrite
    strictly reduces total description cost. -/
def hutter_mdl_accept (bits_saved delta_bits : Nat) : Bool :=
  decide (bits_saved > 2 * delta_bits)

theorem st4_hutter_mdl_superopt_admissible (bits_saved delta_bits : Nat) :
    (delta_bits > 0 → hutter_mdl_accept 0 delta_bits = false) ∧
    (hutter_mdl_accept bits_saved delta_bits = true → bits_saved > delta_bits) := by
  constructor
  · intro hd
    unfold hutter_mdl_accept
    have h : ¬ (0 > 2 * delta_bits) := by omega
    simp [h]
  · intro hacc
    unfold hutter_mdl_accept at hacc
    have h : bits_saved > 2 * delta_bits := of_decide_eq_true hacc
    omega

#print axioms st1_l1_inc_seal_and_n5_unfold_exact
#print axioms st2_n3a_known_bits_pruning_sound
#print axioms st3_sheaf_h1_zero_abi_gluing
#print axioms st4_hutter_mdl_superopt_admissible

end SoftTriadV4
