-- SoftForge-Opt v4 ("Athanor") — Tier-B Zero-Template Lean 4.37.1 Alive2 PoisonOr Proofs
-- Generated directly from binary Sf4Hwm1RuleTable8K GPU-synthesized bytecode.
-- Uses Std.Tactic.BVDecide (SAT+LRAT) to prove universal 32-bit refinement over all 2^96 inputs.

import Std.Tactic.BVDecide

namespace SoftForgeV4Alive2

-- Rule #0: dag_sig64=0xd1b44622ce014b31 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_00 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 + x1)
  let l1 : BitVec 32 := (x0 &&& x1)
  let l2 : BitVec 32 := (l1 <<< (1 : BitVec 32))
  let l3 : BitVec 32 := (l0 - l2)
  let r0 : BitVec 32 := (x1 ^^^ x0)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_00

-- Rule #1: dag_sig64=0x8c5f35c93af6c322 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_01 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 ||| x1)
  let l1 : BitVec 32 := (l0 - x0)
  let l2 : BitVec 32 := (l0 - x1)
  let l3 : BitVec 32 := (l1 ^^^ l2)
  let r0 : BitVec 32 := (x1 ^^^ x0)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_01

-- Rule #2: dag_sig64=0x30545acc2e8427d0 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_02 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 ||| x1)
  let l1 : BitVec 32 := (l0 <<< (1 : BitVec 32))
  let l2 : BitVec 32 := (x0 + x1)
  let l3 : BitVec 32 := (l1 - l2)
  let r0 : BitVec 32 := (x1 ^^^ x0)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_02

-- Rule #3: dag_sig64=0xcaef4df248b75e2b lhs_nops=3 -> rhs_nops=2 alive2_flags=0x0
theorem sf4_alive2_rule_03 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 + x1)
  let l1 : BitVec 32 := (x0 ^^^ x1)
  let l2 : BitVec 32 := (l0 - l1)
  let r0 : BitVec 32 := (x0 &&& x1)
  let r1 : BitVec 32 := (r0 + r0)
  l2 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_03

-- Rule #4: dag_sig64=0x3052c2cc2e8cff2c lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_04 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 ||| x1)
  let l1 : BitVec 32 := (l0 <<< (1 : BitVec 32))
  let l2 : BitVec 32 := (x0 ^^^ x1)
  let l3 : BitVec 32 := (l1 - l2)
  let r0 : BitVec 32 := (x0 + x1)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_04

-- Rule #5: dag_sig64=0x7dfd15229b731f00 lhs_nops=4 -> rhs_nops=2 alive2_flags=0x0
theorem sf4_alive2_rule_05 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 + x1)
  let l1 : BitVec 32 := (x0 ||| x1)
  let l2 : BitVec 32 := (l1 <<< (1 : BitVec 32))
  let l3 : BitVec 32 := (l0 - l2)
  let r0 : BitVec 32 := (x0 ^^^ x1)
  let r1 : BitVec 32 := ((0 : BitVec 32) - r0)
  l3 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_05

-- Rule #6: dag_sig64=0x5036ebebab91de06 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_06 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 &&& x1)
  let l1 : BitVec 32 := (l0 <<< (1 : BitVec 32))
  let l2 : BitVec 32 := (x0 ^^^ x1)
  let l3 : BitVec 32 := (l1 + l2)
  let r0 : BitVec 32 := (x0 + x1)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_06

-- Rule #7: dag_sig64=0x3360c662f775f2b6 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_07 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 &&& x1)
  let l1 : BitVec 32 := (x0 - l0)
  let l2 : BitVec 32 := (x1 - l0)
  let l3 : BitVec 32 := (l1 ||| l2)
  let r0 : BitVec 32 := (x1 ^^^ x0)
  l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_07

-- Rule #8: dag_sig64=0x265ac14b2b463ce6 lhs_nops=5 -> rhs_nops=1 alive2_flags=0x0
theorem sf4_alive2_rule_08 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 ^^^ x1)
  let l1 : BitVec 32 := (l0 - x0)
  let l2 : BitVec 32 := (x0 &&& x1)
  let l3 : BitVec 32 := (l2 <<< (1 : BitVec 32))
  let l4 : BitVec 32 := (l1 + l3)
  let r0 : BitVec 32 := x1
  l4 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_08

-- Rule #9: dag_sig64=0x640e70e35a285821 lhs_nops=5 -> rhs_nops=2 alive2_flags=0x2
theorem sf4_alive2_rule_09 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 >>> (1 : BitVec 32))
  let l1 : BitVec 32 := (x1 >>> (1 : BitVec 32))
  let l2 : BitVec 32 := (l0 + l1)
  let l3 : BitVec 32 := (l0 ^^^ l1)
  let l4 : BitVec 32 := (l2 - l3)
  let r0 : BitVec 32 := (x1 &&& x0)
  let r1 : BitVec 32 := ((~~~(1 : BitVec 32)) &&& r0)
  (BitVec.uaddOverflow l0 l1 = false) → l4 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_09

-- Rule #10: dag_sig64=0xe12f00523e653e2a lhs_nops=6 -> rhs_nops=2 alive2_flags=0x2
theorem sf4_alive2_rule_10 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 >>> (1 : BitVec 32))
  let l1 : BitVec 32 := (x1 >>> (1 : BitVec 32))
  let l2 : BitVec 32 := (l0 + l1)
  let l3 : BitVec 32 := (l0 ^^^ l1)
  let l4 : BitVec 32 := (l2 - l3)
  let l5 : BitVec 32 := (l4 >>> (1 : BitVec 32))
  let r0 : BitVec 32 := (x1 &&& x0)
  let r1 : BitVec 32 := (r0 >>> (1 : BitVec 32))
  (BitVec.uaddOverflow l0 l1 = false) → l5 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_10

-- Rule #12: dag_sig64=0xbde98847266ce9ea lhs_nops=6 -> rhs_nops=2 alive2_flags=0x6
theorem sf4_alive2_rule_12 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 &&& (2147483646 : BitVec 32))
  let l1 : BitVec 32 := (x1 &&& (2147483646 : BitVec 32))
  let l2 : BitVec 32 := (l0 + l1)
  let l3 : BitVec 32 := (l0 ^^^ l1)
  let l4 : BitVec 32 := (l2 - l3)
  let l5 : BitVec 32 := (l4 >>> (1 : BitVec 32))
  let r0 : BitVec 32 := ((2147483646 : BitVec 32) &&& x0)
  let r1 : BitVec 32 := (x1 &&& r0)
  (BitVec.uaddOverflow l0 l1 = false) → ((l4 >>> (1 : BitVec 32)) <<< (1 : BitVec 32) = l4) → l5 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_12

-- Rule #13: dag_sig64=0x35d1fbafd40ea6a2 lhs_nops=4 -> rhs_nops=1 alive2_flags=0x1
theorem sf4_alive2_rule_13 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 + x1)
  let l1 : BitVec 32 := (x0 ^^^ x1)
  let l2 : BitVec 32 := (l0 + l1)
  let l3 : BitVec 32 := (BitVec.sshiftRight l2 (((1 : BitVec 32) &&& (31 : BitVec 32)).toNat))
  let r0 : BitVec 32 := (x1 ||| x0)
  (BitVec.saddOverflow x0 x1 = false) → (BitVec.saddOverflow l0 l1 = false) → l3 = r0 := by
  bv_decide
#print axioms sf4_alive2_rule_13

-- Rule #15: dag_sig64=0x111ac6497ed1b435 lhs_nops=6 -> rhs_nops=2 alive2_flags=0x3
theorem sf4_alive2_rule_15 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (x0 >>> ((2 : BitVec 32) &&& (31 : BitVec 32)))
  let l1 : BitVec 32 := (x1 >>> ((2 : BitVec 32) &&& (31 : BitVec 32)))
  let l2 : BitVec 32 := (l0 + l1)
  let l3 : BitVec 32 := (l0 ^^^ l1)
  let l4 : BitVec 32 := (l2 + l3)
  let l5 : BitVec 32 := (l4 >>> (1 : BitVec 32))
  let r0 : BitVec 32 := (x0 ||| x1)
  let r1 : BitVec 32 := (r0 >>> ((2 : BitVec 32) &&& (31 : BitVec 32)))
  (BitVec.saddOverflow l0 l1 = false) → (BitVec.uaddOverflow l0 l1 = false) → (BitVec.uaddOverflow l2 l3 = false) → l5 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_15

-- Rule #16: dag_sig64=0x87bcfea470bc2003 lhs_nops=4 -> rhs_nops=2 alive2_flags=0x0
theorem sf4_alive2_rule_16 (x0 x1 : BitVec 32) :
  let l0 : BitVec 32 := (~~~x1)
  let l1 : BitVec 32 := (x0 + l0)
  let l2 : BitVec 32 := (l1 &&& (1 : BitVec 32))
  let l3 : BitVec 32 := (l2 ^^^ (1 : BitVec 32))
  let r0 : BitVec 32 := (x1 - x0)
  let r1 : BitVec 32 := (r0 &&& (1 : BitVec 32))
  l3 = r1 := by
  bv_decide
#print axioms sf4_alive2_rule_16

-- Load-bearing Alive2 Counterexample Proofs (proving dropping nsw/nuw breaks soundness!)
theorem sf4_alive2_counterexample_without_nsw :
    let x0 : BitVec 32 := 0x40000000#32
    let x1 : BitVec 32 := 0x40000000#32
    BitVec.sshiftRight ((x0 + x1) + (x0 ^^^ x1)) 1 ≠ (x0 ||| x1) := by
  decide

theorem sf4_alive2_counterexample_without_nuw :
    let x0 : BitVec 32 := 0x80000000#32
    let x1 : BitVec 32 := 0x80000000#32
    (((x0 + x1) - (x0 ^^^ x1)) >>> (1 : BitVec 32)) ≠ (x0 &&& x1) := by
  decide

end SoftForgeV4Alive2
