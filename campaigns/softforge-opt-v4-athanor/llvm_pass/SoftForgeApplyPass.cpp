/*
 * SoftForge-Opt v4 ("Athanor") — Pillar 1B: Truly Data-Driven LLVM-19 Apply Pass
 *
 * ZERO hardcoded C++ pattern matchers!
 * 1. Loads authenticated Sf4Hwm1RuleTable8K from SF4_RULES_IN.
 * 2. Verifies Pass-H MAC32 + magic (hard-refuses 1-bit tampered tables!).
 * 3. Only activates rules with SF4_ALIVE2_PROVED (certified by Lean 4.37.1 bv_decide).
 * 4. Matches arbitrary LLVM-19 SSA DAGs strictly by structural Sf4Inst4 bytecode +
 *    canonical N6 dag_sig64 + exact per-instruction Alive2 flag subsumption.
 * 5. Dynamically lowers rule.rhs_ops[0..rhs_nops-1] via IRBuilder<>.
 */

#include "SoftForgeDagExtract.h"

#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

using namespace llvm;

namespace {

static bool matchesRuleExactly(const Sf4Dag128 &cand, const Sf4Dag128 &rule) {
    if ((rule.flags & 1u) == 0u) return false;
    if ((rule.alive2_flags & SF4_ALIVE2_PROVED) == 0u) return false;
    if (rule.rhs_nops == 0u) return false;
    if (cand.dag_sig64 != rule.dag_sig64) return false;
    if (cand.lhs_nops != rule.lhs_nops) return false;
    if (cand.lhs_imm0 != rule.lhs_imm0) return false;
    if (cand.bit_width != rule.bit_width) return false;

    for (uint32_t i = 0u; i < rule.lhs_nops; ++i) {
        const Sf4Inst4 &ci = cand.lhs_ops[i];
        const Sf4Inst4 &ri = rule.lhs_ops[i];
        if (ci.op != ri.op) return false;
        if (SF4_DST_REG(ci.dst) != SF4_DST_REG(ri.dst)) return false;
        if (ci.s0 != ri.s0 || ci.s1 != ri.s1) return false;
        /* Alive2 soundness check: candidate IR MUST carry every poison flag required by the proved rule */
        uint8_t reqFlags = (uint8_t)(ri.dst & 0x70u);
        uint8_t gotFlags = (uint8_t)(ci.dst & 0x70u);
        if ((gotFlags & reqFlags) != reqFlags) return false;
    }
    return true;
}

static Value *lowerRhsBytecode(IRBuilder<> &B, const Sf4Dag128 &rule, Value *inputs[3], Type *I32Ty) {
    Value *regs[16];
    for (int i = 0; i < 16; ++i) regs[i] = nullptr;
    regs[0] = inputs[0];
    regs[1] = inputs[1] ? inputs[1] : inputs[0];
    regs[2] = inputs[2] ? inputs[2] : inputs[0];
    regs[14] = ConstantInt::get(I32Ty, rule.rhs_imm0);
    regs[15] = ConstantInt::get(I32Ty, 1u);

    Value *last = regs[0];
    for (uint32_t i = 0u; i < rule.rhs_nops && i < 10u; ++i) {
        const Sf4Inst4 &ins = rule.rhs_ops[i];
        Value *a = regs[ins.s0 & 15u];
        Value *b = regs[ins.s1 & 15u];
        if (!a) return nullptr;
        Value *v = nullptr;
        switch (ins.op) {
            case SF4_OP_NOP:    v = a; break;
            case SF4_OP_ADD:    v = B.CreateAdd(a, b, "sf4.add"); break;
            case SF4_OP_SUB:    v = B.CreateSub(a, b, "sf4.sub"); break;
            case SF4_OP_AND:    v = B.CreateAnd(a, b, "sf4.and"); break;
            case SF4_OP_OR:     v = B.CreateOr(a, b, "sf4.or"); break;
            case SF4_OP_XOR:    v = B.CreateXor(a, b, "sf4.xor"); break;
            case SF4_OP_SHL:    v = B.CreateShl(a, B.CreateAnd(b, ConstantInt::get(I32Ty, 31u)), "sf4.shl"); break;
            case SF4_OP_LSHR:   v = B.CreateLShr(a, B.CreateAnd(b, ConstantInt::get(I32Ty, 31u)), "sf4.lshr"); break;
            case SF4_OP_ASHR:   v = B.CreateAShr(a, B.CreateAnd(b, ConstantInt::get(I32Ty, 31u)), "sf4.ashr"); break;
            case SF4_OP_NOT:    v = B.CreateNot(a, "sf4.not"); break;
            case SF4_OP_NEG:    v = B.CreateNeg(a, "sf4.neg"); break;
            case SF4_OP_ANDN:   v = B.CreateAnd(B.CreateNot(a), b, "sf4.andn"); break;
            case SF4_OP_ADD1:   v = B.CreateAdd(a, ConstantInt::get(I32Ty, 1u), "sf4.add1"); break;
            case SF4_OP_SUB1:   v = B.CreateSub(a, ConstantInt::get(I32Ty, 1u), "sf4.sub1"); break;
            case SF4_OP_SHL1:   v = B.CreateShl(a, ConstantInt::get(I32Ty, 1u), "sf4.shl1"); break;
            case SF4_OP_LSHR1:  v = B.CreateLShr(a, ConstantInt::get(I32Ty, 1u), "sf4.lshr1"); break;
            case SF4_OP_LSHR31: v = B.CreateLShr(a, ConstantInt::get(I32Ty, 31u), "sf4.lshr31"); break;
            case SF4_OP_ASHR31: v = B.CreateAShr(a, ConstantInt::get(I32Ty, 31u), "sf4.ashr31"); break;
            case SF4_OP_MUL:    v = B.CreateMul(a, b, "sf4.mul"); break;
            default:            return nullptr;
        }
        uint8_t dr = SF4_DST_REG(ins.dst);
        if (dr >= 3u && dr <= 13u) regs[dr] = v;
        last = v;
    }
    return last;
}

class SoftForgeApplyPass : public PassInfoMixin<SoftForgeApplyPass> {
public:
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        const char *inPath = std::getenv("SF4_RULES_IN");
        if (!inPath || !inPath[0]) inPath = "bin/sf4_verified_rules.hwm1";

        Sf4Hwm1RuleTable8K rt;
        int fd = ::open(inPath, O_RDONLY);
        if (fd < 0) {
            report_fatal_error(Twine("[SoftForgeApplyPass] FATAL: cannot open rule table ") + inPath);
        }
        ssize_t got = ::read(fd, &rt, sizeof(rt));
        ::close(fd);
        if (got != (ssize_t)sizeof(rt) || !sf4_ruletable_verify(&rt)) {
            report_fatal_error(Twine("[SoftForgeApplyPass] FATAL: HWM1 Pass-H MAC32 verification FAILED (tamper detected!) on ") + inPath);
        }

        uint32_t totalRewrites = 0u;
        uint32_t alive2Rewrites = 0u;
        uint32_t opsSaved = 0u;

        for (Function &F : M) {
            if (F.isDeclaration()) continue;
            bool changed = true;
            while (changed) {
                changed = false;
                for (BasicBlock &BB : F) {
                    std::vector<Instruction *> insts;
                    for (Instruction &I : BB) insts.push_back(&I);
                    /* Scan bottom-up so larger outer DAGs match before sub-DAGs */
                    for (auto it = insts.rbegin(); it != insts.rend(); ++it) {
                        Instruction *Root = *it;
                        if (Root->use_empty()) continue;
                        sf4::ExtractedSlice sl;
                        if (!sf4::extractSliceFromRoot(Root, sl, 6u)) continue;

                        for (uint32_t r = 0u; r < rt.rule_count; ++r) {
                            if (!matchesRuleExactly(sl.dag, rt.rules[r])) continue;
                            IRBuilder<> Builder(Root);
                            Value *rep = lowerRhsBytecode(Builder, rt.rules[r], sl.inputs, Root->getType());
                            if (!rep) continue;
                            Root->replaceAllUsesWith(rep);
                            totalRewrites++;
                            if (rt.rules[r].alive2_flags & (SF4_ALIVE2_NSW | SF4_ALIVE2_NUW | SF4_ALIVE2_EXACT)) {
                                alive2Rewrites++;
                            }
                            uint32_t effRhs = (rt.rules[r].rhs_nops == 1u && rt.rules[r].rhs_ops[0].op == SF4_OP_NOP)
                                              ? 0u : (uint32_t)rt.rules[r].rhs_nops;
                            if (sl.dag.lhs_nops > effRhs) opsSaved += (sl.dag.lhs_nops - effRhs);
                            /* Recursively erase newly dead instructions in the matched slice */
                            for (int k = (int)sl.numNodes - 1; k >= 0; --k) {
                                if (sl.nodes[k] && sl.nodes[k]->use_empty() && sl.nodes[k]->getParent()) {
                                    sl.nodes[k]->eraseFromParent();
                                }
                            }
                            changed = true;
                            break;
                        }
                        if (changed) break;
                    }
                    if (changed) break;
                }
            }
        }

        errs() << "[SoftForgeApplyPass] module=" << M.getName()
               << " rules_loaded=" << rt.rule_count
               << " rewrites_applied=" << totalRewrites
               << " alive2_rewrites=" << alive2Rewrites
               << " ir_ops_saved=" << opsSaved << "\n";
        return totalRewrites ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION, "SoftForgeApplyPass", "4.0",
        [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM, ArrayRef<PassBuilder::PipelineElement>) {
                    if (Name == "softforge-apply") {
                        MPM.addPass(SoftForgeApplyPass());
                        return true;
                    }
                    return false;
                }
            );
        }
    };
}
