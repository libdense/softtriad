/*
 * SoftForge-Opt v4 ("Athanor") — Pillar 1A: Data-Driven LLVM-19 DAG Extractor Pass
 *
 * Walks arbitrary LLVM-19 IR modules, extracts deduplicated canonical N6 integer
 * SSA DAG slices (with exact per-instruction nsw/nuw/exact Alive2 flags), and
 * seals them into an authenticated 8 KiB Highwayman HWM1 rule table.
 */

#include "SoftForgeDagExtract.h"

#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

using namespace llvm;

namespace {

static bool readTableIfExists(const char *path, Sf4Hwm1RuleTable8K &rt) {
    int fd = ::open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t got = ::read(fd, &rt, sizeof(rt));
    ::close(fd);
    if (got != (ssize_t)sizeof(rt)) return false;
    return sf4_ruletable_verify(&rt) != 0;
}

static bool writeTable(const char *path, const Sf4Hwm1RuleTable8K &rt) {
    int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    ssize_t put = ::write(fd, &rt, sizeof(rt));
    ::close(fd);
    return put == (ssize_t)sizeof(rt);
}

static bool sameDagAndFlags(const Sf4Dag128 &a, const Sf4Dag128 &b) {
    if (a.dag_sig64 != b.dag_sig64 || a.lhs_nops != b.lhs_nops || a.lhs_imm0 != b.lhs_imm0) return false;
    for (uint32_t i = 0u; i < a.lhs_nops; ++i) {
        if (a.lhs_ops[i].op != b.lhs_ops[i].op || a.lhs_ops[i].dst != b.lhs_ops[i].dst ||
            a.lhs_ops[i].s0 != b.lhs_ops[i].s0 || a.lhs_ops[i].s1 != b.lhs_ops[i].s1) return false;
    }
    return true;
}

class SoftForgeExtractPass : public PassInfoMixin<SoftForgeExtractPass> {
public:
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        const char *outPath = std::getenv("SF4_EXTRACT_OUT");
        if (!outPath || !outPath[0]) outPath = "bin/sf4_extracted_dags.hwm1";

        Sf4Hwm1RuleTable8K rt;
        if (!readTableIfExists(outPath, rt)) {
            std::memset(&rt, 0, sizeof(rt));
            rt.magic = SF4_HWM1_RULE_MAGIC;
            rt.version = 4u;
            rt.rule_count = 0u;
        }

        uint32_t added = 0u;
        uint32_t scanned = 0u;
        for (Function &F : M) {
            if (F.isDeclaration()) continue;
            for (BasicBlock &BB : F) {
                for (Instruction &I : BB) {
                    /* Extract roots with 3..6 ops first (high optimization payoff), plus 2-op exact/nsw/nuw */
                    sf4::ExtractedSlice sl;
                    if (!sf4::extractSliceFromRoot(&I, sl, 6u)) continue;
                    scanned++;
                    if (sl.dag.lhs_nops < 3u && sl.dag.alive2_flags == 0u) continue;
                    /* Prefer root instructions (return values or non-internal uses) to avoid fragment spam */
                    bool isRoot = false;
                    for (const User *U : I.users()) {
                        if (isa<ReturnInst>(U) || isa<StoreInst>(U) || isa<CallBase>(U) || isa<PHINode>(U)) {
                            isRoot = true; break;
                        }
                    }
                    if (!isRoot && sl.dag.lhs_nops < 4u) continue;

                    bool dup = false;
                    for (uint32_t r = 0u; r < rt.rule_count; ++r) {
                        if (sameDagAndFlags(rt.rules[r], sl.dag)) { dup = true; break; }
                    }
                    if (!dup && rt.rule_count < SF4_MAX_RULES) {
                        sl.dag.rule_id = rt.rule_count;
                        rt.rules[rt.rule_count++] = sl.dag;
                        added++;
                    }
                }
            }
        }

        sf4_ruletable_seal(&rt);
        if (!writeTable(outPath, rt)) {
            errs() << "[SoftForgeExtractPass] ERROR: failed writing " << outPath << "\n";
        } else {
            errs() << "[SoftForgeExtractPass] module=" << M.getName()
                   << " scanned=" << scanned << " added=" << added
                   << " total_unique_dags=" << rt.rule_count << "\n";
        }
        return PreservedAnalyses::all();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION, "SoftForgeExtractPass", "4.0",
        [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM, ArrayRef<PassBuilder::PipelineElement>) {
                    if (Name == "softforge-extract") {
                        MPM.addPass(SoftForgeExtractPass());
                        return true;
                    }
                    return false;
                }
            );
        }
    };
}
