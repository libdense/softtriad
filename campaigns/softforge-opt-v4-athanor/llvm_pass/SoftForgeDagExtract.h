#ifndef SOFTFORGE_DAG_EXTRACT_H
#define SOFTFORGE_DAG_EXTRACT_H

#include "../include/softforge_v4.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Operator.h"

#include <cstring>

namespace sf4 {

static inline bool isSupportedI32Op(const llvm::Instruction *I, uint8_t &opOut, uint8_t &pflagsOut,
                                    bool &unaryConstNeg1, bool &unaryZeroSub) {
    unaryConstNeg1 = false;
    unaryZeroSub = false;
    pflagsOut = 0u;
    if (!I->getType()->isIntegerTy(32)) return false;
    auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(I);
    if (!BO) return false;

    if (auto *OBO = llvm::dyn_cast<llvm::OverflowingBinaryOperator>(I)) {
        if (OBO->hasNoSignedWrap())   pflagsOut |= SF4_DST_NSW;
        if (OBO->hasNoUnsignedWrap()) pflagsOut |= SF4_DST_NUW;
    }
    if (auto *PEO = llvm::dyn_cast<llvm::PossiblyExactOperator>(I)) {
        if (PEO->isExact()) pflagsOut |= SF4_DST_EXACT;
    }

    switch (BO->getOpcode()) {
        case llvm::Instruction::Add:  opOut = SF4_OP_ADD;  return true;
        case llvm::Instruction::Sub: {
            if (auto *C0 = llvm::dyn_cast<llvm::ConstantInt>(BO->getOperand(0))) {
                if (C0->isZero()) { opOut = SF4_OP_NEG; unaryZeroSub = true; return true; }
            }
            opOut = SF4_OP_SUB;
            return true;
        }
        case llvm::Instruction::And:  opOut = SF4_OP_AND;  return true;
        case llvm::Instruction::Or:   opOut = SF4_OP_OR;   return true;
        case llvm::Instruction::Xor: {
            if (auto *C1 = llvm::dyn_cast<llvm::ConstantInt>(BO->getOperand(1))) {
                if (C1->isMinusOne()) { opOut = SF4_OP_NOT; unaryConstNeg1 = true; return true; }
            }
            opOut = SF4_OP_XOR;
            return true;
        }
        case llvm::Instruction::Shl:  opOut = SF4_OP_SHL;  return true;
        case llvm::Instruction::LShr: opOut = SF4_OP_LSHR; return true;
        case llvm::Instruction::AShr: opOut = SF4_OP_ASHR; return true;
        case llvm::Instruction::Mul:  opOut = SF4_OP_MUL;  return true;
        default: return false;
    }
}

struct ExtractedSlice {
    Sf4Dag128 dag;
    llvm::Value *inputs[3];
    llvm::Instruction *nodes[10];
    uint32_t numNodes;
};

/*
 * Generic backward-slice DAG extractor for LLVM-19 SSA i32 instructions.
 * Produces a canonical topological Sf4Dag128 with up to 10 ops, <= 3 external inputs,
 * <= 1 non-1 immediate constant, and exact per-instruction nsw/nuw/exact Alive2 flags.
 */
static inline bool extractSliceFromRoot(llvm::Instruction *Root, ExtractedSlice &Out, uint32_t maxOps = 6u) {
    std::memset(&Out.dag, 0, sizeof(Out.dag));
    Out.inputs[0] = Out.inputs[1] = Out.inputs[2] = nullptr;
    Out.numNodes = 0u;

    uint8_t dummyOp = 0u, dummyPf = 0u;
    bool uNeg1 = false, uZeroSub = false;
    if (!isSupportedI32Op(Root, dummyOp, dummyPf, uNeg1, uZeroSub)) return false;

    llvm::BasicBlock *BB = Root->getParent();
    llvm::Instruction *order[10];
    uint32_t orderCount = 0u;
    llvm::Value *extIn[3] = { nullptr, nullptr, nullptr };
    uint32_t extCount = 0u;
    bool hasImm0 = false;
    uint32_t imm0 = 0u;

    /* Recursive post-order DFS with depth/size cap */
    struct Builder {
        llvm::BasicBlock *BB;
        llvm::Instruction **order;
        uint32_t &orderCount;
        llvm::Value **extIn;
        uint32_t &extCount;
        bool &hasImm0;
        uint32_t &imm0;
        uint32_t maxOps;
        bool failed;

        int findNode(llvm::Value *V) const {
            for (uint32_t i = 0u; i < orderCount; ++i) {
                if (order[i] == V) return (int)i;
            }
            return -1;
        }
        int getOrAddExt(llvm::Value *V) {
            for (uint32_t i = 0u; i < extCount; ++i) {
                if (extIn[i] == V) return (int)i;
            }
            if (extCount >= 3u) { failed = true; return -1; }
            extIn[extCount] = V;
            return (int)(extCount++);
        }
        uint8_t visit(llvm::Value *V, uint32_t depth) {
            if (failed) return 0u;
            if (auto *CI = llvm::dyn_cast<llvm::ConstantInt>(V)) {
                uint32_t c = (uint32_t)CI->getZExtValue();
                if (c == 1u) return 15u;
                if (!hasImm0) { hasImm0 = true; imm0 = c; return 14u; }
                if (imm0 == c) return 14u;
                failed = true;
                return 0u;
            }
            auto *I = llvm::dyn_cast<llvm::Instruction>(V);
            uint8_t op = 0u, pf = 0u;
            bool neg1 = false, zsub = false;
            if (I && I->getParent() == BB && depth < 5u && isSupportedI32Op(I, op, pf, neg1, zsub)) {
                int existing = findNode(I);
                if (existing >= 0) return (uint8_t)(3u + existing);
                if (orderCount >= maxOps) {
                    /* Treat sub-expression as external input if slice cap reached */
                    int idx = getOrAddExt(V);
                    return (idx >= 0) ? (uint8_t)idx : 0u;
                }
                if (neg1) {
                    visit(I->getOperand(0), depth + 1u);
                } else if (zsub) {
                    visit(I->getOperand(1), depth + 1u);
                } else {
                    visit(I->getOperand(0), depth + 1u);
                    visit(I->getOperand(1), depth + 1u);
                }
                if (failed) return 0u;
                if (orderCount >= maxOps) { failed = true; return 0u; }
                int recheck = findNode(I);
                if (recheck >= 0) return (uint8_t)(3u + recheck);
                uint32_t slot = orderCount++;
                order[slot] = I;
                return (uint8_t)(3u + slot);
            }
            int idx = getOrAddExt(V);
            return (idx >= 0) ? (uint8_t)idx : 0u;
        }
    } B{ BB, order, orderCount, extIn, extCount, hasImm0, imm0, maxOps, false };

    B.visit(Root, 0u);
    if (B.failed || orderCount < 2u || orderCount > maxOps || extCount == 0u) return false;

    /* Emit Sf4Inst4 topological ops */
    uint32_t unionAlive2 = 0u;
    for (uint32_t i = 0u; i < orderCount; ++i) {
        llvm::Instruction *I = order[i];
        uint8_t op = 0u, pf = 0u;
        bool neg1 = false, zsub = false;
        isSupportedI32Op(I, op, pf, neg1, zsub);

        auto mapOp = [&](llvm::Value *V) -> uint8_t {
            if (auto *CI = llvm::dyn_cast<llvm::ConstantInt>(V)) {
                return ((uint32_t)CI->getZExtValue() == 1u) ? 15u : 14u;
            }
            for (uint32_t k = 0u; k < orderCount; ++k) {
                if (order[k] == V) return (uint8_t)(3u + k);
            }
            for (uint32_t k = 0u; k < extCount; ++k) {
                if (extIn[k] == V) return (uint8_t)k;
            }
            return 0u;
        };

        uint8_t s0 = 0u, s1 = 0u;
        if (neg1) {
            s0 = mapOp(I->getOperand(0));
            s1 = 0u;
        } else if (zsub) {
            s0 = mapOp(I->getOperand(1));
            s1 = 0u;
        } else {
            s0 = mapOp(I->getOperand(0));
            s1 = mapOp(I->getOperand(1));
            /* Canonicalize commutative operand order for N6 signature stability */
            if ((op == SF4_OP_ADD || op == SF4_OP_AND || op == SF4_OP_OR || op == SF4_OP_XOR || op == SF4_OP_MUL) && s0 > s1) {
                uint8_t tmp = s0; s0 = s1; s1 = tmp;
            }
        }

        /* Fold constant-1 shifts to SHL1 / LSHR1 where applicable for tighter matching */
        if (op == SF4_OP_SHL && s1 == 15u) { op = SF4_OP_SHL1; s1 = 0u; }
        else if (op == SF4_OP_LSHR && s1 == 15u) { op = SF4_OP_LSHR1; s1 = 0u; }

        if (pf & SF4_DST_NSW)   unionAlive2 |= SF4_ALIVE2_NSW;
        if (pf & SF4_DST_NUW)   unionAlive2 |= SF4_ALIVE2_NUW;
        if (pf & SF4_DST_EXACT) unionAlive2 |= SF4_ALIVE2_EXACT;

        Out.dag.lhs_ops[i].op  = op;
        Out.dag.lhs_ops[i].dst = (uint8_t)((3u + i) | pf);
        Out.dag.lhs_ops[i].s0  = s0;
        Out.dag.lhs_ops[i].s1  = s1;
        Out.nodes[i] = I;
    }

    Out.dag.lhs_nops = (uint8_t)orderCount;
    Out.dag.num_inputs = (uint8_t)extCount;
    Out.dag.bit_width = 32u;
    Out.dag.lhs_imm0 = imm0;
    Out.dag.alive2_flags = unionAlive2;
    Out.dag.lhs_mca_q4 = (uint16_t)(orderCount * 16u);
    Out.dag.dag_sig64 = sf4_dag_canonical_sig(Out.dag.lhs_ops, orderCount, imm0);
    Out.numNodes = orderCount;
    for (uint32_t k = 0u; k < extCount; ++k) Out.inputs[k] = extIn[k];
    return true;
}

} // namespace sf4

#endif /* SOFTFORGE_DAG_EXTRACT_H */
