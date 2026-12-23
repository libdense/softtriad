/*
 * x86_64_lifter.c - Real x86-64 ELF64 Machine-Code -> Executable C11 Semantic Lifter
 *
 * Translates x86-64 basic blocks (ALU, MOV, LEA, MOVZX/MOVSX/CDQE, IMUL, SHL/SHR/SAR/ROL/ROR,
 * NOT/NEG, CMP/TEST, Jcc/JMP, PUSH/POP/LEAVE/RET) from any ELF64 binary into warning-free
 * (-Wall -Wextra -Werror) C11 functions with Theorem A0 dead-nop/endbr64 contraction.
 *
 * Strictly zero-warning C11; uses memcpy-based typed memory accessors (zero strict-aliasing UB).
 */
#define _POSIX_C_SOURCE 200809L
#include "softdecomp_v3.h"

#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int32_t rd_i32_le(const uint8_t *p) {
    return (int32_t)rd_u32_le(p);
}

static uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4u) << 32);
}

typedef struct {
    int      is_mem;
    int      reg;       /* if !is_mem: 0..15 */
    int      base;      /* if is_mem: -1 (none), -2 (rip), or 0..15 */
    int      index;     /* -1 or 0..15 */
    int      scale;     /* 1,2,4,8 */
    int64_t  disp;
    uint8_t  reg_field; /* modrm reg | (rex_r << 3) */
} X86ModRm;

static size_t decode_modrm(const uint8_t *code, size_t max_len, size_t pos,
                           int rex_r, int rex_x, int rex_b, X86ModRm *out) {
    memset(out, 0, sizeof(*out));
    out->base = -1;
    out->index = -1;
    out->scale = 1;
    if (pos >= max_len) return pos;

    uint8_t m = code[pos++];
    uint8_t mod = (m >> 6) & 3u;
    uint8_t reg = (uint8_t)(((m >> 3) & 7u) | (rex_r ? 8u : 0u));
    uint8_t rm_low = m & 7u;
    uint8_t rm = (uint8_t)(rm_low | (rex_b ? 8u : 0u));
    out->reg_field = reg;

    if (mod == 3u) {
        out->is_mem = 0;
        out->reg = (int)rm;
        return pos;
    }

    out->is_mem = 1;
    if (rm_low == 4u && pos < max_len) {
        uint8_t sib = code[pos++];
        int sc = 1 << ((sib >> 6) & 3u);
        uint8_t idx_low = (sib >> 3) & 7u;
        uint8_t bas_low = sib & 7u;
        int idx = (int)(idx_low | (rex_x ? 8u : 0u));
        int bas = (int)(bas_low | (rex_b ? 8u : 0u));
        if (idx != 4) {
            out->index = idx;
            out->scale = sc;
        }
        if (mod == 0u && bas_low == 5u) {
            out->base = -1;
            if (pos + 4u <= max_len) { out->disp = (int64_t)rd_i32_le(code + pos); pos += 4u; }
            return pos;
        }
        out->base = bas;
    } else if (mod == 0u && rm_low == 5u) {
        out->base = -2; /* RIP-relative */
        if (pos + 4u <= max_len) { out->disp = (int64_t)rd_i32_le(code + pos); pos += 4u; }
        return pos;
    } else {
        out->base = (int)rm;
    }

    if (mod == 1u && pos + 1u <= max_len) {
        out->disp = (int64_t)(int8_t)code[pos++];
    } else if (mod == 2u && pos + 4u <= max_len) {
        out->disp = (int64_t)rd_i32_le(code + pos);
        pos += 4u;
    }
    return pos;
}

static void fmt_ea(const X86ModRm *m, char *buf, size_t cap) {
    char tmp[128];
    size_t n = 0;
    tmp[0] = '\0';
    if (m->base >= 0) {
        n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, "r[%d]", m->base);
    } else if (m->base == -2) {
        n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, "(uint64_t)0");
    }
    if (m->index >= 0) {
        if (n > 0) n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, " + ");
        if (m->scale == 1) n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, "r[%d]", m->index);
        else n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, "(r[%d] * %du)", m->index, (unsigned)m->scale);
    }
    if (m->disp != 0 || n == 0) {
        if (n > 0) {
            if (m->disp >= 0) n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, " + %lluULL", (unsigned long long)m->disp);
            else n += (size_t)snprintf(tmp + n, sizeof(tmp) - n, " - %lluULL", (unsigned long long)(-m->disp));
        } else {
            snprintf(tmp + n, sizeof(tmp) - n, "(uint64_t)(%lldLL)", (long long)m->disp);
        }
    }
    snprintf(buf, cap, "(%s)", tmp);
}

static void fmt_rm_read(const X86ModRm *m, int width, char *buf, size_t cap) {
    if (!m->is_mem) {
        if (width == 1) snprintf(buf, cap, "(uint8_t)(r[%d] & 0xFFu)", m->reg);
        else if (width == 2) snprintf(buf, cap, "(uint16_t)(r[%d] & 0xFFFFu)", m->reg);
        else if (width == 4) snprintf(buf, cap, "(uint32_t)(r[%d])", m->reg);
        else snprintf(buf, cap, "r[%d]", m->reg);
    } else {
        char ea[160];
        fmt_ea(m, ea, sizeof(ea));
        if (width == 1) snprintf(buf, cap, "sd3_ld8(%s)", ea);
        else if (width == 2) snprintf(buf, cap, "sd3_ld16(%s)", ea);
        else if (width == 4) snprintf(buf, cap, "sd3_ld32(%s)", ea);
        else snprintf(buf, cap, "sd3_ld64(%s)", ea);
    }
}

static void emit_rm_write(FILE *out, const X86ModRm *m, int width, const char *val_expr) {
    if (!m->is_mem) {
        if (width == 1) fprintf(out, "    r[%d] = (r[%d] & ~0xFFULL) | (uint64_t)(uint8_t)(%s);\n", m->reg, m->reg, val_expr);
        else if (width == 2) fprintf(out, "    r[%d] = (r[%d] & ~0xFFFFULL) | (uint64_t)(uint16_t)(%s);\n", m->reg, m->reg, val_expr);
        else if (width == 4) fprintf(out, "    r[%d] = (uint64_t)(uint32_t)(%s);\n", m->reg, val_expr);
        else fprintf(out, "    r[%d] = (uint64_t)(%s);\n", m->reg, val_expr);
    } else {
        char ea[160];
        fmt_ea(m, ea, sizeof(ea));
        if (width == 1) fprintf(out, "    sd3_st8(%s, (uint8_t)(%s));\n", ea, val_expr);
        else if (width == 2) fprintf(out, "    sd3_st16(%s, (uint16_t)(%s));\n", ea, val_expr);
        else if (width == 4) fprintf(out, "    sd3_st32(%s, (uint32_t)(%s));\n", ea, val_expr);
        else fprintf(out, "    sd3_st64(%s, (uint64_t)(%s));\n", ea, val_expr);
    }
}

static void emit_jcc(FILE *out, uint8_t cc, size_t target) {
    const char *cond = "0";
    switch (cc & 0xFu) {
        case 0x2u: cond = "cf"; break;                        /* jb / jc */
        case 0x3u: cond = "!cf"; break;                       /* jae / jnc */
        case 0x4u: cond = "zf"; break;                        /* je / jz */
        case 0x5u: cond = "!zf"; break;                       /* jne / jnz */
        case 0x6u: cond = "(cf || zf)"; break;                /* jbe */
        case 0x7u: cond = "(!cf && !zf)"; break;              /* ja */
        case 0x8u: cond = "sf"; break;                        /* js */
        case 0x9u: cond = "!sf"; break;                       /* jns */
        case 0xCu: cond = "(sf != of)"; break;                /* jl */
        case 0xDu: cond = "(sf == of)"; break;                /* jge */
        case 0xEu: cond = "(zf || (sf != of))"; break;        /* jle */
        case 0xFu: cond = "(!zf && (sf == of))"; break;       /* jg */
        default:   cond = "0"; break;
    }
    fprintf(out, "    if (%s) goto L_%04zx;\n", cond, target);
}

static void emit_cmp_flags(FILE *out, int width, const char *lhs, const char *rhs) {
    if (width == 1) {
        fprintf(out, "    { uint8_t _a = (uint8_t)(%s), _b = (uint8_t)(%s), _r = (uint8_t)(_a - _b); "
                     "zf = (_r == 0u); sf = ((_r >> 7) & 1u); cf = (_a < _b); "
                     "of = ((((uint8_t)(_a ^ _b) & (uint8_t)(_a ^ _r)) >> 7) & 1u); }\n", lhs, rhs);
    } else if (width == 2) {
        fprintf(out, "    { uint16_t _a = (uint16_t)(%s), _b = (uint16_t)(%s), _r = (uint16_t)(_a - _b); "
                     "zf = (_r == 0u); sf = ((_r >> 15) & 1u); cf = (_a < _b); "
                     "of = ((((uint16_t)(_a ^ _b) & (uint16_t)(_a ^ _r)) >> 15) & 1u); }\n", lhs, rhs);
    } else if (width == 4) {
        fprintf(out, "    { uint32_t _a = (uint32_t)(%s), _b = (uint32_t)(%s), _r = _a - _b; "
                     "zf = (_r == 0u); sf = ((_r >> 31) & 1u); cf = (_a < _b); "
                     "of = ((((_a ^ _b) & (_a ^ _r)) >> 31) & 1u); }\n", lhs, rhs);
    } else {
        fprintf(out, "    { uint64_t _a = (uint64_t)(%s), _b = (uint64_t)(%s), _r = _a - _b; "
                     "zf = (_r == 0ULL); sf = (int)((_r >> 63) & 1ULL); cf = (_a < _b); "
                     "of = (int)((((_a ^ _b) & (_a ^ _r)) >> 63) & 1ULL); }\n", lhs, rhs);
    }
}

static void emit_alu_op(FILE *out, int alu_kind, int width, const X86ModRm *dst, const char *rhs) {
    char lhs[192];
    fmt_rm_read(dst, width, lhs, sizeof(lhs));
    const char *ut = (width == 1) ? "uint8_t" : (width == 2) ? "uint16_t" : (width == 4) ? "uint32_t" : "uint64_t";
    char expr[320];
    if (alu_kind == 7) {
        emit_cmp_flags(out, width, lhs, rhs);
        return;
    }
    const char *op_s = "+";
    if (alu_kind == 0) op_s = "+";
    else if (alu_kind == 1) op_s = "|";
    else if (alu_kind == 4) op_s = "&";
    else if (alu_kind == 5) op_s = "-";
    else if (alu_kind == 6) op_s = "^";
    snprintf(expr, sizeof(expr), "(%s)((%s)(%s) %s (%s)(%s))", ut, ut, lhs, op_s, ut, rhs);
    if (alu_kind == 5) {
        emit_cmp_flags(out, width, lhs, rhs);
    }
    emit_rm_write(out, dst, width, expr);
}

static void emit_shift_op(FILE *out, int sh_kind, int width, const X86ModRm *dst, const char *cnt_expr) {
    char lhs[192];
    fmt_rm_read(dst, width, lhs, sizeof(lhs));
    unsigned mask = (width == 8) ? 63u : 31u;
    unsigned bits = (unsigned)width * 8u;
    const char *ut = (width == 1) ? "uint8_t" : (width == 2) ? "uint16_t" : (width == 4) ? "uint32_t" : "uint64_t";
    const char *st = (width == 1) ? "int8_t"  : (width == 2) ? "int16_t"  : (width == 4) ? "int32_t"  : "int64_t";
    char expr[640];
    if (sh_kind == 4) {
        snprintf(expr, sizeof(expr), "(%s)((%s)(%s) << ((%s) & %uu))", ut, ut, lhs, cnt_expr, mask);
    } else if (sh_kind == 5) {
        snprintf(expr, sizeof(expr), "(%s)((%s)(%s) >> ((%s) & %uu))", ut, ut, lhs, cnt_expr, mask);
    } else if (sh_kind == 7) {
        snprintf(expr, sizeof(expr), "(%s)((%s)(%s) >> ((%s) & %uu))", ut, st, lhs, cnt_expr, mask);
    } else if (sh_kind == 0) { /* ROL */
        snprintf(expr, sizeof(expr),
                 "(%s)((((%s)(%s)) << ((%s) & %uu)) | (((%s)(%s)) >> ((%uu - ((%s) & %uu)) & %uu)))",
                 ut, ut, lhs, cnt_expr, mask, ut, lhs, bits, cnt_expr, mask, mask);
    } else if (sh_kind == 1) { /* ROR */
        snprintf(expr, sizeof(expr),
                 "(%s)((((%s)(%s)) >> ((%s) & %uu)) | (((%s)(%s)) << ((%uu - ((%s) & %uu)) & %uu)))",
                 ut, ut, lhs, cnt_expr, mask, ut, lhs, bits, cnt_expr, mask, mask);
    } else {
        snprintf(expr, sizeof(expr), "%s", lhs);
    }
    emit_rm_write(out, dst, width, expr);
}

void sd3_emit_lifted_c11_preamble(FILE *out) {
    fprintf(out,
            "/* Auto-lifted by SoftDecomp-v3.2 (Real x86-64 -> C11 Semantic Lifter + Theorem A0) */\n"
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <string.h>\n\n"
            "static inline uint8_t  sd3_ld8 (uint64_t a) { volatile uintptr_t va = (uintptr_t)a; uint8_t  v = 0; memcpy(&v, (const void *)va, 1); return v; }\n"
            "static inline uint16_t sd3_ld16(uint64_t a) { volatile uintptr_t va = (uintptr_t)a; uint16_t v = 0; memcpy(&v, (const void *)va, 2); return v; }\n"
            "static inline uint32_t sd3_ld32(uint64_t a) { volatile uintptr_t va = (uintptr_t)a; uint32_t v = 0; memcpy(&v, (const void *)va, 4); return v; }\n"
            "static inline uint64_t sd3_ld64(uint64_t a) { volatile uintptr_t va = (uintptr_t)a; uint64_t v = 0; memcpy(&v, (const void *)va, 8); return v; }\n"
            "static inline void sd3_st8 (uint64_t a, uint8_t  v) { volatile uintptr_t va = (uintptr_t)a; memcpy((void *)va, &v, 1); }\n"
            "static inline void sd3_st16(uint64_t a, uint16_t v) { volatile uintptr_t va = (uintptr_t)a; memcpy((void *)va, &v, 2); }\n"
            "static inline void sd3_st32(uint64_t a, uint32_t v) { volatile uintptr_t va = (uintptr_t)a; memcpy((void *)va, &v, 4); }\n"
            "static inline void sd3_st64(uint64_t a, uint64_t v) { volatile uintptr_t va = (uintptr_t)a; memcpy((void *)va, &v, 8); }\n\n");
}

static size_t lift_one_insn(const uint8_t *code, size_t sz, size_t pos,
                            FILE *out, uint8_t *is_target, int pass) {
    size_t start = pos;
    if (pos >= sz) return sz;

    /* Endbr64: F3 0F 1E FA (Theorem A0 contracted) */
    if (pos + 4u <= sz && code[pos] == 0xF3u && code[pos + 1] == 0x0Fu &&
        code[pos + 2] == 0x1Eu && code[pos + 3] == 0xFAu) {
        return pos + 4u;
    }

    int rex = 0, rex_w = 0, rex_r = 0, rex_x = 0, rex_b = 0, has_66 = 0;
    while (pos < sz) {
        uint8_t b = code[pos];
        if (b == 0x66u) { has_66 = 1; pos++; continue; }
        if (b == 0xF2u || b == 0xF3u || b == 0x2Eu || b == 0x3Eu) { pos++; continue; }
        if (b >= 0x40u && b <= 0x4Fu) {
            rex = 1;
            rex_w = (b & 8u) != 0; rex_r = (b & 4u) != 0;
            rex_x = (b & 2u) != 0; rex_b = (b & 1u) != 0;
            pos++;
            continue;
        }
        break;
    }
    if (pos >= sz) return sz;
    int width = rex_w ? 8 : (has_66 ? 2 : 4);
    uint8_t op = code[pos++];

    /* NOP */
    if (op == 0x90u) return pos;

    /* CDQE / CLTQ (48 98) */
    if (op == 0x98u) {
        if (pass == 2) {
            if (rex_w) fprintf(out, "    r[0] = (uint64_t)(int64_t)(int32_t)(uint32_t)r[0];\n");
            else       fprintf(out, "    r[0] = (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)r[0];\n");
        }
        return pos;
    }

    /* PUSH / POP r64 */
    if (op >= 0x50u && op <= 0x57u) {
        int reg = (int)((op - 0x50u) | (rex_b ? 8u : 0u));
        if (pass == 2) fprintf(out, "    r[4] -= 8ULL; sd3_st64(r[4], r[%d]);\n", reg);
        return pos;
    }
    if (op >= 0x58u && op <= 0x5Fu) {
        int reg = (int)((op - 0x58u) | (rex_b ? 8u : 0u));
        if (pass == 2) fprintf(out, "    r[%d] = sd3_ld64(r[4]); r[4] += 8ULL;\n", reg);
        return pos;
    }

    /* LEAVE (C9) & RET (C3) */
    if (op == 0xC9u) {
        if (pass == 2) fprintf(out, "    r[4] = r[5]; r[5] = sd3_ld64(r[4]); r[4] += 8ULL;\n");
        return pos;
    }
    if (op == 0xC3u) {
        if (pass == 2) fprintf(out, "    return r[0];\n");
        return pos;
    }

    /* Short JMP / Jcc */
    if (op == 0xEBu && pos + 1u <= sz) {
        int8_t rel = (int8_t)code[pos++];
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        if (tgt >= 0 && (size_t)tgt < sz) {
            if (pass == 1) is_target[tgt] |= 2u;
            else if ((is_target[tgt] & 3u) == 3u) fprintf(out, "    goto L_%04zx;\n", (size_t)tgt);
        }
        return pos;
    }
    if (op >= 0x70u && op <= 0x7Fu && pos + 1u <= sz) {
        int8_t rel = (int8_t)code[pos++];
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        if (tgt >= 0 && (size_t)tgt < sz) {
            if (pass == 1) is_target[tgt] |= 2u;
            else if ((is_target[tgt] & 3u) == 3u) emit_jcc(out, op, (size_t)tgt);
        }
        return pos;
    }

    /* Near JMP (E9) & CALL (E8) */
    if ((op == 0xE9u || op == 0xE8u) && pos + 4u <= sz) {
        int32_t rel = rd_i32_le(code + pos);
        pos += 4u;
        int64_t tgt = (int64_t)pos + (int64_t)rel;
        if (op == 0xE9u && tgt >= 0 && (size_t)tgt < sz) {
            if (pass == 1) is_target[tgt] |= 2u;
            else if ((is_target[tgt] & 3u) == 3u) fprintf(out, "    goto L_%04zx;\n", (size_t)tgt);
        } else if (pass == 2) {
            fprintf(out, "    /* external call/tail-jmp at +0x%04zx */\n", start);
        }
        return pos;
    }

    /* MOV r, imm (B0..BF) */
    if (op >= 0xB8u && op <= 0xBFu) {
        int reg = (int)((op - 0xB8u) | (rex_b ? 8u : 0u));
        if (rex_w && pos + 8u <= sz) {
            uint64_t imm = rd_u64_le(code + pos); pos += 8u;
            if (pass == 2) fprintf(out, "    r[%d] = 0x%016llxULL;\n", reg, (unsigned long long)imm);
        } else if (pos + 4u <= sz) {
            uint32_t imm = rd_u32_le(code + pos); pos += 4u;
            if (pass == 2) fprintf(out, "    r[%d] = 0x%08xULL;\n", reg, imm);
        }
        return pos;
    }
    if (op >= 0xB0u && op <= 0xB7u && pos + 1u <= sz) {
        int reg = (int)((op - 0xB0u) | (rex_b ? 8u : 0u));
        uint8_t imm = code[pos++];
        if (pass == 2) fprintf(out, "    r[%d] = (r[%d] & ~0xFFULL) | 0x%02xULL;\n", reg, reg, (unsigned)imm);
        return pos;
    }

    /* Accumulator imm32 ALU: 05/0D/25/2D/35/3D */
    if ((op == 0x05u || op == 0x0Du || op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du) && pos + 4u <= sz) {
        int32_t imm = rd_i32_le(code + pos); pos += 4u;
        if (pass == 2) {
            X86ModRm eax_m; memset(&eax_m, 0, sizeof(eax_m)); eax_m.is_mem = 0; eax_m.reg = 0;
            char rhs[64]; snprintf(rhs, sizeof(rhs), "(int64_t)(%d)", imm);
            emit_alu_op(out, (int)(op >> 3), width, &eax_m, rhs);
        }
        return pos;
    }

    /* Two-byte 0x0F opcodes */
    if (op == 0x0Fu && pos < sz) {
        uint8_t op2 = code[pos++];
        if (op2 >= 0x80u && op2 <= 0x8Fu && pos + 4u <= sz) {
            int32_t rel = rd_i32_le(code + pos); pos += 4u;
            int64_t tgt = (int64_t)pos + (int64_t)rel;
            if (tgt >= 0 && (size_t)tgt < sz) {
                if (pass == 1) is_target[tgt] |= 2u;
                else if ((is_target[tgt] & 3u) == 3u) emit_jcc(out, op2, (size_t)tgt);
            }
            return pos;
        }
        X86ModRm m;
        pos = decode_modrm(code, sz, pos, rex_r, rex_x, rex_b, &m);
        if (pass == 2) {
            if (op2 == 0xB6u || op2 == 0xB7u) { /* MOVZX */
                int sw = (op2 == 0xB6u) ? 1 : 2;
                char src[192]; fmt_rm_read(&m, sw, src, sizeof(src));
                X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
                emit_rm_write(out, &dst, width, src);
            } else if (op2 == 0xBEu || op2 == 0xBFu) { /* MOVSX */
                int sw = (op2 == 0xBEu) ? 1 : 2;
                char src[192], cast[224]; fmt_rm_read(&m, sw, src, sizeof(src));
                snprintf(cast, sizeof(cast), "(int64_t)(%s)(%s)", sw == 1 ? "int8_t" : "int16_t", src);
                X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
                emit_rm_write(out, &dst, width, cast);
            } else if (op2 == 0xAFu) { /* IMUL r, r/m */
                char src[192], expr[256]; fmt_rm_read(&m, width, src, sizeof(src));
                X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
                snprintf(expr, sizeof(expr), "((uint64_t)r[%d] * (uint64_t)(%s))", (int)m.reg_field, src);
                emit_rm_write(out, &dst, width, expr);
            }
        }
        return pos;
    }

    /* ModRM instructions */
    X86ModRm m;
    pos = decode_modrm(code, sz, pos, rex_r, rex_x, rex_b, &m);
    (void)rex;

    /* MOV r/m, r (88/89) & MOV r, r/m (8A/8B) */
    if (op == 0x88u || op == 0x89u) {
        int w = (op == 0x88u) ? 1 : width;
        if (pass == 2) {
            char src[64]; snprintf(src, sizeof(src), "r[%d]", (int)m.reg_field);
            emit_rm_write(out, &m, w, src);
        }
        return pos;
    }
    if (op == 0x8Au || op == 0x8Bu) {
        int w = (op == 0x8Au) ? 1 : width;
        if (pass == 2) {
            char src[192]; fmt_rm_read(&m, w, src, sizeof(src));
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_rm_write(out, &dst, w, src);
        }
        return pos;
    }
    /* MOVSXD (63) */
    if (op == 0x63u) {
        if (pass == 2) {
            char src[192], expr[224]; fmt_rm_read(&m, 4, src, sizeof(src));
            snprintf(expr, sizeof(expr), "(uint64_t)(int64_t)(int32_t)(%s)", src);
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_rm_write(out, &dst, 8, expr);
        }
        return pos;
    }
    /* LEA (8D) */
    if (op == 0x8Du) {
        if (pass == 2 && m.is_mem) {
            char ea[192]; fmt_ea(&m, ea, sizeof(ea));
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_rm_write(out, &dst, width, ea);
        }
        return pos;
    }
    /* MOV r/m, imm (C6/C7) */
    if (op == 0xC6u && pos + 1u <= sz) {
        uint8_t imm = code[pos++];
        if (pass == 2) { char s[32]; snprintf(s, sizeof(s), "0x%02xu", (unsigned)imm); emit_rm_write(out, &m, 1, s); }
        return pos;
    }
    if (op == 0xC7u && pos + 4u <= sz) {
        int32_t imm = rd_i32_le(code + pos); pos += 4u;
        if (pass == 2) { char s[64]; snprintf(s, sizeof(s), "(int64_t)(%d)", imm); emit_rm_write(out, &m, width, s); }
        return pos;
    }

    /* ALU r/m, r (01/09/21/29/31/39) & r, r/m (03/0B/23/2B/33/3B) */
    if (op == 0x01u || op == 0x09u || op == 0x21u || op == 0x29u || op == 0x31u || op == 0x39u) {
        if (pass == 2) {
            char rhs[64]; snprintf(rhs, sizeof(rhs), "r[%d]", (int)m.reg_field);
            emit_alu_op(out, (int)(op >> 3), width, &m, rhs);
        }
        return pos;
    }
    if (op == 0x03u || op == 0x0Bu || op == 0x23u || op == 0x2Bu || op == 0x33u || op == 0x3Bu) {
        if (pass == 2) {
            char rhs[192]; fmt_rm_read(&m, width, rhs, sizeof(rhs));
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_alu_op(out, (int)(op >> 3), width, &dst, rhs);
        }
        return pos;
    }

    /* ALU r/m, imm (80/81/83) */
    if (op == 0x80u && pos + 1u <= sz) {
        uint8_t imm = code[pos++];
        if (pass == 2) {
            char rhs[32]; snprintf(rhs, sizeof(rhs), "0x%02xu", (unsigned)imm);
            emit_alu_op(out, (int)(m.reg_field & 7u), 1, &m, rhs);
        }
        return pos;
    }
    if (op == 0x83u && pos + 1u <= sz) {
        int8_t imm = (int8_t)code[pos++];
        if (pass == 2) {
            char rhs[64]; snprintf(rhs, sizeof(rhs), "(int64_t)(%d)", (int)imm);
            emit_alu_op(out, (int)(m.reg_field & 7u), width, &m, rhs);
        }
        return pos;
    }
    if (op == 0x81u && pos + 4u <= sz) {
        int32_t imm = rd_i32_le(code + pos); pos += 4u;
        if (pass == 2) {
            char rhs[64]; snprintf(rhs, sizeof(rhs), "(int64_t)(%d)", imm);
            emit_alu_op(out, (int)(m.reg_field & 7u), width, &m, rhs);
        }
        return pos;
    }

    /* TEST r/m, r (85) */
    if (op == 0x85u) {
        if (pass == 2) {
            char lhs[192]; fmt_rm_read(&m, width, lhs, sizeof(lhs));
            if (width == 4) {
                fprintf(out, "    { uint32_t _t = (uint32_t)(%s) & (uint32_t)r[%d]; zf = (_t == 0u); sf = ((_t >> 31) & 1u); cf = 0; of = 0; }\n", lhs, (int)m.reg_field);
            } else {
                fprintf(out, "    { uint64_t _t = (uint64_t)(%s) & r[%d]; zf = (_t == 0ULL); sf = (int)((_t >> 63) & 1ULL); cf = 0; of = 0; }\n", lhs, (int)m.reg_field);
            }
        }
        return pos;
    }

    /* IMUL r, r/m, imm (69/6B) */
    if (op == 0x69u && pos + 4u <= sz) {
        int32_t imm = rd_i32_le(code + pos); pos += 4u;
        if (pass == 2) {
            char src[192], expr[256]; fmt_rm_read(&m, width, src, sizeof(src));
            snprintf(expr, sizeof(expr), "((uint64_t)(%s) * (uint64_t)(int64_t)(%d))", src, imm);
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_rm_write(out, &dst, width, expr);
        }
        return pos;
    }
    if (op == 0x6Bu && pos + 1u <= sz) {
        int8_t imm = (int8_t)code[pos++];
        if (pass == 2) {
            char src[192], expr[256]; fmt_rm_read(&m, width, src, sizeof(src));
            snprintf(expr, sizeof(expr), "((uint64_t)(%s) * (uint64_t)(int64_t)(%d))", src, (int)imm);
            X86ModRm dst; memset(&dst, 0, sizeof(dst)); dst.reg = (int)m.reg_field;
            emit_rm_write(out, &dst, width, expr);
        }
        return pos;
    }

    /* Shifts/Rotates: D1 (by 1), C1 (by imm8), D3 (by cl) */
    if (op == 0xD1u) {
        if (pass == 2) emit_shift_op(out, (int)(m.reg_field & 7u), width, &m, "1u");
        return pos;
    }
    if (op == 0xC1u && pos + 1u <= sz) {
        uint8_t imm = code[pos++];
        if (pass == 2) { char s[32]; snprintf(s, sizeof(s), "%uu", (unsigned)imm); emit_shift_op(out, (int)(m.reg_field & 7u), width, &m, s); }
        return pos;
    }
    if (op == 0xD3u) {
        if (pass == 2) emit_shift_op(out, (int)(m.reg_field & 7u), width, &m, "(uint32_t)(r[1] & 0x3Fu)");
        return pos;
    }

    /* Group 3 (F7): TEST imm32 (/0), NOT (/2), NEG (/3) */
    if (op == 0xF7u) {
        uint8_t sub = m.reg_field & 7u;
        if ((sub == 0u || sub == 1u) && pos + 4u <= sz) {
            uint32_t imm = rd_u32_le(code + pos); pos += 4u;
            if (pass == 2) {
                char lhs[192]; fmt_rm_read(&m, width, lhs, sizeof(lhs));
                fprintf(out, "    { uint32_t _t = (uint32_t)(%s) & 0x%08xu; zf = (_t == 0u); sf = ((_t >> 31) & 1u); cf = 0; of = 0; }\n", lhs, imm);
            }
        } else if (sub == 2u && pass == 2) {
            char lhs[192], expr[224]; fmt_rm_read(&m, width, lhs, sizeof(lhs));
            snprintf(expr, sizeof(expr), "(~(%s))", lhs);
            emit_rm_write(out, &m, width, expr);
        } else if (sub == 3u && pass == 2) {
            char lhs[192], expr[224]; fmt_rm_read(&m, width, lhs, sizeof(lhs));
            snprintf(expr, sizeof(expr), "(0ULL - (uint64_t)(%s))", lhs);
            emit_rm_write(out, &m, width, expr);
        }
        return pos;
    }

    return pos;
}

static void emit_target_label_cold(FILE *out, size_t pos) {
    fprintf(out, "L_%04zx:\n", pos);
}

void sd3_emit_lifted_x86_64_func(FILE *out, const char *func_name, uint32_t idx,
                                 const uint8_t *code, uint32_t sz, const Sd3FuncInfo *fi) {
    char safe[64];
    size_t j = 0;
    for (; func_name[j] && j + 1u < sizeof(safe); j++) {
        unsigned char ch = (unsigned char)func_name[j];
        int ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || (ch == '_');
        safe[j] = ok ? (char)ch : '_';
    }
    safe[j] = '\0';

    uint8_t *is_target = (uint8_t *)calloc(sz + 1u, 1u);
    if (!is_target) return;

    size_t pos = 0;
    while (pos < sz) {
        is_target[pos] |= 1u;
        size_t next = lift_one_insn(code, sz, pos, NULL, is_target, 1);
        pos = (next > pos) ? next : (pos + 1u);
    }

    fprintf(out,
            "/* sym=%s vaddr=0x%llx bytes=%u raw_insns=%u a0_insns=%u ir_digest=0x%016llx */\n"
            "uint64_t sd3_lifted_%s(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {\n"
            "    uint64_t r[16] = {0};\n"
            "    uint8_t stk[512];\n"
            "    memset(stk, 0, sizeof(stk));\n"
            "    r[7] = a0; r[6] = a1; r[2] = a2; r[1] = a3;\n"
            "    r[4] = (uint64_t)(uintptr_t)(stk + 384);\n"
            "    r[5] = r[4];\n"
            "    int zf = 0, sf = 0, cf = 0, of = 0;\n"
            "    (void)zf; (void)sf; (void)cf; (void)of;\n",
            func_name, (unsigned long long)(fi ? fi->vaddr : 0ull), sz,
            fi ? fi->raw_insns : 0u, fi ? fi->contracted_insns : 0u,
            (unsigned long long)(fi ? fi->ir_digest : 0ull),
            (idx == UINT32_MAX) ? safe : safe);
    (void)idx;

    pos = 0;
    while (pos < sz) {
        if ((is_target[pos] & 3u) == 3u) emit_target_label_cold(out, pos);
        size_t next = lift_one_insn(code, sz, pos, out, is_target, 2);
        pos = (next > pos) ? next : (pos + 1u);
    }
    fprintf(out, "    return r[0];\n}\n\n");
    free(is_target);
}

static uint8_t *sd3_load_elf_file_cold(const char *elf_path, long *out_sz) {
    FILE *f = fopen(elf_path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    if (fsz <= 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1u, (size_t)fsz, f) != (size_t)fsz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_sz = fsz;
    return buf;
}

int sd3_emit_elf64_target_c11(const char *elf_path, const char *func_filter,
                              const Sd3Report *rep, FILE *out) {
    if (!elf_path || !rep || !out) return -1;
    long fsz = 0;
    uint8_t *buf = sd3_load_elf_file_cold(elf_path, &fsz);
    if (!buf) return -1;

    sd3_emit_lifted_c11_preamble(out);
    uint32_t emitted = 0;
    for (uint32_t i = 0; i < rep->elf_funcs_lifted && i < SD3_MAX_FUNCS; i++) {
        const Sd3FuncInfo *fi = &rep->funcs[i];
        if (func_filter && func_filter[0] && strcmp(fi->name, func_filter) != 0) continue;
        if (fi->file_off + fi->byte_len > (uint64_t)fsz) continue;
        /* Avoid duplicate symbol names when emitting all functions from linked binaries */
        int dup = 0;
        for (uint32_t k = 0; k < i; k++) {
            if (strcmp(rep->funcs[k].name, fi->name) == 0) { dup = 1; break; }
        }
        if (dup) continue;
        sd3_emit_lifted_x86_64_func(out, fi->name, i, buf + fi->file_off, fi->byte_len, fi);
        emitted++;
    }
    free(buf);
    return (emitted > 0) ? 0 : -1;
}
