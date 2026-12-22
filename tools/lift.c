#include <capstone/capstone.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <sys/stat.h>

static uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

typedef struct {
    char name[9];
    uint32_t va, vsize, raw, rsize, chars;
} Section;

typedef struct {
    uint64_t iat_va;
    char dll[64];
    char func[128];
    int is_ord;
    uint16_t ord;
} IATEntry;

typedef struct {
    uint64_t start;
    uint64_t end;
} FuncRange;

static Section g_secs[64];
static int g_nsec = 0;
static uint64_t g_image_base = 0;
static uint32_t g_size_of_image = 0;
static uint32_t g_entry_rva = 0;
static uint32_t g_text_va = 0, g_text_vsize = 0, g_text_raw = 0;

static IATEntry g_iat[1024];
static int g_niat = 0;

static FuncRange g_funcs[8192];
static int g_nfuncs = 0;

static uint64_t rva_to_off(uint32_t rva) {
    for (int i = 0; i < g_nsec; i++) {
        uint32_t sz = g_secs[i].vsize > g_secs[i].rsize ? g_secs[i].vsize : g_secs[i].rsize;
        if (rva >= g_secs[i].va && rva < g_secs[i].va + sz) {
            return g_secs[i].raw + (rva - g_secs[i].va);
        }
    }
    return 0;
}

static const IATEntry *find_iat(uint64_t va) {
    for (int i = 0; i < g_niat; i++) {
        if (g_iat[i].iat_va == va) return &g_iat[i];
    }
    return NULL;
}

static int cmp_func(const void *a, const void *b) {
    const FuncRange *fa = (const FuncRange *)a;
    const FuncRange *fb = (const FuncRange *)b;
    if (fa->start < fb->start) return -1;
    if (fa->start > fb->start) return 1;
    return 0;
}

static int has_func(uint64_t start) {
    int lo = 0, hi = g_nfuncs - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_funcs[mid].start == start) return 1;
        if (g_funcs[mid].start < start) lo = mid + 1;
        else hi = mid - 1;
    }
    return 0;
}

static int reg_to_idx(x86_reg r, int *sz, int *is_hi) {
    *is_hi = 0;
    switch (r) {
        case X86_REG_RAX: *sz = 8; return 0;
        case X86_REG_RCX: *sz = 8; return 1;
        case X86_REG_RDX: *sz = 8; return 2;
        case X86_REG_RBX: *sz = 8; return 3;
        case X86_REG_RSP: *sz = 8; return 4;
        case X86_REG_RBP: *sz = 8; return 5;
        case X86_REG_RSI: *sz = 8; return 6;
        case X86_REG_RDI: *sz = 8; return 7;
        case X86_REG_R8:  *sz = 8; return 8;
        case X86_REG_R9:  *sz = 8; return 9;
        case X86_REG_R10: *sz = 8; return 10;
        case X86_REG_R11: *sz = 8; return 11;
        case X86_REG_R12: *sz = 8; return 12;
        case X86_REG_R13: *sz = 8; return 13;
        case X86_REG_R14: *sz = 8; return 14;
        case X86_REG_R15: *sz = 8; return 15;
        case X86_REG_EAX: *sz = 4; return 0;
        case X86_REG_ECX: *sz = 4; return 1;
        case X86_REG_EDX: *sz = 4; return 2;
        case X86_REG_EBX: *sz = 4; return 3;
        case X86_REG_ESP: *sz = 4; return 4;
        case X86_REG_EBP: *sz = 4; return 5;
        case X86_REG_ESI: *sz = 4; return 6;
        case X86_REG_EDI: *sz = 4; return 7;
        case X86_REG_R8D: *sz = 4; return 8;
        case X86_REG_R9D: *sz = 4; return 9;
        case X86_REG_R10D: *sz = 4; return 10;
        case X86_REG_R11D: *sz = 4; return 11;
        case X86_REG_R12D: *sz = 4; return 12;
        case X86_REG_R13D: *sz = 4; return 13;
        case X86_REG_R14D: *sz = 4; return 14;
        case X86_REG_R15D: *sz = 4; return 15;
        case X86_REG_AX: *sz = 2; return 0;
        case X86_REG_CX: *sz = 2; return 1;
        case X86_REG_DX: *sz = 2; return 2;
        case X86_REG_BX: *sz = 2; return 3;
        case X86_REG_SP: *sz = 2; return 4;
        case X86_REG_BP: *sz = 2; return 5;
        case X86_REG_SI: *sz = 2; return 6;
        case X86_REG_DI: *sz = 2; return 7;
        case X86_REG_R8W: *sz = 2; return 8;
        case X86_REG_R9W: *sz = 2; return 9;
        case X86_REG_R10W: *sz = 2; return 10;
        case X86_REG_R11W: *sz = 2; return 11;
        case X86_REG_R12W: *sz = 2; return 12;
        case X86_REG_R13W: *sz = 2; return 13;
        case X86_REG_R14W: *sz = 2; return 14;
        case X86_REG_R15W: *sz = 2; return 15;
        case X86_REG_AL: *sz = 1; return 0;
        case X86_REG_CL: *sz = 1; return 1;
        case X86_REG_DL: *sz = 1; return 2;
        case X86_REG_BL: *sz = 1; return 3;
        case X86_REG_SPL: *sz = 1; return 4;
        case X86_REG_BPL: *sz = 1; return 5;
        case X86_REG_SIL: *sz = 1; return 6;
        case X86_REG_DIL: *sz = 1; return 7;
        case X86_REG_R8B: *sz = 1; return 8;
        case X86_REG_R9B: *sz = 1; return 9;
        case X86_REG_R10B: *sz = 1; return 10;
        case X86_REG_R11B: *sz = 1; return 11;
        case X86_REG_R12B: *sz = 1; return 12;
        case X86_REG_R13B: *sz = 1; return 13;
        case X86_REG_R14B: *sz = 1; return 14;
        case X86_REG_R15B: *sz = 1; return 15;
        case X86_REG_AH: *sz = 1; *is_hi = 1; return 0;
        case X86_REG_CH: *sz = 1; *is_hi = 1; return 1;
        case X86_REG_DH: *sz = 1; *is_hi = 1; return 2;
        case X86_REG_BH: *sz = 1; *is_hi = 1; return 3;
        default: *sz = 0; return -1;
    }
}

static int xmm_idx(x86_reg r) {
    if (r >= X86_REG_XMM0 && r <= X86_REG_XMM15) return r - X86_REG_XMM0;
    if (r >= X86_REG_YMM0 && r <= X86_REG_YMM15) return r - X86_REG_YMM0;
    return -1;
}

static void fmt_ea(const cs_insn *insn, const cs_x86_op *op, char *out, size_t n) {
    uint64_t next_ip = insn->address + insn->size;
    char seg[64] = "";
    if (op->mem.segment == X86_REG_GS) strcpy(seg, "s->gs_base + ");
    else if (op->mem.segment == X86_REG_FS) strcpy(seg, "s->fs_base + ");

    if (op->mem.base == X86_REG_RIP) {
        snprintf(out, n, "(%s0x%llxULL)", seg, (unsigned long long)(next_ip + op->mem.disp));
        return;
    }
    char parts[256] = "";
    int first = 1;
    if (op->mem.base != X86_REG_INVALID) {
        int sz, hi;
        int idx = reg_to_idx(op->mem.base, &sz, &hi);
        if (idx >= 0) {
            if (sz == 4) snprintf(parts, sizeof(parts), "(uint64_t)(uint32_t)s->r[%d]", idx);
            else snprintf(parts, sizeof(parts), "s->r[%d]", idx);
            first = 0;
        }
    }
    if (op->mem.index != X86_REG_INVALID) {
        int sz, hi;
        int idx = reg_to_idx(op->mem.index, &sz, &hi);
        if (idx >= 0) {
            char tmp[96];
            if (sz == 4) snprintf(tmp, sizeof(tmp), "%s((uint64_t)(uint32_t)s->r[%d]*%d)", first ? "" : " + ", idx, op->mem.scale);
            else snprintf(tmp, sizeof(tmp), "%s(s->r[%d]*%d)", first ? "" : " + ", idx, op->mem.scale);
            strncat(parts, tmp, sizeof(parts) - strlen(parts) - 1);
            first = 0;
        }
    }
    if (op->mem.disp != 0 || first) {
        char tmp[64];
        if (first) snprintf(tmp, sizeof(tmp), "0x%llxULL", (unsigned long long)op->mem.disp);
        else if (op->mem.disp > 0) snprintf(tmp, sizeof(tmp), " + 0x%llxULL", (unsigned long long)op->mem.disp);
        else snprintf(tmp, sizeof(tmp), " - 0x%llxULL", (unsigned long long)(-op->mem.disp));
        strncat(parts, tmp, sizeof(parts) - strlen(parts) - 1);
    }
    snprintf(out, n, "(%s%s)", seg, parts);
}

static void fmt_read_op(const cs_insn *insn, const cs_x86_op *op, char *out, size_t n) {
    if (op->type == X86_OP_IMM) {
        snprintf(out, n, "0x%llxULL", (unsigned long long)op->imm);
        return;
    }
    if (op->type == X86_OP_REG) {
        int sz, hi;
        int idx = reg_to_idx(op->reg, &sz, &hi);
        if (idx >= 0) {
            if (sz == 8) snprintf(out, n, "s->r[%d]", idx);
            else if (sz == 4) snprintf(out, n, "(uint32_t)s->r[%d]", idx);
            else if (sz == 2) snprintf(out, n, "(uint16_t)s->r[%d]", idx);
            else if (hi) snprintf(out, n, "((uint8_t)(s->r[%d]>>8))", idx);
            else snprintf(out, n, "(uint8_t)s->r[%d]", idx);
            return;
        }
        snprintf(out, n, "0ULL /*reg:%d*/", op->reg);
        return;
    }
    if (op->type == X86_OP_MEM) {
        char ea[256];
        fmt_ea(insn, op, ea, sizeof(ea));
        if (op->size == 1) snprintf(out, n, "ld8(%s)", ea);
        else if (op->size == 2) snprintf(out, n, "ld16(%s)", ea);
        else if (op->size == 4) snprintf(out, n, "ld32(%s)", ea);
        else snprintf(out, n, "ld64(%s)", ea);
        return;
    }
    snprintf(out, n, "0ULL");
}

static void fmt_write_op(const cs_insn *insn, const cs_x86_op *op, const char *expr, char *out, size_t n) {
    if (op->type == X86_OP_REG) {
        int sz, hi;
        int idx = reg_to_idx(op->reg, &sz, &hi);
        if (idx >= 0) {
            if (sz == 8) snprintf(out, n, "s->r[%d] = (%s);", idx, expr);
            else if (sz == 4) snprintf(out, n, "s->r[%d] = (uint32_t)(%s);", idx, expr);
            else if (sz == 2) snprintf(out, n, "s->r[%d] = (s->r[%d] & ~0xffffULL) | ((uint16_t)(%s));", idx, idx, expr);
            else if (hi) snprintf(out, n, "s->r[%d] = (s->r[%d] & ~0xff00ULL) | ((uint64_t)(uint8_t)(%s) << 8);", idx, idx, expr);
            else snprintf(out, n, "s->r[%d] = (s->r[%d] & ~0xffULL) | ((uint8_t)(%s));", idx, idx, expr);
            return;
        }
    }
    if (op->type == X86_OP_MEM) {
        char ea[256];
        fmt_ea(insn, op, ea, sizeof(ea));
        if (op->size == 1) snprintf(out, n, "st8(%s, (uint8_t)(%s));", ea, expr);
        else if (op->size == 2) snprintf(out, n, "st16(%s, (uint16_t)(%s));", ea, expr);
        else if (op->size == 4) snprintf(out, n, "st32(%s, (uint32_t)(%s));", ea, expr);
        else snprintf(out, n, "st64(%s, (uint64_t)(%s));", ea, expr);
        return;
    }
    snprintf(out, n, "/* write? */");
}

static const char *cc_expr(x86_insn id) {
    switch (id) {
        case X86_INS_JE: case X86_INS_SETE: case X86_INS_CMOVE: return "s->zf";
        case X86_INS_JNE: case X86_INS_SETNE: case X86_INS_CMOVNE: return "!s->zf";
        case X86_INS_JB: case X86_INS_SETB: case X86_INS_CMOVB: return "s->cf";
        case X86_INS_JAE: case X86_INS_SETAE: case X86_INS_CMOVAE: return "!s->cf";
        case X86_INS_JBE: case X86_INS_SETBE: case X86_INS_CMOVBE: return "(s->cf || s->zf)";
        case X86_INS_JA: case X86_INS_SETA: case X86_INS_CMOVA: return "(!s->cf && !s->zf)";
        case X86_INS_JS: case X86_INS_SETS: case X86_INS_CMOVS: return "s->sf";
        case X86_INS_JNS: case X86_INS_SETNS: case X86_INS_CMOVNS: return "!s->sf";
        case X86_INS_JP: case X86_INS_SETP: case X86_INS_CMOVP: return "s->pf";
        case X86_INS_JNP: case X86_INS_SETNP: case X86_INS_CMOVNP: return "!s->pf";
        case X86_INS_JO: case X86_INS_SETO: case X86_INS_CMOVO: return "s->of";
        case X86_INS_JNO: case X86_INS_SETNO: case X86_INS_CMOVNO: return "!s->of";
        case X86_INS_JL: case X86_INS_SETL: case X86_INS_CMOVL: return "(s->sf != s->of)";
        case X86_INS_JGE: case X86_INS_SETGE: case X86_INS_CMOVGE: return "(s->sf == s->of)";
        case X86_INS_JLE: case X86_INS_SETLE: case X86_INS_CMOVLE: return "(s->zf || (s->sf != s->of))";
        case X86_INS_JG: case X86_INS_SETG: case X86_INS_CMOVG: return "(!s->zf && (s->sf == s->of))";
        default: return NULL;
    }
}

static int is_jcc(x86_insn id) {
    return id == X86_INS_JE || id == X86_INS_JNE || id == X86_INS_JB || id == X86_INS_JAE ||
           id == X86_INS_JBE || id == X86_INS_JA || id == X86_INS_JS || id == X86_INS_JNS ||
           id == X86_INS_JP || id == X86_INS_JNP || id == X86_INS_JO || id == X86_INS_JNO ||
           id == X86_INS_JL || id == X86_INS_JGE || id == X86_INS_JLE || id == X86_INS_JG;
}

static int is_setcc(x86_insn id) {
    return id == X86_INS_SETE || id == X86_INS_SETNE || id == X86_INS_SETB || id == X86_INS_SETAE ||
           id == X86_INS_SETBE || id == X86_INS_SETA || id == X86_INS_SETS || id == X86_INS_SETNS ||
           id == X86_INS_SETP || id == X86_INS_SETNP || id == X86_INS_SETO || id == X86_INS_SETNO ||
           id == X86_INS_SETL || id == X86_INS_SETGE || id == X86_INS_SETLE || id == X86_INS_SETG;
}

static int is_cmovcc(x86_insn id) {
    return id == X86_INS_CMOVE || id == X86_INS_CMOVNE || id == X86_INS_CMOVB || id == X86_INS_CMOVAE ||
           id == X86_INS_CMOVBE || id == X86_INS_CMOVA || id == X86_INS_CMOVS || id == X86_INS_CMOVNS ||
           id == X86_INS_CMOVP || id == X86_INS_CMOVNP || id == X86_INS_CMOVO || id == X86_INS_CMOVNO ||
           id == X86_INS_CMOVL || id == X86_INS_CMOVGE || id == X86_INS_CMOVLE || id == X86_INS_CMOVG;
}

static int has_label(uint64_t *labels, size_t nlabels, uint64_t addr) {
    for (size_t i = 0; i < nlabels; i++) {
        if (labels[i] == addr) return 1;
    }
    return 0;
}

static void add_label(uint64_t *labels, size_t *nlabels, size_t max_l, uint64_t addr) {
    if (*nlabels >= max_l) return;
    if (!has_label(labels, *nlabels, addr)) labels[(*nlabels)++] = addr;
}

// Track stats
static uint64_t g_lifted_insns = 0;
static uint64_t g_unimpl_insns = 0;

static void emit_insn(FILE *out, const cs_insn *insn, uint64_t fstart, uint64_t fend) {
    const cs_x86 *x = &insn->detail->x86;
    uint64_t pc = insn->address;
    uint64_t next_pc = pc + insn->size;
    char s0[320], s1[320], ea[256], wr[384], expr[512];

    if (insn->id == X86_INS_NOP || insn->id == X86_INS_ENDBR64 || insn->id == X86_INS_FNOP) {
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_INT3) {
        fprintf(out, "    /* int3 at 0x%llx */\n", (unsigned long long)pc);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_RET) {
        fprintf(out, "    s->r[4] += 8; return;\n");
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_PUSH && x->op_count == 1) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    push64(s, %s);\n", s0);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_POP && x->op_count == 1) {
        fmt_write_op(insn, &x->operands[0], "pop64(s)", wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_PUSHFQ) {
        fprintf(out, "    push64(s, get_flags(s));\n");
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_POPFQ) {
        fprintf(out, "    set_flags(s, pop64(s));\n");
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_CALL && x->op_count == 1) {
        if (x->operands[0].type == X86_OP_IMM) {
            uint64_t tgt = (uint64_t)x->operands[0].imm;
            if (has_func(tgt)) {
                fprintf(out, "    push64(s, 0x%llxULL); fn_%llx(s);\n",
                        (unsigned long long)next_pc, (unsigned long long)tgt);
            } else {
                fprintf(out, "    rt_call_indirect(s, 0x%llxULL, 0x%llxULL);\n",
                        (unsigned long long)tgt, (unsigned long long)next_pc);
            }
            g_lifted_insns++;
            return;
        }
        if (x->operands[0].type == X86_OP_MEM && x->operands[0].mem.base == X86_REG_RIP) {
            uint64_t slot = next_pc + x->operands[0].mem.disp;
            if (find_iat(slot)) {
                fprintf(out, "    rt_call_iat(s, 0x%llxULL, 0x%llxULL);\n",
                        (unsigned long long)slot, (unsigned long long)next_pc);
                g_lifted_insns++;
                return;
            }
        }
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    rt_call_indirect(s, %s, 0x%llxULL);\n", s0, (unsigned long long)next_pc);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_JMP && x->op_count == 1) {
        if (x->operands[0].type == X86_OP_IMM) {
            uint64_t tgt = (uint64_t)x->operands[0].imm;
            if (tgt >= fstart && tgt < fend) {
                fprintf(out, "    goto L_%llx;\n", (unsigned long long)tgt);
            } else if (has_func(tgt)) {
                fprintf(out, "    fn_%llx(s); return;\n", (unsigned long long)tgt);
            } else {
                fprintf(out, "    if (rt_jmp_indirect(s, 0x%llxULL)) return;\n", (unsigned long long)tgt);
            }
            g_lifted_insns++;
            return;
        }
        if (x->operands[0].type == X86_OP_MEM && x->operands[0].mem.base == X86_REG_RIP) {
            uint64_t slot = next_pc + x->operands[0].mem.disp;
            if (find_iat(slot)) {
                fprintf(out, "    rt_call_iat(s, 0x%llxULL, ld64(s->r[4])); s->r[4] += 8; return;\n",
                        (unsigned long long)slot);
                g_lifted_insns++;
                return;
            }
        }
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    { uint64_t _jt = (%s); if (_jt >= 0x%llxULL && _jt < 0x%llxULL) { __jt_target = _jt; goto __jt_dispatch; } rt_jmp_indirect(s, _jt); return; }\n",
                s0, (unsigned long long)fstart, (unsigned long long)fend);
        g_lifted_insns++;
        return;
    }
    if (is_jcc(insn->id) && x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
        uint64_t tgt = (uint64_t)x->operands[0].imm;
        const char *cc = cc_expr(insn->id);
        if (tgt >= fstart && tgt < fend) {
            fprintf(out, "    if (%s) goto L_%llx;\n", cc, (unsigned long long)tgt);
        } else if (has_func(tgt)) {
            fprintf(out, "    if (%s) { fn_%llx(s); return; }\n", cc, (unsigned long long)tgt);
        } else {
            fprintf(out, "    if (%s) { rt_jmp_indirect(s, 0x%llxULL); return; }\n", cc, (unsigned long long)tgt);
        }
        g_lifted_insns++;
        return;
    }
    if (is_setcc(insn->id) && x->op_count == 1) {
        fmt_write_op(insn, &x->operands[0], cc_expr(insn->id), wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (is_cmovcc(insn->id) && x->op_count == 2) {
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fmt_write_op(insn, &x->operands[0], s1, wr, sizeof(wr));
        fprintf(out, "    if (%s) { %s }\n", cc_expr(insn->id), wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_MOV && x->op_count == 2) {
        // fast-path zeroing/reg-reg/mem
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fmt_write_op(insn, &x->operands[0], s1, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_MOVABS && x->op_count == 2) {
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fmt_write_op(insn, &x->operands[0], s1, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_MOVZX && x->op_count == 2) {
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        int sz = x->operands[1].size;
        snprintf(expr, sizeof(expr), "(uint64_t)(uint%d_t)(%s)", sz * 8, s1);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if ((insn->id == X86_INS_MOVSX || insn->id == X86_INS_MOVSXD) && x->op_count == 2) {
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        int sz = x->operands[1].size;
        snprintf(expr, sizeof(expr), "(uint64_t)(int64_t)(int%d_t)(%s)", sz * 8, s1);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_LEA && x->op_count == 2) {
        fmt_ea(insn, &x->operands[1], ea, sizeof(ea));
        fmt_write_op(insn, &x->operands[0], ea, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++;
        return;
    }
    if (insn->id == X86_INS_CDQE) { fprintf(out, "    s->r[0] = (uint64_t)(int64_t)(int32_t)s->r[0];\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CWDE) { fprintf(out, "    s->r[0] = (uint32_t)(int32_t)(int16_t)s->r[0];\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CDQ)  { fprintf(out, "    s->r[2] = ((int32_t)s->r[0] < 0) ? 0xffffffffULL : 0ULL;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CQO)  { fprintf(out, "    s->r[2] = ((int64_t)s->r[0] < 0) ? 0xffffffffffffffffULL : 0ULL;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CLD)  { fprintf(out, "    s->df = 0;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_STD)  { fprintf(out, "    s->df = 1;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CLC)  { fprintf(out, "    s->cf = 0;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_STC)  { fprintf(out, "    s->cf = 1;\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_CMC)  { fprintf(out, "    s->cf ^= 1;\n"); g_lifted_insns++; return; }

    // ALU ops
    if (insn->id == X86_INS_ADD && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_add(s, %s, %s, %d, 0)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_ADC && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_add(s, %s, %s, %d, s->cf)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SUB && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_sub(s, %s, %s, %d, 0)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SBB && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_sub(s, %s, %s, %d, s->cf)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CMP && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fprintf(out, "    (void)do_sub(s, %s, %s, %d, 0);\n", s0, s1, sz);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_TEST && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fprintf(out, "    (void)do_logic(s, (%s) & (%s), %d);\n", s0, s1, sz);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_XOR && x->op_count == 2) {
        int sz = x->operands[0].size;
        if (x->operands[0].type == X86_OP_REG && x->operands[1].type == X86_OP_REG &&
            x->operands[0].reg == x->operands[1].reg) {
            fprintf(out, "    (void)do_logic(s, 0, %d);\n", sz);
            fmt_write_op(insn, &x->operands[0], "0", wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        } else {
            fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
            fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
            snprintf(expr, sizeof(expr), "do_logic(s, (%s) ^ (%s), %d)", s0, s1, sz);
            fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_OR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_logic(s, (%s) | (%s), %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_AND && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_logic(s, (%s) & (%s), %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_INC && x->op_count == 1) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        snprintf(expr, sizeof(expr), "do_inc(s, %s, %d)", s0, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_DEC && x->op_count == 1) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        snprintf(expr, sizeof(expr), "do_dec(s, %s, %d)", s0, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_NEG && x->op_count == 1) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        snprintf(expr, sizeof(expr), "do_neg(s, %s, %d)", s0, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_NOT && x->op_count == 1) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        snprintf(expr, sizeof(expr), "~(%s)", s0);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_SHL || insn->id == X86_INS_SAL) && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_shl(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SHR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_shr(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SAR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_sar(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_ROL && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_rol(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_ROR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_ror(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_RCR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        snprintf(expr, sizeof(expr), "do_rcr(s, %s, %s, %d)", s0, s1, sz);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_MUL && x->op_count == 1) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    do_mul_u(s, %s, %d);\n", s0, x->operands[0].size);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_IMUL) {
        if (x->op_count == 1) {
            fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
            fprintf(out, "    do_imul_1(s, %s, %d);\n", s0, x->operands[0].size);
        } else if (x->op_count == 2) {
            fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
            fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
            snprintf(expr, sizeof(expr), "do_imul_2(s, %s, %s, %d)", s0, s1, x->operands[0].size);
            fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        } else if (x->op_count == 3) {
            char s2[64];
            fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
            fmt_read_op(insn, &x->operands[2], s2, sizeof(s2));
            snprintf(expr, sizeof(expr), "do_imul_2(s, %s, %s, %d)", s1, s2, x->operands[0].size);
            fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_DIV && x->op_count == 1) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    s->rip = 0x%llxULL; do_div_u(s, %s, %d);\n", (unsigned long long)pc, s0, x->operands[0].size);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_IDIV && x->op_count == 1) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fprintf(out, "    s->rip = 0x%llxULL; do_idiv(s, %s, %d);\n", (unsigned long long)pc, s0, x->operands[0].size);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_XCHG && x->op_count == 2) {
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        char wr0[384], wr1[384];
        fmt_write_op(insn, &x->operands[0], "_xt", wr0, sizeof(wr0));
        fmt_write_op(insn, &x->operands[1], "_xa", wr1, sizeof(wr1));
        fprintf(out, "    { uint64_t _xa = %s, _xt = %s; %s %s }\n", s0, s1, wr0, wr1);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_XADD && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        char wr0[384], wr1[384];
        fmt_write_op(insn, &x->operands[0], "do_add(s, _xa, _xb, _xsz, 0)", wr0, sizeof(wr0));
        fmt_write_op(insn, &x->operands[1], "_xa", wr1, sizeof(wr1));
        fprintf(out, "    { int _xsz = %d; uint64_t _xa = %s, _xb = %s; %s %s }\n", sz, s0, s1, wr0, wr1);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CMPXCHG && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        char wr0[384];
        fmt_write_op(insn, &x->operands[0], s1, wr0, sizeof(wr0));
        fprintf(out, "    { uint64_t _d = %s, _a = s->r[0] & mask_sz(%d); (void)do_sub(s, _a, _d, %d, 0); if (_a == _d) { %s } else { s->r[0] = (s->r[0] & ~mask_sz(%d)) | _d; } }\n",
                s0, sz, sz, wr0, sz);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_BT && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fprintf(out, "    s->cf = (uint8_t)(((%s) >> ((%s) & %d)) & 1);\n", s0, s1, sz * 8 - 1);
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_BTS || insn->id == X86_INS_BTR) && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        const char *op_s = (insn->id == X86_INS_BTS) ? "(_v | (1ULL << _b))" : "(_v & ~(1ULL << _b))";
        fmt_write_op(insn, &x->operands[0], op_s, wr, sizeof(wr));
        fprintf(out, "    { uint64_t _v = %s, _b = (%s) & %d; s->cf = (uint8_t)((_v >> _b) & 1); %s }\n",
                s0, s1, sz * 8 - 1, wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_BSR && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fmt_write_op(insn, &x->operands[0], "_r", wr, sizeof(wr));
        fprintf(out, "    { uint64_t _v = (%s) & mask_sz(%d); if (_v == 0) s->zf = 1; else { s->zf = 0; uint64_t _r = 63 - __builtin_clzll(_v); %s } }\n", s1, sz, wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_BSF && x->op_count == 2) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        fmt_write_op(insn, &x->operands[0], "_r", wr, sizeof(wr));
        fprintf(out, "    { uint64_t _v = (%s) & mask_sz(%d); if (_v == 0) s->zf = 1; else { s->zf = 0; uint64_t _r = __builtin_ctzll(_v); %s } }\n", s1, sz, wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_BSWAP && x->op_count == 1) {
        int sz = x->operands[0].size;
        fmt_read_op(insn, &x->operands[0], s0, sizeof(s0));
        snprintf(expr, sizeof(expr), sz == 8 ? "__builtin_bswap64(%s)" : "__builtin_bswap32(%s)", s0);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CPUID) { fprintf(out, "    rt_cpuid(s);\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_XGETBV) { fprintf(out, "    rt_xgetbv(s);\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_RDTSC) { fprintf(out, "    { uint64_t _t = rt_rdtsc(); s->r[0] = (uint32_t)_t; s->r[2] = (uint32_t)(_t >> 32); }\n"); g_lifted_insns++; return; }
    if (insn->id == X86_INS_LDMXCSR || insn->id == X86_INS_VLDMXCSR) {
        fmt_ea(insn, &x->operands[0], ea, sizeof(ea));
        fprintf(out, "    s->mxcsr = ld32(%s);\n", ea);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_STMXCSR || insn->id == X86_INS_VSTMXCSR) {
        fmt_ea(insn, &x->operands[0], ea, sizeof(ea));
        fprintf(out, "    st32(%s, s->mxcsr);\n", ea);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SFENCE || insn->id == X86_INS_LFENCE || insn->id == X86_INS_MFENCE || insn->id == X86_INS_VZEROUPPER) {
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_STOSB || insn->id == X86_INS_STOSW || insn->id == X86_INS_STOSD || insn->id == X86_INS_STOSQ) {
        int b = (insn->id == X86_INS_STOSB) ? 1 : (insn->id == X86_INS_STOSW) ? 2 : (insn->id == X86_INS_STOSD) ? 4 : 8;
        int rep = (x->prefix[0] == X86_PREFIX_REP || x->prefix[0] == X86_PREFIX_REPE);
        if (rep) {
            fprintf(out, "    { int64_t _st = s->df ? -%d : %d; while (s->r[1]) { st%d(s->r[7], (uint%d_t)s->r[0]); s->r[7] += _st; s->r[1]--; } }\n", b, b, b*8, b*8);
        } else {
            fprintf(out, "    { st%d(s->r[7], (uint%d_t)s->r[0]); s->r[7] += s->df ? -%d : %d; }\n", b*8, b*8, b, b);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_MOVSB || insn->id == X86_INS_MOVSW || insn->id == X86_INS_MOVSD || insn->id == X86_INS_MOVSQ) {
        // Distinguish SSE movsd from string movsd
        if (insn->id == X86_INS_MOVSD && x->op_count == 2) goto sse_ops;
        int b = (insn->id == X86_INS_MOVSB) ? 1 : (insn->id == X86_INS_MOVSW) ? 2 : (insn->id == X86_INS_MOVSD) ? 4 : 8;
        int rep = (x->prefix[0] == X86_PREFIX_REP || x->prefix[0] == X86_PREFIX_REPE);
        if (rep) {
            fprintf(out, "    { int64_t _st = s->df ? -%d : %d; while (s->r[1]) { st%d(s->r[7], ld%d(s->r[6])); s->r[6] += _st; s->r[7] += _st; s->r[1]--; } }\n", b, b, b*8, b*8);
        } else {
            fprintf(out, "    { int64_t _st = s->df ? -%d : %d; st%d(s->r[7], ld%d(s->r[6])); s->r[6] += _st; s->r[7] += _st; }\n", b, b, b*8, b*8);
        }
        g_lifted_insns++; return;
    }

sse_ops:
    // SSE/SSE2 scalar & packed float/double/int ops
    if (insn->id == X86_INS_MOVSS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        if (x->operands[0].type == X86_OP_REG && x->operands[1].type == X86_OP_REG) {
            fprintf(out, "    s->xmm[%d].u32[0] = s->xmm[%d].u32[0];\n", d, src);
        } else if (x->operands[0].type == X86_OP_REG) {
            fmt_ea(insn, &x->operands[1], ea, sizeof(ea));
            fprintf(out, "    s->xmm[%d].u128[0] = 0; s->xmm[%d].u32[0] = ld32(%s);\n", d, d, ea);
        } else {
            fmt_ea(insn, &x->operands[0], ea, sizeof(ea));
            fprintf(out, "    st32(%s, s->xmm[%d].u32[0]);\n", ea, src);
        }
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_MOVSD || insn->id == X86_INS_VMOVSD) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        if (x->operands[0].type == X86_OP_REG && x->operands[1].type == X86_OP_REG) {
            fprintf(out, "    s->xmm[%d].u64[0] = s->xmm[%d].u64[0];\n", d, src);
        } else if (x->operands[0].type == X86_OP_REG) {
            fmt_ea(insn, &x->operands[1], ea, sizeof(ea));
            fprintf(out, "    s->xmm[%d].u128[0] = 0; s->xmm[%d].u64[0] = ld64(%s);\n", d, d, ea);
        } else {
            fmt_ea(insn, &x->operands[0], ea, sizeof(ea));
            fprintf(out, "    st64(%s, s->xmm[%d].u64[0]);\n", ea, src);
        }
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_MOVAPS || insn->id == X86_INS_MOVUPS || insn->id == X86_INS_MOVAPD ||
         insn->id == X86_INS_MOVUPD || insn->id == X86_INS_MOVDQA || insn->id == X86_INS_MOVDQU ||
         insn->id == X86_INS_VMOVDQA || insn->id == X86_INS_VMOVDQU || insn->id == X86_INS_VMOVAPD ||
         insn->id == X86_INS_MOVNTPS || insn->id == X86_INS_VMOVNTDQ) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        if (x->operands[0].type == X86_OP_REG && x->operands[1].type == X86_OP_REG) {
            fprintf(out, "    s->xmm[%d].u128[0] = s->xmm[%d].u128[0];\n", d, src);
        } else if (x->operands[0].type == X86_OP_REG) {
            fmt_ea(insn, &x->operands[1], ea, sizeof(ea));
            fprintf(out, "    s->xmm[%d].u128[0] = ld128(%s);\n", d, ea);
        } else {
            fmt_ea(insn, &x->operands[0], ea, sizeof(ea));
            fprintf(out, "    st128(%s, s->xmm[%d].u128[0]);\n", ea, src);
        }
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_MOVD || insn->id == X86_INS_VMOVD) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        if (d >= 0) {
            fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
            fprintf(out, "    s->xmm[%d].u128[0] = 0; s->xmm[%d].u32[0] = (uint32_t)(%s);\n", d, d, s1);
        } else {
            snprintf(expr, sizeof(expr), "s->xmm[%d].u32[0]", src);
            fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        }
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_MOVQ || insn->id == X86_INS_VMOVQ) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        if (d >= 0 && src >= 0) {
            fprintf(out, "    { uint64_t _q = s->xmm[%d].u64[0]; s->xmm[%d].u128[0] = 0; s->xmm[%d].u64[0] = _q; }\n", src, d, d);
        } else if (d >= 0) {
            fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
            fprintf(out, "    s->xmm[%d].u128[0] = 0; s->xmm[%d].u64[0] = (uint64_t)(%s);\n", d, d, s1);
        } else {
            snprintf(expr, sizeof(expr), "s->xmm[%d].u64[0]", src);
            fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
            fprintf(out, "    %s\n", wr);
        }
        g_lifted_insns++; return;
    }
    // Scalar float binary ops
    if ((insn->id == X86_INS_ADDSS || insn->id == X86_INS_SUBSS || insn->id == X86_INS_MULSS ||
         insn->id == X86_INS_DIVSS || insn->id == X86_INS_MINSS || insn->id == X86_INS_MAXSS ||
         insn->id == X86_INS_SQRTSS || insn->id == X86_INS_RSQRTSS) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f32[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf32(%s)", ea); }
        switch (insn->id) {
            case X86_INS_ADDSS: fprintf(out, "    s->xmm[%d].f32[0] = s->xmm[%d].f32[0] + (%s);\n", d, d, rhs); break;
            case X86_INS_SUBSS: fprintf(out, "    s->xmm[%d].f32[0] = s->xmm[%d].f32[0] - (%s);\n", d, d, rhs); break;
            case X86_INS_MULSS: fprintf(out, "    s->xmm[%d].f32[0] = s->xmm[%d].f32[0] * (%s);\n", d, d, rhs); break;
            case X86_INS_DIVSS: fprintf(out, "    s->xmm[%d].f32[0] = s->xmm[%d].f32[0] / (%s);\n", d, d, rhs); break;
            case X86_INS_MINSS: fprintf(out, "    { float _a = s->xmm[%d].f32[0], _b = (%s); s->xmm[%d].f32[0] = (_a < _b) ? _a : _b; }\n", d, rhs, d); break;
            case X86_INS_MAXSS: fprintf(out, "    { float _a = s->xmm[%d].f32[0], _b = (%s); s->xmm[%d].f32[0] = (_a > _b) ? _a : _b; }\n", d, rhs, d); break;
            case X86_INS_SQRTSS: fprintf(out, "    s->xmm[%d].f32[0] = sqrtf(%s);\n", d, rhs); break;
            case X86_INS_RSQRTSS: fprintf(out, "    s->xmm[%d].f32[0] = 1.0f / sqrtf(%s);\n", d, rhs); break;
            default: break;
        }
        g_lifted_insns++; return;
    }
    // Scalar double binary ops
    if ((insn->id == X86_INS_ADDSD || insn->id == X86_INS_SUBSD || insn->id == X86_INS_MULSD ||
         insn->id == X86_INS_DIVSD || insn->id == X86_INS_SQRTSD) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f64[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf64(%s)", ea); }
        switch (insn->id) {
            case X86_INS_ADDSD: fprintf(out, "    s->xmm[%d].f64[0] = s->xmm[%d].f64[0] + (%s);\n", d, d, rhs); break;
            case X86_INS_SUBSD: fprintf(out, "    s->xmm[%d].f64[0] = s->xmm[%d].f64[0] - (%s);\n", d, d, rhs); break;
            case X86_INS_MULSD: fprintf(out, "    s->xmm[%d].f64[0] = s->xmm[%d].f64[0] * (%s);\n", d, d, rhs); break;
            case X86_INS_DIVSD: fprintf(out, "    s->xmm[%d].f64[0] = s->xmm[%d].f64[0] / (%s);\n", d, d, rhs); break;
            case X86_INS_SQRTSD: fprintf(out, "    s->xmm[%d].f64[0] = sqrt(%s);\n", d, rhs); break;
            default: break;
        }
        g_lifted_insns++; return;
    }
    // Bitwise XMM ops
    if ((insn->id == X86_INS_XORPS || insn->id == X86_INS_XORPD || insn->id == X86_INS_PXOR ||
         insn->id == X86_INS_ANDPS || insn->id == X86_INS_ANDPD || insn->id == X86_INS_PAND ||
         insn->id == X86_INS_ORPS  || insn->id == X86_INS_ORPD  || insn->id == X86_INS_POR  ||
         insn->id == X86_INS_ANDNPS || insn->id == X86_INS_ANDNPD || insn->id == X86_INS_PANDN) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].u128[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ld128(%s)", ea); }
        if (insn->id == X86_INS_XORPS || insn->id == X86_INS_XORPD || insn->id == X86_INS_PXOR)
            fprintf(out, "    s->xmm[%d].u128[0] ^= (%s);\n", d, rhs);
        else if (insn->id == X86_INS_ANDPS || insn->id == X86_INS_ANDPD || insn->id == X86_INS_PAND)
            fprintf(out, "    s->xmm[%d].u128[0] &= (%s);\n", d, rhs);
        else if (insn->id == X86_INS_ORPS || insn->id == X86_INS_ORPD || insn->id == X86_INS_POR)
            fprintf(out, "    s->xmm[%d].u128[0] |= (%s);\n", d, rhs);
        else
            fprintf(out, "    s->xmm[%d].u128[0] = (~s->xmm[%d].u128[0]) & (%s);\n", d, d, rhs);
        g_lifted_insns++; return;
    }
    // Conversions
    if ((insn->id == X86_INS_CVTTSS2SI || insn->id == X86_INS_CVTSS2SI) && x->op_count == 2) {
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f32[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf32(%s)", ea); }
        int sz = x->operands[0].size;
        snprintf(expr, sizeof(expr), sz == 8 ? "(uint64_t)(int64_t)(%s)" : "(uint32_t)(int32_t)(%s)", rhs);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTTSD2SI && x->op_count == 2) {
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f64[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf64(%s)", ea); }
        int sz = x->operands[0].size;
        snprintf(expr, sizeof(expr), sz == 8 ? "(uint64_t)(int64_t)(%s)" : "(uint32_t)(int32_t)(%s)", rhs);
        fmt_write_op(insn, &x->operands[0], expr, wr, sizeof(wr));
        fprintf(out, "    %s\n", wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTSI2SS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        int sz = x->operands[1].size;
        fprintf(out, "    s->xmm[%d].f32[0] = (float)(int%d_t)(%s);\n", d, sz * 8, s1);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTSI2SD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fmt_read_op(insn, &x->operands[1], s1, sizeof(s1));
        int sz = x->operands[1].size;
        fprintf(out, "    s->xmm[%d].f64[0] = (double)(int%d_t)(%s);\n", d, sz * 8, s1);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTSS2SD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f32[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf32(%s)", ea); }
        fprintf(out, "    s->xmm[%d].f64[0] = (double)(%s);\n", d, rhs);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTSD2SS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f64[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf64(%s)", ea); }
        fprintf(out, "    s->xmm[%d].f32[0] = (float)(%s);\n", d, rhs);
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_UCOMISS || insn->id == X86_INS_COMISS) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f32[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf32(%s)", ea); }
        fprintf(out, "    do_ucomiss(s, s->xmm[%d].f32[0], %s);\n", d, rhs);
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_UCOMISD || insn->id == X86_INS_COMISD) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f64[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf64(%s)", ea); }
        fprintf(out, "    do_ucomisd(s, s->xmm[%d].f64[0], %s);\n", d, rhs);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CMPSS && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f32[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf32(%s)", ea); }
        fprintf(out, "    s->xmm[%d].u32[0] = do_cmp_ss(s->xmm[%d].f32[0], %s, %d);\n", d, d, rhs, (int)x->operands[2].imm);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CMPSD && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d].f64[0]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "ldf64(%s)", ea); }
        fprintf(out, "    s->xmm[%d].u64[0] = do_cmp_sd(s->xmm[%d].f64[0], %s, %d);\n", d, d, rhs, (int)x->operands[2].imm);
        g_lifted_insns++; return;
    }
    // Packed float ops
    if ((insn->id == X86_INS_ADDPS || insn->id == X86_INS_SUBPS || insn->id == X86_INS_MULPS ||
         insn->id == X86_INS_MINPS || insn->id == X86_INS_MAXPS || insn->id == X86_INS_SQRTPS) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        char rhs[256];
        if (x->operands[1].type == X86_OP_REG) snprintf(rhs, sizeof(rhs), "s->xmm[%d]", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); snprintf(rhs, sizeof(rhs), "_rt"); }
        fprintf(out, "    { ");
        if (x->operands[1].type == X86_OP_MEM) fprintf(out, "XMMReg _rt; _rt.u128[0] = ld128(%s); ", ea);
        if (insn->id == X86_INS_ADDPS) fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].f32[_i] += %s.f32[_i];", d, rhs);
        else if (insn->id == X86_INS_SUBPS) fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].f32[_i] -= %s.f32[_i];", d, rhs);
        else if (insn->id == X86_INS_MULPS) fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].f32[_i] *= %s.f32[_i];", d, rhs);
        else if (insn->id == X86_INS_MINPS) fprintf(out, "for (int _i=0;_i<4;_i++) { float _a=s->xmm[%d].f32[_i],_b=%s.f32[_i]; s->xmm[%d].f32[_i]=_a<_b?_a:_b; }", d, rhs, d);
        else if (insn->id == X86_INS_MAXPS) fprintf(out, "for (int _i=0;_i<4;_i++) { float _a=s->xmm[%d].f32[_i],_b=%s.f32[_i]; s->xmm[%d].f32[_i]=_a>_b?_a:_b; }", d, rhs, d);
        else if (insn->id == X86_INS_SQRTPS) fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].f32[_i] = sqrtf(%s.f32[_i]);", d, rhs);
        fprintf(out, " }\n");
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_MOVSHDUP || insn->id == X86_INS_MOVSLDUP || insn->id == X86_INS_MOVDDUP) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _rt; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_rt = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_rt.u128[0] = ld128(%s); ", ea); }
        if (insn->id == X86_INS_MOVSHDUP) fprintf(out, "s->xmm[%d].u32[0]=_rt.u32[1]; s->xmm[%d].u32[1]=_rt.u32[1]; s->xmm[%d].u32[2]=_rt.u32[3]; s->xmm[%d].u32[3]=_rt.u32[3]; }\n", d,d,d,d);
        else if (insn->id == X86_INS_MOVSLDUP) fprintf(out, "s->xmm[%d].u32[0]=_rt.u32[0]; s->xmm[%d].u32[1]=_rt.u32[0]; s->xmm[%d].u32[2]=_rt.u32[2]; s->xmm[%d].u32[3]=_rt.u32[2]; }\n", d,d,d,d);
        else fprintf(out, "s->xmm[%d].u64[0]=_rt.u64[0]; s->xmm[%d].u64[1]=_rt.u64[0]; }\n", d,d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_SHUFPS && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg), imm = (int)x->operands[2].imm;
        fprintf(out, "    { XMMReg _a = s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].u32[0]=_a.u32[%d]; s->xmm[%d].u32[1]=_a.u32[%d]; s->xmm[%d].u32[2]=_b.u32[%d]; s->xmm[%d].u32[3]=_b.u32[%d]; }\n",
                d, imm & 3, d, (imm >> 2) & 3, d, (imm >> 4) & 3, d, (imm >> 6) & 3);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSHUFD && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg), imm = (int)x->operands[2].imm;
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].u32[0]=_b.u32[%d]; s->xmm[%d].u32[1]=_b.u32[%d]; s->xmm[%d].u32[2]=_b.u32[%d]; s->xmm[%d].u32[3]=_b.u32[%d]; }\n",
                d, imm & 3, d, (imm >> 2) & 3, d, (imm >> 4) & 3, d, (imm >> 6) & 3);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PADDD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] += _b.u32[_i]; }\n", d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSUBD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] -= _b.u32[_i]; }\n", d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTTPS2DQ && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].i32[_i] = (int32_t)_b.f32[_i]; }\n", d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTDQ2PS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for (int _i=0;_i<4;_i++) s->xmm[%d].f32[_i] = (float)_b.i32[_i]; }\n", d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PUNPCKLDQ && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a = s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].u32[0]=_a.u32[0]; s->xmm[%d].u32[1]=_b.u32[0]; s->xmm[%d].u32[2]=_a.u32[1]; s->xmm[%d].u32[3]=_b.u32[1]; }\n", d,d,d,d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_UNPCKLPS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a = s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].u32[0]=_a.u32[0]; s->xmm[%d].u32[1]=_b.u32[0]; s->xmm[%d].u32[2]=_a.u32[1]; s->xmm[%d].u32[3]=_b.u32[1]; }\n", d,d,d,d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_MOVLHPS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        fprintf(out, "    s->xmm[%d].u64[1] = s->xmm[%d].u64[0];\n", d, src);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_MOVHLPS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg), src = xmm_idx(x->operands[1].reg);
        fprintf(out, "    s->xmm[%d].u64[0] = s->xmm[%d].u64[1];\n", d, src);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PMOVMSKB && x->op_count == 2) {
        int src = xmm_idx(x->operands[1].reg);
        fmt_write_op(insn, &x->operands[0], "_m", wr, sizeof(wr));
        fprintf(out, "    { uint32_t _m=0; for(int _i=0;_i<16;_i++) if(s->xmm[%d].u8[_i]&0x80) _m|=(1u<<_i); %s }\n", src, wr);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PCMPEQB && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<16;_i++) s->xmm[%d].u8[_i] = (s->xmm[%d].u8[_i] == _b.u8[_i]) ? 0xff : 0; }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PCMPEQD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] = (s->xmm[%d].u32[_i] == _b.u32[_i]) ? 0xffffffffu : 0; }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PCMPGTD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] = (s->xmm[%d].i32[_i] > _b.i32[_i]) ? 0xffffffffu : 0; }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSRAD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        if (x->operands[1].type == X86_OP_IMM) {
            fprintf(out, "    for(int _i=0;_i<4;_i++) s->xmm[%d].i32[_i] >>= %d;\n", d, (int)(x->operands[1].imm > 31 ? 31 : x->operands[1].imm));
        } else {
            fprintf(out, "    { int _c = (int)s->xmm[%d].u64[0]; if(_c>31)_c=31; for(int _i=0;_i<4;_i++) s->xmm[%d].i32[_i] >>= _c; }\n", xmm_idx(x->operands[1].reg), d);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSRLD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        if (x->operands[1].type == X86_OP_IMM) {
            int c = (int)x->operands[1].imm;
            if (c >= 32) fprintf(out, "    s->xmm[%d].u128[0] = 0;\n", d);
            else fprintf(out, "    for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] >>= %d;\n", d, c);
        } else {
            fprintf(out, "    { uint64_t _c = s->xmm[%d].u64[0]; for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] = (_c>=32)?0:(s->xmm[%d].u32[_i]>>_c); }\n", xmm_idx(x->operands[1].reg), d, d);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSLLD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        if (x->operands[1].type == X86_OP_IMM) {
            int c = (int)x->operands[1].imm;
            if (c >= 32) fprintf(out, "    s->xmm[%d].u128[0] = 0;\n", d);
            else fprintf(out, "    for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] <<= %d;\n", d, c);
        } else {
            fprintf(out, "    { uint64_t _c = s->xmm[%d].u64[0]; for(int _i=0;_i<4;_i++) s->xmm[%d].u32[_i] = (_c>=32)?0:(s->xmm[%d].u32[_i]<<_c); }\n", xmm_idx(x->operands[1].reg), d, d);
        }
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSRLDQ && x->op_count == 2 && x->operands[1].type == X86_OP_IMM) {
        int d = xmm_idx(x->operands[0].reg), c = (int)x->operands[1].imm;
        if (c >= 16) fprintf(out, "    s->xmm[%d].u128[0] = 0;\n", d);
        else fprintf(out, "    s->xmm[%d].u128[0] >>= %d;\n", d, c * 8);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSLLDQ && x->op_count == 2 && x->operands[1].type == X86_OP_IMM) {
        int d = xmm_idx(x->operands[0].reg), c = (int)x->operands[1].imm;
        if (c >= 16) fprintf(out, "    s->xmm[%d].u128[0] = 0;\n", d);
        else fprintf(out, "    s->xmm[%d].u128[0] <<= %d;\n", d, c * 8);
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_PUNPCKLBW || insn->id == X86_INS_PUNPCKHBW ||
         insn->id == X86_INS_PUNPCKLWD || insn->id == X86_INS_PUNPCKHWD ||
         insn->id == X86_INS_PUNPCKHDQ || insn->id == X86_INS_PUNPCKLQDQ ||
         insn->id == X86_INS_PUNPCKHQDQ || insn->id == X86_INS_UNPCKLPD ||
         insn->id == X86_INS_UNPCKHPD || insn->id == X86_INS_UNPCKHPS) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a = s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        switch (insn->id) {
            case X86_INS_PUNPCKLBW: fprintf(out, "for(int _i=0;_i<8;_i++){s->xmm[%d].u8[_i*2]=_a.u8[_i];s->xmm[%d].u8[_i*2+1]=_b.u8[_i];}", d, d); break;
            case X86_INS_PUNPCKHBW: fprintf(out, "for(int _i=0;_i<8;_i++){s->xmm[%d].u8[_i*2]=_a.u8[_i+8];s->xmm[%d].u8[_i*2+1]=_b.u8[_i+8];}", d, d); break;
            case X86_INS_PUNPCKLWD: fprintf(out, "for(int _i=0;_i<4;_i++){s->xmm[%d].u16[_i*2]=_a.u16[_i];s->xmm[%d].u16[_i*2+1]=_b.u16[_i];}", d, d); break;
            case X86_INS_PUNPCKHWD: fprintf(out, "for(int _i=0;_i<4;_i++){s->xmm[%d].u16[_i*2]=_a.u16[_i+4];s->xmm[%d].u16[_i*2+1]=_b.u16[_i+4];}", d, d); break;
            case X86_INS_PUNPCKHDQ: case X86_INS_UNPCKHPS: fprintf(out, "s->xmm[%d].u32[0]=_a.u32[2];s->xmm[%d].u32[1]=_b.u32[2];s->xmm[%d].u32[2]=_a.u32[3];s->xmm[%d].u32[3]=_b.u32[3];", d,d,d,d); break;
            case X86_INS_PUNPCKLQDQ: case X86_INS_UNPCKLPD: fprintf(out, "s->xmm[%d].u64[0]=_a.u64[0];s->xmm[%d].u64[1]=_b.u64[0];", d, d); break;
            case X86_INS_PUNPCKHQDQ: case X86_INS_UNPCKHPD: fprintf(out, "s->xmm[%d].u64[0]=_a.u64[1];s->xmm[%d].u64[1]=_b.u64[1];", d, d); break;
            default: break;
        }
        fprintf(out, " }\n");
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_PADDB || insn->id == X86_INS_PADDW || insn->id == X86_INS_PADDQ ||
         insn->id == X86_INS_PSUBB || insn->id == X86_INS_PSUBW || insn->id == X86_INS_PSUBQ ||
         insn->id == X86_INS_PCMPEQW || insn->id == X86_INS_PCMPGTB ||
         insn->id == X86_INS_PMAXUB || insn->id == X86_INS_PMINUB ||
         insn->id == X86_INS_PMULLW || insn->id == X86_INS_PMULHW) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        switch (insn->id) {
            case X86_INS_PADDB: fprintf(out, "for(int _i=0;_i<16;_i++) s->xmm[%d].u8[_i] += _b.u8[_i];", d); break;
            case X86_INS_PSUBB: fprintf(out, "for(int _i=0;_i<16;_i++) s->xmm[%d].u8[_i] -= _b.u8[_i];", d); break;
            case X86_INS_PADDW: fprintf(out, "for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i] += _b.u16[_i];", d); break;
            case X86_INS_PSUBW: fprintf(out, "for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i] -= _b.u16[_i];", d); break;
            case X86_INS_PADDQ: fprintf(out, "for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i] += _b.u64[_i];", d); break;
            case X86_INS_PSUBQ: fprintf(out, "for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i] -= _b.u64[_i];", d); break;
            case X86_INS_PCMPEQW: fprintf(out, "for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i] = (s->xmm[%d].u16[_i]==_b.u16[_i])?0xffff:0;", d, d); break;
            case X86_INS_PCMPGTB: fprintf(out, "for(int _i=0;_i<16;_i++) s->xmm[%d].u8[_i] = (s->xmm[%d].i8[_i]>_b.i8[_i])?0xff:0;", d, d); break;
            case X86_INS_PMAXUB: fprintf(out, "for(int _i=0;_i<16;_i++) if(_b.u8[_i]>s->xmm[%d].u8[_i]) s->xmm[%d].u8[_i]=_b.u8[_i];", d, d); break;
            case X86_INS_PMINUB: fprintf(out, "for(int _i=0;_i<16;_i++) if(_b.u8[_i]<s->xmm[%d].u8[_i]) s->xmm[%d].u8[_i]=_b.u8[_i];", d, d); break;
            case X86_INS_PMULLW: fprintf(out, "for(int _i=0;_i<8;_i++) s->xmm[%d].i16[_i] *= _b.i16[_i];", d); break;
            case X86_INS_PMULHW: fprintf(out, "for(int _i=0;_i<8;_i++) s->xmm[%d].i16[_i] = (int16_t)(((int32_t)s->xmm[%d].i16[_i]*(int32_t)_b.i16[_i])>>16);", d, d); break;
            default: break;
        }
        fprintf(out, " }\n");
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_PSRLW || insn->id == X86_INS_PSLLW || insn->id == X86_INS_PSRAW ||
         insn->id == X86_INS_PSRLQ || insn->id == X86_INS_PSLLQ) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        if (x->operands[1].type == X86_OP_IMM) {
            int c = (int)x->operands[1].imm;
            if (insn->id == X86_INS_PSRLW) fprintf(out, "    for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i]=(%d>=16)?0:(s->xmm[%d].u16[_i]>>%d);\n", d, c, d, c);
            else if (insn->id == X86_INS_PSLLW) fprintf(out, "    for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i]=(%d>=16)?0:(s->xmm[%d].u16[_i]<<%d);\n", d, c, d, c);
            else if (insn->id == X86_INS_PSRAW) fprintf(out, "    for(int _i=0;_i<8;_i++) s->xmm[%d].i16[_i]>>=%d;\n", d, c>15?15:c);
            else if (insn->id == X86_INS_PSRLQ) fprintf(out, "    for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i]=(%d>=64)?0:(s->xmm[%d].u64[_i]>>%d);\n", d, c, d, c);
            else if (insn->id == X86_INS_PSLLQ) fprintf(out, "    for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i]=(%d>=64)?0:(s->xmm[%d].u64[_i]<<%d);\n", d, c, d, c);
        } else {
            int sr = xmm_idx(x->operands[1].reg);
            if (insn->id == X86_INS_PSRLW) fprintf(out, "    { uint64_t _c=s->xmm[%d].u64[0]; for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i]=(_c>=16)?0:(s->xmm[%d].u16[_i]>>_c); }\n", sr, d, d);
            else if (insn->id == X86_INS_PSLLW) fprintf(out, "    { uint64_t _c=s->xmm[%d].u64[0]; for(int _i=0;_i<8;_i++) s->xmm[%d].u16[_i]=(_c>=16)?0:(s->xmm[%d].u16[_i]<<_c); }\n", sr, d, d);
            else if (insn->id == X86_INS_PSRAW) fprintf(out, "    { uint64_t _c=s->xmm[%d].u64[0]; if(_c>15)_c=15; for(int _i=0;_i<8;_i++) s->xmm[%d].i16[_i]>>=_c; }\n", sr, d);
            else if (insn->id == X86_INS_PSRLQ) fprintf(out, "    { uint64_t _c=s->xmm[%d].u64[0]; for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i]=(_c>=64)?0:(s->xmm[%d].u64[_i]>>_c); }\n", sr, d, d);
            else if (insn->id == X86_INS_PSLLQ) fprintf(out, "    { uint64_t _c=s->xmm[%d].u64[0]; for(int _i=0;_i<2;_i++) s->xmm[%d].u64[_i]=(_c>=64)?0:(s->xmm[%d].u64[_i]<<_c); }\n", sr, d, d);
        }
        g_lifted_insns++; return;
    }
    if ((insn->id == X86_INS_ADDPD || insn->id == X86_INS_SUBPD || insn->id == X86_INS_MULPD) && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        const char *op = (insn->id == X86_INS_ADDPD) ? "+=" : (insn->id == X86_INS_SUBPD) ? "-=" : "*=";
        fprintf(out, "s->xmm[%d].f64[0] %s _b.f64[0]; s->xmm[%d].f64[1] %s _b.f64[1]; }\n", d, op, d, op);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSHUFLW && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg), imm = (int)x->operands[2].imm;
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d]=_b; s->xmm[%d].u16[0]=_b.u16[%d]; s->xmm[%d].u16[1]=_b.u16[%d]; s->xmm[%d].u16[2]=_b.u16[%d]; s->xmm[%d].u16[3]=_b.u16[%d]; }\n",
                d, d, imm&3, d, (imm>>2)&3, d, (imm>>4)&3, d, (imm>>6)&3);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PSHUFHW && x->op_count == 3) {
        int d = xmm_idx(x->operands[0].reg), imm = (int)x->operands[2].imm;
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d]=_b; s->xmm[%d].u16[4]=_b.u16[%d]; s->xmm[%d].u16[5]=_b.u16[%d]; s->xmm[%d].u16[6]=_b.u16[%d]; s->xmm[%d].u16[7]=_b.u16[%d]; }\n",
                d, d, 4+(imm&3), d, 4+((imm>>2)&3), d, 4+((imm>>4)&3), d, 4+((imm>>6)&3));
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PACKUSWB && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a=s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<8;_i++){int _v=_a.i16[_i];s->xmm[%d].u8[_i]=_v<0?0:_v>255?255:(uint8_t)_v;} for(int _i=0;_i<8;_i++){int _v=_b.i16[_i];s->xmm[%d].u8[_i+8]=_v<0?0:_v>255?255:(uint8_t)_v;} }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PACKSSDW && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a=s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<4;_i++){int64_t _v=_a.i32[_i];s->xmm[%d].i16[_i]=_v<-32768?-32768:_v>32767?32767:(int16_t)_v;} for(int _i=0;_i<4;_i++){int64_t _v=_b.i32[_i];s->xmm[%d].i16[_i+4]=_v<-32768?-32768:_v>32767?32767:(int16_t)_v;} }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTDQ2PD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u64[0] = ld64(%s); ", ea); }
        fprintf(out, "s->xmm[%d].f64[0]=(double)_b.i32[0]; s->xmm[%d].f64[1]=(double)_b.i32[1]; }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTPS2PD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u64[0] = ld64(%s); ", ea); }
        fprintf(out, "s->xmm[%d].f64[0]=(double)_b.f32[0]; s->xmm[%d].f64[1]=(double)_b.f32[1]; }\n", d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTPD2PS && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].f32[0]=(float)_b.f64[0]; s->xmm[%d].f32[1]=(float)_b.f64[1]; s->xmm[%d].u64[1]=0; }\n", d, d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_CVTTPD2DQ && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _b; ");
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].i32[0]=(int32_t)_b.f64[0]; s->xmm[%d].i32[1]=(int32_t)_b.f64[1]; s->xmm[%d].u64[1]=0; }\n", d, d, d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PMADDWD && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a=s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "for(int _i=0;_i<4;_i++) s->xmm[%d].i32[_i] = (int32_t)_a.i16[_i*2]*(int32_t)_b.i16[_i*2] + (int32_t)_a.i16[_i*2+1]*(int32_t)_b.i16[_i*2+1]; }\n", d);
        g_lifted_insns++; return;
    }
    if (insn->id == X86_INS_PMULUDQ && x->op_count == 2) {
        int d = xmm_idx(x->operands[0].reg);
        fprintf(out, "    { XMMReg _a=s->xmm[%d], _b; ", d);
        if (x->operands[1].type == X86_OP_REG) fprintf(out, "_b = s->xmm[%d]; ", xmm_idx(x->operands[1].reg));
        else { fmt_ea(insn, &x->operands[1], ea, sizeof(ea)); fprintf(out, "_b.u128[0] = ld128(%s); ", ea); }
        fprintf(out, "s->xmm[%d].u64[0] = (uint64_t)_a.u32[0] * _b.u32[0]; s->xmm[%d].u64[1] = (uint64_t)_a.u32[2] * _b.u32[2]; }\n", d, d);
        g_lifted_insns++; return;
    }

    // Fallback for rare/data-in-code instruction
    fprintf(out, "    rt_unimpl(s, 0x%llxULL, \"%s %s\");\n", (unsigned long long)pc, insn->mnemonic, insn->op_str);
    g_unimpl_insns++;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <Animal Well.exe> <out_gen_dir>\n", argv[0]);
        return 1;
    }
    const char *pe_path = argv[1];
    const char *out_dir = argv[2];
    mkdir(out_dir, 0755);

    FILE *f = fopen(pe_path, "rb");
    if (!f) { perror("fopen pe"); return 1; }
    fseek(f, 0, SEEK_END);
    size_t sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != sz) { perror("read pe"); return 1; }
    fclose(f);

    uint32_t pe_off = u32(buf + 0x3c);
    uint16_t num_sec = u16(buf + pe_off + 6);
    uint16_t opt_sz = u16(buf + pe_off + 20);
    uint32_t opt_off = pe_off + 24;
    g_image_base = u64(buf + opt_off + 24);
    g_entry_rva = u32(buf + opt_off + 16);
    g_size_of_image = u32(buf + opt_off + 56);
    uint32_t size_of_headers = u32(buf + opt_off + 60);
    uint32_t sec_off = opt_off + opt_sz;
    uint32_t dd_off = opt_off + 112;

    uint32_t pdata_raw = 0, pdata_vsize = 0;
    for (int i = 0; i < num_sec; i++) {
        const uint8_t *s = buf + sec_off + i * 40;
        memcpy(g_secs[i].name, s, 8);
        g_secs[i].name[8] = 0;
        g_secs[i].vsize = u32(s + 8);
        g_secs[i].va = u32(s + 12);
        g_secs[i].rsize = u32(s + 16);
        g_secs[i].raw = u32(s + 20);
        g_secs[i].chars = u32(s + 36);
        if (strcmp(g_secs[i].name, ".text") == 0) {
            g_text_va = g_secs[i].va;
            g_text_vsize = g_secs[i].vsize;
            g_text_raw = g_secs[i].raw;
        } else if (strcmp(g_secs[i].name, ".pdata") == 0) {
            pdata_vsize = g_secs[i].vsize;
            pdata_raw = g_secs[i].raw;
        }
    }
    g_nsec = num_sec;

    // 1. Write raw mapped PE image (image_data.bin)
    uint8_t *img = calloc(1, g_size_of_image);
    memcpy(img, buf, size_of_headers);
    for (int i = 0; i < g_nsec; i++) {
        uint32_t copy_sz = g_secs[i].rsize;
        if (g_secs[i].va + copy_sz > g_size_of_image) copy_sz = g_size_of_image - g_secs[i].va;
        if (copy_sz > 0 && g_secs[i].raw + copy_sz <= sz) {
            memcpy(img + g_secs[i].va, buf + g_secs[i].raw, copy_sz);
        }
    }
    char img_path[512];
    snprintf(img_path, sizeof(img_path), "%s/image_data.bin", out_dir);
    FILE *imgf = fopen(img_path, "wb");
    fwrite(img, 1, g_size_of_image, imgf);
    fclose(imgf);
    free(img);

    // 2. Parse Import Directory -> g_iat
    uint32_t imp_rva = u32(buf + dd_off + 8);
    uint64_t imp_off = rva_to_off(imp_rva);
    for (int idx = 0; ; idx++) {
        uint32_t orig_ft = u32(buf + imp_off + idx * 20);
        uint32_t name_rva = u32(buf + imp_off + idx * 20 + 12);
        uint32_t ft = u32(buf + imp_off + idx * 20 + 16);
        if (!orig_ft && !name_rva && !ft) break;
        const char *dll = (const char *)(buf + rva_to_off(name_rva));
        uint64_t oft = rva_to_off(orig_ft ? orig_ft : ft);
        for (int k = 0; ; k++) {
            uint64_t val = u64(buf + oft + k * 8);
            if (!val) break;
            IATEntry *e = &g_iat[g_niat++];
            e->iat_va = g_image_base + ft + (uint64_t)k * 8;
            strncpy(e->dll, dll, 63);
            if (val & (1ULL << 63)) {
                e->is_ord = 1;
                e->ord = (uint16_t)(val & 0xffff);
                snprintf(e->func, 127, "ord_%u", e->ord);
            } else {
                e->is_ord = 0;
                uint64_t ibn = rva_to_off((uint32_t)(val & 0x7fffffff));
                strncpy(e->func, (const char *)(buf + ibn + 2), 127);
            }
        }
    }

    // 3. Collect .pdata functions
    uint32_t np = pdata_vsize / 12;
    for (uint32_t i = 0; i < np; i++) {
        uint32_t b = u32(buf + pdata_raw + i * 12);
        uint32_t e = u32(buf + pdata_raw + i * 12 + 4);
        if (b >= g_text_va && e <= g_text_va + g_text_vsize && e > b) {
            g_funcs[g_nfuncs].start = g_image_base + b;
            g_funcs[g_nfuncs].end = g_image_base + e;
            g_nfuncs++;
        }
    }
    qsort(g_funcs, g_nfuncs, sizeof(FuncRange), cmp_func);
    // Deduplicate entries with identical start address (chained unwind info)
    int uniq = 0;
    for (int i = 0; i < g_nfuncs; i++) {
        if (uniq > 0 && g_funcs[i].start == g_funcs[uniq - 1].start) {
            if (g_funcs[i].end > g_funcs[uniq - 1].end) g_funcs[uniq - 1].end = g_funcs[i].end;
        } else {
            g_funcs[uniq++] = g_funcs[i];
        }
    }
    g_nfuncs = uniq;

    // 3b. Discover missing leaf/thunk functions from .rdata/.data pointers + call/jmp imm fixpoint!
    {
        csh h_disc;
        cs_open(CS_ARCH_X86, CS_MODE_64, &h_disc);
        cs_option(h_disc, CS_OPT_DETAIL, CS_OPT_ON);
        uint64_t text_lo = g_image_base + g_text_va;
        uint64_t text_hi = text_lo + g_text_vsize;

        // Seed from .rdata and .data aligned 8-byte pointers into .text
        {
            uint64_t seed_starts[2048];
            int nseed = 0;
            for (int si = 0; si < g_nsec; si++) {
                if (strcmp(g_secs[si].name, ".rdata") != 0 && strcmp(g_secs[si].name, ".data") != 0) continue;
                uint32_t off = g_secs[si].raw;
                uint32_t rsz = g_secs[si].rsize;
                for (uint32_t o = 0; o + 8 <= rsz; o += 8) {
                    uint64_t v = u64(buf + off + o);
                    if (v < text_lo || v >= text_hi) continue;
                    if (has_func(v)) continue;
                    int inside = 0;
                    for (int m = 0; m < g_nfuncs; m++) {
                        if (v > g_funcs[m].start && v < g_funcs[m].end) { inside = 1; break; }
                    }
                    if (inside) continue;
                    int dup = 0;
                    for (int m = 0; m < nseed; m++) if (seed_starts[m] == v) { dup = 1; break; }
                    if (!dup && nseed < 2048) seed_starts[nseed++] = v;
                }
            }
            if (nseed > 0) {
                printf("  Data-ptr seed: found %d function pointers\n", nseed);
                for (int i = 0; i < nseed && g_nfuncs < 8192; i++) {
                    uint64_t s = seed_starts[i];
                    uint64_t e = text_hi;
                    if (e > s + 4096) e = s + 4096;
                    for (int m = 0; m < g_nfuncs; m++) {
                        if (g_funcs[m].start > s && g_funcs[m].start < e) e = g_funcs[m].start;
                    }
                    const uint8_t *code = buf + g_text_raw + (s - text_lo);
                    cs_insn *insns = NULL;
                    size_t cnt = cs_disasm(h_disc, code, (size_t)(e - s), s, 0, &insns);
                    uint64_t max_br = s, real_e = e;
                    for (size_t k = 0; k < cnt; k++) {
                        const cs_x86 *x = &insns[k].detail->x86;
                        if ((insns[k].id == X86_INS_JMP || is_jcc(insns[k].id)) &&
                            x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                            uint64_t tgt = (uint64_t)x->operands[0].imm;
                            if (tgt >= s && tgt < e && tgt > max_br) max_br = tgt;
                        }
                        uint64_t next_a = insns[k].address + insns[k].size;
                        if (insns[k].id == X86_INS_INT3 && insns[k].address >= max_br) { real_e = insns[k].address; break; }
                        if ((insns[k].id == X86_INS_RET || insns[k].id == X86_INS_JMP) && next_a > max_br) { real_e = next_a; break; }
                    }
                    if (cnt > 0) cs_free(insns, cnt);
                    if (real_e > s) {
                        g_funcs[g_nfuncs].start = s;
                        g_funcs[g_nfuncs].end = real_e;
                        g_nfuncs++;
                    }
                }
                qsort(g_funcs, g_nfuncs, sizeof(FuncRange), cmp_func);
                int u = 0;
                for (int i = 0; i < g_nfuncs; i++) {
                    if (u > 0 && g_funcs[i].start == g_funcs[u - 1].start) {
                        if (g_funcs[i].end > g_funcs[u - 1].end) g_funcs[u - 1].end = g_funcs[i].end;
                    } else g_funcs[u++] = g_funcs[i];
                }
                g_nfuncs = u;
            }
        }

        for (int pass = 0; pass < 8; pass++) {
            uint64_t new_starts[4096];
            int nnew = 0;
            for (int i = 0; i < g_nfuncs; i++) {
                uint64_t fstart = g_funcs[i].start;
                uint64_t fend = g_funcs[i].end;
                if (fend <= fstart || fstart < text_lo || fend > text_hi) continue;
                const uint8_t *code = buf + g_text_raw + (fstart - text_lo);
                size_t fsz = (size_t)(fend - fstart);
                cs_insn *insns = NULL;
                size_t cnt = cs_disasm(h_disc, code, fsz, fstart, 0, &insns);
                for (size_t k = 0; k < cnt; k++) {
                    const cs_x86 *x = &insns[k].detail->x86;
                    if ((insns[k].id == X86_INS_CALL || insns[k].id == X86_INS_JMP || is_jcc(insns[k].id)) &&
                        x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                        uint64_t tgt = (uint64_t)x->operands[0].imm;
                        if (tgt < text_lo || tgt >= text_hi) continue;
                        if (insns[k].id != X86_INS_CALL && tgt >= fstart && tgt < fend) continue;
                        // Check if already a known function start
                        if (has_func(tgt)) continue;
                        // Check if inside another function
                        int inside = 0;
                        for (int m = 0; m < g_nfuncs; m++) {
                            if (tgt > g_funcs[m].start && tgt < g_funcs[m].end) { inside = 1; break; }
                        }
                        if (inside) continue;
                        int dup = 0;
                        for (int m = 0; m < nnew; m++) if (new_starts[m] == tgt) { dup = 1; break; }
                        if (!dup && nnew < 4096) new_starts[nnew++] = tgt;
                    }
                }
                if (cnt > 0) cs_free(insns, cnt);
            }
            if (nnew == 0) break;
            printf("  Discovery pass %d: found %d leaf/thunk functions\n", pass + 1, nnew);
            for (int i = 0; i < nnew && g_nfuncs < 8192; i++) {
                uint64_t s = new_starts[i];
                // Bound end at next function start or max 4096 bytes
                uint64_t e = text_hi;
                if (e > s + 4096) e = s + 4096;
                for (int m = 0; m < g_nfuncs; m++) {
                    if (g_funcs[m].start > s && g_funcs[m].start < e) e = g_funcs[m].start;
                }
                // Tighten end at first int3/ret/uncond jmp past max local branch
                const uint8_t *code = buf + g_text_raw + (s - text_lo);
                cs_insn *insns = NULL;
                size_t cnt = cs_disasm(h_disc, code, (size_t)(e - s), s, 0, &insns);
                uint64_t max_br = s;
                uint64_t real_e = e;
                for (size_t k = 0; k < cnt; k++) {
                    const cs_x86 *x = &insns[k].detail->x86;
                    if ((insns[k].id == X86_INS_JMP || is_jcc(insns[k].id)) &&
                        x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                        uint64_t tgt = (uint64_t)x->operands[0].imm;
                        if (tgt >= s && tgt < e && tgt > max_br) max_br = tgt;
                    }
                    uint64_t next_a = insns[k].address + insns[k].size;
                    if (insns[k].id == X86_INS_INT3) {
                        if (insns[k].address >= max_br) { real_e = insns[k].address; break; }
                    }
                    if ((insns[k].id == X86_INS_RET || insns[k].id == X86_INS_JMP) && next_a > max_br) {
                        real_e = next_a;
                        break;
                    }
                }
                if (cnt > 0) cs_free(insns, cnt);
                if (real_e > s) {
                    g_funcs[g_nfuncs].start = s;
                    g_funcs[g_nfuncs].end = real_e;
                    g_nfuncs++;
                }
            }
            qsort(g_funcs, g_nfuncs, sizeof(FuncRange), cmp_func);
            // Deduplicate
            int u = 0;
            for (int i = 0; i < g_nfuncs; i++) {
                if (u > 0 && g_funcs[i].start == g_funcs[u - 1].start) {
                    if (g_funcs[i].end > g_funcs[u - 1].end) g_funcs[u - 1].end = g_funcs[i].end;
                } else g_funcs[u++] = g_funcs[i];
            }
            g_nfuncs = u;
        }
        cs_close(&h_disc);
    }

    // 4. Write pe_info.h
    char hdr_path[512];
    snprintf(hdr_path, sizeof(hdr_path), "%s/pe_info.h", out_dir);
    FILE *hf = fopen(hdr_path, "w");
    fprintf(hf, "#pragma once\n#include <stdint.h>\n\n");
    fprintf(hf, "#define PE_IMAGE_BASE    0x%llxULL\n", (unsigned long long)g_image_base);
    fprintf(hf, "#define PE_SIZE_OF_IMAGE 0x%xU\n", g_size_of_image);
    fprintf(hf, "#define PE_ENTRY_VA      0x%llxULL\n", (unsigned long long)(g_image_base + g_entry_rva));
    fprintf(hf, "#define PE_TLS_IDX_VA    0x142d9a394ULL\n");
    fprintf(hf, "#define PE_NUM_IAT       %d\n", g_niat);
    fprintf(hf, "#define PE_NUM_FUNCS     %d\n\n", g_nfuncs);
    fprintf(hf, "typedef struct { uint64_t va; const char *dll; const char *func; int is_ord; uint16_t ord; } IATDesc;\n");
    fprintf(hf, "extern const IATDesc g_iat_table[PE_NUM_IAT];\n");
    fclose(hf);

    // 5. Lift all functions sharded into files of 100
    csh handle;
    cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    const int SHARD = 100;
    int nshards = (g_nfuncs + SHARD - 1) / SHARD;

    // Emit declarations header
    char decl_path[512];
    snprintf(decl_path, sizeof(decl_path), "%s/funcs_decl.h", out_dir);
    FILE *df = fopen(decl_path, "w");
    fprintf(df, "#pragma once\n#include \"../src/cpu.h\"\n\n");
    for (int i = 0; i < g_nfuncs; i++) {
        fprintf(df, "void fn_%llx(CPUState *s);\n", (unsigned long long)g_funcs[i].start);
    }
    fclose(df);

    for (int sh = 0; sh < nshards; sh++) {
        char spath[512];
        snprintf(spath, sizeof(spath), "%s/funcs_%02d.c", out_dir, sh);
        FILE *sf = fopen(spath, "w");
        fprintf(sf, "#include \"funcs_decl.h\"\n\n");
        int start_i = sh * SHARD;
        int end_i = start_i + SHARD;
        if (end_i > g_nfuncs) end_i = g_nfuncs;

        for (int i = start_i; i < end_i; i++) {
            uint64_t fstart = g_funcs[i].start;
            uint64_t fend = g_funcs[i].end;
            size_t fsz = (size_t)(fend - fstart);
            const uint8_t *code = buf + g_text_raw + (fstart - (g_image_base + g_text_va));

            cs_insn *insns = NULL;
            size_t count = cs_disasm(handle, code, fsz, fstart, 0, &insns);

            uint64_t labels[4096];
            size_t nlabels = 0;
            int has_ind_jmp = 0;
            for (size_t k = 0; k < count; k++) {
                const cs_x86 *x = &insns[k].detail->x86;
                if (insns[k].id == X86_INS_JMP && x->op_count == 1 && x->operands[0].type != X86_OP_IMM) {
                    if (!(x->operands[0].type == X86_OP_MEM && x->operands[0].mem.base == X86_REG_RIP &&
                          find_iat(insns[k].address + insns[k].size + x->operands[0].mem.disp))) {
                        has_ind_jmp = 1;
                    }
                }
                if ((insns[k].id == X86_INS_JMP || is_jcc(insns[k].id)) &&
                    x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                    uint64_t tgt = (uint64_t)x->operands[0].imm;
                    if (tgt >= fstart && tgt < fend) {
                        for (size_t m = 0; m < count; m++) {
                            if (insns[m].address == tgt) {
                                add_label(labels, &nlabels, 4096, tgt);
                                break;
                            }
                        }
                    }
                }
            }

            // Fast native ARM64 overrides for MSVC CRT memcpy/memmove & memset
            if (fstart == 0x140114680ULL) {
                fprintf(sf, "void fn_140114680(CPUState *s) { if (s->r[1] && s->r[2] && s->r[8]) memmove((void*)(uintptr_t)s->r[1], (const void*)(uintptr_t)s->r[2], (size_t)s->r[8]); s->r[0] = s->r[1]; s->r[4] += 8; }\n\n");
                if (count > 0) cs_free(insns, count);
                continue;
            }
            if (fstart == 0x140114d30ULL) {
                fprintf(sf, "void fn_140114d30(CPUState *s) { if (s->r[1] && s->r[8]) memset((void*)(uintptr_t)s->r[1], (int)(s->r[2] & 0xff), (size_t)s->r[8]); s->r[0] = s->r[1]; s->r[4] += 8; }\n\n");
                if (count > 0) cs_free(insns, count);
                continue;
            }

            fprintf(sf, "void fn_%llx(CPUState *s) {\n", (unsigned long long)fstart);
            if (has_ind_jmp) {
                fprintf(sf, "    uint64_t __jt_target = 0; (void)__jt_target;\n");
            }
            for (size_t k = 0; k < count; k++) {
                if (has_ind_jmp || has_label(labels, nlabels, insns[k].address)) {
                    fprintf(sf, "L_%llx:;\n", (unsigned long long)insns[k].address);
                }
                const cs_x86 *x = &insns[k].detail->x86;
                if ((insns[k].id == X86_INS_JMP || is_jcc(insns[k].id)) &&
                    x->op_count == 1 && x->operands[0].type == X86_OP_IMM) {
                    uint64_t tgt = (uint64_t)x->operands[0].imm;
                    if (tgt >= fstart && tgt < fend && !has_label(labels, nlabels, tgt)) {
                        if (insns[k].id == X86_INS_JMP) {
                            fprintf(sf, "    if (rt_jmp_indirect(s, 0x%llxULL)) return; return;\n", (unsigned long long)tgt);
                        } else {
                            fprintf(sf, "    if (%s) { rt_jmp_indirect(s, 0x%llxULL); return; }\n", cc_expr(insns[k].id), (unsigned long long)tgt);
                        }
                        continue;
                    }
                }
                emit_insn(sf, &insns[k], fstart, fend);
            }
            if (has_ind_jmp) {
                fprintf(sf, "    return;\n__jt_dispatch:\n    switch (__jt_target) {\n");
                for (size_t k = 0; k < count; k++) {
                    fprintf(sf, "        case 0x%llxULL: goto L_%llx;\n",
                            (unsigned long long)insns[k].address, (unsigned long long)insns[k].address);
                }
                fprintf(sf, "        default: rt_jmp_indirect(s, __jt_target); return;\n    }\n");
            }
            fprintf(sf, "}\n\n");
            if (count > 0) cs_free(insns, count);
        }
        fclose(sf);
    }

    cs_close(&handle);

    // 6. Emit dispatch.c
    char disp_path[512];
    snprintf(disp_path, sizeof(disp_path), "%s/dispatch.c", out_dir);
    FILE *dispf = fopen(disp_path, "w");
    fprintf(dispf, "#include \"pe_info.h\"\n#include \"funcs_decl.h\"\n\n");
    fprintf(dispf, "const IATDesc g_iat_table[PE_NUM_IAT] = {\n");
    for (int i = 0; i < g_niat; i++) {
        fprintf(dispf, "    { 0x%llxULL, \"%s\", \"%s\", %d, %u },\n",
                (unsigned long long)g_iat[i].iat_va, g_iat[i].dll, g_iat[i].func, g_iat[i].is_ord, g_iat[i].ord);
    }
    fprintf(dispf, "};\n\n");
    fprintf(dispf, "typedef struct { uint64_t va; LiftedFn fn; } FuncEntry;\n");
    fprintf(dispf, "const FuncEntry g_func_table[PE_NUM_FUNCS] = {\n");
    for (int i = 0; i < g_nfuncs; i++) {
        fprintf(dispf, "    { 0x%llxULL, fn_%llx },\n",
                (unsigned long long)g_funcs[i].start, (unsigned long long)g_funcs[i].start);
    }
    fprintf(dispf, "};\n");
    fclose(dispf);

    printf("Lifted %d functions into %d shards!\n", g_nfuncs, nshards);
    printf("IAT entries: %d\n", g_niat);
    printf("Instructions lifted: %llu, unimplemented fallback: %llu (%.2f%% native lifted!)\n",
           (unsigned long long)g_lifted_insns, (unsigned long long)g_unimpl_insns,
           100.0 * g_lifted_insns / ((g_lifted_insns + g_unimpl_insns) ? (g_lifted_insns + g_unimpl_insns) : 1));
    free(buf);
    return 0;
}
