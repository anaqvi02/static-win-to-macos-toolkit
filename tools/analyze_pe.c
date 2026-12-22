#include <capstone/capstone.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[32];
    uint64_t count;
} MnemonicCount;

static int cmp_mc(const void *a, const void *b) {
    const MnemonicCount *ma = (const MnemonicCount *)a;
    const MnemonicCount *mb = (const MnemonicCount *)b;
    if (mb->count != ma->count) return (mb->count > ma->count) ? 1 : -1;
    return strcmp(ma->name, mb->name);
}

static uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint64_t u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <pe>\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END);
    size_t sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != sz) { perror("read"); return 1; }
    fclose(f);

    uint32_t pe_off = u32(buf + 0x3c);
    uint16_t num_sec = u16(buf + pe_off + 6);
    uint16_t opt_sz = u16(buf + pe_off + 20);
    uint32_t opt_off = pe_off + 24;
    uint64_t image_base = u64(buf + opt_off + 24);
    uint32_t entry_rva = u32(buf + opt_off + 16);
    uint32_t sec_off = opt_off + opt_sz;

    uint32_t text_va = 0, text_vsize = 0, text_raw = 0, text_rsize = 0;
    uint32_t pdata_raw = 0, pdata_vsize = 0;
    for (int i = 0; i < num_sec; i++) {
        const uint8_t *s = buf + sec_off + i * 40;
        if (memcmp(s, ".text\0\0\0", 8) == 0) {
            text_vsize = u32(s + 8);
            text_va = u32(s + 12);
            text_rsize = u32(s + 16);
            text_raw = u32(s + 20);
        } else if (memcmp(s, ".pdata\0\0", 8) == 0) {
            pdata_vsize = u32(s + 8);
            pdata_raw = u32(s + 20);
        }
    }

    printf("ImageBase=0x%llx Entry=0x%llx .text VA=0x%x size=%u .pdata funcs=%u\n",
           (unsigned long long)image_base, (unsigned long long)(image_base + entry_rva),
           text_va, text_vsize, pdata_vsize / 12);

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        fprintf(stderr, "cs_open failed\n");
        return 1;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    MnemonicCount mcs[1024];
    size_t nmc = 0;
    uint64_t total_insns = 0, failed_bytes = 0;
    uint64_t indirect_jmp = 0, indirect_call = 0, rep_cnt = 0, lock_cnt = 0, tls_cnt = 0;

    // Disassemble per .pdata function + also linear sweep of .text
    uint32_t nfuncs = pdata_vsize / 12;
    uint32_t pdata_covered = 0;
    cs_insn *insn = cs_malloc(handle);

    for (uint32_t i = 0; i < nfuncs; i++) {
        uint32_t begin = u32(buf + pdata_raw + i * 12);
        uint32_t end = u32(buf + pdata_raw + i * 12 + 4);
        if (begin < text_va || end > text_va + text_vsize || end <= begin) continue;
        pdata_covered += (end - begin);
        const uint8_t *code = buf + text_raw + (begin - text_va);
        size_t code_sz = end - begin;
        uint64_t addr = image_base + begin;

        while (code_sz > 0) {
            if (!cs_disasm_iter(handle, &code, &code_sz, &addr, insn)) {
                failed_bytes++;
                code++;
                code_sz--;
                addr++;
                continue;
            }
            total_insns++;
            if (insn->detail) {
                const cs_x86 *x = &insn->detail->x86;
                if (x->prefix[0] == X86_PREFIX_LOCK) lock_cnt++;
                if (x->prefix[0] == X86_PREFIX_REP || x->prefix[0] == X86_PREFIX_REPE || x->prefix[0] == X86_PREFIX_REPNE) rep_cnt++;
                for (int k = 0; k < x->op_count; k++) {
                    if (x->operands[k].type == X86_OP_MEM && x->operands[k].mem.segment == X86_REG_GS) tls_cnt++;
                }
                if (insn->id == X86_INS_JMP && x->op_count == 1 && x->operands[0].type != X86_OP_IMM) indirect_jmp++;
                if (insn->id == X86_INS_CALL && x->op_count == 1 && x->operands[0].type != X86_OP_IMM) indirect_call++;
            }
            size_t found = nmc;
            for (size_t j = 0; j < nmc; j++) {
                if (strcmp(mcs[j].name, insn->mnemonic) == 0) { found = j; break; }
            }
            if (found == nmc && nmc < 1024) {
                strncpy(mcs[nmc].name, insn->mnemonic, 31);
                mcs[nmc].count = 1;
                nmc++;
            } else if (found < nmc) {
                mcs[found].count++;
            }
        }
    }

    cs_free(insn, 1);
    cs_close(&handle);

    qsort(mcs, nmc, sizeof(MnemonicCount), cmp_mc);
    printf(".pdata covers %u / %u bytes (%.1f%%) of .text\n", pdata_covered, text_vsize,
           100.0 * pdata_covered / (text_vsize ? text_vsize : 1));
    printf("Total insns: %llu, failed bytes: %llu, unique mnemonics: %zu\n",
           (unsigned long long)total_insns, (unsigned long long)failed_bytes, nmc);
    printf("indirect_jmp=%llu indirect_call=%llu rep=%llu lock=%llu gs_seg=%llu\n",
           (unsigned long long)indirect_jmp, (unsigned long long)indirect_call,
           (unsigned long long)rep_cnt, (unsigned long long)lock_cnt, (unsigned long long)tls_cnt);

    printf("\nAll mnemonics (top 100):\n");
    for (size_t i = 0; i < nmc && i < 100; i++) {
        printf("  %-14s %llu\n", mcs[i].name, (unsigned long long)mcs[i].count);
    }
    if (nmc > 100) {
        printf("\nRemaining mnemonics (%zu):\n", nmc - 100);
        for (size_t i = 100; i < nmc; i++) {
            printf("  %s(%llu)", mcs[i].name, (unsigned long long)mcs[i].count);
            if ((i - 100) % 6 == 5) printf("\n");
        }
        printf("\n");
    }
    free(buf);
    return 0;
}
