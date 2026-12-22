#include <capstone/capstone.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
int main(int argc, char **argv) {
    uint64_t va = strtoull(argv[1], NULL, 0);
    FILE *f = fopen("gen/image_data.bin", "rb");
    fseek(f, (long)(va - 0x140000000ULL), SEEK_SET);
    uint8_t buf[256];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    csh h; cs_open(CS_ARCH_X86, CS_MODE_64, &h);
    cs_insn *ins; size_t c = cs_disasm(h, buf, n, va, 0, &ins);
    for (size_t i = 0; i < c; i++) {
        printf("0x%llx: %-10s %s\n", (unsigned long long)ins[i].address, ins[i].mnemonic, ins[i].op_str);
        if (ins[i].id == X86_INS_RET || ins[i].id == X86_INS_INT3) break;
    }
    cs_free(ins, c); cs_close(&h);
    return 0;
}
