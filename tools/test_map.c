#include <stdio.h>
#include <sys/mman.h>
#include <stdint.h>
int main(void) {
    void *p = mmap((void*)0x140000000ULL, 0x3000000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
    printf("hinted mmap returned: %p\n", p);
    return (p == (void*)0x140000000ULL) ? 0 : 1;
}
