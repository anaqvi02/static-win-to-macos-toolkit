#!/usr/bin/env python3
"""
Exhaustive static coverage audit for a lifted PE32+ x86-64 -> C translation.

Usage:
  python3 scripts/audit_coverage.py <path/to/app.exe> <path/to/gen_dir> [extra_funcs.c]
"""
import collections
import glob
import os
import re
import struct
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip())
        sys.exit(2)

    exe_path, gen_dir = sys.argv[1], sys.argv[2]
    extra_path = sys.argv[3] if len(sys.argv) > 3 else None

    # 1. Audit remaining rt_unimpl calls
    avx = aes = data = real = 0
    real_ops = collections.Counter()
    for p in sorted(glob.glob(os.path.join(gen_dir, "funcs_*.c"))):
        for line in open(p, errors="ignore"):
            m = re.search(r'rt_unimpl\(s, 0x[0-9a-f]+ULL, "([a-z0-9]+)', line)
            if not m:
                continue
            mn = m.group(1)
            if mn.startswith("aes"):
                aes += 1
            elif mn.startswith("v"):
                avx += 1
            elif mn in (
                "int", "int1", "in", "out", "insd", "sti", "cli", "hlt",
                "retf", "wait", "jrcxz", "loopne", "lahf", "sahf", "cmpsd", "fdivr",
            ):
                data += 1
            else:
                real += 1
                real_ops[mn] += 1

    print("=== rt_unimpl Summary ===")
    print(f"  AVX2/FMA (CPUID-gated): {avx}")
    print(f"  AES-NI   (CPUID-gated): {aes}")
    print(f"  Likely data bytes:      {data}")
    print(f"  Real x86/SSE remaining: {real} {dict(real_ops.most_common(15))}")

    # 2. Load known lifted function addresses
    known = set()
    for path in [os.path.join(gen_dir, "dispatch.c"), extra_path]:
        if not path or not os.path.exists(path):
            continue
        for line in open(path, errors="ignore"):
            m = re.search(r"(0x[0-9a-fA-F]+)ULL", line)
            if m:
                known.add(int(m.group(1), 16))

    # 3. Parse PE sections
    pe = open(exe_path, "rb").read()
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", pe, pe_off + 20)[0]
    image_base = struct.unpack_from("<Q", pe, pe_off + 24 + 24)[0]
    sec_off = pe_off + 24 + opt_sz

    secs = {}
    for i in range(nsec):
        o = sec_off + i * 40
        name = pe[o : o + 8].rstrip(b"\x00").decode(errors="ignore")
        vsz, va_s, rsz, ptr = struct.unpack_from("<IIII", pe, o + 8)
        secs[name] = (image_base + va_s, vsz, rsz, ptr)

    txt_va, txt_vsz, _, txt_ptr = secs[".text"]
    starts = {
        txt_va + o
        for o in range(16, txt_vsz - 16, 16)
        if (txt_va + o) not in known and pe[txt_ptr + o - 1] == 0xCC and pe[txt_ptr + o] != 0xCC
    }

    lea_missing = set()
    for i in range(txt_vsz - 7):
        if pe[txt_ptr + i] in (0x48, 0x4C) and pe[txt_ptr + i + 1] == 0x8D and (pe[txt_ptr + i + 2] & 0xC7) == 0x05:
            tgt = txt_va + i + 7 + struct.unpack_from("<i", pe, txt_ptr + i + 3)[0]
            if tgt in starts:
                lea_missing.add(tgt)

    rdata_missing = set()
    for sn in (".rdata", ".data"):
        if sn not in secs:
            continue
        _, vsz, rsz, ptr = secs[sn]
        for i in range(0, min(vsz, rsz) - 8, 8):
            val = struct.unpack_from("<Q", pe, ptr + i)[0]
            if val in starts:
                rdata_missing.add(val)

    print("\n=== Missing .pdata Leaf/Thunk Audit ===")
    print(f"  Known lifted functions:            {len(known)}")
    print(f"  LEA [rip+disp32] missing targets:  {len(lea_missing)}")
    for va in sorted(lea_missing):
        print(f"    0x{va:x}")
    print(f"  .rdata/.data ptr missing targets:  {len(rdata_missing)}")
    for va in sorted(rdata_missing):
        print(f"    0x{va:x}")


if __name__ == "__main__":
    main()
