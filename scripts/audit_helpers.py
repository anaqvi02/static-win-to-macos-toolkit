#!/usr/bin/env python3
"""Verify hand-written helper functions in extra_funcs.c against raw PE bytes via tools/dis_one."""
import re
import subprocess
import sys


def main() -> int:
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <extra_funcs.c> <dis_one-binary>", file=sys.stderr)
        return 2

    src_path, dis_one = sys.argv[1], sys.argv[2]
    with open(src_path, "r") as f:
        code = f.read()

    funcs = re.findall(r"^void\s+fn_([0-9a-fA-F]+)\s*\(", code, flags=re.M)
    print(f"Found {len(funcs)} hand-written fn_<va> helpers in {src_path}")

    suspicious = []
    for hx in funcs:
        va = f"0x{hx}"
        res = subprocess.run([dis_one, va], capture_output=True, text=True)
        if res.returncode != 0 or not res.stdout.strip():
            suspicious.append((va, "dis_one failed or empty"))
            continue
        lines = res.stdout.strip().splitlines()
        tail = lines[-1]
        if "jmp" in tail and "0x" in tail:
            target = re.search(r"(0x[0-9a-fA-F]+)", tail)
            if target and target.group(1).lower() not in code.lower():
                suspicious.append((va, f"tail-jumps to {target.group(1)} not mentioned in helper"))

    if suspicious:
        print(f"\nReview {len(suspicious)} helpers:")
        for va, msg in suspicious:
            print(f"  {va}: {msg}")
        return 1

    print("OK: no obvious missing tail-call targets detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
