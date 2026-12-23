#!/usr/bin/env python3
"""Summarize a live stderr trace from a statically translated Windows->macOS binary."""
import re
import sys
from collections import Counter


def summarize(path: str) -> int:
    with open(path, "r", errors="replace") as f:
        text = f.read()

    lines = text.splitlines()
    presents = re.findall(
        r"Present\(\)\s+frame=(\d+)\s+draws=(\d+)\s+clears=(\d+)\s+psos=(\d+)/(\d+)\s+tex=(\d+)\s+buf=(\d+)",
        text,
    )
    signals = [l for l in lines if "[SIGNAL" in l]
    unimpl = [l for l in lines if "UNIMPL" in l]
    unresolved = [l for l in lines if "UNRESOLVED" in l]
    null_procs = re.findall(r'GetProcAddress\("([^"]+)"\)\s*->\s*NULL', text)
    deferred = [l for l in lines if "[deferred]" in l]
    audio_started = any("AudioQueue started" in l for l in lines)
    reverb_count = sum(1 for l in lines if "CreateReverb" in l)
    shaders = re.findall(r"Loaded\s+(\d+)/(\d+)\s+ahead-of-time Metal shader", text)

    print("=== Static Translation Live Trace Summary ===")
    if shaders:
        print(f"Shaders loaded : {shaders[-1][0]}/{shaders[-1][1]}")
    if presents:
        fr, dr, cl, pc, pr, tx, bf = presents[-1]
        print(f"Last Present   : frame={fr} draws={dr} clears={cl} psos={pc}/{pr} tex={tx} buf={bf}")
        if int(fr) > 0:
            print(f"Avg draws/frame: {int(dr) / int(fr):.1f}")
    else:
        print("Last Present   : NONE")

    print(f"CoreAudio      : {'STARTED' if audio_started else 'NOT STARTED'} (reverb instances: {reverb_count})")
    print(f"Deferred thrds : {len(deferred)}")
    print(f"NULL GetProc   : {len(null_procs)} ({len(set(null_procs))} unique)")
    if null_procs:
        top = ", ".join(f"{k}({v})" for k, v in Counter(null_procs).most_common(8))
        print(f"  top missing  : {top}")

    print(f"SIGNAL traps   : {len(signals)}")
    for s in signals[:5]:
        print(f"  {s}")
    print(f"UNIMPL traps   : {len(unimpl)}")
    for u in unimpl[:5]:
        print(f"  {u}")
    print(f"UNRESOLVED     : {len(unresolved)}")
    for u in unresolved[:5]:
        print(f"  {u}")

    return 1 if (signals or unimpl or unresolved) else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <stderr.log>", file=sys.stderr)
        sys.exit(2)
    sys.exit(summarize(sys.argv[1]))
