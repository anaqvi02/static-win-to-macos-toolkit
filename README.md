# static-win-to-macos-toolkit

Ahead-of-time **static Windows PE32+ x86-64 → native macOS ARM64 Mach-O** translation tools, runtime shims, shader conversion pipeline, coverage audit scripts, and an agent skill.

**Zero Wine wrapper. Zero Rosetta. Zero runtime JIT.** The translated binary links solely against Apple system frameworks (`Cocoa`, `Metal`, `QuartzCore`, `AudioToolbox`, `AppKit`, `CoreFoundation`, `Foundation`, `libobjc`, `libSystem`).

> Note: This repository contains **only** the original translator tools, native macOS runtime shims, helper scripts, and skill documentation — **no** copyrighted game binaries, assets, shaders, or lifted code.

## Contents

- **`tools/`**
  - `analyze_pe.c` — PE32+ analyzer (`ImageBase`, sections, `.pdata`, IAT imports, embedded DXBC shaders).
  - `lift.c` — Capstone-based static x86-64 → sharded C lifter with universal `switch (__jt_target)` jump-table dispatch, `.rdata`/`.data` function pointer seeding, and multi-pass call discovery.
  - `convert_shaders.c` — Ahead-of-time `DXBC` → `DXIL` → `.metallib` converter (build-time only, using `libdxilconv.dylib` + `libmetalirconverter.dylib`).
  - `extract_icon.py` — Extracts application icons from PE `.rsrc` into macOS `.icns`.
  - `dis_one.c`, `test_map.c` — Small inspection/testing utilities.
- **`runtime/`**
  - `cpu.h`, `runtime.h`, `runtime.c` — `CPUState` definition, flat PE image mapping at preferred `ImageBase` with ASLR `execv` retry, fake Win64 TEB/PEB/TLS, IAT thunk pool, signal/unimpl backtraces.
  - `win32_kernel.c` — Core `KERNEL32` shims (threads, critical sections, TLS, memory, timers, DLL loading).
  - `win32_user.m` — Cocoa `NSWindow` + `CAMetalLayer`, Retina backing scale sync, keyboard (`VK_*`) & mouse input.
  - `win32_misc.c` — `ole32`, `SHELL32`, `WINMM`, `XINPUT`, `SETUPAPI`, and stub `steam_api64` shims.
  - `xaudio2_core.c` — 48 kHz stereo `float32` CoreAudio `AudioQueue` mixer with per-voice ring buffers and linear resampling.
  - `d3d12_metal.m` — D3D12/DXGI command-list replay onto Metal with `IRDescriptorTableEntry` top-level argument buffers, cached `MTLTextureType2DArray` SRV views, collision-free synthetic buffer VAs, and a fullscreen triangle Retina present pass.
- **`scripts/`**
  - `gen_shader_tlab.py` — Generates `shader_tlab.h` from `*.reflection.json` files.
  - `audit_coverage.py` — Exhaustive static audit of remaining `rt_unimpl` instructions and unlifted `.text` / `.rdata` / `.data` leaf/thunk functions.
- **`skill/static-win-to-macos/SKILL.md`** — Reusable agent skill capturing the full pipeline and every Win64→ARM64 / Metal `IRConverter` pitfall.

## License

MIT — see [LICENSE](LICENSE).
