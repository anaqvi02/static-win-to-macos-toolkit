---
name: funky-win-game-to-macos
description: Translate weird, quirky, or custom-engine Windows indie games (PE32+ x86-64) into standalone native macOS ARM64 Mach-O apps. Use alongside static-win-to-macos when dealing with non-standard engines, obfuscated/missing .pdata leaf functions, truncated jump tables, #pragma pack(1) COM structs (XAudio2), embedded audio codecs, D3D12->Metal IRConverter quirks, CRT fastfails, or backslash save paths.
---

# Translating Weird & Funky Windows Games to Native macOS ARM64

Field guide for the sharp edges that actually break **custom-engine / quirky indie Windows games** during ahead-of-time static x86-64 → ARM64 translation (no Wine, no Rosetta, no runtime JIT).

Use this together with `static-win-to-macos` (which covers the core PE → C lift → Metal pipeline).

## 1. Triage the Weirdness First

Before writing any runtime shim, run `analyze_pe` and check for these classic indie-game quirks:
- **Custom / monolithic `.exe` with embedded assets**: Look for raw `OggS` (Vorbis), `RIFF`/`WAVE`, `DXBC`, or PNG/zlib signatures directly inside `.rdata`/`.data`.
- **Tiny helper functions missing from `.pdata`**: MSVC often omits leaf/thunk helpers from `.pdata`. Scan `.text` for 16-byte-aligned `0xCC`-preceded entries referenced by `LEA [rip+disp32]` or `.rdata`/`.data` pointers.
- **Packed Win32/COM structs**: XAudio2 headers wrap structs in `#pragma pack(push, 1)` — **never guess offsets!** Confirm against the lifted callsite or `dis_one`.
- **Dynamic DLL loading (`LoadLibraryExA` + `GetProcAddress`)**: Indie games frequently load `xaudio2_9.dll`, `d3d12.dll`, `dxgi.dll`, and `xinput9_1_0.dll` dynamically, and probe optional DLLs like `renderdoc.dll` (return `0` from `GetModuleHandleA` for unknown DLLs!).

## 2. Audio: Replace Lifted Codecs & Respect Packed XAudio2

- **Replace lifted audio decoders natively**: Lifted `stb_vorbis` / MP3 / ADPCM IMDCT loops are slow at boot (30+ seconds) and vulnerable to subtle float/SSE rounding spikes that sound like crackles. Drop in native ARM64 `stb_vorbis.c` (`-O3 -mcpu=apple-m3`) matching the exact Win64 ABI of the game's decode function.
- **XAudio2 `#pragma pack(1)` offsets (x64)**:
  - `XAUDIO2_VOICE_SENDS`: `SendCount @ 0`, `pSends @ 4` (NOT 8!)
  - `XAUDIO2_SEND_DESCRIPTOR`: `Flags @ 0`, `pOutputVoice @ 4`, stride = **12 bytes** (NOT 16!)
  - `XAUDIO2_EFFECT_CHAIN`: `EffectCount @ 0`, `pEffectDescriptors @ 4` (NOT 8!)
  - `XAUDIO2_EFFECT_DESCRIPTOR`: `pEffect @ 0`, `InitialState @ 8`, `OutputChannels @ 12`, stride = **16 bytes**
  - `XAUDIO2FX_REVERB_PARAMETERS`: **57 bytes packed** (`0x39`), starts with `float WetDryMix` (0–100)
- **XAudio2 DSP checklist**: Implement `SetOutputVoices` (submix routing), `SetEffectChain`/`EnableEffect`/`DisableEffect`/`SetEffectParameters` (Schroeder stereo reverb), `SetFilterParameters` (per-channel State Variable Filter: LP/BP/HP/Notch), `SetChannelVolumes`, `SetOutputMatrix`, and `XAUDIO2_BUFFER::LoopBegin`/`LoopLength`/`LoopCount` (`255` = infinite).
- **AudioQueue safety**: Guard every sample with `isfinite()`, apply a soft-knee `tanhf()` limiter above `±0.9`, decay smoothly on underrun (`* 0.96f`), and **never allocate inside the real-time callback**.

## 3. Graphics: D3D12 → Metal IRConverter Traps

- **Always compile Objective-C shims with `-fobjc-arc`**.
- **Cache a 1-slice `MTLTextureType2DArray` view per texture** (including descriptor-table fallback paths!): `metal-irconverter` emits `air.sample_texture_2d_array.v4f32` even for HLSL `Texture2D`.
- **Cache PSO variants per `MTLPixelFormat`** (`RGBA8Unorm`, `BGRA8Unorm`, `RGBA16Float`, etc.): caching only the first precompiled format silently recompiles Metal pipelines on every offscreen draw!
- **`IRDescriptorTableEntry` layout (24B)**: `gpuVA @ 0` (CBV), `textureViewID @ 8` (SRV), `metadata @ 16`.
- **Retina `CAMetalLayer` present**: Always draw a fullscreen triangle onto `drawable.texture` with `MTLLoadActionClear` to black — never `copyFromTexture` a smaller backbuffer into a Retina drawable (causes hot-magenta borders).
- **Collision-free synthetic buffer VAs**: Bump-allocate non-overlapping `GPUVirtualAddress` ranges (`0x200000000ULL+` with guard gaps) instead of returning `(uintptr_t)COMObj*`.

## 4. Lifted x86-64 Traps & CRT Gotchas

- **Huge jump-table shards**: Compile shards with massive `switch (__jt_target)` blocks at **`-O0`** (Clang hangs at `-O1`). Compile DSP/math-heavy shards at `-O3`.
- **Truncated intra-function jump tables**: Audit every indirect `jmp reg` inside lifted functions; hand-implement any switch cases missed by the lifter and always verify sign/register packing against raw PE bytes with `dis_one`.
- **Missing `.pdata` tail-call helpers**: When writing `extra_funcs.c` overrides, **always check the end of `dis_one` output** for an unconditional `jmp target` (e.g. tail-jumping into a minimap or entity updater). Run `scripts/audit_helpers.py` to catch omissions.
- **MSVC CRT `_getptd()` → `__fastfail` (`int 0x29`)**: `srand()` / `rand()` and locale helpers crash if `_getptd()` returns bogus TLS. Replace `srand()` / `rand()` natively with a shared `_Thread_local uint32_t`.
- **Common missed SSE/x86 ops**: Batch-scan `gen/` for `cmpltss`, `cmpless`, `cmpltps`, `packsswb`, `movmskpd`, `pinsrw`, `shld`, `hsubps`, `cwd`. Separate CPUID-gated AVX/FMA/AES libm branches (dead on baseline x86-64) from real reachable ops.
- **Windows backslash save paths**: Normalize `\` → `/` in `w_to_utf8()` and `mkdir -p` parent directories on `CreateFileW(O_CREAT)`. Otherwise macOS creates literal files named `Animal Well\Billy Basso\AnimalWell.sav`!
- **Thread safety**: Mutex-guard `g_key_state` between the Cocoa main thread (`NSEvent`) and the game thread (`GetKeyboardState`).

## 5. Verification Loop (Never Skip!)

1. Run `scripts/audit_binary.sh <binary>` — confirm pure `Mach-O 64-bit executable arm64` and Apple-only frameworks.
2. Run `scripts/audit_helpers.py src/extra_funcs.c tools/dis_one` — confirm no helper silently drops a tail-jump.
3. Run a **live timed trace** (6–10 seconds) capturing stdout/stderr, then pipe stderr through `scripts/trace_summary.py`:
   - Zero `[SIGNAL`, `UNIMPL`, or `UNRESOLVED` lines.
   - Real `Present()` frame progress, shader count `N/N`, PSO count `M/M`, and `AudioQueue started`.
   - Always test **after every single edit** — struct-packing crashes (like XAudio2's `#pragma pack(1)`) show up immediately in the trace!
