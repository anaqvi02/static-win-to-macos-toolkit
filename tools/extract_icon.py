#!/usr/bin/env python3
"""Extract the Animal Well icon from the PE .rsrc section into AppIcon.icns."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

EXE_PATH = "/Users/alinaqvi/Downloads/Animal-well/ANIMAL WELL/Animal Well.exe"
OUT_ICNS = "/Users/alinaqvi/.gemini/antigravity/scratch/animal-well-macos/AppIcon.icns"


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def write_rgba_png(path: str, width: int, height: int, rgba: bytes) -> None:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 9)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(png_chunk(b"IHDR", ihdr))
        f.write(png_chunk(b"IDAT", idat))
        f.write(png_chunk(b"IEND", b""))


def decode_ico_dib_to_rgba(blob: bytes) -> tuple[int, int, bytes]:
    hdr_sz, w, h2, planes, bpp, comp = struct.unpack_from("<IiiHHI", blob, 0)
    if comp != 0:
        raise ValueError(f"Unsupported BMP compression: {comp}")
    h = abs(h2) // 2  # XOR + AND masks stacked
    bottom_up = h2 > 0
    xor_off = hdr_sz

    rgba = bytearray(w * h * 4)
    if bpp == 32:
        row_bytes = w * 4
        and_off = xor_off + row_bytes * h
        for y in range(h):
            sy = (h - 1 - y) if bottom_up else y
            for x in range(w):
                b, g, r, a = blob[xor_off + sy * row_bytes + x * 4 : xor_off + sy * row_bytes + x * 4 + 4]
                di = (y * w + x) * 4
                rgba[di : di + 4] = bytes((r, g, b, a))
    elif bpp == 24:
        row_bytes = ((w * 3 + 3) // 4) * 4
        and_row_bytes = ((w + 31) // 32) * 4
        and_off = xor_off + row_bytes * h
        for y in range(h):
            sy = (h - 1 - y) if bottom_up else y
            for x in range(w):
                p = xor_off + sy * row_bytes + x * 3
                b, g, r = blob[p], blob[p + 1], blob[p + 2]
                mask_byte = blob[and_off + sy * and_row_bytes + (x // 8)]
                transparent = bool(mask_byte & (0x80 >> (x % 8)))
                di = (y * w + x) * 4
                rgba[di : di + 4] = bytes((r, g, b, 0 if transparent else 255))
    else:
        raise ValueError(f"Unsupported bpp: {bpp}")
    return w, h, bytes(rgba)


def extract_largest_icon_png(exe_path: str, png_path: str) -> tuple[int, int]:
    with open(exe_path, "rb") as f:
        data = f.read()

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError("Invalid PE signature")
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz

    rsrc = None
    for i in range(num_sec):
        o = sec_off + i * 40
        name = data[o : o + 8].rstrip(b"\x00")
        vsz, vaddr, rsz, rptr = struct.unpack_from("<IIII", data, o + 8)
        if name == b".rsrc":
            rsrc = (vaddr, rptr, rsz)
            break
    if not rsrc:
        raise RuntimeError("No .rsrc section found")

    rsrc_va, rsrc_ptr, _ = rsrc

    def rva_to_off(rva: int) -> int:
        return rsrc_ptr + (rva - rsrc_va)

    def parse_dir(offset: int):
        _, _, _, _, n_named, n_id = struct.unpack_from("<IIHHHH", data, offset)
        entries = []
        pos = offset + 16
        for _ in range(n_named + n_id):
            name_or_id, data_or_dir = struct.unpack_from("<II", data, pos)
            pos += 8
            entries.append((name_or_id, bool(data_or_dir & 0x80000000), data_or_dir & 0x7FFFFFFF))
        return entries

    RT_ICON = 3
    best = None
    for tid, is_dir, rel in parse_dir(rsrc_ptr):
        if tid != RT_ICON or not is_dir:
            continue
        for rid, is_dir2, rel2 in parse_dir(rsrc_ptr + rel):
            if not is_dir2:
                continue
            for _, is_dir3, rel3 in parse_dir(rsrc_ptr + rel2):
                if is_dir3:
                    continue
                d_rva, d_sz, _, _ = struct.unpack_from("<IIII", data, rsrc_ptr + rel3)
                blob = data[rva_to_off(d_rva) : rva_to_off(d_rva) + d_sz]
                if best is None or len(blob) > len(best):
                    best = blob

    if not best:
        raise RuntimeError("No RT_ICON resources found")

    if best[:8] == b"\x89PNG\r\n\x1a\n":
        with open(png_path, "wb") as f:
            f.write(best)
        w, h = struct.unpack_from(">II", best, 16)
        return w, h

    w, h, rgba = decode_ico_dib_to_rgba(best)
    write_rgba_png(png_path, w, h, rgba)
    return w, h


def main() -> int:
    exe_path = sys.argv[1] if len(sys.argv) > 1 else EXE_PATH
    out_icns = sys.argv[2] if len(sys.argv) > 2 else OUT_ICNS

    tmp = tempfile.mkdtemp(prefix="aw_icon_")
    try:
        src_png = os.path.join(tmp, "icon_src.png")
        w, h = extract_largest_icon_png(exe_path, src_png)
        print(f"Extracted {w}x{h} icon PNG from .rsrc")

        iconset = os.path.join(tmp, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        sizes = [
            (16, "icon_16x16.png"),
            (32, "icon_16x16@2x.png"),
            (32, "icon_32x32.png"),
            (64, "icon_32x32@2x.png"),
            (128, "icon_128x128.png"),
            (256, "icon_128x128@2x.png"),
            (256, "icon_256x256.png"),
            (512, "icon_256x256@2x.png"),
            (512, "icon_512x512.png"),
            (1024, "icon_512x512@2x.png"),
        ]
        for sz, fname in sizes:
            dst = os.path.join(iconset, fname)
            subprocess.run(
                ["sips", "-z", str(sz), str(sz), src_png, "--out", dst],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        subprocess.run(
            ["iconutil", "-c", "icns", iconset, "-o", out_icns],
            check=True,
        )
        print(f"Wrote {out_icns} ({os.path.getsize(out_icns)} bytes)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
