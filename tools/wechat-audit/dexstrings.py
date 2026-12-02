#!/usr/bin/env python3
"""Extract the full string pool of every classes*.dex in an APK.

Produces /workspace/out/strings.txt (one string per line, deduped) and
/workspace/out/strings_by_dex.json (dex -> count).
"""
import json
import os
import struct
import sys
import zipfile


def uleb128(buf, off):
    result = 0
    shift = 0
    while True:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7


def dex_strings(buf):
    (string_ids_size, string_ids_off) = struct.unpack_from("<II", buf, 0x38)
    out = []
    for i in range(string_ids_size):
        data_off = struct.unpack_from("<I", buf, string_ids_off + 4 * i)[0]
        _, p = uleb128(buf, data_off)
        end = buf.find(b"\x00", p)
        raw = buf[p:end]
        # MUTF-8: surrogate pairs encode as CESU-8, decode leniently
        try:
            s = raw.replace(b"\xed\xa0\x80", b"\x00").decode("utf-8", "replace")
        except Exception:
            s = raw.decode("utf-8", "replace")
        out.append(s)
    return out


def main(apk_path, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    all_strings = set()
    by_dex = {}
    with zipfile.ZipFile(apk_path) as z:
        names = sorted(n for n in z.namelist() if n.startswith("classes") and n.endswith(".dex"))
        for name in names:
            buf = z.read(name)
            strs = dex_strings(buf)
            by_dex[name] = len(strs)
            all_strings.update(strs)
            print(f"{name}: {len(strs)} strings", flush=True)
    with open(os.path.join(out_dir, "strings.txt"), "w", encoding="utf-8") as f:
        for s in sorted(all_strings):
            f.write(s.replace("\n", "\\n") + "\n")
    with open(os.path.join(out_dir, "strings_by_dex.json"), "w", encoding="utf-8") as f:
        json.dump({"total": len(all_strings), "by_dex": by_dex}, f, indent=2)
    print(f"total unique strings: {len(all_strings)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "/workspace/out")
