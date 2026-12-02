#!/usr/bin/env python3
"""Minimal DEX reader for WeChat APK structure checks.

  classes  : dump every class descriptor + superclass
  members  : dump methods/fields for a target class list
"""
import struct
import sys
import zipfile


class Dex:
    def __init__(self, buf):
        self.b = buf
        (self.string_ids_size, self.string_ids_off) = struct.unpack_from("<II", buf, 0x38)
        (self.type_ids_size, self.type_ids_off) = struct.unpack_from("<II", buf, 0x40)
        (self.proto_ids_size, self.proto_ids_off) = struct.unpack_from("<II", buf, 0x48)
        (self.field_ids_size, self.field_ids_off) = struct.unpack_from("<II", buf, 0x50)
        (self.method_ids_size, self.method_ids_off) = struct.unpack_from("<II", buf, 0x58)
        (self.class_defs_size, self.class_defs_off) = struct.unpack_from("<II", buf, 0x60)
        self._str = {}

    def u32(self, off):
        return struct.unpack_from("<I", self.b, off)[0]

    def u16(self, off):
        return struct.unpack_from("<H", self.b, off)[0]

    def string(self, idx):
        s = self._str.get(idx)
        if s is not None:
            return s
        b = self.b
        off = self.u32(self.string_ids_off + 4 * idx)
        # uleb128 utf16 length
        p = off
        while b[p] & 0x80:
            p += 1
        p += 1
        end = b.find(b"\x00", p)
        s = b[p:end].decode("utf-8", "replace")
        self._str[idx] = s
        return s

    def type_desc(self, idx):
        return self.string(self.u32(self.type_ids_off + 4 * idx))

    def proto(self, idx):
        off = self.proto_ids_off + 12 * idx
        ret_idx = self.u32(off + 4)
        params_off = self.u32(off + 8)
        params = []
        if params_off:
            n = self.u32(params_off)
            for i in range(n):
                params.append(self.type_desc(self.u16(params_off + 4 + 2 * i)))
        return tuple(params), self.type_desc(ret_idx)

    def uleb(self, off):
        b = self.b
        res = 0
        shift = 0
        while True:
            x = b[off]
            off += 1
            res |= (x & 0x7F) << shift
            if not x & 0x80:
                return res, off
            shift += 7

    def class_def(self, i):
        off = self.class_defs_off + 32 * i
        class_idx = self.u32(off)
        super_idx = self.u32(off + 8)
        data_off = self.u32(off + 24)
        return class_idx, super_idx, data_off

    def class_data(self, data_off):
        """returns (fields, methods) as lists of (idx, access, code_off)."""
        if not data_off:
            return [], [], [], []
        off = data_off
        sf, off = self.uleb(off)
        inf, off = self.uleb(off)
        dm, off = self.uleb(off)
        vm, off = self.uleb(off)
        out = []
        for _ in range(4):
            out.append([])
        idx = 0
        for _ in range(sf):
            diff, off = self.uleb(off)
            acc, off = self.uleb(off)
            idx += diff
            out[0].append((idx, acc, 0))
        idx = 0
        for _ in range(inf):
            diff, off = self.uleb(off)
            acc, off = self.uleb(off)
            idx += diff
            out[1].append((idx, acc, 0))
        idx = 0
        for _ in range(dm):
            diff, off = self.uleb(off)
            acc, off = self.uleb(off)
            code, off = self.uleb(off)
            idx += diff
            out[2].append((idx, acc, code))
        idx = 0
        for _ in range(vm):
            diff, off = self.uleb(off)
            acc, off = self.uleb(off)
            code, off = self.uleb(off)
            idx += diff
            out[3].append((idx, acc, code))
        return out

    def method_info(self, idx):
        off = self.method_ids_off + 8 * idx
        cls_idx = self.u16(off)
        proto_idx = self.u16(off + 2)
        name_idx = self.u32(off + 4)
        params, ret = self.proto(proto_idx)
        return self.type_desc(cls_idx), self.string(name_idx), params, ret

    def field_info(self, idx):
        off = self.field_ids_off + 8 * idx
        cls_idx = self.u16(off)
        type_idx = self.u16(off + 2)
        name_idx = self.u32(off + 4)
        return self.type_desc(cls_idx), self.string(name_idx), self.type_desc(type_idx)


def dex_names(apk):
    with zipfile.ZipFile(apk) as z:
        return [n for n in z.namelist() if n.startswith("classes") and n.endswith(".dex")]


def cmd_classes(apk, out):
    seen = 0
    with zipfile.ZipFile(apk) as z, open(out, "w", encoding="utf-8") as f:
        for name in dex_names(apk):
            d = Dex(z.read(name))
            for i in range(d.class_defs_size):
                ci, si, _ = d.class_def(i)
                desc = d.type_desc(ci)
                sup = d.type_desc(si) if si != -1 and si != 0xFFFFFFFF else ""
                f.write(f"{desc}\t{sup}\n")
                seen += 1
    print(f"classes: {seen}")


def cmd_members(apk, targets_file, out):
    targets = set(x.strip() for x in open(targets_file, encoding="utf-8") if x.strip())
    found = set()
    with zipfile.ZipFile(apk) as z, open(out, "w", encoding="utf-8") as f:
        for name in dex_names(apk):
            d = Dex(z.read(name))
            for i in range(d.class_defs_size):
                ci, si, data_off = d.class_def(i)
                desc = d.type_desc(ci)
                if desc not in targets:
                    continue
                found.add(desc)
                f.write(f"CLASS\t{desc}\t{d.type_desc(si) if si not in (-1, 0xFFFFFFFF) else ''}\n")
                sf, inf, dm, vm = d.class_data(data_off)
                for idx, acc, _ in sf + inf:
                    c, fn, ft = d.field_info(idx)
                    f.write(f"FIELD\t{desc}\t{fn}\t{ft}\t{acc}\n")
                for idx, acc, code in dm + vm:
                    c, mn, params, ret = d.method_info(idx)
                    f.write(f"METHOD\t{desc}\t{mn}\t{','.join(params)}\t{ret}\t{acc}\t{code}\n")
    missing = targets - found
    with open(out + ".missing", "w", encoding="utf-8") as f:
        for m in sorted(missing):
            f.write(m + "\n")
    print(f"targets={len(targets)} found={len(found)} missing={len(missing)}")


if __name__ == "__main__":
    if sys.argv[1] == "classes":
        cmd_classes(sys.argv[2], sys.argv[3])
    else:
        cmd_members(sys.argv[2], sys.argv[3], sys.argv[4])
