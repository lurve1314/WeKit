#!/usr/bin/env python3
"""Read package / versionCode / versionName from a binary AndroidManifest.xml."""
import struct
import sys
import zipfile

ATTR_STR = 0x03
ATTR_INT = 0x10
ATTR_BOOL = 0x12


def parse(buf):
    strings = []
    res_map = []
    root_attrs = {}
    off = 8
    end = len(buf)
    while off < end:
        typ, hsize, size = struct.unpack_from("<HHI", buf, off)
        body = off + hsize
        if typ == 0x0001:  # string pool
            count, _, flags, sstart, _ = struct.unpack_from("<IIIII", buf, off + 8)
            utf8 = bool(flags & (1 << 8))
            offsets = struct.unpack_from(f"<{count}I", buf, off + 28)
            base = off + sstart
            for o in offsets:
                p = base + o
                if utf8:
                    # u16 utf16 length, u8 utf8 length
                    n = buf[p]
                    p += 2 if n & 0x80 else 1
                    ln = buf[p]
                    if ln & 0x80:
                        ln = ((ln & 0x7F) << 8) | buf[p + 1]
                        p += 2
                    else:
                        p += 1
                    strings.append(buf[p:p + ln].decode("utf-8", "replace"))
                else:
                    ln = struct.unpack_from("<H", buf, p)[0]
                    p += 2
                    if ln & 0x8000:
                        ln = ((ln & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                        p += 2
                    strings.append(buf[p:p + ln * 2].decode("utf-16-le", "replace"))
        elif typ == 0x0180:  # resource map
            n = (size - hsize) // 4
            res_map = list(struct.unpack_from(f"<{n}I", buf, body))
        elif typ == 0x0102:  # START_TAG
            ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", buf, body)
            tag = strings[name]
            if tag == "manifest":
                for i in range(attr_count):
                    p = body + attr_start + i * attr_size
                    ans, aname, raw, _, _, dtype, data = struct.unpack_from("<IIIHBBI", buf, p)
                    key = strings[aname]
                    if dtype == ATTR_STR:
                        val = strings[data]
                    elif dtype == ATTR_INT:
                        val = data
                    elif dtype == ATTR_BOOL:
                        val = bool(data)
                    else:
                        val = data
                    root_attrs[key] = val
                return root_attrs
        off += size
    return root_attrs


def main(apk):
    with zipfile.ZipFile(apk) as z:
        buf = z.read("AndroidManifest.xml")
    a = parse(buf)
    print(f"package={a.get('package')} versionName={a.get('versionName')} "
          f"versionCode={a.get('versionCode')} minSdk={a.get('minSdkVersion')} "
          f"targetSdk={a.get('targetSdkVersion')}")


if __name__ == "__main__":
    main(sys.argv[1])
