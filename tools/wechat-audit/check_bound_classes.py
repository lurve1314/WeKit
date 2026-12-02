#!/usr/bin/env python3
"""Verify the host class literals that WeKit matchers actually bind against a real APK.

Only literals used as `className =`, `declaredClass =`, `superClass =`,
`interfaces(...)` or `searchPackages(...)` are considered; bare string literals in
comments or docs are ignored. `const val` references are resolved first.
"""
import json
import os
import re
import sys

CONST = re.compile(r'const\s+val\s+(\w+)\s*(?::\s*String\s*)?=\s*"((?:[^"\\]|\\.)*)"')
KEY_LIT = re.compile(r'(className|declaredClass|superClass)\s*=\s*"((?:[^"\\]|\\.)*)"')
KEY_ID = re.compile(r'(className|declaredClass|superClass)\s*=\s*([A-Za-z_]\w*)')
PKG_CALL = re.compile(r'searchPackages\s*\(([^)]*)\)')
INTERFACES = re.compile(r'interfaces\s*\(([^)]*)\)')
LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


ESCAPES = {"\\$": "$", "\\\\": "\\", '\\"': '"', "\\'": "'", "\\n": "\n", "\\t": "\t"}


def unescape(s):
    for k, v in ESCAPES.items():
        s = s.replace(k, v)
    return s


def desc(name):
    return "L" + unescape(name).replace(".", "/") + ";"


def collect_consts(root):
    consts = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("build", ".git")]
        for fn in files:
            if fn.endswith(".kt"):
                text = open(os.path.join(base, fn), encoding="utf-8").read()
                for m in CONST.finditer(text):
                    consts[m.group(1)] = m.group(2)
    return consts


def main(src, classes_file, out_file):
    cls = {}
    for line in open(classes_file, encoding="utf-8"):
        d, _, s = line.rstrip("\n").partition("\t")
        cls[d] = s
    consts = collect_consts(src)

    classes, packages = {}, {}
    for base, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in ("build", ".git")]
        for fn in files:
            if not fn.endswith(".kt"):
                continue
            path = os.path.join(base, fn)
            text = open(path, encoding="utf-8").read()
            rel = os.path.relpath(path, src)
            for m in KEY_LIT.finditer(text):
                key, name = m.group(1), m.group(2)
                line = text.count("\n", 0, m.start()) + 1
                classes.setdefault(name, []).append(f"{rel}:{line}:{key}")
            for m in KEY_ID.finditer(text):
                key, ident = m.group(1), m.group(2)
                if ident in ("true", "false", "null"):
                    continue
                name = consts.get(ident)
                if name and name.startswith("com.tencent.mm"):
                    line = text.count("\n", 0, m.start()) + 1
                    classes.setdefault(name, []).append(f"{rel}:{line}:{key}~{ident}")
            for m in PKG_CALL.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                for lit in LIT.findall(m.group(1)):
                    packages.setdefault(lit, []).append(f"{rel}:{line}")

    rows = []
    for name, refs in sorted(classes.items()):
        rows.append({"kind": "class", "name": name, "present": desc(name) in cls,
                     "super": cls.get(desc(name), ""), "refs": refs})
    pkg_rows = []
    for pkg, refs in sorted(packages.items()):
        prefix = "L" + pkg.replace(".", "/") + "/"
        n = sum(1 for d in cls if d.startswith(prefix))
        pkg_rows.append({"kind": "package", "name": pkg, "present": n > 0, "classes": n, "refs": refs})
    json.dump(rows + pkg_rows, open(out_file, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    mc = [r for r in rows if not r["present"]]
    mp = [r for r in pkg_rows if not r["present"]]
    print(f"bound classes={len(rows)} missing={len(mc)}")
    for r in mc:
        print(f"  MISSING {r['name']}  <- {r['refs'][0]}")
    print(f"bound packages={len(pkg_rows)} empty={len(mp)}")
    for r in mp:
        print(f"  EMPTY {r['name']}  <- {r['refs'][0]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
