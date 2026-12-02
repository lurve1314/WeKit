#!/usr/bin/env python3
"""Extract string anchors used by WeKit dex matchers and check them against a
WeChat APK's DEX string pools.

Equality matchers (usingEqString / usingEqStrings) must match a pool entry exactly.
Contains matchers (usingString / usingStrings / usingStringValues) must appear as a
substring of some pool entry.

usage: anchor_check.py <wekit-src-root> <strings.txt> <out-dir>
"""
import json
import os
import re
import sys

CALL_RE = re.compile(
    r"(using(?:EqStrings?|Strings?|StringValues|Numbers))\s*\(([^)]*)\)", re.S
)
LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
ESCAPES = {
    "\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\", '\\"': '"', "\\'": "'", "\\$": "$",
}

SKIP_DIRS = {"build", ".git"}


def unescape(s):
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            two = s[i:i + 2]
            if two in ESCAPES:
                out.append(ESCAPES[two])
                i += 2
                continue
            if two == "\\u" and i + 5 < len(s):
                out.append(chr(int(s[i + 2:i + 6], 16)))
                i += 6
                continue
        out.append(s[i])
        i += 1
    return "".join(out)


def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if f.endswith(".kt"):
                yield os.path.join(base, f)


def main(src_root, strings_file, out_dir):
    with open(strings_file, encoding="utf-8") as f:
        entries = [line.rstrip("\n") for line in f]
    pool = set(entries)
    blob = "\n".join(entries)
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    for path in walk(src_root):
        rel = os.path.relpath(path, src_root)
        text = open(path, encoding="utf-8").read()
        for m in CALL_RE.finditer(text):
            fn, args = m.group(1), m.group(2)
            line = text.count("\n", 0, m.start()) + 1
            equality = fn.startswith("usingEqString")
            for lit in LIT_RE.findall(args):
                val = unescape(lit)
                if equality:
                    ok = val in pool
                else:
                    ok = val in blob
                rows.append(
                    {"file": rel, "line": line, "fn": fn, "anchor": val,
                     "equality": equality, "present": ok}
                )
    seen = {}
    for r in rows:
        seen.setdefault((r["anchor"], r["file"], r["line"]), r)
    rows = list(seen.values())
    missing = [r for r in rows if not r["present"]]
    json.dump(rows, open(os.path.join(out_dir, "anchors.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    json.dump(missing, open(os.path.join(out_dir, "anchors_missing.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print(f"anchors total={len(rows)} unique={len(set(r['anchor'] for r in rows))} "
          f"missing_hits={len(missing)} missing_unique={len(set(r['anchor'] for r in missing))}")
    for r in missing:
        print(f"  MISSING [{r['fn']}] {r['file']}:{r['line']} :: {r['anchor'][:100]!r}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
