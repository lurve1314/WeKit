#!/usr/bin/env python3
"""For every missing anchor, decide whether the enclosing matcher is guarded
(allowFailure, dexGroup gating, ifEmpty fallback, or a runtime find* block)."""
import json
import re
import sys

DECL = re.compile(r'(dex(?:Method|Class|Field|Constructor|MethodFrom|ClassFrom|FieldFrom|ConstructorFrom))\s*(\((?:[^()]|\([^()]*\))*\))?')
GUARDED_HINT = ("allowFailure = true", "ifEmpty", "findMethods", "findClasses", "findFields",
                "dexGroup(", "whenAbsent", "whenFound", "ensureResolved")


def main(missing_file, root):
    items = json.load(open(missing_file, encoding="utf-8"))
    for it in items:
        path = f"{root}/{it['file']}"
        lines = open(path, encoding="utf-8").read().split("\n")
        idx = it["line"] - 1
        head = "\n".join(lines[max(0, idx - 45):idx + 1])
        decls = list(DECL.finditer(head))
        decl = decls[-1].group(0) if decls else "(none)"
        guarded = any(h in head for h in GUARDED_HINT)
        print(f"{'OK ' if guarded else '!! '} {it['file']}:{it['line']}  {decl[:70]}")
        if not guarded:
            print(f"      anchor: {it['anchor'][:90]!r}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
