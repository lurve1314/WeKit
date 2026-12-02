#!/usr/bin/env python3
"""Evaluate WeKit dex matchers against a prepared dexsql cache (bulk mode).

`./x dex-test` needs an x86_64 host (published `dexsql-natives-*` and Google's
build-tools/NDK host binaries are x86_64-only), so this runs the same check on
arm64 by dumping only the rows the matchers can possibly touch:

  1. methods of every class/package the matchers bind to
  2. method->string rows for every equality anchor used by those matchers

then evaluates each matcher in Python and reports how many host members match:
1 = unique (what a resolver expects), 0 = resolution failure, >1 = ambiguity
(the resolver's single() would throw).

usage: verify_matchers.py --src app/src/main/java --cache cache.dxc2 \
       --classes-out classes.txt --dexsql <dexsql> --out report.json
"""
import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

PRIM = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
        "int": "I", "long": "J", "float": "F", "double": "D"}

DECL = re.compile(
    r"\bby\s+(?:(?P<parent>[A-Za-z_]\w*)\.)?"
    r"(?P<kind>dexMethod|dexClass|dexField|dexConstructor|"
    r"dexMethodFrom|dexClassFrom|dexFieldFrom|dexConstructorFrom)"
)
KV_STR = re.compile(r'\b(className|declaredClass|returnType|name|type)\s*=\s*"((?:[^"\\]|\\.)*)"')
KV_ID = re.compile(r"\b(className|declaredClass|returnType|name|type)\s*=\s*([A-Za-z_]\w*)")
KV_INT = re.compile(r"\b(paramCount|modifiers)\s*=\s*(\d+)")
CALL_LIST = re.compile(r"\b(usingEqStrings|usingEqString|usingStrings|usingString|usingStringValues|"
                       r"paramTypes|searchPackages|excludePackages)\s*\(([^)]*)\)")
LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')
CONST = re.compile(r'const\s+val\s+(\w+)\s*(?::\s*String\s*)?=\s*"((?:[^"\\]|\\.)*)"')
ESCAPES = {"\\$": "$", "\\\\": "\\", '\\"': '"', "\\'": "'", "\\n": "\n", "\\t": "\t", "\\r": "\r"}


def unesc(s):
    for k, v in ESCAPES.items():
        s = s.replace(k, v)
    return s


def cdesc(name):
    return "L" + unesc(name).replace(".", "/") + ";"


def jdesc(t):
    t = t.strip()
    if t.endswith("..."):
        t = t[:-3] + "[]"
    dims = ""
    while t.endswith("[]"):
        dims += "["
        t = t[:-2]
    if t in PRIM:
        return dims + PRIM[t]
    if t.startswith("[") or (t.startswith("L") and t.endswith(";")):
        return dims + t
    return dims + "L" + t.replace(".", "/") + ";"


def q(s):
    return "'" + s.replace("'", "''") + "'"


def block_end(text, start):
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        elif c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                i += 1
        i += 1
    return len(text)


def consts_of(root):
    m = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("build", ".git")]
        for f in files:
            if f.endswith(".kt"):
                t = open(os.path.join(base, f), encoding="utf-8").read()
                for c in CONST.finditer(t):
                    m[c.group(1)] = c.group(2)
    return m


def collect(root):
    consts = consts_of(root)
    blocks = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("build", ".git")]
        for f in files:
            if not f.endswith(".kt"):
                continue
            path = os.path.join(base, f)
            text = open(path, encoding="utf-8").read()
            rel = os.path.relpath(path, root)
            for d in DECL.finditer(text):
                brace = text.find("{", d.end())
                if brace < 0 or brace - d.end() > 40:
                    continue
                body = text[brace:block_end(text, brace)]
                blocks.append({"file": rel, "line": text.count("\n", 0, d.start()) + 1,
                               "kind": d.group("kind"), "parent": d.group("parent"), "body": body})
    return blocks, consts


def spec_of(b, consts):
    body = b["body"]
    spec = {"classes": [], "packages": [], "name": None, "param_count": None,
            "params": [], "return": None, "field_type": None, "modifiers": None,
            "eq": [], "contains": [], "skip": False, "broad": False}
    for kv, ident in KV_ID.findall(body):
        if ident in consts:
            v = unesc(consts[ident])
            if kv in ("className", "declaredClass"):
                spec["classes"].append(v)
            elif kv == "returnType":
                spec["return"] = jdesc(v)
            elif kv == "type":
                spec["field_type"] = jdesc(v)
    for kv, val in KV_STR.findall(body):
        v = unesc(val)
        if kv in ("className", "declaredClass"):
            spec["classes"].append(v)
        elif kv == "name":
            spec["name"] = v
        elif kv == "returnType":
            spec["return"] = jdesc(v)
        elif kv == "type":
            spec["field_type"] = jdesc(v)
    for kv, val in KV_INT.findall(body):
        if kv == "paramCount":
            spec["param_count"] = int(val)
        else:
            spec["modifiers"] = int(val)
    for fn, args in CALL_LIST.findall(body):
        lits = [unesc(x) for x in LIT.findall(args)]
        if fn in ("usingEqString", "usingEqStrings"):
            spec["eq"] += lits
        elif fn in ("usingString", "usingStrings", "usingStringValues"):
            spec["contains"] += lits
        elif fn == "paramTypes":
            spec["params"] += [jdesc(x) for x in lits]
        elif fn == "searchPackages":
            spec["packages"] += lits
    if b["parent"] or re.search(r"\.data\.|\.data\b|isPlaceholder|findMethods|findClasses|findFields|"
                               r"writeMethod|readMethod|invokeMethod|invokeConstructor|interfaceSpec|"
                               r"annotation \{|fieldCount|superClass", body):
        spec["skip"] = True
    return spec


def parse_table(text):
    rows = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if all(set(c) <= set("-+ ") for c in cells):
            continue
        rows.append(cells)
    return rows


def run_chunked(dexsql, cache, rows_sql, where_terms, header, chunk=400):
    rows = []
    for i in range(0, len(where_terms), chunk):
        part = where_terms[i:i + chunk]
        rows += run(dexsql, cache, rows_sql + " OR ".join(part))
    return rows


def run(dexsql, cache, sql, limit=None):
    cmd = [dexsql, "query-cache", "--cache-file", cache, "--sql", sql]
    if limit:
        cmd += ["--limit", str(limit)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-800:])
    return parse_table(p.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--classes-out", required=True, help="classes.txt from dexindex.py")
    ap.add_argument("--dexsql", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    blocks, consts = collect(a.src)
    specs = [(b, spec_of(b, consts)) for b in blocks]

    all_classes = set()
    for line in open(a.classes_out, encoding="utf-8"):
        all_classes.add(line.split("\t", 1)[0])

    # expand the classes each matcher binds to
    bind = set()
    anchors = set()
    for b, s in specs:
        if s["skip"]:
            continue
        for c in s["classes"]:
            d = cdesc(c)
            if d in all_classes:
                bind.add(d)
        for p in s["packages"]:
            prefix = "L" + p.replace(".", "/") + "/"
            members = [d for d in all_classes if d.startswith(prefix)]
            if 0 < len(members) <= 300:
                bind.update(members)
            elif len(members) > 300:
                s["broad"] = True
        anchors.update(s["eq"])

    print(f"blocks={len(blocks)} verifiable={sum(1 for _, s in specs if not s['skip'])} "
          f"bound_classes={len(bind)} eq_anchors={len(anchors)}", flush=True)

    # 1. methods of the bound classes
    methods = defaultdict(list)  # class -> list of dict
    if bind:
        terms = ["class_descriptor = " + q(d) for d in sorted(bind)]
        rows = run_chunked(a.dexsql, a.cache,
                           "SELECT class_descriptor, name, param_count, param_descriptors, "
                           "return_descriptor, descriptor FROM methods WHERE ", terms, 400)
        for r in rows:
            if len(r) < 6 or not r[2].isdigit():
                continue
            methods[r[0]].append({"cls": r[0], "name": r[1], "pc": int(r[2]),
                                  "params": r[3], "ret": r[4], "desc": r[5]})
    print(f"methods of bound classes: {sum(len(v) for v in methods.values())}", flush=True)

    # 2. equality anchors -> methods referencing them
    mstr = defaultdict(set)  # method descriptor -> set(anchor)
    if anchors:
        terms = ["value = " + q(x) for x in sorted(anchors)]
        rows = run_chunked(a.dexsql, a.cache, "SELECT method, value FROM method_strings WHERE ", terms, 150)
        for r in rows:
            if len(r) >= 2:
                mstr[r[0]].add(r[1])
    cls_anchors = defaultdict(set)
    for desc, anc in mstr.items():
        cls_anchors[desc.split("->", 1)[0]].update(anc)
    print(f"method->anchor rows: {sum(len(v) for v in mstr.values())} "
          f"over {len(mstr)} methods", flush=True)

    out = []
    for b, s in specs:
        rec = {"file": b["file"], "line": b["line"], "kind": b["kind"]}
        if s["skip"]:
            rec.update(status="SKIP", matches=None, reason="dynamic/structural matcher")
            out.append(rec)
            continue
        if s.get("broad") and not s["classes"]:
            rec.update(status="SKIP", matches=None, reason="broad searchPackages")
            out.append(rec)
            continue
        if s["contains"]:
            rec.update(status="SKIP", matches=None, reason="contains-anchor matcher")
            out.append(rec)
            continue
        if not s["eq"]:
            rec.update(status="SKIP", matches=None, reason="no string anchor")
            out.append(rec)
            continue
        pool = []
        if b["kind"] in ("dexMethod", "dexConstructor"):
            if s["classes"]:
                for c in s["classes"]:
                    pool += methods.get(cdesc(c), [])
            else:
                for c, ms in methods.items():
                    if any(c.startswith(cdesc(p + ".x")[:-3]) for p in s["packages"]):
                        pool += ms
            cands = [m for m in pool if m["desc"] in mstr and set(s["eq"]).issubset(mstr[m["desc"]])]
            if s["name"]:
                cands = [m for m in cands if m["name"] == s["name"]]
            if s["param_count"] is not None:
                cands = [m for m in cands if m["pc"] == s["param_count"]]
            if s["params"]:
                want = ",".join(s["params"])
                cands = [m for m in cands if m["params"] == want]
            if s["return"]:
                cands = [m for m in cands if m["ret"] == s["return"]]
            if s["modifiers"] is not None:
                cands = [m for m in cands if m.get("acc", s["modifiers"]) & s["modifiers"] == s["modifiers"]]
        elif b["kind"] == "dexClass":
            cands = []
            if s["classes"]:
                for c in s["classes"]:
                    d = cdesc(c)
                    if d in all_classes and set(s["eq"]).issubset(cls_anchors.get(d, set())):
                        cands.append(d)
            else:
                for d in all_classes:
                    if any(d.startswith(cdesc(p + ".x")[:-3]) for p in s["packages"]) and \
                            set(s["eq"]).issubset(cls_anchors.get(d, set())):
                        cands.append(d)
        else:  # field
            rec.update(status="SKIP", matches=None, reason="field matcher")
            out.append(rec)
            continue
        n = len(cands)
        status = "OK" if n == 1 else ("NONE" if n == 0 else "AMBIGUOUS")
        rec.update(status=status, matches=n,
                   sample=[c["desc"] if isinstance(c, dict) else c for c in cands[:3]])
        out.append(rec)

    json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(Counter(r["status"] for r in out))
    for r in out:
        if r["status"] in ("NONE", "AMBIGUOUS"):
            print(f"  {r['status']:9} {r['file']}:{r['line']} ({r['kind']}) n={r['matches']} {r.get('sample')}")


if __name__ == "__main__":
    main()
