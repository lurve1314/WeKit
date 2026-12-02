#!/usr/bin/env python3
"""Evaluate WeKit dex matchers against a prepared dexsql cache.

`./x dex-test` needs an x86_64 host: `dexsql-natives-*` is published for
linux-x86_64 only and Google ships no aarch64 build-tools/NDK host binaries.
This runs an equivalent check on arm64.

`dexsql` has no usable index for the correlated lookups a matcher needs, so
running one query per matcher means one full scan of `method_strings` each (it
takes minutes per scan on a 286 MB APK). Instead this dumps only the rows the
matchers can touch -- methods and method->string rows of the classes the
matchers bind to -- caches them as JSON, and evaluates everything in Python.

Result per matcher:
  OK         exactly one host member matches  -> resolver succeeds
  NONE       0 matches                       -> resolution failure
  AMBIGUOUS  >1 matches                      -> resolver's single() would throw
  SKIP       needs host state SQL cannot express (.data dependencies, nested
             invokeMethod/writeMethod/annotation constraints, contains anchors,
             package-only matchers, field matchers)

usage:
  verify_matchers.py --src app/src/main/java --cache cache.dxc2 \
      --classes-out audit-8080/classes.txt --dexsql ./dexsql \
      --out audit-8080/matchers.json [--work audit-8080/dump]
"""
import argparse
import json
import os
import re
import subprocess
from collections import Counter, defaultdict

PRIM = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
        "int": "I", "long": "J", "float": "F", "double": "D"}

DECL = re.compile(
    r"\bby\s+(?:(?P<parent>[A-Za-z_]\w*)\.)?"
    r"(?P<kind>dexMethod|dexClass|dexField|dexConstructor|"
    r"dexMethodFrom|dexClassFrom|dexFieldFrom|dexConstructorFrom)")
KV_STR = re.compile(r'\b(className|declaredClass|returnType|name|type)\s*=\s*"((?:[^"\\]|\\.)*)"')
KV_ID = re.compile(r"\b(className|declaredClass|returnType|name|type)\s*=\s*([A-Za-z_]\w*)")
KV_INT = re.compile(r"\b(paramCount|modifiers)\s*=\s*(\d+)")
CALL_LIST = re.compile(
    r"\b(usingEqStrings|usingEqString|usingStrings|usingString|usingStringValues|"
    r"paramTypes|searchPackages|excludePackages)\s*\(((?:\"(?:[^\"\\]|\\.)*\"|[^()\"])*)\)")
LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')
CONST = re.compile(r'const\s+val\s+(\w+)\s*(?::\s*String\s*)?=\s*"((?:[^"\\]|\\.)*)"')
ESCAPES = {"\\$": "$", "\\\\": "\\", '\\"': '"', "\\'": "'", "\\n": "\n", "\\t": "\t", "\\r": "\r"}
SKIP_PAT = re.compile(r"\.data\.|\.data\b|isPlaceholder|findMethods|findClasses|findFields|"
                      r"writeMethod|readMethod|invokeMethod|invokeConstructor|interfaceSpec|"
                      r"callerMethod|calleeMethod|annotation \{|fieldCount|superClass")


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
    depth, i = 0, start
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
                for c in CONST.finditer(open(os.path.join(base, f), encoding="utf-8").read()):
                    m[c.group(1)] = c.group(2)
    return m


def collect(root, consts):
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
                blocks.append({"file": rel, "line": text.count("\n", 0, d.start()) + 1,
                               "kind": d.group("kind"), "parent": d.group("parent"),
                               "body": text[brace:block_end(text, brace)]})
    return blocks


def spec_of(b, consts):
    body = b["body"]
    s = {"classes": [], "packages": [], "name": None, "param_count": None, "params": [],
         "return": None, "eq": [], "contains": False, "skip": None}
    for kv, ident in KV_ID.findall(body):
        if ident in consts:
            v = unesc(consts[ident])
            if kv in ("className", "declaredClass"):
                s["classes"].append(v)
            elif kv == "returnType":
                s["return"] = jdesc(v)
    for kv, val in KV_STR.findall(body):
        v = unesc(val)
        if kv in ("className", "declaredClass"):
            s["classes"].append(v)
        elif kv == "name":
            s["name"] = v
        elif kv == "returnType":
            s["return"] = jdesc(v)
    for kv, val in KV_INT.findall(body):
        if kv == "paramCount":
            s["param_count"] = int(val)
    for fn, args in CALL_LIST.findall(body):
        lits = [unesc(x) for x in LIT.findall(args)]
        if fn in ("usingEqString", "usingEqStrings"):
            s["eq"] += lits
        elif fn in ("usingString", "usingStrings", "usingStringValues"):
            s["contains"] = True
        elif fn == "paramTypes":
            s["params"] += [jdesc(x) for x in lits]
        elif fn == "searchPackages":
            s["packages"] += lits
    if b["parent"]:
        s["skip"] = "child of another delegate (group-gated)"
    elif SKIP_PAT.search(body):
        s["skip"] = "dynamic/structural matcher"
    elif s["contains"]:
        s["skip"] = "contains-anchor matcher"
    elif not s["eq"]:
        s["skip"] = "no string anchor"
    elif any("$" in c and not c.startswith("L") for c in s["classes"]):
        s["skip"] = "class literal uses a Kotlin template/const expression"
    elif any(x != x.strip() for x in s["eq"]):
        # dexsql prints text tables with space padding, so an anchor with leading or
        # trailing whitespace cannot be verified through --sql output.
        s["skip"] = "whitespace-sensitive anchor"
    elif not s["classes"] and not s["packages"]:
        s["skip"] = "unconstrained matcher"
    elif not s["classes"]:
        s["skip"] = "package-only matcher"
    elif b["kind"] in ("dexField",):
        s["skip"] = "field matcher"
    return s


def parse_table(text):
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if all(set(c) <= set("-+ ") for c in cells):
            continue
        yield cells


def query(dexsql, cache, sql, limit=200000):
    p = subprocess.run([dexsql, "query-cache", "--cache-file", cache, "--sql", sql,
                        "--limit", str(limit)], capture_output=True, text=True, timeout=5400)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-500:])
    return list(parse_table(p.stdout))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--classes-out", required=True)
    ap.add_argument("--dexsql", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default=None, help="dump directory (default: <out>.dump)")
    ap.add_argument("--chunk", type=int, default=300)
    a = ap.parse_args()

    work = a.work or (a.out + ".dump")
    os.makedirs(work, exist_ok=True)

    consts = consts_of(a.src)
    blocks = collect(a.src, consts)
    all_classes = set(line.split("\t", 1)[0] for line in open(a.classes_out, encoding="utf-8"))

    specs = []
    bind = set()
    for b in blocks:
        s = spec_of(b, consts)
        specs.append((b, s))
        if s["skip"]:
            continue
        for c in s["classes"]:
            d = cdesc(c)
            if d in all_classes:
                bind.add(d)
    print(f"blocks={len(blocks)} verifiable={sum(1 for _, s in specs if not s['skip'])} "
          f"bound_classes={len(bind)}", flush=True)

    methods_file = os.path.join(work, "methods.json")
    strings_file = os.path.join(work, "cls_strings.json")
    if os.path.exists(methods_file) and os.path.exists(strings_file):
        methods = json.load(open(methods_file, encoding="utf-8"))
        dump = json.load(open(strings_file, encoding="utf-8"))
        cls_anchors = {k: set(v) for k, v in dump.get("classes", {}).items()}
        method_anchors = {k: set(v) for k, v in dump.get("methods", {}).items()}
    else:
        methods = defaultdict(list)
        cls_anchors = defaultdict(set)
        method_anchors = defaultdict(set)
        ordered = sorted(bind)
        for i, d in enumerate(ordered, 1):
            rows = query(a.dexsql, a.cache,
                         "SELECT class_descriptor, name, param_count, param_descriptors, "
                         "return_descriptor, descriptor FROM methods WHERE class_descriptor = "
                         + q(d))
            for r in rows:
                if len(r) < 6 or not r[2].isdigit():
                    continue
                methods[r[0]].append([r[1], int(r[2]), r[3], r[4], r[5]])
            rows = query(a.dexsql, a.cache,
                         "SELECT method, value FROM method_strings WHERE method_class = " + q(d),
                         limit=500000)
            for r in rows:
                if len(r) >= 2:
                    method_anchors[r[0]].add(r[1])
                    cls_anchors[d].add(r[1])
            if i % 10 == 0:
                print(f"  dumped {i}/{len(ordered)} classes", flush=True)
        json.dump({k: v for k, v in methods.items()}, open(methods_file, "w", encoding="utf-8"))
        json.dump({"classes": {k: sorted(v) for k, v in cls_anchors.items()},
                   "methods": {k: sorted(v) for k, v in method_anchors.items()}},
                  open(strings_file, "w", encoding="utf-8"))

    print(f"methods={sum(len(v) for v in methods.values())} "
          f"anchored_classes={len(cls_anchors)}", flush=True)

    # phase 1: candidate methods per matcher
    prelim = []
    for b, s in specs:
        rec = {"file": b["file"], "line": b["line"], "kind": b["kind"]}
        if s["skip"]:
            prelim.append({**rec, "status": "SKIP", "matches": None, "reason": s["skip"]})
            continue
        cls = [cdesc(c) for c in s["classes"]]
        missing = [c for c in cls if c not in all_classes]
        if missing:
            prelim.append({**rec, "status": "NONE", "matches": 0,
                           "reason": "bound class absent: " + missing[0]})
            continue
        cands = []
        if b["kind"] in ("dexMethod", "dexConstructor"):
            for c in cls:
                for name, pc, params, ret, desc in methods.get(c, []):
                    if s["name"] and name != s["name"]:
                        continue
                    if s["param_count"] is not None and pc != s["param_count"]:
                        continue
                    if s["params"] and params != ",".join(s["params"]):
                        continue
                    if s["return"] and ret != s["return"]:
                        continue
                    cands.append(desc)
        else:  # dexClass
            cands = [c for c in cls if set(s["eq"]).issubset(cls_anchors.get(c, set()))]
        if b["kind"] in ("dexMethod", "dexConstructor"):
            cands = [d for d in cands
                     if set(s["eq"]).issubset(cls_anchors.get(d.split("->", 1)[0], set()))]
            # class-level anchor union is not enough: anchors must sit in the same method
            # (approximated below with the per-method rows when available)
        n = len(cands)
        if b["kind"] in ("dexMethod", "dexConstructor") and n > 1:
            n = n  # ambiguity is reported as-is; per-method refinement happens in phase 2
        prelim.append({**rec, "spec": s, "cands": cands})

    # phase 2: refine with per-method anchors (one chunked query for all candidates)
    need = []
    per_method = {}
    if need:
        for i, d in enumerate(need, 1):
            rows = query(a.dexsql, a.cache,
                         "SELECT method, value FROM method_strings WHERE method = " + q(d))
            for r in rows:
                if len(r) >= 2:
                    per_method.setdefault(r[0], set()).add(r[1])
            if i % 50 == 0:
                print(f"  refined {i}/{len(need)}", flush=True)
        print(f"refined anchors for {len(need)} candidate methods", flush=True)

    out = []
    for p in prelim:
        rec = {k: p[k] for k in ("file", "line", "kind")}
        if "reason" in p:
            out.append({**rec, "status": p["status"], "matches": 0, "reason": p["reason"]})
            continue
        cands = p["cands"]
        s = p["spec"]
        if p["kind"] in ("dexMethod", "dexConstructor") and len(cands) > 1:
            cands = [d for d in cands if set(s["eq"]).issubset(method_anchors.get(d, set()))]
        n = len(cands)
        out.append({**rec,
                    "status": "OK" if n == 1 else ("NONE" if n == 0 else "AMBIGUOUS"),
                    "matches": n, "sample": cands[:3]})

    json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(Counter(r["status"] for r in out))
    print("skip reasons:", Counter(r["reason"] for r in out if r["status"] == "SKIP"))
    for r in out:
        if r["status"] in ("NONE", "AMBIGUOUS"):
            print(f"  {r['status']:9} {r['file']}:{r['line']} ({r['kind']}) n={r['matches']} "
                  f"{r.get('reason') or ''}")


if __name__ == "__main__":
    main()
