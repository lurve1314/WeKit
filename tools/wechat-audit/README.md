# WeChat host audit (no Gradle / no Android SDK)

`./x dex-test` needs an x86_64 host: the published `dev.ujhhgtg:dexsql-natives-linux-x86_64`
artifact and Google's build-tools/NDK host binaries do not exist for linux-aarch64. This
directory is the on-device equivalent: it reads the DEX of a real WeChat APK directly and
checks the WeKit matchers against it, so a host-version bump can be audited from the phone
itself in well under a minute.

## What it checks

| script | question it answers |
|---|---|
| `run_audit.sh` | runs everything below and prints the summary |
| `dexstrings.py` | full string pool of every `classes*.dex` (the anchor substrate) |
| `dexindex.py classes` | class descriptor + superclass table |
| `axml.py` | package / versionName / versionCode of the APK |
| `anchor_check.py` | every `usingEqString(s)` / `usingString(s)` literal in the sources: present in this APK or not |
| `check_bound_classes.py` | every `className =` / `declaredClass =` / `searchPackages(...)` literal: does the host class / package exist |
| `guard_check.py` | for each absent anchor, whether the enclosing matcher is guarded (`allowFailure`, `dexGroup(...)`, `whenAbsent`/`whenFound`, `ifEmpty` fallback) |
| `verify_matchers.py` | rebuilds each matcher as SQL against a `dexsql` cache and reports `OK` (1 hit) / `NONE` (0) / `AMBIGUOUS` (>1) |

`verify_matchers.py` needs a dexsql cache and the CLI:

```bash
cargo build --release -p dexsql-cli --manifest-path /path/to/dexsql-rs/Cargo.toml
dexsql prepare-cache --input wechat_8080.apk --output cache/
python3 verify_matchers.py --src app/src/main/java \
    --cache cache/cache.dxc2 --dexsql target/release/dexsql --out matchers.json
```

## Usage

```bash
sh tools/wechat-audit/run_audit.sh ~/wechat_8080.apk audit-8080/

# with the SQL matcher check
python3 tools/wechat-audit/verify_matchers.py --src app/src/main/java \
    --cache cache/cache.dxc2 --classes-out audit-8080/classes.txt \
    --dexsql dexsql --out audit-8080/matchers.json
```

## dexsql-rs 0.1.1 quirks this harness works around

- `IN (...)` and `OR`-chains over `Utf8View` columns silently return **0 rows**.
  Every predicate must be a single equality, i.e. one query per class.
- Text tables are space-padded, so string values with leading/trailing spaces
  cannot be compared; matchers using such anchors are reported `SKIP`.
- Argument lists are parsed on `)` boundaries, so a source literal containing
  `()` (very common in WeChat log strings) truncates the match inside the CLI
  DSL; the extractor here parses quoted literals instead.

## Limits

- Static only. It proves that the structures a matcher binds to exist (and, for SQL-expressible
  matchers, that the binding is unique). It does **not** prove hook-time behaviour; that still
  needs a real device run.
- Matchers whose arguments come from another delegate (`.data`, `findMethods`, `dexGroup`
  parents) or that use nested `writeMethod` / `invokeMethod` / annotation constraints are
  reported as `SKIP` by `verify_matchers.py` — they are checked structurally by the other
  scripts but not by SQL.
- `anchor_check.py` treats `usingString*` (contains) literals as substrings of the string pool
  and `usingEqString*` as exact matches. String literals that are concatenated across lines or
  built from non-`const` values are not resolved.
