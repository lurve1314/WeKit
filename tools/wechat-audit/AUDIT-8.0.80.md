# WeChat 8.0.80 (versionCode 3220) host audit

Audited target: `com.tencent.mm` 8.0.80, `versionCode=3220`, 18 `classes*.dex`,
877,962 unique DEX strings, 255,001 classes.

Source under audit: `dev` @ `af7a994` (+ the audit tooling in this directory).

## Result

No resolver change is required for 8.0.80. Every structure the matcher set binds to
that is missing on 8.0.80 is already guarded (`allowFailure`, `dexGroup(...)`,
`whenAbsent`, or an `ifEmpty` fallback), and every guarded absence corresponds to a
WeChat subsystem that was actually removed or moved in 8.0.79–8.0.80.

## 1. String anchors

| metric | value |
|---|---|
| `using*String*` literals in matcher blocks | 1,047 |
| unique literals | 853 |
| absent from 8.0.80 string pools | 21 (all guarded) |

The 21 absent literals cluster into three known-removed subsystems:

- **multitalk / 群组通话** — `MicroMsg.SubCoreMultiTalk`, `exitCurrentMultiTalk: …`,
  `ILinkMember{memberId=`, `Hangup ret:`, `setCurrentMTSDKMode …`, `MicroMsg.MT.MultiTalkManager`.
  Package `com.tencent.mm.plugin.multitalk.model` has **0 classes** on 8.0.80.
  Guard: `classSubCoreMultiTalk` is `dexClass(allowFailure = true)`; every child is
  `classSubCoreMultiTalk.dexMethod { … }` → `DexGroup.whenFound { parent }` gating,
  so the whole stack degrades to "not available" instead of failing.
- **legacy voip / 旧图片链路** — `MicroMsg.NetSceneUploadMsgImg` (legacy branch of
  `legacyImageUpload`), `setImageHdImgBtnVisibility` (inside `ifEmpty {}` fallback),
  `weixin://voip/callagain/?username=` (in `dexMethod(allowFailure = true)`),
  `plugin_flutter_ilinkvoip.helper` (second entry of a two-package `searchPackages`).
- **8.0.79 removals already documented in-source** — `NearbyPersonUIC`,
  `showLiveBottomSheet create menu.`, `MicroMsg.GetVideoMetadata`/`get video file name…`,
  `showShareTongue…` (tongue renderer, bottom-sheet renderer is the live path),
  `bindPlusItemActionView plusActionView`.

## 2. Bound host classes

| metric | value |
|---|---|
| `className` / `declaredClass` class literals | 60 |
| present on 8.0.80 | 60 |
| `searchPackages(...)` package literals | 53 |
| empty on 8.0.80 | 2 (`…plugin.multitalk.model`, `…plugin_flutter_ilinkvoip.helper`) |

## 3. Matcher-level SQL check

`verify_matchers.py` rebuilds each matcher as SQL over a `dexsql prepare-cache`
snapshot and counts the host members it binds:

| status | count |
|---|---|
| `OK` (exactly one host member — resolver succeeds) | 20 |
| `AMBIGUOUS` (2–3 members; extra constraint not expressible in SQL) | 6 |
| `NONE` (would be a resolution failure) | **0** |
| `SKIP` (needs host state SQL cannot express) | 712 |

`SKIP` breakdown: dynamic/structural matcher 241, unconstrained 219, package-only 77,
contains-anchor 57, child of another delegate 57, no string anchor 30,
whitespace-sensitive anchor 29, Kotlin template literal 2.

The 6 `AMBIGUOUS` rows are `WeChatMessageContextMenuApi.kt:130`,
`WeMainActivityBeautifyApi.kt:28`, `BeautifyNavigationBar.kt:601`,
`QuickRemoveQuote.kt:22`, `ViewStickerAsImage.kt:94`,
`ModifyWalletBalanceDisplay.kt:73` — each leaves 2–3 candidates because the matcher
adds a constraint this harness does not model (empty-string anchor, `usingNumbers`,
modifier mask, nested field/annotation constraint).

## 4. Upstream fixes already covering 8.0.80

`127c9f3 fix 2 dex resolution failures on 8.0.80 (3220)`:
`WeMessageApi` `paramTypes(classImageTask.data.name)` added, and
`WeConversationListViewApi` stopped over-constraining `returnType = "void"`.
Both are on `dev`; `master` (and therefore the fork's `master`) predates them.

## Google Play build (8.0.80 / 3202, App Bundle)

`WeChat_8.0.80(3202).apks` -> `base.apk` carries all 18 dex (the splits only carry
native libs, density and language resources). `BUILD_TAG` is
`Android_Wechat_RELEASE_GP_AppBundle`, i.e. `HostInfo.isHostGooglePlay == true`.

| check | domestic 3220 | Play 3202 |
|---|---|---|
| string anchors absent | 21 | 21 (same set) |
| bound classes present | 60/60 | 60/60 |
| empty `searchPackages` prefixes | 2 | 2 (same) |
| matcher SQL check | 20 OK / 6 ambiguous / 0 fail | 22 OK / 4 ambiguous / 0 fail |

The Play build differs only in which matchers are uniquely resolvable with the
constraints this harness models; nothing new is missing. Both builds need no
resolver change.

## Reproducing

```bash
sh tools/wechat-audit/run_audit.sh 微信_8.0.80.apk audit-8080/
dexsql prepare-cache --input 微信_8.0.80.apk --output audit-8080/cache
python3 tools/wechat-audit/verify_matchers.py \
    --src app/src/main/java \
    --cache audit-8080/cache/cache.dxc2 \
    --classes-out audit-8080/classes.txt \
    --dexsql target/release/dexsql \
    --out audit-8080/matchers.json
```

Runtime behaviour still has to be validated on a device: this audit only proves that
the structures exist and bind uniquely, not that the hooks behave.
