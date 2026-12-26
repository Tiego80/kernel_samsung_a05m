# Arundhara Mods v1.0.6 on A05m — Settings-Integrity / isolated-mount / kernel-WARN mitigation survey

**Research only.** No tree, workflow, defconfig, or build changes in this session. Device: SM-A055F (a05m), Android 14 / 4.19.191 NON-GKI MT6768, production stack: OSS CXF4 + KSUN legacy UAPI7 (aff55cb1) + SUSFS v2.4.0 + SELinux-hide v8 + NoMount-Suite Prism (hookless, `CONFIG_NOMOUNT=y`) + gapfill (IKCONFIG scrub, listxattr, ENABLE_LOG=n, priority/cgroup wiring, uname//proc/version parity) + C3 EROFS d_off + C6 loop-sysfs gate; userspace BRENE + HMA-OSS + TrickyStore + Zygisk Next. Detector log: app v1.0.6 (`com.arundharamods.detector`, versionCode 7), exported 2026-12-26 — overall 31/100 FLAGGED, Phase 3 attestation CLEAN 99/100.

**Primary sources:** the detector is fully open source — `Pritam34/arundhara-mods` (Phase1Checker.kt, Phase2Checker.kt, native-checks.cpp) with release notes v1.0.4–v1.0.6 that name the mitigations it hunts. Every mechanism below is quoted from that source, from HMA-OSS preset sources, or read directly out of the in-tree kernel code in this repository.

---

## 1. Executive summary (≤25 lines)

1. **Settings Integrity ERROR (+34)** is *designed* to catch HMA-OSS: `Phase1Checker` compares live `AccessibilityManager`/`InputMethodManager` lists against `Settings.Secure` and flags blank settings, with the literal label *"HMA-OSS settings preset signature"* (Phase1Checker.kt:365–399). The blanking comes from HMA-OSS `InputMethodPreset`, whose `ReplacementItem(ENABLED_INPUT_METHODS, value = null)` returns a **blank string** to configured apps (InputMethodPreset.kt). Any device with ≥1 live IME + that preset = guaranteed ERROR.
2. **Fix (userspace, zero risk):** remove the **Input method** (and, for future-proofing, **Accessibility**) *settings presets* from Arundhara's HMA-OSS app config only — keep package hiding and the Detector/Root-manager app presets. Alternatively override with a Settings Template that substitutes a non-blank real-looking IME string (Arundhara checks blank, not count, in v1.0.6).
3. **Mount Namespace ERROR (+45)** comes from 8 mountinfo lines containing token **"ksu"** inside Arundhara's `isolatedProcess` probe service (native-checks.cpp token list; `suspicious>0 → ERROR`). The iso/app=150/161 diff is telemetry-only since v1.0.5 — do not chase it.
4. **Traceable root cause in our kernel:** the SUSFS integration patch gates umount at `is_appuid(new_uid) && ksu_uid_should_umount(new_uid)` — isolated uids (99000–99999) fail `is_appuid` and return early, so isolated processes get **neither** the KSU umount pass **nor** `susfs_set_current_proc_umounted()`. KSUN upstream at the same pin already handles isolated (`kernel_umount.c:144–150` bypasses both gates for `is_isolated_process()`); our patch narrows it.
5. **Userspace mitigations exist today:** NoMount-Suite's hookless engine already defaults to hiding from both app-zygote and isolated pools (`nm_hide_isolated = NM_HIDE_APPZYGOTE | NM_HIDE_ISOLATED`, 99000–99999) — ensure Arundhara is on its Hiding list (`nomount uid preset detectors` / manual add). If the 8 lines are real bind mounts, SUSFS `add_sus_mount` + `hide_sus_mnts_for_non_su_procs` hides records from **every** non-KSU-domain reader including isolated (fs/proc_namespace.c:474–505 gate is only static-key + `!susfs_is_current_ksu_domain()`).
6. **Record-hiding caveats:** leaf-bind hiding is safe for Arundhara's `orphan_parent`/`dup_sys` checks, but **file-level binds** (hosts/sh-class) can convert token hits into `dev_mismatch` hits (st_dev divergence), and susfs sus_mount hiding must be re-validated against Honeypot/Duck before trusting.
7. **Kernel WARN (+24, "non-OEM kernel builder · /proc/version hidden")** = `builder_status==0` because `/proc/version` read returned **empty** on-device *and* release lacks `-ab`. Two userspace levers: restore/keep a readable, stock-parity banner via SUSFS uname spoof (BRENE — `susfs_set_uname` accepts arbitrary release+version strings, and our version.c gapfill serves them verbatim), then pass `official_builder_proc` only if the banner contains a listed OEM marker (samsung/abfarm/android-build/miui/…) — **[uncertain]** whether stock Samsung banners contain any.
8. **vbmeta digest is display-only** in Phase 2 (not scored); Phase 3 RoT is already TrickyStore-green. Do not touch `ro.boot.vbmeta.digest` — fragile, global, and unnecessary.
9. Expected outcome: settings fix → Phase 1 fully OK; mount fix → Phase 2 drops from ERROR "Anomaly" to WARN-only; score rises substantially (raw penalties 34+45+24 today). WARN may remain permanently if no OEM marker substring can be honestly served — **accept it**; it is a WARN, not an ERROR, and Phase 3 stays CLEAN.
10. No overlap with the Duck/Honeypot priority trade-off: Arundhara runs **no getpriority/PRIO_USER probe** and its UID sweep (10000..11200) is PM-side (App-List check already 393/393 consistent).

---

## 2. Probe-by-probe mechanism notes (with sources)

### 2.1 Phase 1 — Settings Integrity "Spoofed" (+34) — **exact mechanism, open source**

`Phase1Checker.kt` (main @ 4571f07), lines 365–411:

```kotlin
// 6. Settings Spoof Cross-Check (catches HMA-OSS applySettingsPresets: accessibility / input_method)
val a11yLive    = AccessibilityManager.getEnabledAccessibilityServiceList(FEEDBACK_ALL_MASK).size
val a11ySetting = Settings.Secure.getString(ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
val imeLive     = InputMethodManager.enabledInputMethodList.size
val imeSetting  = Settings.Secure.getString(ENABLED_INPUT_METHODS).orEmpty()
val defaultImeSetting = Settings.Secure.getString(DEFAULT_INPUT_METHOD).orEmpty()
val a11ySpoof = a11yLive > 0 && a11ySetting.isBlank()
val imeSpoof  = imeLive > 0 && (imeSetting.isBlank() || defaultImeSetting.isBlank())
// → penalty += 34, ERROR "Spoofed",
//   "Live system services contradict Settings.Secure (...) — HMA-OSS settings preset signature."
```

Your log fired exactly one branch: `IME live=2 vs Settings blank` (no accessibility line ⇒ `a11yLive==0` on A05m). Keys used: **`Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES`, `ENABLED_INPUT_METHODS`, `DEFAULT_INPUT_METHOD`** — Secure only, no System keys. No count cross-check in v1.0.6: blank *or* blank triggers; a non-blank value passes even if the live list differs in size.

**The producing feature (confirmed from HMA-OSS source):** `common/src/main/java/icu/nullptr/hidemyapplist/common/settings_presets/InputMethodPreset.kt`:

```kotlin
ReplacementItem(Settings.Secure.DEFAULT_INPUT_METHOD, "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME", SETTINGS_SECURE),
ReplacementItem(Settings.Secure.TTS_DEFAULT_SYNTH, "com.google.android.tts", SETTINGS_SECURE),
ReplacementItem(Settings.Secure.ENABLED_INPUT_METHODS, null, SETTINGS_SECURE, connectToHook = true)   // ← null = blank
```

`AccessibilityPreset.kt` similarly sets `ACCESSIBILITY_ENABLED="0"` and `ENABLED_ACCESSIBILITY_SERVICES=null` (dormant on A05m today because `a11yLive==0`, but it becomes the same ERROR the moment any accessibility service is enabled). Settings presets are **per-app** config (HMA-OSS wiki "About HMA-OSS": presets applied under Manage apps → target app; Settings Templates can override presets). The HMA-OSS wiki itself documents the preset categories ("Accessibility — hide all accessibility related settings; Developer options; Input method (configurable over settings templates — defaults to Gboard)").

- **Can the ERROR appear without HMA?** Only if another tool blanks those Secure keys (SettingsFirewall-class app/template) or the keys are genuinely unset. Stock Samsung keeps `enabled_input_methods` and `default_input_method` populated. Effectively no OEM-quirk path — **[verify]** by unchecking the presets and re-running.
- v1.0.6 also added HMA-OSS-configVersion-95 counters: "com.android.shell Hidden Check" (flags when UID 2000 is stripped from `getInstalledPackages(0)`) — your log is [OK] there; keep `com.android.shell` un-hidden from detector apps. Extended UID sweep now covers 10000..11200 (PM-side; consistent 393/393).

### 2.2 Phase 2 — Mount Namespace "Anomaly" in isolatedProcess (+45) — **exact mechanism + in-tree root cause**

**What Arundhara does** (`Phase2Checker.kt:114–150` + `native-checks.cpp scan_mounts_raw`): binds its `IsolatedProbeService` (android:isolatedProcess=true) via Messenger; the isolated process (uid 99xxx) reads `/proc/self/mountinfo` (≤1 MB) and parses:

- `suspicious` — any line (lowercased) containing a bad token: `magisk, kernelsu, uksu, yukisu, kazesu, originsu, resukisu, bakasu, sukisu, wildksu, finasu, folkpatch, ksu, apatch, susfs, brene, susdock, zygisk, rezygisk, brezygisk, yukizygisk, nyazygisk, folkzygisk, worker (only over /system-class paths), debug_ramdisk, /adb/modules, oh_my_keymint, trickystore`. Your `hits=ksu` ⇒ 8 lines contain the literal substring "ksu" (e.g. `/data/adb/ksu/...` bind roots or `lowerdir=/data/adb/ksu/...` options). `suspicious>0 || dev_mismatch>0` → **ERROR, +45**.
- `overlay_sys` — overlay-fstype lines directly on /system|/vendor|/product|/system_ext (your 0 ⇒ no partition-level overlay; an overlay mounted on `/` would *not* count here).
- `orphan_parents` — dangling `parent_id` references, explicitly labeled *"catches SUSFS mountinfo line-filtering gaps"* (your 0). `dup_sys` — duplicate /system-class targets. `dev_mismatch` — `stat("/system/etc")` vs `stat("/system/etc/hosts")` and `"/system/bin"` vs `"/system/bin/sh"` st_dev comparison.
- `iso/app=150/161` — **telemetry only** since v1.0.5 ("Removed the raw abs(isoLines - appLines) >= 4 penalty because stock Android 17's isolatedProcess naturally drops bind mounts" — release notes v1.0.5). Do not chase it.

**Why the isolated process still sees module-era mounts — in-tree, verifiable:** our `scripts/kernelsu/0002-susfs-v2.4.0-ksun-integration-uapi7.patch` rewrites `ksu_handle_setresuid()`:

```c
#ifdef CONFIG_KSU_SUSFS
    if (unlikely(new_uid == WEBVIEW_ZYGOTE_UID))   /* 1053 */
        return 0;
    if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid)))
        goto do_umount;
#endif
    ...
#else
    return 0;                       /* ← isolated uids (99000–99999) land here */
do_umount:
    ksu_handle_umount(old_uid, new_uid);
    ksu_handle_extra_susfs_work();
    susfs_set_current_proc_umounted();
#endif
```

`is_appuid()` = `appid ∈ [10000,19999]` (KSUN allowlist.h:59–63) — **isolated uids (99000–99999, allowlist.h:65–69) fail it**, so Arundhara's isolated probe service gets **no umount pass and no `susfs_set_current_proc_umounted()` flag** — it inherits the zygote-side mount view verbatim. KSUN upstream at the very same pin already supports isolated: `kernel_umount.c:144` (`!is_appuid && != WEBVIEW_ZYGOTE_UID && !is_isolated_process → return`) and `:148` (`!ksu_uid_should_umount && !is_isolated_process → return`) — the SUSFS patch simply narrows the entry gate. External prior art agrees: inforcqb/susfs4ksu-lkm PR #126/#134 ("ksu_umount_gate: hide from isolated processes unconditionally"; the LKM used to disagree with the in-tree KSU patch on exactly this), and tiann/KernelSU issue #4028 documents isolated children (uid 90100) keeping module mount entries while path hiding works.

**What can hide mounts from isolated callers today (in-tree SUSFS v2.4.0):** `fs/proc_namespace.c:474–505` — when `susfs_is_hide_sus_mnts_for_non_su_procs_enabled` is set, **all three** of /proc/mounts, /proc/*/mountinfo, /proc/*/mountstats switch to the filtering `susfs_show_*` backends for **every caller outside the KSU domain** — no umounted-app flag, no uid-range check. Isolated uids are covered *if* the offending mounts are registered via `add_sus_mount`. (The sus_path feature is different — scoped to umounted-app procs only, fs/susfs.c:477–480 — and is not the lever here.)

**NoMount-Suite Prism status (our hookless engine):** `hookless/src/nomount.c` defaults `nm_hide_isolated = NM_HIDE_APPZYGOTE | NM_HIDE_ISOLATED` (both pools, uid 99000–99999 via `NM_ISOLATED_START/END`), runtime knob `NM_KNOB_HIDE_ISOLATED`; its self-test checks "zero-mount posture — no module mounts in this namespace" and "every isolated process of a hidden app is hidden too (default)" (scripts/webui-fixtures/clean.json). NoMount injects module files **without mounting** ("Module files are injected, not mounted", README "Hiding from apps") — so the 8 "ksu" lines are mounts that exist in the zygote-side namespace despite the engine (remnant binds from a module not under injection, or KSU-side mounts). **[uncertain — identify them first]**: `su -c 'cat /proc/1/mountinfo | grep -iE "ksu|susfs|brene|zygisk"'` vs `su -c 'grep -i ksu /proc/<zygote_pid>/mountinfo'`, and from an app-uid shell compare with what a normal app sees. NoMount's Hiding list ("add a package, a pattern, or `nomount uid preset detectors` — 43 named detectors") determines which apps get stock-served files; Arundhara (com.arundharamods.detector, released 26 Dec) post-dates many preset lists — **[verify]** it is actually on the list.

### 2.3 Phase 2 — Kernel, SELinux & vbmeta WARN (+24) — **exact mechanism**

`native-checks.cpp probeKernelAndProps` + `Phase2Checker.kt:281–370`:

- `proc_readable = !trim(read("/proc/version", 512)).empty()` — your log's plain *"/proc/version hidden"* note ⇒ the read came back **empty for this app**. Our `fs/proc/version.c` gapfill serves `linux_proc_banner` with the SUSFS-spoofed release/version under `CONFIG_KSU_SUSFS_SPOOF_UNAME` (readable by construction when the spoof buffer is set; the un-spoofed branch also prints) — so an empty read on-device means something else suppresses it in the app context **[uncertain — verify: `cat /proc/version` from shell vs from any app-uid process (e.g. Termux); check BRENE sus_path/sus_mount entries touching /proc/version; check hide-v8]**.
- `official_builder = official_builder_proc || (proc_readable && official_builder_gki)`; `official_builder_proc` = banner contains any of `abfarm, android-build, miui, xiaomi, pangu, samsung, oneplus, oppo, vivo, unisoc, sprd`; `official_builder_gki` = `-ab` in uname release **and** banner readable **and** no suspicious kernel token (`susfs, kernelsu, uksu, finasu, ksu, apatch, magisk, lineage, dirty, zerokernel, zerodays, custom, sultan, arter, wild, sukisu, brene, susdock, rezygisk, brezygisk`) anywhere in `proc_ver + uname_rel + uname_ver + ro_kernel_ver`.
- `builder_status = official_builder ? 1 : (proc_readable ? 0 : (has_ab_in_uname ? 2 : 0))`; `builder_status==0 && release non-blank` → kIssues "non-OEM kernel builder", +24, severity at least WARN. Non-GKI Samsung releases (no `-ab`) can only pass via `official_builder_proc` — i.e. **the banner text must contain an OEM marker substring**.
- `uname_prop_mismatch` — prefix comparison `ro.kernel.version` vs `uname().release` (keep both consistent when spoofing). Contradictory boot props (locked/vbmeta/warranty) would be a separate ERROR — yours [OK]. `vbmeta_digest` = `ro.boot.vbmeta.digest` — **displayed only** in this Phase 2 note; the scored verifiedBootHash comparison lives in Phase 3 against the TEE attestation chain, which is CLEAN via TrickyStore. No Phase-2 penalty is attached to the digest.

### 2.4 Probes you already pass (no action, but note the traps)

- **Multi-syscall existence** (v1.0.5 fix: 0 and EACCES count as "exists" on /data/adb and probed paths; true ENOENT vs 0/13 contradictions remain flagged — SuSFS/tracepoint hiding stays detectable): [OK] today — do **not** add any fake-ENOENT sus_path entries on /data/adb paths; the v1.0.6 `sus_path Differential Baseline` explicitly compares /data/adb vs /data/system (EACCES control) vs missing (ENOENT control) plus a 200-iteration faccessat timing loop.
- **KSU/FinaSU/UKSU prctl** (`prctl(0xDEADBEEF, 2, …)` version probe): [OK] — our stack rejects the legacy prctl magic; keep it that way.
- **Memory/Hooks/Threads**: no Zygisk/Frida tokens, no anonymous rwxp/memfd findings.
- **Phase 3**: TEE chain, CRL, RoT, patch-tag consistency all CLEAN — TrickyStore is doing its job; nothing here to touch.

---

## 3. Ranked fix plan (try order)

**F1 — HMA-OSS: strip the settings presets from detector apps (userspace, 5 min, zero regression risk).**
Manage apps → `com.arundharamods.detector` → *Using X settings presets* → **uncheck Input method** (and Accessibility; keep Developer options — Arundhara reads `DEVELOPMENT_SETTINGS_ENABLED` as INFO-only). If a Bulk-Config group applied presets to all detector apps, fix the group. Keep "Enable hide", app presets, and Activity-launch protection as-is. *Expected:* Phase 1 Settings Integrity → OK ("Accessibility (0) and IME (2) live lists match Settings.Secure"), +34 recovered. *Risk:* none — the presets are per-app; bank configs keep theirs. If IME hiding for Arundhara is genuinely wanted, the surgical variant is a Settings Template overriding `ENABLED_INPUT_METHODS` with a non-blank real-looking component string — v1.0.6 only checks blank **[inference from source; future versions may add count cross-checks]**.

**F2 — NoMount-Suite: cover Arundhara + confirm isolated pools (userspace).**
NoMount WebUI → Hiding: add `com.arundharamods.detector` (or `nomount uid preset detectors`); leave the isolated-pool knob at default (both pools). Run the Suite self-check and confirm "zero-mount posture". *Expected:* reduces/eliminates whatever the engine can unserve for that app's pools; required baseline before judging the remaining 8 lines.

**F3 — Identify the 8 "ksu" mount lines, then pick (userspace with validation, or defer to K1).**
Diagnostic (root shell): `grep -iE 'ksu|susfs|brene|zygisk' /proc/1/mountinfo` and the same on the zygote/app-zygote pids; note targets, roots, fstype, and whether any is a **file-level bind** (hosts/sh-class).
- *If they are real bind mounts:* SUSFS route — `add_sus_mount <target>` for each + enable `hide_sus_mnts_for_non_su_procs` (BRENE toggle or the susfs CLI shipped with your Image — exact CLI names **[verify]**). The fs/proc_namespace.c gate covers isolated callers. Then re-run Arundhara **and the full regression set** (Honeypot v2.4.9, Duck, and ideally Reveny Native Detector, whose "Inconsistent Mount" check caught a susfs mountinfo-filtering parent-omission bug upstream — inforcqb/susfs4ksu-lkm issue #167). Leaf-target hiding keeps parent chains intact (orphan-safe), but **file binds convert to dev_mismatch** (st_dev of the bound file still diverges once its record is hidden) — if any of the 8 is a file bind, prefer K1 over record-hiding.
- *If they are engine-managed or vanish after F2:* nothing further needed.

**F4 — /proc/version readability + stock-parity uname (userspace config, WARN-class).**
First resolve the empty read (§2.3): if `/proc/version` is app-readable again and non-empty, the note becomes the version text instead of "hidden". Then set BRENE's uname spoof to the exact stock Samsung A055F strings (release + version from a stock device/firmware dump — public `Linux version 4.19.191-<build#> …` banners are widely posted **[verify against a real stock A055F]**): our version.c gapfill serves the spoofed values verbatim, `susfs_set_uname` accepts arbitrary release/version (fs/susfs.c:996–1047), and the banner then carries whatever OEM marker the stock banner carries. *Expected:* "hidden" flag gone; "non-OEM kernel builder" clears **only if** a listed marker substring is present **[uncertain]**. Keep spoofed release prefix-compatible with `ro.kernel.version` (uname_prop_mismatch check) and free of the suspicious token list (`dirty`, `custom`, `wild`, …). Re-validate Honeypot/Duck uname probes after any change.

**F5 — vbmeta: do nothing.** Display-only in Phase 2; Phase 3 is green via TrickyStore. `resetprop ro.boot.vbmeta.digest` spoofing is global, fragile (consistency vs actual AVB state), and buys nothing scored. Rejected.

**K1 — Kernel (future build, design sketch only — see §5):** extend the integration-patch umount gate to isolated uids. This is the only path that makes Arundhara's isolated view *genuinely* clean (real umount in the process's own namespace + susfs umounted-app flag) rather than record-filtered, and it fixes WebView-sandbox pools too.

---

## 4. Config checklist for the Arundhara package

| Layer | Setting | State to set |
|---|---|---|
| HMA-OSS | Arundhara → settings presets | **Input method: OFF, Accessibility: OFF**; Developer options may stay ON (INFO-only probe) |
| HMA-OSS | Arundhara → Enable hide + Detector/Root-manager/Suspicious app presets | **ON** (Phase-1 app-list check must keep passing: 393/393, no com.android.shell hiding) |
| KSUN manager | App Profile → Arundhara → "Umount modules" | **ON** (covers the app-uid main process today; isolated needs K1) |
| NoMount-Suite | Hiding list | Add `com.arundharamods.detector`; isolated-pool knob default (both pools); self-check clean |
| BRENE / SUSFS | `hide_sus_mnts_for_non_su_procs` + `add_sus_mount` | Only if F3 identifies real binds; **re-validate Honeypot + Duck after** |
| BRENE | Uname spoof | Stock Samsung release+version strings (F4) — only after fixing the /proc/version empty read |
| Global | `ro.boot.vbmeta.digest` | Untouched (F5) |

---

## 5. Kernel-change section (design sketch only — no implementation this session)

**Gap:** `scripts/kernelsu/0002-susfs-v2.4.0-ksun-integration-uapi7.patch` — `ksu_handle_setresuid()` umount gate `is_appuid(new_uid) && ksu_uid_should_umount(new_uid)` excludes isolated uids, although KSUN's own `kernel_umount.c:144–150` at the same pin (aff55cb1) already special-cases `is_isolated_process()` (99000–99999, `allowlist.h:65–69`), and upstream-adjacent fixes (inforcqb/susfs4ksu-lkm PR #126/#134) established isolated coverage as the intended semantics. Consequence: isolated/app-zygote-pool processes (detectors' favorite probe context) never get the umount pass nor `susfs_set_current_proc_umounted()` on 4.19 in-tree builds.

**Sketch (one hunk, 4.19-trivial):**

```c
-    if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid)))
+    /* isolated pools: KSUN kernel_umount.c already bypasses both gates for
+     * is_isolated_process(); mirror that here so detector-probe services
+     * (isolatedProcess) and WebView sandbox children get a clean namespace. */
+    if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid)) ||
+        likely(is_isolated_process(new_uid)))
         goto do_umount;
```

`ksu_handle_umount()`'s own `is_zygote(current_cred())` guard keeps the "su apps setuid in the global namespace" disaster case out (isolated procs fork from zygote/app_zygote ⇒ guard passes); `susfs_set_current_proc_umounted()` then also scopes sus_path to those pools, matching the upstream gate shape (`is_isolated_process(ruid) || (is_appuid(ruid) && ksu_uid_should_umount(ruid))`). Ship as the usual `scripts/oss-cxf4/*.patch` (fuzz=0, standalone + stacked), behind the existing `CONFIG_KSU_SUSFS` ifdef. Validate: Arundhara Phase 2 (isolated suspicious=0, orphan_parent=0, dev_mismatch=0), Honeypot full CLEAN, Duck unchanged, camera/Wi-Fi/BT smoke, TrickyStore green. **Alternative rejected for now:** show()-level mount-view filtering (SukiSU-Ultra PR #947 / JingMatrix prior art) — larger surface, duplicates the susfs hide_sus_mnts shape, and adds its own divergence risks; the umount-gate fix is the minimal, upstream-aligned option.

---

## 6. Residual risks / what will likely remain flagged

- **Kernel WARN probably stays WARN.** If stock Samsung A055F banners contain none of the ten OEM marker substrings, `official_builder` is unreachable on a non-GKI release — the check would then be a stock-false-positive class **[uncertain until a real stock banner is compared]**. It costs 24 points at WARN severity, never escalates to a named root finding; accept rather than fake builder strings that break Duck/Honeypot parity probes.
- **/proc/version empty-read cause is unresolved** — could be an app-context deny (sus_path/hide-v8/config interaction) or a transient; F4's diagnostic decides. Do not stack a second hiding layer before knowing which one is acting.
- **sus_mount record-hiding is the risky branch** — file binds → `dev_mismatch` conversion; upstream showed a parent-omission bug class (#167) for /data-backed hides; and record-level divergence is exactly what Honeypot's consistency-style checks hunt. Enable only with full regression validation, or wait for K1.
- **Detector evolution:** v1.0.6 already widened the manager blacklist (40 packages incl. KSUN forks — irrelevant to a hidden manager), the UID sweep (10000..11200), and IPC latency targets; a future release could add IME-count equality (defeating the template-override variant of F1) or overlay/lowerdir normalization for `/`-mounted overlays. The K1 umount-gate fix is robust against all mount-token evolution; the settings fix is robust as long as the blank-vs-non-blank shape stays.
- **Out of scope, confirmed irrelevant:** FuseFixer/FuseHide (MediaProvider/FUSE storage-path tools — no settings, mountinfo, or vbmeta surface); blanket PRIORITY_UID_FILTER (Arundhara has no getpriority probe — its UID sweep is PackageManager-side and already consistent); removing SUSFS/hide-v8/Prism/TrickyStore (banned, and would regress every other detector); flashing stock as a "fix".

## 7. Sources

- `github.com/Pritam34/arundhara-mods` — repo README (phase architecture), releases v1.0.4/v1.0.5/v1.0.6 (anti-bypass counters, mount-calibration change, settings cross-check intro), and source files `android/app/src/main/java/com/arundharamods/detector/checks/Phase1Checker.kt`, `Phase2Checker.kt`, `android/app/src/main/cpp/native-checks.cpp` (fetched raw this session).
- `github.com/frknkrc44/HMA-OSS` — `common/src/main/java/icu/nullptr/hidemyapplist/common/settings_presets/{InputMethodPreset,AccessibilityPreset,ReplacementItem}.kt`; wiki "About HMA-OSS" (settings presets, per-app application flow, prop-spoofing refusal rationale); DeepWiki "Templates and Presets".
- In-tree (this repository): `scripts/kernelsu/0002-susfs-v2.4.0-ksun-integration-uapi7.patch` (setresuid gate), `scripts/kernelsu/setup-kernelsu.sh` (KSUN-Next pin aff55cb161b41be6668079b32db9b8609c7640fa), `fs/proc_namespace.c:455–515` (hide_sus_mnts gates), `fs/susfs.c:477–480 (sus_path scoping), 989–1047 (spoof_uname), 519–540 (hide_sus_mnts setter)`, `fs/proc/version.c` (uname//proc/version parity gapfill), `Documentation/susfs-v2.4.0-gapfill-a05m.md`.
- KSUN source at pin aff55cb1 (codeload tarball): `kernel/policy/allowlist.h` (is_appuid / is_isolated_process / WEBVIEW_ZYGOTE_UID=1053 / uid ranges), `kernel/feature/kernel_umount.c:144–160` (isolated bypass + zygote guard).
- `github.com/tiann/KernelSU/issues/4028` (isolated children keep module mount entries; umount guards; propagation), `github.com/inforcqb/susfs4ksu-lkm/pull/126` + `#134` (ksu_umount_gate isolated coverage; in-tree vs LKM gate divergence), `github.com/inforcqb/susfs4ksu-for-lkm/issues/167` (sus_mount /data-parent omission → Reveny "Inconsistent Mount" — cautionary), `github.com/SukiSU-Ultra/SukiSU-Ultra/pull/947` (mount-view filtering prior art).
- `github.com/Bouteillepleine/NoMount-Suite` — README (injection not mounting; Hiding list / `nomount uid preset detectors`; zero-mount posture), `hookless/src/nomount.{c,h}` (NM_HIDE_APPZYGOTE|NM_HIDE_ISOLATED default, 99000–99999, runtime knob), `scripts/webui-fixtures/clean.json` (isolated-pools self-test).

*Convention: code quoted from public/in-tree source = verified; device-behavior conclusions labeled [verify] where the log alone can't decide; [uncertain] where the stock-device ground truth is needed.*
