# Duck↔Honeypot getpriority trade-off — exhaustive mitigation survey (SM-A055F, 4.19, production stack)

**Research only.** No kernel tree, workflow, or defconfig changes; no build; nothing committed. Device: SM-A055F / Android 14 / 4.19.191 NON-GKI with the production stack (KSUN legacy UAPI7 + SUSFS v2.4.0 + hide-v8 + NoMount Prism + gapfill incl. priority/cgroup wiring + C3 per-entry d_off + C6 loop-sysfs gate). Userspace: BRENE, HMA-OSS (or similar), TrickyStore, Zygisk Next.

**Problem restated with the causality corrected:**

| SUSFS PRIORITY_UID_FILTER | Duck "getpriority UID visibility" | Honeypot B6 |
|---|---|---|
| OFF | WARNING: live task UIDs without visible package association | CLEAN |
| ON (BRENE "Hide third party apps") | quieter | **T1** `user_prio_consistency` / `live_anchor_prio` |

The framing "the same filter helps one probe and hurts the other" is **incomplete**: the ON→T1 result was produced by BRENE's *blanket* list (every third-party package), and the OFF→WARNING result is most consistent with **HMA-class package hiding, not with the kernel feature at all**. Both halves of the dilemma are addressable with the kernel features already shipped in the production Image.

---

## 1. Executive summary (≤20 lines)

1. Duck's probe (`UID_TASK_VISIBILITY`) flags a UID that is **alive to the kernel** (`getpriority(PRIO_USER, uid)` succeeds) but **unresolvable via PackageManager** — it is "a warning and never adds a named hidden package or red HMA alert" (Duck's own EVIDENCE.md).
2. HMA hides *packages, not processes* (ymuuu/susfs4ksu-for-lkm#2): every hidden app that is **running** leaks exactly such a UID. Duck's reference rig with HMA saw "87 then 86 task UIDs; the same eight UIDs repeatedly lacked visible package associations"; a clean rig saw "48 task UIDs and no repeatedly unassociated UID".
3. The Honeypot author independently confirmed this exact channel (HMA-OSS PR #178) and stated the *complete* fix "needs the kernel": the uid must disappear for that caller — "no process, no cgroup entry, no /proc — together with the PackageManager answer".
4. **That kernel fix already exists in the production Image**: SUSFS `PRIORITY_UID_FILTER` (with the gapfill pershoot port accepting **raw UIDs**, pre-CE-unlock) + the gapfill cgroup `uid_*` gate hiding the same UIDs from `/sys/fs/cgroup/apps`.
5. The ON→Honeypot-T1 result is a **coverage artifact of BRENE's blanket list** ("Hide third party apps" = *all* third-party packages → looks like global blocking, which is precisely what B6 is designed to catch; B13 requires `prioVisibleOther > 0`).
6. A **minimal raw-UID list** (managers/tools only) keeps every sibling visible (B6/B13 invariants hold) while making the filtered UIDs look consistently **dead** in both of Duck's channels and Honeypot B13's enumeration channel.
7. All userspace interception classes are structurally dead against this pair: Duck issues **direct `SYS_getpriority`** (libc wrappers bypassed) and runs `SECCOMP_UID_FILTER` (seccomp-user-notify listener detection); Honeypot B6's 32-call context-switch lockstep detects seccomp-USER_NOTIF sleeps (≥28/32 vs native 0/32).
8. Recommended path (no rebuild): disable BRENE's blanket toggles → apply a minimal raw-UID filter → keep managers frozen → optionally add the HMA-OSS-UID fork for the PM half.
9. Honest fallback: the WARNING is explicitly non-proof; accepting it is legitimate. But zero-on-both is realistically achievable here.

---

## 2. Detector mechanism comparison (source-level, both are documented open-source)

### 2.1 Duck — `UID_TASK_VISIBILITY` (eltavine/Duck-Detector-Refactoring, feature/dangerousapps/EVIDENCE.md)

- **Observable:** "`getpriority(PRIO_USER, uid)` succeeds for an ordinary app UID while repeated `PackageManager.getPackagesForUid` queries return no package association." HMA-OSS PR #178 (authored by the Honeypot developer) documents the same probe shape via `getNameForUid` — Duck queries the association through more than one PM entry point and **rechecks** ("repeatedly lacked"; "UID association rechecks bypass Java client caches").
- **Mechanism:** `syscall(SYS_getpriority)` **bypassing the libc wrapper** (native direct syscall); the kernel-side signal is `find_user()`/user-struct aliveness — "Android Common Kernel task/credential traversal … independent of PackageManager's package filtering".
- **Verdict semantics:** "`A mismatch that identifies only a UID and not a package is a warning and never adds a named hidden package or red HMA alert.`" — by the author's own design this finding can never name a hidden app or escalate to a root alert.
- **Documented limits:** "non-running apps have no task signal; package associations can change through uninstall/update, shared UIDs and OEM policy. PackageManager may also be hooked. A UID is not a package identity." Reference data: HMA rig → "10000/10000 UIDs checked; 87 then 86 task UIDs; the same eight UIDs repeatedly lacked visible package associations"; clean rig → "Each native scan covered 10,000 UIDs, found 48 task UIDs and no repeatedly unassociated UID".
- **Companion check `SECCOMP_UID_FILTER`:** installs a probe seccomp user-notify filter — `NEW_LISTENER` returns **EBUSY** when another filter already owns a listener, and counts getpriority notifications ("suppressed notification or trap; kernel-version-gated"). Conclusion baked into the ecosystem: "Duck also runs 'Seccomp getpriority interference', so the filter must act **inside the syscall path**, not through a seccomp filter" (ymuuu#2).

### 2.2 Honeypot — B6 family (mingzun09/Honeypot-Detector, ARCHITECTURE_AND_PROBES.md v2.4.x)

- **`B6` `user_prio_consistency`:** `setpriority(PRIO_USER, self, -20)` must fail exactly as native (bidirectional query/set parity, transient-lmkd single recheck); **active context-switch lockstep**: 32 consecutive native getpriority/setpriority calls produce **0** increments of `voluntary_ctxt_switches`, while any `SECCOMP_RET_USER_NOTIF` broker must sleep in `wait_for_completion_interruptible()` and produces **≥28/32** — "even if the interceptor handles setpriority synchronously, or the hide list is empty, it can still be detected". Companion **`live_anchor_prio`**: anchor UIDs (MediaProvider, default launcher, system_server) must remain queryable — catches *selective* anchor hiding.
- **`B13` `isolated_profile_cgroup`:** in the isolated app_zygote/isolated process, reads `uid_<U>/cgroup.events` **"populated 1"** (not `st_nlink`), self-anchor must be readable; a UID counted as **hidden** only when `getpriority` returns `-ESRCH` on a *live* UID **and** a 5 ms recheck confirms; **requires `prioVisibleOther > 0`** (siblings must remain visible). The doc explicitly says B13 separates "per-app selective hiding" from "global blocking", which is B6's job.
- **`B14` `prio_threshold_step` (Tier 2):** timing step across the uid=10000 boundary, but only on **5 verified-nonexistent UIDs** with flat negative controls (`8998→9998`, `19997→19998`) — a filter that makes filtered UIDs respond exactly like nonexistent ones does not shift its controls [inferred; response-shape identity is the filter's design].

### 2.3 Why the same feature helps one and hurts the other

Duck's invariant is **"alive ∧ unassociated ⇒ suspicious"**; Honeypot's invariants are **"enumeration coverage must look global"** (B6/B13) and **"responses must be shape- and timing-identical to stock"**. The filter changes *target-uid aliveness*, not *coverage*:

- **OFF + HMA hiding:** filtered nothing; hidden-but-running apps stay kernel-alive → Duck's invariant fires (WARNING). Honeypot: nothing hidden → CLEAN.
- **ON with a blanket list:** nearly all sibling UIDs hidden → Honeypot's B13 `prioVisibleOther > 0` and B6 "not global blocking" break → T1. Duck quiet.
- **ON with a minimal list:** only specific UIDs become *consistently dead* — Duck's invariant can't fire (no alive signal), Honeypot's coverage invariants hold (thousands of siblings visible; the hidden UIDs never enter B13's enumeration channel because the gapfill cgroup gate hides their `apps/uid_*` dirs for the same callers). The feature was never all-or-nothing; BRENE's toggle was.

---

## 3. Ranked options (userspace → hybrid → kernel)

### Experiment 0 — attribute the orphans first (5 minutes, no changes)

When the Duck WARNING is present: `adb shell cmd package list packages -U` (shell can list uid↔package) and match the warning's UIDs (e.g. 10296, 10307, 10328, 10331) to packages; check each against the HMA hide list / scope. Expected result per the ecosystem evidence: the orphans are HMA-hidden apps that happened to be running (the LKM issue's rig leaked "MiXplorer, the HMA manager and Integrity Checker"). If instead they resolve to Samsung ephemeral/system-adjacent components, the warning is OEM-caused and *no* mitigation below applies — accept it (Duck's own text grants this). Everything below assumes HMA attribution.

### U1 — HMA-OSS-UID fork: extend HMA rules to UID queries (userspace, partial)

- **What:** `clh110621/HMA-OSS-UID` (active fork of the now-archived `Moderate-Qi/HMA-OSS-UID`), "UID 5.0" on HMA-OSS `future` `cffe9e36`: per-app UID-filter toggles under the HMA hide rules, boot persistence, 128-rule cap, shared-UID companion handling, Android 15+ `checkUidPermission` consistency. The upstream PR that pioneered the idea (`frknkrc44/HMA-OSS#178`, `getNameForUid`/`getNamesForUids` masking with a synthetic `u0_aNNN` answer) is **closed, unmerged** — the fork carries it forward.
- **Covers:** the PM half of Duck's invariant (association becomes non-null/non-empty for hidden-but-running apps).
- **Does not cover / risks:** the Honeypot author's own "where this fix stops" table — the synthetic name is itself a tell (`getPackageInfo("u0_aNNN") == null` ⇒ report), and *every* PM answer has a cross-check. [Uncertain] whether UID 5.0 also masks `getPackagesForUid` (PR #178 only masks the name variants; Duck's EVIDENCE wording uses `getPackagesForUid`) — must be verified on device with Duck. Maintenance risk: the base fork was archived 2026-12-21; the active fork is a single-maintainer effort.
- **Verdict:** useful *complement*, not a standalone fix.

### U2 — Exclude Duck from HMA scope (userspace, zero tools, risky trade)

Duck then resolves every UID → WARNING gone. But Duck's **PackageManager inventory** and **Root Managers** detectors now see the manager/tool packages by name — "hiding from PackageManager is stronger" is Duck's own severity language, so this trades an unnamed warning for potential named findings. Only acceptable if the managers are renamed/spoofed and Duck's root-manager heuristics still come back quiet — verify with a scan before keeping it. Generally worse than H1.

### U3 — Freezer / NoActive modules

Does **not** fix the WARNING: frozen (cached-frozen) processes still exist, still hold their `user_struct`, so `getpriority` still reports them alive; the orphan stands. The only liveness lever is *force-stop*, which is transient. Freezing managers is nevertheless useful as **belt-and-suspenders for H1** (shrinks the window in which a filtered UID is alive during a Honeypot scan to ≈0).

### H1 — RECOMMENDED: minimal raw-UID kernel filter (hybrid: config-only on the shipped kernel)

The production kernel already carries everything needed (gapfill pershoot port: raw numeric UIDs accepted without PM resolution — works pre-CE-unlock — plus `"all"`/`"*"` wildcard, plus the cgroup `apps/uid_*` gate driven by the same bitmap):

1. In BRENE, switch **off** the blanket toggles ("Hide third party apps"; "Hide all apps with uid >= 10000") so BRENE's boot script stops pushing an all-packages list.
2. Apply a minimal list with raw UIDs of only the things that must not be enumerated (root managers, tool apps): `ksu_susfs set_priority_uid_filter "10296,10307"` (comma list; package names also accepted). The kernel bitmap is RAM state — re-apply each boot (a one-line `post-fs-data.sh`/`service.sh` snippet in any existing module, or BRENE feature request; the susfs binary call is exactly what BRENE's own boot script does).
3. Keep managers force-stopped/frozen when not in use (optional hardening).
4. Re-run Duck and Honeypot several times (manager closed and, once, manager running) to validate.

**Expected:** Duck — no live-but-unassociated UIDs (filtered UIDs look dead; unfiltered UIDs resolve via PM) → getpriority axis clean. Honeypot — B6 untouched (self/anchor only), B13 clean (hidden UIDs never appear in its cgroup enumeration because the gapfill gate hides those dirs from the same callers; `prioVisibleOther > 0` holds with thousands of siblings), B14 controls unaffected [inferred: filtered-UID response = same `-ESRCH` class + bitmap-vs-hash cost difference below timing thresholds]. Honeypot's author's own "complete fix" description is exactly this behavior.

**Residual:** a *future* Honeypot enumeration channel we do not gate would be the only catch — today the documented channels (getpriority, cgroup dirs, cross-app `/proc` — the latter SELinux-blocked for untrusted_app per the doc's own exclusions) are all covered.

### H2 — H1 + U1 combined

Kernel filter (aliveness half) + HMA-OSS-UID 5.0 (PM half). Maximum coverage; two independently-maintained components; verify the fork does not conflict with BRENE (BRENE's documented incompatible list covers fgetpriority/TSOSS/OMK — not HMA).

### K1 — No kernel change needed (explicitly)

Documented conclusion, not a cop-out: the feature set shipped in the production Image (target-uid bitmap + raw-UID input + wildcard + caller-uid-conditioned cgroup gate) is the exact design the Honeypot author calls "complete" for this channel. The reported dilemma came from list *content*, not kernel capability.

### K2 — Design-only: Tosya-style per-caller `find_user` replacement-uid (kernel, do not build now)

Prior art: `Rouyashiki/Tosya` (ex-hma-uidfake) — a GKI LKM companion that syncs HMA rules and answers uid queries at **`find_user()`** with an arithmetic **replacement uid that hashes into the target's own bucket** ("a replacement that has turned out to live is released and the answer is still NULL"), plus `cap_task_fix_setuid` identity-change handling; mutually exclusive with fgetpriority (same call sites). It is **GKI-KMI-only** (android12-5.10 … android17-6.18) — **not loadable on our 4.19 NON-GKI kernel**. As an in-tree 4.19 feature it is feasible (find_user/user_struct hashing is ancient code; per-caller rule tables = caller-uid → hidden-uid bitmaps) and strictly more complete than the syscall-path filter (covers every `find_user` consumer). **Not recommended now:** materially higher risk surface (credential/user-struct lifetime games), redundant while H1 satisfies both detectors, and it would need fresh Honeypot/Duck A/B validation. Keep as the follow-up option if a future detector enumerates through another `find_user` consumer we don't cover.

### K3 — Design-only: caller-allowlist exemption for the filter

Add a second bitmap exempting specific *caller* UIDs from filtering. Feasible on 4.19 (same bitmap infra; conditions `cred->uid` in `kernel/sys.c`/`block/ioprio.c` exactly like the existing target check). **Low value:** the kernel cannot distinguish "benign observer" from "detector" — both are uid≥10000 apps; an exemption for Duck is an exemption for every detector. Skip unless a concrete non-detector app is proven broken by H1.

### Explicitly out of scope (4.19 / stack constraints)

- **seccomp user-notify brokers** (`UID-` engine / `qq2070006042-create/hma-oss-uid`, `longze777/UID-`): Duck's `SECCOMP_UID_FILTER` detects the listener (EBUSY) and suppressed notifications; Honeypot B6's lockstep detects the sleeps. Structurally dead on both.
- **eBPF/kprobe modules** (`zygisk_iohide`): `CONFIG_KPROBES=n` on this kernel.
- **LKM call-site patchers** (Tosya, fgetpriority): GKI-KMI-only builds; no 4.19 non-GKI artifacts; fgetpriority additionally carries wrong-KMI hang risk and is on BRENE's incompatible list.
- **syscall-table hooking**: banned by the stack baseline.
- **5.10+-only APIs**: none of the surviving designs need them; anything requiring newer per-uid stats/notify infra is out.

---

## 4. Explicit non-solutions (verified purposes)

| Tool | Actual purpose | Why it does not help this WARNING |
|---|---|---|
| **FuseFixer** (`jyotidwi/FuseFixer-`, LSPosed) | Injects into **MediaProvider** to fix ignorable-codepoint (zero-width char) bypass of `/sdcard/Android/{data,obb}` access | FUSE/storage-path only; no getpriority, no PackageManager association |
| **FuseHide** (`CrackerCat/FuseHide`, LSPosed) | Hides configured **`/storage/emulated/0` paths** per-app-UID inside MediaProvider's FUSE chain | Same domain — storage paths only |
| **UID Filter** (Zygisk, awesome-list) / `UID-` engine | getpriority filtering **via seccomp usernotif broker** in observer processes | Detected by Duck `SECCOMP_UID_FILTER` (listener EBUSY) and Honeypot B6 lockstep; Duck bypasses libc wrappers anyway |
| **zygisk_iohide** | Hides `/proc/self/io` counters via eBPF kprobes | Needs KPROBES (off here); unrelated to UID association |
| **fgetpriority** LKMs | getpriority filtering via loadable kernel module | No 4.19 non-GKI build; hang risk; BRENE lists it incompatible |
| **Tosya** | Kernel-level HMA rule enforcement (find_user replacement uid) | GKI-KMI-only LKM — cannot load on this 4.19 non-GKI kernel (design value captured in K2) |
| **Freezer/NoActive** | App lifecycle management | Frozen processes remain kernel-alive — the orphan signal persists |
| **getNameForUid masking alone** (PR #178 class) | PM name answers | Partial: kernel-alive signal remains; synthetic name is itself cross-checkable (documented by its own author) |
| Disabling SUSFS / hide-v8 / Prism / TrickyStore | — | Banned "fix"; regresses far more than it repairs |

---

## 5. Operational decision table

| Goal | Priority UID Filter | HMA / other | Expected Duck | Expected Honeypot |
|---|---|---|---|---|
| **Daily bank + Honeypot green** (safest, zero effort) | OFF (BRENE blanket toggles OFF) | HMA hides managers/tools from bank apps only; Duck may stay in scope | WARNING on getpriority axis — **unnamed, non-proof by Duck's own spec**; all other axes unchanged | **CLEAN** (current, user-validated) |
| **Duck cosmetic clean** (one-time setup) | **Minimal raw-UID list** (managers/tools only), re-applied each boot; blanket toggles OFF | HMA unchanged; managers force-stopped/frozen | All Clear on the getpriority axis *(after Experiment 0 confirms attribution)* | CLEAN expected — validate with several scans incl. one with managers running |
| **Best compromise / maximum coverage** | Minimal raw-UID list (H1) | H1 + HMA-OSS-UID 5.0 (U1) for the PM half | Clean on both axes (kernel-alive and PM-association both consistent) | CLEAN (two independent layers; monitor fork maintenance) |

**Honesty line:** "accept WARNING as non-root-proof" is a *fully legitimate* posture here — Duck's documentation states the finding can never name a package or become a red alert, and banks do not ship this heuristic. "Chase zero on both" is nonetheless realistic **because the warning's likely cause is the userspace hiding layer, not the kernel filter** — H1 achieves it without touching any feature the current CLEAN state depends on. What is *not* achievable: a blanket filter that stays Honeypot-CLEAN — that is the one configuration both detectors agree on flagging.

---

## 6. Future prompt (only if a follow-up build is ever wanted)

> FOLLOW-UP BUILD (time-boxed, do not run in this session): add a BRENE-compatible "minimal filter list" boot path — a small KernelSU module (or BRENE PR) that reads a user-supplied raw-UID/package list and calls `ksu_susfs set_priority_uid_filter` at boot before BRENE's blanket logic, with an explicit override that suppresses the blanket toggles. Kernel-side no change is required; only if on-device A/B shows Honeypot B13 still catching a filtered-and-alive manager through a channel the gapfill cgroup gate does not cover, port the Tosya `find_user()` replacement-uid mechanism in-tree behind a new CONFIG (caller-uid→hidden-uid rule tables, bucket-preserving replacement arithmetic per Rouyashiki/Tosya CHANGELOG), gated to the same callers (uid≥10000), fuzz=0, input-gated CI, with mandatory Honeypot B6/B13/B14 and Duck UID_TASK_VISIBILITY + SECCOMP_UID_FILTER A/B evidence in build-info.

## 7. Residual risks

- **Attribution risk:** if Experiment 0 shows the orphan UIDs are Samsung ephemeral/retained-setting artifacts (the Honeypot author measured "22 leftovers" unrelated to hiding on Android 17), no mitigation applies and the WARNING is permanent-by-design — accept it.
- **Minimal filter catch window:** a filtered UID alive during a Honeypot scan is invisible to today's B13 channel (cgroup dirs gated), but a future Honeypot revision could enumerate through another consumer; re-validate after detector updates.
- **BRENE toggle side effects:** confirm "Hide third party apps" only drives `set_priority_uid_filter` in `boot-completed.sh` (per ymuu#2) and has no additional hiding function on the installed version [verify on device before relying on it].
- **Fork maintenance:** HMA-OSS base fork archived 2026-12-21; pin the exact clh110621 release and re-check after HMA-OSS `future` moves.
- **Detector evolution:** Duck could add a `getPackageInfo` cross-check (defeats PM masks — the kernel filter is immune) or a cgroup enumeration (defeats nothing — already gated). The kernel-side design is the only one whose failure mode is "detectable and fixable in one place".
- **Stack invariants:** nothing above touches hide-v8, SUSFS core, Prism, TrickyStore/keystore hooks, G85 connectivity, IKCONFIG scrub, or the C3/C6 fixes; the single-keystore-hook rule and BRENE's incompatible-module list (fgetpriority, TSOSS, OMK) still apply.

## 8. Sources (fetched 2026-12)

- `github.com/eltavine/Duck-Detector-Refactoring` — `feature/dangerousapps/EVIDENCE.md` (UID_TASK_VISIBILITY + SECCOMP_UID_FILTER definitions, verdict semantics, reference-run numbers, visibility limits) and repo README (Dangerous Apps coverage, warning semantics).
- `github.com/mingzun09/Honeypot-Detector` — `docs/ARCHITECTURE_AND_PROBES.md` chunks 1–3 (B6 lockstep numbers, live_anchor_prio, B13 cgroup/prioVisibleOther/5ms-recheck, B14 verified-nonexistent controls, domain C/D exclusions incl. cross-app /proc EACCES).
- `github.com/frknkrc44/HMA-OSS/pull/178` — Honeypot author's full channel analysis, synthetic-name mitigation + its tell, "complete fix needs the kernel" conclusion, closed/unmerged status.
- `github.com/frknkrc44/HMA-OSS/pull/176` — HMA hooks `shouldFilterApplication`/ComputerEngine; `checkUidPermission` gap; Duck's Android 15/16 UID-permission probe (N/A on Android 14).
- `github.com/ymuuu/susfs4ksu-for-lkm/issues/2` — BRENE boot-script blanket list (`cmd package list packages -3` → `set_priority_uid_filter`), Duck probe description, "filter must act inside the syscall path", rig leak attribution (MiXplorer/HMA manager/Integrity Checker).
- `github.com/rrr333nnn333/BRENE/releases` — v0.0.73 ("Hide third party apps", susfs binary `set_priority_uid_filter`), v0.0.75/0.0.76 ("Hide all apps with uid >= 10000", incompatible modules incl. fgetpriority).
- `github.com/clh110621/HMA-OSS-UID` (UID 5.0, base future cffe9e36) and `github.com/Moderate-Qi/HMA-OSS-UID` (archived 2026-12-21, no releases).
- `github.com/qq2070006042-create/hma-oss-uid` (UID 0.2.8 seccomp broker integration) and upstream `github.com/longze777/UID-`.
- `github.com/Rouyashiki/Tosya` + `CHANGELOG.md` (find_user replacement-uid arithmetic, cap_task_fix_setuid, GKI-KMI-only support matrix, fgetpriority mutual exclusion) and `github.com/bluekachina2/Tosya` mirror.
- `github.com/kaixenberg/CgroupUidHide` v3 (sus_path_loop cgroup-dir hiding — superseded on this stack by the in-kernel gapfill gate).
- `github.com/awesome-android-root/awesome-android-root` root-management.md — module inventory (HMA-OSS, HMA-OSS UID, Tosya, UID Filter, fgetpriority, zygisk_iohide).
- `github.com/jyotidwi/FuseFixer-` and `github.com/CrackerCat/FuseHide` (+ Xposed-Modules-Repo entry) — MediaProvider/FUSE purpose confirmation.

*Convention: probe semantics quoted from the detectors' own docs = documented-upstream; mechanism interpretations marked [inferred]; on-device unverifiable items marked [uncertain] or [verify].*
