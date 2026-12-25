# Userspace Module Combos for Maximum Practical Stealth — SM-A055F / KernelSU-Next UAPI 7 Stack

**Scope:** research and documentation only. No build, no defconfig edit, no kernel commit, no flash, no on-device proof claimed. Everything below is *suggested configuration for a future task*, sourced from public repos/releases/docs as of **2026-12-12**.
**Language:** English (deliberate, per request).
**Fixed kernel baseline (not redesigned):** SM-A055F (a05m), MT6768, Linux 4.19.191 NON-GKI, Samsung OSS `oss-A055FXXS5CXF4` + CXF4 + G85; **KernelSU-Next legacy pin `aff55cb1` + UAPI 7** (`CONFIG_KSU=y`, `CONFIG_KSU_MANUAL_HOOK=y`, `# CONFIG_KPROBES is not set`); **SUSFS v2.4.0 NON-GKI full set in-kernel**; **SELinux-hide v8 timing-parity** (Duck CLEAR on prior tests); **NoMount-Suite Prism only** (`CONFIG_NOMOUNT=y` hookless, engine pin `74d6c20`), userspace half = matching **`00_NoMount-Module`** (never maxsteeel, never a second metamodule).
**Evidence tags:** `[repo]` = from the named repository's own text · `[guide]` = third-party guide/article (unofficial) · `[inferred]` = reasoning from documented facts · `[verify]` = must be checked before relying on it.

---

## 1. Executive recommendation

### 1.1 Default stealth combo (daily driver)

| # | Component | Version to target | Why |
|---|---|---|---|
| 0 | Kernel baseline (above) | as-is | Covers SELinux-policy oracle, prctl/supercall oracle, throne/fsnotify oracle, setresuid SIGKILL side-channel, path/mount/kstat/map, open redirect, AVC spoof, symbol hide — all *kernel* classes [repo: prior gap report] |
| 1 | **`00_NoMount-Module`** (Prism userspace) | latest from `Bouteillepleine/NoMount-Suite` release (engine `74d6c20` matches your kernel) | Mountless serving → `/proc/mounts`/mountinfo oracles have nothing to find; detector-glob hide lists built in |
| 2 | **BRENE** (single SUSFS controller) | `rrr333nnn333/BRENE` **v0.0.79** (2026-12-21) | Drives the in-kernel SUSFS v2.4.0 from one WebUI: `hide_sus_mnts_for_non_su_procs`, `/data/local/tmp` hide, custom-kernel traces, map traces, prop/uname/AVC spoofs, `sus_path_uid_filter`. AGPL-3.0, SUSFS 2.4.0+ supported `[repo]` |
| 3 | **Exactly one Zygisk implementation** | **ReZygisk v1.0.0** (PerformanC, AGPL-3.0) *or* **NeoZygisk v2.4** (JingMatrix, GPL) — see §2.3 for choice | Required substrate for HMA-OSS and PIF-class modules on KSUN (no built-in Zygisk). Open-source, auditable, KSUN-compatible `[repo]` |
| 4 | **HMA-OSS** | `frknkrc44/HMA-OSS` **oss-179** (2026-12-11), Zygisk flavor | App-list oracle layer: hides manager/root/detector-adjacent packages from PackageManager + settings presets. This is the userspace answer to Duck "Root Managers" and bank package scans `[repo]` |
| 5 | Hygiene | — | No binaries in `/data/local/tmp`, delete detector reports from `/sdcard/Download`, keep the **normal (non-spoofed) KSUN manager package** (Zygisk impls detect the root provider by package name `[guide]`) and hide it via HMA-OSS instead |

**Not in the daily combo (deliberately):** PIF/TrickyStore-class modules (separate failure domain — §4.5), LSPosed/Vector (only if you actually run Xposed modules), Zygisk hiders like NoHello/Treat Wheel (their mount-rule machinery is largely redundant on a mountless Prism stack — add only if a Zygisk-trace card lights up), fgetpriority/CgroupUidHide (lab additions for the Honeypot pressure — §1.2).

### 1.2 Max detector lab combo (everything the public detectors look at)

Daily combo **plus**, each independently toggleable:

| Add | Version | Target oracle |
|---|---|---|
| **CgroupUidHide** (`kaixenberg/CgroupUidHide`) | v3.4 (2026-12-02) | Honeypot **B13** cgroup `apps/uid_N` vs getpriority two-pass; Protectt.ai-class SDKs. Uses your **existing** in-kernel `sus_path_loop` — explicitly supports *built-in* SUSFS `[repo]` |
| **fgetpriority** (LKM) *or* Zygisk **UID Filter / HMA-OSS UID** | see §6.2 | getpriority/setpriority/ioprio side-channel used by HMA-bypass detectors and B13's second pass `[repo]` |
| **PIF-class (pick one)** | `osm0sis/PlayIntegrityFork` **v19** (2026-11-03) *or* `KOWX712/PlayIntegrityFix` **v4.9-inject-s** (2026-10-15) | Fingerprint/props half of Play Integrity (BASIC on A13+; see §4.5 for the honest ceiling) |
| **TrickyStore-class (pick exactly one)** | `JingMatrix/TEESimulator` **v4.0** (GPL, WebUI revocation/expiry checks) *or* `5ec1cff/TrickyStore` 1.4.1 (closed) *or* `beakthoven/TrickyStoreOSS` v3.1.0 | Attestation half — **only** with a fresh, unrevoked `keybox.xml`. This track is *not* root-hide |
| **Vector (LSPosed) + IsolPolicy v1.1** | current Vector release | Xposed-class card — **never scoped to detectors or banks** (scoping a bank into LSPosed is itself detectable `[guide]`) |
| **bindhosts** | current | hosts-file/adblock without mount residue (KSUN umount hides hosts modifications `[repo: kernelsu-next]`) |
| **BRENE+ fork** (`kaixenberg/BRENE` v0.0.77-kx5) *optional alternative* | 2026-12-03 | Merges Cgroup UID Hide + ServiceHider + PropSerial + NoAdbRoot into BRENE (installs over upstream `id=brene`). Use *instead of* rows 2+CgroupUidHide if you want one module; upstream BRENE + standalone CgroupUidHide is the lower-blast-radius choice `[inferred]` |

**Lab-only rule:** change one module per reboot, re-run Duck + Honeypot after each, keep the report files off the phone.

---

## 2. Combo table

### 2.1 Modules

| Module | Role | Required? | Conflicts with | Key settings | Detector classes it helps | Risk |
|---|---|---|---|---|---|---|
| `00_NoMount-Module` (Prism) | Metamodule; serves module files mountlessly | **Yes** (stack invariant) | Any other metamodule: Magic Mount, Hybrid Mount/`meta-hybrid_mount`, `mountify`, `meta-overlayfs`/MyOverlayFs, **maxsteeel NoMount** — installers refuse or inode-hijack each other `[repo]` | WebUI: Hiding list (manual), detector globs, Follow = OFF (see §4.2), whiteouts, `nomount check` = clean + 0 unmeasured | Mount oracles (Duck Mount, mountinfo scans), module-path residue | Low; bootloop guard parks after 3 failed boots (incident.log) |
| **BRENE** v0.0.79 | SUSFS control plane (single) | **Yes** (or sidex15 — pick one) | **sidex15 susfs4ksu-module** (both own `/data/adb/ksu/bin/ksu_susfs` and write rule files), Integrity-Box (SUSFS dev discourages it; it has added broad custom-ROM `sus_path` sets `[guide]`), other replace-style controllers | `hide_sus_mnts_for_non_su_procs` ON; `/data/local/tmp` hide ON (with BRENE's exceptions); custom-kernel traces ON; font/Zygisk map traces ON; `sus_path_uid_filter` scoped; uname/AVC spoof consistent with kernel; **"Hide third party apps" OFF** (BRENE itself disabled it `[repo]`) | Path/temp-root/map/AVC oracles; Duck "Dangerous apps"/Native-Root path hits | Low–med; over-hiding breaks your own file managers (classic "storage looks empty") |
| sidex15 `susfs4ksu-module` v1.5.2+_R28 | Alternative SUSFS control plane | Optional (mutually exclusive with BRENE) | BRENE (above) | Universal `ksu_susfs` binary (prctl v1.5.x / `sys_reboot` v2.0.0+ ABI `[repo]`); auto try_umount; custom open-redirect/kstat editors; **skip its deprecated VerifiedBootHash flow** (project marks it for removal `[repo]`) | Same as BRENE, more manual | Low; more knobs, older release cadence (2026-07-26) |
| **ReSuSFS** (`ahmed-alnassif/ReSuSFS`) | "Strong hiding out of box" SUSFS controller | **No for this stack** | Its own registry page says "fully supported on KernelSU and BakaSU only" and accuses KSUN of blacklisting it — a **maintainer claim**, disputed; KSUN is actively maintained (v3.4.2 line, pershoot active) `[repo][guide]` | — | — | Avoid: excludes KSUN officially |
| **Zygisk impl — ReZygisk v1.0.0** | Zygote injection (OSS, C rewrite of ZN, custom CSOLoader linker) | One of four | Any second Zygisk impl (bootloop / partial loading); **Shamiko** (unsupported on ReZygisk) | Status line = "Zygote injected"; no Enforce-DenyList-style toggle to fight KSUN | Zygisk/Memory card; substrate for HMA-OSS & PIF | Med (ptrace into zygote is itself an oracle surface — §6.3) |
| Zygisk impl — NeoZygisk v2.4 | OSS alternative, ptrace + system linker, own DenyList = KSUN umount profiles | Alternative | Second impl; **KSUN "Kernel umount"** — NeoZygisk declares `managedFeatures=kernel_umount` and unmounts itself; enabling both makes them fight `[guide]` | Fill its denylist by enabling KSUN per-app "Umount modules" | Same | Med |
| Zygisk impl — Zygisk Next v1.5.3 | Closed-source veteran; since v1.3.0 includes most Shamiko functions + "Umount only" DenyList mode | Alternative (weakest provenance) | Shamiko is *not loaded* when ZN ≥1.3.0 runs `[guide]` | DenyList policy = **Umount only** (not Enforced — Enforced breaks Zygisk modules that must inject into denylisted apps, e.g. TrickyStore targets `[guide]`) | Same | Med; source-unavailable since v0.9.1.1 |
| Zygisk impl — BreZygisk (`rrr333nnn333`) | ReZygisk fork in C by the BRENE author; BRENE v0.0.79 ships a dedicated "BreZygisk Unmount toggle" | Alternative (tightest BRENE pairing) | Second impl | Toggle unmount file via BRENE WebUI | Same | Med; younger than ReZygisk `[repo][inferred]` |
| Zygisk impl — NyaZygisk (HSSkyBoy) | Only OSS impl loading **both** Magisk-Zygisk and ZN-API modules in one install | Alternative | Second impl | — | Same; one install for HMA-OSS (Zygisk API) + any ZN-only module | Med; ZN scope limited to Zygote/hyos_spawner targets `[repo]` |
| **HMA-OSS** oss-179 | App-list / settings / installer-source hiding (Zygisk since oss-164) | **Yes** (daily) | Original HMA/HMAL/Privacy Space (→ "sick mode", hooks off); needs *exactly one* working Zygisk (installer aborts on 0 or ≥2) `[repo]` | Per target: Enable hide + presets *Detector apps, Root managers/rooted apps, Shizuku/Dhizuku, Suspicious apps, LSPosed/Xposed*; settings presets *Accessibility + Developer options*; **Activity launch protection ON**; do **not** hide the target from GMS/Play Store (risky-package protection) | Duck "Root Managers", bank package scans, HMA-side package oracles | Low–med; hiding too much (e.g. PI checker apps) breaks attestation tests `[guide]` |
| **NoHello** v0.0.7 (MhmRdd, MIT) | Zygisk hider w/ Mount Rule System | Optional | Shamiko; its recipe wants **KSUN "Umount modules by default" OFF** + per-app ON + no Enforce DenyList `[repo]` (Mode B, §4.2) | Mount rules in `/data/adb/nohello/umount`; whitelist mode file | Residual mount/Zygisk traces when Prism+SUSFS aren't enough | Med; MRS-whitelist can cause per-spawn overhead (their own warning) |
| **Treat Wheel** v0.0.11 (PerformanC) | Zygisk hider built for ReZygisk ≥508; ReVanced Umount | Optional | Shamiko; requires ReZygisk 508+ `[repo]` | WebUI toggles | Same; also unmounts ReVanced overlay mounts | Med; one guide still calls it Telegram-distributed/closed — the repo + AGPL-3.0 + ANI bundle with SHA-256 say otherwise; treat **prebuilt zips from Telegram channels as unverifiable** `[guide][repo]` |
| Zygisk Assistant v2.1.4 | Legacy per-app unmount + prop cleanup | **Legacy — skip** | Last tag 2025-02, repo pushed 2026-05, untested on modern Android `[guide]` | — | — | Superseded by KSUN App Profile + Prism |
| **Shamiko** | Magisk/ZN-only hider | **N/A on this stack** | ReZygisk/Neo (unsupported); with ZN ≥1.3.0 it simply doesn't load | — | — | Don't install |
| **fgetpriority** (LKM: `aerath-stuff` orig, `backslashxx`, `pavan3999` fork) | Per-caller getpriority/setpriority/ioprio filter (rule table `(callerAppId, targetAppId)`) | Lab (Honeypot/HMA pressure) | Needs a **build for your exact 4.19 tree**; KMI zips are for GKI `[repo]` | `fgpctl` rules / WebUI; HMA-OSS sync (`fgp-hma`); `cq_uid_seccomp` contract file | HMA getpriority bypass, B13 second pass, Honeypot priority-UID class | **Med–high:** syscall-table hooking LKM on a non-GKI 4.19 — verify `CONFIG_MODULES`, sig policy, vermagic before attempting `[verify]` |
| **CgroupUidHide** v3.4 | Hides `/sys/fs/cgroup/apps/uid_N` via `sus_path_loop`, HMA-aware watcher | Lab (B13) | None known; works with built-in SUSFS (explicit) | `targets.txt` (default Paytm/BHIM — add your detectors/banks); WebUI "Check now" | Honeypot B13, Protectt.ai SDK folder-vs-package oracles | Low; entries persist until reboot after unhide |
| **UID Filter / HMA-OSS UID** (Zygisk) | Zygisk-based getpriority/UID-query filtering (arm64, A13+) | Lab alternative to fgetpriority LKM | — | — | Same oracles **without** an LKM | Lower risk than LKM `[repo: awesome-android-root]` |
| `zygisk_iohide` | Hides `/proc/self/io` counters via eBPF kprobes | **N/A** | needs kprobes — `# CONFIG_KPROBES is not set` | — | — | Not applicable |
| **PIFork v19 / KOWX712 inject-s** | Fingerprint/prop spoof for PI verdicts | Lab only (attestation track) | **Never two PIF forks at once** `[guide]` | See §4.5 | Play Integrity BASIC/Wallet/RCS | High churn (fingerprints expire); not root-hide |
| **TEESimulator v4.0 / TrickyStore 1.4.1 / TrickyStoreOSS / TEESimulator-RS** | Key-attestation spoof w/ `keybox.xml` | Lab only, **exactly one** of the four | Each other ("Run only one" — two modules patching the same service) `[guide]` | `target.txt` (gms, vending, wallet, test apps), `security_patch.txt`, unrevoked keybox | DEVICE/STRONG verdicts — **impossible otherwise on A13+** | Keybox revocation (days), expired-cert UNEVALUATED failures (documented TEESimulator #293) |
| **IsolPolicy v1.1** (MhmRdd, Vector module) | Hides app_zygote root traces | Lab with Vector | — | Scoped in Vector, **not** to banks/detectors | app_zygote-class traces | Low `[guide]` |
| **zygisk-detach** v1.24.0 | Binder hook: detach packages from Play Store updates | Utility, not stealth | BRENE WebUI lists it "untested" | `detach.txt` / CLI | none (version pinning) | Med (holds stale APKs) |
| **Integrity-Box** | All-in-one PI/keybox/props module | **Avoid** | SUSFS developer warns against it (v6 added broad custom-ROM paths to `sus_paths`, breaking configs) `[guide]` | — | — | Rule-set collisions |
| **Falcon Integrity Fix** | Bundled TS-oss + PIF + keybox | **Avoid** | bundled keybox validity date already past; third-party key of unknown origin `[guide]` | — | — | Revocation magnet |
| **Re-Malwack / BetterKnownInstalled (BKI)** | older hide helpers | **Avoid** | BRENE dropped Re-Malwack as "outdated and detectable"; flags BKI as a *detectable module* in its WebUI `[repo]` | — | — | They *create* signal |

### 2.2 Zygisk implementation decision (pick exactly one)

| Priority | Pick | Reason |
|---|---|---|
| 1 (default) | **ReZygisk v1.0.0** | OSS (AGPL), custom linker bypasses system-linker/solist probes, KSUN-native, Treat Wheel/NoHello pairing documented, community "better on SUSFS kernels" consensus `[guide]` |
| 2 | **NeoZygisk v2.4** | OSS, Vector-recommended, own trace-cleaning; remember: KSUN Kernel umount must stay OFF while it runs |
| 3 | **BreZygisk** | Same author as BRENE; BRENE's unmount toggle targets it — tightest single-vendor pairing `[repo]` |
| 4 | **Zygisk Next v1.5.3** | Most compatible, least auditable; only if a module demands ZN-API *and* you accept closed source |
| alt | **NyaZygisk** | Only if you need ZN-API *and* Magisk-Zygisk modules from one OSS install |

**Pre-flight [verify]:** Zygisk impl installers gate on kernel/ksud versionCode (NyaZygisk documents kernel ≥10940 / ksud ≥11425; StealthZygisk demands ≥20000 and is KernelSU-only). Confirm your legacy-branch driver/ksud codes pass the chosen installer's check before flashing.

### 2.3 Detector oracle → mitigation layer map (scope B)

| Oracle class (public detector) | Layer that fixes it | Specific mechanism / usual setting |
|---|---|---|
| SELinux policy snapshot (`check_context`, dirtyselinux, `attr/current`, status seqno, AVC) — Duck SELinux card | **Kernel (have)** | hide-v8 timing parity + KSUN `selinux_hide`/`avc_spoof`; keep manager toggles "Hide SELinux modifications" ON + AVC spoof ON, persisted in `/data/adb/ksu/.feature_config` `[repo: ee-fung]` |
| KSU prctl magic / supercall-45 / `[ksu_driver]` / devpts `ksu_file` — Duck Native Root | **Kernel (have)** | KSUN ≥3.0 mitigations are in your `aff55cb1` pin (PR 7398ef7-era); manual hooks, KPROBES off |
| setresuid side-channel (SIGKILL vs EPERM) | **Kernel (have)** | your `0002` patch: WEBVIEW_ZYGOTE_UID guard + workqueue defer, no SIGKILL `[repo: scripts/kernelsu]` |
| Throne hunt (inotify on package dir) / fsnotify SRCU timing | **Kernel (have)** | `ksu_filp_open_nonotify(...O_NOATIME)` in `throne_tracker.c`; pkg_observer task_work defer present at pin; Duck's SRCU test is opt-in WARNING-only anyway |
| Mount table / mountinfo drift — Duck Mount, Honeypot | **Kernel+module (have)** | Prism = zero module mounts; NoMount `absorb` unmounts third-party binds; residual: AppFuse lazy mounts are a *false positive* class (documented Duck investigation) `[repo: DawnyFY#6]` |
| Package list (root managers, Xposed, spoofers) — Duck Root Managers, banks | **Module settings** | HMA-OSS presets applied **to the detecting app**; keep manager package normal + hidden; pershoot's own answer to Duck issue #1640 was "use HMA-OSS" `[repo]` |
| `/data/local/tmp` residue & owner/mode — Duck temp-root, Native Root paths | **Module settings + hygiene** | BRENE/sidex15 "hide `/data/local/tmp`" + never stage payloads there; delete Duck reports after pulling `[repo: ee-fung]` |
| cgroup `apps/uid_N` vs getpriority two-pass — Honeypot **B13**, Protectt.ai | **Module (partial) → kernel (full)** | Module: **CgroupUidHide** (`sus_path_loop` hides folders of HMA-hidden UIDs) + optional fgetpriority/UID-Filter for the getpriority pass. Residual mismatch (kernel priority-filter vs *visible* UID folders) stays a **kernel gap item** — §7 `[inferred]` |
| getpriority/setpriority/ioprio cross-app probes (HMA bypass) | **Module code/settings** | fgetpriority LKM rule table or Zygisk UID Filter/HMA-OSS UID |
| Filesystem stat/xattr/dirent (EROFS lseek linearity, synthetic inode, `llistxattr==0 && lgetxattr(selinux)>0`, VMA first-4KB) — Honeypot KSM-T1/T3, C1+, C6+ | **Mostly kernel (gap)** | Prism inode placement + xattr guard cover part; `vfs_listxattr` parity and `_pathhide` (VmSize/statm/map_files/pagemap/mincore) are §7 kernel items — **do not ask modules to fix these** |
| maps/smaps/VmSize/statm residue (Zygisk/font module maps) — Duck Zygisk/Memory | **Kernel + module** | SUSFS `sus_map` (have) + BRENE "hide map traces caused by Zygisk/Font modules"; ReZygisk maps/solog hiding; payload placement rules in §6.1 |
| Zygisk injection (ptrace event-msg leak — DetectZygisk; solist) | **Module choice (partial)** | OSS impls (ReZygisk CSOLoader = never touch system linker; NyaZygisk sealed memfd). Documented mitigation exists (clear leftover event messages via `PTRACE_SYSCALL`) but **no upstream impl is documented to ship it** — fork idea `[repo][inferred]` |
| Properties (fingerprint, warranty, vbmeta, `persist.sys.usb.config`) — Duck System Properties | **Module settings** | BRENE prop spoofs; property-watchdog pattern (`resetprop -n` in `service.sh`) `[repo: ee-fung]`; PIF for fingerprint class (attestation track) |
| App list via **UID queries** (getpriority on hidden UID) | **Module** | fgetpriority / UID Filter / HMA-OSS UID |
| LSPosed presence (Duck LSPosed card) | **Module settings** | Vector only if needed; never scoped to detectors/banks; HMA hides its manager; IsolPolicy for app_zygote traces |
| Play Integrity verdicts (BASIC/DEVICE/STRONG), SPL, key-char, attestation sentinel — Honeypot attestation cards, Duck TEE | **Separate track — impossible from root-hide** | §4.5. A13+ DEVICE needs hardware locked-BL proof; STRONG needs an **unrevoked** keybox. Nothing in the root-hide stack moves these `[guide]` |
| kallsyms/modules/uname/kernel tokens | **Kernel (have)** | symbol hide, `SPOOF_UNAME`; residual `LOCALVERSION="-Hoshi星"` consistency is §7 |
| seccomp/`kill(pid,0)` class (cq_uid_seccomp contract) | **Kernel gap / optional LKM** | §7; fgetpriority's `cq_uid_seccomp/lkm-rules` contract is the userspace side `[repo]` |

---

## 3. Install order & reboot rules

**Order (one module per full reboot):**

1. **Pre-clean (once):** remove any second metamodule (Magic Mount / Hybrid Mount / mountify / meta-overlayfs / maxsteeel NoMount), Shamiko, a second Zygisk impl, Integrity-Box, Re-Malwack, BKI. Reboot. Verify `00_NoMount-Module` WebUI → Status **Active**, `nomount check` → `verdict: clean, 0 failed, 0 unmeasured`.
2. **SUSFS controller:** flash **BRENE** (or sidex15 — never both). Reboot. Verify WebUI shows detected SUSFS 2.4.0 and its rules applied (post-fs-data → post-mount → service → boot-completed stages all run).
3. **Zygisk impl (exactly one):** flash ReZygisk (or chosen impl). Reboot. Module status must read *Zygote injected*, no error. **Do not** enable KSUN "Kernel umount" if the impl declares it (NeoZygisk) — see §4.1.
4. **HMA-OSS:** flash Zygisk build (`HMA-OSS-ZYGISK-oss-179-release.zip`). Reboot. Description must read **"System service loaded"** (not Sick mode — sick = original HMA/HMAL present, remove it).
5. **Optional hider** (only if needed): NoHello *or* Treat Wheel (with ReZygisk ≥508). Reboot. If you add NoHello, switch to Mode B (§4.2).
6. **Lab additions, one at a time:** CgroupUidHide (starts immediately, no reboot strictly required, but reboot to settle `[repo]`) → fgetpriority/UID-Filter → Vector → IsolPolicy → bindhosts.
7. **Attestation track LAST (separate):** PIF → reboot → TrickyStore-class (only one) → reboot → place `keybox.xml` + audit `target.txt` → clear **Google Play services + Play Store (+ Wallet)** data → reboot → run PIF module **Action** → reboot → test.

**Reboot rules:**

- Full reboot after every module flash/update (BRENE stages and HMA hooks only arm at boot; soft reboot leaves Zygisk modules inactive until a soft reboot *after* install `[guide: ee-fung]`).
- KSUN safe mode: **Volume Down ×3** early in boot (disables all modules). NoMount's own guard parks after 3 failed boots — copy `/data/adb/nomount/incident.log` before re-arming.
- Post-attestation changes: property watchdogs take ~30 s after boot to settle `[repo: ee-fung]`.
- After pulling any Duck/Honeypot report from `/sdcard/Download`, **delete it from the phone** `[repo: ee-fung]`.

---

## 4. Settings cookbook

### 4.1 KSUN manager settings matrix (section D)

| Setting | Value | Why |
|---|---|---|
| **Umount modules by default** (global) | **ON** (Mode A) | Whitelist semantics: every app without an explicit profile gets a clean mount namespace; on your 4.19 (path_umount backport present) it also sweeps any *residual* real binds NoMount absorbed late. Default is ON upstream `[repo: kernelsu.org App Profile]` |
| **Kernel umount** (Settings toggle) | **OFF** | Prism leaves nothing to umount; OFF also avoids the documented fight with NeoZygisk's `managedFeatures=kernel_umount` `[guide]`, and avoids sidex15-style auto-try-umount double machinery |
| **Hide SELinux modifications** | **ON** | Cheap, no downside; required for Duck dirtyselinux/SELinux card (v8 already clears it — this toggle persists it) `[repo: ee-fung .feature_config]` |
| **AVC spoofing** | **ON** | Pairs with kernel AVC rewrite |
| **SELinux Permissive** | **OFF** | No hiding benefit, real security cost |
| **SU Log** | **OFF** | Log residue |
| **SU compatibility** (su binary) | **ON only if something calls `su`** (e.g. PCS-class apps, some shells) | Hiding prefers OFF (globally reachable `su` is an obvious probe) but breaking su-consumers costs functionality — documented trade-off `[guide: XDA PCS guide]` |
| **Restrict shell root by ADB** (if present on your build) | ON for lab | Reduces shell→su oracle surface `[guide: t.me/yuriiroot; label verify on UAPI7 manager]` `[verify]` |
| Manager build | **Normal package name**, not "-spoofed" | Zygisk impls identify the root provider **by package name**; a randomized manager breaks them. Hide the normal package with HMA-OSS instead `[guide]` |

**App Profile per class:**

| App class | Superuser | Umount modules | HMA-OSS target? | LSPosed scope | Notes |
|---|---|---|---|---|---|
| Detectors (Duck, Honeypot, Native Check, banks) | **OFF** | ON (default) | **YES** — apply full preset | **NEVER** | Rule from the community guides: *"apps that need hiding do NOT get root"* `[guide]` |
| Play Store / GMS (`com.google.android.gms`, `com.android.vending`) | OFF | ON | **NO** (risky-package protection; hiding from GMS breaks dependent apps) | NEVER | They *are* TrickyStore `target.txt` entries instead |
| KSUN manager | **ON** | never umounted (kernel skips manager UID) | hidden **from others** | never | Keep normal package name |
| Root tools (Termux, brene WebUI host, file managers) | ON (as needed) | OFF (explicit profile) | usually hidden from detectors | per need | Whitelist mode = default ON + explicit OFF here |
| Shell / ADB | restricted (per ADB toggle) | ON | — | — | |

### 4.2 NoMount WebUI (Prism userspace)

- **Hiding list = the per-app control that matters under Prism.** Add detectors/banks explicitly (packages or globs). One entry covers all users/work profiles.
- **Detector globs:** WebUI → Hiding → **"Add detector globs"** (5 built-in globs) or `nomount uid preset detectors` (**43 named detectors**, includes Duck-class names) `[repo: NoMount-Suite README]`.
- **Follow (`nomount uid ksu on`): OFF in Mode A.** KSUN umount profiles drive NoMount's hide list *only* if you enable Follow — and Follow is **refused while "Umount modules by default" is ON** (it would hide from nearly every app) `[repo]`. Mode A keeps default ON + manual Hiding list. **Mode B** (only with NoHello-style hiders): turn global default OFF, enable per-app umount for hide targets, turn Follow ON → App Profile becomes the single source of truth.
- **`nomount check`:** want `verdict: clean`, **0 failed, 0 unmeasured** — "UNMEASURED is not PASS" `[repo]`.
- **Whiteouts:** `nomount whiteout add <path>` for durable path hiding (e.g. stray residue files) — scoped per app, not global.
- **Skip, don't delete:** `nomount module skip <id>` + Reload keeps a module's scripts running while stopping file serving (useful for a module you distrust but need).
- **Export privacy:** `nomount config export` writes a file that **names every hidden app** — keep it off shared storage `[repo]`.
- **Bootloop guard:** 3 failed boots → parked (nothing injected); incident log at `/data/adb/nomount/incident.log`.
- **Script-only modules (BRENE, pure Zygisk loaders): "nothing to inject" is EXPECTED, not broken.** Prism only serves `system/`-style content; BRENE writes `/data/adb` rules and runs boot scripts directly — its absence from `nomount vfs list` means nothing. Zygisk `.so` files are served to the root daemon (root is exempt from hide rules), so HMA-OSS loads normally. Only *mount-dependent* modules would care, and that is exactly what the metamodule exists to replace.

### 4.3 SUSFS via BRENE (single controller)

| BRENE toggle | Kernel command it drives | Note for this stack |
|---|---|---|
| Hide Suspicious Mounts For Non Su Processes | `ksu_susfs hide_sus_mnts_for_non_su_procs 1` | **Kernel default is 0** until a module sets it — this toggle is the fix `[repo: prior gap report]` |
| Hide `/data/local/tmp` (w/ exceptions) | `add_sus_path` set | Covers Duck/Native-Root temp-root paths; keep BRENE's #72 exceptions so tools still work |
| Hide rooted-app / custom-recovery / custom-kernel traces | `add_sus_path` / `add_sus_kstat` | "Custom kernel traces" targets your `LOCALVERSION`/banner residue class |
| Hide map traces (Font/Zygisk modules) | `add_sus_map` | Pairs with Duck Zygisk/Memory card |
| Spoof Uname (and build string) | `spoof_uname` / spoof build (`uname -v` separate since SUSFS R16) | **Single-writer rule:** let BRENE be the only writer; values must look like a stock Samsung release. Note kernel `LOCALVERSION="-Hoshi星"` leaks into `uname` unless spoofed — kernel-side consistency is §7 |
| Spoof `su` tcontext in avc log | AVC log spoofing | Same mechanism your kernel already rewrites — idempotent, keep consistent with hide-v8 |
| `sus_path_uid_filter` | per-UID scoping of path rules | Use to scope aggressive hides (e.g. `/sdcard/Android/*`) to detector UIDs only — avoids "my storage looks empty" |
| Hide OEM unlocking toggle / Hide ADB socket | prop + path rules | Lab-appropriate |
| Hide Gapps / Hide all apps uid≥10000 / Hide Vector Injection | aggressive | **Default OFF**; enable per-test, expect collateral (BRENE itself disabled "Hide third party apps" by default) `[repo]` |
| BreZygisk Unmount toggle | unmount file for BreZygisk | Only if you chose BreZygisk |
| Verified Boot Hash prop (post-fs-data) | prop spoof | attestation-track adjacent; sidex15 deprecated their equivalent — treat as cosmetic `[guide]` |
| **BRENE WebUI "Incompatible/Untested" list** | — | It flags *Zygisk Next/Neo/Nya/Onyx/Yuki* and LSPosed-family as incompatible/untested **relative to BRENE** (reason not documented in README) `[repo]`. Community Dec-2026 stacks run KSUN+SUSFS+ReZygisk+HMA-OSS together fine `[guide]` — treat the flag as a caution, not a hard block, and re-test Duck after any pairing `[verify]` |

**Do not** run BRENE and sidex15 together (binary + rule-set ownership fight; BRENE even ships backup/restore of `ksu_susfs` "if another module removes it" — evidence the fight is real `[repo]`).

### 4.4 HMA-OSS + Zygisk

- One Zygisk impl → flash HMA-OSS → reboot → "System service loaded".
- Per detecting app: **Enable hide** → Template config → presets: *Detector apps, Root managers/rooted apps, Shizuku/Dhizuku apps, Suspicious apps, LSPosed/Xposed modules* + settings presets *Accessibility, Developer options*. Activity launch protection **ON**.
- Apply the template **to each target** (the classic failure is configuring lists but never applying them `[guide]`).
- Keep **detector apps themselves installed and visible**; do not add PI-checker apps to hidden lists (they cannot attest if hidden) `[guide]`.
- ee-fung's Duck-proven config keeps **Duck itself in HMA scope** so hidden packages stay hidden from Duck's PackageManager cards while native probes are handled by the kernel layers `[repo]`.
- Zygisk hider settings (if used): NoHello requires global umount **OFF** + per-app ON + no Enforce DenyList; ZN ≥1.3.0 DenyList policy = **Umount only** (Enforced mode breaks TrickyStore-target injection) `[repo][guide]`.

### 4.5 Play Integrity / keybox track — strictly separate from root-hide

**Failure domain:** hardware attestation + Google server verdicts. Root-hide quality does not move these; conversely a working keybox does not hide root.

- **Realistic ceiling (Dec 2026):** BASIC is reliable; DEVICE on Android 13+ needs hardware-backed locked-bootloader proof — i.e. a **valid, unrevoked** `keybox.xml` in a single TrickyStore-class module; STRONG additionally needs a patch level <12 months. Leaked keyboxes are revoked typically within days; RKP-provisioned devices ignore leaked keys entirely; expired cert chains produce UNEVALUATED (documented TEESimulator #293). Your prior "stuck on Basic with Telegram keybox" is the expected outcome of a revoked/unverifiable keybox — **no module setting fixes that** `[guide]`.
- **Recommended shape (lab):** PIFork v19 *or* KOWX712 inject-s (**one**) + TEESimulator v4.0 *or* TrickyStore 1.4.1 *or* TrickyStoreOSS (**one**) + your own keybox with provenance you can verify + `target.txt` = `com.google.android.gms`, `com.google.android.vending`, wallet, and the specific testing app. Audit `target.txt` after every TrickyAddon run — a documented case had TrickyAddon re-adding entries and dropping BASIC→0/3 `[guide]`.
- **Do not** install Falcon Integrity Fix or any module bundling a pre-expired/third-party keybox; do not run two TrickyStore-class modules; TEESimulator's WebUI now shows revocation/expiration per keybox — use it `[repo]`.
- Custom kernel caveat (documented by the NoMount kernel builders): a custom kernel may break **STRONG/Wallet** hardware attestation on some devices, and "nothing here restores it" `[repo]`. Test on your own device; this is unverifiable in advance.

---

## 5. Anti-patterns (do not install together)

1. **Two metamodules** — Prism + (Magic Mount | Hybrid Mount | mountify | meta-overlayfs | maxsteeel NoMount). Installers refuse; Hybrid Mount and NoMount both hijack inode ops and *will* coexist badly if forced (different key types) `[repo]`.
2. **Two SUSFS controllers** — BRENE + sidex15, or any replace-style controller + Integrity-Box (SUSFS dev's own warning; Integrity-Box v6 added blanket custom-ROM paths to `sus_paths`) `[guide]`.
3. **Two Zygisk implementations** (ZN + ReZygisk + Neo + …) — bootloops or modules loading in some apps only; disable old → reboot → install new `[guide]`.
4. **Shamiko with ReZygisk/Neo** — unsupported; with ZN ≥1.3.0 it doesn't load anyway. Shamiko has no role on this stack.
5. **NoHello + "Umount modules by default" ON** — their documented recipe needs it OFF; mixing recipes silently disables the hider's unmount path `[repo]`.
6. **KSUN "Kernel umount" ON + NeoZygisk** — both claim the job (`managedFeatures=kernel_umount`) `[guide]`.
7. **Two PIF forks** (PIFork + KOWX712) or **two TrickyStore-class modules** (TS + TEESimulator + TS-OSS + RS) — one each, ever `[guide]`.
8. **LSPosed scope containing a bank/detector** — the scope itself is the tell; apps detect being hooked `[guide]`.
9. **HMA + original HMA/HMAL/Privacy Space** — HMA-OSS drops to sick mode (hooks off) `[repo]`.
10. **Hiding the wrong things in HMA** — PI checkers, GMS, or the detector app itself (breaks attestation/telemetry you wanted to pass).
11. **Re-Malwack / BKI / Integrity-Box / Falcon** — flagged detectable, outdated, or revocation magnets by the projects above.
12. **`ksud susfs load` (SUSFS guard LKM) on this kernel** — your SUSFS is built-in; loading the GKI LKM caused spontaneous reboots on at least one documented device, and LKM KMIs don't match non-GKI 4.19 `[repo: ee-fung][verify on a05m]`.
13. **Staging anything in `/data/local/tmp`** (frida, patched images, detector reports) — it is a named Duck/Native-Root path class with owner/mode checks.
14. **Spoofed-random manager package + Zygisk** — breaks provider detection; hide the real package instead.
15. **Enabling BRENE's aggressive group** (Hide Gapps / hide-all-uid≥10000 / hide third-party apps) as a default — BRENE disabled the broadest of these itself `[repo]`.

---

## 6. Open-source tweak list (optional, prioritized, honest effort)

### 6.1 Adopt documented patterns (low effort — configuration only)

1. **ee-fung/stealth provenance (Duck-proven on a KSUN+HMA+ZN stack):** keep `selinux_hide`+`avc_spoof` persisted in `/data/adb/ksu/.feature_config`; property watchdog via `resetprop -n` in `service.sh` (and restore `persist.sys.usb.config=adb` in `post-fs-data.sh` before gadget init); delete pulled reports; never load the SUSFS guard LKM. All config-level `[repo]`.
2. **CgroupUidHide watcher model:** event-driven (inotify on `packages.list`, HMA `config.json`, `targets.txt`) with up-front UID rules *before* the folder exists, plus re-register on folder recreation — this is what makes B13-class checks consistent; just configure `targets.txt` with your detectors/banks `[repo]`.
3. **NoMount detector presets + whiteouts** — pure configuration; export/import for rebuilds (keep the export private) `[repo]`.
4. **HMA-OSS presets + activity-launch protection + skip-detection-paths** — use the presets; add `skip_detection_paths`-style care so detector *data dirs* aren't hidden (BRENE's sibling feature does this; HMA has risky-package protection) `[repo]`.

### 6.2 Realistic code-level ideas (medium effort — only where source is public)

1. **fgetpriority rule hygiene (not code):** use the `pavan3999` fork's HMA-OSS sync (`fgp-hma`) so getpriority rules follow your HMA config automatically, and its `/dev/fgetpriority` + `/proc/fgetpriority/status` diagnostics; the `cq_uid_seccomp/lkm-rules` contract lets a future seccomp-side filter share the same table `[repo]`. **Effort:** build for your exact 4.19 tree (KMI zips won't fit) — first confirm `CONFIG_MODULES=y` and no module-sig force `[verify]`. If LKM loading is blocked, the Zygisk UID-Filter/HMA-OSS UID path needs no kernel work at all.
2. **ee-fung/stealth payload discipline (if you ever write a stat-filter module):** payload `.so` under app-private `files/` with a content-hash name (never `/data/adb` or `/data/local/tmp` — avoids Duck's Zygisk/Memory map cards and cache-trim deletion); GOT-patch only `/data/app` native libs (`newfstatat`/`statx` → ENOENT for non-owners); monitor via `dl_iterate_phdr` scan instead of hooking `dlopen` (namespace breakage); never hook platform libs (documented zygote startup breakage). **Effort:** NDK + careful testing; scope limits are documented in their README `[repo]`.
3. **Zygisk impl hardening gaps:** DetectZygisk's README documents a concrete mitigation (clear leftover ptrace fork event messages via `PTRACE_SYSCALL`) and notes stock Magisk zygisk escapes it; **no OSS impl (ReZygisk/Neo/Nya) is documented to ship this** — a small fork patch. Similarly, NyaZygisk's sealed read-only memfd loading (no on-disk module path) and ReZygisk's "never touch the system linker" choices are the documented stealth directions to prefer. **Effort:** real C work + regression risk; speculative as a *new* patch `[repo][inferred]`.
4. **TrickyStore `target.txt` auditing script:** TrickyAddon-style tools have been documented re-populating targets and breaking verdicts; a 10-line shell that diffs `target.txt` against an allowlist on boot (in a module `service.sh`) is a realistic, low-risk hardening `[guide][inferred]`.

### 6.3 What is *not* worth doing in userspace

- Re-implementing any §7 kernel item as a module (listxattr parity, `_pathhide` VmSize/statm, IKCONFIG scrub, pin bump) — wrong layer, the kernel report already ranks them.
- Zygisk-based `/proc/self/io` hiding (`zygisk_iohide`) — needs kprobes, unavailable.
- Closed-source "best Telegram modules" (Shamiko on this stack, keybox channel drops, prebuilt fgetpriority zips from channels): **unverifiable binaries** — build from the GitHub sources or don't run them.

---

## 7. Gap left to kernel (do not ask userspace to fix)

These come straight from `root-hiding-gap-analysis.md` (this repo, uncommitted companion report) — userspace work must not be blamed for them:

| # | Kernel item (bucket from that report) | Why modules can't fix it |
|---|---|---|
| 1 | **`IKCONFIG=y` + `IKCONFIG_PROC=y` and no CI scrub** → `/proc/config.gz` leaks `CONFIG_KSU*` / `CONFIG_NOMOUNT` (bucket 3) | Apps read it directly; no module can rewrite a kernel file |
| 2 | **Prism pin `74d6c20` is 43 commits behind NoMount main** — missing overlay/public/cached-open leak fixes `15c70ef9`, `4bb7d920`, `76b596d6`, `01d76734` (bucket 3) | Engine behavior; fixed by a kernel rebuild with a bumped pin |
| 3 | **Priority-UID filter ↔ cgroup B13 residual** — CgroupUidHide covers HMA-hidden UIDs; the *visible-UID* mismatch case needs the cgroup-aware filter / pershoot `2e6b993` cherry-pick (bucket 2→3) | Filter lives in kernel `find_user`/priority paths |
| 4 | **`vfs_listxattr` parity** with the existing `vfs_getxattr` guard — Honeypot KSM-T3 `llistxattr==0 && lgetxattr(security.selinux)>0` (bucket 3) | Single kernel call site |
| 5 | **`CONFIG_KSU_SUSFS_ENABLE_LOG=y` dmesg residue** vs terenzy `=n` precedent (bucket 3, config flip) | Config, not a module |
| 6 | **`LOCALVERSION="-Hoshi星"` vs spoofed uname consistency** (bucket 2/3, [verify]) | Kernel version string source |
| 7 | **`add_key("nomount")` → -ENODEV oracle gating** (bucket 3, [verify]) | Keyring lookup path in kernel |
| 8 | **`_pathhide` port** (VmSize/statm/map_files/pagemap/mincore) (bucket 3, medium) | Kernel VFS/procfs hooks; do **not** port `_hook` (collides hide-v8/Duck CLEAR) |
| 9 | **TracerPid cloak** — the LKM engine ships "TracerPid 0 for hidden apps", the hookless build your kernel uses lacks builder cloaks (engine-scope note) (bucket 3) | Kernel procfs read path |
| 10 | **`hide_sus_mnts_for_non_su_procs` default 0** | *Exception:* this one **is** userspace-fixable — BRENE/sidex15 toggle (§4.3). Listed here only so it isn't mis-filed as a kernel rebuild need |
| 11 | **`kill(pid,0)`/seccomp-UID filter class** (bucket 3, risky) | Kernel; optional future LKM only with care |
| Naturally covered, no action: `openat2 RESOLVE_CACHED` probe impossible on 4.19 (syscall ≥5.6); KPROBES=n → no tracepoint/kprobe residue; `KALLSYMS_ALL=n`. | | |

---

## 8. Bibliography

**Metamodule / mount engine**
- `github.com/Bouteillepleine/NoMount-Suite` — README: `00_` vs `01_` zips, detector globs (5) + `nomount uid preset detectors` (43), Follow/`nomount uid ksu on` refusal rule, bootloop guard, `nomount check`, absorb/skip/whiteout/config-export, KSUN 3.3.1 35-s script budget, engine/protocol versioning, hookless vs cloak scope. Releases: v1.3.221/222 (mirror `SHuiTU68`), pin `74d6c20`.
- `github.com/fynks/awesome-kernelsu` — metamodule table (NoMount vs Hybrid Mount refusal, mountify, meta-magic_mount, Meta-Overlayfsx).
- `github.com/Hybrid-Mount/meta-hybrid_mount`, `github.com/nikakvo/meta-magic_mount` — conflict semantics; Magic Mount conflict card warnings.
- `github.com/maxsteeel/nomount` — legacy engine (excluded by single-engine policy).

**SUSFS control planes**
- `github.com/rrr333nnn333/BRENE` — README + releases v0.0.78/v0.0.79 (SUSFS 2.4.0+/2.5.0?, BreZygisk unmount toggle, Hide ADB socket, third-party-apps disabled, Incompatible/Untested & detectable-module WebUI lists, dropped Re-Malwack, `sus_path_uid_filter`). AGPL-3.0.
- `github.com/kaixenberg/BRENE` — BRENE+ v0.0.77-kx2/kx4/kx5: Cgroup UID Hide (SELinux-gated grey-out), ServiceHider, PropSerial, NoAdbRoot, LKM rule dedup, installs over `id=brene`.
- `github.com/kaixenberg/CgroupUidHide` — v1…v3.4: `sus_path_loop` hiding of `/sys/fs/cgroup/apps/uid_N`, HMA-aware event-driven watcher, built-in-SUSFS path, Protectt.ai/Paytm/BHIM rationale, WebUI/log paths.
- `github.com/sidex15/susfs4ksu-module` — v1.5.2+_R28 (2026-07-26): universal `ksu_susfs` (prctl/sys_reboot ABI), auto try_umount ↔ ksud umount ordering, custom open-redirect/kstat, deprecated VerifiedBootHash flow, wiki requirements (SUSFS ≥1.5.2, Shamiko optional, HMA acceptable, bindhosts recommended).
- `github.com/ahmed-alnassif/ReSuSFS` via `modules.kernelsu.org` — "KernelSU and BakaSU only" claim, KSUN-blacklist accusation (disputed), GKI LKM KMIs only.
- `gitlab.com/simonpunk/susfs4ksu` — upstream (v2.4.0 bump 2026-11-08 on GKI branches; tags lag).
- `github.com/DawnyFY/lkm-susfs-manager` issue #6 — coexistence forensics: `replace_rules=1` wiping other modules' `sus_path`, `hide_lsposed_mounts` side effects, AppFuse false-positive diagnosis (春秋 Native Check mounts), `skip_detection_paths`.

**Zygisk implementations & hiders**
- `github.com/PerformanC/ReZygisk` (v1.0.0, AGPL-3.0) · `github.com/JingMatrix/NeoZygisk` (v2.4) · `github.com/Dr-TSNG/ZygiskNext` (v1.5.3, closed since v0.9.1.1, v1.3.0+ Shamiko-functions/umount-only) · `github.com/HSSkyBoy/NyaZygisk` (dual-API, version gates) · `github.com/rrr333nnn333/BreZygisk` · `github.com/Rightcod/StealthZygisk` (≥20000 gates) · `github.com/PerformanC/Treat-Wheel-Zygisk` v0.0.11 · `github.com/MhmRdd/NoHello` v0.0.7 (MRS, recipe) · `github.com/snake-4/Zygisk-Assistant` v2.1.4 (legacy) · `github.com/MhmRdd/Isolation-Policy` (IsolPolicy) · `github.com/j-hc/zygisk-detach` v1.24.0 · `github.com/apkunpacker/DetectZygisk` (ptrace event-msg oracle + PTRACE_SYSCALL mitigation note).
- Comparisons: `nkbe.top` Zygisk implementation comparison (2026-11-22); `privacyportal.co.uk` ReZygisk guide & "Magisk Hide Is Gone" (2026-12-06); `thecustomrom.com` ReZygisk-vs-NeoZygisk (2026-11-14); `droidrooter.com` Magisk modules 2026 table.

**App-list hiding**
- `github.com/frknkrc44/HMA-OSS` — oss-179 (2026-12-11), Zygisk since oss-164, presets, activity-launch protection, risky-package protection, sick mode, wiki scope limits (no props, no FUSE stat, no Play Integrity).
- `thecustomrom.com/guides/hma-oss-hide-my-applist` (2026-11-14); `github.com/ee-fung/stealth` — full Duck-0-danger fix set (KSUN 33767 inode_setxattr PR #3996, `.feature_config`, HMA scope retention, stealth payload design, property watchdog, no-guard-LKM warning, report hygiene).

**Prop / attestation (separate track)**
- `github.com/osm0sis/PlayIntegrityFork` v19 (2026-11-03; custom.pif.prop, autopif4, TS-class recommendations, bluejay/felix/tangorpro canary notes) · `github.com/KOWX712/PlayIntegrityFix` (inject_s, v4.9-inject-s) · `github.com/5ec1cff/TrickyStore` 1.4.1 (closed since 1.1.0) · `github.com/beakthoven/TrickyStoreOSS` v3.1.0 · `github.com/JingMatrix/TEESimulator` v4.0 (+ issue #293 expired-chain UNEVALUATED, WebUI revocation/expiry checks) · `github.com/Enginex0/TEESimulator-RS` · `github.com/KOWX712/Tricky-Addon-Update-Target-List`.
- Status surveys: `droidrooter.com/blog/play-integrity-fix-rooted-android` (2026-12-04) · `magiskguide.com/modules/play-integrity-fix` (2026-11-19) · `privacyportal.co.uk` Play Integrity modules (2026-12-13) · `thecustomrom.com` hide-root-banking · original chiteroman README (preserved in forks): A13+ DEVICE needs keybox+TS-class.

**SUSFS controllers, getpriority side-channel, misc**
- `github.com/aerath-stuff/fgetpriority` (original), `github.com/backslashxx/fgetpriority` (syscall-slot-42 LKM design, GPL-2.0), `github.com/pavan3999/fgetpriority` (RCU rule table, `/dev/fgetpriority`, HMA sync, `cq_uid_seccomp` contract, WebUI) · `github.com/awesome-android-root/awesome-android-root` root-management.md (UID Filter, HMA-OSS UID, zygisk_iohide N/A here, module star-list) · `t.me/yuriiroot` (fgetpriority/HMA-OSS ordering guide — Telegram, treat binaries as unverifiable) · `github.com/Miustone/ANI-RootHiding-AIO` V26.12-RC7 (bundle manifest as an ecosystem cross-check: Treat Wheel, NoHello, IsolPolicy, HMA-OSS…) · `github.com/binds-hosts`-class bindhosts via sidex15 wiki.

**Detectors**
- `github.com/eltavine/Duck-Detector-Refactoring` — EVIDENCE.md (Native Root probe classes), PR #359 (fsnotify SRCU timing, opt-in, KSU fix `ab23091e` 2026-10-08), PR #398 (prctl timing, mitigated KSU≥2.0 / KSUN≥3.0) · `github.com/KernelSU-Next/KernelSU-Next` issues #1640 (manager identified by cert → "use HMA-OSS"), #1654 (dirtyselinux + "Hide SELinux modifications" toggle) · `github.com/mingzun09/Honeypot-Detector` (B13/KSM/C1+/C6+/D2+ oracles) · `ymuu.me` DirtySepolicy write-up (2026-06-12) · `github.com/chunqiunativecheck`-class (春秋 Native Check) via DawnyFY #6 AppFuse analysis · `awesome-android-root` Android-Native-Root-Detector / Duck fork listings.

**KSUN settings / App Profile**
- `kernelsu.org/guide/app-profile.html` (umount default semantics, <5.10 path_umount backport note) · `kernelsu-next.github.io` (Magic Mount/OverlayFS toggle, hosts hiding via app profile) · `deepwiki.com/tiann/KernelSU` Settings (kernel_umount three-mode feature, `settings_umount_modules_default`) · XDA "Pixel 11 Pro XL / KSUN" guide (2026-09-02: ON/OFF matrix — umount ON, kernel umount OFF with NeoZygisk, SU log OFF, Hide SELinux modification ON, AVC spoof ON, SU compatibility trade-off) · `tsingshui.art` KernelSU source walk-through (`ksu_uid_should_umount`, manager skip, default profile `"$"`/`"#"`) · `github.com/KernelSU-Next/KernelSU-Next` issue #885 (umount-not-working troubleshooting → App Profile → Custom → Umount).

**Prior companion report**
- `root-hiding-gap-analysis.md` (same repo, this session) — kernel-side bucketed gap analysis referenced by §7.
