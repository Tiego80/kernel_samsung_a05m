# Maple Detect "SUSFS runtime nodes found" (`susfs_nodes: 1`) — research report

**Scope:** research-only. No Image build, no pin change, no detector-CLEAR claim without a user
flash + rescan. Stack audited at source level: committed SUSFS v2.4.0 NON-GKI (`fs/susfs.c`,
2410 L) + KSUN legacy UAPI7 + NoMount Prism hookless, exactly as shipped in production
(`build-info.txt` context).

---

## 1. Executive verdict (the short answer)

1. **Maple Detect = `com.maple.detect`** (store v1.9.9, closed-source APK; official companion
   repo `FengQiuFQ/Maple_Detector_Problem_Solution`). Same author ecosystem as MapleSU
   ("Maple" / FengQiuFQ). It is an environment-integrity detector, not a root checker per se.
2. **"SUSFS runtime nodes" = the `/proc/susfs_*` control-node farm** — the canonical SUSFS
   runtime control interface (LKM stacks expose 9–12 nodes; ecosystem docs list them
   explicitly: `susfs_path`, `susfs_kstat`, `susfs_map`, `susfs_opath`, `susfs_open_redirect`,
   `susfs_priority_uid`, `susfs_avc_spoof`, `susfs_enable_log`, `susfs_hide_modules`,
   `susfs_hide_mounts`, `susfs_spoof_uname`, `susfs_spoof_cmdline`).
3. **Our stack exposes exactly ONE such node**: `/proc/susfs_avc_spoof`, mode **0600**,
   created unconditionally by `susfs_init()` under `CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING=y`
   (defconfig :5767). That matches `susfs_nodes: 1` **exactly** — the count is our node.
4. The probe is **presence-only on the dirent**: an app cannot read the node (EACCES at
   0600), but `/proc` root **readdir lists it by name** to every UID, and the name contains
   "susfs". No content, ioctl, or process-identity evidence is needed to count it.
5. The user's hypothesis is **confirmed at source level**: BRENE off changes nothing because
   the node exists in the kernel Image regardless of any userspace config.
6. **Fixable without touching core SUSFS**: the node is a *secondary* control path that our
   production control plane does not use (the manager toggles AVC spoofing via the
   `CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING` supercall; BRENE is off). Gating the node's creation
   behind a new Kconfig (default off) removes the sole `susfs_nodes` emitter while keeping
   SUS_PATH / MOUNT / KSTAT / MAP / spoof features 100% intact.
7. Honest residual: this clears the *node-count* evidence line. Whether Maple's card fully
   clears must be proven by a user flash + rescan (the card's "process identity changes" hint
   also names the separate kernel setresuid behavior probe, which is a different check with
   different evidence).

---

## 2. Maple Detect identity (G1.1)

| Attribute | Value | Source / confidence |
|---|---|---|
| Package | `com.maple.detect` | app-store listings (87G, 纽扣, 雷电, 安粉丝) — **high** |
| Distribution | Chinese store circulation + Telegram play-groups; store MD5 `B5F51A5537DBE28F8EDC431684EE46A7`, v1.9.9 (2026-10-23..29 builds) | app stores — **high** |
| Author | "Maple" — **FengQiuFQ ecosystem**: the official problem-solution repo `FengQiuFQ/Maple_Detector_Problem_Solution` (answer_zh.md, doc for detector **v2.6.0**, updated 2026-11-18, signed "整理：Maple") lives under the **same GitHub account as MapleSU** (`FengQiuFQ/MapleSU` audited last session) | GitHub — **high** |
| Openness | Detector APK **closed-source**; detection *documentation* + remediation guidance **public** (the solution repo); detectors' internals also cross-referenced by third parties (inforcqb/susfs4ksu-lkm PR #96: "Two public detectors key off the d_ino==0 placeholder record") | — **high** |
| Mode surface | 日常 / 游戏 basic modes + **Ultra** deep mode (299–379 checks in v2.6.0), per-category risk levels | solution doc — **high** |
| Relation to MapleSU | Same author org; the doc's "minimal perfect hiding" guide and module recommendations (TEESimulator-**MapleSU**, Zygisk-Next, HMA-OSS, Hybrid-Mount, NoMount) show Maple Detect is positioned as the *self-check* tool of the same community that MapleSU Ultra markets "0 visible SELinux policy changes, 0 mounts" to | — **high** |

Note the doc version lag: the v2.6.0 solution doc has **no dedicated "SUSFS 运行时节点"
entry**; the check the user saw is newer than the doc (or grouped under the kernel-feature /
third-party-kernel family, where the doc's remediation repeatedly names SusFS). Confidence
that "SUSFS runtime nodes" = `/proc/susfs_*` node enumeration: **high** (consistent count
with our tree + ecosystem-wide use of node-name matching as the SUSFS-present oracle —
e.g. the susfs-lkm-loader project's `susfs_present()` checks `/proc/susfs*` + nodes "按名匹配").

## 3. Probe taxonomy: what "SUSFS runtime node" means (G1.2–G1.4)

**Candidate node inventory across the SUSFS ecosystem:**

| Surface | Exists on which stack | App-visible? |
|---|---|---|
| `/proc/susfs_path`, `_kstat`, `_map`, `_opath`, `_open_redirect`, `_priority_uid`, `_avc_spoof`, `_enable_log`, `_hide_modules`, `_hide_mounts`, `_spoof_uname`, `_spoof_cmdline` | **LKM forks** (inforcqb susfs4ksu-lkm / susfs_guard_lkm, `expose_proc=1`) — the classic "runtime nodes" | Dirent **yes** (readdir); content: upstream-default **0777** → readable content leak (`susfs_hide_modules → "names: …"`, `avc_spoof → "1 (su_sid=…)"`); hardened forks chmod 600 (DawnyFY v1.3.2); LKM stacks *add* self-hide rules for their own nodes (OctopusAssem XDA: "susfs nodes + /sys/module/susfs_guard_lkm are self-hidden from apps") |
| `/sys/module/susfs_guard_lkm` | LKM stacks only | Dirent yes until self-hidden |
| `/proc/susfs_avc_spoof` (single node, **0600**) | **Classic built-in SUSFS 2.4.x with AVC_LOG_SPOOFING=y — our stack** | Dirent **yes**; open → EACCES for apps; content for root only: `enabled=%u enter=%u hits=%d` (innocuous counters, *not* the LKM su_sid leak) |
| `/proc/susfs*` anything else | **not in classic built-in 2.4.0** — upstream susfs4ksu controls everything via supercalls (`CMD_SUSFS_*` through the KSU ioctl/prctl path + `ksu_susfs` root CLI), no proc node farm | — |
| `/data/adb/ksu/bin/ksu_susfs` + `/data/adb/ksu/.susfs.json` | userspace CLI/config (root-driven) | not traversable by apps (`/data/adb` 0700, not app-visible) |
| kallsyms `susfs_*` / `ksu_*` symbols | any built-in stack **without** symbol hiding | **ours hides them** (`kernel/kallsyms.c:663-690` drops `ksu_*`, `__ksu_*`, `susfs_*`, `ksud*`, `escape_to_*`, `setup_selinux`, … for app readers) |
| `/proc/config.gz` `CONFIG_KSU_SUSFS*` | stacks without scrub | **ours scrubs** every `CONFIG_KSU*`/`CONFIG_NOMOUNT*` line at gzip time (Gap-1 closed) |
| dmesg `susfs:[uid][pid][func]` lines | stacks with ENABLE_LOG=y | **ours compiled out** (`CONFIG_KSU_SUSFS_ENABLE_LOG=n`; SUSFS_LOGI → no-op, `fs/susfs.c:101`); dmesg restricted to apps anyway |
| supercall surfaces (`CMD_SUSFS_*` via KSU ioctl/prctl) | all built-in stacks | not name-enumerable; probing needs root/handshake — not a "node" |

**Probe classification (G1.3):** the evidence line (`susfs_nodes: 1`, "Important: SUSFS
runtime nodes found") is **presence-only, dirent-level**. Supporting facts: (a) the count is
exactly 1 = our exactly-1 node, although the node is unreadable (EACCES) and unwritable for
the app; (b) ecosystem loaders/detectors identify SUSFS "by name" across `/proc` and
`/sys/module` (inforcqb PR #96 and the lkm-loader fix both document name-based node probes as
the standard oracle); (c) the official doc's sibling checks are described as read-path
existence/consistency checks, not content checks, for kernel nodes. Behavior-correlated
variants (read-returns-data, ioctl success) would yield **0** on our stack because DAC blocks
the open at 0600 — a content-based probe could not produce "1".

**Public writeups linking Maple ↔ SUSFS nodes (G1.4):** no public post names the exact
`susfs_nodes` counter (detector is closed-source; confidence **medium** on the exact
enumeration implementation, **high** on the node-family interpretation). Indirect public
evidence chain: solution doc kernel items reference SusFS by name; LKM ecosystem documents
nodes as THE SUSFS runtime interface and documents detector-driven hardening of those nodes
(chmod 600, self-hide) — i.e., the community already treats "detector finds /proc/susfs_*" as
the failure mode being defended.

## 4. Mapping to *this* a05m stack (G2)

Source-level inventory of every userspace-visible SUSFS surface with BRENE off:

| # | Surface | State in our Image | Yields `susfs_nodes ≥ 1`? |
|---|---|---|---|
| 1 | **`/proc/susfs_avc_spoof`** — `susfs_init()` → `susfs_register_avc_log_spoof_proc()`, `proc_create("susfs_avc_spoof", 0600, NULL, …)` (`fs/susfs.c:2027-2032`, called at `:2404` under `CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING=y`, defconfig :5767) | **EXISTS** — the only `/proc/susfs_*` node in the tree (verified: repo-wide `"susfs` grep → only this + kallsyms filter) | **YES — dirent listed in /proc readdir for all UIDs; open → EACCES. This is the `1`.** |
| 2 | `/sys/module/susfs*` | absent (built-in core, not LKM) | no |
| 3 | kallsyms symbols (`susfs_*`, `ksu_*`, …) | hidden for app readers (`kernel/kallsyms.c`, `CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y`) | no |
| 4 | `/proc/config.gz` tokens | scrubbed (`CONFIG_KSU*`, `CONFIG_NOMOUNT*` stripped at gzip time) | no |
| 5 | dmesg susfs lines | compiled out (`ENABLE_LOG=n`) | no |
| 6 | `/proc/version` / uname / cmdline | spoofed to stock parity; `/proc/version` S_PRIVATE app-readable (procver patch) — content shows stock banner | no |
| 7 | sus_path / sus_mount / kstat / map / open_redirect / priority_uid | active but **invisible-by-design** (they *remove* views; no positive artifacts) | no |
| 8 | KSU supercall (ioctl `[ksu_driver]`-class / prctl legacy) | root-gated, not name-enumerable | no |
| 9 | NoMount Prism engine nodes | none (hookless, no proc/sysfs/key surfaces per pin audit) | no |
| 10 | `/data/adb/**` (ksu_susfs CLI, BRENE, manager data) | 0700 root, invisible to apps | no |

**Classification for G2.3:**

- **Inevitable built-in side effects (with current config):** only #1 — the avc_spoof proc
  node. It is created *unconditionally* when the Kconfig is on; nothing in userspace can
  un-exist it. Everything else SUSFS does is subtractive (hiding) or root-gated.
- **Misconfiguration / leftover module surfaces:** none identified in-kernel. BRENE-off
  leaves no kernel trace (BRENE only *drives* rules; rules add no nodes). Any *module*
  leftovers would be `/data/adb`- or storage-side — different Maple items, not `susfs_nodes`.
- **Optional surfaces:** the node itself is optional — see G3. (ENABLE_LOG is already off.)

## 5. Is it fixable in source? (G3) — **YES**

The node is a **secondary, control-plane-unused convenience path**:

- Our manager toggles AVC spoofing through the **supercall** (`CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING`
  → `susfs_set_avc_log_spoofing()`, `fs/susfs.c:2002`) — the proc node's write path
  (`susfs_avc_log_spoof_proc_write`) is a parallel manual interface for root shells.
- BRENE (the only userspace that might poke nodes) is disabled.
- Therefore **removing/gating the node costs zero functionality** in our flow; the AVC-spoof
  feature itself (static key, manager toggle, hit counter) stays fully intact.

**Ranked options:**

| Class | Action | Effect on Maple `susfs_nodes` | Cost / risk |
|---|---|---|---|
| **A (recommended)** | Gate `susfs_register_avc_log_spoof_proc()` behind a new `CONFIG_KSU_SUSFS_EXPOSE_AVC_PROC` (default **n**) in kernel/Kconfig; defconfig untouched; node not created | `susfs_nodes` → **0** (node no longer exists; nothing else in the tree emits a susfs-named dirent) | None functional (supercall path retained). CI: no gate references the node's existence (build.yml gates the *symbol* `susfs_set_avc_log_spoofing`, which stays). Root-shell manual toggle lost — unused in production |
| A′ | Same gating upstream-style: create the node only when `ENABLE_LOG`-class debugging is compiled in | same | couples two unrelated features; A is cleaner |
| B | Rename node (e.g. `avc_state`) | dodges *name*-based scanners; fragile (content/behavior scanners, path-prefix lists still match `avc`; detector updates) | maintenance + security-through-obscurity; not recommended |
| C | Compile out the whole AVC-spoof feature | also 0 nodes | **feature regression** for the manager toggle + CI symbol gate changes; unnecessary |
| D | Userspace-only | — | **N/A**: kernel dirent cannot be hidden from userspace (our kernfs hides cover cgroup/ext4-loop only) |
| E | Accept residual | card stays "Critical (SUSFS present)" | only if probe later proves broader than node-count |

**Explicit answers:**

- *Can source changes clear `susfs_nodes: 1` without disabling core SUS_PATH/MOUNT?*
  **Yes** — Class A: one Kconfig + one guard around `susfs_register_avc_log_spoof_proc()`
  (`fs/susfs.c`). The likely (and, per full-tree sweep, sole) emitter is
  `susfs_register_avc_log_spoof_proc()` / `proc_create("susfs_avc_spoof", 0600, …)` under
  `CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING`.
- *Is Maple Detect effectively a "SUSFS installed" detector?* For this evidence line: **it is
  a "SUSFS runtime control interface present" detector** — presence of the node farm, not
  misconfiguration. On stacks like ours with a single unused node, that is effectively
  "SUSFS installed". The only *other* full-clear (removing built-in SUSFS entirely) is not
  warranted given Class A removes the evidence at zero functional cost.
- *Residual honesty:* `susfs_nodes: 1` should go to 0 with Class A, but the full card
  ("Check process identity changes and SUSFS kernel nodes") bundles the **kernel setresuid
  behavior probe** — a separate, behavior-based check (official doc: "卸载修改内核行为的
  SusFS / Root 内核模块"). Our production tree ships a setresuid call site (0002 uapi7 patch,
  gates stripped by design), so that sibling probe may evaluate independently of nodes.
  No CLEAR claim without user flash + rescan.

## 6. MapleSU relation (G4)

Documented facts, no speculation beyond them: Maple Detect and MapleSU share the
**FengQiuFQ/GitHub author ecosystem** (same account hosts both repos; the detector's solution
doc recommends MapleSU-branded TEE simulator and the Ultra threat model). MapleSU Ultra's
marketing ("0 visible SELinux policy changes, 0 mounts, signatures removed at kernel level")
defines a stealth ideal that **SUSFS-class stacks structurally do not match**: SUSFS is a
kernel-integrated feature whose control interface *is* a detectable artifact unless
self-hidden. The detector's "第三方环境 — Critical" classification of a bare `/proc/susfs_*`
dirent (even unreadable, even unused) is consistent with that threat model: it flags
**presence**, not exposure. This is a documented bias of the tool family toward
no-trace designs, not evidence that our configuration is unsafe — on our stack the node is
0600, content-free (counters only), and unwired to any production control path.

## 7. Future minimal patch sketch (files only — NOT implemented)

Class A, when a build session is opened:

1. `kernel/Kconfig` (production KSUN tree; the KSU_SUSFS block lives there via the
   official-ksu susfs patch line) — add:
   `config KSU_SUSFS_EXPOSE_AVC_PROC` → `bool "Expose /proc/susfs_avc_spoof control node"`
   `depends on KSU_SUSFS_AVC_LOG_SPOOFING`, `default n`, help text: manager uses the
   supercall; node is a debug-only shell interface and a name-level detector artifact.
2. `fs/susfs.c` — wrap the call site:
   `#ifdef CONFIG_KSU_SUSFS_EXPOSE_AVC_PROC` around `susfs_register_avc_log_spoof_proc();`
   in `susfs_init()` (function def stays; compiler drops the static when unexposed — mark
   `__maybe_unused` if needed).
3. `arch/arm64/configs/rsuntk-a05m_defconfig` — **no change** (default n; do NOT add a line).
4. `.github/workflows/build.yml` — optional CI additions: (a) report-grep that the built
   Image contains no `/proc/susfs`-named node (symbol `susfs_avc_log_spoof_proc_ops` absent
   from vmlinux when unexposed, or presence-check inverted); (b) keep the existing
   `susfs_set_avc_log_spoofing` required-symbol gate (feature retained).
5. `NOVA-BUILD.md`-style doc note + `build-info.txt` stealth-gap line at next production
   build ("Gap 9: SUSFS runtime node exposure — CLOSED: /proc/susfs_avc_spoof not created;
   supercall control path intact").

Flash/rescan protocol afterwards: reboot → rescan Maple Detect (same UID context as the
current scan) → confirm `susfs_nodes` line disappears / card downgrades → only then record
CLEAR in the detector ledger.

## 8. Sources

- `FengQiuFQ/Maple_Detector_Problem_Solution` `answer_zh.md` (v2.6.0, 2026-11-18) — detector
  check taxonomy, SusFS references in remediation, setresuid behavior probe, Ultra-mode scope.
- App-store listings (87G / niucoo / appskong / anfensi) — package name `com.maple.detect`,
  MD5, version/date surface.
- `inforcqb/susfs4ksu-lkm` docs + PR #96 (dirent placeholder oracle; "two public detectors"),
  `inforcqb.github.io/susfs4ksu-for-lkm` (canonical `/proc/susfs_*` node list,
  `expose_proc=1`, skip-if-builtin note).
- `DawnyFY/lkm-susfs-manager` v1.3.2 release notes — upstream node default **0777**, content
  leak samples, chmod-600 hardening practice.
- `Odda2632/susfs-lkm-loader` PR #7 — ecosystem-standard node-name matching as the
  SUSFS-present oracle.
- `OctopusAssem/dew-lkm-susfs` (XDA) — LKM stack node inventory + self-hide practice
  (contrast: built-in stacks carry none of that self-hiding).
- This repo (source of truth): `fs/susfs.c` (:96-103 log no-op, :1930-2032 avc node +
  supercall, :2400-2407 `susfs_init`), `kernel/kallsyms.c` (:663-690 symbol filter),
  `include/linux/susfs_def.h`, `arch/arm64/configs/rsuntk-a05m_defconfig` (:5766-5768),
  user-provided `build-info.txt` (ENABLE_LOG=n effective, feature list, BRENE context).
