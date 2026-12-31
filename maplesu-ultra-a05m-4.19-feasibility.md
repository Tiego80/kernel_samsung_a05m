# MapleSU Ultra + SUSFS v2.4.0 on SM-A055F / 4.19.191 non-GKI — Phase 0 feasibility

**Verdict: STOP — not buildable as Ultra+SUSFS on this kernel.** No fake Image produced, no CI
flag added, base untouched. Evidence audited from upstream source at MapleSU `main` HEAD
`f11f8e142cefb8f454b2c5d811d7e25daa7e2e12` (latest nightly `Beta-2026-12-30-f11f8e14`,
manager pairing `MapleSU-Beta-2026-12-30-f11f8e14.apk`).

## 0. The four required answers

### Q1 — Does Ultra ship a 4.19 / non-GKI OEM patch family today?

**No.** The support surface is pinned to GKI 5.10–6.18 at every layer:

| Layer | Evidence (path in FengQiuFQ/MapleSU @ f11f8e14) | 4.19 present? |
|---|---|---|
| KMI matrix (authoritative scope) | `kernel/providers/contracts/kmi-matrix.json`: *"every kernel from 5.10 through 6.18 must be covered, i.e. exactly these eight rows"* | **No row** |
| Ultra symbol/BTF layout profiles | `kernel/ultra/profiles/kernels/` = 7 dirs: `android12-5.10`, `android13-5.15`, `android14-6.1`, `android15-6.6`(×2), `android16-6.12`, `android17-6.18` | **None** |
| Patch-engine release assets | `kernel/ultra/patch-engine/assets/releases/` = exactly **5 pinned GKI releases** (5.10.226-android12, 6.1.25-android14, 6.6.89-android15, 6.12.23/6.12.58-android16); each `<release>.ir.spec` / `ir2.spec` / `KernelSymbolOffset.json` / `readback.json` is **input-digest-bound** (assets README: `#kernel=` must equal the target's full release; any original-byte mismatch aborts) | **None** |
| Manager admission table | `manager/app/.../installer/KsuKmiMatrix.kt`: KMI = `major.minor ∈ {5.10…6.18}` **AND** `androidN` marker in `uname -r`; *"任一步不成立就显式失败 … 绝不静默降级"* (any failure is an explicit error, never a silent fallback) | `4.19.191-perf` fails both coordinates |
| Manager badge / README | `README.en.md`: GKI 5.10–6.18, Android 12+, arm64 | — |

The ARCHITECTURE line *"GKI 5.10–6.18 and supported non-GKI images via BTF/kallsyms/CFI
analysis"* is a capability phrase, not a support claim: there is **no concrete pre-5.10 (or
any) non-GKI artifact anywhere in-tree**. The only `4.19` occurrences in the whole repo are
doc-comment examples in the release-string *parser* (`kernel/providers/maplesu-93260/.../
KernelRelease.kt`: `4.19.157-perf` listed as a parseable shape) — parsing, not support.
Also note the named analysis inputs: **BTF does not exist before 5.2** and CFI is GKI-only,
so 4.19 cannot even supply two of the three cited signals.

### Q2 — Is Ultra on-device boot-Image patch + rebuild (manager-side), not in-tree `drivers/`?

**Yes — exclusively.** Ultra = `manager/:image-core` + `LiteBootPatcher.kt` +
`kernel/ultra/patch-engine` (native `maplesu-kernel-analyze` / `maplesu-kernel-patch`):
it **binary-patches the running kernel Image and rebuilds boot on the device**, guided by
per-release assets whose readback/digest evidence must match the input byte-for-byte
(`patch-engine/assets/releases/README`: analysis artifacts bound to input identity;
`LiteBootPatcher.kt` re-derives `KernelIdentity(size, sha256, release)` and rejects
mismatches). The `kernel/ultra/{boot-sdk,identity,policy-hook,init-bridge}` components are
**injected payload/runtime**, not source you compile into a kernel tree. There is **no
in-tree driver integration mode for Ultra at all** — our CI "build the kernel with the
driver inside" model has no Ultra equivalent to attach to.

### Q3 — Can SUSFS v2.4.0 be combined with Ultra's 0-policy/0-mount design?

**Not on this device, and not as shipped.** Two independent blockers:

1. **SUSFS is a source-level kernel modification; Ultra patches a stock binary Image.**
   SUSFS v2.4.0 lives in fs/namei, fs/stat, fs/open, fs/read_write, fs/proc etc. of the
   *built* kernel. Ultra's patcher consumes a stock vendor Image and verifies it against
   digest-bound evidence — an SUSFS-carrying Image (a) has no generated asset set and (b)
   breaks the byte-identity readback contract. There is no mechanism in MapleSU to carry
   SUSFS inside the Ultra patch either.
2. The **only SUSFS artifact in the repo** is the shark transient-root provider's vendored
   `susfs4ksu-lkm` (`kernel/providers/shark/NOTICE.upstream.md`, GPL-2, separate component)
   plus `hybridmount` — part of the exploit/lease provider line (`dirtyfrag`, `ghostlock`,
   `shark`), whose own `kmi-matrix.json` rows are 5.10–6.18 and *"supported: false"* pending
   device acceptance even there. It is not wired into Ultra's zero-mount SU path.

Conceptually SUSFS (hides mounts/files) is orthogonal to Ultra's claims (no *added* policy/
mounts) — they do not fight. But on a05m there is no Ultra to combine with, period.

### Q4 — Is MapleSU Normal (KernelSU backend) + in-tree SUSFS the only honest 4.19 path?

**Yes — and it is redundant with what we already ship.** Facts:
`kernel/normal/` = vendored **tiann/KernelSU** (`f4603d14bd7f3bf21206d6f7c622ddf1c049ade3`,
2026-11-17 Build Manager #5545; adapted baseline `528bafc5`, patch series `patches/7k/`,
**UAPI 7**), delivered as **8 per-KMI LKMs** late-loaded by `ksud`; the manager picks the
LKM by KMI parsed from the boot kernel and **explicitly fails** (`PRODUCE_TARGET_KMI_UNAVAILABLE`)
when the kernel series/`androidN` pair is unknown. On 4.19 non-GKI Samsung there is no KMI
and no LKM → stock Normal flow cannot install.

An **in-tree build** of that KernelSU kernel + their `ksud`/`ksuinit` on our OSS+CXF4+G85
base is conceivable (it is the same manual-hook porting problem we already solved for
KernelSU-Next), but it would replicate the production KSUN Image (KernelSU-family + SUSFS
v2.4.0 + hide-v8) with a different manager UI and **zero stealth or feature gain**, while
the MapleSU manager's admission code would still need a non-KMI acceptance path patched in.
Verdict: possible future experiment, not a justification for a build now.

## 1. What a real Ultra-on-4.19 port would require (not undertaken)

Inventing a **new 4.19 provider family** end-to-end, all upstream-unsupported:

1. **Analyzer validation on 4.19**: `maplesu-kernel-analyze --symbols` uses `KernelSymbolFinder`
   over the raw arm64 Image — the 4.19 kallsyms layout (Samsung MT6768 `4.19.191-perf`,
   no BTF, no CFI) must be proven parseable; `patch_plan.cpp` anchors (`__cfi_check`,
   `__drm_printfn_coredump`, `kti_randomize_init`) are GKI symbols that **do not exist** on
   4.19 → new anchor set.
2. **New release asset set** via their `tools/ir-gen` flow against our exact Image
   (ir.spec/ir2.spec/KernelSymbolOffset/readback + `index.json`), then **patch-site
   discovery** for the SU runtime hooks on a Samsung perf kernel — this is per-device
   reverse engineering of the same difficulty class as our call-site port, but at *binary*
   level with no upstream reference for 4.19.
3. **SU runtime / policy layer**: `boot-sdk` + `policy-hook` + `userspace/policy` payloads
   are keyed to the 6 policy bundles for 5.10–6.18 KMIs; a 4.19 policydb (policy compatibility
   differs pre-5.x) plus task/cred struct offsets for 4.19 would need new payloads and
   MTE/CFI-free variants.
4. **Boot chain**: Ultra also offers an `init_boot` carrier — **SM-A055F has no `init_boot`
   partition** (4.19 non-GKI Samsung boot layout), so only the direct-Image path exists, with
   Samsung boot-Image packaging (AVB/`image-core`) to validate on-device.
5. **Device acceptance**: even upstream's own rows are `supported: false` until device
   acceptance; we would be the only 4.19 device ever validated.

Risk label if ever attempted: **experimental, upstream-unsupported, binary-patch bricking
surface on a boot partition, no detector parity claims possible.**

## 2. Optional separate future experiment (explicitly NOT built now)

`oss_cxf4_maplesu_normal` flag sketch (for the record, not implemented):
port `kernel/normal` KernelSU kernel (UAPI 7) in-tree on the OSS base with SUSFS v2.4.0
(reusing the KSUN manual-hook call sites we already committed), ship their `ksud`/`ksuinit`,
patch the manager's KMI admission for a `4.19-nonGKI` pseudo-KMI. Deliverable would be a
third root-manager option with MapleSU's manager UX. Value over shipped KSUN build:
manager preference only.

## 3. Decision

Per the Phase-0 protocol: **STOP**. The KSUN production Image (primary) and Nova Image
(second option, run `52886556767`, confirmed Working on-device) remain the root options for
this device. No MapleSU artifact is produced.
