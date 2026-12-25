# Honeypot v2.4.9 attestation residuals on SM-A055F (A4 + T2 SPL) — research report

**Scope:** research only (no kernel build, no CI, no kernel-tree edits). Device: SM-A055F / MT6768 / Android 14 / unlocked bootloader, rooted with the production KernelSU-Next stack; **Oh My Keymint (James Clef / qwq233) + Telegram keybox**, Honeypot in the OMK target list (scoop).

**Current on-device state (user-validated, post–Oh My Keymint):**
- Runtime: CLEAN · Mounts/VFS/Kernel: CLEAN (gapfill-c3c6 kernel) · `att_sentinel_immutability`: CLEAN · Soter: UNAVAILABLE (out of scope)
- **T1 `att_binder_aidl` (A4)**: `IKeystoreSecurityLevel(TEE)` AIDL meta missing/unforwarded — `svc=v3 (hash ok)` but `teeVer=-1, teeHash empty, teeVerSt/teeHashSt=-22`; `teeSingleton=1`; StrongBox N/A
- **T2 `att_rot_vbmeta` (A7)**: now `locked=true, VERIFIED`, props green/locked aligned → class **SPOOFED_GREEN (eGreen)**; residual = cert SPL (`os=202612`, `vnd=20261205`) leads ROM build date by ≈889 days; boot patch in cert = `20240700`

---

## 1. Probe anatomy (from the detector's own documentation)

Source: `mingzun09/Honeypot-Detector`, `docs/ARCHITECTURE_AND_PROBES.md` (v2.4/v2.4.9, 52 checks). The project states it targets behavior that "cannot occur" in a stock system without naming tools.

### A4 — `att_binder_aidl` (Phase 3, low side-effect)
> Directly talks to the system keystore service, validates interface version, interface hash, and the security-level handle are same-source and unique.

Mechanics as documented:
- Uses `dlsym` on `libbinder_ndk.so`, registers/associates its own `AIBinder_Class` for **`IKeystoreService`** and **`IKeystoreSecurityLevel`**.
- Sends the Stable-AIDL **meta transactions** `getInterfaceVersion` (**`0x00ffffff`**) and `getInterfaceHash` (**`0x00fffffe`**) to **three** handles: the service handle and the **TEE / StrongBox security-level handles** from `getSecurityLevel(...)`.
- Pass requires all three to report the **same version and the same hash** ("same-source"), and two consecutive `getSecurityLevel(TEE)` calls to return the **same singleton handle**.

Decoding the user's evidence against this:
| Evidence | Meaning |
|---|---|
| `svc=v3 (hash ok)` | The **service** handle answered both meta transactions correctly (AIDL version 3 + correct interface hash) — the probe's client path works. |
| `teeVer=-1, teeHash empty` | The **TEE SecurityLevel** handle never answered the meta transactions. `-1`/empty are exactly the AIDL client-proxy cache initializers (`mCachedVersion = -1`, `mCachedHash = "-1"` sentinel) — the transacts never delivered a reply payload. |
| `teeVerSt / teeHashSt = -22` | The meta transacts failed with status `-22` (EINVAL) rather than a service-specific error — the receiving binder rejected the transaction code itself. [inferred] A native, AIDL-generated server answers meta codes in its dispatcher; a hand-wired or partially synthetic binder that does not implement them fails at the dispatch boundary. |
| `teeSingleton=1` | The singleton/handle-identity half of A4 passes — OMK's `getSecurityLevel(TEE)` returns a consistent handle. |

**Conclusion:** A4 is *only* failing on the TEE SecurityLevel handle's meta transactions. Since the probe runs inside the detector app and reaches keystore2's binder surface, the failing binder is the one **keystore2 (with the OMK injector) hands to a scooped caller** — the OMK-synthesized SecurityLevel target. This is a module-side AIDL-metadata surface, not a kernel/TEE property, and it is invisible to non-scooped apps.

### A7 — `att_rot_vbmeta` (the T2 probe)
Documented rules that produce the user's residual:
- Patch levels are compared **only within the same partition** (os / vendor / boot never cross-compared against each other's partitions) — so `boot=20240700` vs `vnd=20261205` in one cert is *not by itself* the documented trigger.
- **Temporal causality (Tier 2):** *certificate patch level ahead of `max(ro.build.date.utc, ro.vendor.build.date.utc)` by more than 90 days ⇒ Tier 2* ("attributes and certificate jointly forge a future patch"). The user's cert (2026-12) vs ROM build (2024, ≈889 days ahead) is squarely this rule.
- **Property residue (Tier 1):** `sys.usb.adb.disabled` consisting only of whitespace (a single `0x20`) is flagged as a property-rewrite script residue. Relevant because OMK's WebUI bundles an **ADB Disabler** — verify what it writes (see §5 R5).
- RootOfTrust `vbk`/`vbh` are cross-checked bidirectionally against `ro.boot.*` — already aligned for this user ("props green/locked aligned").

### A8 — state machine
`NATIVE_GREEN / SELF_SIGNED_YELLOW / NATIVE_ORANGE / SPOOFED_GREEN (eGreen) / FORCED_OR_SPLIT_ORANGE (fOrange) / FAILED_RED`. The user's T2 class **SPOOFED_GREEN (eGreen)** is the *best achievable* state on an unlocked bootloader — consistent with the standing constraint that eGreen is acceptable.

---

## 2. A4 root cause — Oh My Keymint release mapping

The OMK changelog maps one-to-one onto the A4 surface. The injector **synthesizes local security-level binder targets inside keystore2** for scooped callers; how those synthesized binders answer AIDL meta transactions changed three times:

| Release | Date | Change relevant to A4 |
|---|---|---|
| ≤ 1.2.4 | ≤ 2026-06 | Injector uses `rsbinder` + **manual Parcel parsing / reply rewriting**; interface metadata on synthesized handles is hand-wired — the exact class of implementation that answers `0x00ffffff/0x00fffffe` inconsistently. **Matches the user's failure signature.** |
| 1.2.5-17b0eb6 | 2026-10-30 | *"The injector now backs its OMK security-level and operation handles with **native Binder objects** … **Binder replies, interface metadata**, one-way transactions … have been corrected."* Hook backend `lsplt-rs` → `omhook`. Also: independent OS/vendor/boot patch levels, StrongBox exposed only when the system HAL is present. |
| 1.2.6-9069c6c | 2026-11-06 | *"fix(injector): **validate Binder receivers before OMK execution**"* + *"route isolated callers by host application"* — binder-receiver validation on the injection path. |
| **1.3.0-7742865** | **2026-11-22** | Migrates OMK + injector from `rsbinder` to **Android's native Binder runtime with shared interfaces generated by the official Android SDK Rust AIDL backend**; *"Caller UID, PID, SELinux identity, transaction flags, **interface metadata**, and one-way calls follow the native dispatch path."* Generated AIDL dispatchers answer `getInterfaceVersion`/`getInterfaceHash` natively (they are generated Bn methods, not hand-wired). Also: *"Live security-level handles now follow the current caller filter and per-method intercept settings, **returning to System** when interception is disabled or the caller is no longer selected."* |

**Hypothesis (ranked):**
1. **[most likely, documented-upstream basis + inferred mechanism]** The installed OMK predates 1.2.5/1.3.0, so the scooped caller's TEE SecurityLevel handle is the old rsbinder-era synthesized binder whose hand-wired dispatch does not answer the NDK stable meta codes → `ver=-1 / hashLen=0 / status=-22`. **Upgrade to 1.3.0-7742865 and re-run.**
2. [possible] On ≥1.3.0 a residual ordering issue remains for scooped callers (the handle now follows the caller filter; if the meta queries arrive before the filter decision publishes, the handle could serve a transient state). If A4 persists on 1.3.0 with Honeypot in scoop, capture `/data/misc/keystore/omk/logs/{keymint,injector}.log` at the moment of the probe and file an upstream issue (their issue template requires it, no LLM-written reports).
3. [control experiment] Removing Honeypot from `scoop` makes `getSecurityLevel(TEE)` return **System's real handle** → A4 passes trivially. This **proves** which handle served the probe, but it is **diagnostic only — not a fix**: unscooped, Honeypot's attestation probes see the real (unlocked) TEE and the attestation domain gets *worse* (native orange). Re-add Honeypot after the test.

OMK's own docs (FAQ): supported range includes **kernels 4.14–6.18** (our 4.19 is in range), Android 13–17, and the hard rule **"Do not run OMK together with another module that replaces Android's KeyStore or KeyMint service."** Updating over the existing install keeps settings/keybox/keys; downgrading is documented unsafe.

---

## 3. Ranked actionable plan

### R1 — Upgrade Oh My Keymint to ≥ 1.3.0-7742865 (fixes A4 most likely; zero-config)
- Latest release: **`1.3.0-7742865`** (2026-11-22, tag commit `7742865b40643c8ae0f66e03f2f77f8c23b6acfc`).
- Asset: `OhMyKeymint-release-arm64-v8a-1.3.0-7742865.zip`, sha256 `8991387df497c2b0feb1a61f101d1cfc5513a859c54633358a45ef65a642d8c8`, release attestation `github.com/qwq233/OhMyKeymint/attestations/70519211`.
- Install over the existing module from KernelSU, **reboot** (update keeps `config.toml`, `injector.toml`, keybox, stored keys). Verify the version in the module WebUI header.
- Re-run Honeypot → A4 expected **CLEAN** (`teeVer=3`, `teeHash` = same value the service handle reports, statuses 0).
- Note: Android 13+ is required by 1.3.0 (Android 14 ✓).
- The Telegram CI build channel (`t.me/OhMyKeymint`) publishes daily rebuilds; prefer the signed GitHub release for a stable baseline.

### R2 — Align cert patch levels with the ROM (fixes T2 Tier-2 temporal causality; config-only)
OMK ≥ 1.2.5 exposes **four independent patch-level fields** in `/data/misc/keystore/omk/config.toml`, and **these four hot-apply as a group without restarting keymint** (no reboot, no key churn, no sentinel mutation — A7 sentinel stays CLEAN; 1.2.5 explicitly stopped rejecting existing OMK keys when lowering levels):

```toml
[trust]
security_patch    = "2024-07-01"   # = ro.build.version.security_patch
os_patchlevel     = "2024-07-01"   # same ROM value
vendor_patchlevel = "2024-07-01"   # = ro.vendor.build.security_patch
boot_patchlevel   = "auto"         # already resolving 20240700 from AVB/boot header — leave it
# keep: verified_boot_state = true, device_locked = true, vb_key/vb_hash = "auto"
```

Procedure:
1. Read the real values on device: `getprop ro.build.version.security_patch`, `getprop ro.vendor.build.security_patch`, and for the 90-day rule `getprop ro.build.date.utc; getprop ro.vendor.build.date.utc`. On A055F CXF4-class firmware these are July-2024 values (the cert's own `boot=20240700` corroborates the boot side).
2. Set the three fields to exactly those dates (`boot_patchlevel` may stay `"auto"` since it already lands on the ROM value). Dates are encoded as `YYYYMMDD` internally; `security_patch` also accepts `"latest"`/`"auto"` — **do not use `latest` here** (that is how the cert reached 2026-12: the WebUI "security patch" manager and `"latest"` resolve to the current date, which is what manufactures the 889-day lead).
3. Save, let the watcher hot-apply; if the keymint log reports the live update failed, `touch /data/adb/omk/restart.keymint`.
4. Re-run Honeypot: T2 temporal anomaly should clear while the class stays **SPOOFED_GREEN (eGreen)**.

Why ROM-consistent beats "latest": A7's Tier-2 rule compares the **certificate** patch level against the **ROM build dates** (props are untouched and ROM-real). Forward-dated certs are only safe when the ROM build dates are equally forward — spoofing build dates forward instead would be a worse, globally-visible prop spoof (see §6). Lowering the attestation SPL has **no Play Integrity cost** (PI verdicts do not read attestation patch levels; revocation + verdict integrity is what matters), and banking apps that enforce minimum SPL read the **system properties**, which stay real.

### R3 — Verify after R1: the same-source assertion
After upgrading, confirm in Honeypot's A4 detail that `teeVer` equals the service's version (3) and `teeHash` is byte-identical to the service hash — that is the documented "same-source" pass condition, and it is what OMK's generated dispatchers guarantee (same AIDL library for both interfaces).

### R4 — If A4 still T1 on 1.3.0 → fork path (see §7)
Only then consider a code-level fix; do not fork preemptively.

### R5 — Hygiene / no-regression checks (2 minutes)
- `getprop sys.usb.adb.disabled` — if the value is **a single space**, that is the documented A7 Tier-1 residue signature (and a plausible side effect of "ADB disabler" features in module WebUIs). Prefer the Android Settings toggles; remove any prop-spoofer that writes whitespace values.
- Keep `force_skip_system_biometric_hat_verification = false` (it is the documented insecure switch; flipping it can shift A9/A11 results).
- Keep exactly **one** keystore hook (see §5). Keep Honeypot **in** scoop (it is how the attestation domain is spoofed at all — removal is diagnostic only).
- Do **not** re-flash/rotate the keybox as part of this: A7 `att_sentinel_immutability` is CLEAN and cert-chain rotation would churn it; keybox rotation is for revocation events only.

---

## 4. Answer to "does the target list need a different mode?"

No mode change is needed. A4's failing transaction runs **server-side inside keystore2** (the OMK injector's synthesized SecurityLevel binder), not in the app's process, so per-app modes/scooping do not alter the meta-transaction behavior. Scoop membership only decides *which* handle a caller receives (OMK-synthesized vs System's real one). The fix is the module's binder dispatch (R1) — same scoop, same keybox, same mode.

---

## 5. Module inventory (verified 2026-12) + conflict rules

| Module | Latest (verified) | Source / maintenance | A4-relevant notes |
|---|---|---|---|
| **Oh My Keymint** (James Clef / qwq233) — **current stack** | **1.3.0-7742865** (2026-11-22) | `github.com/qwq233/OhMyKeymint` (active; Telegram CI `t.me/OhMyKeymint`; signed releases; issues template-enforced) | Full AOSP AIDL keystore implementation; generated dispatchers (1.3.0) = correct AIDL meta by construction; config-level SPL control; KSU/APatch/Magisk; kernels 4.14–6.18 |
| OhMyKeymint fork — **ITxiao6666** | 1.3.5 (187-4178988) | `github.com/ITxiao6666/OhMyKeymint` (active; versioned ahead of upstream) | Adds Tencent Soter Server fixes (D-soter compat, Zygisk-gated), MIUIX extras. Soter is UNAVAILABLE on this device → its Soter work is not needed; prefer upstream for the A4 path. Same module id + keybox path (`/data/misc/keystore/omk/keybox.xml`) |
| OhMyKeymint forks — LxyaoX / Lxiaoyao077 / hamjin / paulcbfly | mirrors/older | `github.com/...` | Passive mirrors or stale; not for the A4 chase |
| OMK fork — **mohdakil2426/OMK** | fork w/ WebUI extras | `github.com/mohdakil2426/OMK` | Keybox slots (AOSP / Self-Signed / **AlwaysStrong-Evoker fetch** / Repo-KOWX712 / custom URL), per-app slot assignment, PIF pill. Convenient, but it is a *fork* — for A4 debugging prefer upstream 1.3.0 |
| TrickyStore (5ec1cff) | 1.4.1 (2025-11-02) | closed source, **no activity since Nov 2025** | Legacy ioctl-hook class; interface-metadata handling not its strength; superseded by OSS forks/OMK |
| **TrickyStoreOSS** (beakthoven) | v3.1.0 (2026-08-25) | `github.com/beakthoven/TrickyStoreOSS` (active, GPL-3.0) | Cert-patching approach (post-hoc chain rewrite); known boot-order crash class on Android 13/14 (issue #92). If ever used **instead of** OMK: `/data/adb/tricky_store/` layout, `security_patch`-style per-cert control differs |
| **TEESimulator** (JingMatrix) | v4.0 (2026-08-11; canary Nov) | `github.com/JingMatrix/TEESimulator` (GPL-3.0; dev pace reduced — author focused on LSPosed Vector) | Runs AOSP `kmr-ta` in-process; **independent os/vendor/boot patch levels** global + per-package (`/data/adb/tricky_store/security_patch.txt`: `system=YYYY-MM-DD, vendor=device_default, boot=no` + `[pkg]` sections). A capable fallback if OMK's A4 proves unfixable |
| TEESimulator-RS (Enginex0) | v6.0.1-282 (2026-06-19) | `github.com/Enginex0/TEESimulator-RS` | Rust certgen variant; what AlwaysStrong bundles |
| PlayIntegrityFork (osm0sis) | v19 | `github.com/osm0sis/PlayIntegrityFork` (active) | Optional add-on for PI; does **not** hook keystore (Build/props for DroidGuard only) → compatible with OMK; watch the security_patch spoof (§6) |
| PlayIntegrityFix inject-s (KOWX712) | v4.9-inject-s | `github.com/KOWX712/PlayIntegrityFix` | Alternative PIF engine; also maintains a keybox repo and KsuWebUIStandalone |
| **AlwaysStrong** (Evokerr) | rolling | `gitlab.com/Evokerr/AlwaysStrong` | ⚠️ **Do not flash on this device**: bundles TEESimulator-RS and its installer **removes conflicting keystore modules at install** — it would displace OMK (and drag in a different engine + auto-fetched keybox). Listed for completeness only |
| OMK WebUI addon (Najip) | active | `github.com/Najip/OhMyKeymint-webui-addon` | Optional: edits target list/trust values/identity/filter/keyboxes for **upstream OMK only** (forks unsupported); hot installs. Useful front-end for R2 |
| RKP-Mfr-Auto-Match (Najip) | active | `github.com/Najip/RKP-Mfr-Auto-Match` | Optional: matches `Build.MANUFACTURER` to the keybox's map[3] manufacturer (LKM w/ hw breakpoints, Zygisk fallback). Helps A2/A8 manufacturer consistency; pairs with OMK per its docs |
| Keybox sources | — | Telegram channels (current), `tryigit.dev/keybox` (random strong keybox), KOWX712 repo | All third-party; revocation is a rolling reality (Google CRL; Honeypot A8 embeds 1,822 offline revocation entries) — keep the current box until it is actually revoked |

**Conflict rules (hard):**
1. **Exactly one keystore/KeyMint hook** — OMK **or** TrickyStore **or** TrickyStoreOSS **or** TEESimulator(-RS), never two. OMK's FAQ states it; Honeypot's A9/A10 probes exist precisely to catch double-interception artifacts (synthetic operation handles, foreign error formats).
2. Never stack **AlwaysStrong** over OMK (installer removes/overrides keystore modules).
3. PIF-family modules are orthogonal (no keystore surface) and safe alongside OMK — but mind the prop-spoof rules in §6.
4. After switching/updating the keystore module, re-check A7 `att_sentinel_immutability` (chain identity changes are exactly what it watches; expected to re-baseline once, then stay stable).

---

## 6. Harmful prop spoofs (call-outs)

1. **Forward-dating `ro.build.version.security_patch` / build dates** (e.g., via PIF advanced options or props modules to "explain" a 2026 cert): A7 compares the cert against `ro.build.date.utc` — raising the build date is a device-wide, more detectable change and breaks OEM app assumptions. Never do this; lower the **cert** to the ROM instead (R2). Same for PIF's own `security_patch` field: leave it ROM-real on this device.
2. **`sys.usb.adb.disabled` = whitespace** — documented A7 Tier-1 residue. Audit any ADB-disabler feature that writes it.
3. **`vb_key`/`vb_hash` = `"random"`** — OMK supports it, but A7 cross-checks the attestation RootOfTrust against `ro.boot.vbmeta.*` bidirectionally; random values re-rolled every boot create cross-boot drift. Keep `"auto"` (already aligned on this device); if ever switching back from `"random"`, OMK documents that a **full reboot** is required for `"auto"` to re-resolve.
4. **Manufacturers/fingerprints from a different device class** (Pixel prints on a Samsung): visible to A3's device-props/GPU cross-checks; if PI is pursued later, prefer RKP-manufacturer-matched configs (RKP-Mfr-Auto-Match) over unrelated fingerprints.

---

## 7. If code changes are required for A4 — fork guide + build-module prompt

**Base repo:** `qwq233/OhMyKeymint` @ tag `1.3.0-7742865` (commit `7742865b40643c8ae0f66e03f2f77f8c23b6acfc`) — do **not** fork from ≤1.2.6 (the whole point is the 1.3.0 native-Binder + generated-AIDL dispatch path). Rust workspace; builds need Android SDK Build Tools 37.0.0 (AIDL generation) per the release notes.

**Where the fix lives (map before editing):**
- Interception/injection: `injector/` — the payload running inside `keystore2` synthesizes the OMK-owned **security-level and operation binder targets**; hook backend is `omhook` (1.2.5+), native Binder callbacks + **generated AIDL dispatchers** (1.3.0). Community docs point at `injector/src/hook/` for interception logic.
- Keystore/KeyMint implementation: `src/keymaster/` (the "software TEE" / `ta` crate surface).
- Shared AIDL: `aidl/` (interfaces shared with the SDK Rust AIDL backend — this is what bakes `getInterfaceVersion`/`getInterfaceHash` into generated Bn classes).

**Symbols to touch:** `grep -rn "getInterfaceVersion\|getInterfaceHash\|INTERFACE_HASH\|interface_version\|SecurityLevel" injector/ aidl/ src/` — the failing path is the Bn implementation behind the OMK security-level binder handed to scooped callers. The A4 pass condition is: both meta codes (`0x00ffffff` / `0x00fffffe` as the probe sends them) answered natively by the generated dispatcher with `version = 3` (the `android.system.keystore2` AIDL version the service handle already reports) and `hash` **identical to the hash the System `IKeystoreService` handle returns** ("same-source" — same AIDL library). If any hand-rolled dispatch/intercept step drops or rewrites those two codes before the generated dispatcher, route them through unchanged.

**License constraint:** OMK's license requires modified/derived works to be **renamed** (no "Oh My Keymint" name or near-name without written permission) and keeps disputes in mainland China — factor that into the fork name.

**Follow-up "build module" prompt template** (paste when R1+R2 fail and logs confirm):

> BUILD SESSION — produce a renamed fork of qwq233/OhMyKeymint @ 1.3.0-7742865 that answers AIDL meta transactions (getInterfaceVersion 0x00ffffff / getInterfaceHash 0x00fffffe) on the OMK-synthesized IKeystoreSecurityLevel binder exactly as the System IKeystoreService does (version 3, identical interface hash — "same-source"), per Honeypot A4 (att_binder_aidl). Requirements: (1) reproduce locally: dlsym libbinder_ndk probe against getSecurityLevel(TEE) on a scooped caller must return the same version+hash as the service handle; (2) only the injector path may change — keymint/ta, keybox handling, [trust] patch-level behavior, and scoop routing semantics stay byte-compatible; (3) do not regress Honeypot A7 (sentinel, temporal), A9 (lifecycle/error formats), A10 (getKeyEntry feature closure); (4) deliverable: debug + release arm64-v8a module zips, Magisk/KSU installable, versioned `x.y.z-a4fix`, renamed per OMK license; (5) CI: GitHub Actions building with SDK Build Tools 37.0.0, artifact upload, sha256 in the release notes; (6) evidence: before/after A4 probe transcripts + OMK logs at debug level. Device: SM-A055F / Android 14 / KernelSU-Next (kernels 4.14–6.18 supported range).

---

## 8. Expected end state after R1 + R2

| Probe | Before | After |
|---|---|---|
| A4 `att_binder_aidl` | T1 (`teeVer=-1`, `teeHash` empty, `-22`) | **CLEAN** (expected: `teeVer=3`, same-source hash, statuses 0) |
| A7 `att_rot_vbmeta` | T2 (temporal: cert SPL ≈889 days ahead) | **CLEAN residual**; class stays **SPOOFED_GREEN (eGreen)** — best possible on unlocked BL |
| A7 `att_sentinel_immutability` | CLEAN | CLEAN (patch-level hot-apply does not touch key chains) |
| Runtime / Mounts/VFS/Kernel | CLEAN | unchanged (kernel untouched) |

If A4 clears and only T2 remains, re-run after R2 — both residuals are module-config territory; nothing here requires kernel work. If A4 still T1 on 1.3.0 with Honeypot in scoop, run the §2.3 control (remove from scoop → expect CLEAN via System handle → re-add), capture OMK logs, and use §7.

---

## 9. Sources (fetched 2026-12-25)

- `github.com/mingzun09/Honeypot-Detector` — `docs/ARCHITECTURE_AND_PROBES.md`: A4 probe mechanics (meta codes `0x00ffffff`/`0x00fffffe`, same-source trio, singleton), A7 rules (same-partition comparison, 90-day temporal causality Tier 2, `sys.usb.adb.disabled` whitespace Tier 1), A8 six-state machine, A9/A10 details, 6-phase pipeline (v2.4.9 ordering).
- `github.com/qwq233/OhMyKeymint` — README (AOSP AIDL implementation, Android 13+ for 1.3.0); `docs/CONFIGURATION.md` (`[trust]` security_patch/os_patchlevel/vendor_patchlevel/boot_patchlevel, vb_key/vb_hash semantics, four patch fields hot-apply as a group, apply-summary table, `[device]` fields); `docs/FAQ.md` (supported range Android 13–17 / kernels 4.14–6.18, single-keystore-module rule, update keeps settings, downgrade unsafe, default scoop contents).
- Releases pages — `1.3.0-7742865` (rsbinder → native Binder runtime, generated AIDL dispatchers, interface metadata on native dispatch, live security-level handles follow caller filter, sha256 `8991387d…`), `1.2.6-9069c6c` (binder receiver validation), `1.2.5-17b0eb6` (native Binder SecurityLevel handles, interface metadata corrected, independent patch levels, omhook).
- `modules.kernelsu.org/module/oh_my_keymint/` — module id, versionCode history, changelog mirror.
- `github.com/ITxiao6666/OhMyKeymint` release 1.3.5 — Soter work, fork posture.
- `github.com/Najip/RKP-Mfr-Auto-Match` (`docs/keystore.md`) — keystore-module detection table (OMK preferred, fork support, TS/TEESim family), keybox paths, priority model.
- `github.com/Najip/OhMyKeymint-webui-addon` — upstream-only WebUI companion.
- `github.com/beakthoven/TrickyStoreOSS` (v3.1.0 + issue #92 boot-order crash on A13/14).
- `github.com/JingMatrix/TEESimulator` releases (v4.0: in-process AOSP kmr-ta, patch mode, profiles; independent patch levels incl. `security_patch.txt` syntax via module docs).
- `gitlab.com/Evokerr/AlwaysStrong` README — bundles TEESimulator-RS + PIFork, removes conflicting keystore modules at install (why it must not be flashed here).
- `github.com/mengalpratik/MatrixModule` + droidrooter module tables (2026-12-03/04 checks) — version cross-checks for TS/TSOSS/TEESim/TEESim-RS/OMK, "run only one" guidance, PIFork v19 currency.
- `android.googlesource.com` prebuilt AIDL sources (`android.system.keystore2.IKeystoreOperation`, android-34) — client-side meta cache semantics (`mCachedVersion=-1`, `mCachedHash="-1"` sentinel) used to decode `ver=-1/hashLen=0`; NDK meta-transaction handling context.
- Prior session research (in-repo `module-combo-stealth-analysis.md` @ `228d9c9cf`): TrickyStoreOSS v3.1.0 / TEESimulator v4.0 / PIF v19 / inject-s v4.9 baseline cross-references.

*Marking convention: facts tied to a source above are documented-upstream; mechanism interpretations are marked [inferred]; anything requiring on-device confirmation is marked in the plan.*
