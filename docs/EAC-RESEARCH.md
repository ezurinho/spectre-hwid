# EAC EMULATOR RESEARCH (2026-12)

Research notes on Easy Anti-Cheat (EAC / EOS) emulators and the EAC trace surface, kept
for spectre's `--audit` and `--clean` features. Primary source: the reverse-engineering
corpus [`jhon2f/fortnite-ac-reversal`](https://github.com/jhon2f/fortnite-ac-reversal)
(MIT, updated 2026-12-19, 59 stars), which pins findings to the Dec 2026 Fortnite 44.10 /
EAC-EOS binaries (driver `EasyAntiCheat_EOS.sys` 2026-12-07, service v1.6.0 2026-11-23),
plus repo metadata and READMEs fetched from the GitHub API the same day. Claims that the
corpus itself marks `[ext]`/`[inf]` are flagged as unverified below.

## 1. What is publicly available on GitHub

| Repo | Stars | License | What it is |
|---|---:|---|---|
| [`CamxxCore/EasyAntiCheat-Emulator`](https://github.com/CamxxCore/EasyAntiCheat-Emulator) | 163 | none | Classic stub DLL that fakes the EAC interface so a game believes EAC loaded ("debugging purposes only", no server-side spoof) |
| [`ShimadaNanaki/vrc-eac-emulator`](https://github.com/ShimadaNanaki/vrc-eac-emulator) | 83 | MIT | VRChat: Linux-EAC proxy; hooks EAC comms under Wine/Proton (superseded by `VRC-Emulator/vrc-eac-emulator`) |
| [`jhon2f/fortnite-ac-reversal`](https://github.com/jhon2f/fortnite-ac-reversal) | 59 | MIT | Fortnite EAC/EOS reverse-engineering notes + `pocs/eac-emu-stub` (client stub PoC), current-build analysis |
| [`Rat431/EAC_Emu`](https://github.com/Rat431/EAC_Emu) | 48 | none | Simple x64 EAC emulator (2019) |
| [`StonkGuy/eac-arm64-emulation-poc`](https://github.com/StonkGuy/eac-arm64-emulation-poc) | 57 | NOASSERTION | FEX-Emu patches to run x86-64 EAC games on aarch64/Proton |
| [`mathisvickie/EAC-Emulator`](https://github.com/mathisvickie/EAC-Emulator) | 32 | none | User-mode x64 EAC emulation DLL (made for Enlisted, "any game for debugging") |
| [`ZeroDayAbuser/Crisis`](https://github.com/ZeroDayAbuser/Crisis) | 13 | none | Self-described "failed p2c" driverless EAC emulation attempt |
| `SwiftPrj/EOSEMU`, `NotYaLosted/EAC-Session-Emulator` | 0 | none | Partial EOS session emulation experiments |

No public free emulator currently works on live Fortnite (see section 5).

## 2. What "emulating EAC" means: two halves

1. **Client-side stub** — a replacement `EasyAntiCheat_x64.dll` (classic) or
   `EasyAntiCheat_EOS_x64.dll` (current EOS wrapper, "a.dll"). The stub matches the real
   export table ordinal-by-ordinal, returns "all fine" from the EAC init callback, and
   periodically calls the game's callback with "nothing bad detected".
2. **Backend emulator** — a stand-in for Epic's EAC backend: it speaks the EAC backend
   protocol through the EOS SDK and issues session attestations using keys the emulator
   controls. This only works together with a patched game client (or a private server).

The three real architectures the corpus analyzed:

| Approach | How it works | Works for Fortnite? |
|---|---|---|
| Full EAC-EOS launcher emulation (`desire_market`) | Ships own launcher + `eacemu_emu.dll`, provisions its own real EOS product (`product_id`, `sandbox_id`, `client_secret`), bundles `eac_pack.zip` + `spoof.sys` | No: it is a toolkit to run a locally built EAC-protected game, not a live Fortnite bypass |
| Windows→Linux EOS proxy (VRChat / UC) | Windows `EOSSDK-Win64-Shipping.dll` proxies every EOS call over WebSocket/HTTP to a Linux side where the real EOS SDK + EAC Linux client run under Wine/Proton | No: Fortnite has no Linux build / Linux EAC session |
| In-process EOS validation patch (Halo MCC) | User-mode DLL NOPs the EOS integrity function at a fixed RVA and spoofs XUIDs | No: Fortnite ships the full EAC kernel driver stack, not just the EOS SDK check |

## 3. Why a live Fortnite session cannot be forged (signature chain)

Per the corpus (byte-verified against the installed binaries, with feasibility notes):

1. **Launcher → EAC**: `FortniteLauncher.exe` signs the session token with a key baked
   into the signed launcher; patching breaks its own signature. Infeasible.
2. **EAC driver → service**: the driver signs `SELF_CHECK` IOCTL data (hash || nonce ||
   bootCookie) with key material inside the VMProtect-ed `.sys`; the public key must be
   on Epic's whitelist. Infeasible.
3. **EAC agent → shipping exe**: the agent signs session setup with a long-term RSA
   identity key (3a) and derives a per-session symmetric MAC key via ECDH with the
   backend (3b). Infeasible / hard.
4. **Service → Epic datarouter**: pinned TLS; observation possible, forgery not.
5. **Epic backend → game server**: session attestation tokens. Only forgeable on a
   private server you control.

Current-build (late 2026) Fortnite verifies not just that EAC's init callback returned
success but that it carries a matching cryptographic attestation, so a pure stub makes
the shipping exe exit at startup. The remaining "make it run" paths are patching the
shipping exe to skip the signature check and replacing Epic's pinned pubkey — that is
the private-server path (Project Reboot and derivatives), which is client-side only, has
no live anti-cheat, violates the Fortnite EULA, and has drawn DMCA takedowns.

**What is still useful**: the stub PoC (`pocs/eac-emu-stub`) is documented as useful for
offline/sandbox/creative modes, private servers and research/modding where EAC otherwise
blocks loading. The 2020 "EAC signing cert leak" only allowed loading a custom signed
`.sys`; it was revoked in weeks and was never the session-attestation key.

**Paid emulators**: sold privately for Fortnite, VMProtect-packed, license check through
WinHTTP to a key server, weekly/monthly subscriptions (community reports, UC thread
782120, Nov 2026 — unverified here). Community consensus in those threads: public free
emulators "will never work with EAC on Fortnite, maybe on low tier games"; paid ones are
proprietary and short-lived per patch. Reinstalling Windows is described as the cheapest
reliable path out of a temporary HWID-lite ban; a full hardware-level ban is not fixed by
software.

## 4. EAC trace surface (what spectre audits/cleans)

From the corpus `docs/58_cleaner_ban_traces.md` (byte-verified on a reference host):

**Registry anchors**: `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` holds `ErrRpt_*`
values (`ErrRpt_LastInitInfo1/2`, `ErrRpt_LastInitTime`, `ErrRpt_GameState`, ...) and an
`Attestation` subkey (`QuoteKeyStatus`, `QuoteKeyStatusCode`); both survive game-level
uninstalls and reboots. `ProductsInstalled` lists EAC-protected products on the machine.
`HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey` and
`AttestationKey` are the Windows-side TPM quote key slots (clearing requires a TPM clear,
which destroys BitLocker keys). The kernel driver service is loaded transiently via
`NtLoadDriver` at launch and is not present in the registry at rest on current builds.

**Files**: `C:\ProgramData\EasyAntiCheat_EOS\`, `C:\ProgramData\Epic\EasyAntiCheat\Logs\`
(logs are documented as HWID/PII-free), `%LOCALAPPDATA%\EasyAntiCheat_EOS\`,
`%LOCALAPPDATA%\FortniteGame\Saved\{Logs,Config,Crashes,WebCache*}`, and
`%LOCALAPPDATA%\EpicGamesLauncher\Saved\DeviceIdCache*`.

**Windows artifacts that outlive EAC's cleanup**: Prefetch
(`FORTNITECLIENT-WIN64-SHIPPING*.pf`, `EASYANTICHEAT*.pf`, `ANTICHEATLAUNCHER.EXE-*.pf`,
`EPICGAMESLAUNCHER.EXE-*.pf`), System/Application/Kernel-PnP/CodeIntegrity event logs,
SRUM (`SRUDB.dat`), BAM, Shimcache/AppCompatCache, Amcache.hve, MuiCache, Jump Lists, USN
journal, WER queue, memory dumps, Epic launcher caches (`ProgramData\Epic`,
`%LOCALAPPDATA%\EpicGamesLauncher`, `ProgramData\Epic\SocialBackendCache`) and browser
caches.

**Inconsistency is the strongest detection signal** (corpus `docs/42_hwid_fingerprinting.md`):
the HWID composite uses CPU/CPUID, TPM attestation (PCR 4/5/7/8 + WBCL), SMBIOS,
storage serials, MACs, GPU DXGI strings, MachineGuid-family registry IDs, monitor EDID
and USB serials; anchors that disagree with each other, attestation refusal, or a single
account across many composites flag harder than any single spoofed value. Registry-only
spoofing is explicitly called "the shallowest class".

## 5. What this means for spectre and nightfall

- spectre 1.10 `--audit` reports the EAC artifacts above (read-only, labeled `trace ...`):
  EAC registry values, TPM quote key slot, ProgramData/logs/caches file counts.
- spectre 1.10 `cleanTraces` / `cleanLauncherCaches` include the Fortnite/Epic/EAC log,
  crash and web-cache folders; Windows-level artifacts (Prefetch is already in `--clean`)
  remain the user's choice.
- spectre does **not** implement an EAC emulator, DLL stub, driver or service patch: an
  emulator only makes sense for private servers/sandbox, public ones do not work on live
  Fortnite, and stubbing/signing a driver is a much stronger detection signal than the
  user-mode ID changes spectre makes. Keeping spectre as a reversible user-mode ID
  randomizer is the honest scope.
- spectre 1.11 keeps one stable identity across spoofs (persisted seed, `--new-identity`
  rotates, `--restore` clears) precisely because the composite model flags wholesale
  rotation across anchors harder than a single changed value.
- nightfall stays external and read-only; see its README "Detection notes".
