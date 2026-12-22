# spectre improvement research notes

Date: 2026-12-19
Repository: `C:\Users\Administrator\.deepai-code\projects\spectre-hwid` (version 1.2)
Scope: read-only audit of `src/*`, `README.md`, `tests.cpp`, `build.bat`, `tests.bat`; read-only inspection of the current Windows host; public reference projects and standards.

No source file was edited and no spoofer action was run against this machine. The only repository write is this file. Host values below are described by shape, type, length or count rather than by full identifier, so the notes do not leak this machine's identifiers.

## 1. Executive summary

spectre 1.2 has a good safety foundation (first-run backup, in-place SMBIOS edits, NTFS boot-sector write with verification, dry-run reporting, tests without elevation) and a native GUI. Its main weaknesses are not missing exotic kernel hooks; they are:

1. **Two dry-run safety bugs**: `runSpoof` cleans traces even in dry-run mode, and the GUI "Dry run" checkbox is ignored by the **Spoof now** button. Both make "preview only, write nothing" false.
2. **Identifier shape/type mismatches** that a fingerprinting check can spot without any privileged access: braced `MachineGuid`/`SusClientId`, `SusClientIdValidation` overwritten as a GUID string instead of its binary form, `DigitalProductId` shrunk from 164 bytes to 15 bytes, and random v4 CHIDs (2-4 entries) instead of the v5-shaped set Windows derives (10 entries on this host).
3. **SMBIOS hygiene problems**: type 4 processor ID is randomized into an impossible CPUID value, serials do not preserve OEM charset patterns, type 17 memory serials are untouched, and the patched table is not validated after editing. There is no SMBIOS table checksum to repair; the real invariant is the structure walk and string sets.
4. **Trace coverage is narrow relative to public references**: SetupAPI logs, PowerShell history, Jump Lists, ShellBags, machine WER, minidumps, Recycle Bin, `Windows.old`, AmCache, SRUM and AppCompatCache are not handled. Event-log clearing is itself an indicator and should not be on by default.
5. **The GUI is functional but not yet a good product surface**: no elevation flow, no confirmation, blocking work on the UI thread, fixed pixel layout/DPI blur, no colored log, no structured preview table, and profile selection is a plain combo box.

The recommendations below keep the build dependency-free (MSVC + `user32`, `gdi32`, `comctl32`, plus existing system libs) and keep user mode honest: kernel-only identifiers are documented as out of scope rather than faked.

## 2. What spectre 1.2 covers today

| Area | Current implementation | Source |
|---|---|---|
| Registry IDs | `MachineGuid`, `HwProfileGuid`, `ProductId`, `Setup\Pid`, 32-bit `ProductId`, `DigitalProductId`, `SQMClient\MachineId`, `SusClientId`, `SusClientIdValidation`, `ComputerHardwareIds` | `src/spoofer.cpp:52-163` |
| SMBIOS | `SMBiosData` types 1, 2, 3, 4 (UUID, serials/asset tags, processor ID) | `src/spoofer.cpp:101-128`, `src/smbios.cpp` |
| Volume | NTFS boot sector serial at offset `0x48`, 512-byte sector, C:-Z: fixed drives | `src/spoofer.cpp:191-362` |
| MAC | `NetworkAddress` REG_SZ under every 4-digit NIC class key with `DriverDesc` | `src/spoofer.cpp:165-189` |
| Hostname | Optional `SetComputerNameExW(ComputerNamePhysicalDnsHostname)` to `DESKTOP-XXXXXXX` | `src/spoofer.cpp:364-382` |
| Traces | Temp dirs, Prefetch, D3DSCache, CrashDumps, user WER, Recent, thumb/icon cache, DNS/ARP flush, RDP/RunMRU/RecentDocs/UserAssist/MountPoints2/BAM, NetworkList, Application/System event logs | `src/spoofer.cpp:694-844` |
| Backup/restore | `%ProgramData%\Spectre\backup.json`, first snapshot wins, boot sector and hostname included | `src/backup.cpp`, `src/spoofer.cpp:384-432` |
| Profiles | Built-in `full`, `quick`, `stealth`; custom `name|rsvmht|description` file | `src/config.cpp` |
| GUI | Native Win32 dialog with combo, checkbox, buttons, read-only edit log | `src/gui.cpp` |
| Tests | Pure-helper checks, no elevation | `tests.cpp` (334 checks per README) |

## 3. Verified defects and detection smells

Evidence marked "host" is from read-only inspection of the current Windows 10/11 system on 2026-12-19. It is evidence about what real Windows installations can look like, not a claim that every machine matches.

| ID | Finding | Evidence | Impact | Priority |
|---|---|---|---|---|
| F1 | **Dry-run deletes traces.** `runSpoof` calls `cleanTraces` whenever `options.traces` is true, outside the `!options.dryRun` guard. | `src/spoofer.cpp:554-562`; `full` and `stealth` both set `traces=true` (`src/config.cpp:80-87`). | GUI Preview / `--dry-run --profile full` deletes files, clears registry history, flushes caches and clears event logs while claiming "write nothing". | P0 |
| F2 | **GUI "Dry run" checkbox does not affect Spoof now.** `runAction("spoof")` sets `dryRun = false` unless the Preview button was used. | `src/gui.cpp:116-133`; checkbox state is only read in `updateSummaryAndControls` (`src/gui.cpp:95-114`). `state.dryRun` is an `HWND` used as a boolean. | A user can tick "Dry run", see the summary say "dry run", press **Spoof now**, and apply changes. | P0 |
| F3 | **Registry value shape bugs.** `randomGuid()` always returns `{...}`; it is used for `MachineGuid` and `SusClientId`. `SusClientIdValidation` is written as `REG_SZ` GUID although the real value is binary. `DigitalProductId` is replaced by 15 random bytes. | `src/util.cpp:136-147`; `src/spoofer.cpp:68-82`; host: `MachineGuid` = unbraced lowercase GUID, `SusClientId` = unbraced GUID, `SusClientIdValidation` = `REG_BINARY` 141 bytes, `DigitalProductId` = `REG_BINARY` 164 bytes. | Obvious shape/type anomalies; breaks Windows Update client state and product activation; makes backup contain a fake 15-byte key blob. | P0 |
| F4 | **CHID generation is the wrong UUID version and count.** Uses random v4 GUIDs, 2-4 entries. | `src/util.cpp:178-189`, `src/spoofer.cpp:142-160`; host: 10 `ComputerHardwareIds` entries, all UUIDv5-shaped (version nibble `5`), all RFC 4122 variant. Real CHIDs are deterministic from hardware IDs. | A v4 CHID set that does not match the patched SMBIOS is a strong inconsistency signal. | P1 |
| F5 | **Random SMBIOS type 4 processor ID is not a plausible CPUID.** Writes 8 arbitrary bytes. | `src/smbios.cpp:162-181`; README says CPUID cannot be changed (`README.md:84-87`) while the code changes the cached SMBIOS copy. | The value can encode impossible family/model/feature bits and disagrees with the CPUID instruction and live firmware. | P1 |
| F6 | **SMBIOS serials are length-preserving but not pattern-preserving.** `randomSerial` always starts with a letter and uses uppercase alphanumerics. | `src/util.cpp:122-134`; `src/smbios.cpp:122-135`. | All-digit, lowercase, dashed or vendor-shaped serials are changed to a different format; an anomaly rule can flag this. | P1 |
| F7 | **SMBIOS edit is not validated and CHID is generated even if SMBIOS failed.** | `src/spoofer.cpp:546-549`; `src/smbios.cpp:188-196` only checks `structures > 0`. | Malformed tables can be partially walked and still reported as success; cached CHIDs can diverge from unchanged SMBIOS. | P1 |
| F8 | **SMBIOS coverage stops at type 4.** Type 17 memory-device serial/part/asset strings, type 11 OEM strings and full table integrity are not handled. | `src/smbios.cpp:137-182`; common references cover SMBIOS 0-3 at minimum and sometimes more. | `Win32_PhysicalMemory.SerialNumber` (type 17) and OEM strings remain usable fingerprints. | P2 |
| F9 | **MAC generation always sets the locally administered bit and overrides every NIC class entry.** | `src/util.cpp:149-160` (`b[0] & 0xFC | 0x02`); `src/spoofer.cpp:168-188` only filters on 4-digit class key + `DriverDesc`. | `02:` locally administered OUI is a spoof/VM signal; virtual/WAN/VPN/Bluetooth adapters are also touched; active adapter is not restarted or verified. | P1 |
| F10 | **`--list` opens volumes for write.** `readVolumeInfo` requests `GENERIC_READ | GENERIC_WRITE`; `printVolumeSerials` uses it. | `src/spoofer.cpp:201-257`, `src/spoofer.cpp:500-515`; `main.cpp:378-382` returns before elevation for `--list`. | A non-elevated `--list` cannot read raw volume serials and prints "none readable"; a read-only preview path should not require write access. | P1 |
| F11 | **Backup file handling is not crash-safe or tamper-aware.** Non-atomic overwrite; corrupt JSON silently becomes an empty object; successful restore archives the original snapshot as `backup-restored-*.json`; `DigitalProductId` bytes are stored in the backup. | `src/backup.cpp:12-39`, `src/backup.cpp:52-60`; `src/spoofer.cpp:386-432`; `src/spoofer.cpp:573-577`. | Power loss can destroy the only restore point; corrupt backup is silently overwritten/archived; plaintext product-key material and original IDs remain in ProgramData. | P1 |
| F12 | **GUI has no elevation flow, no confirmation, and blocks the UI thread.** | `src/gui.cpp:116-152`, `src/gui.cpp:256-287`; `src/main.cpp:387` returns `runGui()` before `requireAdmin`. | Non-admin users see failures only in the log; default selected profile `full` can rename the PC and clean traces on one click; long disk/event-log work freezes the window. | P0/P1 |
| F13 | **Hostname only changes the DNS hostname.** | `src/spoofer.cpp:364-382` calls `SetComputerNameExW(ComputerNamePhysicalDnsHostname, ...)`. | NetBIOS name and cached active names remain old until reboot; fingerprinters reading `Name` vs `NetBIOS` can see a split. | P2 |
| F14 | **Version string is stale.** Console banner says `spectre 1.0`; README says 1.2. | `src/main.cpp:47-50` vs `README.md:102`. | Cosmetic inconsistency; undermines trust in release notes/logs. | P2 |
| F15 | **Trace cleaner lacks categories and dry-run planning.** One boolean clears user files, HKLM history, network profiles and event logs; no structured count/category report. | `src/spoofer.cpp:694-844`; `SpoofOptions` has only `traces`. | Users cannot see or choose risk; event-log clearing is an indicator by itself; "clean" is all-or-nothing. | P1 |

Additional code observations:

- `spoofMac` records a backup entry per class key and writes 12 uppercase hex digits, which is format-correct for `NetworkAddress` (Microsoft documents `XX-XX-XX-XX-XX-XX` with optional hyphens). The issue is the chosen bits and target adapters, not the string format.
- `runSpoof` saves the backup *after* applying changes (`src/spoofer.cpp:554-556`). If the process crashes mid-run, changes can exist without a saved backup. Saving a write-ahead backup (or saving after each distinct write with atomic replace) is safer.
- `spoofVolume` writes the boot sector via raw physical disk fallback without holding a volume lock. This is a data-integrity risk under concurrent filesystem activity; not a detection issue, but worth tightening before adding more raw-disk features.
- `cleanTraces` deletes all files in `%TEMP%`, the current user's `Recent`, and all of `UserAssist` (including its settings subtree). That is broader than necessary for an HWID tool and can remove unrelated user data; categorization and path allow-lists are warranted.
- `printIdentifiers` prints registry values and volume serials from raw reads, not live adapter state or live firmware (`GetSystemFirmwareTable`) state. It cannot show the registry-vs-WMI mismatch that exists before a reboot.

## 4. Reference landscape

Stars and descriptions were observed via GitHub on 2026-12-19; they move over time.

| Reference | Approach | Identifiers/artifacts it demonstrates | Takeaway for spectre |
|---|---|---|---|
| [btbd/hwid](https://github.com/btbd/hwid) (archived) | Kernel driver + user-mode cleanup | Driver: disk `IOCTL`/ATA/NVMe serial, SMART disable, GPT disk/partition GUIDs, volume, NIC + ARP table, SMBIOS, boot, GPU. User: `MachineGuid`, `HwProfileGuid`, WindowsUpdate `AccountDomainSid`/`PingID`/`SusClientId`/`SusClientIdValidation` (binary), `Dhcpv6DUID`, `ComputerHardwareIds`, `SQMClient\MachineId`, `InstallTime`/`InstallDate`, `DigitalProductId`/`DigitalProductId4`, `BuildGUID`/`BuildLab*`, NVIDIA `ClientUUID`/`PersistenceIdentifier`/`ChipsetMatchID`, `MountedDevices`, `Dfrg\Statistics`, `BitBucket`, TPM WMI values, Direct3D `WHQLClass`, `DiagTrack`, `SoftwareProtectionPlatform`, Explorer/inet caches, `setupapi*.log`, Prefetch, WER, USN journal, shadow copies, `winmgmt` restart. | Best artifact inventory; also a warning list of destructive actions (deleting `MountedDevices`, shadow copies, USN journal) that should not be copied blindly. Its own README notes IP, SIDs and game-specific files still identify a machine. |
| [FiYHer/EASY-HWID-SPOOFER](https://github.com/FiYHer/EASY-HWID-SPOOFER) | Kernel driver + GUI | Disk serial/random/null, disk GUIDs, volume serial/null, SMART disable, custom disk product/revision, NVIDIA SMIL GPU serial, NIC current/permanent MAC + ARP, SMBIOS types 0-3. | Confirms disk identity is more than the NTFS volume serial, and GPU serial is a kernel-interface problem. |
| [SamuelTulach/mutante](https://github.com/SamuelTulach/mutante) (archived) | Kernel, no hooks | Disk serials on SATA and NVMe, SMART disable, SMBIOS tables 0-3. Author's 2024 note: outdated and recommends rebuilding SMBIOS tables from scratch rather than patching strings. | Supports adding a full SMBIOS validator/builder rather than only in-place string edits. |
| [wxxz975/HWIDSpoofer](https://github.com/wxxz975/HWIDSpoofer) | Kernel driver, signature scanning | Disk serials, NIC hiding, SMBIOS, GPU serial. README explicitly says to restart `winmgmt` so user-mode/WMI sees changes. | Re-enumeration is part of the product, not an afterthought. |
| [MmCopyMemory/temp-spoof](https://github.com/MmCopyMemory/temp-spoof) | "Temp" kernel spoof | Author states it only spoofs disk for WMI queries and is no longer undetected. | "Temporary" spoofers are mostly WMI/query hooks and age poorly; user-mode registry/file changes should not claim anti-cheat coverage. |
| [Andarriel/AegisDriver](https://github.com/Andarriel/AegisDriver) | Minimal kernel driver | Self-described "super basic" SMBIOS-only spoofer. | No canonical, widely used "Aegis HWID" / "HWIDSpooler" / separate "Spectre HWID" project was found in the repository search; those names should not be treated as feature benchmarks. |
| [Monotone-HWID-Spoofer](https://github.com/sr2echa/Monotone-HWID-Spoofer) / batch/script spoofers | Script + bundled tools | Registry/volume/batch cleanup; explicitly limited to non-kernel anti-cheat targets. | Confirms demand for a simple no-driver workflow; spectre's niche is legitimate: safer, reversible, documented user-mode tool. |

### What kernel references cover that user-mode spectre cannot honestly cover

- Disk firmware serial and ATA IDENTIFY / NVMe Identify data, SMART data, GPT/partition IDs as seen through storage IOCTLs.
- GPU serial/UUID through NVIDIA SMIL or PCI config space; registry-only edits would disagree with the driver/GPU.
- TPM EK/endorsement values, EFI NVRAM/authenticated variables.
- Monitor EDID as delivered by the physical monitor (registry-cached EDID is a weaker, separate option).
- CPUID instruction results, RAM SPD data, kernel-visible USB descriptors.

These should stay documented as limitations. Adding a kernel driver would change the trust model, signing/loading requirements and safety profile of spectre; it is not required for the roadmap below.

## 5. Prioritized roadmap (top 10)

Priority key: **P0** = safety/correctness bug, fix before anything else; **P1** = high-value parity or detection hygiene; **P2** = polish/coverage; **P3** = research/optional.

"Safe without admin" below means the code can be implemented, built and unit-tested under a standard user without touching the live registry/disk. Applying the resulting live actions still needs elevation for HKLM, SMBIOS, raw volume, MAC class keys, ProgramData and system event logs.

### 1. (P0) Make dry-run truly side-effect free end to end

**Problem:** F1. Dry-run with `full`/`stealth` still cleans traces.

**Files and sketch:**
- New `src/traces.hpp` / `src/traces.cpp` (or a `TracePlan` section in `spoofer.cpp` if avoiding new files):
  - `enum class TraceCategory { Temp, Prefetch, D3dsCache, CrashDumps, WerUser, WerMachine, Recent, ThumbCache, NetworkHistory, ShellBags, JumpLists, PsHistory, SetupApi, EventLogs, ... };`
  - `struct TraceTarget { TraceCategory category; std::wstring path; bool requiresAdmin; bool isRegistry; bool restorable; };`
  - `struct TracePlan { std::vector<TraceTarget> targets; std::vector<TraceAction> actions; bool dryRun; };`
  - `TracePlan buildTracePlan(const SpoofOptions&, const TraceFs&)` uses an injected `TraceFs` interface (`exists`, `listFiles`, `removeFile`, `deleteRegistryValues`, `clearEventLog`) so tests can use an in-memory fake.
  - `TraceReport applyTracePlan(const TracePlan&, TraceFs&)`; a dry-run plan contains counts/targets only and `runSpoof` must never call `applyTracePlan` when `options.dryRun`.
- `src/spoofer.cpp:542-564`: change the final block to build a plan; if `options.dryRun`, push a report line like `traces (dry run): 12 categories, N files would be removed`; only apply when `!options.dryRun`. Move backup persistence before risky writes (write-ahead), not only after all changes.
- `src/spoofer.hpp`: add `struct TraceOptions` / matrix or keep `bool traces` plus per-category defaults; add `needsReboot` and `applied/skipped/failed/items` to `SpoofReport` without breaking existing fields.
- `src/main.cpp`: `--dry-run` help text should explicitly say "does not clean traces either"; optionally add `--trace-categories temp,shellbags,...` and `--event-logs` (off by default).
- Tests: fake FS regression proving `runSpoof({traces=true,dryRun=true})` performs zero removes/registry deletes/event-log clears. This test needs no admin.

**Safe without admin:** yes for code/tests; applying live trace categories needs admin except current-user temp/PSReadLine/JumpLists/ShellBags.

### 2. (P0) Fix GUI action safety: honor Dry run, elevate explicitly, confirm before acting

**Problem:** F2 and F12. The checkbox is cosmetic, there is no confirmation, and actions are run with whatever token the GUI has.

**Files and sketch (`src/gui.cpp`, `src/gui.hpp`):**
- Replace the `kind == "spoof"` branch's `opt.dryRun = (kind == "dry")` with:
  - `const bool checkboxDry = IsDlgButtonChecked(hwnd, kIdDryRun) == BST_CHECKED;`
  - `opt.dryRun = (kind == "dry") || checkboxDry;`
  - Use a named `kIdPreview` instead of `kIdDryRun + 100`.
- When Dry run is checked, change the primary button text to `Preview only` (or disable **Spoof now** and keep **Preview** as the only action). Update it in `updateSummaryAndControls` on `BN_CLICKED`.
- Add `kIdElevate`: if `!isAdmin()`, show `elevated: no` and either disable destructive buttons with a tooltip or launch `relaunchElevated(L"--gui")` after a confirmation. Do not let a non-admin click produce a half-applied result.
- Before any real write (and also for Clean/Restore), show a modal confirmation generated from the structured plan: profile name, chips, `N files will be deleted`, `hostname will change`, `reboot required`, `backup present/missing`. For the first pass `MessageBoxW(hwnd, text, L"Confirm spoof", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2)` is enough; a custom modal dialog can replace it later for dark theme.
- Run `runSpoof` / `cleanTraces` / `runRestore` on a worker thread (`std::thread`, C++20; no extra library), disable buttons while running, post `WM_APP_DONE` with a heap-allocated result and update the UI on the GUI thread. Never touch child HWNDs from the worker. Join the worker in `WM_DESTROY` or prevent closing while busy.
- Make default selection the safest profile (`stealth` or `quick`) rather than the first entry (`full` includes hostname + traces + event logs).
- Close button during an active run should ask/ignore, not terminate mid-write.

**Safe without admin:** yes to implement/build and test the UI under a standard user; actual apply/clean/restore needs elevation.

### 3. (P1, arguably P0) Correct registry value contracts

**Problem:** F3 plus fixed `AA`/random first block in `ProductId`, and `DigitalProductId`/`SusClientIdValidation` corruption.

**Files and sketch (`src/util.hpp/.cpp`, `src/spoofer.cpp`, `src/backup.cpp`):**
- Split GUID formatting from generation:
  - `std::string randomGuid(Format fmt)` or `guidPlainLower()`, `guidBracedLower()`, `guidBracedUpper()`.
  - Registry policy table per value:
    - `MachineGuid`: plain lowercase, no braces.
    - `HwProfileGuid`: braced lowercase (v4 is a valid GUID; optional v1-shaped if mimicking typical Windows profile GUIDs).
    - `SQMClient\MachineId`: braced lowercase.
    - `SusClientId`: plain lowercase, no braces (delete/regenerate `SusClientIdValidation` rather than writing a fake string).
    - `SusClientIdValidation`: **do not write as REG_SZ**. Either leave it untouched, or if changing `SusClientId`, record the original binary and delete the value so Windows Update regenerates it. If a future implementation regenerates it, preserve `REG_BINARY` length/type; never use a GUID string.
    - `DigitalProductId` / `DigitalProductId4`: **remove from the default spoof set**. A 15-byte replacement of a ~164-byte binary blob is invalid and destroys activation. If ever exposed, make it opt-in with a clear warning and preserve exact length/type; the default should skip it entirely.
- Product ID templates:
  - Keep the first channel/edition block and the trailing segment style of the existing value instead of randomizing them. For example, if the current value is `00330-80000-00000-AA152`, produce `00330-<5 digits>-<5 digits>-AA<3 digits>` or mutate middle blocks only.
  - For `Setup\Pid` and WOW6432Node copies, read the current value first and preserve its per-value template (OEM/retail forms differ). Skip if absent.
  - Maintain a small allow-list of known channel prefixes for synthetic values; tests should reject arbitrary first blocks.
- Registry writes: preserve original type for only-if-exists entries; do not silently change type. Add a `ValuePolicy` (`Fixed`, `OnlyIfExistsPreserveType`, `SkipByDefault`, `DeleteIfExists`) so tests can assert policy without touching the registry.
- Backup: stop recording `DigitalProductId` because it will no longer be modified; for any sensitive binary values still backed up, restrict backup ACL and document it.

**Safe without admin:** yes for pure policy/formatter tests; live writes need admin.

### 4. (P1) SMBIOS hygiene: remove fake CPUID, validate the table, preserve OEM string shapes, add type 17

**Problem:** F4-F8.

**Files and sketch (`src/smbios.hpp/.cpp`, `src/spoofer.cpp`, `src/util.cpp`):**
- **Type 4 processor ID:** remove randomization from the default patch. The cached SMBIOS processor ID must agree with real CPUID; random bytes are a detection smell and provide no real CPUID spoof. If kept at all, put it behind an explicit experimental flag and derive a plausible `CPUID` family/model/stepping/feature set from the original bytes, never arbitrary bytes. Update `tests.cpp::testProcessorId` accordingly (it currently asserts the randomized value).
- **Validator:** add `bool validateSmbiosTable(const std::vector<uint8_t>& blob, std::string& error)` that walks from offset 8 using the `RawSMBIOSData.Length` field, checks:
  - header length and table length fit the blob;
  - structure length >= 4 and structure fits the remaining table;
  - string-set is double-NUL terminated within the table (or the final structure ends correctly);
  - every string index referenced by patched fields is either 0 or within the string set;
  - type 127 end marker is present and no structure walk runs past `end`;
  - optional: warn if no type 1/2/3/17 exists.
  Run it on the patched table before writing; run it on read before reporting `--list`.
- **Serials:** add `std::string randomSerialLike(const std::string& original, Rng&)`:
  - preserve length exactly;
  - preserve character class per position (digit -> digit, uppercase -> uppercase, lowercase -> lowercase, hyphen/space/underscore stay in place);
  - if the original is all digits, generate digits; if it has a vendor prefix pattern, keep separators;
  - handle OEM placeholders (`To Be Filled By O.E.M.`, `Default string`, `None`, `N/A`) by emitting a plausible vendor-style serial (or leave the field blank/zero-length only if you can rebuild the table; in-place same-length replacement is safer).
  - Optionally select a template from the manufacturer/product fields (Dell 7-char service tag style, Lenovo 8-char, HP 10-char, ASUS/MSI/Gigabyte alnum) only when the original string itself is a placeholder; otherwise mirror the original's pattern.
- **Type 17 memory device:** patch serial number (offset `0x18` string index, length permitting), part number (`0x1A`), and asset tag if present, using the same length/pattern-preserving policy. This covers `Win32_PhysicalMemory.SerialNumber` without a driver.
- **Type 11 OEM strings / type 0 BIOS strings:** optional; only if needed for a chosen profile. Do not alter manufacturer/product/version blindly; serial/UUID consistency with those fields matters.
- **CHID/CHID gating:** only regenerate `ComputerHardwareIds` if the SMBIOS patch succeeded (`result.structures > 0` and write succeeded). Generate UUIDv5-shaped entries (`version` nibble 5, RFC 4122 variant), preserve the observed entry count (or use a sensible fixed count if missing), and derive each from a hash of the patched system/board UUID + serial + an internal namespace so repeated spoofs are deterministic for a given state. If deletion/regeneration by Windows can be verified on a test VM, prefer deleting the cached value over fabricating it. Do not use random v4.
- **Checksum note:** the `RawSMBIOSData` registry blob has no per-table checksum. The SMBIOS entry point (outside this blob) has checksums, and EDID/GPT have checksums/CRC32; if spectre ever generates a full table/EFI blob or edits EDID/GPT, those integrity fields must be recomputed. For same-length in-place string/UUID edits in `SMBiosData`, structural validation is the right invariant; adding a fake checksum field would be wrong.

**Safe without admin:** yes for pure validator/patch tests; live `SMBiosData` write needs admin and a reboot.

### 5. (P1) Refactor traces into categories and close the high-value gaps

**Problem:** F15 and the gap list in section 6.

**Files and sketch:** new `src/traces.cpp/.hpp`; update `src/spoofer.cpp` `cleanTraces` into a thin wrapper; update `src/main.cpp` usage/profiles; update `src/gui.cpp` checkboxes; tests with fake FS.

Recommended category defaults:

| Category | Default | Admin? | Notes |
|---|---|---|---|
| `temp` (user Temp, Windows Temp), `prefetch`, `d3dscache`, `crashdumps`, `wer_user`, `recent`, `thumbcache` | On with `traces` | Mixed (system dirs admin) | Existing coverage; keep. |
| `network_history` (NetworkList + DNS/ARP flush) | On with `traces` | Admin for HKLM | Existing; document not restorable. |
| `shell_history` (RunMRU, RecentDocs, UserAssist, MountPoints2, BAM) | On with `traces` | Admin for BAM/UserAssist system parts | Existing; make per-target counts. |
| `event_logs` | **Off**; explicit `--event-logs` / GUI opt-in | Admin | Clearing logs creates "log cleared" events (System 104 / Security 1102) and is itself a forensic indicator. If offered, enumerate channels with `EvtOpenChannelEnum`/`EvtClearLog` rather than only Application/System; still skip Security unless explicitly requested and privileged. |
| `ps_history`, `jumplists`, `shellbags`, `typed_paths`, `comdlg_mru`, `mui_cache` | On with `traces` (current user, low risk) | No | `ConsoleHost_history.txt`, `Recent\AutomaticDestinations|CustomDestinations`, `HKCU\...\Shell\BagMRU|Bags`, `ShellNoRoam`, `TypedPaths`, `ComDlg32\OpenSavePidlMRU|LastVisitedPidlMRU`, `MuiCache`. |
| `setupapi` | On with `traces` | Admin | `C:\Windows\INF\setupapi.dev.log`, `setupapi.setup.log`, `setupapi.app.log`; device-install history with serials. |
| `wer_machine`, `minidump`, `livekernel` | On with `traces` | Admin | `C:\ProgramData\Microsoft\Windows\WER`, `C:\Windows\Minidump`, `LiveKernelReports`, `MEMORY.DMP`. |
| `inet_cache` | Optional | No | `%LOCALAPPDATA%\Microsoft\Windows\INetCache`, `INetCookies`, `WebCache`, `Feeds`, `Nvidia\GfeSDK`; privacy rather than HWID. |
| `recycle_bin`, `windows_old` | **Off**; "deep clean" only | Admin | Use `SHEmptyRecycleBinW` (shell32 already linked) and Disk Cleanup/Storage Sense for `Windows.old`; do not raw-delete `Windows.old` by default. |
| `amcache`, `srum`, `appcompatcache` | **Off**; experimental/deep | Admin | Locked live (`Amcache.hve` 7.3 MB, `SRUDB.dat` 38 MB on host). Use `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` or offline servicing only; document risk. `AppCompatCache` registry value can be cleared, but test on a VM first. |
| `all_users` | Optional | Admin | Current code only cleans the current user's HKCU/`%LOCALAPPDATA%`/`%APPDATA%`; other profiles remain. Enumerate `C:\Users\*` for file caches and document that HKU hives need loading/offline handling. |
| USN journal / shadow copies / `MountedDevices` / `System Volume Information` | **Never default** | Admin/SYSTEM | Destructive and out of scope for an HWID utility; leave to dedicated cleanup tools. |

Also:
- Add a path guard (`isSafeTraceTarget`) that refuses roots, `C:\Windows\System32`, `C:\ProgramData\Spectre`, the exe directory, and any path not under an explicitly allowed root. Tests should cover traversal/short-path-ish inputs and empty env vars.
- Never delete directories recursively for user dirs; remove files only, count failures, and do not abort the whole walk on the first access-denied file.
- Add a "trace plan" preview to GUI showing category, file count, admin requirement and "not restorable" warning before cleaning.

**Safe without admin:** code/tests yes; runtime mixed: current-user categories can run non-admin, system/HKLM/event-log categories need admin.

### 6. (P1) MAC: preserve real OUI, filter virtual adapters, map to class keys, and handle re-enumeration

**Problem:** F9 and consistency issues.

**Files and sketch (`src/spoofer.cpp`, new `src/net.hpp/.cpp` or pure helpers in `util`):**
- Read active adapters with `GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, ...)` from `iphlpapi.dll` (add `iphlpapi.lib` or load dynamically to keep the link list unchanged; reading is safe without admin). Match `AdapterName` (`{GUID}`) to the NIC class key's `NetCfgInstanceId` (`HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-...}\NNNN`). This maps class keys to real adapters and avoids assigning one adapter's MAC to another.
- `deriveMac(originalMac, rng)`:
  - If the original is a physical/global unicast MAC (U/L bit 0, I/G bit 0), keep the first 3 bytes (vendor OUI) and randomize the last 3 bytes; clear multicast and keep U/L 0.
  - If the original is already locally administered (virtual/VM/randomized), keep the LAA pattern and randomize the suffix.
  - Never emit all-zero, broadcast, multicast, or the original MAC; avoid collisions across generated NICs.
- Skip virtual/non-physical adapters by default: descriptions containing `WAN Miniport`, `Virtual`, `VMware`, `Hyper-V`, `VirtualBox`, `Loopback`, `TAP-`, `VPN`, `Bluetooth`, `Wi-Fi Direct`, `Kernel Debug`, `Npcap`, plus `*IfType` not in Ethernet (6) / IEEE 802.11 (71) where available. Put the filter in a pure `shouldSpoofNic(const NicInfo&)` helper.
- Keep writing `NetworkAddress` as 12 uppercase hex digits (`REG_SZ`) at the class key; that matches the documented keyword format. Do not set it on adapters that do not expose the keyword or where the driver ignores it; report skipped with reason.
- Do not expect the active MAC to change until the adapter restarts. Offer an optional explicit "Restart adapters" action (e.g., `Restart-NetAdapter` via PowerShell or `SetupDi`/NDIS restart, with a warning that network drops) rather than doing it silently. In `--list`/GUI, show both the registry override and the current `GetAdaptersAddresses` MAC so the before-reboot mismatch is visible.
- ARP/DNS: keep flushing caches; a user-mode process cannot reliably spoof live ARP entries without a driver. Document that.

**Safe without admin:** reading adapters and pure MAC/filter tests yes; writing class keys/restarting adapters needs admin (and restart affects connectivity).

### 7. (P1) Make backup/restore crash-safe and privacy-conscious

**Problem:** F11.

**Files and sketch (`src/backup.cpp/.hpp`, `src/spoofer.cpp`):**
- Save atomically: write `backup.json.tmp` in the same directory, flush/close, then `MoveFileExW(tmp, final, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`; keep one previous good backup as `backup.json.bak` if desired.
- Change `loadOrCreate` to return a status (`Missing`, `Loaded`, `Corrupt`) and never silently reset a corrupt file. `runRestore` on `Corrupt` must fail with a clear message and leave the file in place for recovery; `runSpoof` must not overwrite it.
- Write a pre-change backup before the first write (or save incrementally/atomically after each target) so a crash between write and final `backup.save()` does not leave unrecoverable changes.
- Do not store `DigitalProductId` once it is removed from the spoof set. For remaining sensitive values (original SMBIOS, boot sector), tighten ACL on `%ProgramData%\Spectre` and `backup.json` to Administrators + SYSTEM only (explicit DACL via `SetNamedSecurityInfoW`/`SetSecurityInfo`, admin). Default `ProgramData` inheritance can leave files readable to standard users.
- `clearRestored`: current behavior renames the original snapshot to `backup-restored-<timestamp>.json`, preserving original identifiers on disk. Add a `--keep-backup` option (default: delete/shred the restored snapshot, or at least document the retained copy) and let GUI choose "Remove backup after restore" with a clear note.
- Restore safety: before writing a boot sector back, verify the volume is still NTFS, signature is `55 AA`, and the current sector matches either the spoofed sector recorded or the original backup (avoid restoring a stale sector after repartitioning/Windows upgrades). If mismatch, skip and report.
- Restore status: if any item fails, keep the backup and mark which items remain; do not report success and archive the snapshot.

**Safe without admin:** pure JSON/records/atomic-plan tests yes; real `%ProgramData%` writes/ACL changes need admin.

### 8. (P2) GUI visual/UX overhaul with native owner-draw (no ImGui)

**Problem:** F12 plus the plain look and limited feedback. Detailed implementation is in section 7.

**Files and sketch (`src/gui.cpp/.hpp`):**
- Layout: header (title/version, elevation badge, backup/reboot badges), left profile cards, right detail chips/options, bottom preview table + colored log, action bar with primary/secondary buttons and confirmation.
- Palette and fonts as in section 7; DPI-aware scaling; resizable layout; `Segoe UI` + `Consolas`.
- Owner-draw `LISTBOX` for profile cards, `ListView` report for the plan/preview table, owner-draw `LISTBOX` or RichEdit for colored log, ownerdraw buttons/checkbox. Dynamic load `dwmapi.dll`/`uxtheme.dll` for dark title bar/scrollbars; keep `gdi32/user32/comctl32` only at link time.
- Worker thread + progress state, disabled controls during work, copy/save log, "Save current options as profile" dialog, "Restart now" prompt after a successful run.
- Pure helpers in `gui.hpp` for tests: `guiPlanRows(plan)`, `guiLogLevel(line)`, `guiConfirmText(...)`, `guiProfileCards(...)`, `guiSummaryText(...)`, `guiActionState(...)`.

**ImGui verdict:** do not vendor ImGui for this utility. It adds ~20k+ lines plus a platform/renderer backend (Win32 + DX11/OpenGL) and requires a graphics device/swap chain; it does not give native accessibility, tab order, IME, high-contrast behavior or a native title bar for free; font/DPI setup is extra work; and it weakens the "one small native exe, system DLLs only" property. Plain owner-draw GDI is a few hundred lines, stays accessible via real Win32 controls, and can look modern with a disciplined palette, rounded cards and good spacing/spacing/state feedback. If richer vector drawing is ever needed, dynamic-loaded Direct2D/DirectWrite is a more native step than ImGui.

**Safe without admin:** code/build/UI testing yes; live actions need admin.

### 9. (P2) Volume and disk: clean read path, 4Kn/FAT/exFAT, and explicit raw-disk safety

**Problem:** F10 and limited filesystem coverage.

**Files and sketch (`src/spoofer.cpp`, new `src/volume.hpp/.cpp` for pure parsing):**
- Split read and write handles: `readVolumeInfo` uses `GENERIC_READ`; write path opens with write access only when actually applying. `printVolumeSerials` uses `GetVolumeInformationW` (works without raw-volume access and reflects the OS-cached serial) and optionally shows raw boot-sector serial when accessible. `--list` should work as a standard user.
- Query bytes per sector with `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` instead of assuming 512; read/patch the first logical sector (512 or 4096) and update the `0x48` serial for NTFS. Backup the full logical sector, not just 512 bytes, and verify with an aligned re-read.
- Add pure `parseBootSector` / `patchBootSectorSerial` supporting NTFS now, FAT12/16 (`0x27`), FAT32 (`0x43`), exFAT (`0x64`) behind a filesystem-offset table; if verification fails, skip rather than guess. Keep `55 AA` signature checks for NTFS/FAT; exFAT has `55 AA` at the end of the boot sector as well.
- Do not attempt live GPT disk/partition GUID or MBR disk-signature edits in the default path. Those require raw disk writes and, for GPT, recomputing the header CRC32 and partition-entry-array CRC32; a corrupt GPT is a boot-loss risk. If added at all, make it an explicit advanced option with full-table backup and VM testing first.
- Tighten the physical-drive fallback: prefer `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` before writing through the physical disk, flush and re-read; if the volume cannot be locked, report failure rather than risk a torn boot sector. Document that BitLocker/other filters may block raw writes.
- Display cache caveat: `GetVolumeInformationW` may show the old serial until reboot; `--list` should show raw vs cached when both are available.

**Safe without admin:** pure boot-sector parser/patch tests yes; live raw volume writes need admin and should not be exercised in unit tests.

### 10. (P1/P2) Introduce a structured plan, expand pure tests, and centralize version/metadata

**Problem:** F14/F15 and testability; GUI preview table needs structured data, not report strings.

**Files and sketch:**
- New `src/plan.hpp/.cpp`:
  - `enum class ChangeKind { Registry, Smbios, Volume, Mac, Hostname, Trace };`
  - `enum class ChangeState { Planned, Applied, Skipped, Failed };`
  - `struct ChangeItem { ChangeKind kind; std::wstring target; std::wstring current; std::wstring next; std::wstring detail; ChangeState state; bool requiresAdmin; bool requiresReboot; };`
  - `struct SpoofPlan { std::vector<ChangeItem> items; bool dryRun; };`
  - `buildSpoofPlan(const SpoofOptions&)` reads state and produces items without writing; `applySpoofPlan(plan, Backup&, TraceFs&)` writes; `runSpoof` becomes a thin composer for CLI compatibility and keeps `SpoofReport::applied/skipped/failed` strings for existing tests.
- `src/version.hpp` (or `app.hpp`): `inline constexpr char kSpectreVersion[] = "1.2";` used by `main.cpp` banner/usage, GUI title, README generation checks; add tests for `bannerText()` containing the version.
- `src/config.cpp`: extract pure `parseProfileLines(const std::string&)` and `formatProfileLines(const std::vector<ProfileEntry>&)`; keep file I/O wrappers. Tests run in memory with no `ProgramData` writes.
- `tests.cpp`: add the cases in section 8; update `testProcessorId` expectations; add a fake `TraceFs`; add deterministic seeded RNG injection to generators if practical. Keep `tests.bat` admin-free.
- New `.cpp` files must be added to both `build.bat` and `tests.bat` compile lists.

**Safe without admin:** yes, completely.

## 6. Coverage gap matrix (what to add vs leave alone)

Legend: **Y** covered, **P** partial, **N** not covered, **K** kernel-only (out of scope for user mode), **D** dangerous/not recommended default.

| Identifier / artifact | spectre 1.2 | Common reference / location | Recommendation |
|---|---|---|---|
| `MachineGuid`, `HwProfileGuid`, `ProductId`, `SQMClient\MachineId` | Y (shape fixes needed) | `HKLM\SOFTWARE\Microsoft\Cryptography`, `SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001`, `Windows NT\CurrentVersion`, `SQMClient` | Keep; apply per-value shape policy. |
| `SusClientId`, `SusClientIdValidation` | P (wrong type/shape) | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` | Plain unbraced `SusClientId`; preserve/delete binary validation; never write REG_SZ. |
| WindowsUpdate `AccountDomainSid`, `PingID` | N | Same key; btbd/hwid spoofs them | Add as only-if-exists GUID-shaped values, with tests; low risk. |
| `Dhcpv6DUID` | N | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters` | Add binary random same-length (DHCPv6 DUID identifies host to IPv6 DHCP); preserve type. |
| `DigitalProductId`, `DigitalProductId4` | N should not spoof | `Windows NT\CurrentVersion`; btbd touches them | **Do not spoil by default**; activation risk and 164-byte vs 15-byte anomaly. |
| `InstallTime`, `InstallDate`, `BuildGUID`, `BuildLab`, `BuildLabEx` | N | `Windows NT\CurrentVersion`; btbd | Optional privacy profile; changing build strings can look fake and break update logic; lower priority. |
| `SQMClient\WinSqmFirstSessionStartTime`, `DiagTrack` timestamps/cache | N | `SQMClient`, `DiagTrack` | Optional telemetry cleanup, not core HWID. |
| `ComputerHardwareIds` / `ComputerHardwareId` | P (v4, wrong count) | `SYSTEM\CurrentControlSet\Control\SystemInformation` | Version-5-shaped deterministic set, preserve count, gate on SMBIOS success; or verify delete/regenerate. |
| SMBIOS type 1/2/3 UUID/serials/asset tags | Y (shape issue) | `SMBiosData` | Keep; validate and preserve OEM charset pattern. |
| SMBIOS type 4 processor ID | P (bad random) | Same | Remove from default; never randomize raw CPUID. |
| SMBIOS type 17 memory serial/part/asset | N | Same; `Win32_PhysicalMemory` | Add length-preserving patch; good user-mode win. |
| SMBIOS type 11 OEM strings / type 0 BIOS | N | Same | Optional; avoid changing vendor/product/version without vendor consistency. |
| NTFS volume serial | Y | Boot sector `0x48` | Keep; split read/write path, support 4Kn and FAT/exFAT offsets. |
| Volume/partition GUID, GPT disk ID, MBR disk signature | N | Kernel references randomize GPT `DiskId`/`PartitionId` | **Do not default**; raw disk + CRC32 update, high boot-risk. Advanced VM-tested option only. |
| Disk firmware/ATA/NVMe serial, SMART | N (K) | Kernel references hook storage IOCTLs; btbd, mutante, EASY | Document as kernel-only limitation; do not fake in registry. |
| MAC `NetworkAddress` | Y (LAA) | NIC class key; btbd/EASY/wxxz975 | Preserve OUI, filter virtual, map by `NetCfgInstanceId`, restart/reboot hint. |
| ARP table / DNS cache | P (flush only) | Kernel references hook ARP/NSI; btbd, EASY | Flush is honest; live ARP spoof needs kernel. |
| GPU serial/UUID (NVIDIA SMIL, PCI) | N (K) | EASY `IOCTL_NVIDIA_SMIL`, wxxz975, btbd | Out of scope; registry-only fake creates mismatch. |
| GPU registry metadata (`NVIDIA Corporation\Global\ClientUUID`, `PersistenceIdentifier`, `ChipsetMatchID`, class `UserModeDriverGUID`, `_DriverProviderInfo`) | N | btbd/hwid | Optional registry-only cosmetic cleanup; verify it does not break drivers; low priority, not a reliable GPU ID spoof. |
| TPM EK / WindowsAIKHash / ODUID RandomSeed | N (K/D) | btbd touches `TPM\WMI` and `TPM\ODUID` | TPM keys/Windows Hello/BitLocker risk; do not default. Document TPM as out-of-scope. |
| Monitor EDID / `WmiMonitorID` | N (P possible) | `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\...\Device Parameters\EDID` | Optional experimental: registry-cached EDID only, recompute 128-byte block checksums (and extension blocks) if editing; physical monitor still differs until re-enumeration. Low priority. |
| USBSTOR / USB device history | N | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`; btbd touches enum roots | Do not rename live device enum keys; optional cleanup of history logs; active USB serial is kernel/device-side. |
| EFI NVRAM / `GetSystemFirmwareTable` live copy | N (K) | EFI variables, firmware table | Out of scope for user mode; show live vs cached mismatch instead of pretending. |
| Hostname DNS / NetBIOS / ActiveComputerName | P (DNS only) | `SetComputerNameExW`, `ComputerName` keys | Set both DNS hostname and NetBIOS (if desired) or clearly label DNS-only; reboot notice. |
| Event logs | P (Application/System only, default on) | `wevtapi`/`wevtutil`; btbd stops WMI, etc. | **Off by default**; opt-in with warning that clearing leaves 104/1102 events. |
| Temp/Prefetch/D3DSCache/CrashDumps/WER user/Recent/thumbcache | Y | Existing | Keep; add per-category counts. |
| SetupAPI logs | N | `C:\Windows\INF\setupapi*.log`; btbd | Add high priority; device install history contains serials. |
| PowerShell history, Jump Lists, ShellBags, TypedPaths, ComDlg MRU, MuiCache | N | `%APPDATA%`, `HKCU\...Explorer`, `HKCU\Software\Microsoft\Windows\Shell` | Add current-user low-risk categories. |
| Machine WER, Minidump, LiveKernelReports, MEMORY.DMP | N | `ProgramData\Microsoft\Windows\WER`, `C:\Windows\Minidump`, etc.; btbd deletes WER | Add admin category. |
| Recycle Bin, `Windows.old` | N (D) | `C:\$Recycle.Bin`, `C:\Windows.old`; `SHEmptyRecycleBinW` | Deep-clean only; use shell/Disk Cleanup APIs for `Windows.old`. |
| AmCache (`Amcache.hve`), SRUM (`SRUDB.dat`) | N (locked/D) | `C:\Windows\AppCompat\Programs`, `C:\Windows\System32\sru`; modern forensic sources | Do not delete live; optional next-reboot/offline deep clean with warnings. |
| AppCompatCache / ShimCache | N | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache` | Optional admin registry category; test on VM. |
| BAM | Y | `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\*` | Keep; BAM/DAM variants may differ across builds; enumerate. |
| `MountedDevices`, `Dfrg\Statistics`, `BitBucket`, `MountPoints2` | P (`MountPoints2` only) | btbd deletes several; dangerous | Keep `MountPoints2`; avoid `MountedDevices`/BitBucket default deletes (drive-letter/Explorer impact). |
| `System Volume Information` indexer files, USN journal, shadow copies | N (D) | btbd deletes / `vssadmin delete shadows` | Explicitly do not include; destructive, outside HWID tool scope. |
| `NetworkList` profiles/signatures | Y | Existing | Keep, but mark not restorable and user-visible. |
| Backup/restored snapshot files, `%ProgramData%\Spectre` | N/A (tool artifacts) | `backup.json`, `backup-restored-*.json`, `profiles.txt` | Restrict ACL, remove secrets, offer cleanup; don't leave old snapshots by default. |

## 7. GUI/UX design and implementation hints

### 7.1 Target layout

```
+--------------------------------------------------------------------------+
| spectre 1.2     [elevated]  [reboot required: yes/no]                    |
| Profile cards (left, scrollable)          Selected profile / options     |
|  +----------------------+                 [registry] [SMBIOS] [volume]   |
|  | full      builtin    |                 [MAC] [hostname] [traces]      |
|  | registry SMBIOS ...  |                 [x] Dry run   [Save as profile] |
|  +----------------------+                                                |
|  | stealth   builtin    |                 Preview table (ListView)        |
|  +----------------------+                 Category | Target | Before | After|State|
|  | mine      custom     |                                                |
|  +----------------------+                 Log (colored, mono)              |
|                                           + Copy  + Save log               |
| [Spoof now] [Preview] [Clean traces] [Restore backup] [Elevate] [Close]  |
+--------------------------------------------------------------------------+
```

- Default to the safest useful profile (`stealth` or `quick`) and remember the last selection only if it is a custom profile; never remember a prior "Spoof now" as one-click default without confirmation.
- Primary button is the only accent-filled button. Destructive buttons (`Clean`, `Restore`) use a secondary/outline style with danger hover color. `Restore` is enabled only when a backup exists; `Clean` and `Spoof` disabled until elevation if destructive actions require it (or trigger the elevator prompt).
- Status line should say `Reboot required: SMBIOS / volume / hostname / MAC`, and `Backup: present/missing + path`.
- After a successful non-dry run, show a modal/inline prompt: "Reboot now / Later"; never silently reboot.

### 7.2 Palette and typography

| Token | Hex | Use |
|---|---|---|
| `bg` | `#0F1115` | Window background |
| `surface` | `#171A21` | Cards, panels, inputs |
| `surface2` | `#1F2430` | Hover, selected card |
| `border` | `#2A2F3A` | Dividers, card outline |
| `text` | `#E6E9EF` | Primary text |
| `muted` | `#8B93A1` | Secondary/help text |
| `accent` | `#4F8CFF` | Primary action, selected bar, focus |
| `success` | `#3FB950` | Applied/OK log lines |
| `warning` | `#D29922` | Skipped/warnings, reboot-required |
| `danger` | `#F85149` | Failed/destructive |

Fonts: `Segoe UI` 10pt (UI), `Segoe UI Semibold` 12-14pt (titles/cards), `Consolas` 9.5pt (log, identifiers, paths). Create fonts with `CreateFontW(-MulDiv(pointSize, dpi, 72), ...)` and recreate on `WM_DPICHANGED`; do not use `DEFAULT_GUI_FONT` for a polished UI.

### 7.3 Win32 owner-draw notes (dependency-free)

- **Dark frame/title:** dynamically load `dwmapi.dll`; call `DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE (20; 19 on older Win10), &BOOL, sizeof)` and, on Win11 22H2+, `DWMWA_CAPTION_COLOR (35)` with `COLORREF`. Check return codes and build number; fall back silently on older Windows.
- **Scrollbars/controls:** dynamically load `uxtheme.dll`; `SetWindowTheme(control, L"DarkMode_Explorer", nullptr)` for ListView/ListBox/Edit scrollbars. For combo/edit backgrounds, handle `WM_CTLCOLORSTATIC`, `WM_CTLCOLOREDIT`, `WM_CTLCOLORLISTBOX`, `WM_CTLCOLORBTN`, returning a `CreateSolidBrush(bg/surface)` and `SetBkColor`/`SetTextColor` in `WM_CTLCOLOR*`; call `SetBkMode(hdc, TRANSPARENT)` for labels.
- **Buttons/checkbox:** use `BS_OWNERDRAW` (or `BS_AUTOCHECKBOX` with `BS_OWNERDRAW` equivalent via `BS_OWNERDRAW` + `BM_SETCHECK`/`BM_GETCHECK`) and handle `WM_DRAWITEM`: draw background (`FillRect` or `RoundRect`), border, text, focus rect (`DrawFocusRect`), hover/pressed via `TrackMouseEvent(TME_LEAVE)` + `WM_MOUSEMOVE`/`WM_MOUSELEAVE`; disabled grey state. Keep `WS_TABSTOP` and `BS_DEFPUSHBUTTON` on the primary button; `IsDialogMessageW` already provides tab/space/enter navigation.
- **Profile cards:** use a `LISTBOX` with `LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | WS_VSCROLL | WS_TABSTOP`; set `LB_SETITEMHEIGHT` to card height (`MulDiv(74, dpi, 96)`). Store the profile index in item data (`LB_SETITEMDATA`) rather than parsing display text; handle `WM_MEASUREITEM` and `WM_DRAWITEM` (`ODS_SELECTED`, `ODS_FOCUS`, `ODS_DISABLED`). Draw a rounded card (background, 1px border, accent left bar when selected), name + `builtin`/`custom` badge, description, and chips (`DrawTextW` with `DT_END_ELLIPSIS`). This keeps keyboard navigation, scroll and accessibility basics of a real listbox. A custom `ProfileCardList` window is an option if you need animation; it costs manual focus/keyboard/accessibility handling.
- **Preview table:** `ListView` in report mode (`LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP`), `LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES`; columns `Category`, `Target`, `Current`, `New`, `State`. Handle `NM_CUSTOMDRAW`: `CDDS_PREPAINT` -> `CDRF_NOTIFYITEMDRAW`; `CDDS_ITEMPREPAINT` -> `CDRF_NOTIFYSUBITEMDRAW`; `CDDS_SUBITEM | CDDS_ITEMPREPAINT` -> set `clrText`/`clrTextBk` by state and return `CDRF_NEWFONT`. `CDRF_NEWFONT` is needed if you change `clrText`; set `LVM_SETEXTENDEDLISTVIEWSTYLE` after creation. Populate via `LVM_INSERTITEM`/`LVM_SETITEMTEXT` from `guiPlanRows(plan)`; never display secret bytes (show `DigitalProductId` as skipped, not its content).
- **Colored log:** simplest robust option is an owner-draw `LISTBOX` (`LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOSEL | WS_VSCROLL | WS_VSCROLL`) backed by `std::vector<LogEntry>{level, text}`; draw a colored bullet (`Ellipse`) + text in `WM_DRAWITEM`, use `LB_ADDSTRING` for the text and store the index as item data, auto-scroll with `LB_SETTOPINDEX`. Add **Copy log** (`OpenClipboard`/`EmptyClipboard`/`SetClipboardData(CF_UNICODETEXT)`) and **Save log** (`GetSaveFileNameW`, comdlg32 if linked; or write to a default path to avoid adding comdlg32—`GetSaveFileNameW` is in comdlg32.dll; link or use a simple path prompt). Alternative: load `Msftedit.dll` at runtime and use `MSFTEDIT_CLASS` with `EM_SETCHARFORMAT` (`CFE_BOLD`, colors) for real rich text; it is present on Win10/11 but adds runtime class/lifecycle complexity. Recommend the owner-draw listbox for v1.
- **Rounded cards/flicker:** `RoundRect` with `CreatePen`/`CreateSolidBrush` and `SetBkMode(TRANSPARENT)` works with GDI only. For flicker-free custom controls, paint into a memory DC/bitmap and `BitBlt`; `WS_EX_COMPOSITED` on the top-level window is a quick alternative but can be slow with large logs. `NM_CUSTOMDRAW` ListView with `LVS_EX_DOUBLEBUFFER` handles its own flicker.
- **DPI:** call `SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)` dynamically from `user32.dll` (fallback `SetProcessDPIAware`), use a `scale(px, dpi)` helper, set initial window size scaled by `GetDpiForSystem()`, handle `WM_DPICHANGED` (`SetWindowPos` with suggested rect, recreate fonts, reposition children with `DeferWindowPos` or `MoveWindow`), and scale `ListView` row height/column widths and listbox item height. Without this, 125%/150% scaling looks blurry or clips.
- **Common Controls v6/dark-aware visuals:** embed a manifest dependency via `#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")` in `gui.cpp` (or a manifest resource); this gives modern ListView/scrollbar behavior and works with `SetWindowTheme`. DPI awareness can be set at runtime, so no `.rc`/`rc.exe` build step is required.
- **Worker thread:** create `std::thread` after disabling controls; pass `HWND`, options and a `std::shared_ptr<Backup>` or move-only context; on completion `PostMessageW(hwnd, WM_APP_DONE, reinterpret_cast<WPARAM>(result.release()), 0)`; in `WM_APP_DONE`, `std::unique_ptr<Result> result(reinterpret_cast<Result*>(lp));` update log/table/status. On `WM_DESTROY`, signal cancel/close and `join` if joinable before deleting state. Show an indeterminate progress bar (`PROGRESS_CLASS`, `PBS_MARQUEE`) or a simple status line; do not call `runSpoof` from the UI thread.
- **Confirmation/modal:** `MessageBoxW` with `MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2` is the lowest-cost safe path; for a dark custom modal, use `DialogBoxIndirectParamW` with an in-memory `DLGTEMPLATE`/`DLGITEMTEMPLATE` and the same owner-draw helpers. Include: profile name, chips, backup state, `N files will be deleted`, hostname change, reboot requirement, and a "I understand this changes system identifiers" checkbox; default button is Cancel.
- **Custom profiles in GUI:** add a "Save as profile" button opening a small modal with name edit + checkboxes + description; call `saveCustomProfile`; validate via the existing 24-char `[A-Za-z0-9_-]` rule and show inline error. `Refresh profiles` should keep selection by name, not reset to index 0. Test pure validation/formatting without opening dialogs.

### 7.4 ImGui evaluation

Do not add ImGui. Reasons in section 5 item 8: vendored code size, graphics backend, no native accessibility/IME, DPI/font setup, and loss of the "one native exe with system DLLs only" property. A native owner-draw dialog is sufficient for the handful of controls and can be tested through pure formatting helpers.

## 8. Tests that run without admin or live system changes

The existing `tests.cpp` pattern (pure helpers, `CHECK` macro, no registry/disk) is the right base. Add test seams and deterministic inputs; never call `runSpoof`, `runRestore`, `cleanTraces`, `regWrite`, `CreateFileW(\\.\...)`, or `SetComputerNameExW` in unit tests. Use injected fakes for filesystem/registry/trace operations and seeded RNG for deterministic cases.

### 8.1 Test cases

| # | Helper/API under test | Cases | Admin needed |
|---|---|---|---|
| 1 | GUID formatters/`randomGuidEx` | plain vs braced, upper vs lower, length 36/38, version 4 nibble, RFC 4122 variant, no braces for `MachineGuid`/`SusClientId`, braces for `HwProfileGuid`/`SQM`; two calls differ | No |
| 2 | Product ID templates | preserve known prefix/suffix style; length 23; hyphen positions; digits only in numeric blocks; reject/avoid random unknown channel prefixes; `Setup\Pid` template preservation | No |
| 3 | CHID generator | version nibble `5`, RFC 4122 variant, braces/uppercase, deterministic for same patched SMBIOS tuple, different for different tuple, count preserved (e.g. 10), no v4 | No |
| 4 | `validateSmbiosTable` | valid minimal table; truncated header/table; `Length` beyond blob; structure len < 4; structure extends past end; missing double-NUL; missing type 127; string index out of range; trailing bytes after 127; all-zero/all-FF UUID replaced with valid v4; type 17 serial patched same length | No |
| 5 | `randomSerialLike` | all-digit stays digits; uppercase/lowercase classes preserved; hyphens/underscores/spaces keep positions; length identical; OEM placeholders become plausible patterns; never empty/whitespace-only | No |
| 6 | MAC helpers | preserve OUI for global unicast original; clear multicast bit; keep LAA for LAA original; never all-zero/broadcast; suffix changes; no collision across generated NICs; `shouldSpoofNic` filters WAN Miniport/Virtual/TAP/Bluetooth/VMware and accepts Intel Ethernet/Wi-Fi | No |
| 7 | Boot-sector parser/patcher | synthetic 512-byte NTFS sector extracts OEM/serial/`55 AA`; rejects non-NTFS and bad signature/short buffer; `patchBootSectorSerial` changes only `0x48..0x4B`; 4096-byte (4Kn) buffer patch preserves every other byte; FAT12/16 (`0x27`), FAT32 (`0x43`), exFAT (`0x64`) offsets if added | No |
| 8 | Registry value policy | input snapshot with `SusClientIdValidation` REG_BINARY -> skip/delete/preserve, never REG_SZ; `DigitalProductId` -> skip-by-default; missing only-if-exists -> skip; `MachineGuid` -> plain; `ProductId` -> template; dry-run plan contains no `Write` action | No |
| 9 | Profile parser/formatter | round-trip built-ins/customs; comments/blank lines; CRLF and LF; invalid name/flags rejected; builtin collision rejected; description with `|` handling; no file access | No |
| 10 | Backup records/JSON | first snapshot wins for registry/boot sector/hostname; missing value stored as type 0; hex round-trip; `parseBackup` distinguishes missing/loaded/corrupt; corrupt backup is not overwritten or archived; restore plan deletes type 0 and writes original type/bytes | No |
| 11 | Trace planner/fake FS | dry-run plan never calls `removeFile`/registry delete/`clearEventLog` (regression for F1); category selection; admin flags; path guard rejects root/system/ProgramData\Spectre/exe dir/empty; fake FS removal counts and failed-file handling; `event_logs` off by default | No |
| 12 | GUI pure helpers | `guiSummaryText` with dry-run checkbox state; `guiPlanRows` columns/order/state mapping; `guiLogLevel` maps `+`/`.`/`!`/`i` prefixes to success/skip/fail/info; `guiConfirmText` includes profile, trace count, hostname flag, backup/reboot; `guiProfileCards` labels/chips/custom badge; action enablement matrix | No |
| 13 | Hostname helper | `DESKTOP-` + 7 chars, length 15 (NetBIOS limit), valid charset, DNS validity; `isValidNetBiosName` boundaries; no `SetComputerNameExW` call | No |
| 14 | Version/banner | `bannerText()` contains `kSpectreVersion`; usage contains `--dry-run` and profile names | No |
| 15 | Trace current-user plan | with fake env/paths, PSReadLine/JumpLists/ShellBags targets are planned only when files/keys exist; no real `%APPDATA%`/HKCU access | No |

### 8.2 Test hygiene

- Keep tests deterministic: inject a small `Rng` interface or seedable generator instead of calling `BCryptGenRandom` in helpers; keep one non-determinism smoke test for production RNG if desired.
- Keep `tests.cpp` free of `CreateWindowExW`/`HWND` creation; test GUI text/state helpers only. Compiling `gui.cpp` already links `user32`/`gdi32`/`comctl32` and passes in `tests.bat` without a desktop session.
- When adding `traces.cpp`/`net.cpp`/`volume.cpp`/`plan.cpp`, add them to both `build.bat` and `tests.bat` compile lines.
- Update existing `testProcessorId` after type 4 policy changes: assert type 4 bytes are unchanged by default (and optionally test an explicit opt-in derived mode separately).
- Fuzz the SMBIOS parser with a few malformed/truncated buffers (pure vectors); no external fuzzing framework needed.
- Fake `TraceFs` should record calls and allow injecting failures (`removeFile` returns false) so the report distinguishes skipped/failed per target.

## 9. Suggested implementation sequence

1. **Safety PR (P0):** dry-run trace guard + `TracePlan` seam + fake FS regression; GUI checkbox/action fix; confirmation; backup write-ahead. No new coverage yet.
2. **Registry contract PR (P0/P1):** GUID formats, SusClientIdValidation/DigitalProductId policy, ProductId templates, policy tests.
3. **SMBIOS/CHID PR (P1):** validator, type 4 removal/opt-in, serial pattern, type 17, CHID v5/gating, update tests.
4. **Trace coverage PR (P1):** category model, SetupAPI/PSReadLine/JumpLists/ShellBags/machine WER/minidumps; event logs opt-in; GUI trace options.
5. **MAC/volume PR (P1/P2):** OUI-preserving MAC + adapter mapping/filter; read-only volume path + 4Kn/FAT/exFAT parsing; raw-disk safety.
6. **Backup hardening PR (P1):** atomic save, corrupt-state handling, ACL, restore verification, remove-secret policy.
7. **GUI polish PR (P2):** dark owner-draw, cards, preview ListView, colored log, DPI, worker thread, profile save dialog, ImGui-free.
8. **Test/architecture PR (P2):** structured `SpoofPlan`, version constant, profile pure parser, additional tests; docs update (`README` what is not covered, reboot requirement, trace non-restorable, new flags).

Each PR can be built and unit-tested without admin; only VM/manual live checks need elevation and should be done in a disposable VM, never on the developer's primary machine.

## 10. Sources

All URLs accessed 2026-12-19.

- Repository source and README: `src/*.cpp`, `src/*.hpp`, `README.md`, `tests.cpp`, `build.bat`, `tests.bat` in this repo.
- [btbd/hwid](https://github.com/btbd/hwid) and its `User/main.c` / `Kernel/main.c` (artifact inventory; archived; README limitations).
- [FiYHer/EASY-HWID-SPOOFER](https://github.com/FiYHer/EASY-HWID-SPOOFER) (kernel disk/GUID/volume/SMART/GPU/NIC/ARP/SMBIOS surface; README).
- [SamuelTulach/mutante](https://github.com/SamuelTulach/mutante) (disk SATA/NVMe, SMART disable, SMBIOS 0-3; 2024 outdated note and rebuild-from-scratch advice).
- [wxxz975/HWIDSpoofer](https://github.com/wxxz975/HWIDSpoofer) (disk/NIC/SMBIOS/GPU; `winmgmt` restart note).
- [MmCopyMemory/temp-spoof](https://github.com/MmCopyMemory/temp-spoof) (author's WMI-only/not-undetected note).
- [Andarriel/AegisDriver](https://github.com/Andarriel/AegisDriver) (minimal SMBIOS-only kernel spoofer).
- [sr2echa/Monotone-HWID-Spoofer](https://github.com/sr2echa/Monotone-HWID-Spoofer) (script spoofer context).
- [GetSystemFirmwareTable (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable) (`RawSMBIOSData` header and raw SMBIOS access).
- [GetVolumeInformationW (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw) (volume serial vs physical media serial).
- [Keywords That Can Be Edited (Microsoft Learn)](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/keywords-that-can-be-edited) (`NetworkAddress` format, hyphens optional).
- [IOCTL_DISK_GET_DRIVE_GEOMETRY_EX (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_drive_geometry_ex) (logical bytes per sector/geometry).
- [RFC 4122](https://www.rfc-editor.org/rfc/rfc4122.html) (UUID variant/version, v4 random, v5 SHA-1 name-based; superseded by RFC 9562 for current UUID work).
- [DMTF SMBIOS standards](https://www.dmtf.org/standards/smbios) (DSP0134 reference specification; structure/string-set rules).
- Read-only host evidence collected 2026-12-19: registry value types/shapes, `ComputerHardwareIds` count/version, existence/sizes of `Amcache.hve`, `SRUDB.dat`, `setupapi.dev.log`, PSReadLine history, AppCompatCache/ShellBags/TypedPaths/GPU class keys. No host values are reproduced in full here.
