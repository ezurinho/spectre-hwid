# Trace research notes (round 19, version 1.89)

Date: 2026-12-23

This file lists the public sources read for the 1.84 to 1.89 trace cleanup
rounds, what spectre now clears, and what is left out on purpose.
All checks on this PC were read-only (key and folder counts only).

## 1.89 round (round 19)

Sources read for 1.89:

- `EACKernelReversal` `EAC_Complete_Spoofing_Guide.md`: USB device history
  (`Enum\USB`, `Enum\USBSTOR`, `MountedDevices`) is a low/medium trace; Amcache
  (`C:\Windows\AppCompat\Programs\Amcache.hve`) is a general execution trace and
  is locked while Windows runs.
- `jhon2f/fortnite-ac-reversal` `docs/42_hwid_fingerprinting.md`: USB/HID
  devices (VID/PID, serial, ContainerID, USB connection history) and monitor
  EDID are part of the peripheral fingerprint; the registry watchlist lists
  machine GUID keys and the EAC service keys.
- `elitedigitalforensics.com` "Windows Program Execution Forensics": Amcache.hve
  and `C:\Windows\System32\SRU\SRUDB.dat` record which programs ran.
- Microsoft Learn `MoveFileExW`: `MOVEFILE_DELAY_UNTIL_REBOOT` with a null
  target registers a file for deletion at the next reboot in
  `PendingFileRenameOperations`; needs an elevated process.
- Microsoft Learn `RegSaveKeyW` / `RegRestoreKeyW`: save and restore a whole
  key tree as a hive file; need `SeBackupPrivilege` / `SeRestorePrivilege`.
- Microsoft Learn `CM_Locate_DevNodeW`: tells if a device instance is connected
  right now (used to keep connected USB devices).
- `laptopjudge.com` "Windows Usb Device History (registry cleanup)" and
  `raspopov/USBOblivion`: remove only disconnected device instances, keep the
  parent keys, and back up the keys before deleting.
- `hwidspoofer.com/releases` v2.0.1.0: cleanup rotates the Windows Update client
  ID so the PC stops being correlatable through Windows Update. v1.7.0.5: the
  cleanup script clears the GraphicsDrivers EDID block.
- Microsoft Q&A and Ten Forums: `SusClientId` / `TraceId` under
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` are the Windows
  Update client ids; Windows makes new ones on the next update check.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `Enum\USB` + `Enum\USBSTOR` instances | 54 total, 37 not connected |
| `Enum\SWD\WPDBUSENUM` USBSTOR volume entries | 1 (not connected) |
| `C:\Windows\AppCompat\Programs\Amcache.hve` (+ `.LOG1` / `.LOG2` while Windows writes it) | 7,602,176 B |
| `C:\Windows\System32\sru` | 12 files, `SRUDB.dat` 38,207,488 B |
| `C:\Windows\SoftwareDistribution\Download` | 5 files |
| `WindowsUpdate` values `SusClientId`, `SusClientIdValidation`, `TraceId` | 3 values |
| `GraphicsDrivers\MonitorDataStore` | 2 subkeys (monitor serial keys) |
| `--audit` | `trace USB history` 38 old devices, `trace Amcache` 7 MB, `trace SRUM` 12 files, 37 MB, `trace Windows Update id` 3 entries, `trace Windows Update download` 5 files |

What 1.89 adds:

- `--clean --usb-history` (opt-in) removes the old USB device keys under
  `Enum\USB`, `Enum\USBSTOR` and the old USBSTOR volume entries under
  `Enum\SWD\WPDBUSENUM`. Connected devices stay. With `--quarantine` each removed
  key tree is saved as a `.hiv` file and `--quarantine-restore` puts it back.
- `--clean --reboot-delete` (opt-in) deletes `Amcache.hve` (+ logs) and the SRUM
  database files now when possible, or schedules them for the next reboot with
  `MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)`.
- `--clean` and `--traces` also clear `C:\Windows\SoftwareDistribution\Download`
  and the Windows Update client ids (`SusClientId`, `SusClientIdValidation`,
  `TraceId`). `--spoof` also rotates `TraceId`.
- `--clean --display-cache` also clears `GraphicsDrivers\MonitorDataStore`.
- Quarantine manifest version 1 gets an optional `keys` list; `--quarantine-list`,
  `--quarantine-restore` and `--quarantine-delete` handle saved key trees.

What 1.89 leaves out on purpose:

- Connected USB devices are never removed by `--usb-history`; the parent keys
  `Enum\USB` and `Enum\USBSTOR` stay.
- `MountedDevices`, `DeviceContainers` and `DeviceClasses` stay (drive letters and
  device containers are live system state).
- `C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db` (Windows
  Search index) stays: it is not a hardware id and a rebuild takes a long time.
- `C:\Windows\SoftwareDistribution\DataStore\DataStore.edb` (Windows Update
  history) stays; only the download cache is cleared.
- `PendingFileRenameOperations` is never cleared (Windows setup and updates use
  it; `--reboot-delete` only appends to it).
- Same as 1.84 to 1.88: SYSTEM.LOG1/2, pagefile, hiberfil, swapfile, Windows.old,
  event logs beyond Application and System, Appraiser, TelemetryController,
  Orchestrator, AppRepository, UserChoice, OpenWithProgids, Search settings,
  GameDVR settings, TPM quote key, EAC service settings and the `Security` blob,
  shadow copies, ReFS volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`.

## 1.88 round (round 18)

Sources read for 1.88:

- `docs.ducks-services.com` Game Ban Trace Cleaner guide: leftover folders under
  `ProgramData`, `AppData\Local`, `AppData\Roaming`, Temp and Prefetch after a
  game is removed.
- `semihcevik/hwidspoofer`: the user-mode part cleans registry traces tied to
  hardware info and driver mappings plus common tracking files.
- `tateware.com` "What is an HWID spoofer (2026)" and `hwidchange.com` "Best HWID
  spoofer (2026)": which identifiers anti-cheats collect and what user-mode tools
  can and cannot change.
- `skycheats.com` HWID spoofer guide and `cheat.bz` HWID spoofer 2026: hardware
  ban fingerprint parts (disk, SMBIOS, MAC, GPU, TPM, USB peripherals, registry
  traces).
- `aegischeats.com` HWID spoofer FAQ 2026: kernel vs user-mode limits.
- Microsoft Learn and PDQ: loading another user's `NTUSER.DAT` with `RegLoadKey`
  under `HKEY_USERS` and unloading it with `RegUnLoadKey`; `SE_BACKUP_NAME` and
  `SE_RESTORE_NAME` privileges.
- Microsoft Q&A and Ten Forums: `TrayNotify` (`IconStreams`, `PastIconsStream`)
  holds the tray icon history and can be cleared.
- `C:\Windows\System32\LogFiles\WMI` holds WMI autologger `.etl` traces
  (`Wifi.etl`, `NetCore.etl`, `GamingServices.etl`, ...).

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `%LOCALAPPDATA%\NVIDIA\DXCache` / `GLCache` | 85 / 20 files |
| `C:\ProgramData\Microsoft\Windows\Caches` | 8 files |
| `C:\Windows\System32\LogFiles\WMI` | 34 files (inside `System32\LogFiles`, 40 files) |
| `%LOCALAPPDATA%\Microsoft\Windows\Temporary Internet Files` | 8 files |
| `HKCU\...\Explorer\AutoplayHandlers\UserChosenExecuteHandlers` | 1 value |
| `HKCU\...\Explorer\TrayNotify` | not set on this PC |
| Other user profiles under `C:\Users` | 2 profiles (`RobloxFix`, `edesc`), 2 `NTUSER.DAT` hives |
| `--audit` | `trace shader caches` 105 files, `trace WMI logs` 34 files, `trace ProgramData caches` 8 files, `trace other user hives` 2 hives |

What 1.88 adds:

- `--clean --all-users` also loads the other user hives (`NTUSER.DAT`) under
  `HKEY_USERS`, clears the per-user trace keys and unloads them again. Dry run
  never loads a hive.
- GPU shader caches (NVIDIA, AMD, Intel), `Temporary Internet Files`,
  `C:\ProgramData\Microsoft\Windows\Caches`, more service profile folders,
  `AutoplayHandlers\UserChosenExecuteHandlers` and `TrayNotify`.
- The users folder comes from `USERPROFILE` instead of a hardcoded `C:\Users`.

What 1.88 leaves out on purpose:

- Other users' hives that are locked by a running logon session are skipped with a
  note (`hive busy or locked`); a hive that Windows already has under
  `HKEY_USERS\<SID>` is cleaned in place.
- Same as 1.84 to 1.87: Amcache.hve, SRUDB.dat, Windows.edb, SYSTEM.LOG1/2,
  pagefile, hiberfil, swapfile, Windows.old, event logs beyond Application and
  System, Appraiser, TelemetryController, Orchestrator, AppRepository, UserChoice,
  OpenWithProgids, Search settings, GameDVR settings, TPM quote key, EAC service
  settings and the `Security` blob, `Enum\USBSTOR` / `Enum\USB`, `MountedDevices`,
  `DeviceContainers` / `DeviceClasses`, shadow copies, ReFS volume serial,
  removable drive volume serials, `SoftwareDistribution\Download` / `DataStore`,
  `SleepStudy`, `sru`, `StartupApproved`, `BackgroundAccessApplications`.

## 1.87 round (round 17)

Sources read for 1.87:

- `reversecheats.com/hwid-spoofer/`: volume serials for NTFS, exFAT and ReFS;
  live verification and a one-click restore.
- `awarecheats.com/status` (HWID Spoofer 1.1.0): Game Trace Cleaner moves
  launcher and anti-cheat cache/log files into a backup folder with Revert;
  stricter pre-flight check (Windows version, HVCI and VBS, Secure Boot, TPM,
  driver blocklist).
- `awarecheats.com/cheats/hwid-spoofer/apex-legends`: Game Trace Cleaner
  quarantine folder with one-command restore; 14 consistency checks; Win32 and
  NTFS volume serials.
- `hwidspoofer.com/releases` (v2.0.3.0): refuses to launch while an anti-cheat
  is running; file system volumes.
- `gmh5225/HWID-Full-Hwid-Spoofer-V6` DeepWiki and `semihcevik/hwidspoofer`
  DeepWiki: raw sector writes for FAT, FAT32 and NTFS volume serials.
- `01RG0/hwid-spoofer`: AppCompatCache/ShimCache, USN journal, Recycle Bin,
  per-user artifacts; MountedDevices, Amcache and shadow copies (left out).
- `evilsocket/nyx`: ShimCache/AppCompat, USN journal and Recycle Bin.
- MajorGeeks, NinjaOne and Microsoft Q&A: clear the display cache keys
  `GraphicsDrivers\Configuration`, `Connectivity` and `ScaleFactors`.
- Microsoft Learn: memory integrity registry values
  (`DeviceGuard\EnableVirtualizationBasedSecurity`,
  `Scenarios\HypervisorEnforcedCodeIntegrity\Enabled`).
- `Br3thren-Org/Artifact-Collection`: per-user artifact enumeration across all
  user profiles.
- `denfry/WindowsCleaner` changelog: Recycle Bin for every user on every disk.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `GraphicsDrivers\Configuration` / `Connectivity` / `ScaleFactors` | 8 / 8 / 5 subkeys (306 entries total) |
| Other user profiles under `C:\Users` | 2 profiles (`RobloxFix`, `edesc`), 850 files in Temp/Recent |
| `Volume C:` / `Volume D:` | NTFS, serial `0EF4D367` (D: is an old clone, no cached serial) |
| `--doctor` | 15/15: anti-cheat none, secure boot off, vbs off, hvci off, tpm present, driver blocklist off |
| `--clean --all-users --dry-run --only files` | 54435 files (RobloxFix 34, edesc 840) |
| `--clean --display-cache --dry-run --only registry` | 37 entries |

What 1.87 adds:

- Volume serials for NTFS, FAT12/16, FAT32 and exFAT, at 512 or 4096 byte
  sectors (4Kn). `--audit` shows the cached serial next to the raw one.
- `--clean --quarantine` moves files to `%ProgramData%\Spectre\quarantine\<id>`
  with a manifest; `--quarantine-list`, `--quarantine-restore ID` and
  `--quarantine-delete ID` manage the sessions.
- `--clean --all-users` clears file traces of the other user profiles.
- `--clean --display-cache` clears the monitor display cache subkeys.
- `--spoof` refuses to run while an anti-cheat process or service is running
  (`--force` skips the check); `--doctor` adds anti-cheat and security checks.

What 1.87 leaves out on purpose:

- ReFS volume serial: it is not in the boot sector, so it is skipped.
- Removable drives (USB): `spoofVolume` still only touches fixed drives; a USB
  stick can be pulled in the middle of a raw write.
- Other users' registry hives: they are not loaded, so only files are cleared.
- The display cache is opt-in (`--display-cache`) because the monitor layout
  resets after a reboot.
- Same as 1.84 to 1.86: Amcache.hve, SRUDB.dat, Windows.edb, SYSTEM.LOG1/2,
  pagefile, hiberfil, swapfile, Windows.old, event logs beyond Application and
  System, Appraiser, TelemetryController, Orchestrator, AppRepository,
  UserChoice, OpenWithProgids, Search settings, GameDVR settings, TPM quote key,
  EAC service settings and the `Security` blob, `Enum\USBSTOR` / `Enum\USB`,
  `MountedDevices`, `DeviceContainers` / `DeviceClasses`, shadow copies.

## 1.86 round (round 16)

Sources read for 1.86:

- `artefacts.help/windows_registry_bam_dam.html`: BAM and DAM registry paths
  (`bam\State\UserSettings`, `bam\UserSettings`, `dam\State\UserSettings`,
  `dam\UserSettings`). DAM holds data on connected standby devices.
- `DFIDwiz-sketch/dfir-handbook`, `docs/windows/registry-keys.md`: registry
  keys for DFIR: BAM/DAM, Search `RecentApps`, Office MRU (`File MRU`,
  `Place MRU`, `Reading Locations`, `Trusted Documents\TrustRecords`),
  `Windows Portable Devices\Devices`, `EMDMgmt` (ReadyBoost) and
  `ApplicationAssociationToasts`.
- `hwidspoofer.com/help/seeds`: "one seed per identity", seed list, create and
  select a seed. 1.86 adds named seed slots (`--seed-save`, `--seed-use`,
  `--seed-delete`, `--seed-list`, `--seed-show`).
- `EntityRealm/EACKernelReversal`, `EAC_Complete_Spoofing_Guide.md`: EAC
  collection paths (disk IOCTLs, SMBIOS physical memory, permanent MAC, EDID,
  TPM EK, GPU ContainerID, volume, CPUID). Confirms the user-mode limits.
- `gmh5225/apex-spoofer` DeepWiki, trace cleaning subsystem: stop processes,
  purge files, purge registry, clear logs.
- `boshyxd/HWIDInspector`: MachineGuid, HwProfileGuid, MAC, BIOS serial,
  "Launch With Spoof" (spectre has `--temporary`).
- `HarperZ9/phantom`: audit, generate, apply, validate, revert; deterministic
  vendor-consistent profiles.
- `TheHolyOneZ/ZHWID`: Linux identity switch (not Windows).

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `bam\State\UserSettings` | 6 SIDs, 137 values |
| `bam\UserSettings`, `dam\State\UserSettings`, `dam\UserSettings` | not present (standard on older / connected standby PCs) |
| `ApplicationAssociationToasts` | 432 values |
| Office 16.0 Word `File MRU` / `Place MRU` / `Reading Locations` / `TrustRecords` | 2 / 2 / 25 subkeys / 6 values |
| Office 16.0 Excel `File MRU` | 2 values |
| `Windows Portable Devices\Devices` | 8 subkeys (USB serials in names) |
| `EMDMgmt` | not present |
| `Search\RecentApps` | not present |
| `StreamMRU` | not present |
| `ExplorerStartupLog*.etl` | 2 files (909 KB + 40 KB) |
| `NVIDIA App\Logs` / `SessionLogs` | 4 / 2 files |
| LocalService `Microsoft\Windows\Caches` | 2 files |

What 1.86 leaves out on purpose:

- `Enum\USBSTOR` / `Enum\USB` purge: device history, but deleting Enum keys
  can break device recognition and some keys need SYSTEM rights.
- `MountedDevices`: drive letters, boot-critical.
- `DeviceContainers` / `DeviceClasses`: device container GUIDs; deleting them
  breaks device associations.
- `DeviceMetadataCache`: device icons and metadata from Windows Update, not
  user activity.
- `SoftwareDistribution\Download`: update cache, not user activity.
- `systemprofile\PowerShell`: module cache and startup profile, not command
  history.
- The `Windows Portable Devices\Devices` key itself: only subkeys are deleted.
- Same as 1.84/1.85: Amcache.hve, SRUDB.dat, Windows.edb, SYSTEM.LOG1/2,
  pagefile, hiberfil, swapfile, Windows.old, event logs beyond Application and
  System, Appraiser, TelemetryController, Orchestrator, AppRepository,
  UserChoice, OpenWithProgids, Search settings, GameDVR settings, TPM quote key,
  EAC service settings and the `Security` blob.

## 1.85 round (round 15)

Sources read for 1.85:

- `unknowncheats.me` thread 772181, "Inside EAC EOS driver hardware identity
  collection": EAC/EOS registry identity names (`AttestationKey`,
  `QuoteKeyStatus`, `QuoteKeyStatusCode`, `ProductsInstalled`, `ErrRpt_*`,
  `ComputerHardwareId`, `SusClientId`, `MachineGuid`, `SMBiosData`).
- `jhon2f/fortnite-ac-reversal`, `docs/62_protocol_recreation.md`:
  `QuoteKeyStatus` and `QuoteKeyStatusCode` are service-local state flags;
  `AttestationKey` under `Tpm\PlatformQuoteKeys` is the TPM key.
- `morelli690/fortnite-ac-reversal-bypass`, `docs/10-cleaner-ban-traces.md`:
  EAC service state keys under `Services\EasyAntiCheat_EOS` (`Attestation`,
  `ProductsInstalled`, `ErrRpt_*`); `ErrRpt_*` values survive a game-level
  uninstall; clearing `Tpm\PlatformQuoteKeys\EacQuoteKey` needs a TPM clear.
- `patchi.fyi/blog/peregrine-hwid-fingerprinting`: the 9 userland registry keys
  a fingerprinter reads (all already covered by spectre).
- `aacguard.com/features.php` and
  `devproofs.com/blog/guides/what-windows-remembers/`: scanner evidence sources
  (Prefetch, BAM, MUICache, Amcache, ShimCache, Recycle Bin, USN journal, Jump
  Lists, Discord, browser traces).
- `Flux-x/hwid-spoofer`: `--seed <hex>` deterministic identity flag.
- `elsserrdg/The-Void`: temporary vs permanent modes, per-title status, rollback.
- `NuffLya/NuffSpoofer`: MachineGuid, HwProfileGuid, ProductId, InstallDate,
  MACs, disk serials, SMBIOS, trace cleanup, backup/restore.
- `01RG0/hwid-spoofer`: kernel driver + PowerShell core; lists MountedDevices,
  Amcache.hve, UPnP/SSDP cache, event logs, USN journal, Prefetch/Temp, TPM EK,
  UEFI NVRAM, CPUID, NTFS $MFT (kernel-only items stay out of scope).

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` | 10 values (`ProductsInstalled`, `ErrRpt_*`) |
| `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation` | 3 values (`QuoteKeyStatus`, `QuoteKeyStatusCode`, `AttestationKey`) |
| `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey` | 414 bytes (left alone: TPM-bound) |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches` | 5 files |
| `C:\Windows\ServiceProfiles\LocalService\AppData\Local\ConnectedDevicesPlatform` | 7 files |
| `systemprofile` `Microsoft\Windows\Caches` / `INetCache` | 2 / 2 files |
| LocalService / NetworkService `Microsoft\Windows\History` | 0 / 0 files (folders exist) |
| `C:\Windows\MEMORY.DMP` | not present |

What 1.85 leaves out on purpose:

- `Tpm\PlatformQuoteKeys\EacQuoteKey` and `AttestationKey`: TPM-bound. Clearing
  them needs a TPM clear, which destroys BitLocker keys.
- EAC service settings (`Type`, `Start`, `ErrorControl`, `ImagePath`,
  `DisplayName`, `ObjectName`, `Description`, `WOW64`) and the `Security`
  blob: service config, not usage history.
- `Services\EasyAntiCheat_EOS\Enum`: not present on this PC; deleting service
  Enum keys can break the service.
- The `EasyAntiCheat_EOS` key itself: only values are cleared, the key stays.
- Browser history, cookies and Discord LevelDB: user data, not cleaned.

## 1. Sources

- `jhon2f/fortnite-ac-reversal`, `docs/58_cleaner_ban_traces.md`:
  <https://raw.githubusercontent.com/jhon2f/fortnite-ac-reversal/main/docs/58_cleaner_ban_traces.md>
  Lists the EAC trace surface: EAC and Epic log folders, Fortnite logs and web
  cache, Prefetch, ShimCache, Amcache, Jump Lists, USN journal, event logs,
  pagefile and hiberfil, and the WBCL boot measurements under
  `C:\Windows\Logs\MeasuredBoot`.
- `jhon2f/fortnite-ac-reversal`, `docs/42_hwid_fingerprinting.md`:
  <https://raw.githubusercontent.com/jhon2f/fortnite-ac-reversal/main/docs/42_hwid_fingerprinting.md>
  EAC builds a composite fingerprint from CPUID, TPM, SMBIOS, disks, MACs, GPU,
  OS ids, monitor EDID and USB serials. A spoof that disagrees with itself is a
  detection signal.
- `unknowncr1ppl3/eac-project`, `cheat/rust-esp/temp-spoofer.cpp`:
  <https://raw.githubusercontent.com/unknowncr1ppl3/eac-project/main/cheat/rust-esp/temp-spoofer.cpp>
  Value list for a temp spoofer: MachineGuid, ComputerHardwareId,
  ComputerHardwareProductId, BuildGUID, InstallDate, InstallTime, SQMClient
  MachineId, WinSqmFirstSessionStartTime, WindowsUpdate PingID, SusClientId,
  NVIDIA ClientUUID and PersistentIdentifier. spectre already covers all of
  these (1.74 to 1.81).
- `clubhouseac.com`, `eulen-prefetch-recovery`:
  <https://clubhouseac.com/research/eulen-prefetch-recovery>
  What simple cleaners miss: Amcache.hve, ShimCache, RecentFileCache.bcf,
  SYSTEM.LOG1/LOG2, the USN journal and cleared Application-Experience event
  logs (clearing itself is an indicator).
- `deepwiki.com/danielkrupinski/EACReversing`, section 5.1:
  <https://deepwiki.com/danielkrupinski/EACReversing/5.1-registry-wmi-and-cpu-fingerprints>
  Registry keys EAC reads: ComputerHardwareId, BIOS vendor and date, system
  vendor and product, disk Logical Unit Id and serial, CPU name, GPU driver
  name, install date and product id.
- `dcspeedtest.com` hardware spoofer cleaner article:
  <https://dcspeedtest.com/blog/hardware-spoofer-cleaners-trace-files-registry>
  USN journal, Prefetch and ShimCache, plus hidden keys under Image File
  Execution Options and CLSID.
- `zhexcheats.com` trace cleaning article:
  <https://zhexcheats.com/en/blog/game-hacking-guides/trace-cleaning-explained>
  Event log, Prefetch, game registry keys and USN journal. Kernel items
  (PiDDBCacheTable, MmUnloadedDrivers) are out of scope for a user-mode tool.

## 2. What 1.84 adds

Read-only counts on this PC (2026-12-22) confirmed each target exists:

| Target | Files or entries on this PC |
|---|---:|
| `C:\Windows\Logs\MeasuredBoot` | 141 files (`.log` and `.json`) |
| `C:\Windows\Logs\WindowsUpdate` | 153 files |
| `C:\Windows\Logs\waasmedic` | 198 files |
| `C:\Windows\Logs\SIH` | 68 files |
| `C:\Windows\Logs\NetSetup` | 3 files |
| `C:\Windows\Logs\WinREAgent` | 4 files |
| `C:\Windows\Logs\DISM` | 1 file |
| `C:\Windows\Logs\MoSetup` | 4 files |
| `C:\Windows\Panther` | 3 files |
| `C:\Windows\System32\LogFiles` | 8 files |
| `C:\ProgramData\Microsoft\Diagnosis\Temp` | 4 files |
| `C:\ProgramData\NVIDIA Corporation\NvTelemetry` | 8 files |
| `C:\ProgramData\NVIDIA Corporation\DisplayDriverRAS` | 1 file |
| `C:\ProgramData\NVIDIA Corporation\GameSessionTelemetry` | 39 files |
| `C:\ProgramData\NVIDIA Corporation\FrameViewSDK` | 55 files |
| `C:\ProgramData\NVIDIA Corporation\GfnRuntimeSdk` | 3 files |
| `systemprofile` CrashDumps / Notifications / History / D3DSCache | 2 / 5 / 1 / 3 files |
| LocalService and NetworkService temp folders | 1 / 1 file |
| Recycle Bin | 135 files |
| `HKCU\...\Explorer\Taskband` (+ `AuxilliaryPins`) | 5 + 3 values |
| `HKCU\...\Explorer\FileExts\*\OpenWithList` | 68 keys, 256 values |
| `HKCU\...\Search\JumplistData` | 1615 values |
| `HKCU\...\GameDVR` (`LastGameActivity`) and `Debug` | 1 value + 4 values |
| `HKCU` and `HKLM` `AppCompatFlags\Layers` | 49 + 1 values |
| `HKLM\...\DiagTrack\SevilleEventlogManager` | 9 values |

`--clean` clears all of these. `--audit` lists them as `trace ...` entries.

## 3. Left out on purpose

- `Amcache.hve`, `SRUDB.dat` and `Windows.edb`: locked by Windows while it runs.
  Deleting them needs a service stop or a reboot, so a user-mode cleaner cannot
  do it safely.
- `SYSTEM.LOG1` / `SYSTEM.LOG2`, pagefile, hiberfil and swapfile: live system
  files. Removing them can break the boot or lose data.
- `Windows.old`: large and not a trace of tool use. Left to Disk Cleanup.
- Event logs beyond Application and System: clearing more logs is itself a
  strong indicator (see the clubhouseac note), and Security needs special
  rights. Kept as is.
- `AppCompatFlags\Appraiser` and `TelemetryController`: Windows upgrade data,
  not user activity.
- `WindowsUpdate\Orchestrator`: update state, not a user trace.
- `AppRepository`: the AppX package store. Deleting it breaks Store apps.
- `FileExts\*\UserChoice` and `OpenWithProgids`: default app settings. Only the
  `OpenWithList` history is cleared.
- `Search` top-level values: search settings. Only `JumplistData` is cleared.
- `GameDVR` settings (`AppCaptureEnabled`, `HistoricalCaptureEnabled`): only
  `LastGameActivity` and the `Debug` log are cleared.
