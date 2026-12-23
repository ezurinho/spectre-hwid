# Trace research notes (round 14, version 1.84)

Date: 2026-12-22

This file lists the public sources read for the 1.84 trace cleanup round, what
spectre now clears, and what is left out on purpose. All checks on this PC were
read-only (key and folder counts only).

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
