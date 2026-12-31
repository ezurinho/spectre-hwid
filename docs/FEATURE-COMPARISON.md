# FEATURE-COMPARISON: spectre 1.102 vs popular HWID spoofers (2026-12)

Research snapshot (GitHub API + READMEs, Dec 2026; updated for 1.102 on 2026-12-30).
Stars and licenses as read from the GitHub API on 2026-12-19. Goal: list every
feature the popular open-source tools cover and show which ones spectre covers in
user mode (no driver, no kernel).

## Tools surveyed

| Tool | Stars | License | Mode | Notes |
|---|---|---|---|---|
| FiYHer/EASY-HWID-SPOOFER | 1009 | GPL-3.0 | Kernel driver | SMBIOS, disk, NIC/ARP, GPU, TPM, volume |
| btbd/hwid | 747 | none (archived) | Kernel driver | SMBIOS, disk, NIC, ARP, volume, DUID |
| SamuelTulach/mutante | 638 | none (archived) | Kernel one-shot | SMBIOS, disk, GPU, TPM, ARP |
| Alex3434/wmi-static-spoofer | 522 | MIT | Kernel, no hooks | Disk serial via WMI/storport |
| sr2echa/Monotone-HWID-Spoofer | 414 | none | Script + binaries | Disk, SMBIOS, registry, network |
| SamuelTulach/negativespoofer | 367 | MIT | UEFI pre-boot | SMBIOS from EFI, per-boot |
| ReFo0/hwidspoofer | 285 | GPL-3.0 | Kernel | Disk + SMBIOS serials |
| PloxSpoofer | (C#) | none | User mode | Registry IDs, SMBIOS cache, disk registry, PC name, MAC, EFI var id, cleaners |
| wxxz975/HWIDSpoofer | 82 | none | Kernel | Disk, NIC, SMBIOS, GPU |
| Acrozi/SmbiosChanger | 118 | MIT | UEFI | SMBIOS type 1/2/4, NVRAM + disk persistence |
| vibheksoni/dma-spoofer | 162 | MIT | DMA | SMBIOS, disk, NIC, GPU, monitor, volume, TPM, EFI, ARP, USB, registry |
| heartcardinalroad/hwid-spoofer | 53 | MIT | User mode | Registry + NTFS volume serial only |

## Feature matrix

| Feature | Popular tools | spectre 1.13 (user mode) | Notes |
|---|---|---|---|
| MachineGuid / HwProfileGuid / ProductId / SQM / SusClientId | yes | **yes** | plain/braced shapes kept |
| Setup Pid, WOW6432Node ProductId, DigitalProductId backup | yes | **yes** | activation blob never rewritten |
| Dhcpv6DUID (IPv6 privacy id) | yes (btbd, Plox) | **yes** | binary, keeps length + type prefix |
| ComputerHardwareId (single) + ComputerHardwareIds (list) | partial | **yes** | UUID v5 derived from patched serial |
| SMBIOS cache type 1 UUID + serials | yes | **yes** | in-place, validated |
| SMBIOS type 2 baseboard, type 3 chassis serial/asset | yes | **yes** | placeholder strings skipped |
| SMBIOS type 17 memory serial/asset/part | some | **yes** | 1.8 |
| SMBIOS type 11 OEM strings | some | **yes** | 1.8 |
| SMBIOS type 4 CPUID | yes | **opt-in** (`--cpu-id`) | random CPUID is a fake signal |
| BIOS release date | some (Plox) | **yes** | registry mirror, random date |
| SystemManufacturer / SystemProductName | no | **yes** | registry mirror (audit + spoof) |
| Volume serial (NTFS, FAT12/16, FAT32, exFAT) | yes | **yes** | NTFS, FAT12/16, FAT32, exFAT; 512 or 4096 byte sectors (4Kn); write + verify, physical fallback; ReFS skipped (1.87) |
| MAC override (vendor OUI kept) | yes | **yes** | real Ethernet/Wi-Fi only, virtual/VPN skipped |
| Hostname + Tcpip Hostname / NV Hostname | yes | **yes** | full mirror set; 1.97 writes the new name to Tcpip `Hostname` / `NV Hostname`, WMSDK `ComputerName` and EventLog `LastComputerName` after the hostname change |
| Launcher caches (Ubisoft, Riot, Epic, Discord, Xbox) | yes (Plox) | **yes** | `cleanLauncherCaches`, `--clean --only caches` (1.85); Ubisoft folder name fixed (1.91); Discord `GPUCache` (1.92); Epic `DeviceIdCache*` scan, Epic `webcache*` / `HardwareSurvey` / `CrashReportClient` / `HiddenWebhelperCache`, Fortnite `webcache*` / `Config\CrashReportClient`, standalone `CrashReportClient\Saved\Logs`, Xbox GamingServices `LocalState\EBWebView` / `Logs` / `LocalCache`, Xbox Game Bar overlay `AC` / `DiagOutputDir`, Xbox app `AC` and `ProgramData\Microsoft\XboxLive\NSALCache` (1.95) |
| Launcher web caches and logs | some (AwareCheats) | **yes** | `--clean caches` and `--traces` clear Steam `htmlcache` / `logs`, Battle.net `BrowserCaches` / `Cache` / `Logs`, EA Desktop `CEF` / `Logs` / `IGOCache`, Origin caches, GOG Galaxy `webcache` / `logs`, Rockstar Social Club `Launcher\Renderer`, Xbox app `LocalCache` / `EBWebView` / `Logs` and Ubisoft `logs`; plain `--spoof` keeps only the small launcher caches (1.91); adds Discord `logs` and shader caches, Riot Client `Logs`, Windows Store `LocalCache` / `EBWebView` (1.92); adds Battle.net `Telemetry` (1.95) |
| Trace cleaner (temp, prefetch, DNS/ARP, MRU, BAM, NetworkList, event logs) | yes | **yes** | plus thumbcache/iconcache, service profile traces, MEMORY.DMP, EAC registry (1.85), BAM/DAM, Office MRU, portable devices, Explorer startup logs (1.86), all user profiles and display cache (1.87), GPU shader caches, WMI logs, ProgramData caches, autoplay handlers, TrayNotify (1.88), Windows Update ids, SoftwareDistribution cache (1.89), trace event logs, browser caches, LogonUI last user, setupapi offline log, Firefox crashes, UPnP devices (1.90), launcher web caches and logs, Roblox logs, UPnP folder, Rockstar log (1.91), GDID negative cache and device logs, TokenBroker cache, Discord logs, game crash reports, Windows Store cache (1.92), WDI / USO / Delivery Optimization / WinSAT logs, EAC / BattlEye / Vanguard log folders (1.93), EA AC cache, EAC roaming cache, Cryptnet certificate cache, Fortnite webcache_* scan, all Activision crash_reports folders, PCA launch logs (1.94), Xbox / Epic / Fortnite / CrashReportClient caches, OneDrive logs, Battle.net Agent logs, EA AC crash dumps, SysWOW64 Cryptnet cache and Windows Diagnosis store files (1.95) |
| Reversible clean (quarantine + restore) | some (AwareCheats, Apex spoofer) | **yes** | `--clean --quarantine` moves files to `%ProgramData%\Spectre\quarantine\<id>`; `--quarantine-list`, `--quarantine-restore ID`, `--quarantine-delete ID` (1.87); saved registry key trees as `.hiv` files restored with `RegRestoreKey` (1.89) |
| Old device history cleanup (USB, HID, Bluetooth, storage) | some (USBOblivion) | **yes** | `--clean --device-history` (old name `--usb-history`) removes old `Enum\USB`, `Enum\USBSTOR`, `Enum\HID`, `Enum\BTHENUM`, `Enum\BTHLE`, `Enum\BTHLEDevice`, `WPDBUSENUM`, `Enum\SCSI` and `Enum\STORAGE\Volume` keys and old paired Bluetooth devices, keeps connected devices; `--quarantine` saves the key trees (1.89, 1.90, 1.91) |
| GDID rotation (Windows Global Device Identifier) | some (gd-privacy tools) | **yes** | `--spoof` rotates `HKCU\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties` `LID` (16 hex, `0018` prefix) and the `DeviceId` copies under `HKCU\...\IdentityCRL\Immersive\production\Token\*`; `--list` shows the GDID, `--audit` adds `registry GDID` and `registry GDID tokens`, `--consistency` adds `gdid-shape`; also rotates GDID `Property` value names, machine `LID` copies under `HKEY_USERS`, logs and TokenBroker cache cleared (1.91, 1.92); 1.97 adds `ValidDeviceId` copies under `.DEFAULT` and `S-1-5-18` `DeviceIdentities\production\<SID>` with shape and copy-match checks |
| Windows InstallationID rotation | some (HWIDInspector) | **yes** | `--spoof` rotates `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `InstallationID` when it is a plain GUID; `--list` and `--audit` show it, `--consistency` adds `installation-id-shape` (1.92) |
| DeveloperTools deviceid / OneDrive cached ids | some (VixenCleanerV2) | **yes** | `--spoof` rotates `HKCU\SOFTWARE\Microsoft\DeveloperTools\deviceid` (plain UUID) and the OneDrive cached ids: `MachineGuidCollection` (same new MachineGuid, style kept) plus 7 ODC / Office / QoS UUIDs; `--list`, `--audit` and `--consistency` cover them (1.94) |
| Xbox Live Device ID / Xbox caches | some (VixenCleanerV2, AC-Zero) | **yes** | `--spoof` rotates `HKLM\SOFTWARE\Microsoft\XboxLive\DeviceId` (F + 15 uppercase hex digits, shape kept); `--list`, `--audit` and `--consistency` cover it; `--clean` / `--traces` clear Xbox GamingServices WebView cache, Game Bar overlay `AC` / `DiagOutputDir`, Xbox app `AC` and `ProgramData\Microsoft\XboxLive\NSALCache` (1.95) |
| WPP recorder trace GUIDs / MSI cache | some (VixenCleanerV2, gmh5225) | **yes** | `--spoof` rotates `WppRecorder_TraceGuid` under `kbdhid`, `kbdclass`, `mouhid` and `Win32kWPP` (GUID shape kept) and `HKCU\Software\Classes\Installer\Dependencies` `MSICache` (same-length random bytes); `--list`, `--audit` and `--consistency` cover them (1.96) |
| Tracing control GUIDs (Profile, FirewallAPI, NCDTrace, PlugPlay) | some (VixenCleanerV2, NoMercy) | **yes** | `--spoof` rotates `Guid` under `CurrentVersion\Tracing\Microsoft\Profile\Profile`, `...\FirewallAPI\FirewallAPI` (with `WOW6432Node` copies, same new GUID per pair), `...\NCDTrace\UmBusDriver\CtlGuid` and `...\PlugPlay\SETUPAPI\PlugPlay`; `--list`, `--audit` and `--consistency` cover shape and pair match (1.97) |
| NVIDIA Installer SystemID, BootCKCL GUID, IE / DefaultProductKey ProductId, WMSDK ids, OneSettings deviceId | some (VixenCleanerV2, NoMercy) | **yes** | `--spoof` rotates `NVIDIA Corporation\Installer2` `SystemID`, `BootCKCLSettings` `GUID`, `Internet Explorer\Registration` and `DefaultProductKey` `ProductId` (retail digits, OEM `AAOEM` kept), `HKCU\...\WMSDK\General` `UniqueID` and `VolumeSerialNumber`; 1.98 rotates every OneSettings `QueryParameters` `deviceid` / `deviceId` copy (64-bit and `WOW6432Node`, same new value as `SQM MachineId`); `--list`, `--audit` and `--consistency` cover each one (1.97, 1.98) |
| WOW64 SQM MachineId / BuildGUID, mirror caches (HardwareCache, HardwareConfig, DevDiv, Office), Blizzard Error UserUUID, WMP DMR ids | some (VixenCleanerV2, NoMercy) | **yes** | 1.98 rotates the 32-bit view copies of `SQM MachineId` and `BuildGUID`, makes `HardwareCache` disk serial / MachineGuid follow the new disk and MachineGuid, names the `HardwareConfig` key after the new SMBIOS UUID, follows `HardwareCache` `Uuid` into Office `MotherboardUUID`, rotates `DevDiv` `DevMachineId` / `MachineGuid` / `InstallationId` / `UUID` / `DriveSerialNumber`, `Blizzard Error` `UserUUID` and WMP DMR `SerialNumber` / `UDN`; `--list`, `--audit` and `--consistency` cover shape and mirror match (1.98) |
| CHID case acceptance / MAC override base fix | no | **yes** | 1.98 accepts lowercase braced `ComputerHardwareId` and `ComputerHardwareIds` in `--consistency` (no false issues on Windows 11), keeps the existing CHID case in `--spoof`, and derives MAC overrides from the real adapter MAC (`PermanentAddress`, then live MAC) before falling back to an old override (1.98) |
| Focused anti-cheat clean | some (AwareCheats, KyTech) | **yes** | `--clean --only anticheat` clears only anti-cheat logs, caches and EAC registry keys (EAC, BattlEye, Vanguard, EA AC cache and crash dumps, EAAntiCheat installer tool, Fortnite, Call of Duty, VALORANT, Epic, Xbox caches); EAC registry moved to `antiCheatRegistryTargets()`; `--all-users` clears other profile folders (1.94, 1.95) |
| Roblox logs / UPnP folder / Rockstar log | some | **yes** | `--clean` and `--traces` clear `%LOCALAPPDATA%\Roblox\logs`, `%LOCALAPPDATA%\Microsoft\Windows\UPnP` and `Rockstar Games\Social Club\ipc.log`; `--audit` adds `trace Roblox logs` and counts the UPnP folder (1.91) |
| Spoof one app, then restore / clean then run | no | **yes** | `--spoof --run <exe>` starts one app after the spoof and restores the backup when the app exits; `--clean --run <exe>` starts one app after the clean; `--dry-run` prints the plan and starts nothing (1.92, 1.93) |
| Trace event log cleanup | some (01RG0) | **yes** | `--clean --event-logs` clears 171 trace channels (device, network, update, store, shell, account, audio, camera, print, script, WMI, code integrity, backup); never Security, Defender, BitLocker or Crypto (1.90) |
| Browser cache cleanup | some | **yes** | `--clean caches` and `--traces` clear Edge, Chrome, Brave, Opera, Vivaldi, Chromium and Firefox caches; cookies, passwords and history stay (1.90) |
| Last logged-on user / UPnP / setupapi offline | some | **yes** | LogonUI last user values, `UPnP Device Host\Devices` subkeys, `setupapi.offline.log`, Firefox crash dumps (1.90) |
| Locked trace reboot delete | some | **yes** | `--clean --reboot-delete` deletes `Amcache.hve`, SRUM files and AppCompat inventory files now or schedules them for the next reboot (1.89, 1.90) |
| Windows Update client id rotation | some (HwidSpoofer) | **yes** | `--spoof` rotates `SusClientId`, `SusClientIdValidation`, `TraceId`; `--clean` clears them (1.89) |
| All user profiles file traces | some | **yes** | `--clean --all-users` clears Temp, Recent, caches and history files of the other profiles (1.87) |
| All user profiles registry hives | some (AwareCheats) | **yes** | `--clean --all-users` loads the other `NTUSER.DAT` hives under `HKEY_USERS`, clears the per-user trace keys and unloads them; dry run never loads a hive (1.88) |
| GPU shader caches | some | **yes** | NVIDIA `DXCache` / `GLCache` / `NV_Cache`, AMD `DxCache` / `GLCache`, Intel `ShaderCache` (1.88) |
| WMI trace logs | some | **yes** | `C:\Windows\System32\LogFiles\WMI` (Wifi, NetCore, GamingServices, ...) (1.88) |
| Autoplay handler history / tray icon cache | some | **yes** | `AutoplayHandlers\UserChosenExecuteHandlers` and `TrayNotify` (1.88) |
| Anti-cheat running preflight | some (HwidSpoofer) | **yes** | `--spoof` refuses while an anti-cheat process or service runs (`--force` skips); `--doctor` adds the check (1.87) |
| Security posture in preflight | some (AwareCheats) | **yes** | `--doctor` shows secure boot, VBS, HVCI, TPM and driver blocklist (1.87) |
| Monitor display cache cleanup | some | **yes** | `--clean --display-cache` clears `GraphicsDrivers\Configuration`, `Connectivity`, `ScaleFactors` and `MonitorDataStore` subkeys (1.87, 1.89) |
| NetworkList Wi-Fi profiles | some | **yes** | profiles + signatures |
| Audit of user vs hardware identifiers | no | **yes** | `--audit`, firmware-vs-cache |
| Audit JSON + realism score | no | **yes** | `--audit-json`, 0-100 score + verdict (1.13) |
| Stable identity profile (reuse same IDs across spoofs) | no | **yes** | `--new-identity` rotates, `--restore` clears (1.11), `--seed HEX` sets it (1.85) |
| Named identity seeds (one seed per identity) | some (HwidSpoofer) | **yes** | `--seed-save`, `--seed-use`, `--seed-delete`, `--seed-list`, `--seed-show` (1.86) |
| EAC trace visibility in audit/cleaner | no | **yes** | ErrRpt, ProductsInstalled, TPM quote key, Fortnite logs/crashes (1.10); EAC registry values cleared, service attestation in audit (1.85) |
| Dry run | some | **yes** | every write is previewable |
| Backup + restore | some | **yes** | atomic JSON, first backup kept |
| Profiles (full / quick / stealth + custom) | no | **yes** | `--only`, `--profile-save` |
| Dark GUI | some | **yes** | owner-draw, DPI, chips, tone log |
| Repo agent (self-checking release agent) | no | **yes** | `--agent-run`, `--agent-status`, `--agent-dry-run`, `--agent-json`, `--agent-reset-memory`, `--agent-repo`; observes repo checks (incl. docs links, agent docs, render PNGs, release notes truth, repo wiring, floating workflow pins), acts with safe fixes (incl. release notes and checksum comment sync, Repo agent section refresh, stale block pruning), learns from outcomes in `agent-memory.json` with context rates, cooldown backoff, retry boost after cooldown and recent hit rate, blocks actions that fail twice; Advanced view "Repo agent" card (1.99, learning and checks updated in 1.100, 1.101 and 1.102) |
| Auto update (SHA256 verified) | no | **yes** | GitHub releases |
| Disk firmware serial / ATA IDENTIFY / SMART | kernel only | **no** | `IOCTL_STORAGE_QUERY_PROPERTY` |
| GPU serial / UUID (NVIDIA SMIL) | kernel only | **no** | firmware/driver backed |
| TPM EK / attestation | kernel only | **no** | breaks Hello/BitLocker if faked |
| EFI NVRAM brand / boot variables | UEFI tool | **no** | per-boot / pre-boot only |
| Monitor EDID | kernel only | **no** | dxgkrnl cache |
| Firmware SMBIOS table (live, not cache) | kernel / UEFI | **no** | `GetSystemFirmwareTable` still returns real values |
| Kernel driver / hook / mapper | yes | **no (by design)** | unsigned driver = high detection signal |
| Usb / USBSTOR serials | some | audit + opt-in clean | audit lists them; `--clean --device-history` removes old USB, HID, Bluetooth, SCSI and storage volume device keys (1.89, 1.90, 1.91) |

## Honest summary

- spectre covers **every user-mode identifier** that the popular user-mode tools cover
  (PloxSpoofer, heartcardinalroad/hwid-spoofer) plus SMBIOS type 11/17, UUID v5 CHID,
  OUI-preserving MAC, Dhcpv6DUID, BIOS date, launcher caches, volume serials on NTFS,
  FAT12/16, FAT32 and exFAT (512 or 4096 byte sectors), quarantine clean (files and key
  trees), all-user file traces and registry hives, GPU shader caches, WMI logs, old USB
  device history, HID and Bluetooth device history, storage device history, GDID
  rotation, GDID Property and machine LID rotation, GDID ValidDeviceId rotation, InstallationID rotation, DeveloperTools device id and OneDrive cached ids, Xbox Live Device ID rotation, tracing control GUIDs, NVIDIA Installer SystemID, BootCKCL GUID, IE and DefaultProductKey ProductId, WMSDK ids, every OneSettings deviceid copy, WOW64 SQM MachineId and BuildGUID copies, HardwareCache / HardwareConfig / DevDiv / Office mirror caches, Blizzard Error UserUUID, WMP DMR ids, GDID logs, TokenBroker cache, launcher web caches and logs, Discord logs and shader caches, game crash reports, WDI / USO / Delivery Optimization / WinSAT logs, anti-cheat log folders, EA AC and EAC roaming caches, Cryptnet certificate cache, Fortnite webcache_* scan, all CoD crash folders, PCA logs, Xbox / Epic / Fortnite / CrashReportClient caches, OneDrive and Battle.net Agent logs, EA AC crash dumps, Diagnosis store files, `--clean --only anticheat`, `--spoof --run` and `--clean --run`, Roblox logs, trace event logs, browser
  caches, locked trace reboot delete, Windows Update client id rotation and an
  anti-cheat/security preflight, and it adds an audit mode, dry run, atomic
  backup/restore, profiles, dark GUI and verified auto-update that none of the surveyed
  user-mode tools ship together.
- Kernel/EFI tools cover **firmware-backed** identifiers spectre cannot touch in user
  mode: live SMBIOS table, disk firmware serial, GPU, TPM, EDID, EFI NVRAM. Those are
  also the ones that require a driver (unsigned/test-signed is a strong detection
  signal) or a pre-boot UEFI tool. Design notes: `docs/KERNEL-RESEARCH.md`.
- Nothing here is a guarantee against kernel anti-cheat; spectre is an identifier
  randomizer for privacy, testing and tooling.
