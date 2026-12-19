# KERNEL-RESEARCH: kernel/EFI HWID spoofers vs spectre

Date: 2026-12-19. Scope: read-only research for `spectre-hwid` (reported version 1.7). Sources were read through the GitHub API and `raw.githubusercontent.com`; all repository links below are pinned to the commit or branch observed on that date. Stars, pushes and licenses are GitHub metadata and move over time. No source file was modified, no spoofer or driver was loaded, and no live machine identifier is reproduced here.

Working-tree note: while this research ran, another task in the same tree was adding `src/audit.cpp/.hpp`, `collectAudit()` (`src/spoofer.cpp:740`) and `--audit` (`src/main.cpp:323`). Items marked "already in tree" below were observed there and may not be in the released 1.7 binary. The audit code is a good base; the gaps that remain are listed in section 6.

---

## 1. Survey of concrete open-source references

### 1.1 Metadata and model

| Reference | Stars | Last push | License | Lang | Driver / load model |
|---|---:|---|---|---|---|
| [FiYHer/EASY-HWID-SPOOFER](https://github.com/FiYHer/EASY-HWID-SPOOFER) | 1009 | 2022-03-25 | GPL-3.0 | C++ | WDM kernel driver + Win32 GUI; IOCTL control device; unsigned/test-signed |
| [btbd/hwid](https://github.com/btbd/hwid) (archived) | 747 | 2020-06-27 | none | C | WDM kernel driver + user-mode console; unsigned/test-signed |
| [SamuelTulach/mutante](https://github.com/SamuelTulach/mutante) (archived) | 638 | 2024-01-22 | none | C++ | One-shot WDM-style kernel driver, no hooks; no `DriverUnload` (README assumes load, patch, unload/reboot) |
| [SamuelTulach/negativespoofer](https://github.com/SamuelTulach/negativespoofer) (archived) | 367 | 2024-12-26 | MIT | C | UEFI application (EDK2/gnu-efi), runs pre-boot from shell/USB |
| [Alex3434/wmi-static-spoofer](https://github.com/Alex3434/wmi-static-spoofer) | 522 | 2018-12-12 | MIT | C | WDM/KMDF driver (INF, `wdf.h`), one-shot, unloadable |
| [sr2echa/Monotone-HWID-Spoofer](https://github.com/sr2echa/Monotone-HWID-Spoofer) | 414 | 2022-09-30 | none | Batch/PowerShell + binaries | Bundled `spoofer.sys` + tools, opaque |

Additional repositories found through GitHub repository search (`hwid spoofer kernel`, `smbios spoofer driver`, `efi hwid spoofer`, `dse bypass driver mapper`):

| Reference | Stars | Last push | License | Lang | Model |
|---|---:|---|---|---|---|
| [ReFo0/hwidspoofer](https://github.com/ReFo0/hwidspoofer) | 285 | 2022-11-29 | GPL-3.0 | C++ | Kernel driver loaded with kdmapper; socket RPC to user mode |
| [SamuelTulach/rainbow](https://github.com/SamuelTulach/rainbow) (archived) | 340 | 2021-05-14 | none | C | EFI bootkit-style, runtime-service hooks + DKOM |
| [Arty3/HWID-Spoofer](https://github.com/Arty3/HWID-Spoofer) | 44 | 2026-05-28 | GPL-3.0 | C++ | WDM driver + visualizer; hooks `disk.sys` and `tpm.sys`, zeroes SMBIOS 1/2 |
| [TarekBtw/kernel-driver-rwx-spoofer](https://github.com/TarekBtw/kernel-driver-rwx-spoofer) | 1 | 2026-04-26 | MIT | C++ | KDMapper-loaded driver; dispatch hooks on `disk.sys`, `tpm.sys`, `mssmbios.sys` |
| [ByteCorum/Spoofer-kernel](https://github.com/ByteCorum/Spoofer-kernel) | 8 | 2025-11-03 | MIT | none | Docs-only README; no driver source to inspect |

### 1.2 FiYHer/EASY-HWID-SPOOFER (1009 stars, GPL-3.0, WDM + GUI)

Sources: [kernel entry/IOCTL table](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/main.cpp), [disk.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/disk.hpp), [smbios.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/smbios.hpp), [nic.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/nic.hpp), [gpu.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/gpu.hpp), [README](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/README.md).

- **Identifiers:** disk serial/product/revision (custom, random or zero), GPT disk/partition GUIDs, volume serial (zero), SMART disable, SMBIOS type 0-3 strings, NVIDIA GPU serial through SMIL, NIC current/permanent MAC and ARP table zeroing.
- **How:** creates `\Device\HwidSpoofer` and registers IOCTLs `0x500`-`0x506` (disk), `0x600` (SMBIOS), `0x700` (GPU), `0x800`-`0x802` (ARP/MAC). Disk/volume/GUID filtering replaces dispatch entries in `\Driver\Disk`, `partmgr`, `mountmgr` and completes IRPs through `IoSetCompletionRoutine`; NDIS filter blocks are found by hardcoded offsets (`_NDIS_IF_BLOCK.ifPhysAddress` at `0x464`, `PermanentPhysAddress` at `0x486`) and per-NIC driver dispatch hooks. GPU hook matches the string `GPU-` in the 512-byte `IOCTL_NVIDIA_SMIL` response. SMBIOS is patched in physical memory after locating `WmipSMBiosTablePhysicalAddress`/`WmipSMBiosTableLength` by byte patterns and mapping with `MmMapIoSpace`. ARP entries are zeroed in `IOCTL_NSI_PROXY_ARP`/ARP-table output on `\Driver\nsiproxy`.
- **Driver model:** WDM with INF class `System`; GUI loads/unloads the service (loader code uses `OpenSCManagerW`/`OpenServiceW`/`StartServiceW`). README calls it a learning demo and says it is not realistic against anti-cheat.
- **Detection/risk:** live dispatch hooks in core storage/network drivers, build-specific struct offsets and signatures, physical SMBIOS patch that does not change firmware, no backup/restore, no TPM handling. Hardcoded `_RAID_UNIT_EXTENSION`/`_NDIS_IF_BLOCK` layouts break across Windows builds; a wrong offset is a bugcheck. Signature-scanning and hooking are visible to inspection tools; unsigned driver is a load/ban signal.

### 1.3 btbd/hwid (747 stars, archived, WDM + user-mode C)

Sources: [Kernel/main.c](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/Kernel/main.c), [Kernel/util.h](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/Kernel/util.h), [User/main.c](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/User/main.c), [README](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/README.md).

- **Identifiers:** kernel handles disk serials (`STORAGE_DEVICE_DESCRIPTOR`, ATA pass-through, SMART), GPT disk/partition GUIDs, mount-manager unique IDs, NIC MAC + ARP, SMBIOS, boot environment UUID, GPU serial. User mode edits a very broad registry/trace set: EDID blobs, SMBIOS cache deletion, NVIDIA `ClientUUID`/`PersistenceIdentifier`/`ChipsetMatchID`, `WindowsAIKHash`, `TPM\ODUID\RandomSeed`, `MachineGuid`, `HwProfileGuid`, `SusClientId`/binary validation, `Dhcpv6DUID`, `ComputerHardwareId(s)`, `InstallTime/Date`, `DigitalProductId(4)`, `BuildGUID/BuildLab*`, `MountedDevices`, `Dfrg\Statistics`, `BitBucket`, USBSTOR/DiskPeripheral identifiers, UEFI ESRT subkeys, setupapi/prefetch/WER/shadow-copy cleanup in other helpers.
- **How:** `SwapControl`/`AppendSwap` replace `MajorFunction[IRP_MJ_DEVICE_CONTROL]` on `\Driver\Disk`, `\Driver\partmgr`, `\Driver\mountmgr`, `\Driver\nsiproxy`, `\Driver\nvlddmkm`; completion routines rewrite `STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset`, ATA `IDENTIFY_DEVICE_DATA.SerialNumber`, SMART `IDSECTOR.sSerialNumber`, GPT IDs; `\Driver\nsiproxy` ARP output is zeroed. `storport.sys` `_RAID_UNIT_EXTENSION` serial is overwritten and `RaidUnitRegisterInterfaces` is called to refresh registry data; SMART is disabled via `DiskEnableDisableFailurePrediction`. SMBIOS: patches 16 bytes at `ExpBootEnvironmentInformation` and nulls `WmipSMBiosTablePhysicalAddress` (so the WMI SMBIOS path is hidden rather than rewritten), while user mode deletes `mssmbios\Data\SMBiosData`.
- **Driver model:** WDM, archived, unsigned/test-signed; no backup/restore. README admits NVMe-specific IOCTLs are not handled and IP/SIDs/game files remain identifying.
- **Detection/risk:** highest artifact coverage but also the most destructive list (deleting `MountedDevices`, shadow copies, USN journal, TPM/activation values). Hooks are visible; deleting the SMBIOS physical pointer can make WMI report empty/missing data, which is itself an anomaly on real hardware. Not a safety model to copy.

### 1.4 SamuelTulach/mutante (638 stars, archived, WDM-style one-shot, no hooks)

Sources: [disks.cpp](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/mutante/mutante/disks.cpp), [smbios.cpp](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/mutante/mutante/smbios.cpp), [shared.h](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/mutante/mutante/shared.h), [README](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/README.md).

- **Identifiers:** disk serial on SATA/NVMe (storport path), SMART disable, SMBIOS type 0-3 strings.
- **How:** locates `storport.sys` by `SystemModuleInformation`, finds `RaidUnitRegisterInterfaces` by signature, walks `\Device\RaidPort0`/`RaidPort1` for `FILE_DEVICE_DISK`, edits `_RAID_UNIT_EXTENSION._Identity.Identity.SerialNumber` at `+0x70` (struct base `+0x68` plus `STRING` at `+0x08`), zeroes `_Smart.Telemetry.SmartMask` at `+0x7C8`, then calls `RaidUnitRegisterInterfaces` to refresh registry. SMBIOS: signature-scans `ntoskrnl.exe` for the `WmipSMBiosTablePhysicalAddress` pointer and length, `MmMapIoSpace(..., MmNonCached)`, randomizes type 0/1/2/3 strings in place, unmaps.
- **Driver model:** no hooks, no persistent device; `DriverEntry` performs patches immediately. README says it is heavily outdated, has no effect on modern anti-cheat and recommends rebuilding SMBIOS tables rather than patching strings. No backup, no restore, no unload path.
- **Detection/risk:** patching internal structures by signature and overwriting vendor/product strings makes the table internally inconsistent with CPUID/PCI/firmware; no TPM/EFI; unsigned driver/manual mapping is a load signal. No hook detection surface, which is its main advantage.

### 1.5 SamuelTulach/negativespoofer (367 stars, MIT, UEFI application)

Sources: [main.c](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/main.c), [finder.c](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/finder.c), [smbios.c](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/smbios.c), [patch.c](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/patch.c), [smbios.h](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/smbios.h), [USE.md](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/pages/USE.md).

- **Identifiers:** SMBIOS type 0 (vendor, BIOS version, release date), type 1 (manufacturer, product, version, serial), type 2 (manufacturer, product, version, serial), type 3 (manufacturer, version, serial, asset tag). No disk, NIC, GPU, TPM or registry work.
- **How:** runs as `.efi` under the UEFI shell before `ExitBootServices` (per README, based on Clover's pre-boot patching). Finds the SMBIOS entry point by scanning `0xF0000-0xFFFFF` in `0x10` steps for `_SM_` and a valid 8-bit entry-point checksum, or via UEFI configuration tables (`SmbiosTableGuid`, `Smbios3TableGuid`), or HOBs. `EditString` overwrites each string in place with a random string of at least the original length (it refuses shorter input and never resizes). Changes live only in memory for that boot; it does not write NVRAM variables.
- **Driver model:** no driver, no signing; Secure Boot normally rejects unsigned EFI applications unless disabled or custom keys are enrolled. Requires a USB boot / boot entry. README's own use steps say to exit back into Windows without a full reset.
- **Detection/risk:** pre-boot modification makes the OS see consistent SMBIOS from the first instruction, which is why it is stronger than boot-time kernel patching. But the firmware still holds the original table, and the OS can be booted without the USB; physical inspection, Secure Boot logs, boot-chain telemetry or a reboot without the tool revert it. Randomizing type 0 vendor/BIOS date/version is an obvious "fake platform" signal.

### 1.6 Alex3434/wmi-static-spoofer (522 stars, MIT, one-shot WDM/KMDF)

Sources: [Spoofer.h](https://github.com/Alex3434/wmi-static-spoofer/blob/711a45a0b23c315988459d163f36a79cc73d32df/WMIC_static_spoofer/Spoofer.h), [main.h](https://github.com/Alex3434/wmi-static-spoofer/blob/711a45a0b23c315988459d163f36a79cc73d32df/WMIC_static_spoofer/main.h), [main.c](https://github.com/Alex3434/wmi-static-spoofer/blob/711a45a0b23c315988459d163f36a79cc73d32df/WMIC_static_spoofer/main.c), [README](https://github.com/Alex3434/wmi-static-spoofer/blob/711a45a0b23c315988459d163f36a79cc73d32df/README.md).

- **Identifiers:** only HDD/diskdrive serial number (storport device extension), then refreshes the registry entries through the internal `RaidUnitRegisterInterfaces`.
- **How:** `SpoofHDD()` finds `storport.sys` base, adds hardcoded offset `0x12814` (declared for Windows 10 16299.125) for `RaidUnitRegisterInterfaces`, opens `\Device\RaidPort0`, walks `FILE_DEVICE_DISK` devices, overwrites the `pHDDSerial` pointer target (`+0x70` in `_HDD_EXTENSION`) with a fixed-length random string (default 15), then calls the internal function to re-register the interface. No hooks, no persistent device; driver can unload after the one-shot edit.
- **Detection/risk:** offsets and `storport` layout are build-specific and stale after 2018; README explicitly says it does not cover all serial-query paths. Static memory patch of pool data is less visible than a hook but still leaves the in-memory struct inconsistent with the firmware/IDENTIFY response; no backup/restore and no TPM/SMBIOS/NIC.

### 1.7 sr2echa/Monotone-HWID-Spoofer (414 stars, script + opaque binaries)

Sources: [README](https://github.com/sr2echa/Monotone-HWID-Spoofer/blob/86fcc8d344abf8418a57edc75e1ee16f8225f6e1/README.md), [hwid.ps1](https://github.com/sr2echa/Monotone-HWID-Spoofer/blob/86fcc8d344abf8418a57edc75e1ee16f8225f6e1/hwid.ps1), tree listing (`Commands/Hidden/spoofer.sys`, `Commands/Hidden/Adapters.exe`, `Volumeid64.exe`).

- **Identifiers:** `HwProfileGuid` (braced random GUID), `MachineGuid` (unbraced random GUID), volume serial through bundled `Volumeid64.exe`; `Adapters.exe`/other bundled tools handle MAC/cleanup.
- **How:** `hwid.ps1` writes the two registry values and launches `Volumeid64.exe`; the bundled 6,240-byte `spoofer.sys` is loaded by an opaque launcher (not in source). README says it targets games that do not use kernel-level anti-cheat, i.e. it is explicitly not kernel-depth.
- **Detection/risk:** unauditable binaries and unsigned `.sys` bundle; no backup/restore, no SMBIOS/disk-serial coverage in the readable script, random GUIDs can violate shape rules. Useful only as evidence of demand for a simple no-driver workflow, not as an engineering reference.

### 1.8 Other references worth knowing

- **[ReFo0/hwidspoofer](https://github.com/ReFo0/hwidspoofer)** (285, GPL-3.0): `drv/handler.cpp` is a mutante-derived disk/SMBIOS patcher loaded with kdmapper; adds a kernel socket server (`drv/socketsetup/ksock.c`) and return-address spoofing/stack cleanup helpers (`drv/misc/spoofs.h`), plus `PiDDBCacheTable`/`MmUnloadedDrivers` cleanup for manual-mapped driver traces (`drv/cacheclean/cacheclean.cpp`). This is explicitly anti-forensic/evasive code; spectre should not copy it. `drv/main.cpp` only starts a system thread.
- **[Arty3/HWID-Spoofer](https://github.com/Arty3/HWID-Spoofer)** (44, GPL-3.0): `NullifySMBIOS()` locates `WmipSMBiosTablePhysicalAddress` by the same pattern and zeroes type 1/2 entries and their string sets; `DiskHandler` fails `IOCTL_STORAGE_QUERY_PROPERTY`-family and SMART IOCTLs with `STATUS_DEVICE_NOT_CONNECTED`/`STATUS_INVALID_DEVICE_REQUEST` instead of rewriting values; `TMPHandler` fails TPM IOCTLs (`0x22C194`, `0x22C004`, ...) with `STATUS_DEVICE_NOT_READY` to look disabled. Blocking instead of spoofing is a strong anomaly signal (device errors on real disks/TPM) and breaks storage tools.
- **[TarekBtw/kernel-driver-rwx-spoofer](https://github.com/TarekBtw/kernel-driver-rwx-spoofer)** (1, MIT): KDMapper driver with `disk.sys` `STORAGE_QUERY_PROPERTY`, `tpm.sys` EK/SRK XOR and `mssmbios.sys` IRP dispatch hooks. README confirms the mechanism and KDMapper loading; no backup/restore. Not a benchmark, but shows the current state of the art in hook-based one-shot drivers (still unsigned/manual-mapped).
- **[SamuelTulach/rainbow](https://github.com/SamuelTulach/rainbow)** (340, archived): EFI bootkit-style, abuses EFI runtime-service hooks and DKOM to hide serials before boot; predecessor to negativespoofer's simpler in-memory SMBIOS patch.

### 1.9 Coverage matrix (source-verified)

Legend: **Y** handled in source, **P** partial or only one variant, **N** not handled, **?** opaque binary cannot be verified. Columns use the exact repositories surveyed above.

| Identifier / layer | EASY | btbd | mutante | negativespoofer | Alex3434 | Monotone | ReFo0 | Arty3 | TarekBtw | spectre 1.7 |
|---|---|---|---|---|---|---|---|---|---|---|
| Registry `MachineGuid`/`ProductId`/SQM | N (GUI has none) | Y | N | N | N | P | N | N | N | Y |
| `ComputerHardwareIds` (CHID) | N | Y (random GUID) | N | N | N | N | N | N | N | P (v4, wrong count) |
| SMBIOS type 0 strings | P (custom) | N (pointer nulled) | Y | Y | N | N | Y | N | P | N |
| SMBIOS type 1-3 strings | Y (custom) | N (pointer nulled) | Y | Y | N | N | Y | Y (zeroed) | P | Y |
| SMBIOS type 1 UUID | N | N | N | N | N | N | N | N | N | Y |
| SMBIOS type 4 processor ID | N | N | N | N | N | N | N | N | N | P (random, F5) |
| SMBIOS type 17 memory | N | N | N | N | N | N | N | N | P | N |
| SMBIOS type 11 OEM strings | N | N | N | N | N | N | N | N | N | N |
| NTFS volume serial | P (zero) | Y | N | N | N | P (`Volumeid64`) | N | N | N | Y |
| Disk serial (`StorageDeviceProperty`) | Y | Y | Y (storport) | N | Y (storport) | ? (bundle) | Y (storport) | Y (IOCTL fail) | Y | N |
| ATA/NVMe identify + SMART | Y | Y (no NVMe IOCTL) | Y (SMART bit) | N | N | ? | Y (SMART bit) | Y (IOCTL fail) | P | N |
| GPT disk/partition GUID | Y | Y | N | N | N | N | N | N | N | N |
| Mount-manager unique IDs | Y? (volume zero) | Y | N | N | N | N | N | N | N | N |
| NIC current/permanent MAC | Y | Y | N | N | N | ? (`Adapters.exe`) | N | N | N | P (registry override) |
| ARP table | Y | Y | N | N | N | N | N | N | N | N (flush only) |
| GPU SMIL serial | Y | Y | N | N | N | N | N | N | N | N |
| GPU registry metadata | N | Y | N | N | N | N | N | N | N | N |
| TPM state | N | P (registry hashes) | N | N | N | N | N | P (IOCTL fail) | P (XOR) | N |
| EDID / monitor | N | Y (registry blob) | N | N | N | N | N | N | N | N |
| USBSTOR / device enum | N | Y | N | N | N | N | N | N | N | N |
| UEFI ESRT / EFI vars | N | P (ESRT rename) | N | N (memory only) | N | N | N | N | N | N |
| Traces/timestamps/caches | N | Y (broad, destructive) | N | N | N | P | Y (driver cache) | N | N | Y (categorized in 1.7) |
| Backup/restore of changes | N | N | N | N | N | N | N | N | N | Y |

---

## 2. Windows kernel-side identifier sources

### 2.1 Where each identifier comes from

| Identifier | User-mode read path | Kernel/firmware origin | What surveyed kernel spoofers do | Hardware/firmware-backed? |
|---|---|---|---|---|
| SMBIOS table | `GetSystemFirmwareTable('RSMB',0,...)`; registry cache `mssmbios\Data\SMBiosData`; WMI `MSSMBios_RawSMBiosTables` / `Win32_ComputerSystemProduct` / `Win32_BaseBoard` / `Win32_PhysicalMemory` | Firmware table in physical memory, discovered by Windows via UEFI config table/HOB/legacy scan; cached by `mssmbios` | Map physical table via `WmipSMBiosTablePhysicalAddress` + `MmMapIoSpace` and edit in place (mutante, EASY, Arty3), or null the pointer (btbd); pre-boot edit (negativespoofer) | Yes, firmware/EFI. Nothing in user mode changes the live table |
| Disk serial | `IOCTL_STORAGE_QUERY_PROPERTY` + `StorageDeviceProperty` -> `STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset`; `IOCTL_SCSI_PASS_THROUGH` / `IOCTL_ATA_PASS_THROUGH` -> `IDENTIFY_DEVICE_DATA.SerialNumber`; `SMART_RCV_DRIVE_DATA`; `IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER` | `disk.sys` `_FUNCTIONAL_DEVICE_EXTENSION.DeviceDescriptor`; `storport.sys` `_RAID_UNIT_EXTENSION._Identity.Identity.SerialNumber`; device firmware | IRP dispatch hooks rewrite the response buffer (btbd, EASY, Arty3, TarekBtw); or overwrite the stored serial in the storport extension and call `RaidUnitRegisterInterfaces` (mutante, Alex3434, ReFo0, btbd) | Yes, drive firmware/IDENTIFY. Only software-visible copies change |
| Volume serial | `GetVolumeInformationW`; raw NTFS boot sector `0x48`; `FSCTL_GET_NTFS_VOLUME_DATA` -> `NTFS_VOLUME_DATA_BUFFER.VolumeSerialNumber`; `IOCTL_MOUNTDEV_QUERY_UNIQUE_ID` / `IOCTL_MOUNTMGR_QUERY_POINTS` | On-disk boot sector; mount manager/volume cache in kernel | User-mode boot-sector write (btbd `User/main.c`, spectre); btbd kernel hook also blanks mount-manager unique IDs; EASY can zero volume serial | Partly: on-disk value is writable with admin; live kernel caches may lag until remount/reboot |
| MAC | `GetAdaptersAddresses`; registry `NetworkAddress` under NIC class key; `IOCTL_NDIS_QUERY_GLOBAL_STATS` with `OID_802_3_PERMANENT_ADDRESS` / `OID_802_3_CURRENT_ADDRESS` | NDIS miniport/`_NDIS_IF_BLOCK` (current and permanent address), NIC firmware | Rewrite NDIS `_NDIS_IF_BLOCK` addresses at `0x464`/`0x486` and hook per-NIC driver dispatch (btbd, EASY); ARP table zeroed via `nsiproxy`/NSI | Permanent MAC is firmware/label; current MAC is software-settable via NDIS/registry override |
| ARP table | `GetIpNetTable`/`GetIpNetTable2` (iphlpapi, NSI proxy) | Kernel NSI tables | Zero ARP responses in `IOCTL_NSI_PROXY_ARP` / ARP-table IOCTL on `\Driver\nsiproxy` (btbd, EASY) | No, runtime state; user mode can only flush |
| GPU serial/UUID | NVIDIA SMIL IOCTL output (`GPU-...`); registry NVIDIA `ClientUUID`, `PersistenceIdentifier`, `ChipsetMatchID`; PCI vendor/device IDs via SetupAPI/bus | GPU driver (`nvlddmkm.sys`) + GPU firmware/PCI config | Hook `\Driver\nvlddmkm` and overwrite the `GPU-` suffix in the 512-byte SMIL buffer (btbd, EASY); btbd also edits NVIDIA registry values | GPU UUID/serial is hardware/driver-backed; registry edits are cosmetic |
| TPM EK/attestation | TBS/WMI `Win32_Tpm`; registry `TPM\WMI\WindowsAIKHash`, `TPM\ODUID\RandomSeed` | TPM chip + `tpm.sys` | Arty3 fails all TPM IOCTLs to appear disabled; btbd randomizes registry hashes/seeds | Yes, TPM hardware and measured boot. Faking "disabled" breaks Windows Hello/BitLocker/attestation and is conspicuous |
| Machine/OS IDs | Registry (`Cryptography`, `WindowsUpdate`, `SQMClient`, `CurrentVersion`, `SystemInformation`) | Windows install/user-mode state | User-mode edits in all tools; kernel drivers do not help here | No, software-generated |
| Build/version | `RtlGetVersion`, `KUSER_SHARED_DATA.NtBuildNumber`, registry `CurrentVersion` | Kernel/loader | Not a serial; `KUSER_SHARED_DATA` carries build, product type, processor features and debugger flags, not SMBIOS/disk/MAC serials | No (and should not be faked) |
| EFI variables / NVRAM | `GetFirmwareEnvironmentVariableExW` (needs `SeSystemEnvironmentPrivilege`); registry `HARDWARE\UEFI\ESRT` | UEFI runtime services / firmware NVRAM | negativespoofer does not write NVRAM; it patches SMBIOS in memory before boot. btbd renames ESRT registry subkeys only | Yes, firmware NVRAM; writing is high-risk and not attempted by the reviewed sources |

### 2.2 SMBIOS: what a driver can honestly change

- The raw table is firmware data. `GetSystemFirmwareTable('RSMB', 0, ...)` is documented to return the firmware table provider's data with an 8-byte `RawSMBIOSData` header (`Used20CallingMethod`, major, minor, DMI revision, `Length` DWORD) followed by the DMI structures ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable)).
- On boot, `mssmbios.sys` caches the table at `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData`; WMI classes and many fingerprinters read that cache after a reboot. btbd's user-mode part deletes `SMBiosData` after the kernel patch so the cache is rebuilt; spectre currently edits only this registry blob, so WMI-after-reboot and `GetSystemFirmwareTable` can disagree until the next cache refresh. The `--audit` compare between live firmware and cached blob is therefore valuable, not cosmetic.
- Kernel drivers locate the live physical table through undocumented `ntoskrnl` globals `WmipSMBiosTablePhysicalAddress` and `WmipSMBiosTableLength`, found by byte signatures, then `MmMapIoSpace(..., MmNonCached)`. This is data in firmware-reserved memory, not kernel `.text`, so it does not rely on code patching; it is still build-fragile and invisible to firmware. Mutante, EASY, Arty3 and ReFo0 all use the same route; btbd instead zeroes the pointer, which makes the WMI path lose the table.
- `NtSetSystemInformation` has two relevant private classes: `SystemRegisterFirmwareTableInformationHandler` (0x4B, documented by phnt as **kernel-mode only**) takes `SYSTEM_FIRMWARE_TABLE_HANDLER {ProviderSignature, Register, FirmwareTableHandler, DriverObject}`; `SystemFirmwareTableInformation` (0x4C) takes `SYSTEM_FIRMWARE_TABLE_INFORMATION {ProviderSignature, Action, TableID, TableBufferLength, TableBuffer[]}` with actions `Enumerate`/`Get` ([phnt ntexapi.h](https://github.com/winsiderss/phnt/blob/master/ntexapi.h); numeric values in [btbd util.h](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/Kernel/util.h)). None of the reviewed spoofers registers a handler; they patch the physical table. A `SystemFirmwareTableInformation` registration is a possible cleaner kernel design but must be validated on the target Windows build because it is undocumented, and it still only affects software.
- `KeLoaderBlock` is boot-loader state, not the SMBIOS table; `KeBugCheck` is unrelated. A normal driver can map and patch the physical SMBIOS region; what it cannot do is change what the firmware reports on the next boot or what a kernel that re-reads firmware sees unless it runs before the OS or intercepts the provider.
- The SMBIOS structure table has no whole-table checksum; the entry point (EPS) does. The 32-bit EPS checksum is the 8-bit sum over `EntryPointLength` bytes equal to zero; negativespoofer uses that to validate candidates while scanning `0xF0000-0xFFFFF` in `0x10` steps ([finder.c](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/finder.c)). The invariants for the table itself are the structure walk, `Length` bounds, double-NUL string sets, valid string indexes and type 127 end marker, not a checksum.

### 2.3 Disk and volume: the storage stack

- `IOCTL_STORAGE_QUERY_PROPERTY` with `STORAGE_PROPERTY_QUERY.PropertyId = StorageDeviceProperty` returns `STORAGE_DEVICE_DESCRIPTOR`, whose `SerialNumberOffset`, `ProductIdOffset`, `ProductRevisionOffset` and `VendorIdOffset` point into the returned buffer ([Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ni-ntddstor-ioctl_storage_query_property)). This is the cleanest read path for `--audit` and the path most spoofers hook at `\Driver\Disk` completion.
- The serial originates from `disk.sys`'s `_FUNCTIONAL_DEVICE_EXTENSION.DeviceDescriptor` (btbd patches it directly) and from storport's `_RAID_UNIT_EXTENSION._Identity.Identity.SerialNumber` (mutante/Alex3434/FiYHer/btbd). Smart status comes from `_Telemetry.SmartMask` and `DiskEnableDisableFailurePrediction` in `disk.sys`; disabling SMART is an independent driver-scope action, not needed for user-mode spectre.
- ATA/NVMe identity is also reachable via `IOCTL_SCSI_PASS_THROUGH`/`IOCTL_ATA_PASS_THROUGH` (`IDENTIFY_DEVICE_DATA.SerialNumber`) and SMART IOCTLs; btbd and EASY rewrite those responses too. README of btbd notes NVMe-specific IOCTLs were not handled, so "disk serial spoofed" claims are often SATA-only or only cover `StorageDeviceProperty`.
- A disk **upper filter driver** (INF `UpperFilters` on the disk class, or a filter attached to the disk stack) can rewrite `IOCTL_STORAGE_QUERY_PROPERTY`/pass-through IRPs without swapping `MajorFunction` pointers in another driver. It is more structured and unloadable, but it is still an extra driver in the stack, visible in device/driver enumeration and blocked by the same signing rules. None of the reviewed projects implements a filter; they use dispatch hooks or static memory patches.
- `IOCTL_DISK_GET_STORAGEID` was not found in the public `winioctl.h`/`ntddstor.h` headers checked (mingw-w64 and Windows SDK 10.0.16299 mirrors), and none of the reviewed repositories handles it by name. Treat it as an undocumented/legacy IOCTL: capture its exact code and response on a test VM before coding against it; do not invent a layout.
- Volume serial: the NTFS boot sector stores it at `0x48` (spectre already patches this, with FAT `0x27`, FAT32 `0x43`, exFAT `0x64` as future offsets per `docs/RESEARCH-NOTES.md`). `GetVolumeInformationW` and the kernel mount manager cache the old value until remount/reboot; `FSCTL_GET_NTFS_VOLUME_DATA` exposes `VolumeSerialNumber` in `NTFS_VOLUME_DATA_BUFFER`. The honest user-mode check is raw boot-sector value vs `GetVolumeInformationW` cached value. GPT `DiskId`/`PartitionId` require raw disk writes plus GPT header/entry CRC32 recalculation and are boot-loss risk; do not default them.

### 2.4 Network, GPU, TPM, EFI

- **MAC/ARP:** the registry `NetworkAddress` keyword is only an override that the miniport consumes on restart. Live values come from NDIS (`OID_802_3_PERMANENT_ADDRESS`, `OID_802_3_CURRENT_ADDRESS`) and from `_NDIS_IF_BLOCK` in `ndis.sys`; btbd and EASY patch `ifPhysAddress`/`PermanentPhysAddress` and hook each adapter's driver dispatch. Those struct offsets are build-specific. ARP is NSI runtime state (`IOCTL_NSI_PROXY_ARP`, `NSI_PARAMS_ARP`/type 11); user mode can flush but not persistently forge it. The `NetworkAddress` value is `REG_SZ` hex (`XX-XX-XX-XX-XX-XX` or 12 hex digits) under `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\NNNN`.
- **GPU:** the only generic user-visible serial is NVIDIA's SMIL IOCTL (`IOCTL_NVIDIA_SMIL = 0x8DE0008`, 512-byte response containing `GPU-<uuid>`; btbd/util.h and EASY/gpu.hpp). PCI IDs and the GPU UUID are hardware/driver-backed. Registry `ClientUUID`/`PersistenceIdentifier`/`ChipsetMatchID` are metadata, not the live GPU UUID; changing them alone creates a mismatch with the driver. An audit can enumerate PCI display devices read-only (registry or SetupAPI) and report them as `[h]`.
- **TPM:** TPM 2.0 command IOCTLs are handled by `tpm.sys`; Arty3's hardcoded codes (`0x22C194`, `0x22C004`, `0x22C010`, `0x22C01C`, `0x22C014`, `0x22C00C`) are from its own source, not a public contract. Faking TPM absence with `STATUS_DEVICE_NOT_READY` can break Windows Hello, BitLocker and attestation; btbd edits `TPM\WMI\WindowsAIKHash` and `TPM\ODUID\RandomSeed` in the registry. Neither changes the EK certificate or measured-boot state. Spectre should report TPM presence and leave it alone.
- **EFI/NVRAM:** negativespoofer edits the in-memory SMBIOS table after firmware initializes it and before Windows starts; it does not write `SetVariable`. Secure Boot, the UEFI boot chain and NVRAM variables are therefore untouched. `GetFirmwareEnvironmentVariableExW` needs `SeSystemEnvironmentPrivilege`; reading `SecureBoot`, `PK`, `KEK`, `db` is possible for a read-only audit but not necessary for HWID coverage. `HKLM\HARDWARE\UEFI\ESRT` subkeys (btbd renames them) are a firmware-update cache, not a hardware serial.
- **WMI:** WMI is a facade. `Win32_BIOS`/`Win32_ComputerSystemProduct`/`Win32_BaseBoard` normally surface the cached SMBIOS, `Win32_DiskDrive` surfaces storage descriptors, `Win32_NetworkAdapter` surfaces NDIS/registry data, `Win32_PhysicalMemory` surfaces SMBIOS type 17. After changing the cache, `winmgmt` or a reboot is needed for fresh values; deleting `SMBiosData` (btbd) forces regeneration on the next boot. Do not run COM/WMI from `--audit` if it adds `ole32/oleaut32/wbemuuid` link dependencies; reading the same underlying registry/IOCTL sources keeps the build dependency-free and is what the current audit does.

### 2.5 Signing, loading and kernel integrity constraints

- Windows 10 1607+ will not load new kernel drivers that are not signed through the Hardware Dev Center; production signing requires an EV certificate, attestation signing or WHQL/HLK submission. Test signing (`bcdedit /set testsigning on`, self-signed cert via `makecert`/`signtool`) requires Secure Boot off and shows a test-mode watermark ([Driver signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-), [Test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing)).
- Manual mapping (kdmapper) and DSE bypasses avoid the signature check by exploiting vulnerable signed drivers or patching code-integrity state. That is exactly the kind of event EDR/anti-cheat and Microsoft's vulnerable-driver blocklist look for; it is not a legitimate distribution path for a privacy tool. Do not add a mapper to spectre.
- HVCI/Memory Integrity and Secure Boot restrict unsigned/incompatible drivers and some memory-patching techniques ([HVCI overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard)). Kernel Patch Protection does not stop data-only edits such as swapping a dispatch pointer or editing a device extension, but those edits remain enumerable: loaded module list (`SystemModuleInformation`), driver objects, device stacks, filter lists, and modified pointers are all visible to a privileged checker. Any kernel component raises the detection and stability cost.
- Loading a driver also creates telemetry (`setupapi.dev.log`, service registry keys, driver store, event logs) that a user-mode-only tool does not create. For spectre's stated safety profile this is a step down, not a free upgrade.

### 2.6 Visibility timeline: who sees the spoofed value, and when

| Stage / consumer | What it reads | spectre 1.7 (user mode) | Kernel one-shot / hook | EFI pre-boot (negativespoofer) |
|---|---|---|---|---|
| Firmware / next cold boot | Original SMBIOS in ROM, disk IDENTIFY, NIC firmware | Original | Original after reboot (in-memory patch lost) | Original after reboot (not persisted) |
| `GetSystemFirmwareTable('RSMB')` | Kernel RSMB provider backed by `WmipSMBiosTablePhysicalAddress` | Original (registry blob is not this source) | Patched only while driver patch is active / until reboot | Patched for this boot |
| WMI `Win32_ComputerSystemProduct` / `Win32_BaseBoard` | `mssmbios` cache `SMBiosData` | New values after reboot (or cache refresh) | New values after deleting cache / reboot | New values immediately |
| `IOCTL_STORAGE_QUERY_PROPERTY` / pass-through | Disk stack response buffer (driver/firmware) | Original | Rewritten response (hook) or patched storport struct | Original (negativespoofer does not touch disks) |
| `GetAdaptersAddresses` / NDIS query | Live miniport current/permanent address | Original until adapter restart; registry override only | Patched NDIS block/response while loaded | Original (negativespoofer does not touch NICs) |
| `GetVolumeInformationW` / raw boot sector | Mount cache vs on-disk boot sector | Raw sector new after reboot/remount | Same as user mode unless mount hook | Original |
| Reboot / cold boot / Windows Update / WinRE | Firmware and disk again | SMBIOS cache may be reused; volume stays; MAC override stays; `GetSystemFirmwareTable` still original | Driver must reload; in-memory patches gone | Boot chain must run the EFI app again |

This timeline is the main argument for `--audit` showing firmware/cache pairs and for not claiming kernel-grade coverage in user mode.

---

## 3. Realistic next step for spectre, ranked

| Rank | Work item | Risk | Effort | Value | Driver needed |
|---:|---|---|---|---|---|
| 1 | Finish/deepen `--audit` (live firmware vs cache, MAC reality, CHID version, volume cache, firmware state) | none | small-medium | high | no |
| 2 | SMBIOS validator + type 17/11 + remove fake type 4 CPUID | low | medium | high | no |
| 3 | CHID v5 or delete-and-regenerate | low (VM verify) | small | high | no |
| 4 | MAC OUI preservation + virtual NIC filter + active-vs-override audit | low | medium | high | no |
| 5 | Optional WDM upper-filter driver + SCM loader | high (signing, detection, BSOD) | large | medium | yes (separate build) |
| 6 | EFI/negativespoofer-style pre-boot work | very high (boot chain, Secure Boot) | large | low for spectre | EFI app |
| 7 | Registry extras (`Dhcpv6DUID`, `AccountDomainSid`, `PingID`, `ComputerHardwareId`) | low | small | low-medium | no |

### Rank 1 - Finish and deepen audit mode (highest value, zero driver risk)

The in-tree `src/audit.cpp/.hpp` + `collectAudit()` already covers registry IDs, cached SMBIOS (types 0/1/2/3/11/17 summaries), volume serials, `PhysicalDrive` storage descriptors, USBSTOR, MAC overrides and a user-mode/hardware classification. Remaining high-value additions, all read-only:

1. **Live firmware vs cached table:** read `GetSystemFirmwareTable('RSMB', 0, ...)` and show `[h] firmware SMBIOS UUID/serial` next to `[u] cached smbios ...`; flag mismatch. This is the single best explanation of why a user-mode spoof still looks unchanged to `GetSystemFirmwareTable` and WMI before re-cache.
2. **Disk serial vs volume serial:** label `disk0 serial` as `[h]` (already done), and show raw boot-sector serial vs `GetVolumeInformationW` for each fixed volume so the user sees cache lag.
3. **MAC reality check:** show `GetAdaptersAddresses` current/permanent MAC per adapter next to each registry `NetworkAddress` override; classify first octet (unicast/multicast, universally/locally administered) and flag `02:`, `06:`, etc. Map class keys via `NetCfgInstanceId`.
4. **CHID shape:** parse each `ComputerHardwareIds` entry and report UUID version nibble and variant; currently audit only says "version-shaped" from the first entry. Real entries are v5-shaped and this machine had 10 of them (`docs/RESEARCH-NOTES.md` F4).
5. **Firmware/security state:** `GetFirmwareType()` (UEFI vs BIOS), Secure Boot state if cheaply readable, TPM service presence, GPU/PCI class entries. Mark all `[h]`.
6. **Placeholder serials:** use the new `isPlaceholderSerial()` to label OEM placeholders (`To Be Filled By O.E.M.`, `Default string`, ...) as placeholders rather than real identifiers.

### Rank 2 - SMBIOS depth: type 17, type 11, validator, and stop faking CPUID

- **Type 17 (Memory Device):** patch `SerialNumber` (`0x18`), `AssetTag` (`0x19`) and `PartNumber` (`0x1A`) string indexes with the existing length/pattern-preserving helper; gate on `length >= 0x1B`. This directly covers `Win32_PhysicalMemory.SerialNumber` and the current audit already displays it. Risk: low; keep in-place only.
- **Type 11 (OEM Strings):** the structure is `Hdr + StringCount(1 byte) + strings`; patch only if a profile explicitly requests it, because OEM strings often carry model/SKU semantics and changing count would require resizing (never do that in place). Audit should list count and first strings.
- **Validator:** add a pure `validateSmbiosTable(blob, error)` and run it on read and after patch, before writing. Check `Length` fits the blob, every structure `length >= 4`, string set double-NUL terminated within the table, type 127 present, patched field indexes valid, and no walk past `end`. Current `patchSmbiosTable` only checks `structures > 0` and patches whatever it walks.
- **Type 4 processor ID:** remove default randomization (F5). Random 8 bytes can encode an impossible CPUID and disagrees with the live `CPUID` instruction. If ever exposed, make it opt-in and derive only plausible family/model/stepping/feature bits from the original; leave default untouched.
- **Type 0:** do not randomize BIOS vendor/version/date by default; negativespoofer does it, and it is an obvious "fake platform" smell.
- **Rebuild vs edit:** mutante's author recommends rebuilding tables from scratch. A full rebuild requires resizing the registry blob and recomputing `RawSMBIOSData.Length`, which is a separate project; until then, keep same-length in-place edits plus validation.

### Rank 3 - CHID v5 derivation (fix F4 correctly or delete-and-regenerate)

Current `spoofChid()` still writes 2-4 random v4 GUIDs (`src/spoofer.cpp:142-173`, `src/util.cpp:178+`), while real CHIDs are deterministic UUID-v5-shaped values derived from hardware IDs; the host had 10 entries. The exact Windows namespace/input derivation is not publicly documented, so:

- **Preferred honest option:** stop fabricating them. After a successful SMBIOS rewrite, delete `ComputerHardwareIds`/`ComputerHardwareId` (only if backed up) and let Windows regenerate them from the patched SMBIOS on the next boot/refresh; verify this on a VM before making it default. Until verified, preserve the existing entry count and mark the fabricated set as cosmetic.
- **If fabricated anyway:** use a deterministic UUID v5 (`SHA-1(namespace || name)`, set version nibble 5 and RFC 4122 variant) seeded from the patched SMBIOS UUID + serials with a fixed internal namespace, keep the observed count, gate on SMBIOS success, never v4 and never 2-4 random entries. Document clearly that shape-consistency is not the same as matching Microsoft's derivation.

### Rank 4 - MAC logic: preserve vendor OUI and stop touching virtual adapters

`randomMac()` always sets the locally administered bit (`b[0] & 0xFC | 0x02`), and `spoofMac()` writes every 4-digit NIC class key with a `DriverDesc`. This changes physical NICs to `02:`/`06:`/... OUIs and can hit VPN/Bluetooth/virtual adapters (F9).

- Pure helpers: `parseMac()`, `macIsMulticast()`, `macIsLocallyAdministered()`, `deriveMacFromOriginal(original, rng)` (physical: keep first 3 bytes of a universal unicast OUI, randomize last 3; already-LAA: keep LAA and randomize suffix; never all-zero/broadcast/multicast/original), `shouldSpoofNic(description, ifType)` (skip `WAN Miniport`, `Virtual`, `VMware`, `Hyper-V`, `VirtualBox`, `Loopback`, `TAP-`, `VPN`, `Bluetooth`, `Wi-Fi Direct`, `Kernel Debug`, `Npcap`, non-Ethernet/802.11).
- Map adapters with `GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_ALL_INTERFACES, ...)` and `NetCfgInstanceId`; optionally load `iphlpapi.dll` dynamically to keep the link list unchanged. Do not expect live MAC change until adapter restart; audit should show both.
- If a real OUI is kept, the last 3 bytes are only 24 bits of entropy but look far more like a physical NIC than a permanently LAA address. Do not invent vendor OUIs from a fake table without licensing/legal review; preserving the real OUI is the conservative choice.

### Rank 5 - Optional kernel component (design honestly; do not ship unsigned)

A realistic kernel component for spectre is **not** a clone of the hooks above. Recommended shape if the project ever wants it:

- **Scope:** a small, separately built WDM driver (`driver/` folder, not compiled by `build.bat`) exposing one control device with versioned IOCTLs: `QUERY_CAPABILITIES`, `SET_DISK_SERIAL`, `SET_SMBIOS_PATCH`, `SET_MAC_OVERRIDE`, `CLEAR`. User-mode `src/kdrv.cpp/.hpp` loads it through the Service Control Manager (`OpenSCManagerW`, `CreateServiceW`, `StartServiceW`, `DeleteService`), never a mapper.
- **Disk path:** prefer a disk **upper filter** over swapping another driver's `MajorFunction` pointer; intercept only `IRP_MJ_DEVICE_CONTROL` (`IOCTL_STORAGE_QUERY_PROPERTY`, `IOCTL_SCSI_PASS_THROUGH`, `IOCTL_ATA_PASS_THROUGH`, SMART) and rewrite only the response buffer in a completion routine. Do not fail IOCTLs with `STATUS_DEVICE_NOT_CONNECTED` (Arty3's approach) - that breaks tools and is an anomaly.
- **SMBIOS path:** signature-scan `ntoskrnl` for `WmipSMBiosTablePhysicalAddress`/length, map with `MmMapIoSpace` and apply the same validated patch logic; or test registering an RSMB firmware-table handler via `NtSetSystemInformation` (undocumented, kernel-only, needs VM validation). Both are build-fragile; isolate signatures in one table with per-build fallbacks and fail closed (no patch) if not found.
- **Do not do:** ARP/MAC internal `_NDIS_IF_BLOCK` patching, TPM "disabled" emulation, `PiDDBCacheTable`/`MmUnloadedDrivers` cleanup, DSE bypass/kdmapper, or zeroing the SMBIOS physical pointer. Those are the high-risk/anti-forensic parts of the reference projects.
- **Build:** requires WDK headers/import libs (`ntoskrnl.lib`, `hal.lib`, `wdmsec.lib`, `ntstrsafe.lib`) and a WDK-aware MSVC link (`/DRIVER /SUBSYSTEM:NATIVE`). `build.bat` remains user-mode-only; `driver/build-driver.bat` locates the Windows Kits 10 WDK or `%WDKContentRoot%` and is opt-in. This cannot be built here unless the WDK is installed, and cannot be test-loaded without `testsigning on` (Secure Boot off) and a reboot or VM.
- **Signing story:** self-signed cert (`makecert -r -pe -ss PrivateCertStore -n CN=...`) + `inf2cat` + `signtool sign` for local test only; production requires an EV certificate and Dev Center attestation/WHQL. Test mode leaves a watermark and an unsigned/self-signed module in the loaded list. An unsigned or test-signed driver is an instant high-signal indicator for anti-cheat/EDR; spectre should present the driver as an explicitly experimental, VM/test-only option, never the default.
- **Feasible in this environment:** source/design/tests of pure planning code only. Do not create or run a live `.sys` here.

### Rank 6 - EFI notes (negativespoofer) and why spectre should stay out

negativespoofer is the strongest *coverage-per-line* reference for SMBIOS: pre-boot, in-place string rewrite, no NVRAM writes, no OS driver, no hooks. But it is per-boot, requires UEFI shell/USB and Secure Boot off, has no backup/restore, cannot be tested from a normal Windows session, and randomizes type 0 strings. spectre, as a Windows user-mode app with a clean restore story, should not become an EFI tool. If needed later, a read-only "firmware audit" (UEFI/BIOS mode, Secure Boot, live `GetSystemFirmwareTable` vs cache) captures most of the user value without touching boot.

### Rank 7 - Registry/other user-mode gaps (cheap, optional)

- `Dhcpv6DUID` under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`: preserve `REG_BINARY` type/length, random bytes; only-if-exists (btbd does this).
- WindowsUpdate `AccountDomainSid`, `PingID`: only-if-exists GUID-shaped values; do not invent if absent.
- `ComputerHardwareId` (singular) alongside `ComputerHardwareIds`; keep both consistent.
- `SusClientIdValidation`: current code correctly leaves binary values alone; never write `REG_SZ` there. `DigitalProductId`: leave untouched by default (current code does).
- `InstallTime`/`InstallDate`/`BuildGUID`/`BuildLab*`: privacy-only, can look fake and break update semantics; leave off unless a privacy profile asks for them.

---

## 4. Verified constants, offsets and APIs (with sources)

### 4.1 SMBIOS

| Item | Verified value | Source |
|---|---|---|
| `RawSMBIOSData` header | `BYTE Used20CallingMethod`, `BYTE Major`, `BYTE Minor`, `BYTE DmiRevision`, `DWORD Length`, then table; header is 8 bytes, `Length` at offset 4 | [MS GetSystemFirmwareTable](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable); `src/smbios.cpp:102-107` |
| Type IDs | 0 BIOS, 1 System, 2 Baseboard, 3 Enclosure, 4 Processor, 11 OEM Strings, 17 Memory Device, 32 System Boot, 43 TPM Device, 127 End | [negativespoofer smbios.h](https://github.com/SamuelTulach/negativespoofer/blob/0839b1bc9af41266811393a6f5f393c3f80330c5/src/smbios.h); [EDK2 SmBios.h](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/IndustryStandard/SmBios.h) |
| Type 1 | `0x04 Manufacturer`, `0x05 Product`, `0x06 Version`, `0x07 Serial`, `0x08 UUID[16]`, `0x18 WakeUpType`, `0x19 SKU`, `0x1A Family`; min `length 0x19` in spectre's check | `src/smbios.cpp:142-152`; EDK2 `SMBIOS_TABLE_TYPE1` |
| Type 2 | `0x04 Manufacturer`, `0x05 Product`, `0x06 Version`, `0x07 Serial`, `0x08 AssetTag`, `0x09 FeatureFlags`, `0x0A LocationInChassis`, `0x0B ChassisHandle`, `0x0D BoardType`, `0x0E NumContainedHandles`; min `0x0F` | `src/smbios.cpp:153-159`; EDK2 `SMBIOS_TABLE_TYPE2` |
| Type 3 | `0x04 Manufacturer`, `0x07 Serial`, `0x08 AssetTag`; min `0x0D` | `src/smbios.cpp:160-166`; EDK2 `SMBIOS_TABLE_TYPE3` |
| Type 4 | 8-byte `ProcessorId` at `0x08..0x0F`; min length checked `0x1A` | `src/smbios.cpp:167-186`; EDK2 `SMBIOS_TABLE_TYPE4` |
| Type 11 | `Hdr[4]`, `StringCount` at `0x04`, OEM strings follow | EDK2 `SMBIOS_TABLE_TYPE11`; negativespoofer `smbios.h` |
| Type 17 | `0x10 DeviceLocator`, `0x11 BankLocator`, `0x17 Manufacturer`, `0x18 SerialNumber`, `0x19 AssetTag`, `0x1A PartNumber`, `0x1B Attributes`, `0x1C ExtendedSize` (2.7), ...; fields through `0x1A` need `length >= 0x1B` | EDK2 `SMBIOS_TABLE_TYPE17` (packed fields); `src/spoofer.cpp` audit type 17 |
| Type 32 | `Hdr[4]`, `Reserved[6]` at `0x04`, `BootStatus` at `0x0A` | EDK2 `SMBIOS_TABLE_TYPE32` |
| Structure walk | structure length >= 4; string set ends with double NUL; type 127 ends table; EPS has the checksum, table itself does not | negativespoofer `smbios.c`/`patch.c`; `docs/RESEARCH-NOTES.md` |
| EPS checksum | sum of `EntryPointLength` bytes == 0 (8-bit); legacy scan range `0xF0000..0xFFFFF`, step `0x10`, signature `_SM_` | negativespoofer `src/finder.c` |
| SMBIOS2 config GUID | `{EB9D2D31-2D88-11D3-9A16-0090273FC14D}` | negativespoofer `src/finder.c` |
| SMBIOS3 config GUID | `{F2FD1544-9794-4A2C-992E-E5BBCF20E394}` | negativespoofer `src/finder.c` |

### 4.2 Firmware/system information

- `NtSetSystemInformation` classes: `SystemRegisterFirmwareTableInformationHandler = 0x4B` (kernel-mode only), `SystemFirmwareTableInformation = 0x4C`; `SYSTEM_FIRMWARE_TABLE_HANDLER` and `SYSTEM_FIRMWARE_TABLE_INFORMATION` layouts as above, actions `Enumerate=0`, `Get=1` ([phnt ntexapi.h](https://github.com/winsiderss/phnt/blob/master/ntexapi.h), [btbd Kernel/util.h](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/Kernel/util.h)).
- `GetSystemFirmwareTable('RSMB', 0, ...)`: provider signature `'RSMB'` (raw SMBIOS), `'ACPI'` (ACPI table, ID reversed), `'FIRM'` (raw firmware range) ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable)).
- `KUSER_SHARED_DATA` has `NtBuildNumber` at `0x260`, `NtProductType` at `0x264`, `KdDebuggerEnabled`; no SMBIOS/disk/MAC serial fields ([phnt ntexapi.h](https://github.com/winsiderss/phnt/blob/master/ntexapi.h)).
- `ntoskrnl` SMBIOS pointer pattern used by mutante/EASY/Arty3/btbd:
  `48 8B 0D ?? ?? ?? ?? 48 85 C9 74 ?? 8B 15` -> `WmipSMBiosTablePhysicalAddress`; length pattern used by mutante/EASY:
  `8B 1D ?? ?? ?? ?? 48 8B D0 44 8B C3 48 8B CD E8 ?? ?? ?? ?? 8B D3 48 8B` -> `WmipSMBiosTableLength` ([mutante smbios.cpp](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/mutante/mutante/smbios.cpp), [EASY smbios.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/smbios.hpp)). Signatures are build-specific; always check the resolved address and fail closed.
- btbd also patches 16 bytes at `ExpBootEnvironmentInformation` (pattern `0F 10 05 ?? ?? ?? ?? 0F 11 00 8B`) and writes NULL to `WmipSMBiosTablePhysicalAddress` ([btbd Kernel/main.c](https://github.com/btbd/hwid/blob/d701113593dd7346c3e834e82004a0f241b40e57/Kernel/main.c)). This hides the WMI SMBIOS source rather than replacing it.

### 4.3 Disk/storage

| Item | Verified value / layout | Source |
|---|---|---|
| `IOCTL_STORAGE_QUERY_PROPERTY` | `CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS)` = `0x002D1400` | mingw-w64 `winioctl.h`/`ntddstor.h`; [MS docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ni-ntddstor-ioctl_storage_query_property) |
| Property query | `STORAGE_PROPERTY_QUERY {PropertyId, QueryType, AdditionalParameters[1]}`; `StorageDeviceProperty = 0` | mingw-w64 `ntddstor.h`; MS docs above |
| Response | `STORAGE_DEVICE_DESCRIPTOR {Version, Size, DeviceType, DeviceTypeModifier, RemovableMedia, CommandQueueing, VendorIdOffset, ProductIdOffset, ProductRevisionOffset, SerialNumberOffset, BusType, RawPropertiesLength, RawDeviceProperties[]}` | MS docs above; EASY `disk.hpp`, btbd `Kernel/main.c` |
| Pass-through | `IOCTL_SCSI_PASS_THROUGH = 0x0004D004`, `IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014`; ATA identify uses `ATA_PASS_THROUGH_EX` + `IDENTIFY_DEVICE_DATA` | mingw-w64 `winioctl.h`; Arty3 `Disk.cpp` comments; btbd `AtaPassIoc` |
| `IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER` | `CTL_CODE(IOCTL_STORAGE_BASE, 0x0304, METHOD_BUFFERED, FILE_ANY_ACCESS)`; output `MEDIA_SERIAL_NUMBER_DATA`; no numeric value asserted here because reference constants disagree | mingw-w64 `winioctl.h`; [MS docs](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ni-ntddstor-ioctl_storage_get_media_serial_number) |
| `IOCTL_STORAGE_GET_DEVICE_NUMBER` | `0x002D1080` | mingw-w64 `winioctl.h` |
| `IOCTL_DISK_GET_PARTITION_INFO_EX` / `..._LAYOUT_EX` / `..._GEOMETRY_EX` | functions `0x12` / `0x14` / `0x28` on `IOCTL_DISK_BASE` | mingw-w64 `winioctl.h` |
| `IOCTL_DISK_GET_STORAGEID` | Not found in public headers checked; not handled by reviewed repos. Capture before use | mingw-w64 headers; surveyed repos |
| `storport` serial | `_RAID_UNIT_EXTENSION._Identity.Identity.SerialNumber` at `+0x70` (`Space[0x68]` + `STRING` at `+0x08`); `_Smart.Telemetry.SmartMask` at `+0x7C8` | [mutante shared.h](https://github.com/SamuelTulach/mutante/blob/ee7493475598eed411a02d1eb6a759d36bc99a72/mutante/mutante/shared.h), [EASY disk.hpp](https://github.com/FiYHer/EASY-HWID-SPOOFER/blob/fe0ad433b0dbf6e47b4cac84f5f9d47e6c7109be/hwid_spoofer_kernel/disk.hpp) |
| `RaidUnitRegisterInterfaces` | signature `48 89 5C 24 ?? 55 56 57 48 83 EC 50`; hardcoded `storport+0x12814` only for Win10 16299.125 | mutante `disks.cpp`; Alex3434 `main.h`/`Spoofer.h` |
| `DiskEnableDisableFailurePrediction` | signature `4C 8B DC 49 89 5B 10 49 89 7B 18 55 49 8D 6B A1 48 81 EC ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 4F` | mutante `disks.cpp`; btbd `Kernel/main.c` |
| Volume serial | NTFS boot sector offset `0x48` (spectre); FAT `0x27`, FAT32 `0x43`, exFAT `0x64`; `VolumeSerialNumber` in `NTFS_VOLUME_DATA_BUFFER` via `FSCTL_GET_NTFS_VOLUME_DATA` | `docs/RESEARCH-NOTES.md`; `src/spoofer.cpp` volume code |
| `\Driver\Disk` device extension | `_FUNCTIONAL_DEVICE_EXTENSION.DeviceDescriptor->SerialNumberOffset`; btbd also calls `IOCTL_DISK_UPDATE_PROPERTIES` | btbd `Kernel/main.c` |

### 4.4 Network, GPU, TPM, registry

| Item | Verified value / path | Source |
|---|---|---|
| NIC class key | `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\NNNN`, values `NetworkAddress` (REG_SZ), `DriverDesc`, `NetCfgInstanceId` | btbd `User/main.c`; EASY `nic.hpp`; spectre `spoofer.cpp:174` |
| NDIS query | `IOCTL_NDIS_QUERY_GLOBAL_STATS` with `OID_802_3_PERMANENT_ADDRESS` / `OID_802_3_CURRENT_ADDRESS` (also 802.5); `_NDIS_IF_BLOCK.ifPhysAddress` `0x464`, `PermanentPhysAddress` `0x486` | btbd `Kernel/util.h`/`main.c`; EASY `nic.hpp` |
| ARP | `IOCTL_NSI_PROXY_ARP = 0x0012001B`, `NSI_PARAMS_ARP = 11`, `\Driver\nsiproxy` | btbd `Kernel/util.h`/`main.c`; EASY `nic.hpp` |
| NVIDIA SMIL | `IOCTL_NVIDIA_SMIL = 0x8DE0008`, max buffer 512, response contains `GPU-`; hook on `\Driver\nvlddmkm` | btbd `Kernel/util.h`/`main.c`; EASY `gpu.hpp` |
| GPU class key | `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000` (`_DriverProviderInfo`, `UserModeDriverGUID`); `SOFTWARE\NVIDIA Corporation\Global` (`ClientUUID`, `PersistenceIdentifier`, `ChipsetMatchID`) | btbd `User/main.c` |
| TPM (reference-only codes) | Arty3 fails TPM IOCTLs `0x22C194`, `0x22C004`, `0x22C010`, `0x22C01C`, `0x22C014`, `0x22C00C`; btbd edits `SYSTEM\CurrentControlSet\Services\TPM\WMI\WindowsAIKHash` and `TPM\ODUID\RandomSeed` | Arty3 `TMP.cpp`; btbd `User/main.c` |
| Registry IDs | `SOFTWARE\Microsoft\Cryptography\MachineGuid`; `SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001\HwProfileGuid`; `SOFTWARE\Microsoft\Windows NT\CurrentVersion\{ProductId,DigitalProductId,InstallTime,InstallDate,BuildGUID,BuildLab,BuildLabEx}`; `...\CurrentVersion\Setup\Pid`; `...\CurrentVersion\WindowsUpdate\{SusClientId,SusClientIdValidation,AccountDomainSid,PingID}`; `SOFTWARE\Microsoft\SQMClient\MachineId`; `SYSTEM\CurrentControlSet\Control\SystemInformation\ComputerHardwareIds` | `src/spoofer.cpp`; btbd `User/main.c` |
| SMBIOS cache | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` (REG_BINARY) | btbd `User/main.c`; `src/spoofer.cpp` |
| DHCPv6 DUID | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Dhcpv6DUID` (REG_BINARY) | btbd `User/main.c` |
| EDID | `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\...\Device Parameters\EDID` (REG_BINARY) | btbd `User/main.c` |
| Tracing drivers | `SystemModuleInformation = 0x0B` via `ZwQuerySystemInformation` (module base scan); `IOCTL_NSI_PROXY_ARP`/dispatch swap targets as above | mutante `utils.cpp`; EASY `util.hpp`; btbd `Kernel/util.h` |

---

## 5. Comparison scores (honest, /10)

"Detection risk" is scored as **10 = lowest risk of being flagged / least invasive**, 1 = highest. Scores are engineering judgement from the reviewed source, not lab anti-cheat results. Coverage counts only what the tool changes, not how reliably it survives a reboot.

| Tool | Coverage (reg/SMBIOS/vol/MAC/disk/GPU/TPM/EFI/WMI/CHID) | Kernel / firmware depth | Safety, backup, restore | UI / UX | Build simplicity | Detection risk (10 = safest) | Tests |
|---|---:|---:|---:|---:|---:|---:|---:|
| **spectre 1.7** | 5 | 1 | 9 | 8 | 10 | 5 (no driver, but known shape gaps and no hardware coverage) | 9 |
| EASY-HWID-SPOOFER | 8 | 9 | 2 | 6 | 5 | 2 (dispatch hooks, hardcoded offsets, unsigned) | 1 |
| btbd/hwid | 8.5 | 9 | 1 | 2 | 5 | 2 (hooks + destructive deletes, archived) | 1 |
| mutante | 5 | 8 | 4 | 1 | 4 | 4 (no hooks, but internal patches/signatures, unsigned) | 1 |
| negativespoofer (EFI) | 4 | 8 (pre-boot) | 4 | 2 | 4 | 5 (consistent pre-boot; unsigned EFI, Secure Boot/boot dependency) | 1 |
| Alex3434/wmi-static-spoofer | 2 | 6 | 5 | 1 | 4 | 3 (one-shot memory patch, stale offsets) | 1 |
| Monotone-HWID-Spoofer | 3 | 1 | 2 | 5 | 8 | 2 (opaque binaries, no restore) | 1 |
| Arty3/HWID-Spoofer | 4 | 6 | 2 | 3 | 5 | 2 (IOCTL failures, SMBIOS zeroing, dispatch hooks) | 1 |
| ReFo0/hwidspoofer | 5 | 8 | 2 | 2 | 4 | 1 (kdmapper, socket, cache cleaning) | 1 |
| TarekBtw/kernel-driver-rwx-spoofer | 5 | 8 | 2 | 2 | 4 | 1 (KDMapper, TPM XOR, dispatch hooks) | 1 |

What the table means for spectre: it should not chase the "kernel depth" column at the cost of the safety/UI/build columns where it already wins. Its realistic product position is the **safest, reversible, auditable user-mode spoofer**; the gap to close is honest coverage and consistency, not hook count.

---

## 6. What to implement next round in spectre

All items below are pure/user-mode changes and can be built and unit-tested without a driver, elevation, or touching the live registry/disk. Each should be added to `build.bat` and `tests.bat` compile lists if it is a new `.cpp`.

| Priority | File(s) | Concrete additions |
|---|---|---|
| P0 | `src/smbios.hpp/.cpp` | `bool validateSmbiosTable(const std::vector<uint8_t>& blob, std::string& error);` (walk, bounds, double-NUL string sets, string indexes, type 127). Call it before write in `spoofSmbios()` and on read in audit. Extend `SmbiosPatchResult` with `memorySerialsPatched`; in `patchSmbiosTable` add type 17 `patchSerial(0x18)`, `patchSerial(0x19)`, `patchSerial(0x1A)` guarded by `length >= 0x1B`. Remove type 4 random CPUID from default. |
| P0 | `src/spoofer.cpp` (`spoofChid`) + new `src/chid.hpp/.cpp` | `std::string chidUuidV5(const uint8_t ns[16], const std::string& name)` (SHA-1 via already-linked BCrypt; set version 5 + RFC 4122 variant); `std::vector<std::string> deriveComputerHardwareIds(const SmbiosIdentity&, int count)`; `bool looksLikeChidV5(const std::string&)`. Preserve observed count, gate on SMBIOS success, or switch default to delete-and-regenerate after VM verification. Tests with fixed SHA-1 vectors. |
| P1 | `src/audit.hpp/.cpp`, `collectAudit()` in `src/spoofer.cpp` | `struct SmbiosSnapshot { std::string uuid, systemSerial, boardSerial, chassisSerial, memorySerial, memoryPart; int memoryCount; int oemStringCount; bool readable; };` two readers: `parseSmbiosSnapshot(blob)` (pure, reused by patch/audit) and `readLiveSmbiosSnapshot()` calling `GetSystemFirmwareTable('RSMB', 0, ...)`; comparator `auditFirmwareCacheDiff(live, cached)` producing explicit `[h] firmware ...` vs `[u] cache ...` lines. Add `chidVersionStats()` and `macFirstOctetClass()` pure helpers. |
| P1 | `src/util.hpp/.cpp` / new `src/net.hpp/.cpp` | `std::array<uint8_t,6> parseMac(...)`; `bool macIsLocallyAdministered(...)`; `bool macIsMulticast(...)`; `std::string deriveMacFromOriginal(const std::string& original, Rng&)` (preserve universal OUI, keep LAA if already LAA); `bool shouldSpoofNic(const std::string& description, unsigned ifType)`; `std::vector<NicInfo> enumerateAdapters()` via `GetAdaptersAddresses` (dynamic-load `iphlpapi.dll` or add `iphlpapi.lib`); map `NetCfgInstanceId` to class keys in `spoofMac`. |
| P1 | `src/spoofer.cpp` (`spoofRegistryIds`) | Add only-if-exists policy entries: `Dhcpv6DUID` (preserve `REG_BINARY`, same length), `AccountDomainSid`, `PingID` (GUID-shaped), `ComputerHardwareId` singular. Keep `SusClientIdValidation` binary untouched and `DigitalProductId` untouched. |
| P1 | `src/spoofer.cpp` (`collectAudit`) | Volume audit: show both raw boot-sector serial and `GetVolumeInformationW` cached serial; compare. MAC audit: show active adapter current/permanent MAC next to registry override and flag locally administered OUIs. CHID audit: actual UUID version nibble of every entry, not only "version-shaped". |
| P2 | `src/spoofer.cpp` (`collectAudit`) | `GetFirmwareType()` (UEFI/BIOS), Secure Boot/TPM service presence, GPU/PCI display class registry entries as `[h]`; use `isPlaceholderSerial()` to tag OEM placeholders instead of printing them as real IDs. |
| P2 | `src/smbios.cpp` | Optional type 11 OEM Strings patch behind an explicit flag/profile; optional deterministic `SmbiosIdentity` extraction helper shared by CHID and audit. |
| P3 (later, separate) | `driver/spectre_kdrv.cpp`, `driver/spectre_kdrv.inf`, `driver/build-driver.bat`, `src/kdrv.hpp/.cpp` | WDK-only, opt-in disk upper filter + control IOCTLs (`CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)`), SCM loader, fail-closed signature table, no hooks/TPM/NDIS internal patching, no mapper. Not built by default, not testable without test signing/VM. |

**Feasible to code today without a driver (and without admin for build/tests):** all P0-P1 rows (SMBIOS validator + type 17, CHID v5 helpers, live-vs-cache audit, MAC OUI/filter helpers, registry policy additions, audit display changes) and the pure parts of P2. Applying live writes still needs elevation and should stay dry-run-first. Kernel/EFI work (Rank 5/6) is design-only for now and should remain in a separate `driver/` folder with its own build script so the default MSVC-only `build.bat` and the safety profile stay intact.

### 6.1 Tests to add in `tests.cpp` (no elevation)

- `validateSmbiosTable`: truncated blob, structure length < 4, missing double-NUL, string index out of range, missing type 127, valid table (types 1/2/3/17) passes.
- `patchSmbiosTable`: type 17 serial/asset/part rewritten with identical length and preserved character classes; type 11 untouched by default; type 4 untouched by default; patched blob still passes `validateSmbiosTable`; placeholder serial (`To Be Filled By O.E.M.`) policy is explicit and tested.
- `chidUuidV5`: RFC 4122 test vector (e.g. DNS namespace + `www.example.com` -> known v5 UUID); version nibble is 5, variant is RFC 4122; same input yields same output; count preserved; never emits v4.
- `deriveMacFromOriginal`: universal unicast input keeps OUI and clears multicast; LAA input stays LAA; never returns original/all-zero/broadcast/multicast; `shouldSpoofNic` rejects virtual/VPN/Bluetooth descriptions.
- `parseSmbiosSnapshot` + `auditFirmwareCacheDiff`: fed synthetic live/cache blobs with different UUIDs -> emits both `[h]` and `[u]` entries and a mismatch marker; identical blobs -> no mismatch.
- `auditChidVersion` / MAC first-octet helpers: v4 vs v5 detection, LAA OUI `02:`, multicast `01:`, universal `00:1A:2B`.
- `auditFormat` / `auditSummarize`: unchanged counts for new `[h]`/`[u]` labels; no regression in fake-WMI-free output.
- Registry policy table: `Dhcpv6DUID` only-if-exists and binary type/length preserved; `SusClientIdValidation` binary skipped; `DigitalProductId` never in default plan.

### 6.2 Open questions / not verifiable in this environment

- Exact Windows CHID v5 namespace and input derivation is not documented in the sources read; do not claim a fabricated set is identical to what Windows would derive. Verify delete-and-regenerate on a disposable VM first.
- Actual behavior of `GetSystemFirmwareTable('RSMB')` vs registry `SMBiosData` after a reboot/cache refresh must be measured on the target Windows build; the timeline above reflects documented API sources and the cache/reboot comments in the reviewed projects, not a live experiment here.
- Whether `NtSetSystemInformation(SystemRegisterFirmwareTableInformationHandler)` works from a normal WDK driver on current Windows 10/11 builds is untested and undocumented; treat as experimental VM work only.
- No WDK build, no test-signing boot and no driver load were performed; the `driver/` proposal is a design, not a tested artifact.
- Anti-cheat detection scores in section 5 are engineering judgement, not measurements from a protected game or anti-cheat.

## Bottom line

1. Kernel spoofers beat spectre on hardware-visible coverage (disk serial, GPU SMBIOS physical table, MAC/ARP, TPM) but lose on restore, safety, testability and build simplicity.
2. The most valuable next move is not a driver: it is making `--audit` compare live firmware, WMI cache, registry, disk descriptors and active adapters, then closing SMBIOS/CHID/MAC consistency gaps.
3. A kernel driver should be a separate, opt-in WDK-only component (prefer a disk upper filter over dispatch hooks) and must never be unsigned, test-signed by default or loaded via a mapper.
4. EFI pre-boot spoofing is out of scope for spectre's safety model; document it and report firmware state read-only instead.
5. Every recommendation in section 6 except the P3 driver row is implementable and unit-testable today with MSVC and no elevation.

---

## 7. Source index

- Microsoft Learn: [GetSystemFirmwareTable](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable), [IOCTL_STORAGE_QUERY_PROPERTY](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ni-ntddstor-ioctl_storage_query_property), [IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddstor/ni-ntddstor-ioctl_storage_get_media_serial_number), [Test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing), [Driver signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-).
- Headers/standards: [EDK2 SmBios.h](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/IndustryStandard/SmBios.h), [phnt ntexapi.h](https://github.com/winsiderss/phnt/blob/master/ntexapi.h), [mingw-w64 winioctl.h](https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/winioctl.h), [mingw-w64 ntddstor.h](https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/ntddstor.h), DMTF SMBIOS specification (DSP0134).
- Repositories pinned as linked in section 1; repository stars/pushes/licenses observed via GitHub API on 2026-12-19.
- Local references: `docs/RESEARCH-NOTES.md` (defects F1-F15), `src/smbios.cpp`, `src/smbios.hpp`, `src/spoofer.cpp`, `src/util.cpp`, `src/main.cpp`, `src/audit.cpp`, `src/audit.hpp`, `README.md`, `build.bat`, `tests.bat`.
