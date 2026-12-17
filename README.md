# spectre

User-mode HWID spoofer for Windows 10/11 (x64). One console exe, no driver, no service install.
Every value it changes is backed up first, and `--restore` puts the machine back exactly as it was.

```
spectre --list                 show the identifiers a fingerprinter reads
spectre --spoof                randomize all supported identifiers
spectre --restore              revert everything from the backup
spectre --clean                clear temp, prefetch, DNS/ARP caches, RDP history
spectre                        interactive menu
```

## What it changes

| Identifier | Where it lives | How spectre changes it |
|---|---|---|
| `MachineGuid` | `HKLM\SOFTWARE\Microsoft\Cryptography` | new random v4 GUID |
| `HwProfileGuid` | `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001` | new random v4 GUID |
| `ProductId` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | new value shaped like a retail id (`00330-80000-00000-AA123`) |
| `SQMClient\MachineId` | `HKLM\SOFTWARE\Microsoft\SQMClient` | new random GUID |
| `SusClientId` / `SusClientIdValidation` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` | new GUID when the value exists |
| SMBIOS UUID | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` | 16-byte version-4 UUID in place, SMBIOS byte order |
| SMBIOS serials | same blob, types 1 / 2 / 3 | system serial, baseboard serial + asset tag, chassis serial + asset tag; same length, printable, same string index |
| Volume serial | NTFS boot sector, offset `0x48` | new 32-bit serial, verified by re-reading the sector |
| MAC address | `NetworkAddress` on every NIC class entry | new locally administered unicast MAC (`02:xx:...`) |
| Hostname (opt-in, `--hostname`) | `SetComputerNameExW` | `DESKTOP-XXXXXXX` |
| Traces (`--traces`) | `%TEMP%`, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`, `Prefetch`, `Recent`, DNS, ARP, RDP MRU | best-effort delete + cache flush |

Options: `--only registry,smbios,mac,volume,hostname`, `--dry-run`, `--traces`.

## Safety

- Before the first write, the original registry value (type + bytes, or "value did not exist"),
  the original 512-byte boot sector and the original hostname are saved to
  `C:\ProgramData\Spectre\backup.json`.
- Repeated spoofs keep the first backup, so `--restore` always returns to the pre-Spectre state.
- `--dry-run` prints every value it would write and touches nothing.
- Volume write path: locks the volume and writes through it; if the volume is the running system
  volume and cannot be locked, it writes the same 512-byte sector through `\\.\PhysicalDriveN`
  at the partition offset, then re-reads the sector and checks the serial.
  A non-NTFS volume or bad `55 AA` signature is skipped.
- SMBIOS patching only overwrites bytes inside existing fields. Structure lengths, string lengths
  and string indices never change, so the table still parses.

## What it does not cover

These come from hardware or kernel-only interfaces and a user-mode tool cannot change them:

- Disk firmware serial / ATA IDENTIFY data (`IOCTL_STORAGE_QUERY_PROPERTY`, SMART, NVMe Identify)
- TPM identifiers and EK certificate
- GPU serial / UUID (NVIDIA SMIL, registry-less queries)
- CPUID / processor ID
- RAM SPD serials
- Monitor EDID
- EFI NVRAM variables

Anti-cheat drivers also read directly from the storage stack and firmware, so do not expect a
user-mode spoofer to hide a banned machine from a kernel anti-cheat. Treat spectre as an
identifier randomizer for testing, privacy and tooling, not as a guarantee.

## Notes

- SMBIOS, hostname and volume serial changes show up everywhere after a reboot; MAC overrides
  apply when the adapter restarts.
- The SMBIOS path needs read/write on `mssmbios\Data` (elevated prompt).
- Build: `build.bat` (MSVC, C++20, `/W4 /permissive-`). Output `build\spectre.exe`.
- Tests: `tests.bat` covers SMBIOS table patching, UUID shape, serial/MAC/product-id generators
  and hex encoding. They do not touch the registry or disk.
- `third_party/json` is nlohmann/json (MIT), used for the backup file.
