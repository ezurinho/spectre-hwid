# spectre

User-mode HWID spoofer for Windows 10/11 (x64). One console exe, no driver, no service install.
Every value it changes is backed up first, and `--restore` puts the machine back exactly as it was.

```
spectre --gui                  open the Windows dialog (profile picker, dry run, clean, restore)
spectre --list                 show the identifiers a fingerprinter reads
spectre --profiles             list built-in profiles and saved custom profiles
spectre --profile-save mine --only registry,mac --traces   save a custom profile
spectre --profile-delete mine  remove a custom profile
spectre --spoof --profile mine run the saved profile (with --dry-run to preview)
spectre --spoof                randomize all supported identifiers
spectre --spoof --profile full     registry + SMBIOS + volume + MAC + hostname + traces
spectre --spoof --profile quick    registry + MAC + volume (no SMBIOS, no traces)
spectre --spoof --profile stealth  registry + SMBIOS + volume + MAC + traces, keeps hostname
spectre --restore              revert everything from the backup
spectre --clean                clear local traces
spectre                        interactive menu
```

`--profile` sets the option set; `--only` takes precedence when both are given. `--hostname`,
`--traces` and `--dry-run` can still be added on top of a profile.

## Windows dialog (1.2)

`spectre --gui` opens a native Windows dialog (no terminal) with the same actions as the console menu: pick a built-in or saved profile from the dropdown, tick **Dry run** to preview, then **Spoof now**, **Preview (dry run)**, **Clean traces** or **Restore backup** (enabled only when a backup exists). The header line shows the current profile switches and the backup path (`%ProgramData%\Spectre\backup.json`), and the log box lists every applied, skipped or failed value from the run. **Refresh profiles** reloads the saved custom profiles without closing the window; **Close** exits. Build: `src\gui.cpp` with plain Win32 controls (`comctl32`, `user32`, `gdi32`), no extra runtime dependencies; start it from a shortcut or `spectre.exe --gui`.

## Custom profiles (1.1)

Built-in profiles are `full`, `quick` and `stealth`. You can also save your own:
`spectre --profile-save mine --only registry,mac --traces` writes `mine` to
`%ProgramData%\Spectre\profiles.txt` (one line per profile, `name|rsvmht|description`, the
six flag positions are registry, smbios, volume, mac, hostname, traces). `spectre --profiles`
lists built-ins and customs with their switches; `spectre --profile-delete NAME` removes a
custom profile. Built-in names cannot be overwritten or removed, names are limited to 24
letters, digits, `-` and `_`, and unknown switches are rejected. `--spoof --profile mine`
uses the saved switches; `--dry-run` still reports what would change without writing.

## What it changes

| Identifier | Where it lives | How spectre changes it |
|---|---|---|
| `MachineGuid` | `HKLM\SOFTWARE\Microsoft\Cryptography` | new random v4 GUID |
| `HwProfileGuid` | `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001` | new random v4 GUID |
| `ProductId` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | new value shaped like a retail id (`00330-80000-00000-AA123`) |
| `Setup\Pid` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup` | new retail-shaped id when the value exists |
| `ProductId` (32-bit view) | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion` | new retail-shaped id when the value exists |
| `DigitalProductId` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | 15 random bytes (backed up), only when the value exists; can affect product activation |
| `SQMClient\MachineId` | `HKLM\SOFTWARE\Microsoft\SQMClient` | new random GUID |
| `SusClientId` / `SusClientIdValidation` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` | new GUID when the value exists |
| SMBIOS UUID | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` | 16-byte version-4 UUID in place, SMBIOS byte order |
| SMBIOS serials | same blob, types 1 / 2 / 3 | system serial, baseboard serial + asset tag, chassis serial + asset tag; same length, printable, same string index |
| SMBIOS processor ID | same blob, type 4 offset `0x08..0x0F` | 8 random bytes (never all 0x00 / all 0xFF); the 8-byte CPUID field, visible after reboot |
| `ComputerHardwareIds` | `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` | written with the SMBIOS spoof: 2-4 new random CHID GUIDs (`{XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX}`, uppercase, REG_MULTI_SZ), only when the value already exists; backed up |
| Volume serial | NTFS boot sector, offset `0x48` | new 32-bit serial, verified by re-reading the sector |
| MAC address | `NetworkAddress` on every NIC class entry | new locally administered unicast MAC (`02:xx:...`) |
| Hostname (opt-in, `--hostname`) | `SetComputerNameExW` | `DESKTOP-XXXXXXX` |
| Traces (`--traces`) | `%TEMP%`, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`, `Prefetch`, `%LOCALAPPDATA%\D3DSCache`, `CrashDumps`, WER report archive/queue, `Recent`, `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` + `iconcache_*.db`, DNS, ARP, RDP MRU | best-effort delete + cache flush |
| Registry traces | `RunMRU`, `RecentDocs`, `UserAssist`, `MountPoints2`, `bam\State\UserSettings\*` | values / keys removed (backup not needed, they are usage history) |
| Network history | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`, `Signatures\Unmanaged`, `Signatures\Managed` | subkeys removed (SSID / gateway MAC / timestamps); the machine reconnects as a new network profile. Not restored by `--restore` |
| Event logs | Application, System | `ClearEventLog` best effort (Security is skipped; it needs extra rights) |

Options: `--profile full,quick,stealth`, `--only registry,smbios,mac,volume,hostname`, `--dry-run`, `--traces`.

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
- Version: **1.2** (native Windows dialog + custom profiles). The build reports it through `--profiles` and saved profile files under `%ProgramData%\Spectre\profiles.txt`.
- Tests: `tests.bat` covers SMBIOS table patching (types 1/2/3 and the type 4 processor
  ID), UUID shape, serial/MAC/product-id generators and hex encoding. They do not touch the
  registry or disk.
- `third_party/json` is nlohmann/json (MIT), used for the backup file.
- Test count: `build\spectre-tests.exe` prints `334 checks, 0 failures`.
