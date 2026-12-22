# Security

## Supported versions

Only the latest release, `v1.63` and newer, gets fixes. Older releases are
snapshots with no support.

## Reporting

Open a private security advisory on this repository (Security -> Report a
vulnerability). Do not file a public issue for a problem that lets another
local process tamper with the backup or its checksum, redirect or substitute
the update download, or makes a spoof, restore or clean run write outside its
documented targets.

Include the output of `spectre --version`, the Windows version, the exact
command or GUI action, the steps that reproduce the problem and the expected
result. Remove hardware serials and machine IDs from the report.

## Threat model

spectre is a local Windows 10/11 x64 user-mode HWID spoofer: one console/GUI
exe, no driver and no service install. It reads and changes system identifiers
for the machine it runs on:

- Registry IDs: `MachineGuid`, `HwProfileGuid`, `ProductId` / `Setup\Pid`,
  SQM `MachineId`, `SusClientId`, `ComputerHardwareIds`, `BIOSReleaseDate`,
  `Dhcpv6DUID`, and `NetworkAddress` on real Ethernet/Wi-Fi NIC entries.
- The SMBIOS table under `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data`:
  system UUID, serials and asset tags, opt-in processor ID, memory fields and
  OEM strings, patched in place at the same lengths.
- The NTFS boot sector serial at offset `0x48`, re-read and verified. The running Windows
  volume is skipped unless `--allow-system-volume` (or the GUI checkbox) is set.
- The hostname when `--hostname` is passed (`SetComputerNameExW`, DNS and NetBIOS names).
- With `--traces`: temp folders, Prefetch, DNS/ARP, RDP MRU, shell history,
  launcher web caches, and NetworkList profile/signature keys. These are
  deletions, not restores.

`--audit`, `--list`, `--consistency` and `--dry-run` are read-only. Writing SMBIOS needs
read/write on `mssmbios\Data`, which requires an elevated prompt; the GUI
relaunches itself through UAC. State lives in `%ProgramData%\Spectre`
(overridable with `SPECTRE_DATA_DIR`): `backup.json` plus its `.sha256`
sidecar, named backup slots, `profiles.txt`, `ui.txt`, `identity.seed`,
`history.log` and the saved audit/report files.

The exe opens no listening socket, installs no driver or service, and injects
into no process. Its only network traffic is HTTPS (WinHTTP) to
`api.github.com` for the release check and the release asset download for
`--update`, which is verified against `SHA256SUMS.txt` before the swap. Offline
or rate-limited, the check fails cleanly and changes nothing.

spectre does not hide from kernel anti-cheat. Hardware and kernel-only sources
(disk firmware serials, TPM/EFI, GPU serial, CPUID, RAM SPD, monitor EDID) remain
visible, and anti-cheat drivers read the storage stack and firmware directly. A
report showing the build reaching any host other than GitHub, writing outside
its documented targets, or restoring a backup that fails checksum verification
is the most useful kind.

## Known gaps

- `spectre.exe` is unsigned. Windows SmartScreen may warn because no
  code-signing certificate is configured; that is expected, not a vulnerability.
- Changes are system-wide and show up everywhere after a reboot (SMBIOS,
  hostname, volume serial); MAC overrides apply when the adapter restarts.
- Keep backups. `--restore` depends on `%ProgramData%\Spectre\backup.json` and
  its sidecar; a changed or missing checksum makes restore refuse unless
  `--force` is passed. Repeated spoofs keep the first backup, and trace cleaning
  or NetworkList removal is not reversible.
- The state folder holds original hardware IDs in plain text under
  `%ProgramData%\Spectre`; it is not encrypted.
- `DigitalProductId`, when backed up, stores the activation blob in plain text
  and is excluded from identity randomisation by default.

This project has no bug bounty.
