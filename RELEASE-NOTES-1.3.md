spectre 1.3

- Real auto update: `spectre --check-update` asks GitHub for the latest release; `spectre --update` downloads spectre.exe + SHA256SUMS.txt over HTTPS (WinHTTP), verifies SHA-256 with BCrypt and swaps the exe in place (spectre.exe.old kept). Dialog buttons: Check for updates / Download and update.
- Safer defaults from the reference research (docs/RESEARCH-NOTES.md): dry run no longer cleans traces (side-effect free), Spoof now honours the Dry run checkbox, MachineGuid/SusClientId plain GUID shape, HwProfileGuid/SQM braced, SusClientIdValidation binary left alone, DigitalProductId left untouched (activation), ComputerHardwareIds regenerated only when the SMBIOS patch succeeded.
- SMBIOS header hygiene: RawSMBIOSData Length fixed when zero/oversized.
- 368 test checks, 0 failures.
