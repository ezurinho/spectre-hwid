spectre 1.25 - doctor preflight + spoof history

- New `spectre --doctor`: read-only preflight that checks Windows version readability,
  elevation, data-folder writability, backup presence and integrity, SMBIOS key access
  and system disk free space; prints [OK]/[FAIL] lines and a `ready N/N` verdict so a
  failed spoof is explained before anything is written
- New spoof history: every real spoof/restore/clean run (CLI and GUI) appends one line
  to %ProgramData%\Spectre\history.log (capped at 200 lines, failures recorded as
  spoof-failed/restore-failed, dry runs skipped)
- New `spectre --history`: shows the last 20 runs plus the total count
- Pure helpers doctorFormat, doctorVerdict, spoofHistoryLine, parseSpoofHistory
  covered by tests
- 1522 checks, 0 failures; --doctor verified ready 6/6 on the dev machine, --history
  verified against real spoof/restore runs
