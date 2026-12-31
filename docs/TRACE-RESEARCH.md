# Trace research notes (round 32, version 1.102)

Date: 2026-12-30

This file lists the public sources read for the 1.84 to 1.102 rounds, what
spectre now rotates or clears, and what is left out on purpose.
All checks on this PC were read-only (key and folder counts only).

## 1.102 round (round 32)

Sources read for 1.102: the repo code (`src/agent.cpp`, `src/agent.hpp`,
`tests.cpp`), the 1.101 agent memory and docs, and the read-only local checks
on this PC. No new web sources this round because the work is the fourth round
of the repo agent. No new spoof targets this round.

What 1.102 adds to the repo agent:

- Retry boost: `agentRetryBoost` returns `1.1` for a blocked action whose
  cooldown has passed and `1.0` while it is cooling or unknown, and
  `agentDecide` multiplies the candidate score by it so a cooled-down action
  is retried instead of being skipped forever.
- Ready and stale blocks: `agentBlockedReadyCount` counts blocks whose cooldown
  passed, `agentStaleBlockedCount` counts blocks ready for retry for 7 days or
  more. `agentSummarize` adds `readyBlockedCount`; the observation adds
  `memoryReadyBlocks` and `memoryStaleBlocks`; `memory_health` detail shows
  both counts; the observation JSON adds `memory.ready_blocks` and
  `memory.stale_blocks`.
- Status detail: `--agent-status` prints per-context lines (wins, losses,
  rate, confidence, fail streak), adds `(N ready)` to the summary line when a
  block is ready to retry, and `--agent-json` adds `ready_blocked_count` and
  context `confidence` and `confidence_label` fields.
- New actions: `refresh_agent_docs` rewrites the README `## Repo agent`
  section from the shared template when it is missing CLI flags or names;
  `prune_stale_blocks` removes blocked entries ready for retry for 7+ days.
- New checks: `agent_docs` (the README Repo agent section lists every agent
  command, `agent-memory.json` and `hit rate`), `renders_valid` (all 6 render
  PNGs exist, start with the PNG signature and are at least 1 KB). `deps` now
  fails when a workflow action is floating, not only when a file is missing.
- On this PC: Ran 3 cycles on the 1.102 checkout: `record_audit_score` (realism 70/100 mixed), `record_observation` (15/16 checks ok, tests 4629/4629, saved) -> `nothing to do`. Hit rate 92% (11/12), 0 blocked; exact last line `agent: nothing to do · hit rate 92% (11/12) · 0 blocked`. Observe: version 1.102, tests 4629/4629 (saved), 15/16 checks ok (failed: `consistency_report`, 5 read-only issues on this PC, codes in `.agent/consistency.json`), CI windows: success @f90a463; audit report 232 entries, present 180, missing 52, realism 70/100 (mixed).

Left out on purpose for 1.102:

- No automatic release, tag or push from the agent.
- No automatic spoof: the agent reads `--consistency` and `--audit` only and
  never writes machine IDs.
- No auto-fix for broken docs links or floating workflow pins: those checks
  report them, because the right target is a human choice.

## 1.101 round (round 31)

Sources read for 1.101: the repo code (`src/agent.cpp`, `src/agent.hpp`,
`tests.cpp`), the 1.100 agent memory and docs, and the read-only local checks
on this PC. No new web sources this round because the work is the third round
of the repo agent. No new spoof targets this round.

What 1.101 adds to the repo agent:

- Context recency: after 5 tries of the same kind + context, `agentRateFor`
  blends the shrunk context rate with the rate over the last 5 outcomes of
  that kind + context, so a context that starts failing drops faster. With 5
  or fewer tries the 1.100 behavior stays.
- Fresh-failure score penalty: `agentStreakPenalty` lowers a candidate score
  by `1 / 1.2` when its kind or context has one fresh failure
  (`agentScoreWithStreak`), so a just-failed action drops below a clean one
  before the block rule kicks in. Blocked kinds are handled by the cooldown.
- Cooldown backoff: `agentBlockCooldownSecondsFor` keeps the 6 hour cooldown
  at 2 failures, then waits 12 hours at 3 and 24 hours from 4 failures on.
  `agentIsBlockedAt`, `agentBlockedRemainingSeconds` and `--agent-status` use
  the failure count.
- Recent hit rate: `agentRecentHitRate` computes the hit rate of the last 10
  history entries. `--agent-status` prints `recent NN% (wins/count)` and
  `--agent-json` adds `recent_hit_rate`, `recent_hit_rate_percent`,
  `recent_wins` and `recent_count`.
- New actions: `sync_release_notes` fixes the release notes title version and
  test count (or appends a `Tests` line when the count is missing);
  `sync_sums_comment` updates the version in the `SHA256SUMS.txt` comment line
  (or adds the standard comment when the line is missing).
- New checks: `docs_links` (local links in `docs/*.md` and the release notes
  resolve from the repo root or the file's folder), `release_notes_truth`
  (title starts with `# spectre <ver>` and the test count matches the saved
  tests), `verify_repo` (core files exist, `build.bat` and `tests.bat` compile
  `src\agent.cpp`, `tests.bat` runs `spectre-tests.exe`, `release.yml`
  publishes `spectre.exe` and `SHA256SUMS.txt.sig`). `version_consistency`
  adds the `SHA256SUMS.txt` comment version and requires all 6 renders.
- Safer observe: `agentObserve` computes `testExeStale` (the built test exe is
  older than the newest source edit) and skips the live run when it is stale;
  `refresh_test_results` refuses a stale exe. Observation JSON adds
  `tests.exe_stale`, `memory.recent_hit_rate` and `memory.contexts`.
- On this PC: ran 2 real cycles: `record_observation` (13/14 checks ok, tests 4547/4547, saved) -> `nothing to do`. Hit rate 90% (9/10), 0 blocked; exact last line `agent: nothing to do · hit rate 90% (9/10) · 0 blocked`. Observe: version 1.101, tests 4547/4547 (saved), 13/14 checks ok (failed: `consistency_report`, 5 read-only issues on this PC, codes in `.agent/consistency.json`), CI windows: success @e9c9b3a; audit report 232 entries, present 180, missing 52, realism 70/100 (mixed).

Left out on purpose for 1.101:

- No automatic release, tag or push from the agent.
- No automatic spoof: the agent reads `--consistency` and `--audit` only and
  never writes machine IDs.
- No auto-fix for broken docs links: `docs_links` reports them, because the
  right target is a human choice.

## 1.100 round (round 30)

Sources read for 1.100: no new web search or fetch this round because the
search quota is exhausted until 2026-12-30 00:00 UTC. Sources were the
previous repo notes (rounds 1-29 in this file), the repo's own checks
(`--consistency`, `--audit`, `tests.bat`), the 1.99 agent code and memory,
and read-only local checks on 2026-12-29. No new spoof targets this round:
the work is the second round of the repo agent.

What 1.100 adds to the repo agent:

- Context-aware success rates: `agentRateFor(kind, context)` shrinks the
  context wins/losses toward the kind rate with a prior of 2 tries. Memory
  keeps `contexts` keyed `kind|context` (wins, losses, tries, fail_streak,
  last). `agentDecide` scores each candidate with its own context rate.
- Recency-weighted kind rate: `agentRate(kind)` is half the Laplace rate
  `(wins + 1) / (wins + losses + 2)` and half the rate over the last 10
  outcomes of that kind. With 10 or fewer tries it equals the Laplace rate;
  after a long streak it reacts faster.
- Failure streaks: every kind and context stores `fail_streak`, which grows
  on a failure and resets to 0 on a win.
- Cooldown before retrying a blocked action: a blocked kind + context waits
  6 hours (`agentBlockCooldownSeconds`) from its last failure. Inside the
  cooldown `run_cycle` skips it (`skipped_blocked`); after the cooldown it
  gets one more try (`retried_after_cooldown`). A new failure restarts the
  cooldown and counts the failure; a win clears the block.
- Explore a lower-ranked action when the top one is blocked
  (`explored` in the cycle JSON and text), and never sit idle:
  `record_observation` writes `.agent/last-cycle.json` (observation summary,
  checks, tests, CI state) when nothing is broken, once per UTC day or when a
  repo signal changes. A second cycle with the same signals reports
  `nothing to do` honestly.
- Per-kind confidence in `--agent-status`: `tries / (tries + 3)` with labels
  `none`, `low`, `medium`, `high`; the status text also shows the failure
  streak and, for each blocked action, `ready to retry` or the wait time.
- New actions: `sync_notes_version` (README Notes `- Version: **X**` line,
  now part of `version_consistency`), `compact_memory` (archives the oldest
  history entries to `.agent/memory-history-<stamp>.json` and keeps the
  newest 100 when history passes 150), `record_observation` (saves
  `.agent/last-cycle.json`).
- New check: `memory_health` (history length, blocked count, hit rate).
- Faster observe: `agentObserve` reuses fresh saved test results and only
  runs `build\spectre-tests.exe` when the stamp is missing or older than the
  sources (`agentShouldRunLiveTests`). Observation JSON adds `tests.source`
  and a memory summary. `--agent-repo DIR` and the existing CLI flags stay
  the same.
- On this PC: ran 8 real cycles: `refresh_test_results` failed once (4444 checks, 1 failure while the saved stamp was missing), then `refresh_test_results` (4444 checks, 0 failures) -> `record_observation` (10/11 checks ok, saved tests) -> `nothing to do`. Hit rate 89% (8/9), 0 blocked. Observe: version 1.100, tests 4444/4444, 10/11 checks ok (failed: `consistency_report`, 5 read-only issues on this PC), CI windows: success @16002d8; audit report 232 entries, present 180, missing 52, realism 70/100 (mixed).

Left out on purpose for 1.100:

- No automatic release or push from the agent: it never tags, publishes or
  pushes. The GitHub release stays a manual step.
- No automatic spoof: the agent reads `--consistency` and `--audit` only and
  never writes machine IDs.
- `.agent/consistency.json` keeps finding codes only (no values),
  `.agent/last-cycle.json` keeps check names and details only (no hardware
  ids), and `agent-memory.json` stores no hardware ids.

## 1.99 round (round 29)

Sources read for 1.99: no new web search or fetch this round because the
search quota is exhausted until 2026-12-30 00:00 UTC. Sources were the
previous repo notes (rounds 1-28 in this file), the repo's own checks
(`--consistency`, `--audit`, `tests.bat`) and read-only local checks on
2026-12-29. No new spoof targets this round: the work is the repo agent.

What 1.99 adds:

- Repo agent (`src/agent.hpp`, `src/agent.cpp`): same contract as the other
  ezurinho repos. `agentObserve` (observe), `agentDecide` (decide),
  `agentAct` (act), `agentLearn` (learn), `agentRunCycle` (run_cycle),
  `agentStatus` (status). No LLM, rules only, no new dependencies.
- Checks: `repo_root`, `version_consistency` (README badge, badge text,
  `## What 1.99 changes`, release notes file, 1.99 renders,
  FEATURE-COMPARISON and TRACE-RESEARCH titles), `readme_truth` (local links,
  Repo agent section, test count vs `.agent/test-results.json`),
  `docs_index`, `english_check` (README, docs, release notes and code
  comments; code spans and URLs are stripped; the word list lives in string
  literals so the scanner never flags itself), `checksums` (`SHA256SUMS.txt`
  format and signature when present), `memory_valid`, `deps` (pinned workflow
  actions and required files), plus the read-only `consistency_report` and
  `audit_report` on this PC.
- Actions: `sync_readme_badge`, `create_release_notes`, `sync_docs_version`,
  `sync_readme_tests`, `add_readme_agent_section`, `add_docs_index`,
  `fix_checksums_format`, `repair_memory`, `refresh_test_results`,
  `snapshot_consistency`, `record_audit_score`. Every action is safe and
  idempotent; a second run reports `changed: false`.
- Learning: `agent-memory.json` stores per-kind `wins`, `losses`, `tries`,
  `last`, the `blocked` list and the 200 newest history entries. The rate is
  `(wins + 1) / (wins + losses + 2)` (0.5 at the start), the score is
  `base * (0.25 + 0.75 * rate)`, and an action that fails twice for the same
  kind + context is blocked until a success clears it.
- GUI: Advanced view "Repo agent" card with the one-line status, "Run agent
  cycle" and "Agent dry run" buttons (same dark glass look as the other cards).
- CLI: `--agent-run`, `--agent-status`, `--agent-dry-run`, `--agent-json`,
  `--agent-reset-memory`, `--agent-repo DIR`.
- On this PC: ran 5 real cycles: `repair_memory` -> `refresh_test_results` (4283 checks, 0 failures) -> `snapshot_consistency` (5 issues, 2 notes, 106 checks, codes only) -> `record_audit_score` (realism 70/100, mixed) -> `nothing to do`. Hit rate 100% (4/4), 0 blocked. Observe: version 1.99, tests 4283/4283, 9/10 checks ok (failed: `consistency_report`, 5 read-only issues on this PC); audit report 232 entries, present 180, missing 52, realism 70/100 (mixed).

Left out on purpose for 1.99:

- No automatic release or push from the agent: it never tags, publishes or
  pushes. The GitHub release stays a manual step.
- No automatic spoof: the agent reads `--consistency` and `--audit` only and
  never writes machine IDs.
- `.agent/consistency.json` keeps finding codes only (no values), and
  `agent-memory.json` stores no hardware ids.

## 1.98 round (round 28)

Sources read for 1.98: no new web search or fetch this round because the
search quota is exhausted until 2026-12-30 00:00 UTC. Sources were the
previous repo notes (rounds 1-27 in this file) and local read-only registry
checks on 2026-12-29.

Read-only counts on this PC (2026-12-29):

| Target | Files or entries on this PC |
|---|---:|
| OneSettings `QueryParameters` `deviceid` / `deviceId` copies | 3: `appcompat\runtimesdbincloud` and `WSD\PushButtonReset` (64-bit) hold the SQM MachineId `{50872ca4-d1b2-49a0-b77d-3bae47b0ba23}`; `WOW6432Node\...\WSD\Setup360` holds `{d5d8b4dc-00d5-eb39-0b31-749c9dcc08ee}` |
| `SQM MachineId` (WOW64) | `{6D61E2C5-D710-4F7B-9AC2-0FAC223411F2}` (old value, differs from 64-bit) |
| `BuildGUID` (WOW64) | `ffffffff-ffff-ffff-ffff-ffffffffffff` (matches 64-bit) |
| DevDiv `DevMachineId`, `MachineGuid`, `InstallationId`, `UUID`, `DriveSerialNumber` | all present: `DevMachineId` = DeveloperTools deviceid, `MachineGuid` = registry MachineGuid, `UUID` = firmware SMBIOS UUID, `DriveSerialNumber` = disk 2 SCSI serial |
| Office `MotherboardUUID` | present (`{BE569074-113C-1180-5D58-2670789E0F22}` = `HardwareCache` `Uuid`) |
| Blizzard Error `UserUUID` | present (plain uppercase GUID) |
| WMP DMR `SerialNumber`, `UDN` | both present (braced uppercase GUIDs) |
| `HardwareCache` `HardDriveSerialNumber`, `MachineGuid` | disk serial = disk 1 SCSI serial; MachineGuid = OneDrive `MachineGuidCollection` (old copy) |
| `ComputerHardwareId` / `ComputerHardwareIds` | lowercase braced GUIDs (`{538860e2-...}`, list `{24d92c11-...}`) |
| MAC overrides | old overrides present on the two real NICs (Wi-Fi `46:65:5A:5B:5A:63`, GbE `72:DC:49:6B:11:D1`); the kernel debug adapter is skipped |
| `--audit` | entries 232 (was 220), present 180, missing 52, user-mode 223, hardware 9; realism 70/100 |
| `--consistency` | 106 checks (was 79), 5 issues, 2 notes |

What 1.98 adds:

- OneSettings `deviceid` copies: `--spoof` scans both OneSettings trees (64-bit
  and `WOW6432Node`) for `QueryParameters` subkeys and writes the same new
  `SQM MachineId` to every `deviceid` / `deviceId` value, keeping each copy's
  braces and letter case. `--list` shows the copy count; `--audit` adds
  `registry OneSettings copies`; `--consistency` adds
  `onesettings-deviceid-shape` and `onesettings-deviceid-mismatch`. On this PC
  the Setup360 copy held a different id, so the new check reports it as an old
  leftover.
- WOW64 copies: `SQM MachineId` under `WOW6432Node\Microsoft\SQMClient` and
  `BuildGUID` under `WOW6432Node\Microsoft\Windows NT\CurrentVersion` follow
  the new 64-bit values with their old braces and case. `--list` and `--audit`
  add `(WOW64)` entries; `--consistency` adds `sqm-machine-id-mismatch` and
  `build-guid-mismatch`.
- Mirror caches: `HardwareCache` `HardDriveSerialNumber` follows the matching
  SCSI disk serial and `MachineGuid` copies the new MachineGuid;
  `HardwareConfig` key and `LastConfig` use the new SMBIOS UUID; `HardwareCache`
  `Uuid` feeds Office `MotherboardUUID`; DevDiv `DevMachineId`, `MachineGuid`,
  `InstallationId`, `UUID` and `DriveSerialNumber` rotate and follow their
  sources; SMBIOS UUID text sync uses `smbiosUuidToText` / `smbiosUuidFromText`.
- Blizzard Error `UserUUID` and WMP DMR `SerialNumber` / `UDN` rotate when
  present (GUID shape kept).
- CHID case: `--consistency` accepts lowercase braced `ComputerHardwareId` and
  `ComputerHardwareIds` (Windows 11 style), so two false issues are gone, and
  `--spoof` keeps the existing CHID letter case. MAC overrides now use
  `pickMacBase` (permanent MAC, then live MAC, then old override) so a leftover
  wrong-OUI override heals on the next spoof.

Left out on purpose for 1.98:

- `FileAssociations` `MachineID`: rewriting it can change default app
  associations.
- Apple iCloud ids, MuMu / NemuServer UUID, and app-specific ids for Opera,
  BSXInstaller, osu!, Roblox Studio, i4Tool, Windscribe and Rockstar
  `ConfigGuid`: too app-specific or tied to app state, so they stay untouched.

## 1.97 round (round 27)

Sources read for 1.97:

- `conspiracyrip/VixenCleanerV2` `Cleaner/Install/WindowsInstall.h`: WMSDK
  `General` `ComputerName`, `UniqueID` and `VolumeSerialNumber`; EventLog
  `State\LastComputerName`; Tracing `Profile` and `FirewallAPI` (64-bit and
  `WOW6432Node` copies), `NCDTrace` and `PlugPlay`; OneSettings `deviceId`;
  and a generic `ProductId`. `Cleaner/Other/Other.h` deletes NVIDIA
  `Installer2\SystemID` and `ChipsetMatchID` (spectre rotates `SystemID`
  instead of deleting it).
- `NoMercy-ac/NoMercy` `source/Core/EngineR3_Core/src/Hwid/HW-Info.cpp`:
  reads `BootCKCLSettings` `GUID`, IE `Registration` `ProductId`, FirewallAPI
  `Guid`, `DefaultProductKey` `ProductId`, NVIDIA `Installer2` `SystemID` and
  GDID `ValidDeviceId` under
  `.DEFAULT\Software\Microsoft\IdentityCRL\DeviceIdentities\production\S-1-5-20`.
  It also reads Defender `SignatureCategoryID` and SoftwareProtectionPlatform
  `BackupProductKeyDefault`; both are left out on purpose.

Read-only counts on this PC (2026-12-29):

| Target | Files or entries on this PC |
|---|---:|
| GDID `ValidDeviceId` (`.DEFAULT` and `S-1-5-18`) | 7 SIDs, 14 values; `S-1-5-20` has an empty value |
| Tracing `Profile`, `Profile (WOW64)`, `FirewallAPI`, `FirewallAPI (WOW64)`, `NCDTrace`, `PlugPlay` | 6 keys present, paired copies match |
| NVIDIA `Installer2` `SystemID` | present (plain uppercase GUID) |
| `BootCKCLSettings` `GUID` | present (braced GUID) |
| IE `Registration` `ProductId` | present (`00330-80000-00000-AA996`) |
| `DefaultProductKey` `ProductId` | present (`00328-90000-00000-AAOEM`) |
| WMSDK `ComputerName`, `UniqueID`, `VolumeSerialNumber` | missing |
| OneSettings `deviceId` | missing |
| EventLog `State\LastComputerName` | present (`DESKTOP-KJKBGGD`, differs from the live hostname) |
| `--audit` | entries 220 (was 205), present 167, missing 53, user-mode 211, hardware 9 |
| `--consistency` | 79 checks, 5 issues, 2 notes |

What 1.97 adds:

- Hostname mirror fix: `--spoof` writes the new hostname to `Tcpip\Parameters`
  `Hostname` and `NV Hostname`, WMSDK `ComputerName` (HKCU) and EventLog
  `LastComputerName` (HKLM) after the hostname change. Old builds wrote the
  old name before the change. `--dry-run` shows the same new name on every
  line. `--list` adds `LastComputerName`; `--audit` adds
  `registry EventLog LastComputerName`; `--consistency` adds note
  `eventlog-hostname-differs`.
- GDID `ValidDeviceId`: `--spoof` rotates every non-empty `ValidDeviceId`
  under `.DEFAULT` and `S-1-5-18` `DeviceIdentities\production\<SID>`
  (16 chars: `02` + lowercase letters and digits). All copies of one SID get
  the same new value; different SIDs get different values. `--list` shows
  `GDID ValidDeviceId`; `--audit` adds `registry GDID ValidDeviceId`;
  `--consistency` adds `gdid-valid-deviceid-shape` and
  `gdid-valid-deviceid-mismatch`; `--restore` puts the old values back.
- Tracing control GUIDs: `--spoof` rotates `Guid` under
  `CurrentVersion\Tracing\Microsoft\Profile\Profile`,
  `...\FirewallAPI\FirewallAPI` (with `WOW6432Node` copies; both copies get
  the same new GUID), `...\NCDTrace\UmBusDriver\CtlGuid` and
  `...\PlugPlay\SETUPAPI\PlugPlay`. `--list` shows `Tracing Profile`,
  `Tracing FirewallAPI`, `Tracing NCDTrace` and `Tracing PlugPlay`; `--audit`
  adds 6 entries; `--consistency` adds `tracing-guid-shape` and
  `tracing-guid-mismatch`.
- NVIDIA `Installer2` `SystemID` (GUID, case kept), `BootCKCLSettings` `GUID`
  (braced), IE `Registration` and `DefaultProductKey` `ProductId` (retail
  digits random, OEM `AAOEM` kept), WMSDK `UniqueID` (GUID) and
  `VolumeSerialNumber` (DWORD), OneSettings `deviceId` (GUID). Missing values
  and wrong shapes are skipped and reported. `--list`, `--audit` and
  `--consistency` cover each one.
- `--help` and the GUI demo log list the new items.

What 1.97 leaves out on purpose:

- `OSProductPfn` and `OSProductContentId`: the same value on every install of
  an edition, so rotating them is not a per-install id change.
- SoftwareProtectionPlatform `BackupProductKeyDefault`, `LastProductKeyPid`
  and `ServiceSessionId`: activation state, not hardware ids (same as 1.95
  and 1.96).
- Defender `Signature Updates` `SignatureCategoryID`: update state, not a
  per-install id.
- `RegisteredOwner` and `RegisteredOrganization`: personal info, not an id.
  VixenCleanerV2 sets a generic name; spectre leaves them alone.
- `LastUsedUsername` and LogonUI `LastLoggedOnUser`: usage traces, not
  hardware ids. The 1.90 trace cleaner already clears the LogonUI values.
- Empty `ValidDeviceId` values (for example `S-1-5-20` on this PC): left empty
  so Windows can fill them; there is no id to rotate.
- Same as 1.84 to 1.96: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, SYSTEM.LOG1/2, pagefile, hiberfil,
  swapfile, Windows.old, Appraiser, TelemetryController, Orchestrator,
  AppRepository, UserChoice, OpenWithProgids, Search settings, GameDVR
  settings, TPM quote key, EAC service settings and the `Security` blob, ReFS
  volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`, `MountedDevices`,
  `DeviceContainers`, `DeviceClasses`, `PendingFileRenameOperations`,
  `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`, `Enum\PCI`, `Enum\ACPI`,
  `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`, `DevQuery` UUID, Direct3D
  `WHQLClass` and `SoftwareProtectionPlatform` values.

## 1.96 round (round 26)

Sources read for 1.96:

- `conspiracyrip/VixenCleanerV2` `Cleaner/Traces/HWID.h`: `WppRecorder_TraceGuid`
  under `Services\kbdhid\Parameters`, `Services\kbdclass\Parameters`,
  `Services\mouhid\Parameters` and
  `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Win32kWPP\Parameters`
  (one new GUID written to all four), and `MSICache` under
  `HKCU\Software\Classes\Installer\Dependencies` (random binary).
- UnknownCheats "All methods of retrieving unique identifiers (HWIDs) on your
  PC": `Win32kWPP\Parameters -> WppRecorder_TraceGuid` listed as a per-install
  registry serial.
- `gmh5225/HWID-Kernel-Spoofer` (DeepWiki): WPP trace GUIDs for `kbdclass`
  and `mouhid` are cleared with the other trace GUIDs.
- `kesslyy27/Temp-Spoofer-LifeTime` and `ComboUnbanned/first-pasted-imgui-spoofer`:
  `REG ADD HKCU\Software\Classes\Installer\Dependencies /v MSICache /t REG_BINARY`
  with random bytes.

Read-only counts on this PC (2026-12-28):

| Target | Files or entries on this PC |
|---|---:|
| `Services\kbdhid\Parameters` `WppRecorder_TraceGuid` | missing (`WppRecorder_UseTimeStamp` present) |
| `Services\kbdclass\Parameters` `WppRecorder_TraceGuid` | missing (`WppRecorder_UseTimeStamp` present) |
| `Services\mouhid\Parameters` `WppRecorder_TraceGuid` | missing (`WppRecorder_UseTimeStamp` present) |
| `Win32kWPP\Parameters` `WppRecorder_TraceGuid` | missing (5 other values present) |
| `HKCU\Software\Classes\Installer\Dependencies` `MSICache` | missing (21 subkeys, no values) |
| `--audit` | entries 205 (was 200), present 157, missing 48, user-mode 196, hardware 9 |
| `--consistency` | 46 checks, 5 issues, 2 notes (no WPP value present to check) |

What 1.96 adds:

- `--spoof` rotates `WppRecorder_TraceGuid` in the four WPP recorder keys when
  present (braced or plain GUID shape kept, one new GUID per key). Missing
  values and different shapes are skipped and reported. `--list` shows
  `WppTrace kbdhid`, `WppTrace kbdclass`, `WppTrace mouhid` and
  `WppTrace Win32kWPP`; `--audit` adds `registry WppRecorder kbdhid`,
  `registry WppRecorder kbdclass`, `registry WppRecorder mouhid` and
  `registry WppRecorder Win32kWPP`; `--consistency` adds
  `wpp-trace-guid-shape`; `--restore` writes the old values back.
- `--spoof` rotates `MSICache` under `HKCU\Software\Classes\Installer\Dependencies`
  with same-length random bytes when present. `--list` shows `MSI cache`;
  `--audit` adds `registry MSI cache`.
- `--help` and the GUI demo log list the new items.

What 1.96 leaves out on purpose:

- `Services\BTHPORT\Parameters` `WppRecorder_TraceGuid`: a fixed Microsoft
  Bluetooth trace GUID (`{d88ace07-cac0-11d8-a4c6-000d560bcba5}`), the same on
  every PC, so rotating it is not an id change.
- `WppRecorder_UseTimeStamp`, `WppRecorder_PerBufferMaxBytes` and
  `WppRecorder_PerBufferMinBytes`: trace settings, not ids.
- `TPM\WMI` `WindowsAIKHash` and `TPM\ODUID` `RandomSeed`: already rotated
  since 1.78.
- `ClipSVC` `LastBiosKey` and `SoftwareProtectionPlatform` values: activation
  state, not hardware ids (same as 1.95).
- Same as 1.84 to 1.95: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, SYSTEM.LOG1/2, pagefile, hiberfil,
  swapfile, Windows.old, Appraiser, TelemetryController, Orchestrator,
  AppRepository, UserChoice, OpenWithProgids, Search settings, GameDVR
  settings, TPM quote key, EAC service settings and the `Security` blob, ReFS
  volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`, `MountedDevices`,
  `DeviceContainers`, `DeviceClasses`, `PendingFileRenameOperations`,
  `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`, `Enum\PCI`, `Enum\ACPI`,
  `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`, `DevQuery` UUID, Direct3D
  `WHQLClass` and `SoftwareProtectionPlatform` values.

## 1.95 round (round 25)

Sources read for 1.95:

- `VixenCleanerV2` `Cleaner/Traces/HWID.h`: OneDrive `UUID` / `UMID`,
  `WppRecorder_TraceGuid`, `ClipSVC` `LastBiosKey`, `SoftwareProtectionPlatform`,
  `DeveloperTools` deviceId, `ComputerHardwareIds`, `HwProfileGuid`,
  `SusClientId`, TPM WMI `WindowsAIKHash`, `MSICache` and DiagTrack
  `SettingsRequests`.
- `jhon2f/fortnite-ac-reversal` docs/42 `hwid_fingerprinting.md`: EAC HWID
  fields, `InstallDate` / `InstallTime` consistency, the registry watchlist
  and EAC attestation.
- `jlaiii/AC-Zero` (`ac-zero.py`): `%APPDATA%\EA\AC`,
  `%APPDATA%\EAAntiCheat.Installer.Tool`, `%APPDATA%\Battle.net\Telemetry`,
  `%LOCALAPPDATA%\DayZ\BattlEye` and the shared BattlEye / PUBG / Wellbia
  folders.
- `gmh5225/HWID-Full-Hwid-Spoofer-V6` `caches.cpp` and `main.cpp`: Epic
  `Saved\HardwareSurvey\dxdiag.txt`, `Saved\webcache*`,
  `Saved\Config\CrashReportClient`, `HiddenWebhelperCache`, Fortnite
  `Saved\Config\CrashReportClient`, Epic `Saved\webcache_*`,
  `SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache`,
  `Packages\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\AC`,
  `C:\ProgramData\Microsoft\XboxLive\NSALCache` and
  `C:\ProgramData\Microsoft\Diagnosis\EventStore.db-wal`.
- `gmh5225` permanent spoofer (`main_permanent.c`) and `syukranDev`
  `hwid_magic.bat`: extra device caches and delete lists.
- `morelli690/fortnite-ac-reversal-bypass` docs/10 and docs/11: Epic
  `Saved\DeviceIdCache*`, `C:\ProgramData\Epic\SocialBackendCache`, Fortnite
  `Saved\Config\CrashReportClient`, standalone `CrashReportClient\Saved\Logs`
  and `C:\Windows\System32\LogFiles\EasyAntiCheat`.
- Xbox device id docs and Microsoft account recovery notes: the Xbox Network
  Device ID lives in `HKLM\SOFTWARE\Microsoft\XboxLive\DeviceId` (16 characters,
  starts with F, uppercase hex) and a copy is in the GamingServices WebView
  history under
  `%LOCALAPPDATA%\Packages\Microsoft.GamingServices_8wekyb3d8bbwe\LocalState\EBWebView`.
  `LastActiveUserTime` and Xbox auth tokens are not hardware ids.
- EA forum thread 13894318 (Apex Legends moved to EA Javelin in Sep 2026):
  EA Javelin crash dumps are in `C:\ProgramData\eaanticheat\Crashdumps`
  (`PACKER_*.dmp` and `GameService_*.dmp`).
- Epic Games and Unreal docs: `Saved\DeviceIdCache`, `Saved\HardwareSurvey`,
  `Saved\Config\CrashReportClient` and the standalone `CrashReportClient`
  logs under `%LOCALAPPDATA%\CrashReportClient\Saved\Logs`.
- Kudu, CCleaner and winapp2 entries: OneDrive `logs` / `setup\logs` and
  `C:\Windows\System32\LogFiles\CloudFiles` are safe logs; Battle.net Agent
  logs live in `C:\ProgramData\Battle.net\Agent\Logs` and `Agent.*\Logs`;
  `EventStore.db` and `events*.rbs` are the Windows Diagnosis telemetry store
  and Windows makes them again.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `HKLM\SOFTWARE\Microsoft\XboxLive\DeviceId` | `F900F3442EFBA1E9` |
| `C:\ProgramData\Microsoft\XboxLive\NSALCache` | 3 files, 19,700 bytes (`XboxLive` folder: 6 files, 26,091 bytes) |
| `Microsoft.GamingServices` `LocalState\EBWebView` | 170 files, 20,295,955 bytes (WebView holds the Xbox device id copy) |
| `Microsoft.GamingServices` `LocalState\Logs` / `LocalCache` / `AC` | 6 files 22,888 bytes / 1 file 195 bytes / 0 files |
| `Microsoft.XboxGamingOverlay` `AC` / `LocalState\DiagOutputDir` | 12 files 101,313 bytes / 15 files 5,535,586 bytes |
| `Microsoft.GamingApp` `AC` | 42 files, 77,799 bytes (`LocalState\EBWebView` 552 files 46.9 MB and `LocalCache` 39 files 23.0 MB were already covered) |
| `C:\Windows\SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache` | 12 files, 6,546 bytes |
| `C:\ProgramData\eaanticheat\Crashdumps` / `%APPDATA%\EAAntiCheat.Installer.Tool` | empty folder / missing on this PC |
| `%LOCALAPPDATA%\FortniteGame\Saved\Config\CrashReportClient` | 7 files, 1,813 bytes |
| `%LOCALAPPDATA%\CrashReportClient\Saved\Logs` | 71 files, 774,536 bytes |
| `%LOCALAPPDATA%\EpicGamesLauncher` | missing on this PC (`DeviceIdCache*`, `webcache*`, `HardwareSurvey` and crash config are targets) |
| `C:\ProgramData\Epic` | 623 files, 6,505,059 bytes (`EpicOnlineServices` program files, left out) |
| `C:\ProgramData\Battle.net\Agent` logs | 24 files, 8,681,457 bytes (`Agent\Logs` 1, `Agent.9700\Logs` 14, `Agent.9824\Logs` 9; the Agent binaries are left alone) |
| `%LOCALAPPDATA%\Microsoft\OneDrive\setup\logs` / `logs` | 1 file 10,344 bytes / missing |
| `C:\Windows\System32\LogFiles\CloudFiles` | 1 file, 4,096 bytes (`CldFlt0.etl`) |
| `C:\ProgramData\Microsoft\Diagnosis` top-level store | 5 files, 33,726,463 bytes (32 MB): `EventStore.db` 172,032, `events00.rbs` 25,165,824, `events01.rbs` 6,375,342, `events10.rbs` 503,316, `events11.rbs` 1,509,949; all unlocked, DiagTrack stopped |
| `--audit` | entries 200, present 157, missing 43, user-mode 191, hardware 9, realism 72/100; `trace Xbox caches` 249 files, `trace Epic caches` / `trace Epic device id cache` / `trace EA AC crashes` not set, `trace Fortnite config` 7 files, `trace CrashReportClient logs` 71 files, `trace OneDrive logs` 2 files, `trace Battle.net logs` 24 files, `trace Diagnosis store` 5 files 32 MB, `trace Cryptnet cache` 1,170 files, `trace EA AC cache` 4 files |
| `--consistency` | 46 checks, 5 issues, 2 notes (`xboxlive-deviceid-shape` passes) |
| `--clean --dry-run --only anticheat` | 637 files (was 310) and 13 EAC registry entries |
| `--clean --dry-run --only files` | 92,690 files |
| `--clean --dry-run --only caches` | 38,656 files (was 38,062) |
| `--clean --dry-run` | 131,257 files |

What 1.95 adds:

- `--spoof` rotates `HKLM\SOFTWARE\Microsoft\XboxLive\DeviceId` (F + 15
  uppercase hex digits). Missing or different shapes are skipped and
  reported. `--list` shows `XboxLive DeviceId`; `--audit` adds
  `registry XboxLive DeviceId`; `--consistency` adds
  `xboxlive-deviceid-shape`; `--restore` writes the old value back.
- `--clean` and `--traces` clear the Xbox package caches (GamingServices,
  Xbox Game Bar overlay, Xbox app `AC`) and `ProgramData\Microsoft\XboxLive\NSALCache`.
  `--audit` adds `trace Xbox caches`.
- `--clean` and `--traces` clear Epic `Saved\DeviceIdCache*` (fixes a real
  gap: `--audit` listed `DeviceIdCache` but the cleaner did not include it),
  Epic `Saved\webcache*`, `Saved\HardwareSurvey`,
  `Saved\Config\CrashReportClient`, `HiddenWebhelperCache`,
  `ProgramData\Epic\SocialBackendCache`, Fortnite
  `Saved\Config\CrashReportClient` and standalone
  `%LOCALAPPDATA%\CrashReportClient\Saved\Logs`. `--audit` adds
  `trace Epic caches`, `trace Fortnite config` and
  `trace CrashReportClient logs`; `trace Epic device id cache` uses the scan.
- `--clean`, `--traces` and `--clean --only anticheat` clear
  `ProgramData\eaanticheat\Crashdumps` and `%APPDATA%\EAAntiCheat.Installer.Tool`.
  `--audit` adds `trace EA AC crashes` and counts the installer tool in
  `trace EA AC cache`.
- `--clean` and `--traces` clear OneDrive `logs` / `setup\logs`,
  `C:\Windows\System32\LogFiles\CloudFiles`, Battle.net Agent logs under
  `ProgramData\Battle.net\Agent` (`Logs` and `Agent.*\Logs`),
  `%APPDATA%\Battle.net\Telemetry`, `%LOCALAPPDATA%\Battle.net\Telemetry` and
  the top-level Windows Diagnosis store files (`EventStore.db*`, `events*.rbs`).
  `--audit` adds `trace OneDrive logs`, `trace Battle.net logs` and
  `trace Diagnosis store`.
- `--clean` and `--traces` clear the SysWOW64 `CryptnetUrlCache` too; the scan
  now includes it and `trace Cryptnet cache` counts all five profiles.
- `--all-users` also covers the new Epic, Xbox, CrashReportClient and OneDrive
  folders of other profiles. `--help` and the GUI demo log list the new items.
- `cleanLauncherCaches` now finds all Fortnite `Saved\webcache*` folders,
  Epic `webcache*` folders and `DeviceIdCache*` folders by scan.

What 1.95 leaves out on purpose:

- `C:\ProgramData\Epic\EpicOnlineServices` and `EpicOnlineServicesShared`:
  EOS program and service files (623 files, 6.2 MB), not traces.
- Xbox `Auth` folders and tokens (`ProgramData\Microsoft\XboxLive\Auth`,
  `Microsoft.GamingServices\LocalState\Auth`, Xbox credential tokens),
  `HTCache.dat` and the Xbox app user databases (`ThirdPartyLibraries`,
  `CustomLibraryManagement`, `NotificationCache`): sign-in state and user
  data, not hardware ids.
- `LastActiveUserTime` under `HKLM\SOFTWARE\Microsoft\XboxLive`: user activity
  time, not a hardware id.
- Windows Diagnosis `AggregatorStorage`, `ScenariosSqlStore`, `TenantStorage`
  and `DownloadedSettings`: settings and stores, not the top-level event store.
- OneDrive `HostNameCollection`, `UserDomainCollection`,
  `UserNameCollection`: user and session hints that can change the OneDrive
  sign-in state. Service profile OneDrive log folders were missing on this PC.
- Battle.net `Agent.9700` / `Agent.9824` binaries, `data`, `Setup` and
  `Uninstaller`: program files; only the Agent logs are cleared.
- SMBIOS type 4 serial / asset / part: WMI shows `Unknown` placeholders on
  this PC, not a unique id.
- Fortnite `Saved\Config\WindowsClient`, `PersistentDownloadDir`, `Cloud`,
  `Demos`, `LMS` and `AnalyticsLocalDB.json`: user game data (same as 1.94).
- Same as 1.84 to 1.94: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, SYSTEM.LOG1/2, pagefile, hiberfil,
  swapfile, Windows.old, Appraiser, TelemetryController, Orchestrator,
  AppRepository, UserChoice, OpenWithProgids, Search settings, GameDVR
  settings, TPM quote key, EAC service settings and the `Security` blob, ReFS
  volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`, `MountedDevices`,
  `DeviceContainers`, `DeviceClasses`, `PendingFileRenameOperations`,
  `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`, `Enum\PCI`, `Enum\ACPI`,
  `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`, `WppRecorder_TraceGuid`,
  `ClipSVC` `LastBiosKey` (activation), `DevQuery` UUID, Direct3D `WHQLClass`
  and `SoftwareProtectionPlatform` values.

## 1.94 round (round 24)

Sources read for 1.94:

- EA forum thread 13894318: the EA app anti-cheat cache lives in
  `%APPDATA%\EA\AC` (about 1.2 GB here), is safe to clear, and EA makes it
  again.
- `gmh5225/HWID-Full-Hwid-Spoofer-V6` DeepWiki 2.4 and raw `caches.cpp`:
  `AppData\Roaming\EasyAntiCheat`, `D3DSCache`, `CryptnetUrlCache`,
  `FortniteGame` caches and Xbox overlay caches.
- `jlaiii/AC-Zero` (`ac-zero.py`), `morelli690/fortnite-ac-reversal-bypass`
  docs/10 and `jhon2f/fortnite-ac-reversal` docs/10: EAC logs and caches,
  Fortnite `Saved\webcache_*` and crash folders.
- KyTech "Type-2 Hypervisor HWID Spoofers & Trace Cleaning Explained"
  (2026-12-05): the cleaner clears EAC, BattlEye, Vanguard, Ricochet, FACEIT,
  EA Javelin and ACE caches under ProgramData and AppData, plus event logs,
  shader caches and GPU pipeline caches.
- dcspeedtest article (2026-08 / 2026-11): USN journal, Prefetch, ShimCache
  and hidden registry traces.
- `Siselea/deltaforce-cleaner` README: ACE folders and services (left out:
  program files and drivers).
- VixenCleanerV2 `Cleaner/Traces/HWID.h` and Microsoft Q&A: OneDrive keeps
  `UUID` and `UMID` under `HKCU\SOFTWARE\Microsoft\OneDrive\QoS`, plus
  cached device ids under `HKCU\SOFTWARE\Microsoft\OneDrive`.
- Microsoft `go-deviceid` (`devid_windows.go`), .NET `DevDeviceIDGetter.cs`
  and vcpkg `system.deviceid.cpp`: `HKCU\SOFTWARE\Microsoft\DeveloperTools\deviceid`
  is the Microsoft device id used by .NET, Go and vcpkg.
- Sygnia blog "new Windows 11 PCA artifact" (Nov 2023) and pcaparser /
  invictagroup articles: `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`,
  `PcaGeneralDb0.txt` and `PcaGeneralDb1.txt` hold Program Compatibility
  Assistant launch history.
- UnknownCheats EAC breakdown (2026-12-18), RageByte "HWID Bans & Spoofers"
  (2026-07-15), cracked.st Bombeu EAC list (June 2026), `01RG0/hwid-spoofer`,
  `gd03gd031/Windows-GDID-Changer`, GamerGuru BattlEye page and Saturn HWID
  spoofer explainer.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `%APPDATA%\EA\AC` | 4 files, 1,217.8 MB (`Cache` 3 files 899.5 MB + `EAAntiCheat.Installer.exe` 333,758,712 bytes) |
| `%APPDATA%\EasyAntiCheat` | 28 files, 92.7 MB (`d5aef73140814104a978f7d4080cf060`, `e6bcca5b37d0457ca881aec508205542`, `prod-fn`, `service.log`) |
| `CryptnetUrlCache` (user + system + LocalService + NetworkService) | 1,158 files, about 24 MB (user 814, systemprofile 328, LocalService 8, NetworkService 8) |
| `%LOCALAPPDATA%\FortniteGame\Saved\webcache_7727` | 273 files, 18.4 MB |
| `%LOCALAPPDATA%\Activision\*\crash_reports` | 5 files (`Call of Duty` 3, `bootstrapper` 1, `Call of Duty MWIII` 1) |
| `C:\Windows\appcompat\pca` | missing on this PC |
| `HKCU\SOFTWARE\Microsoft\DeveloperTools\deviceid` | `573d95ba-03c7-4bab-94a0-db95f19c5b95` |
| OneDrive cached ids | 7 ids plus `MachineGuidCollection` (old MachineGuid `0cf47da9-7c58-47e1-9e2d-042e833e9797`) |
| `%APPDATA%\EAAntiCheat.Installer.Tool`, `%LOCALAPPDATA%\EA\AC`, `%LOCALAPPDATA%\EasyAntiCheat*`, `C:\ProgramData\eaanticheat` | missing on this PC |
| `C:\ProgramData\Activision\Call of Duty` | 6 files, 2.6 MB (program files, left out) |
| `%LOCALAPPDATA%\FortniteGame\Saved\Config` | 11 files, 0.7 MB (user settings, left out) |
| `%LOCALAPPDATA%\FortniteGame\Saved\PersistentDownloadDir` | 1,593 files, 5,522.7 MB (game data, left out) |
| `--audit` | entries 191, present 150, missing 41, user-mode 182, hardware 9, realism 72/100; `trace EA AC cache` 4 files, `trace EAC roaming cache` 28 files, `trace Cryptnet cache` 1,158 files, `trace Fortnite webcache` 273 files, `trace Activision crashes` 5 files, `trace PCA logs` not set, `trace EAC ProgramData` / `trace EAC local cache` not set |
| `--consistency` | 45 checks, 5 issues, 2 notes (one issue is the OneDrive MachineGuid copy that is older than the current MachineGuid on this PC) |
| `--clean --dry-run --only anticheat` | 310 files (Fortnite webcache 273, EAC roaming 28, EA AC 4, Activision 5) and 13 EAC registry entries (10 + 3 service attestation) |
| `--clean --dry-run --device-history --event-logs --reboot-delete --display-cache` | 126,536 files (was 119,021 in 1.93); Event logs 165 channels, 169 MB |
| `--clean --dry-run --only caches` | 38,062 files (was 38,270 in 1.93) |

What 1.94 adds:

- `--spoof` rotates `HKCU\SOFTWARE\Microsoft\DeveloperTools\deviceid`
  (plain lowercase UUID) and the OneDrive cached ids:
  `MachineGuidCollection` gets the same new MachineGuid (braces and case
  kept) and 7 more values (`DeviceIdForODC`, `OriginatorIdForODC`,
  `BoxIdForOffice`, `OfficeOriginatorID`, `SCOOBECorrelationId`, `QoS\UUID`,
  `QoS\UMID`) get new UUIDs with the same style. A missing value or a
  different shape is skipped and reported. `--list` shows `DevTools deviceid`
  and `OneDrive MachineGuid`. `--audit` adds `registry DeveloperTools deviceid`,
  `registry OneDrive MachineGuid` and `registry OneDrive ids`.
  `--consistency` adds `devtools-deviceid-shape`,
  `onedrive-machine-guid-shape` and `onedrive-machine-guid-mismatch`.
- `--clean` and `--traces` clear `%APPDATA%\EA\AC`, `%APPDATA%\EasyAntiCheat`,
  the Cryptnet certificate cache for the user and the system, LocalService and
  NetworkService profiles, all Fortnite `Saved\webcache_*` folders (fixes
  `webcache_7727`), all `%LOCALAPPDATA%\Activision\*\crash_reports` folders
  (adds `Call of Duty MWIII`) and the PCA launch logs
  (`C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`,
  `PcaGeneralDb1.txt`). `--audit` adds `trace EA AC cache`,
  `trace EAC roaming cache`, `trace Cryptnet cache` and `trace PCA logs`;
  `trace EAC ProgramData` and `trace EAC local cache` count classic and EOS
  folders together; `trace Fortnite webcache` and `trace Activision crashes`
  use the new scans.
- New `--clean --only anticheat` category (bit `kCleanAntiCheat`, not in
  `kCleanAll`): clears only anti-cheat logs, caches and EAC registry keys
  (EAC, BattlEye, Vanguard, EA AC, Fortnite, Call of Duty, VALORANT, Epic).
  The EAC registry entries moved into `antiCheatRegistryTargets()`;
  `traceRegistryTargets()` still returns 32 entries. `--all-users` also clears
  the anti-cheat folders of the other profiles. `--clean --only files` still
  clears the same folders because they are part of the trace target list.
- `--help` lists the new trace sources, the new ids and the `anticheat`
  category. The GUI demo log adds `registry DeveloperTools deviceid`,
  `registry OneDrive ids` and a line for the new caches.

What 1.94 leaves out on purpose:

- Fortnite `Saved\Config` (game and user settings), `Saved\CrashReportClient`,
  `Saved\PersistentDownloadDir` (game data), `Saved\Cloud`, `Saved\Demos`,
  `Saved\LMS` and `AnalyticsLocalDB.json`: settings or user game data.
- `%LOCALAPPDATA%\Activision\Call of Duty\players` (user and Steam data),
  `C:\ProgramData\Activision\Call of Duty` (program files and DLLs) and the
  `HKCU` / `HKLM` `Software\Activision` values: user data, program files or
  unclear use.
- `C:\Program Files\AntiCheatExpert` and the ACE services and drivers:
  program files, not traces.
- `WppRecorder_TraceGuid`: not present on this PC; it is an ETW / IFR tracing
  id, not a hardware id.
- `HKLM\SYSTEM\CurrentControlSet\Control\DevQuery\6` UUID: unclear use,
  only seen in paste spoofers.
- `HKCU\Software\Microsoft\Direct3D\WHQLClass` (51 bytes): small cache,
  unclear use.
- OneDrive `HostNameCollection`, `UserDomainCollection` and
  `UserNameCollection`: user and session hints that can change the OneDrive
  sign-in state.
- `HKCU\...\CapabilityAccessManager\ConsentStore`: privacy settings, not
  hardware ids.
- `%LOCALAPPDATA%\Microsoft\Windows\AppCache` and `UnrealEngine` small
  folders: not hardware ids.
- Same as 1.84 to 1.93: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, SYSTEM.LOG1/2, pagefile, hiberfil,
  swapfile, Windows.old, Appraiser, TelemetryController, Orchestrator,
  AppRepository, UserChoice, OpenWithProgids, Search settings, GameDVR
  settings, TPM quote key, EAC service settings and the `Security` blob, ReFS
  volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`, `MountedDevices`,
  `DeviceContainers`, `DeviceClasses`, `PendingFileRenameOperations`,
  `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`, `Enum\PCI`, `Enum\ACPI`,
  `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`.

## 1.93 round (round 23)

Sources read for 1.93:

- Bombeu, cracked.st "EAC HWID Spoofing - Complete List of Identifiers,
  Registry Keys, and Files to Clean" (June 2026): WDI and log folders,
  `Services\Disk\Enum`, `PrefetchParameters` `BootId` / `BaseTime`,
  `DeviceMetadataCache`, `LogFiles` and the telemetry ids.
- `jhon2f/fortnite-ac-reversal` (`docs/10-cleaner-ban-traces.md`, DeepWiki
  5.3) and `morelli690/fortnite-ac-reversal-bypass` docs/10:
  `C:\ProgramData\EasyAntiCheat` and `C:\ProgramData\EasyAntiCheat_EOS` hold
  persistent config, boot cookies and cached session metadata.
- RageByte "HWID Bans & Spoofers" guide (2026-07-15) and KyTech "Type-2
  Hypervisor HWID Spoofers & Trace Cleaning Explained" (2026-12-05): the
  cleaner runs before the game, anti-cheat traces under
  `C:\ProgramData\{BattlEye,EasyAntiCheat}`, event logs and shader caches.
- `gmh5225/HWID-Full-Hwid-Spoofer-V6` DeepWiki 2.2 and 2.4 (registry cleaner
  and file/cache wiping): event logs, shader caches, anti-cheat traces. Its
  batch deletes and kernel parts are not copied.
- `01RG0/hwid-spoofer` README: shadow copies, credential tokens,
  `Drivers\*.tmp`, USN journal, pattern sweeps (left out: user tokens, shadow
  copies, raw file sweeps).
- `gd03gd031/Windows-GDID-Changer` README: the GDID is server assigned;
  forcing a new GDID means removing Microsoft session and device tokens and
  registering again (signs out of Store, Xbox, OneDrive and Teams). Left out:
  spectre rotates only the local GDID values.
- GamerGuru BattlEye storage page: `%LOCALAPPDATA%\BattlEye` and
  `C:\ProgramData\BattlEye`.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `C:\Windows\System32\WDI` | 15 files, 78.9 MB (`LogFiles` 8 files 76.5 MB, StartupInfo SID XMLs, 3 snapshot ETLs, `.bin` / `.dat`) |
| `C:\ProgramData\USOShared\Logs` | 76 files, 100.2 MB |
| `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization` | 421 files, 30.2 MB |
| `C:\Windows\Performance\WinSAT\DataStore` | 6 XML files, 0.4 MB |
| `C:\Windows\System32\LogFiles\WMI\RtBackup` | 24 files, 99.7 MB (already inside `trace WMI logs`) |
| `C:\ProgramData\Microsoft\Windows\DeviceMetadataCache` | 9 files, 1.3 MB (left out) |
| `C:\ProgramData\Microsoft\Network\Downloader` (`qmgr.db`) | 10 files, 10 MB (left out) |
| `C:\ProgramData\Microsoft\Diagnosis\DownloadedSettings` | 18 files, 7.8 MB (left out) |
| `HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` and `partmgr\Enum` | 2 disk instance paths, no serial (left out) |
| `PrefetchParameters` `BootId` / `BaseTime` | 71 / 800233571 (left out) |
| `HKLM\SOFTWARE\Microsoft\Windows SelfHost\Applicability` | missing |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata` `DeviceID` | not present (settings only) |
| `HKEY_USERS\.DEFAULT\...\Explorer\VolumeCache` | missing |
| `C:\ProgramData\EasyAntiCheat` / `EasyAntiCheat_EOS` / `BattlEye` | missing on this PC |
| `C:\Program Files\Riot Vanguard` | folder exists, 0 files |
| `--audit` | entries 184, present 143, missing 41, user-mode 175, hardware 9, realism 70/100; `trace WDI logs` 15 files, `trace USO logs` 76 files, `trace Delivery Optimization` 421 files, `trace WinSAT` 6 files, `trace BattlEye logs` not set, `trace Vanguard logs` not set |
| `--clean --dry-run --device-history --event-logs --reboot-delete --display-cache` | 119,021 files (was 116,101 in 1.92); Event logs 165 channels, 169 MB |
| `--clean --dry-run --only caches` | 38,270 files (38,276 in 1.92) |

What 1.93 adds:

- `--clean` and `--traces` clear `C:\Windows\System32\WDI` (WDI boot and
  diagnostic logs), `C:\ProgramData\USOShared\Logs` (Windows Update
  Orchestrator logs), the Delivery Optimization cache under
  `NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization` and
  `C:\Windows\Performance\WinSAT\DataStore` (WinSAT assessment files).
  `--audit` adds `trace WDI logs`, `trace USO logs`,
  `trace Delivery Optimization` and `trace WinSAT`.
- `--clean` and `--traces` clear `C:\ProgramData\EasyAntiCheat`,
  `C:\ProgramData\EasyAntiCheat_EOS`, `C:\ProgramData\BattlEye`,
  `%LOCALAPPDATA%\BattlEye`, `%LOCALAPPDATA%\EasyAntiCheat` and
  `C:\Program Files\Riot Vanguard\Logs`. `--audit` adds `trace BattlEye logs`
  and `trace Vanguard logs`.
- `--run <exe>` also works with `--clean`: start one app after the clean
  (cleaner -> game workflow). `--dry-run` prints what it would start and
  starts nothing.
- The GUI demo log line mentions WDI and USO.

What 1.93 leaves out on purpose:

- `C:\ProgramData\Microsoft\Windows\DeviceMetadataCache` (device icons and
  names, re-downloaded on demand), `C:\ProgramData\Microsoft\Network\Downloader`
  (BITS queue db) and `C:\ProgramData\Microsoft\Diagnosis\DownloadedSettings`
  (telemetry settings JSON): config or queue data, not hardware ids.
- `HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum` and `partmgr\Enum`: live
  disk mapping, no serial in the path, rebuilt at boot.
- `PrefetchParameters` `BootId` / `BaseTime`: per-boot values, not hardware
  ids.
- `C:\Windows\System32\LogFiles\WMI\RtBackup`: already inside `LogFiles\WMI`.
- `USOPrivate\UpdateStore\store.db` and `SoftwareDistribution\DataStore`:
  update state databases.
- `C:\Program Files (x86)\EasyAntiCheat_EOS` binaries: program files, not
  traces.
- Forcing a new GDID by removing Microsoft session tokens (signs out of
  Store, Xbox, OneDrive and Teams): only the local GDID values rotate.
- Same as 1.84 to 1.92: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, SYSTEM.LOG1/2, pagefile, hiberfil,
  swapfile, Windows.old, Appraiser, TelemetryController, Orchestrator,
  AppRepository, UserChoice, OpenWithProgids, Search settings, GameDVR
  settings, TPM quote key, EAC service settings and the `Security` blob, ReFS
  volume serial, removable drive volume serials, `SleepStudy`,
  `StartupApproved`, `BackgroundAccessApplications`, `MountedDevices`,
  `DeviceContainers`, `DeviceClasses`, `PendingFileRenameOperations`,
  `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`, `Enum\PCI`, `Enum\ACPI`,
  `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`.

## 1.92 round (round 22)

Sources read for 1.92:

- DaVinciRE Labs "Windows Global Device Identifier"
  (`davincire.blog/articles/windows-global-device-id/`, 2026-10-29): the GDID
  is stored under HKCU in three places: `ExtendedProperties\LID`,
  `Immersive\production\Token\<name>\DeviceId` and
  `Immersive\production\Property` (one value per GDID; the value name is the
  identifier, the data is a 346 byte blob). It also names
  `HKLM\SOFTWARE\Microsoft\IdentityCRL\GlobalDeviceUpdateTime` (not present on
  this PC).
- `yegors/deGDID` (`degdid.ps1`): clears the HKCU copies plus the machine
  copies under `HKEY_USERS\.DEFAULT` and `HKEY_USERS\S-1-5-18`
  (`DeviceIdentities\production` and `ExtendedProperties\LID`),
  `HKLM\...\IdentityCRL\NegativeCache`,
  `%LOCALAPPDATA%\Microsoft\TokenBroker\Cache` and
  `%LOCALAPPDATA%\ConnectedDevicesPlatform`.
- `SmtimesIWndr/gdid-reversal`, `someguy0110/gdid-privacy`, `Korben00/no-gdid`
  and the breached.company GDID article: the GDID is server assigned, the `g:`
  form is the internal format, and deleting `DeviceTicket` blobs can break
  Store or Microsoft Account sign-in.
- `01RG0/hwid-spoofer` README, `boshyxd/HWIDInspector`,
  `semihcevik/hwidspoofer` and the hwidchecker.com serials table:
  InstallationID, the TokenBroker cache, Discord / Riot / Windows Store caches
  and game crash report folders.
- `tracexhwidspoofer.com` anti-cheat detection page and the `skycheats.com`
  cleaner page: Discord `logs`, `GPUCache` and shader caches, Riot Client
  `Logs`, Activision and Activision bootstrapper crash reports, VALORANT logs.
- `tech2geek.net` deGDID article: what deGDID clears and what it leaves.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `HKCU\...\IdentityCRL\Immersive\production\Property` | 19 values, each name a GDID hex (346 bytes each) |
| `HKEY_USERS\.DEFAULT\...\ExtendedProperties` `LID` | `0018C0173E8C927D` |
| `HKEY_USERS\S-1-5-18\...\ExtendedProperties` `LID` | `0018C0173E8C927D` |
| `HKLM\...\IdentityCRL\NegativeCache` | 4 subkeys, 71 keys in the tree |
| `HKEY_USERS\.DEFAULT` and `S-1-5-18` `DeviceIdentities\production\Logs` | 52 + 52 subkeys (104) |
| `%LOCALAPPDATA%\Microsoft\TokenBroker\Cache` | 19 files, 0.2 MB |
| `%APPDATA%\Discord` `logs` / `GPUCache` / `DawnGraphiteCache` / `DawnWebGPUCache` / `GrShaderCache` / `GPUPersistentCache` / `Service Worker` | 19 / 5 / 5 / 5 / 140 / 3 / 44 files |
| `%LOCALAPPDATA%\Riot Games\Riot Client\Logs` | 0 files |
| `%LOCALAPPDATA%\Packages\Microsoft.WindowsStore_8wekyb3d8bbwe` `LocalCache` / `LocalState\EBWebView` | 67 / 213 files |
| `%LOCALAPPDATA%\Activision` crash reports | 4 files (2 zips, 1 bin, 1 csv; `players` stays) |
| `%LOCALAPPDATA%\VALORANT\Saved` `Logs` / `Crashes` | 0 / 0 files |
| `%LOCALAPPDATA%\EpicGamesLauncher\Saved\Crashes` | missing |
| `HKLM\...\CurrentVersion\InstallationID` | not set |
| `--audit` | entries 178, present 139, missing 39, user-mode 169, hardware 9, realism 70/100; `registry GDID Property` 19 entries, `registry GDID machine LID` `0018C0173E8C927D`, `trace GDID negative cache` 71 entries, `trace GDID device logs` 104 entries, `trace TokenBroker cache` 19 files, `trace Discord logs` 19 files, `trace Activision crashes` 4 files, `trace InstallationID` not set |
| `--clean --dry-run --only caches` | 38,276 files (was 37,802 in 1.91) |
| `--clean --dry-run --device-history --event-logs --reboot-delete --display-cache` | 116,101 files (was 112,305 in 1.91); GDID negative cache 71 entries, GDID device logs 104 entries |

What 1.92 adds:

- `--spoof` rotates the GDID `Property` value names (new random GDID-like
  names, same data) and the machine `LID` copies under `HKEY_USERS\.DEFAULT`
  and `HKEY_USERS\S-1-5-18` (admin may not write `S-1-5-18`; the run reports
  the skip and keeps going). `--restore` puts the old names and values back.
- `--list` shows `GDID Property` and `GDID machine LID`; `--audit` adds
  `registry GDID Property` and `registry GDID machine LID`; `--consistency`
  adds `gdid-property-shape` and `gdid-machine-lid-shape`.
- `--clean` clears `HKLM\...\IdentityCRL\NegativeCache` subkeys and the GDID
  device logs under `HKEY_USERS\.DEFAULT` and `HKEY_USERS\S-1-5-18`.
  `--audit` adds `trace GDID negative cache` and `trace GDID device logs`.
- `--clean` clears `%LOCALAPPDATA%\Microsoft\TokenBroker\Cache`; `--audit`
  adds `trace TokenBroker cache`.
- `--spoof` rotates `InstallationID` under
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` when it is a plain GUID.
  `--list` and `--audit` show it; `--consistency` adds
  `installation-id-shape`.
- `--clean caches` and `--traces` clear Discord `logs`, `GPUCache` and shader
  caches, Riot Client `Logs`, Windows Store `LocalCache` and `EBWebView`,
  Activision crash reports, VALORANT `Saved\Logs` / `Saved\Crashes` and Epic
  `Saved\Crashes`. `--audit` adds `trace Discord logs`, `trace Activision
  crashes`, `trace VALORANT logs` and `trace Epic crashes`.
- `--spoof --run <exe>` starts one app after the spoof and restores the backup
  when the app exits. `--dry-run` prints the plan and starts nothing.

What 1.92 leaves out on purpose:

- GDID `DeviceTicket` blobs and the `DeviceIdentities\production` parent key
  stay: the tickets are DPAPI wrapped and server issued, and the parent key
  only holds `Logs` subkeys (those are cleared).
- `HKLM\...\IdentityCRL\GlobalDeviceUpdateTime` is absent on this PC, so it is
  not touched.
- Discord user data (`IndexedDB`, `Local Storage`, `Network`, `Crashpad`,
  `sentry`), Activision `players` (Steam and user ids), and Roblox
  `rbx-storage` stay: user data, not hardware ids.
- `DiagTrack` settings and namespaces, `WindowsUpdate` `ClientCache` / `SLS`
  GUIDs, `ContentDeliveryManager\IdentityProvider` and the `EventCache.v2`
  cache stay: no device ids found on this PC or service-owned ids.
- Same as 1.84 to 1.91: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, `SoftwareDistribution\DataStore`,
  SYSTEM.LOG1/2, pagefile, hiberfil, swapfile, Windows.old, Appraiser,
  TelemetryController, Orchestrator, AppRepository, UserChoice,
  OpenWithProgids, Search settings, GameDVR settings, TPM quote key, EAC
  service settings and the `Security` blob, ReFS volume serial, removable drive
  volume serials, `SleepStudy`, `StartupApproved`, `BackgroundAccessApplications`,
  `MountedDevices`, `DeviceContainers`, `DeviceClasses`,
  `PendingFileRenameOperations`, `Enum\DISPLAY`, `Enum\STORAGE\VolumeSnapshot`,
  `Enum\PCI`, `Enum\ACPI`, `Enum\ROOT`, browser cookies and history,
  `%LOCALAPPDATA%\Microsoft\Windows\Clipboard`.

## 1.91 round (round 21)

Sources read for 1.91:

- `SmtimesIWndr/gdid-reversal` and `zerotracelab.com` "GDID: The Windows
  Global Device Identifier": the GDID is a 64-bit Microsoft Account device PUID
  stored as `LID` (16 hex chars, `0018` prefix) under
  `HKCU\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties`; the
  `HKCU\...\IdentityCRL\Immersive\production\Token\{...}` subkeys keep a
  `DeviceId` copy and a DPAPI-wrapped `DeviceTicket`; `HKLM\...\IdentityCRL\NegativeCache`
  pairs user PUIDs to SIDs; `wlidsvc` mints it and `cdp.dll` / Delivery
  Optimization report it as `UCDOStatus.GlobalDeviceId`.
- `someguy0110/gdid-privacy`, `Korben00/no-gdid` and the Superuser GDID question:
  the GDID is server-assigned, deleting `LID` is cosmetic when a Microsoft
  Account is signed in, and the `g:` decimal form is the internal format.
- `gmh5225/full-hwid-spoofer-v6` and `HWID-Kernel-Spoofer` registry notes:
  WPP tracing GUIDs, DevQuery UUIDs, time zone and profile GUIDs. Checked on
  this PC: `WppRecorder_TraceGuid` and `DevQuery` are not present, so they are
  not added.
- `01RG0/hwid-spoofer` README: shadow copies, credential tokens, the
  `%LOCALAPPDATA%\Microsoft\Windows\UPnP` folder, `%LOCALAPPDATA%` file sweep
  and driver store `.tmp` files.
- `rainforest15/Vixias` README and `awarecheats.com` cleaner page: launcher and
  game cache and log paths (Steam, Battle.net, EA app, Origin, Rockstar, GOG,
  Xbox app, Ubisoft).
- `kytech.cloud` trace cleaning article and `jhon2f/fortnite-ac-reversal`
  `docs/42_hwid_fingerprinting.md`: the composite anchors (CPU, TPM, SMBIOS,
  storage, network, GPU, OS, peripherals) and the trace hygiene list.
- Ubisoft support and community posts: the Ubisoft Connect folder is
  `%LOCALAPPDATA%\Ubisoft Game Launcher` (with spaces), not
  `UbisoftGameLauncher`.
- Microsoft Learn `CM_Locate_DevNodeW`: tells if a device instance is connected
  right now (used to keep present disks and volumes).

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `HKCU\...\IdentityCRL\ExtendedProperties` `LID` | `001840199DAE8D99` (16 hex, `0018` prefix) |
| `HKCU\...\IdentityCRL\Immersive\production\Token` | 16 subkeys, 16 `DeviceId` values |
| `HKLM\...\IdentityCRL\NegativeCache` | 4 subkeys (not touched) |
| `Enum\STORAGE\Volume` | 15 instances, 5 present, 10 old (incl. old USB disk serial `90008785E0831339`) |
| `Enum\SCSI` | 2 instances, 2 present, 0 old |
| `Enum\DISPLAY` | 5 instances, all reported not present (live monitors; not cleaned) |
| `%LOCALAPPDATA%\Roblox\logs` | 23 files, 61 MB |
| `%LOCALAPPDATA%\Steam\htmlcache` | 3,176 files, 697 MB |
| `%LOCALAPPDATA%\Battle.net` `BrowserCaches` / `Cache` / `Logs` | 436 / 690 / 6 files |
| `%LOCALAPPDATA%\Electronic Arts\EA Desktop` `CEF` / `Logs` / `IGOCache` | 905 / 247 / 26 files |
| `%LOCALAPPDATA%\Rockstar Games\Social Club\Launcher\Renderer` | 792 files, 204 MB |
| `%LOCALAPPDATA%\Packages\Microsoft.GamingApp_8wekyb3d8bbwe` `LocalCache` / `EBWebView` / `Logs` / `DiagOutputDir` | 39 / 552 / 5 / 22 files |
| `%LOCALAPPDATA%\Origin\AvatarsCache` | 1 file |
| `--audit` | `registry GDID` `001840199DAE8D99`, `registry GDID tokens` 16 entries, `trace Storage history` 10 old devices, `trace launcher web caches` 6,897 files, `trace Roblox logs` 23 files, `trace UPnP devices` not set, `realism 70/100` |

What 1.91 adds:

- `--spoof` rotates the GDID: `LID` under
  `HKCU\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties` and every valid
  `DeviceId` copy under `HKCU\...\IdentityCRL\Immersive\production\Token\*`.
  `--list` shows the GDID, `--audit` adds `registry GDID` and `registry GDID
  tokens`, `--consistency` adds `gdid-shape`, and `--restore` puts the old
  values back.
- `--clean --device-history` also clears old `Enum\SCSI` disk instances and old
  `Enum\STORAGE\Volume` instances (old USB disks keep their serial in the
  instance id). Present disks and volumes stay. `--audit` adds `trace Storage
  history`.
- `--clean caches` and `--traces` also clear launcher web caches and logs:
  Steam, Battle.net, EA Desktop, Origin, GOG Galaxy, Rockstar Social Club,
  Xbox app and Ubisoft. The Ubisoft cache path now uses the real folder name
  with spaces. `--audit` adds `trace launcher web caches`.
- `--clean` and `--traces` also clear `%LOCALAPPDATA%\Roblox\logs`, the
  per-user UPnP folder and the Rockstar `ipc.log`. `--audit` adds `trace Roblox
  logs` and counts the UPnP folder in `trace UPnP devices`.
- The GUI device history checkbox says "Clean old device history (USB, HID, BT,
  disks)".

What 1.91 leaves out on purpose:

- GDID `DeviceTicket` blobs (DPAPI-wrapped cert with the PUID) and
  `HKLM\...\IdentityCRL\NegativeCache` stay: they cannot be regenerated
  locally and deleting tickets can break Store or Microsoft Account sign-in.
  `LID` and `DeviceId` are rotated; Windows may re-sync from the server on the
  next Microsoft Account sign-in because the GDID is server-assigned.
- `--clean` does not clear the GDID (like MachineGuid); only `--spoof` rotates
  it.
- `Enum\DISPLAY` monitor instances stay: Windows reports them as not present
  even for connected monitors, so removing them would delete live monitor
  entries.
- `Enum\STORAGE\VolumeSnapshot` (shadow copy snapshots) stays; only
  `STORAGE\Volume` is cleaned.
- `Enum\PCI`, `Enum\ACPI` and `Enum\ROOT` stay (present devices; no serials in
  the instance ids).
- Browser cookies, passwords and history and launcher account data stay; only
  caches and logs are cleared.
- `%LOCALAPPDATA%\Roblox\rbx-storage` (19,856 files, app cache and local
  storage) stays; only `logs` is cleared.
- `%LOCALAPPDATA%\Microsoft\Windows\Clipboard` (clipboard history, missing on
  this PC) stays: user data, not a hardware id.
- Same as 1.84 to 1.90: shadow copies, Credential Manager tokens, the WMI
  repository, the Windows Search index, `SoftwareDistribution\DataStore`,
  SYSTEM.LOG1/2, pagefile, hiberfil, swapfile, Windows.old, Appraiser,
  TelemetryController, Orchestrator, AppRepository, UserChoice,
  OpenWithProgids, Search settings, GameDVR settings, TPM quote key, EAC
  service settings and the `Security` blob, ReFS volume serial, removable drive
  volume serials, `SleepStudy`, `StartupApproved`, `BackgroundAccessApplications`,
  `MountedDevices`, `DeviceContainers`, `DeviceClasses`,
  `PendingFileRenameOperations`.

## 1.90 round (round 20)

Sources read for 1.90:

- `01RG0/hwid-spoofer` README: the user-mode PowerShell module clears registry
  GUIDs, MAC, IPv6, ARP, event logs, Amcache, Enum history, credential tokens,
  USN journal, Prefetch, shadow copies and the UPnP / SSDP cache; the driver
  covers SMBIOS, PCIe, GPU, EDID, RAM SPD, USB, Bluetooth, audio, TPM EK,
  MountManager, NIC, RAID and USB cached serials.
- `hwid-spoofer` gitbook: "Clears Windows event logs related to network and
  device changes" and "Flushes browser cookies and cached sessions".
- Vortex Forensic "Kernel-PnP" page: `Microsoft-Windows-Kernel-PnP%4Configuration.evtx`
  events 400 and 410 hold the device instance path, hardware IDs and USB
  connection timestamps.
- `windowsforensics.app` "Bluetooth paired devices":
  `SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices\<MAC>` holds
  Name, COD, LastSeen, LastConnected, VID and PID; `Keys\<local MAC>\<device MAC>`
  holds the link keys; `Enum\BTHENUM`, `Enum\BTHLE` and `Enum\BTHLEDevice` hold
  the device instances.
- `jhon2f/fortnite-ac-reversal` `docs/42_hwid_fingerprinting.md`: USB and HID
  devices (VID/PID, serial, ContainerID, USB connection history) are part of
  the peripheral fingerprint.
- Microsoft Learn "UPnP device host configuration":
  `HKLM\SOFTWARE\Microsoft\UPnP Device Host\Devices` lists the UPnP devices.
- Medium and `AmcacheParser`: Amcache `InventoryDevicePnps` and the AppCompat
  `Inventory*.db` files (`DeviceCensus.db`, `InventoryDevicePnp.db`,
  `InventoryApplicationFile.db`, ...) hold a device and app inventory.
- Microsoft Learn `EvtClearLog` and `wevtutil`: clear one event log channel by
  name; the channel file name replaces `/` with `%4` and ends in `.evtx`.
- Microsoft Learn and Ten Forums: `Authentication\LogonUI` values
  `LastLoggedOnSAMUser`, `LastLoggedOnUser`, `LastLoggedOnUserSID` and
  `SelectedUserSID`, plus the `SessionData` subkeys, hold the last logged-on
  user.

Read-only counts on this PC (2026-12-23):

| Target | Files or entries on this PC |
|---|---:|
| `Enum\HID` | 46 subkeys, 205 instances, 173 not connected |
| `Enum\BTHENUM` / `Enum\BTHLE` / `Enum\BTHLEDevice` | 12 / 0 / 0 instances |
| `Services\BTHPORT\Parameters\Devices` | 5 paired devices, 3 not connected |
| `Enum\USB` + `Enum\USBSTOR` | 54 instances, 38 not connected |
| `Enum\SWD\WPDBUSENUM` USBSTOR volume entries | 1 (not connected) |
| `C:\Windows\System32\winevt\Logs` | 197 files, 216 MB (165 of the 171 trace channels exist, 168 MB) |
| `C:\Windows\INF\setupapi.offline.log` | 3,790,408 B |
| `C:\Windows\AppCompat\Programs` inventory files (`DeviceCensus.db`, `Inventory*.db`) | 25 files, 13 MB |
| Browser caches (Brave, Firefox, Chrome, Edge, ...) | 18,474 files (Brave `Service Worker` 20,388 files, 4.8 GB) |
| Firefox crash dumps | 1 file |
| `Authentication\LogonUI` last user | 4 values + 1 `SessionData` subkey |
| `HKLM\SOFTWARE\Microsoft\UPnP Device Host\Devices` | empty on this PC |
| `--audit` | `trace setupapi offline` 1 file, `trace browser caches` 18,474 files, `trace Firefox crashes` 1 file, `trace USB history` 38 old devices, `trace HID history` 173 old devices, `trace Bluetooth history` 3 old devices, `trace event logs` 165 files 168 MB, `trace AppCompat inventory` 25 files 13 MB, `trace LogonUI last user` 5 entries, `trace UPnP devices` not set |

What 1.90 adds:

- `--clean --event-logs` (opt-in) clears 171 trace event log channels with
  `EvtClearLog`: device / PnP / storage, network, update / store / apps,
  shell / accounts / cloud, audio / camera / print / sessions, scripts / WMI /
  code integrity / backups, and classic Setup / HardwareEvents / Internet
  Explorer. It never touches Security, Defender, BitLocker or Crypto logs.
  `--dry-run` only counts the channel files and size. `--clean` and `--traces`
  still clear only Application and System.
- `--clean --device-history` (old name `--usb-history` still works) clears old
  device keys under `Enum\USB`, `Enum\USBSTOR`, `Enum\HID`, `Enum\BTHENUM`,
  `Enum\BTHLE`, `Enum\BTHLEDevice` and `Enum\SWD\WPDBUSENUM`, plus old paired
  Bluetooth devices under `Services\BTHPORT\Parameters\Devices` and `Keys`.
  Connected devices stay. With `--quarantine` each removed key tree is saved as
  a `.hiv` file and `--quarantine-restore ID` puts it back.
- Browser caches: `--clean caches` and `--traces` clear Edge, Chrome, Brave,
  Opera, Vivaldi, Chromium and Firefox cache folders (cache, code cache, GPU
  cache, shader cache, service worker cache, shared dictionary, Firefox
  safebrowsing / remote settings / shader cache). Cookies, passwords, history
  and login data stay. A plain `--spoof` still clears only the launcher caches.
- `--clean` and `--traces` also clear `C:\Windows\INF\setupapi.offline.log`,
  Firefox crash dumps (`crashes`, `minidumps`), the `Authentication\LogonUI`
  last user values and `SessionData` subkeys, and the
  `UPnP Device Host\Devices` subkeys.
- `--clean --reboot-delete` also deletes the AppCompat inventory files
  (`DeviceCensus.db`, `Inventory*.db` under `C:\Windows\AppCompat\Programs`).
- `--audit` adds `trace setupapi offline`, `trace browser caches`, `trace
  Firefox crashes`, `trace HID history`, `trace Bluetooth history`, `trace
  event logs`, `trace AppCompat inventory`, `trace LogonUI last user` and
  `trace UPnP devices`. `trace USB history` now counts all old device history
  keys.

What 1.90 leaves out on purpose:

- Security, Defender, BitLocker and Crypto event logs are never cleared.
  Clearing them is a strong signal and can hide real security problems.
- Connected devices are never removed by `--device-history`; the parent keys
  `Enum\USB`, `Enum\USBSTOR`, `Enum\HID`, `Enum\BTHENUM`, `Enum\BTHLE`,
  `Enum\BTHLEDevice`, `Enum\SWD\WPDBUSENUM` and
  `Services\BTHPORT\Parameters\Devices` stay.
- `Services\BTHPORT\Parameters\Keys` is owned by SYSTEM. It is skipped when it
  cannot be opened.
- Browser cookies, passwords, history, bookmarks and login data stay; only the
  cache folders are cleared.
- `C:\Windows\INF\setupapi.dev.log` stays (Windows writes it on every device
  install); only the offline log is cleared.
- Same as 1.84 to 1.89: SYSTEM.LOG1/2, pagefile, hiberfil, swapfile,
  Windows.old, Appraiser, TelemetryController, Orchestrator, AppRepository,
  UserChoice, OpenWithProgids, Search settings, GameDVR settings, TPM quote
  key, EAC service settings and the `Security` blob, shadow copies, ReFS volume
  serial, removable drive volume serials, `SleepStudy`, `StartupApproved`,
  `BackgroundAccessApplications`, `MountedDevices`, `DeviceContainers`,
  `DeviceClasses`, `PendingFileRenameOperations`, Windows Search index and
  `SoftwareDistribution\DataStore`.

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
