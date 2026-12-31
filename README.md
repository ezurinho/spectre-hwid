# spectre

[![Download spectre 1.102](https://img.shields.io/badge/Download-v1.102-2ea44f?style=for-the-badge&logo=github)](https://github.com/ezurinho/spectre-hwid/releases/latest)

[Security](SECURITY.md) · [MIT License](LICENSE) · [CI](.github/workflows/windows.yml) · [Release](.github/workflows/release.yml) · [docs/renders](docs/renders)

## What 1.102 changes

- **Repo agent round 4.** The repo agent retries and prunes better, and checks
  more of its own docs and files. A blocked action whose cooldown has passed
  gets a `1.1` score boost (`agentRetryBoost`), so it is retried instead of
  being skipped forever. `--agent-status` adds per-context lines with wins,
  losses, rate, confidence and failure streak, shows how many blocked actions
  are ready to retry (`1 blocked (1 ready)`), and `--agent-json` adds
  `ready_blocked_count`, `contexts.*.confidence`, `contexts.*.confidence_label`,
  `memory.ready_blocks` and `memory.stale_blocks`.
- **New actions.** `refresh_agent_docs` rewrites the README `## Repo agent`
  section from the current template when it is missing CLI flags or names
  (`--agent-run`, `--agent-status`, `--agent-dry-run`, `--agent-json`,
  `--agent-reset-memory`, `--agent-repo`, `agent-memory.json`, `hit rate`), and
  `prune_stale_blocks` removes blocked entries that have been ready for retry
  for 7 days or more (`agentStaleBlockedCount`, `agentBlockedReadyCount`).
- **New checks.** `agent_docs` verifies the README Repo agent section lists
  every agent command and the memory file; `renders_valid` verifies all 6
  render PNGs exist, start with the PNG signature and are at least 1 KB.
  `deps` now fails when a workflow action is floating (not pinned to a commit)
  instead of only when a required file is missing.
- **Agent run on this PC.** Ran 3 cycles on the 1.102 checkout: `record_audit_score` (realism 70/100 mixed), `record_observation` (15/16 checks ok, tests 4629/4629, saved) and then `nothing to do`. Hit rate 92% (11/12), 0 blocked. Exact last line: `agent: nothing to do · hit rate 92% (11/12) · 0 blocked`. Observe on this PC: version 1.102, tests 4629/4629 (saved), 15/16 checks ok (failed: `consistency_report` with 5 read-only machine issues, codes in `.agent/consistency.json`), CI windows: success @f90a463.
- **Tests.** 4629 checks, 0 failures. Renders at docs/renders/spectre-1.102-*.png.

## What 1.101 changes

- **Repo agent round 3.** The repo agent learns faster and checks more.
  Context rates now blend with the last 5 outcomes of that kind + context after
  5 tries (`agentRateFor`), a fresh failure lowers the action score by
  `1 / 1.2` (`agentStreakPenalty`), the block cooldown backs off from 6 hours
  to 12 and then 24 hours as failures repeat (`agentBlockCooldownSecondsFor`),
  and `--agent-status` shows the hit rate of the last 10 outcomes
  (`agentRecentHitRate`). `--agent-json` adds `recent_hit_rate`,
  `recent_hit_rate_percent`, `recent_wins`, `recent_count`, `tests.exe_stale`,
  `memory.recent_hit_rate` and `memory.contexts`.
- **New actions.** `sync_release_notes` keeps the title version and test count
  of `docs/releases/v<version>.md` in sync with the exe and the saved test
  results, and `sync_sums_comment` keeps the version in the `SHA256SUMS.txt`
  comment line in sync (or adds the standard comment when it is missing).
- **New checks.** `docs_links` verifies every local link in `docs/*.md` and the
  release notes file resolves from the repo root or the file's folder;
  `release_notes_truth` checks the release notes title and test count against
  the saved tests; `verify_repo` checks the core files and the build/release
  wiring (`build.bat` and `tests.bat` compile `src\agent.cpp`, `tests.bat` runs
  `spectre-tests.exe`, `release.yml` publishes `spectre.exe` and
  `SHA256SUMS.txt.sig`). `version_consistency` now also checks the
  `SHA256SUMS.txt` comment version and requires all 6 render PNGs.
- **Safer observe and test refresh.** `agentObserve` skips a
  `build\spectre-tests.exe` that is older than the newest source edit
  (`tests.exe_stale` in the JSON), and `refresh_test_results` refuses a stale
  exe instead of saving old counts.
- **Agent run on this PC.** Ran 2 cycles on the 1.101 checkout: `record_observation` (13/14 checks ok, tests 4547/4547, saved) and then `nothing to do`. Hit rate 90% (9/10), 0 blocked. Exact last line: `agent: nothing to do · hit rate 90% (9/10) · 0 blocked`. Observe on this PC: version 1.101, tests 4547/4547 (saved), 13/14 checks ok (failed: `consistency_report` with 5 read-only machine issues, codes in `.agent/consistency.json`), CI windows: success @e9c9b3a.
- **Tests.** 4547 checks, 0 failures. Renders at docs/renders/spectre-1.101-*.png.

## What 1.100 changes

- **Smarter repo agent learning.** The repo agent now uses context-aware
  success rates: each action kind has its own rate and each kind + context
  pair shrinks toward the kind rate (`agentRateFor`, prior 2 tries), so a fix
  that works on one file is picked first for that file. The kind rate blends
  the Laplace rate with the last 10 outcomes of that kind (recency weighting),
  so it reacts faster after a long streak while starting at 0.5. Every kind
  and context keeps a failure streak that resets on a win. A blocked action
  now waits 6 hours (`agentBlockCooldownSeconds`) before one more try; a win
  clears the block and a new failure restarts the cooldown.
- **Status with confidence and retry time.** `spectre --agent-status` shows
  per-kind confidence (`none`, `low`, `medium`, `high` from tries), the
  failure streak, context rates, and whether a blocked action is ready to
  retry or when it can retry. `--agent-json` adds `contexts`, `confidence`,
  `confidence_label`, `fail_streak`, `ready_for_retry` and
  `remaining_seconds`.
- **Explore instead of sitting idle.** When the top action is blocked,
  `run_cycle` explores the next ranked action (`explored` in the JSON) and
  retries a blocked action after its cooldown (`retried_after_cooldown`).
  When nothing is broken the agent still records the cycle in
  `.agent/last-cycle.json` (`record_observation`, once per UTC day or when a
  repo signal changes); a second cycle with the same signals reports
  `nothing to do` honestly.
- **New actions and checks.** `sync_notes_version` keeps the
  `- Version: **1.100**` line in README Notes in sync (now part of
  `version_consistency`), `compact_memory` archives the oldest history
  entries to `.agent/memory-history-<stamp>.json` and keeps the newest 100
  when the history passes 150 entries, and `record_observation` saves the
  observation summary. The new `memory_health` check covers history length,
  blocked count and hit rate. `agent-memory.json` adds `contexts` and
  `fail_streak`; memory from 1.99 still loads.
- **Faster observe.** `agentObserve` reuses fresh saved test results
  (`.agent/test-results.json`) and only runs `build\spectre-tests.exe` when
  the stamp is missing or older than the sources. Observation JSON adds
  `tests.source` (`live`, `saved` or `none`) and a memory summary.
- **Agent run on this PC.** Ran 8 cycles on the 1.100 checkout: `refresh_test_results` failed once (4444 checks, 1 failure while the saved stamp was missing), then `refresh_test_results` (4444 checks, 0 failures) and `record_observation` (10/11 checks ok, saved tests), and the last cycle says `nothing to do`. Hit rate 89% (8/9), 0 blocked; the failed try lowered the kind rate and the next win reset the failure streak. Observe on this PC: version 1.100, tests 4444/4444 (live on the first cycles, saved after the refresh), 10/11 checks ok (failed: `consistency_report` with 5 read-only machine issues, codes in `.agent/consistency.json`), CI windows: success @16002d8.
- **Tests.** 4444 checks, 0 failures. Renders at docs/renders/spectre-1.100-*.png.

## What 1.99 changes

- **Repo agent.** spectre now has its own small self-learning agent (no LLM,
  not a chatbot). It runs the same loop as the other ezurinho repos: OBSERVE
  the repo signals (version places, README truth, docs, checksums, English
  check, saved tests, memory health, and the read-only `--consistency` and
  `--audit` reports), DECIDE with rules, ACT with safe idempotent fixes, and
  LEARN in `agent-memory.json`: every decision is saved with its outcome, each
  action kind has a learned success rate `(wins + 1) / (wins + losses + 2)`,
  the score is `base * (0.25 + 0.75 * rate)`, and an action that fails twice
  for the same context is blocked and skipped until a success clears it.
- **Agent actions.** `sync_readme_badge`, `create_release_notes`,
  `sync_docs_version`, `sync_readme_tests`, `add_readme_agent_section`,
  `add_docs_index`, `fix_checksums_format`, `repair_memory`,
  `refresh_test_results` (runs `build\spectre-tests.exe` hidden and saves
  `.agent/test-results.json`), `snapshot_consistency` (writes
  `.agent/consistency.json` with finding codes only, never values) and
  `record_audit_score` (the same `audit-history.txt` line `--audit-score`
  writes, at most once a day).
- **Agent commands.** `spectre --agent-run` runs one cycle and prints the
  one-line report, `--agent-status` shows hit rate, per-kind stats, blocked
  list and the last decision, `--agent-dry-run` observes and decides only,
  `--agent-json` prints machine output, `--agent-reset-memory` archives
  `agent-memory.json` to `.agent/` and starts fresh, and `--agent-repo DIR`
  points at another checkout.
- **Agent checks.** `repo_root`, `version_consistency` (README badge, badge
  text, `## What 1.99 changes`, release notes file, 1.99 renders,
  FEATURE-COMPARISON and TRACE-RESEARCH titles), `readme_truth` (local links,
  Repo agent section, test count vs saved tests), `docs_index`,
  `english_check` (README, docs, release notes and code comments, with code
  spans and URLs stripped), `checksums` (`SHA256SUMS.txt` format and signature
  when present), `memory_valid`, `deps` (pinned workflow actions and required
  files), plus `consistency_report` and `audit_report` on this PC.
- **GUI.** The Advanced view has a new "Repo agent" card: the one-line status
  (`agent: <last> · hit rate NN% (wins/tries) · N blocked`), a "Run agent
  cycle" button and an "Agent dry run" button. Cycles run in the GUI thread
  with the `gh` lookup off, so the window never waits on the network.
- **Agent run on this PC.** Ran 5 cycles on the 1.99 checkout: `repair_memory`, `refresh_test_results` (4283 checks, 0 failures), `snapshot_consistency` (5 issues, 2 notes, 106 checks, codes only) and `record_audit_score` (realism 70/100, mixed); the 5th cycle says `nothing to do`. Hit rate 100% (4/4), 0 blocked. Observe on this PC: version 1.99, tests 4283/4283, 9/10 checks ok (failed: `consistency_report` with 5 read-only machine issues, saved as codes in `.agent/consistency.json`).
- **Tests.** 4283 checks, 0 failures. Renders at docs/renders/spectre-1.99-*.png.

## Repo agent

spectre has a small self-learning agent (no LLM, rules only). It runs a loop:

- **OBSERVE**: reads the repo signals: version places (including the README
  Notes version line and the `SHA256SUMS.txt` comment version), README truth,
  docs index, local docs links (`docs_links`), agent docs (`agent_docs`),
  render files (`renders_valid`), release notes truth (`release_notes_truth`),
  checksum format, English check, repo wiring (`verify_repo`), saved test
  results, memory health with ready and stale block counts, dependency pins
  (floating workflow actions fail the check), CI state, the saved cycle
  snapshot (`.agent/last-cycle.json`), and on this PC the read-only
  `--consistency` and `--audit` reports. It reuses fresh saved test results
  and only runs the test exe when the stamp is missing or stale and the exe
  is not older than the sources. No full build runs inside a cycle.
- **DECIDE**: ranks safe actions with rules. `score = base * (0.25 + 0.75 * rate)`
  where `rate` is the context-aware learned rate: the kind rate blends the
  Laplace rate `(wins + 1) / (wins + losses + 2)` with the last 10 outcomes of
  that kind (recency weighting), the kind + context rate shrinks toward the
  kind rate with a prior of 2 tries and blends with the last 5 outcomes of
  that context after 5 tries, and a fresh failure lowers the score by
  `1 / 1.2`. A blocked action whose cooldown has passed gets a `1.1` retry
  boost (`agentRetryBoost`). Both rates start at 0.5.
- **ACT**: applies the best non-blocked action for real (including
  `sync_notes_version`, `sync_release_notes`, `sync_sums_comment`,
  `refresh_agent_docs`, `compact_memory`, `prune_stale_blocks` and
  `record_observation`). Actions are safe, idempotent and never touch the
  machine IDs. When the top action is blocked the next ranked action is
  explored; a blocked action is retried after its cooldown (6 hours, 12 hours
  after a third failure, 24 hours cap).
- **LEARN**: saves every decision and its outcome in `agent-memory.json`
  (history capped at the 200 newest entries, `contexts` per kind + context,
  `fail_streak` that resets on a win). An action that fails twice in a row
  for the same kind + context is added to `blocked` and skipped until its
  cooldown passes; a success clears the block, and blocks that have been
  ready for retry for 7 days are pruned (`prune_stale_blocks`). Hit rate =
  wins / tries; the status shows the hit rate of the last 10 outcomes,
  per-kind and per-context lines, and how many blocks are ready to retry.

Commands:

- `spectre --agent-run` - one cycle: observe, decide, act, learn (prints the one-line report)
- `spectre --agent-status` - memory summary: hit rate, per-kind stats, blocked list, last decision
- `spectre --agent-dry-run` - observe and decide only, write nothing
- `spectre --agent-json` - machine output for `--agent-run` and `--agent-status`
- `spectre --agent-reset-memory` - archive `agent-memory.json` to `.agent/` and start fresh
- `spectre --agent-repo DIR` - run against another checkout

Memory file: `agent-memory.json` at the repo root. Saved test results:
`.agent/test-results.json`. Consistency snapshot: `.agent/consistency.json`
(finding codes only). Last cycle observation: `.agent/last-cycle.json`. The
GUI Advanced view "Repo agent" card shows the same one-line status:

```text
agent: <last decision> · hit rate NN% (wins/tries) · N blocked
```

## What 1.98 changes

- **OneSettings deviceid copies fixed.** `--spoof` now rotates every
  `QueryParameters` `deviceid` / `deviceId` value under the OneSettings trees
  (64-bit and `WOW6432Node`: `appcompat`, `WSD\PushButtonReset`,
  `WSD\Setup360`, ...), not one path. All copies get the same new value as
  `SQM MachineId`, and each copy keeps its old braces and letter case. `--list`
  shows the copy count; `--audit` adds `registry OneSettings copies` (3 on this
  PC); `--consistency` adds `onesettings-deviceid-mismatch`.
- **32-bit view copies.** `--spoof` now rotates `SQM MachineId` under
  `WOW6432Node\Microsoft\SQMClient` and `BuildGUID` under
  `WOW6432Node\Microsoft\Windows NT\CurrentVersion` with the same new value as
  the 64-bit copy, so old ids do not stay in the 32-bit view. `--list` and
  `--audit` add the `(WOW64)` values; `--consistency` adds
  `sqm-machine-id-mismatch` and `build-guid-mismatch`.
- **Mirror caches now follow the new values.** `HardwareCache`
  `HardDriveSerialNumber` copies the matching SCSI disk serial and
  `MachineGuid` copies the new MachineGuid; `HardwareConfig` key and
  `LastConfig` use the new SMBIOS UUID; `HardwareCache` `Uuid` is reused for
  Office `MotherboardUUID`; the new `DevDiv` values rotate (`DevMachineId`
  copies `DeveloperTools` `deviceid`, `MachineGuid` copies MachineGuid,
  `InstallationId` is a new plain GUID, `UUID` follows the new SMBIOS UUID,
  `DriveSerialNumber` copies the matching SCSI disk serial). `--list`,
  `--audit` and `--consistency` cover each mirror
  (`hwcache-onedrive-guid-mismatch`, `hwcache-disk-serial-mismatch`,
  `devdiv-*`, `office-motherboard-uuid-*`).
- **More cached ids.** `--spoof` now rotates `Blizzard Error` `UserUUID` and
  Windows Media Player DMR `SerialNumber` and `UDN` when present (GUID shape
  kept). `--list`, `--audit` and `--consistency` cover them
  (`blizzard-useruuid-shape`, `wmp-dmr-guid-shape`).
- **CHID case and MAC fixes.** `--consistency` accepts lowercase braced CHIDs
  (`ComputerHardwareId` and `ComputerHardwareIds`), so Windows 11 installs no
  longer show two false issues, and `--spoof` keeps the existing CHID letter
  case. MAC overrides now derive from the real adapter MAC (`PermanentAddress`,
  then the live MAC) even when an old override exists, so a leftover wrong-OUI
  override heals on the next spoof.
- **Audit and consistency.** `--audit` now has 232 entries (was 220): present
  180, missing 52, user-mode 223, hardware 9; realism 70/100. `--consistency`
  runs 106 checks on this PC (was 79), with 5 issues and 2 notes: the two CHID
  false issues are gone and two old leftover ids show up (`SQM MachineId
  (WOW64)` and one OneSettings copy). `--list` adds 12 lines.
- **GUI.** The demo log adds 7 lines (`registry OneSettings deviceid`,
  `registry SQM MachineId (WOW64)`, `registry BuildGUID (WOW64)`,
  `registry DevDiv ids`, `registry Office MotherboardUUID`,
  `registry Blizzard Error UserUUID`, `registry WMP DMR ids`) (63 lines).
- **Research.** `docs/TRACE-RESEARCH.md` has round 28 notes and what is left
  out.
- **Tests.** 4044 checks, 0 failures. Renders at docs/renders/spectre-1.98-*.png.

## What 1.97 changes

- **Hostname mirrors fixed.** Old builds wrote the old hostname into the Tcpip
  mirrors before the hostname changed. `--spoof` now writes the new name after
  the change to `Tcpip\Parameters` `Hostname` and `NV Hostname`, WMSDK
  `ComputerName` (HKCU) and `EventLog\State` `LastComputerName` (HKLM) when
  present. `--dry-run` shows the same new name on every line. `--list` adds
  `LastComputerName`; `--audit` adds `registry EventLog LastComputerName`;
  `--consistency` adds note `eventlog-hostname-differs` (Windows updates this
  copy at boot).
- **GDID ValidDeviceId.** `--spoof` now rotates `ValidDeviceId` under
  `HKEY_USERS\.DEFAULT` and `HKEY_USERS\S-1-5-18`
  `Software\Microsoft\IdentityCRL\DeviceIdentities\production\<SID>` (16 chars:
  `02` + lowercase letters and digits). All copies of one SID get the same new
  value; different SIDs get different values. `--list` shows
  `GDID ValidDeviceId`; `--audit` adds `registry GDID ValidDeviceId` (7 SIDs on
  this PC); `--consistency` adds `gdid-valid-deviceid-shape` and
  `gdid-valid-deviceid-mismatch`; `--restore` puts the old values back.
- **Tracing control GUIDs.** `--spoof` now rotates `Guid` under
  `CurrentVersion\Tracing\Microsoft\Profile\Profile`,
  `...\FirewallAPI\FirewallAPI` (both with their `WOW6432Node` copies),
  `...\NCDTrace\UmBusDriver\CtlGuid` and
  `...\PlugPlay\SETUPAPI\PlugPlay`. Paired copies get the same new GUID.
  `--list` shows `Tracing Profile`, `Tracing FirewallAPI`, `Tracing NCDTrace`
  and `Tracing PlugPlay`; `--audit` adds 6 entries; `--consistency` adds
  `tracing-guid-shape` and `tracing-guid-mismatch`.
- **More per-install ids.** `--spoof` now also rotates NVIDIA `Installer2`
  `SystemID`, `BootCKCLSettings` `GUID`, `Internet Explorer\Registration`
  `ProductId`, `DefaultProductKey` `ProductId` (retail digits and OEM `AAOEM`
  shape kept), WMSDK `UniqueID` and `VolumeSerialNumber`, and OneSettings
  `deviceId` when present. Missing values are skipped and reported (WMSDK and
  OneSettings are missing on this PC). `--list`, `--audit` and `--consistency`
  cover each one (`nvidia-installer-id-shape`, `bootckcl-guid-shape`,
  `ie-product-id-shape`, `default-product-key-id-shape`,
  `wmsdk-uniqueid-shape`, `onesettings-deviceid-shape`).
- **Audit and consistency.** `--audit` now has 220 entries (was 205): present
  167, missing 53, user-mode 211, hardware 9. `--consistency` runs 79 checks on
  this PC (was 46), with the same 5 issues and 2 notes.
- **GUI.** The demo log adds 6 lines: `registry GDID ValidDeviceId`,
  `registry Tracing Profile, FirewallAPI`, `registry NVIDIA Installer SystemID`,
  `registry BootCKCL GUID`, `registry IE ProductId` and
  `registry DefaultProductKey ProductId` (56 lines).
- **Research.** `docs/TRACE-RESEARCH.md` has round 27 sources and what is left
  out.
- **Tests.** 3950 checks, 0 failures. Renders at docs/renders/spectre-1.97-*.png.

## What 1.96 changes

- **WPP recorder trace GUIDs.** `--spoof` now rotates `WppRecorder_TraceGuid`
  under `Services\kbdhid\Parameters`, `Services\kbdclass\Parameters`,
  `Services\mouhid\Parameters` and
  `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Win32kWPP\Parameters`
  when present (braced or plain GUID shape kept, one new GUID per key). `--list`
  shows `WppTrace kbdhid`, `WppTrace kbdclass`, `WppTrace mouhid` and
  `WppTrace Win32kWPP`; `--audit` adds `registry WppRecorder kbdhid`,
  `registry WppRecorder kbdclass`, `registry WppRecorder mouhid` and
  `registry WppRecorder Win32kWPP`; `--consistency` adds
  `wpp-trace-guid-shape` and `--restore` puts the old values back. Missing
  values and different shapes are skipped and reported.
- **MSI cache.** `--spoof` now rotates `MSICache` under
  `HKCU\Software\Classes\Installer\Dependencies` with same-length random
  bytes when present. `--list` shows `MSI cache`; `--audit` adds
  `registry MSI cache`.
- **Audit and consistency.** `--audit` now has 205 entries (was 200): present
  157, missing 48, user-mode 196, hardware 9. `--consistency` still runs 46
  checks on this PC (none of the four WPP values is present to check).
- **GUI.** The demo log adds `registry WppRecorder TraceGuid` and
  `registry MSI cache` (50 lines).
- **Research.** `docs/TRACE-RESEARCH.md` has the round 26 sources and what is
  left out.
- **Tests.** 3875 checks, 0 failures. Renders at docs/renders/spectre-1.96-*.png.

## What 1.95 changes

- **Xbox Live Device ID.** `--spoof` now rotates
  `HKLM\SOFTWARE\Microsoft\XboxLive\DeviceId` (16 uppercase hex digits that start
  with F, same shape kept). `--list` shows `XboxLive DeviceId`, `--audit` adds
  `registry XboxLive DeviceId` and `--consistency` adds
  `xboxlive-deviceid-shape`. A missing value or a different shape is skipped and
  reported.
- **Xbox caches.** `--clean` and `--traces` now clear the Xbox package caches:
  `Microsoft.GamingServices` `LocalCache`, `LocalState\EBWebView` and
  `LocalState\Logs`, `Microsoft.XboxGamingOverlay` `AC`, `LocalState\Logs` and
  `LocalState\DiagOutputDir`, `Microsoft.GamingApp` `AC` and
  `C:\ProgramData\Microsoft\XboxLive\NSALCache` (249 files, about 25 MB on this
  PC). The Xbox WebView cache keeps a copy of the Xbox Network Device ID.
  `--audit` adds `trace Xbox caches`.
- **Epic and Fortnite caches.** `--clean` and `--traces` now clear Epic
  `Saved\DeviceIdCache*` (fixes the cache that `--audit` counted before but
  `--clean` did not remove), `Saved\webcache*`, `Saved\HardwareSurvey`,
  `Saved\Config\CrashReportClient`, `HiddenWebhelperCache`,
  `C:\ProgramData\Epic\SocialBackendCache`, Fortnite
  `Saved\Config\CrashReportClient` (7 files on this PC) and standalone Unreal
  `CrashReportClient\Saved\Logs` (71 files, 0.8 MB). `--audit` adds
  `trace Epic caches`, `trace Fortnite config` and
  `trace CrashReportClient logs`; `trace Epic device id cache` now uses the same
  scan.
- **EA Javelin crash dumps.** `--clean`, `--traces` and `--clean --only anticheat`
  now clear `C:\ProgramData\eaanticheat\Crashdumps` and
  `%APPDATA%\EAAntiCheat.Installer.Tool`. `--audit` adds `trace EA AC crashes`
  and counts the installer tool in `trace EA AC cache`.
- **OneDrive, Battle.net and Windows Diagnosis traces.** `--clean` and `--traces`
  now clear `%LOCALAPPDATA%\Microsoft\OneDrive\logs`, `...\setup\logs`,
  `C:\Windows\System32\LogFiles\CloudFiles`,
  `C:\ProgramData\Battle.net\Agent\Logs` plus `Agent.*\Logs` (24 files, 8.3 MB),
  `%APPDATA%\Battle.net\Telemetry` and `%LOCALAPPDATA%\Battle.net\Telemetry`, and
  the top-level Windows Diagnosis store files `EventStore.db*` and `events*.rbs`
  (5 files, 32 MB). `--audit` adds `trace OneDrive logs`, `trace Battle.net logs`
  and `trace Diagnosis store`.
- **SysWOW64 Cryptnet cache.** `--clean` and `--traces` now clear the 32-bit
  `SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache`
  (12 more files on this PC). `trace Cryptnet cache` now counts 1,170 files (was
  1,158).
- **Audit and consistency.** `--audit` now has 200 entries (was 191): present 157,
  missing 43, user-mode 191, hardware 9, realism 72/100. `--consistency` now runs
  46 checks (was 45), still 5 issues and 2 notes on this PC. `--clean --dry-run
  --only anticheat` now counts 637 files (was 310), `--only files` counts 92,690
  files, `--only caches` counts 38,656 files (was 38,062) and the full
  `--clean --dry-run` counts 131,257 files.
- **GUI.** The demo log adds `registry XboxLive DeviceId` and new lines for the
  1.95 caches (48 lines).
- **Research.** `docs/TRACE-RESEARCH.md` has the round 25 sources and what is
  left out.
- **Tests.** 3854 checks, 0 failures. Renders at docs/renders/spectre-1.95-*.png.

## What 1.94 changes

- **DeveloperTools device id and OneDrive ids.** `--spoof` now also rotates
  `HKCU\SOFTWARE\Microsoft\DeveloperTools\deviceid` (plain lowercase UUID) and
  the OneDrive cached ids under `HKCU\SOFTWARE\Microsoft\OneDrive`: the
  `MachineGuidCollection` value gets the same new MachineGuid (braces and case
  kept) and 7 more ids (`DeviceIdForODC`, `OriginatorIdForODC`, `BoxIdForOffice`,
  `OfficeOriginatorID`, `SCOOBECorrelationId`, `QoS\UUID`, `QoS\UMID`) get new
  UUIDs with the same style. `--list` shows `DevTools deviceid` and
  `OneDrive MachineGuid`. `--audit` adds `registry DeveloperTools deviceid`,
  `registry OneDrive MachineGuid` and `registry OneDrive ids` (7 values on this
  PC). `--consistency` adds `devtools-deviceid-shape`,
  `onedrive-machine-guid-shape` and `onedrive-machine-guid-mismatch`.
- **EA AC, EAC roaming and Cryptnet caches.** `--clean` and `--traces` now also
  clear `%APPDATA%\EA\AC` (EA Javelin cache, 4 files, 1.2 GB on this PC),
  `%APPDATA%\EasyAntiCheat` (28 files, 93 MB) and `CryptnetUrlCache` under
  `LocalLow` and the system, LocalService and NetworkService profiles (1,158
  files, 24 MB). `--audit` adds `trace EA AC cache`, `trace EAC roaming cache`,
  `trace Cryptnet cache` and `trace PCA logs`; `trace EAC ProgramData` and
  `trace EAC local cache` now count the classic and EOS folders together.
- **Fortnite webcache, all CoD crash folders, PCA logs.** Fortnite
  `Saved\webcache_*` folders are now found by a scan (fixes `webcache_7727`,
  273 files, 18 MB on this PC), all `%LOCALAPPDATA%\Activision\*\crash_reports`
  folders are cleared (adds `Call of Duty MWIII`, 5 files total) and the
  Windows 11 PCA launch logs (`C:\Windows\appcompat\pca\Pca*.txt`) are targets
  (not set on this PC). `--audit` counts all of them.
- **`--clean --only anticheat`.** New focus category: clear only anti-cheat
  logs, caches and EAC registry keys (EAC, BattlEye, Vanguard, EA AC, Fortnite,
  Call of Duty, VALORANT, Epic). It is not part of the default `--clean`.
  `--all-users` also clears the anti-cheat folders of other profiles. `--help`
  lists the new category and targets.
- **GUI.** The demo log adds `registry DeveloperTools deviceid`,
  `registry OneDrive ids` and a line for the new caches (46 lines).
- **Research.** `docs/TRACE-RESEARCH.md` has the round 24 sources and what is
  left out.
- **Tests.** 3765 checks, 0 failures. Renders at docs/renders/spectre-1.94-*.png.

## What 1.93 changes

- **WDI, USO and Delivery Optimization logs.** `--clean` and `--traces` now also clear
  `C:\Windows\System32\WDI` (WDI boot and diagnostic logs, 15 files, 79 MB on this PC),
  `C:\ProgramData\USOShared\Logs` (Windows Update Orchestrator logs, 76 files, 100 MB),
  the Delivery Optimization cache
  (`C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization`,
  421 files, 30 MB) and `C:\Windows\Performance\WinSAT\DataStore` (WinSAT assessment files,
  6 files). `--audit` adds `trace WDI logs`, `trace USO logs`, `trace Delivery Optimization`
  and `trace WinSAT`.
- **Anti-cheat log folders.** `--clean` and `--traces` now also clear
  `C:\ProgramData\EasyAntiCheat`, `C:\ProgramData\EasyAntiCheat_EOS`,
  `C:\ProgramData\BattlEye`, `%LOCALAPPDATA%\BattlEye`, `%LOCALAPPDATA%\EasyAntiCheat` and
  `C:\Program Files\Riot Vanguard\Logs`. `--audit` adds `trace BattlEye logs` and
  `trace Vanguard logs`.
- **`--clean --run <exe>`.** `--run` now also works with `--clean`: start one app after the
  clean (with `--spoof` it still restores the backup when the app exits). `--dry-run` only
  prints what it would start.
- **GUI.** The demo log line now mentions WDI and USO.
- **Help.** `--help` lists the new trace sources and the `--clean --run` switch.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 23 sources and what is left out.
- **Tests.** 3670 checks, 0 failures. Renders at docs/renders/spectre-1.93-*.png.

## What 1.92 changes

- **GDID round 2.** `--spoof` now also rotates the GDID `Property` values under
  `HKCU\SOFTWARE\Microsoft\IdentityCRL\Immersive\production\Property` (the value name is the
  GDID, the data stays) and the machine `LID` copies under `HKEY_USERS\.DEFAULT` and
  `HKEY_USERS\S-1-5-18`. `--list` shows `GDID Property` and `GDID machine LID`, `--audit`
  adds `registry GDID Property` and `registry GDID machine LID`, `--consistency` adds
  `gdid-machine-lid-shape` and `gdid-property-shape`, and `--restore` puts the old names and
  values back.
- **GDID logs and TokenBroker cache.** `--clean` now clears the GDID negative cache
  (`HKLM\SOFTWARE\Microsoft\IdentityCRL\NegativeCache`), the GDID device logs under
  `HKEY_USERS\.DEFAULT` and `HKEY_USERS\S-1-5-18` and the TokenBroker cache
  (`%LOCALAPPDATA%\Microsoft\TokenBroker\Cache`). `--audit` adds `trace GDID negative cache`,
  `trace GDID device logs` and `trace TokenBroker cache`.
- **InstallationID.** `--spoof` rotates
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallationID` when it is a plain GUID.
  `--list` and `--audit` show it, and `--consistency` adds `installation-id-shape`.
- **More launcher and game traces.** `--clean caches` and `--traces` now also clear Discord
  `logs`, `GPUCache` and shader caches, Riot Client `Logs`, Windows Store `LocalCache` and
  `EBWebView`, Activision crash reports (not `players`), VALORANT `Saved\Logs` /
  `Saved\Crashes` and Epic `Saved\Crashes`. `--audit` adds `trace Discord logs`,
  `trace Activision crashes`, `trace VALORANT logs` and `trace Epic crashes`.
- **`--spoof --run <exe>`.** New switch: after the spoof, start one app and restore the backup
  when the app exits. `--dry-run` only prints what it would start.
- **GUI.** The demo log line now mentions GDID logs.
- **Help.** `--help` lists `--run`, the new GDID targets, InstallationID and the new traces.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 22 sources and what is left out.
- **Tests.** 3630 checks, 0 failures. Renders at docs/renders/spectre-1.92-*.png.

## What 1.91 changes

- **GDID rotation.** `--spoof` now rotates the Windows Global Device Identifier (GDID): the `LID`
  value under `HKCU\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties` (16 hex chars, `0018`
  prefix) and the `DeviceId` copies under
  `HKCU\SOFTWARE\Microsoft\IdentityCRL\Immersive\production\Token\*`. `--list` shows the GDID,
  `--audit` adds `registry GDID` and `registry GDID tokens`, and `--consistency` adds the
  `gdid-shape` check. `--restore` puts the old values back.
- **Storage device history.** `--clean --device-history` now also clears old disk device
  instances under `Enum\SCSI` and old volume instances under `Enum\STORAGE\Volume` (old USB
  disks keep their serial in the instance id). Present disks and volumes stay. `--audit` adds
  `trace Storage history` (10 old devices on this PC).
- **Launcher web caches and logs.** `--clean caches` and `--traces` now also clear launcher web
  caches and logs: Steam `htmlcache` / `logs`, Battle.net `BrowserCaches` / `Cache` / `Logs`,
  EA Desktop `CEF` / `Logs` / `IGOCache`, Origin caches, GOG Galaxy `webcache` / `logs`,
  Rockstar Social Club `Launcher\Renderer`, Xbox app `LocalCache` / `EBWebView` / `Logs` and
  Ubisoft `logs`. The Ubisoft cache path now uses the real folder name with spaces
  (`Ubisoft Game Launcher`). A plain `--spoof` still clears only the small launcher caches.
  `--audit` adds `trace launcher web caches` (6,897 files on this PC).
- **More trace cleanup.** `--clean` and `--traces` now also clear `%LOCALAPPDATA%\Roblox\logs`
  (23 files, 61 MB on this PC), the per-user UPnP folder
  (`%LOCALAPPDATA%\Microsoft\Windows\UPnP`) and the Rockstar `ipc.log`. `--audit` adds
  `trace Roblox logs` and counts the UPnP folder in `trace UPnP devices`.
- **GUI.** The Advanced checkbox now says "Clean old device history (USB, HID, BT, disks)".
- **Help.** `--help` lists the GDID, storage history, launcher web caches, Roblox logs and
  Rockstar log.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 21 sources and what is left out.
- **Tests.** 3534 checks, 0 failures. Renders at docs/renders/spectre-1.91-*.png.

## What 1.90 changes

- **Trace event logs.** `--clean --event-logs` (opt-in) clears the Windows event log channels that
  record device, network, update, store, shell, account, audio, camera, print, script, WMI, code
  integrity and backup activity (171 channels). It never touches Security, Defender, BitLocker or
  Crypto logs. `--dry-run` only counts the channel files and size. `--clean` and `--traces` still
  clear only Application and System.
- **Device history.** `--clean --device-history` (old name `--usb-history` still works) now clears
  old USB, USB storage, HID, Bluetooth and Bluetooth LE device keys under `Enum\USB`,
  `Enum\USBSTOR`, `Enum\HID`, `Enum\BTHENUM`, `Enum\BTHLE`, `Enum\BTHLEDevice` and
  `Enum\SWD\WPDBUSENUM`, plus old paired Bluetooth devices under
  `Services\BTHPORT\Parameters\Devices` and `Keys`. Connected devices stay. With `--quarantine`
  each removed key tree is saved as a `.hiv` file.
- **Browser caches.** `--clean caches` and `--traces` now clear browser caches: Edge, Chrome,
  Brave, Opera, Vivaldi, Chromium and Firefox cache folders (cache, code cache, GPU cache, shader
  cache, service worker cache, shared dictionary, Firefox safebrowsing / remote settings / shader
  cache). Cookies, passwords, history and login data stay. A plain `--spoof` still clears only the
  launcher caches.
- **More trace cleanup.** `--clean` and `--traces` now also clear `C:\Windows\INF\setupapi.offline.log`,
  Firefox crash dumps (`crashes`, `minidumps`), the last logged-on user values under
  `Authentication\LogonUI` (4 values + `SessionData` subkeys) and the `UPnP Device Host\Devices`
  subkeys. `--clean --reboot-delete` also deletes the AppCompat inventory files
  (`DeviceCensus.db`, `Inventory*.db` under `C:\Windows\AppCompat\Programs`).
- **Audit.** `--audit` adds `trace setupapi offline`, `trace browser caches`, `trace Firefox
  crashes`, `trace HID history`, `trace Bluetooth history`, `trace event logs`, `trace AppCompat
  inventory`, `trace LogonUI last user` and `trace UPnP devices`. `trace USB history` now counts
  all old device history keys.
- **GUI.** Advanced mode adds a checkbox "Clear trace event logs (device, update, network)" and
  renames the USB checkbox to "Clean old device history (USB, HID, Bluetooth)". The demo log
  shows the new device history / event log line.
- **Help.** `--help` lists `--device-history` (old name `--usb-history`), `--event-logs`, the
  browser caches, LogonUI, setupapi offline log, Firefox crash dumps, UPnP devices and the
  AppCompat inventory.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 20 sources and what is left out.
- **Tests.** 3481 checks, 0 failures. Renders at docs/renders/spectre-1.90-*.png.

## What 1.89 changes

- **Old USB device history.** `--clean --usb-history` (opt-in) clears the old USB device keys under
  `HKLM\SYSTEM\CurrentControlSet\Enum\USB` and `Enum\USBSTOR` that are not connected right now,
  plus old USB storage volume entries under `Enum\SWD\WPDBUSENUM`. Connected devices stay.
  `--dry-run` only counts them. With `--quarantine` each removed key tree is saved as a `.hiv`
  file and `--quarantine-restore ID` puts it back.
- **Locked trace reboot delete.** `--clean --reboot-delete` (opt-in) deletes `Amcache.hve`
  (+ `.LOG1` / `.LOG2`) and the SRUM database files under `C:\Windows\System32\sru`. Files that
  are locked are scheduled for deletion at the next reboot.
- **More trace cleanup.** `--clean` and `--traces` now also clear the Windows Update download
  cache (`C:\Windows\SoftwareDistribution\Download`) and the Windows Update client ids
  (`SusClientId`, `SusClientIdValidation`, `TraceId`). `--clean --display-cache` also clears
  `GraphicsDrivers\MonitorDataStore` (per-monitor serial keys).
- **Spoof.** `--spoof` now also rotates the Windows Update `TraceId`. `--audit` adds
  `registry WU TraceId` and the consistency check `wu-trace-id-shape`.
- **Audit.** `--audit` adds `trace USB history` (38 old devices on this PC), `trace Amcache`
  (7 MB), `trace SRUM` (12 files, 37 MB), `trace Windows Update id` (3 entries) and
  `trace Windows Update download` (5 files).
- **Quarantine.** `--quarantine-list` shows saved keys too, `--quarantine-restore` restores key
  trees and files, `--quarantine-delete` removes both.
- **GUI.** Advanced mode adds two checkboxes: "Clean old USB device history" and "Delete locked
  traces on next reboot". The demo log shows the new USB / locked trace line.
- **Help.** `--help` lists the new clean flags and the Windows Update id / SoftwareDistribution
  cache.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 19 sources and what is left out.
- **Tests.** 3393 checks, 0 failures. Renders at docs/renders/spectre-1.89-*.png.

## What 1.88 changes

- **Other user registry hives.** `--clean --all-users` now also cleans the registry traces of the
  other user profiles. For each profile under the users folder (except the current user and the
  system profiles) spectre loads `NTUSER.DAT` under `HKEY_USERS`, clears the same per-user trace
  keys as the current user (RecentDocs, RunMRU, TypedPaths, UserAssist, MuiCache, ShellBags,
  ComDlg32, FeatureUsage, Taskband, Search, GameDVR, AppCompatFlags, Office MRU, FileExts
  OpenWithList, EAC user registry and more) and unloads the hive again. A profile that is logged
  in is cleaned in place under its SID. `--dry-run` never loads a hive: it lists the profiles
  that would be cleaned. `--clean --all-users --only registry` cleans only the registry side.
- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - GPU shader caches: `%LOCALAPPDATA%\NVIDIA\DXCache`, `GLCache`, `NV_Cache`,
    `%LOCALAPPDATA%\AMD\DxCache`, `GLCache` and `%LOCALAPPDATA%\Intel\ShaderCache`
    (105 files on this PC);
  - the old IE cache folder (`%LOCALAPPDATA%\Microsoft\Windows\Temporary Internet Files`) and
    the machine-wide icon cache (`C:\ProgramData\Microsoft\Windows\Caches`);
  - more service profile traces: `systemprofile` Temp, WebCache, INetCookies, WER and Explorer,
    the SysWOW64 system profile Temp, and LocalService / NetworkService WebCache, Notifications,
    CrashDumps, D3DSCache and Caches;
  - registry: `AutoplayHandlers\UserChosenExecuteHandlers` (which app was picked for each device
    event) and `TrayNotify` (`IconStreams` / `PastIconsStream`, exe paths of tray icons).
- **Audit.** `--audit` adds `trace shader caches` (105 files), `trace WMI logs` (34 files),
  `trace ProgramData caches` (8 files), `trace Autoplay handlers` (1 entry), `trace TrayNotify`
  and `trace other user hives` (2 hives). `trace service profile` includes the new folders.
- **Users folder fix.** The other-user scan now takes the users folder from `USERPROFILE`
  (`C:\Users` on a normal install) instead of a hardcoded `C:\Users`.
- **GUI.** The Advanced checkbox now says "Clean other user profiles (files + registry)". The
  demo log shows the new shader cache / WMI / ProgramData cache line.
- **Help.** `--help` lists the new trace sources and the all-users registry cleanup.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 18 sources and what is left out.
- **Tests.** 3307 checks, 0 failures. Renders at docs/renders/spectre-1.88-*.png.

## What 1.87 changes

- **More volume filesystems.** Volume serials now work on NTFS, FAT12/16, FAT32 and exFAT, at
  512 or 4096 byte sectors (4Kn drives). `--list`, `--audit` and `--spoof` show the filesystem
  type. `--audit` shows the cached serial next to the raw boot sector serial and marks a
  mismatch. ReFS is skipped (its serial is not in the boot sector). Read-only commands
  (`--list`, `--audit`, `--doctor`) open volumes read-only; only `--spoof` asks for write access.
- **Anti-cheat preflight.** `--spoof` refuses to run while a known anti-cheat process or service
  is running (EAC, BattlEye, Vanguard, FACEIT, ACE, XIGNCODE, GameGuard, EA Javelin and others).
  Close the game first, or pass `--force`. `--dry-run` is always allowed.
- **`--doctor` adds 6 checks:** `anti-cheat`, `secure boot`, `vbs`, `hvci`, `tpm` and
  `driver blocklist`.
- **Reversible clean.** `--clean --quarantine` moves files into
  `%ProgramData%\Spectre\quarantine\<id>\files` instead of deleting them and writes a manifest.
  `--quarantine-list` lists sessions, `--quarantine-restore ID` moves the files back
  (`--dry-run` supported), `--quarantine-delete ID` removes a session. `--clean --json` adds
  `"quarantine":"<id>"` when files were moved.
- **All user profiles.** `--clean --all-users` also clears file traces of the other user
  profiles (Temp, Recent, D3DSCache, CrashDumps, WER, INetCache, WebCache, launcher caches,
  PowerShell history, Explorer caches and more). Registry hives of other users are not loaded,
  so only files are cleared.
- **Display cache.** `--clean --display-cache` also clears the monitor display cache keys
  (`GraphicsDrivers\Configuration`, `Connectivity`, `ScaleFactors` subkeys). The monitor layout
  resets after a reboot. `--audit` adds `trace Display cache` and `trace other users`.
- **GUI.** Advanced mode adds two checkboxes: "Quarantine clean (move files, not delete)" and
  "Clean other user profiles (all users)". The demo log shows the preflight line and the volume
  filesystem.
- **Fixes.** `--list` and `--audit` no longer open volumes with write access. The C4456 build
  warning in `cleanTraces` is fixed.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 17 sources and what is left out.
- **Tests.** 3178 checks, 0 failures. Renders at docs/renders/spectre-1.87-*.png.

## What 1.86 changes

- **Named identity seeds.** Keep one seed per identity:
  - `--seed-save NAME` saves the current seed under a name (1-32 letters, digits, `-` or `_`);
  - `--seed-use NAME` switches the stable identity to a saved seed (run `--spoof` after);
  - `--seed-delete NAME` removes a saved seed;
  - `--seed-list` lists saved seeds with their hex value;
  - `--seed-show` prints the current identity seed.
  Seeds are stored in `%ProgramData%\Spectre\seeds\<name>.seed`. `--dry-run` prints what would
  happen and writes nothing.
- **`--clean --json`.** `--clean` and `--clean --dry-run` now print one JSON line
  (`dryRun`, `categories`, `removed`, `notes`) for scripts.
- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - BAM/DAM history: the old `bam\UserSettings` path and the `dam\State\UserSettings` /
    `dam\UserSettings` keys (connected standby devices);
  - `ApplicationAssociationToasts` (app-file associations), `StreamMRU`, Search `RecentApps`,
    ReadyBoost `EMDMgmt`, and the `Windows Portable Devices\Devices` subkeys (USB serials in
    key names; the key itself stays);
  - Office MRU: `File MRU`, `Place MRU`, `Reading Locations` and
    `Security\Trusted Documents\TrustRecords` for every Office version and app;
  - `ExplorerStartupLog*.etl` in the Explorer folder, NVIDIA App `Logs` and `SessionLogs`,
    and the LocalService icon cache plus LocalService / NetworkService IE caches.
- **Audit.** `--audit` adds `trace BAM`, `trace ApplicationAssociationToasts`, `trace Office MRU`,
  `trace Portable devices`, `trace ReadyBoost history`, `trace Search recent apps`,
  `trace StreamMRU` and `trace Explorer startup logs`; `trace NVIDIA telemetry` and
  `trace service profile` include the new folders.
- **GUI.** The demo log shows the stable identity seed line.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 16 sources and what is left out.
- **Tests.** 3044 checks, 0 failures. Renders at docs/renders/spectre-1.86-*.png.

## What 1.85 changes

- **EAC registry traces.** `--clean` and `--traces` now clear the EAC registry values that
  stay after a game is removed:
  - `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` (`ProductsInstalled`, `ErrRpt_*`) and its
    `Attestation` subkey;
  - `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`
    (`QuoteKeyStatus`, `QuoteKeyStatusCode`, `AttestationKey`);
  - the classic EAC keys `HKLM\SOFTWARE\EasyAntiCheat`, `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat`,
    `HKCU\Software\EasyAntiCheat` and `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat\Attestation`.
  Service settings (`Type`, `Start`, `ImagePath`, `Security`) and the TPM-bound quote key
  (`Tpm\PlatformQuoteKeys\EacQuoteKey`) are left alone.
- **`--clean --only caches`.** Launcher and browser caches (Ubisoft, Riot, Epic, Discord,
  Xbox, NVIDIA GfeSDK, Microsoft Feeds, INetCache, INetCookies, WebCache, XboxLive) are now
  a clean category of their own. `--clean` and `--traces` include them by default, and
  `--clean --only caches` clears only those caches.
- **`--seed HEX`.** Set the stable identity seed from the command line (16 hex chars, `0x`
  prefix allowed). The next `--spoof` uses it, so a chosen identity can be reproduced on
  another PC. `--seed` alone sets the seed and exits; with `--dry-run` it prints the seed
  and writes nothing; `--new-identity` and `--guard` cannot be combined with it.
- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - `%LOCALAPPDATA%\Microsoft\Windows\Caches` (icon cache DBs);
  - `C:\Windows\ServiceProfiles\LocalService\AppData\Local\ConnectedDevicesPlatform` and the
    LocalService / NetworkService `Microsoft\Windows\History` folders;
  - `systemprofile` `Microsoft\Windows\Caches` and `INetCache`;
  - `C:\Windows\MEMORY.DMP` (kernel crash dump).
- **Audit.** `--audit` now shows the real EAC state: `trace EAC registry` counts values and
  subkeys (not only subkeys), `trace EAC QuoteKeyStatus` reads the service key first,
  `trace EAC QuoteKeyStatusCode`, `trace EAC service attestation` and `trace EAC classic
  registry` are new, and `trace Windows Caches` and `trace Memory dump` cover the new files.
- **GUI.** The demo log shows the EAC registry and launcher cache lines.
- **Research.** `docs/TRACE-RESEARCH.md` has the round 15 sources and what is left out.
- **Tests.** 2979 checks, 0 failures. Renders at docs/renders/spectre-1.85-*.png.

## What 1.84 changes

- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - boot and servicing logs: `C:\Windows\Logs\MeasuredBoot` (WBCL boot measurements),
    `WindowsUpdate`, `waasmedic`, `SIH`, `NetSetup`, `WinREAgent`, `DISM`, `MoSetup`,
    `C:\Windows\Panther`, `C:\Windows\System32\LogFiles` and
    `C:\ProgramData\Microsoft\Diagnosis\Temp`;
  - NVIDIA telemetry folders (`NvTelemetry`, `DisplayDriverRAS`, `GameSessionTelemetry`,
    `FrameViewSDK`, `GfnRuntimeSdk`) and service profile traces (`CrashDumps`, `Notifications`,
    `History`, `D3DSCache` under `systemprofile`, plus the LocalService and NetworkService temp
    folders);
  - the Recycle Bin (no prompt, no sound);
  - registry traces: Taskband pins, FileExts `OpenWithList` (last apps per file type), Search
    history (`JumplistData`), GameDVR last game and debug log, AppCompatFlags `Layers` (user
    and machine), DiagTrack event log state, `Map Network Drive MRU`, `ComDlg32` `FirstFolder`
    / `LastVisitedPidlMRULegacy` / `OpenSaveMRU` and `StartPage2`.
- **Audit.** `--audit` now lists the new trace sources: `trace MeasuredBoot`, `trace
  WindowsUpdate logs`, `trace waasmedic logs`, `trace SIH logs`, `trace NetSetup logs`,
  `trace WinREAgent logs`, `trace DISM logs`, `trace MoSetup logs`, `trace Panther logs`,
  `trace System32 logs`, `trace Diagnosis temp`, `trace NVIDIA telemetry`, `trace service
  profile`, `trace Recycle Bin`, `trace Taskband`, `trace FileExts OpenWithList`, `trace Search
  history`, `trace GameDVR`, `trace AppCompatFlags Layers` and `trace DiagTrack event log
  state`.
- **Dry run.** `--clean --dry-run` now also shows the network notes (`DNS cache: would flush`,
  `ARP cache: would clear`), and `--spoof --dry-run` names the new trace sources.
- **GUI.** The demo log in the dialog shows the new trace cleanup lines.
- **Research.** New `docs/TRACE-RESEARCH.md` lists the sources and what is left out.
- **Tests.** 2921 checks, 0 failures. Renders at docs/renders/spectre-1.84-*.png.

## What 1.83 changes

- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - Jump Lists (`%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations` and `CustomDestinations`);
  - MuiCache (`HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`, one
    value per program the user ran);
  - ShellBags (`HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` and
    `Bags`, plus the legacy `Shell\BagMRU` / `Shell\Bags` and `ShellNoRoam` keys);
  - AppCompatFlags (`Compatibility Assistant\Persisted`, `AppCompatFlags\Custom` and
    `AppCompatFlags\InstalledSDB`) and the `BitBucket` `LastEnum` value;
  - WER temp files (`C:\ProgramData\Microsoft\Windows\WER\Temp`), kernel crash dumps
    (`C:\Windows\LiveKernelReports`, `C:\Windows\Minidump`), telemetry logs
    (`C:\ProgramData\Microsoft\Diagnosis\ETLLogs` and `EventTranscript`), CBS logs
    (`C:\Windows\Logs\CBS`), activity history (`%LOCALAPPDATA%\ConnectedDevicesPlatform`),
    old IE history (`%LOCALAPPDATA%\Microsoft\Windows\History`), notifications
    (`%LOCALAPPDATA%\Microsoft\Windows\Notifications`), the old icon cache
    (`%LOCALAPPDATA%\IconCache.db`) and `RecentFileCache.bcf`.
- **`--clean --only <list>`.** Pick what to clear: `files`, `registry`, `network`, `logs` (or
  `all`). For example `spectre --clean --only registry` clears only registry traces, and
  `spectre --clean --only files --dry-run` previews the file cleanup.
- **Audit.** `--audit` now lists the new trace sources: `trace MuiCache`, `trace ShellBags`,
  `trace Jump Lists`, `trace AppCompatFlags`, `trace WER temp`, `trace LiveKernelReports`,
  `trace ETLLogs`, `trace RecentFileCache`, `trace ActivityHistory`, `trace IconCache`,
  `trace CBS logs`, `trace Notifications` and `trace History`.
- **Realism score fix.** The realism score no longer counts `trace ...` entries. A clean PC has
  no EAC logs or crash dumps, so a missing trace no longer lowers the score.
- **GUI.** The demo log in the dialog shows the new trace cleanup line.
- **Tests.** 2833 checks, 0 failures. Renders at docs/renders/spectre-1.83-*.png.

## What 1.82 changes

- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - PowerShell command history (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`);
  - SetupAPI device install logs (`C:\Windows\INF\setupapi.dev.log`, `setupapi.setup.log`,
    `setupapi.app.log`);
  - machine-wide WER reports (`C:\ProgramData\Microsoft\Windows\WER\ReportArchive` and
    `ReportQueue`);
  - Explorer usage history: `FeatureUsage` (`AppSwitched`, `AppLaunch`, `AppBadgeUpdated`,
    `ShowJumpView`), `ComDlg32` (`CIDSizeMRU`, `LastVisitedPidlMRU`, `OpenSavePidlMRU`),
    `TypedPaths` and `WordWheelQuery`.
- **Audit.** `--audit` now lists the trace sources that `--clean` removes: `trace PowerShell
  history`, `trace setupapi log`, `trace WER machine reports`, `trace Compatibility Assistant`,
  `trace ShimCache` and `trace USN journal`.
- **Dry run and help.** `--spoof --dry-run` names the new trace sources, and `--help` lists
  them under `--clean`.
- **GUI.** The demo log in the dialog shows the new trace cleanup line.
- **Tests.** 2764 checks, 0 failures. Renders at docs/renders/spectre-1.82-*.png.

## What 1.81 changes

- **HardwareCache ids.** Windows Developer Tools keeps a cache under
  `HKCU\SOFTWARE\Microsoft\DeveloperTools\HardwareCache` with the disk serial
  (`HardDriveSerialNumber`), a `MachineGuid` and a `Uuid`. `--spoof` now changes all three
  when they exist: the serial keeps its groups and case, the GUIDs keep their shape (the
  `Uuid` keeps its version and variant nibble). Backed up and restored like the other values.
- **MachineGuid.txt.** `C:\Windows\System32\restore\MachineGuid.txt` keeps a copy of the
  MachineGuid from setup (UTF-16LE `{GUID}`). `--spoof` writes the same new MachineGuid there
  (braced uppercase) so the file matches the registry. The backup file has a new `files` list
  with the original bytes, and `--restore` writes them back.
- **WAT MachineId.** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation
  Technologies\AdminObject\Store\MachineId` (EAC reads it) gets new text with the same length
  and character classes. Only when the value exists (Windows 10 and older builds).
- **Trace cleanup.** `--clean` and `--traces` now also clear:
  - the Compatibility Assistant store (`AppCompatFlags\Compatibility Assistant\Store`, one
    value per program the user ran);
  - ShimCache (`Session Manager\AppCompatCache\AppCompatCache`, Windows rebuilds it at boot);
  - the NTFS USN change journal on the system volume (Windows recreates it).
- **Audit, list and consistency.** `--audit` shows `registry HardwareCache disk serial`,
  `registry HardwareCache MachineGuid`, `registry HardwareCache Uuid`, `registry WAT MachineId`
  and `file MachineGuid.txt`. `--list` shows `HWCache disk serial`, `HWCache MachineGuid`,
  `HWCache Uuid`, `WAT MachineId` and `MachineGuid.txt`. `--consistency` has new checks
  `hwcache-disk-serial-shape`, `hwcache-guid-shape`, `wat-machine-id-shape`,
  `machine-guid-file-shape` and `machine-guid-file-mismatch`.
- **Tests.** 2740 checks, 0 failures. Renders at docs/renders/spectre-1.81-*.png.

## What 1.80 changes

- **Disk serial cache.** `--spoof` now also changes the cached disk serial under
  `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port <n>\Scsi Bus <n>\Target Id <n>\Logical Unit Id <n>`:
  - `SerialNumber` (shape `0025_3856_3190_CA9F.`): new hex digits, same groups, separators
    and letter case;
  - `DeviceIdentifierPage` (the SCSI VPD page 0x80, `eui.` + the same hex digits): the digits
    change with the serial, the 8-byte header stays.
  EAC's driver reads this key (`SerialNumber`), so the cache now matches the spoofed disk.
  This is a volatile cache (Windows rebuilds it at boot), so it is best effort. Backed up and
  restored like the other values.
- **BIOS date caches.** The new BIOS date is now also written into the two caches EAC reads:
  `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSReleaseDate` and
  `HKLM\SYSTEM\HardwareConfig\Current\BIOSReleaseDate`. Before, only the registry mirror and
  the SMBIOS type 0 string changed, so EAC still saw the real date in these caches.
- **HardwareConfig GUID.** Windows keeps the hardware profile under
  `HKLM\SYSTEM\HardwareConfig\{GUID}` and points `LastConfig` at it. `--spoof` copies the
  profile to a new GUID, removes the old key and moves `LastConfig` to the new name.
  `--restore` moves the key back to the first name. The backup file now has a `renamed_keys`
  list for this.
- **Audit, list and consistency.** `--audit` shows `registry disk serial <n>`,
  `registry BIOS cache date`, `registry HardwareConfig BIOS date` and
  `registry HardwareConfig GUID`. `--list` shows `disk serial <n>`, `BIOS cache date`,
  `HWConfig BIOS date` and `HWConfig GUID`. `--consistency` has new checks
  `disk-serial-shape`, `bios-cache-date-mismatch`, `hwconfig-bios-date-mismatch` and
  `hwconfig-guid-shape`.
- **Tests.** 2661 checks, 0 failures. Renders at docs/renders/spectre-1.80-*.png.

## What 1.79 changes

- **Disk peripheral id.** `--spoof` now also changes the cached disk id under
  `HKLM\HARDWARE\DESCRIPTION\System\MultifunctionAdapter\0\DiskController\0\DiskPeripheral\<n>\Identifier`
  (shape `e80b8b8f-00000000-A`): the 8 hex digits change, the suffix and letter case stay. This is
  a volatile cache (Windows rebuilds it at boot), so it is best effort. Backed up and restored
  like the other values.
- **More trace cleanup.** `--clean` and `--traces` now also clear:
  - registry: `DiagTrack\SettingsRequests`, `Dfrg\Statistics`, `BitBucket\Volume`,
    `MountPoints2\CPC\Volume`;
  - caches: `NVIDIA Corporation\GfeSDK`, `Microsoft\Feeds`, `Microsoft\Feeds Cache`,
    `Microsoft\Windows\INetCache`, `Microsoft\Windows\INetCookies`, `Microsoft\Windows\WebCache`
    and `Microsoft\XboxLive\AuthStateCache.dat`.
- **`--clean --dry-run`.** Shows what would be removed (files and registry entries) and deletes
  nothing. The summary line says `+ would remove N files` instead of `+ removed N files`.
- **Audit, list and consistency.** `--audit` shows `registry DiskPeripheral id`, `--list` shows
  `DiskPeripheral id`, `--consistency` has a new `disk-peripheral-shape` check.
- **Tests.** 2571 checks, 0 failures. Renders at docs/renders/spectre-1.79-*.png.

## What 1.78 changes

- **More OS identity values.** `--spoof` now also changes:
  - `BuildGUID` (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`): new random GUID with the
    same shape (braces and letter case stay).
  - `NVIDIA ChipsetMatchID` (`HKLM\SOFTWARE\NVIDIA Corporation\Global\CoProcManager`): new decimal
    id with the same length.
  - `UserModeDriverGUID` in each GPU class key (`Control\Class\{4d36e968-...}\<nnnn>`): new random
    GUID with the same shape.
  - `ComputerHardwareProductId` (`Control\SystemInformation`): new CHID-shaped GUID.
  - `AccountDomainSid` and `PingID` (`WindowsUpdate`): new value with the same type and length. A
    binary SID keeps its 8-byte header; a SID string keeps its prefix and part count. Only on
    domain / WSUS machines.
  - `WindowsAIKHash` (`Services\TPM\WMI`) and `RandomSeed` (`Services\TPM\ODUID`): same length
    random bytes.
  All of them are only written when the value exists, and are backed up and restored like the
  other values.
- **New `--skip` option.** `--spoof --skip mac,edid` turns parts off after the profile, `--only` or
  default switches. Tokens: `registry`, `smbios`, `edid`, `mac`, `volume`, `hostname`, `traces`,
  `caches`. It also rides into the auto-rotate task.
- **Audit, list and consistency.** `--audit` shows `registry BuildGUID`,
  `registry NVIDIA ChipsetMatchID`, `registry GPU UserModeDriverGUID`,
  `registry WU AccountDomainSid`, `registry WU PingID`, `registry ComputerHardwareProductId`,
  `registry TPM AIK hash` and `registry TPM ODUID seed`. `--list` shows `BuildGUID`,
  `NVIDIA ChipsetId`, `GPU DriverGUID` and `TPM AIK hash`. `--consistency` has new checks
  `build-guid-shape`, `nvidia-chipset-shape`, `gpu-driver-guid-shape` and `tpm-aik-hash-shape`.
- **Tests.** 2538 checks, 0 failures. Renders at docs/renders/spectre-1.78-*.png.

## What 1.77 changes

- **Monitor EDID serial spoof.** `--spoof` now changes the serial fields in the cached monitor
  EDID (`HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<monitor>\<instance>\Device Parameters\EDID`):
  the numeric serial at `0x0C..0x0F` and the `0xFF` serial text descriptor (same shape: letters
  and digits change, spaces and the newline stay). The base block checksum at `0x7F` is fixed, so
  the table stays valid. Timings, model name and extension blocks are left alone. The same monitor
  under two instance keys gets the same new serial. Backed up and restored like the other values.
- **NVIDIA ids.** `ClientUUID` and `PersistenceIdentifier` under
  `HKLM\SOFTWARE\NVIDIA Corporation\Global` get a new numeric id shaped like the real ones
  (`2564-19497-7326-359023337`), only when the values exist.
- **New `edid` option.** `--only edid` spoofs only the monitor serial. The full, stealth, security
  and guard profiles keep it on; quick turns it off. The GUI **THIS RUN** row has a new **EDID**
  chip.
- **Audit, list and consistency.** `--audit` shows `monitor EDID <id>` (numeric serial and text)
  and `registry NVIDIA ClientUUID` / `registry NVIDIA PersistenceId`. `--list` shows them too.
  `--consistency` has a new `edid-checksum` check.
- **Tests.** 2417 checks, 0 failures. Renders at docs/renders/spectre-1.77-*.png.

## What 1.76 changes

- **InstallTime follows InstallDate.** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallTime`
  (REG_QWORD FILETIME) gets the same new date as `InstallDate`, with the same second and the
  original sub-second part. Before, only `InstallDate` changed and `InstallTime` still pointed at
  the real install moment. Backed up and restored like the other values.
- **Other install-time stamps move with it.** `WinSqmFirstSessionStartTime` (SQMClient),
  `NetworkInterfaceInstallTimestamp` (each NIC class key) and `IE Installed Date` (Internet
  Explorer Migration) are shifted by the same time delta, so they stay at the same distance from
  the install time.
- **Audit, list and consistency.** `--audit` shows `registry InstallTime` and
  `registry SQM FirstSession` (`YYYY-MM-DD HH:MM:SS`). `--list` shows `InstallTime`.
  `--consistency` has new checks `install-time-mismatch` and `sqm-first-session-mismatch`.
- **Tests.** 2321 checks, 0 failures. Renders at docs/renders/spectre-1.76-*.png.

## What 1.75 changes

- **BIOS release date in SMBIOS.** `--spoof` now also writes the new date into the SMBIOS
  type 0 BIOS release date string (same length, `MM/DD/YYYY` or `MM/DD/YY`). Before, only the
  registry `BIOSReleaseDate` changed and WMI `Win32_BIOS.ReleaseDate` still showed the real
  firmware date. Both now match, and `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSReleaseDate`
  follows after a reboot.
- **Audit and consistency.** `--audit` shows `smbios BIOS release date` (cache) and
  `hw firmware BIOS date` (real firmware). `--consistency` has a new `bios-date-mismatch` check
  when the SMBIOS date and the registry date do not agree.
- **`--list` shows `BIOSReleaseDate`.** `--doctor` now shows the real Windows name
  (`Windows 11 Pro 25H2`) instead of `Windows 10 Pro` from the registry `ProductName`.
- **Tests.** 2297 checks, 0 failures. Renders at docs/renders/spectre-1.75-*.png.

## What 1.74 changes

- **InstallDate spoof.** `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate` gets a new
  random date in the past (after the original install when possible; `--tune-bounds` keeps it
  within +-180 days). It is backed up and restored like the other registry values. `--audit`
  shows it as `registry InstallDate` (`YYYY-MM-DD`) and `--consistency` checks the shape, that it
  is not in the future, and that it is not before the BIOS release date.
- **Temporary spoof.** `spectre --spoof --temporary` installs a one-shot hidden Windows task
  (`SpectreTempRestore`) that runs `spectre --restore --silent` at the next logon. `--restore`
  removes the task when it runs. `--status` shows `temporary restore: installed/not installed`.
  The GUI Advanced Actions card has a **Restore on next logon (temporary)** checkbox.
- **Audit fixes.** `--audit` now reads the real Windows build from the registry
  (`10.0.26200.9711`) instead of `6.2` from `GetVersionExW`, shows `Windows 11 Pro 25H2` on
  Windows 11 (the registry still says "Windows 10"), and pads every label to the longest one so
  long NIC names are not cut off.
- **Consistency.** New checks: `install-date-shape`, `install-date-future`,
  `install-date-before-bios`, and a `hostname-active-pending` note when `ActiveComputerName`
  differs from the live hostname (reboot pending).
- **Tests.** 2256 checks, 0 failures. Renders at docs/renders/spectre-1.74-*.png.

## What 1.73 changes

- **Simple / Advanced switch in the header.** A two-part pill with a sliding thumb sits next to the
  logo. The choice is saved in `ui.txt` and restored on the next start.
- **Simple view** keeps the basic flow: profile, Spoof now, Preview, Restore backup, Clean traces,
  Output, Recent runs and the Display card.
- **Advanced view** shows the full set: dry run, allow system volume write, maintenance buttons,
  Auto-rotate, Drift check, Backup slots and the Output tools.
- **Display card:** the old Mode button is gone. The header switch replaces it.
- **Tests.** 2209 checks, 0 failures. Renders at docs/renders/spectre-1.73-*.png.

## What 1.72 changes

- **New card look.** Cards have a soft shadow, a top-to-bottom gradient, a top highlight line and a
  small accent bar next to the title. The header has a gradient logo mark with a soft glow, a mono
  version chip and a hairline rule under the header.
- **Buttons.** Soft gradients, a top highlight, a hover fade (140 ms) and a small line icon on each
  button (spoof, preview, restore, clean, refresh, update, rotate, verify, doctor, consistency,
  copy, save, slot restore, slot delete, accent, theme, mode). The Update button shows a spinner
  while a download runs.
- **Chips and lists.** Chips are 26 px tall with a colored dot and a soft halo. Recent runs rows
  highlight on hover, timestamps use a mono font, and the empty state has a clock icon.
- **Output and backdrop.** The empty output box shows a keycap, the status line uses a mono font,
  and the activity dot has an expanding ring. The backdrop has a faint dot grid and a soft vignette.
  The footer note now says "Some changes take effect after a reboot.  ·  user-mode, no driver".
- **No logic changes.** Same buttons, same ids, same actions.
- **Tests.** New pure tests cover the color blend helper and the button icon map. 2205 checks,
  0 failures. Renders at docs/renders/spectre-1.72-*.png.

## What 1.71 changes

- **Consistency check.** `spectre --consistency` checks that the IDs look real and agree with each
  other. It checks the shape of each ID (plain vs braced GUID, v4 vs v5, ProductId, BIOS date,
  hostname) and the pairs Windows keeps in sync (hostname mirrors, SMBIOS cache vs firmware, MAC
  override vs the adapter OUI). `--json` prints one line for scripts. Exit code 3 means issues were
  found. The GUI Drift check card has a **Check consistency** button.
- **Better MAC spoofing.** When a NIC has no `PermanentAddress` value, spectre now asks Windows for
  the live adapter MAC by `NetCfgInstanceId` and keeps the real vendor OUI. Before, it fell back to
  a `02:` locally administered address, which is a spoof marker.
- **Cleaner GUI status lines.** The Auto-rotate, Drift check and Backup slots status lines now paint
  their own card background, so `--render-gui` captures no longer show dark boxes behind the text.
- **Tests.** New pure tests cover the shape helpers, the adapter MAC match, the consistency check
  and the GUI button. 2149 checks, 0 failures. Renders at docs/renders/spectre-1.71-*.png.

## What 1.70 changes

- **System volume is opt-in.** `--spoof` skips the running Windows volume by default and prints
  `volume C:: system volume skipped (use --allow-system-volume to write it)`. Pass
  `--allow-system-volume` (or tick **Allow system volume write** in the GUI Advanced view) to
  write the boot sector of the system disk. Other fixed volumes still get a new serial.
- **CHID list keeps its size.** `ComputerHardwareIds` now keeps the number of entries Windows
  already had (usually 10, clamped to 1..32) instead of writing 2-4. Every CHID is UUID v5 shaped.
- **Hostname sets DNS and NetBIOS together.** `--hostname` and `--restore` call
  `SetComputerNameExW` for both names, so they never disagree after a reboot.
- **Tests.** New pure tests cover the volume guard, the CHID count parser, the hostname shape and
  the GUI checkbox. 2096 checks, 0 failures.

## What 1.69 changes

- **Auto-rotate now runs by itself.** `spectre --rotate-run` checks the schedule and spoofs with a
  new identity only when it is due. `spectre --rotate-task-install` adds a hidden Windows task
  (`SpectreAutoRotate`) that runs it at logon and every hour. `--rotate-task-remove` deletes the
  task and `--rotate-task-status` shows if it is installed. `--silent` keeps the scheduled run
  quiet (no console window). The task keeps the `--profile` / `--only` switches you pass at install
  time. The GUI Auto-rotate card has an **Install task** / **Remove task** button.
- **Restore preview.** `spectre --restore --dry-run` compares the backup with the current values
  and prints what restore would change (`would restore ...`, `would delete ...`,
  `already original ...`) without writing anything.
- **HTML audit report.** `spectre --audit-html report.html` writes one standalone page with the
  realism score, the counts and both ID tables. Values are masked (first and last characters only),
  the page has no scripts and loads nothing from the internet.
- **Tests.** New pure tests cover the task XML and command line, the HTML report (escaping and
  masking), the restore preview and the GUI task button. 2075 checks, 0 failures. Renders at
  docs/renders/spectre-1.69-*.png.

## What 1.68 changes

- **Auto-update works with real releases again.** Every release now ships `spectre.exe`,
  `SHA256SUMS.txt` and `SHA256SUMS.txt.sig`. The old releases only had the exe, so the updater
  stopped at the missing checksum file.
- **Signed checksums.** The updater checks an ECDSA P-256 signature over `SHA256SUMS.txt` with a
  public key built into the exe. A missing or bad signature stops the update (fail closed).
- **Three checks on the new exe.** The download must match the signed SHA-256, the GitHub asset
  digest and the asset size. The staged `.new` file is hashed again from disk right before the swap.
- **Safe network path.** Only GitHub hosts over https are allowed. Redirects are followed by hand
  and each hop is checked, so a bad `Location` cannot send the updater to another host or to http.
- **No manual update clicks.** The GUI checks at launch and installs a newer release by itself on a
  worker thread. When the swap is done the button becomes **Restart to use X.Y** and relaunches the
  app. The manual check button still works.
- **Rollback and crash recovery.** `spectre --rollback-update` puts `spectre.exe.old` back. A crash
  between the two renames is healed at startup for the CLI and the GUI; a stale `.new` file is
  removed.
- **Release workflow.** `.github/workflows/release.yml` runs on a `v*` tag push: tests, build,
  version check against the tag, signed checksums, then a GitHub release with all three assets.
- **Offline tests.** A fake HTTP getter runs the whole update path with no network: good and bad
  signatures, checksum, digest and size mismatches, bad MZ header, rollback and recovery.
  2018 checks, 0 failures. Renders at docs/renders/spectre-1.68-*.png.

## What 1.67 changes

- **New GUI layout.** Wide windows (1000 px and up) use two columns: profile, actions, recent runs and
  display on the left, the output log on the right. Medium and narrow windows stack in one column and
  scroll with the mouse wheel or a slim scrollbar. The default window is 1120x760.
- **Cards instead of a flat form.** Profile, Actions, Recent runs, Auto-rotate, Drift check, Backup
  slots, Display and Output each sit in a rounded card with a title and a short meta line. The
  profile card shows the selected profile description, a segmented preset control with a sliding
  active segment, a "This run" summary with one toggle chip per switch (Registry, SMBIOS, Volume,
  MAC, Hostname, Traces, Caches), a dry-run badge and the backup path.
- **Recent runs card** in Simple mode: the last 4 runs from `history.log` with a tone dot, action,
  profile and time (`2026-12-22 14:05`). The empty state says where runs show up.
- **Output card.** Monospace log (Cascadia Mono, Consolas fallback), tone colors in the live window
  and in `--render-gui` captures, rounded frame, line count and auto-scroll strip, an empty state
  before the first run, and a short activity dot next to the title after each action. In Advanced
  the log tools (Copy log, Save log, Copy report, Save report, Masked IDs) live in the Output
  card header instead of the action grid.
- **Clearer states.** Destructive buttons relabel while armed (`Click again to restore` / `Click
  again to clean`) and drop back after 4 s. The hint under the actions follows the current state
  (no profile, dry run, not elevated, no backup, ready). Close moved to a footer bar with a reboot
  note. Run elevated is hidden when already elevated.
- **Look.** Deeper ink palette with raised surfaces, Segoe UI Variable (Segoe UI fallback), a
  tracked SPECTRE wordmark with an S monogram, a smoother cached-DIB backdrop, a dark caption bar
  with rounded corners on Windows 11, custom combo borders and a hand-drawn chevron. Reduce-motion
  keeps the accent still.
- **Pure helpers (tested):** `guiSummaryToggles`, `guiHintText`, `guiRunTimeLabel`, `guiRunTone`,
  `guiConfirmLabel`, `guiLayoutMode`. 1913 checks, 0 failures. Renders at
  docs/renders/spectre-1.67-*.png.

## What 1.63 changes

- **`spectre --audit-trend`** prints the realism score drift over the last 10 recorded runs as a signed delta
  (`[audit-trend] +12 over the last 10 (improving)` / `declining` / `flat`), newest score minus oldest in the window.
  Fewer than two recorded scores prints `[audit-trend] need at least two recorded scores`. Pure helper
  `auditHistoryTrend(history, n)` returns 0 for empty or single-entry history and otherwise subtracts the oldest from
  the newest score in the last `n` entries. 1853 checks, 0 failures. Renders at docs/renders/spectre-1.63-*.png.

## What 1.62 changes

- **`spectre --audit-last [N]`** prints the last N recorded runs, newest first (default 10; `N` is the number that
  follows the flag, anything else keeps 10). Each line is `<epoch>  <score>  <verdict>`; an empty history prints
  `[audit-last] no scores recorded yet`. Pure helper `auditHistoryTailLines(history, n)` returns those lines in
  reverse chronological order. 1849 checks, 0 failures. Renders at docs/renders/spectre-1.62-*.png.

## What 1.61 changes

- **`spectre --audit-stats`** prints count, best, average and last score from the history without opening the CSV
  (`[audit-stats] 12 scores | best 95 | avg 78 | last 88`), or `[audit-stats] no scores recorded yet` when empty.
  Pure helper `auditHistoryStats(history)` returns `count`, `best`, `avg` (half-up rounded) and `last`; empty history
  reports zeros. 1845 checks, 0 failures. Renders at docs/renders/spectre-1.61-*.png.

## What 1.60 changes

- **Two-click confirm on destructive buttons** in the GUI: **Restore backup** and **Clean traces** arm on the first
  click (log line `[i] restore armed - click again within 4s to run it` / `clean traces armed ...`) and run on a
  second click within 4 seconds; the armed button paints filled danger until it fires or the window closes.
  Pure helpers `confirmWindowOpen(armTick, nowTick, windowMs)` (a backwards clock or a zero window fails closed) and
  `confirmArmLine(name, windowMs)`. 1842 checks, 0 failures. Renders at docs/renders/spectre-1.60-*.png.

## What 1.59 changes

- **`spectre --audit-export FILE`** writes the realism score history as CSV: header `epoch,score,verdict`, entries in
  stored order (oldest first), the verdict column quoted and inner quotes doubled so a future comma can never poison
  columns. Empty history still writes the header. Prints `[audit-export] N scores -> FILE`, or
  `[!] cannot write FILE` and exit 1 when the file cannot be opened. Pure helper `auditHistoryCsv(history)`.
  1836 checks, 0 failures. Renders at docs/renders/spectre-1.59-*.png.

## What 1.58 changes

- **Score chip sparkline tooltip** in the GUI: hovering the realism score chip shows the last 8 recorded scores from
  `audit-history.txt` as accent bars plus a `min N - avg N - max N` line. The history is loaded once on first hover
  and kept until the app restarts. Pure helpers `scoreSparkBars(history, cap)` (last `cap` scores, chronological) and
  `scoreSparkStats(bars)` (half-up rounded average, empty string when no bars). 1833 checks, 0 failures. Renders at
  docs/renders/spectre-1.58-*.png.

## What 1.57 changes

- **Save report** in the Advanced view: a new button next to Copy report and Save log writes the same plain-text bug report
  (version, mode, display flags, chips state, last 8 log lines; no serials) to `spectre-report-<YYYYMMDD-HHMMSS>.txt` in the
  data folder (`%ProgramData%\Spectre`). The log line `[i] report saved to <path>` confirms it, or
  `[!] could not save the report to <path>` when the file cannot be written. Pure helpers `guiReportFileName` and
  `guiReportSavePath` build the name from a timestamp: only letters, digits, dash and underscore survive, spaces, colons and
  dots fold to a dash, path separators are dropped and an empty stamp falls back to `spectre-report.txt`, so a stamp can never
  escape the folder. Hidden in Simple mode; at 390 px the buttons sit in rows of two with Close next to Save report.
- 1824 checks, 0 failures. Renders at docs/renders/spectre-1.57-*.png.

## What 1.56 changes

- **Masked IDs** in the Advanced view: a new button next to Copy report puts the machine ids that a bug report or
  screenshot would otherwise leak on the clipboard in masked form. Each id keeps only its first and last 4
  alphanumeric characters (2 for short values, 1 for tiny ones); the rest becomes a bullet (`•`) and separators stay,
  e.g. `registry MachineGuid: a1b2••••-••••-••••-••••-••••••••7890`. It reads the live audit (`collectAudit`) and keeps
  only identity values: registry MachineGuid / HwProfileGuid / ProductId / Setup Pid / SQM MachineId / SusClientId /
  ComputerHardwareId, SMBIOS System UUID and System / Baseboard / Chassis / Memory serials, fixed-volume serials and
  the hostname. Blobs (DigitalProductId, Dhcpv6DUID) and OEM strings are excluded. The log line `[i] masked ids copied to
  the clipboard` confirms it. Pure helpers `guiMaskId` and `guiMaskedIdsText` (tested); hidden in Simple mode, and at
  390 px the four log/copy buttons wrap into two rows of two with Close under them.
- 1806 checks, 0 failures. Renders at docs/renders/spectre-1.56-*.png.

## What 1.55 changes

- **Accent presets** next to RGB in both views: the `Accent: mint` pill cycles through **mint, cyan, amber and violet**.
  A fixed preset keeps the accent color steady on the Spoof button, pills, chips, log tones and focus ring (low CPU, no
  per-tick repaint). Picking a preset turns RGB cycling off so the chosen color shows; `RGB: on` goes back to the
  animated hue wheel. The choice is saved as the fifth token of `%ProgramData%\Spectre\ui.txt` (`mint` default, old
  files keep mint). Pure helpers `guiAccentCount`, `guiAccentName`, `guiAccentLabel`, `guiNextAccent`,
  `guiParseAccent`, `guiAccentColor` (tested). At 390 px the four display pills sit in two rows of two, so nothing is
  squeezed; the accent works in Simple and Advanced.
- `--render-gui` waits a few more frames after a resize, so the owner-draw pills finish painting at 390 px, and adds one
  capture with RGB off and the cyan preset (`spectre-1.55-1440x900-simple-accent.png`).
- 1774 checks, 0 failures. Renders at docs/renders/spectre-1.55-*.png.

## What 1.54 changes

- **Copy report** in the Advanced view: a new button next to Copy log puts a plain-text bug report on the clipboard —
  version and mode, theme / RGB / stream flags, elevated and backup state, then the last 8 non-empty log lines
  (`last log (8 of 10):`). The log line `[i] report copied to the clipboard` confirms it. No hardware serial is ever
  included. Pure helper `guiReportText` (tested); the button stays hidden in Simple mode, and at 390 px Close moves to
  its own full-width row under Copy log / Copy report / Save log.
- 1749 checks, 0 failures. Renders at docs/renders/spectre-1.54-*.png.

## What 1.53 changes

- **Stream-proof window hiding** in the Advanced view (Drift check row, next to Run doctor): the `Stream: visible` /
  `Stream: hidden` toggle calls `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` so the window is left out of
  screen captures and streams while spoofing. Off by default; the choice is saved as the fourth token of `ui.txt`
  (`stream` / `nostream`, old three-token files keep the window visible) and each toggle writes a line to the Output log.
  Pure helpers `guiStreamLabel` / `guiParseStream`; `--render-gui` always captures with the window visible.
- `Stream: visible` sits beside `Run doctor` at 1920 and full width under it at 390; Simple mode is unchanged.
- 1733 checks, 0 failures. Renders at docs/renders/spectre-1.53-*.png.

## What 1.52 changes

- Status chips wrap into rows under the wordmark whenever they do not fit beside it (390 px and 1440 px alike):
  the row no longer runs off the left edge, the title is never covered, and the version chip (`v1.52`) stays
  visible as the first chip of the wrapped row.
- Captures no longer paint the log text over the form: `--render-gui` hides the RichEdit control for the window
  capture and paints the visible log tail clipped inside the log box, so nothing bleeds over the auto-rotate
  status line or the Drift check row.
- The `Profile` caption is painted in `WM_PAINT` instead of a child static control, removing the white box
  behind it in 1440 px captures.
- `--render-gui` writes `spectre-1.52-*.bmp` (names come from the real version, `guiRenderNames`), and captures
  a true 390 px wide window instead of clamping to the 560 px interactive minimum.
- 1724 checks, 0 failures. Renders at docs/renders/spectre-1.52-*.png.

## What 1.33 changes

- Fixed the crash when the window closes (`0xC00000FD` / `0xC000041D`): the scrollbar subclass no longer calls
  `SetWindowTheme` on `WM_NCDESTROY`, which re-entered itself with `WM_THEMECHANGED` and overflowed the stack.
  The combo boxes also drop their arrow subclass before `DestroyWindow`.
- Real GUI redesign: one wordmark painted directly (no child static, no doubled title, no white box), a single
  accent bar, status chips for elevated / backup / last verify plus the version chip, section captions
  (Actions, Auto-rotate identity, Drift check, Backup slots, Output) and a muted helper line in Simple.
- Responsive layout: below 600 px the display pills and action rows wrap; combos use the closed 26 px height so
  status lines never collide; the Advanced view stacks cleanly at 390 px.
- Real RGB accent cycling on by default (two captures 6 s apart show different hues) and a 160 ms ease-out
  sliding accent bar under the active preset pill (instant under Windows reduce-motion). Combo arrows are drawn
  by hand in the theme colors instead of the white native arrow box.
- Export history CSV (1.29) and the verify chip (1.30) stay in the new layout.
- 1648 checks, 0 failures. Renders at docs/renders/spectre-133-*.png.

## What 1.27 changes

- GUI auto-rotate panel (Advanced view): an enable toggle, an hours selector (6/12/24/48/72), a
  live status line and a "Rotate now" button that runs the selected profile with a fresh identity
  seed and records the epoch, same as `--spoof --new-identity` on the CLI. The panel reads and
  writes the same `rotate.txt` the CLI uses.
- GUI backup slots panel (Advanced view): a slot list with Save / Restore / Delete per slot and an
  integrity marker under the list, computed from the slot's sha256 sidecar with the same rules
  `--restore` applies to the live backup.
- New `spectre --audit-save`: writes the current audit to `%ProgramData%\Spectre\audit-last.json`
  (the file `--verify` reads), so a baseline can be saved without spoofing. `--verify` is unchanged.
- New `spectre --history --json`: one object per run with stable fields (timestamp, action,
  profile) over the same JSON helpers as 1.26.
- `--json` now also works on `--doctor` and `--backup-status`; without the flag the human output is
  byte-identical to 1.26. The shared JSON helper no longer prints timestamp-like values
  (`20261220-023159`) as bare numbers, which strict parsers would reject.
- 1611 checks, 0 failures.

## What 1.26 changes

- New `spectre --verify`: compares the current user-mode IDs against the snapshot taken at the last
  spoof and reports drift per device (registry, SMBIOS, volume, MAC, hostname). Exit code 0 clean,
  3 on drift. The snapshot refreshes on every spoof and verify.
- New auto-rotate schedule: `--rotate-enable --rotate-hours N` (6-72), `--rotate-disable`,
  `--rotate-status`. The last spoof epoch is recorded, so the status line shows when the next
  rotation is due. The schedule math fails closed: disabled, zero interval or a clock that moved
  back never rotates.
- Named backup slots: `--backup-save NAME` snapshots the verified backup.json under
  `%ProgramData%\Spectre\backups\`, `--backup-list` lists the slots, `--backup-restore NAME`
  copies one back and restores. Every slot carries its own sha256 sidecar; a changed or truncated
  slot is refused, never restored.
- Machine-readable output: `--json` on `--verify` and `--backup-list` (stable field names, real
  numbers unquoted, strings escaped) for scripts and dashboards.
- 1576 checks, 0 failures.

## What 1.25 changes

- New `spectre --doctor`: read-only preflight (elevation, data folder, backup integrity, SMBIOS key,
  disk free space) with `[OK]`/`[FAIL]` lines and a `ready N/N` verdict.
- New spoof history: every real spoof/restore/clean run (CLI and GUI) appends a line to
  `%ProgramData%\Spectre\history.log`; `spectre --history` shows the last 20 runs, failures included.
- 1522 checks, 0 failures.

## What 1.24 changes

- New look for the GUI: obsidian dark theme with a mint accent, drifting mint/steel backdrop (no purple), clean buttons with a top accent bar on the primary action.
- RGB accent cycle is ON by default (turn it off with the RGB button; saved as `norgb` in `ui.txt`).
- One title only: the window caption shows `spectre 1.24 - HWID spoofer`, the header shows the single SPECTRE wordmark.
- Fix: Restore backup in the GUI now checks the backup checksum first. A changed backup is refused with a clear log line, same rule as `--restore`.
- New `--render-gui DIR` headless capture of the real window (off-screen, no input) for docs and reviews. Captures: `docs/renders/spectre-124-{simple,advanced,narrow}.png`.
- 1508 checks, 0 failures.

User-mode HWID spoofer for Windows 10/11 (x64). One console exe, no driver, no service install.
Every value it changes is backed up first, and `--restore` puts the machine back exactly as it was.

```
spectre --audit                what a fingerprinter sees now: user-mode IDs vs hardware/firmware
spectre --audit-json           same audit as JSON (score, verdict, entries) for scripts
spectre --diff FILE            compare the current audit against a saved --audit-json snapshot
spectre --audit-score          record the current realism score into the score history
spectre --audit-reset          clear the stored audit score history
spectre --audit-export FILE    write the score history as CSV
spectre --audit-stats          count, best, avg and last of the score history
spectre --audit-last [N]       the last N recorded runs, newest first (default 10)
spectre --audit-trend          score drift over the last 10 runs
spectre --consistency          check that the IDs look real and agree with each other (--json supported)
spectre --audit-save           save the current audit as the baseline --verify compares against
spectre --profile-export FILE  write custom profiles (name|flags|description lines)
spectre --profile-import FILE  merge custom profiles from a --profile-export file
spectre --gui                  open the Windows dialog (profile picker, dry run, clean, restore)
spectre --version              print the version and exit
spectre --check-update         ask GitHub for the latest release and compare versions
spectre --update               download the latest spectre.exe, verify the signed SHA256, replace this exe
spectre --rollback-update      put the previous spectre.exe.old back
spectre --list                 show the identifiers a fingerprinter reads
spectre --profiles             list built-in profiles and saved custom profiles
spectre --profile-save mine --only registry,mac --traces   save a custom profile
spectre --profile-delete mine  remove a custom profile
spectre --spoof --profile mine run the saved profile (with --dry-run to preview)
spectre --spoof                randomize all supported identifiers
spectre --spoof --profile full     registry + SMBIOS + volume + MAC + hostname + traces
spectre --spoof --profile quick    registry + MAC + volume (no SMBIOS, no traces)
spectre --spoof --profile stealth  registry + SMBIOS + volume + MAC + traces, keeps hostname
spectre --spoof --profile security registry + SMBIOS + volume + MAC + caches + EFI tweak, no traces, tuned BIOS date
spectre --restore              revert everything from the backup
spectre --clean                clear local traces
spectre                        open the Windows GUI (default)
```

`--profile` sets the option set; `--only` takes precedence when both are given. `--hostname`,
`--traces`, `--dry-run` and `--new-identity` can still be added on top of a profile.

## One-click preset pills (1.22)

- The GUI now shows a row of **preset pills** under the profile combo (Full, Quick,
  Stealth, Security, Guard — built-ins only): one click selects that profile, the
  active pill is accent-filled, hovered pills highlight, and the combo/summary/buttons
  follow. Pills are painted by the main window (hit-tested on `WM_LBUTTONDOWN`) so they
  match the glass kit, and the layout moved 16 px down to make room without overlap.
- Pure helper `guiPresetPills` covered by tests (built-ins only, capitalized labels,
  active flag, empty list).
- Verified with a real GUI capture in Glass mode: pills aligned under the profile row,
  summary and action rows no longer overlap.
- Tests: 1492 checks, 0 failures.

## Glass theme with animated backdrop (1.21)

- New **Theme: Glass / Classic** button next to RGB and the mode toggle (both views,
  persisted as the third line of `%ProgramData%\Spectre\ui.txt`; old files keep the
  `glass` default). Glass is the new default: an **animated purple/blue gradient
  backdrop** (two drifting light blobs, redrawn on the 80 ms tick) plus **glossy
  owner-draw buttons** with a top highlight, glow ring and dark text on the primary
  action. Classic keeps the flat dark surface.
- Pure helpers `guiBackdropAt`, `guiThemeLabel`, `guiParseTheme` covered by tests
  (determinism, phase animation, color bounds); control id 121 added to `guiControlIds`.
- Verified with real GUI captures: glass backdrop, glossy buttons and the Theme button
  render without clipping or overlap in Simple view.
- Tests: 1477 checks, 0 failures.

## Audit score history (1.20)

- **`spectre --audit-score`**: records the current realism score into
  `%ProgramData%\Spectre\audit-history.txt` (one `<epoch> <score> <verdict>` line per run,
  keeps the last 100) and prints `realism N/100`, the run count and the trend
  (`improving` / `declining` / `stable` with the signed delta and best score).
- **`spectre --audit-reset`**: clears the stored history.
- `SPECTRE_DATA_DIR` env var overrides the state folder (`%ProgramData%\Spectre` by default),
  so scripts/CI can run `--audit-score` / `--audit-reset` against a temp folder.
- Pure helpers `auditHistoryLine`, `auditHistoryParse`, `auditTrend` covered by tests
  (parse/clamp, baseline vs improving/declining/stable, best score).
- Tests: 1477 checks, 0 failures.

## Guard profile + audit compare (1.19)

- **`guard` profile** (built-in, CLI `--profile guard` and GUI picker) and `--guard` flag:
  registry + SMBIOS + volume + MAC + traces, BIOS date tuned within +-3 years, keeps the
  hostname, and **rotates the identity seed on every spoof** (same behavior as
  `--new-identity` plus `--tune-bounds`), so repeated spoofs leave no stable anchor to
  correlate. Profile flags now carry a 10th char `g`; 6/8/9-char saved profiles still decode.
- **`--audit-compare A.json B.json`**: compares the realism score of two `--audit-json`
  snapshots and prints both scores, verdicts and `improved by N` / `regressed by N` /
  `unchanged` with the signed delta. Pure helper `auditCompareLine` covered by tests.
- Tests: 1465 checks, 0 failures.

## RGB accent cycle in the GUI (1.18)

- New **RGB: on/off** button next to the Simple/Advanced toggle (always visible,
  persisted on the second line of `%ProgramData%\Spectre\ui.txt` as `rgb`, so old
  one-word files still load). With it on, the accent hue advances through the wheel
  every 80 ms tick: border, focused/hover accents, Spoof button, chip dots, log tones
  and the warm accent text all cycle live; off keeps the fixed purple kit accent.
- Only the accent brushes are rebuilt each tick (4 brushes), and the window plus
  owner-draw children repaint only when the computed color changed.
- Pure helpers `guiHueToRgb`, `guiRgbLabel`, `guiParseRgb` covered by tests; palette
  verified in real GUI captures (Advanced + Simple) at two points of the cycle.
- Tests: 1465 checks, 0 failures.

## Silent update check + update button only when available (1.17)

- The GUI runs one background update check at launch (`checkForUpdate` on a worker
  thread, result posted back with `WM_APP + 2`), so the window never freezes.
- The **Update to X.Y** button is hidden unless a newer release actually exists; it
  appears in both Simple and Advanced views, and the log shows the short changelog
  (first line of the release notes). When no update is pending the Advanced row
  collapses to two buttons (Refresh profiles / Check for updates) instead of three.
- "Check for updates" is now non-blocking too: it disables itself, runs the same
  worker and logs the outcome (up to date / failed / available).
- Applying an update reuses the already-checked release info instead of re-querying.
- Tests: 1438 checks, 0 failures.

## Security profile, tuned BIOS date, portable profiles (1.16)

- **`security` profile** (built-in, CLI `--profile security` and GUI picker):
  registry + SMBIOS + volume + MAC + launcher caches + EFI tweak, keeps the hostname,
  skips trace cleaning, and keeps the spoofed BIOS release date within +-3 years of the
  original (`applyBoundsTune`, also available as `--tune-bounds` on any profile).
  Profile flags now carry a 9th char `b`; 6- and 8-char saved profiles still decode.
- **Profile portability**: `--profile-export FILE` writes custom profiles as
  `name|flags|description` lines (header `# spectre-profiles v1`), `--profile-import FILE`
  validates and merges them, skipping reserved built-in names and malformed lines.
  Pure helpers `profileToLine` / `profileFromLine` are covered by tests.
- Tests: 1438 checks, 0 failures.

## Update parsing fix (1.15)

- Real GitHub release JSON nests an `uploader` object inside every asset; the old
  brace scan stopped at the inner `}` and missed `spectre.exe` / `SHA256SUMS.txt`
  (`--verify-update` reported "release has no spectre.exe asset"). Asset parsing
  now reads key/value pairs and skips nested objects, with a realistic fixture test.
- `spectre --verify-update` now prints the downloaded size and SHA256 prefix.
- Tests: 1438 checks, 0 failures.

## Audit diff, identity bundles, verified updates (1.14)

- `spectre --diff FILE`: compares the live audit against a saved `--audit-json` snapshot
  and prints only the drift (`changed`, `added`, `removed`) plus a drift count. Useful to
  confirm what a spoof actually changed and to re-check after a game patch.
- `spectre --export FILE` / `spectre --import FILE`: portable identity bundle
  (`spectre-identity v1` header + `seed=<16 hex>`). Export fails when no identity profile
  exists yet; import validates the header and hex seed before writing it atomically to
  `%ProgramData%\Spectre\identity.seed`.
- `spectre --seed HEX` (1.85): set the stable identity seed directly (16 hex chars, `0x`
  prefix allowed, zero rejected). `--seed` alone sets the seed and exits; with `--spoof` it
  sets the seed first; with `--dry-run` it prints the seed and writes nothing.
- Named seeds (1.86): `--seed-save NAME`, `--seed-use NAME`, `--seed-delete NAME`,
  `--seed-list` and `--seed-show` keep one seed per identity in
  `%ProgramData%\Spectre\seeds\<name>.seed`. Names are 1-32 letters, digits, `-` or `_`.
- `spectre --verify-update`: runs the full update path (check, download, SHA256 verify)
  and writes nothing to disk, so you can confirm a release before applying it.
- Tests: 1438 checks, 0 failures.

## Audit JSON + realism score (1.13)

- `spectre --audit` now ends with a realism line: `realism 44/100  verdict factory  suspicious 3  missing 23`.
  User-mode entries that are missing or still look factory (`Default string`, all-zero UUIDs,
  blank serials) lower the score; verdict is `clean`, `mixed` or `factory`.
- `spectre --audit-json` prints the same audit as JSON (`summary`, `score`, `suspicious`,
  `verdict`, `entries[]` with `label`, `value`, `present`, `userMode`) for scripts and CI.
- Pure helpers `auditScore` / `auditScoreLine` / `auditJson` in `src/audit.cpp`, covered by tests
  (1438 checks, 0 failures).

## GUI-first release exe (1.12)

- **Double-click `spectre.exe` -> the Windows GUI opens directly, no terminal window.**
  The exe is now built as a GUI-subsystem binary (`/SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup`).
  CLI flags still work from cmd / PowerShell: redirected stdout is inherited, a terminal
  run attaches to the calling console, and an elevated CLI relaunch allocates its own
  console when needed.
- **Simple / Advanced view toggle** next to the profile picker (Simple by default,
  remembered in `%ProgramData%\Spectre\ui.txt`):
  - Simple: profile, summary, four big actions (Spoof now, Preview, Clean traces,
    Restore backup), Close, and the full colour-coded log.
  - Advanced: adds the Dry run checkbox, Refresh profiles / Check for updates /
    Download and update row, and Copy log / Save log / Run elevated row.
- `spectre --cli` keeps the classic interactive terminal menu; `spectre --gui` is an
  explicit alias for the window. `spectre --help` lists both.
- Tests: 1438 checks, 0 failures.

## Stable identity (1.11)

An EAC-class HWID composite tolerates a single drifting anchor (a swapped GPU) but
flags wholesale rotation across every anchor. Repeated spoofs used to draw fresh values
each run, which looks exactly like that rotation. 1.11 adds a persisted identity seed
(`%ProgramData%\Spectre\identity.seed`):

- `--spoof` reuses the same seed, so every derived value (GUIDs, serials, MACs, CHIDs,
  EFI ids, DUID) stays identical run after run and internally consistent with the
  patched SMBIOS serial the CHIDs are derived from.
- `--new-identity` rotates the seed on purpose (generates a fresh identity on the next
  spoof). `--dry-run` never creates or changes the seed, and `--restore` clears it.
- The seed drives a SplitMix64 + xoshiro256** deterministic stream in `util.cpp`; all
  `random*` helpers keep their exact formats and only become pure functions of the seed
  while it is active. Outside a spoof run they fall back to the OS CSPRNG.
- Tests: 1368 checks, 0 failures.

## EAC trace awareness (1.10)

From the EAC emulator / trace research in `docs/EAC-RESEARCH.md` (public EAC emulator repos on
GitHub, the Fortnite EAC/EOS signature chain, and the EAC on-disk/registry trace surface):

- **`--audit`** now lists EAC artifacts read-only (`trace ...` entries): the
  `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` values (`ErrRpt_LastInitTime`,
  `ProductsInstalled`, `Attestation\QuoteKeyStatus`), the Windows TPM quote key slot
  (`PlatformQuoteKeys\EacQuoteKey`), and Fortnite/Epic/EAC log, crash and web-cache folders
  under `%LOCALAPPDATA%` / `C:\ProgramData`.
- **`--clean`** (traces) and `cleanLauncherCaches` also cover `FortniteGame\Saved\{Logs,Crashes,WebCache}`,
  `EpicGamesLauncher\Saved\Logs`, `EasyAntiCheat_EOS\Cache`, `ProgramData\Epic\EpicGamesLauncher\Data\Logs`
  and `ProgramData\Epic\EasyAntiCheat\Logs`.
- spectre stays a reversible user-mode ID randomizer: no EAC emulator, DLL stub, driver or
  service patch (public emulators do not work on live Fortnite in late 2026 and stubbing a
  signed stack is a much stronger detection signal).
- Tests: 1360 checks, 0 failures.

## User-mode coverage parity (1.9)

Comparison against the popular open-source spoofers (EASY-HWID-SPOOFER, btbd/hwid, mutante,
wmi-static-spoofer, Monotone, negativespoofer, PloxSpoofer, Acrozi/SmbiosChanger, DMA spoofer)
in `docs/FEATURE-COMPARISON.md`. New in 1.9, all user-mode and reversible:

- **Dhcpv6DUID** (`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`): binary
  random rewrite that keeps the byte length and DUID type prefix; only when present.
- **ComputerHardwareId** (single) kept in sync with the CHID list, plus **BIOSReleaseDate**
  (random 2020-2025 date) and read-only audit of **SystemManufacturer / SystemProductName**.
- **Hostname mirrors**: `Tcpip\Parameters\Hostname` and `NV Hostname` updated with the
  hostname spoof in addition to `SetComputerNameExW`.
- **Launcher cache cleaner** (`cleanLauncherCaches`): Ubisoft, Riot Client, Epic/WebCache,
  Fortnite WebCache, Discord cache/code cache, Xbox app cache; runs on spoof, skipped by
  `--no-caches` or `--dry-run` (reported in dry run).
- **Audit** adds Dhcpv6DUID, ComputerHardwareId, BIOSReleaseDate, SystemManufacturer,
  SystemProductName (user-mode `[u]`).
- **EFI BootOrder**: firmware-backed and boot-critical, never written; reported as skipped.
- Tests: 1359 checks, 0 failures.

## Audit mode, deeper SMBIOS, safer MAC/CHID (1.8)

Built from the kernel/EFI spoofer survey in `docs/KERNEL-RESEARCH.md` (EASY-HWID-SPOOFER,
btbd/hwid, mutante, negativespoofer, wmi-static-spoofer, Monotone; source-pinned constants):

- **`spectre --audit`** (read-only, no elevation): one snapshot of every identifier a
  fingerprinter reads, tagged `[u]` (spectre changes it in user mode) or `[h]` (hardware /
  firmware / WMI / disk / TPM, survives a user-mode spoof). Includes registry IDs, cached
  SMBIOS (types 0/1/2/3/11/17), **live firmware SMBIOS vs the cached table** (`GetSystemFirmwareTable`
  + a `DIFFERS`/`same` line), NTFS volume serials, physical disk storage descriptor + serial
  (`IOCTL_STORAGE_QUERY_PROPERTY`), USBSTOR devices, NIC overrides, hostname, CHID UUID shape,
  Windows build/edition/install and CPU count. Summary line: entries / present / missing /
  user-mode / hardware.
- **SMBIOS**: type 17 memory serial / asset / part number and type 11 OEM strings are patched
  in place (same length, same string index); vendor placeholders (`Default string`,
  `To Be Filled By O.E.M.`, `0`, ...) are skipped instead of "spoofed" into a fake-looking
  serial; a new `validateSmbiosTable()` checks bounds, structure lengths, string sets,
  string indexes and the type 127 end marker before a patched table is allowed to be written.
- **Type 4 processor ID** is now opt-in (`--cpu-id`): a random 8-byte CPUID disagrees with
  the live CPU and is a fake-platform signal (research F5).
- **CHID**: `ComputerHardwareIds` entries are deterministic RFC 4122 **UUID v5** (SHA-1)
  values derived from the patched SMBIOS serial (`chidV5`, `derivedChid`) instead of random
  v4 GUIDs; same serial -> same GUID. Shape now matches real Windows CHIDs (v5), the count
  stays 2-4.
- **MAC**: only real Ethernet/Wi-Fi adapters are touched (`shouldSpoofNic` skips VPN, TAP,
  Bluetooth, Wi-Fi Direct, kernel debug, Npcap, WAN miniport, virtual); the real vendor OUI
  of a universal NIC is preserved and only the last 3 bytes are randomized (`deriveMacFromOriginal`),
  so the result no longer looks like a `02:` locally-administered spoof marker.
- Tests: audit helpers, `chidV5` (RFC 4122 known vector), `validateSmbiosTable`, opt-in CPUID,
  `parseMac`/`deriveMacFromOriginal`/`shouldSpoofNic`, type 17/11 patching, placeholder skip.
  Total **1359 checks, 0 failures**.

## Dark modern GUI and elevation fix (1.7)

The Windows dialog (`spectre --gui`) is now a dark, DPI-aware Win32 UI with the nightfall palette
(`#121214` window, `#1C1D22` surface, `#AD8FE9` accent): dark title bar via DWM, Segoe UI 9/13 pt fonts
scaled with `MulDiv(px, dpi, 96)`, owner-drawn rounded buttons in four roles (primary, secondary, danger,
ghost) with hover/pressed/disabled/focus states, an owner-drawn dry-run checkbox and profile combo box,
status chips (elevated / backup) in the header, a summary card, and a RichEdit log with tone-coloured
lines (`guiLogTone`: danger, warning, muted, success, text) and a dark scrollbar. The layout sits on an
8 px grid and is recomputed on `WM_SIZE`/`WM_DPICHANGED` with a 560x600 minimum size (`WM_GETMINMAXINFO`)
and a centred 880 px content column on wide windows.

Functional fix: the "Download and update" button shared control ID 112 with "Run elevated", so clicking
**Run elevated** ran update-apply instead of elevation, and the enable/disable logic toggled the wrong
button. `Preview (dry run)` and `Download and update` now have explicit IDs (`kIdPreview = 115`,
`kIdUpdateApply = 116`), `WM_COMMAND` only accepts `BN_CLICKED` notifications from real child controls,
and the elevated button is resolved by its own ID. The summary clears to "no profile selected" when no
profile is available, the window title comes from `guiTitle()`, and refreshing the profile list
re-syncs the summary and button states.

Tests: `guiLogTone`, `guiControlIds` (uniqueness), `guiStatusChips` and the existing GUI helpers cover
this without opening a window (1359 checks total).

## Pattern-preserving serials (1.6)

SMBIOS type 1/2/3 serials and asset tags are now replaced with `randomSerialLike`: the new value keeps
the original character classes (digits stay digits, uppercase stays uppercase, hex stays hex,
separators and padding stay) and is guaranteed to differ from the original, so OEM serial shapes still
look native while the identifier is new. Tests: `randomSerialLike` class/pattern checks are in
`tests.cpp` (1359 checks total). `--list` can also read volume serials through a read-only handle
fallback when the read/write handle is denied, so it reports more without elevation.

## Dialog polish (1.5)

The Windows dialog is DPI aware (`SetProcessDPIAware`), shows the version in its title, and adds
**Copy log** (clipboard), **Save log** (`%ProgramData%\Spectre\spectre-log-<timestamp>.txt`) and
**Run elevated** (relaunches `spectre --gui` through the Windows UAC prompt; disabled when already
elevated). `spectre --version` prints the built-in version and exits.

## Doctor preflight + run history (1.25)

- `spectre --doctor` is a read-only preflight: Windows version readable, elevation, data folder
  writable, backup present and unchanged, SMBIOS key readable, system disk free space. Each line
  is `[OK]`/`[FAIL]` and the summary prints `ready N/N` or `issues N/M`, so a failed spoof is
  explained before anything is written.
- Every real spoof, restore and clean run (CLI **and** GUI) appends one line to
  `%ProgramData%\Spectre\history.log` (`timestamp action profile=...`). `spectre --history`
  shows the last 20 runs with the total count; failures are recorded as `spoof-failed`,
  `restore-failed`. The log is capped at 200 lines. Dry runs are not recorded.
- The GUI runs land in the same history as the CLI flags, so `--history` covers both.
- Pure helpers `doctorFormat()`, `doctorVerdict()`, `spoofHistoryLine()` and `parseSpoofHistory()`
  covered by tests; `appendSpoofHistory()` is the only new real-I/O path.

## Backup integrity checks (1.23)

- `Backup::save()` writes a sidecar `%ProgramData%\Spectre\backup.json.sha256`
  (SHA-256 of the exact backup bytes, moved atomically) next to `backup.json`.
- `spectre --backup-status` prints the backup path, digest, created date, how many
  registry entries and boot sectors it holds, whether a hostname is saved, and warns
  when it contains plaintext `DigitalProductId` bytes.
- `Backup::verifyIntegrity()` checks the sidecar before every load and before
  `--restore`. A backup that changed after Spectre wrote it (checksum mismatch) is
  reported as `CHANGED` and `--restore` refuses to write it unless `--restore --force`
  is given, so a hand-edited or corrupted backup cannot silently restore wrong values.
  Legacy backups without a sidecar still restore normally (shown as `integrity unverified`).
- Pure helpers `backupHealth()` and `restoreAllowed()` covered by tests
  (verified, mismatch, legacy, missing, broken JSON, force gate).

## Atomic backup (1.4)

`Backup::save()` now writes `%ProgramData%\Spectre\backup.json.tmp` and then moves it over
`backup.json` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, so a crash or a full disk
never leaves a half-written backup behind (the old file stays valid until the new one is complete).

## Safer defaults (1.3)

Following the reference research in `docs/RESEARCH-NOTES.md`:

- **Dry run is side-effect free.** `--dry-run` (and the dialog's **Dry run** checkbox, which now applies to
  **Spoof now** as well as **Preview**) no longer cleans pre-fetch/temp/DNS/ARP traces; it only reports
  `traces: would clean ... (dry run)`.
- **Registry value contracts.** `MachineGuid` and `SusClientId` are written as plain, unbraced GUIDs;
  `HwProfileGuid` and SQM `MachineId` keep braces; `SusClientIdValidation` is left alone when it is binary.
  `DigitalProductId` is no longer replaced by default (rewriting the activation blob can break activation; it is
  reported as `left untouched`).
- **CHID consistency.** `ComputerHardwareIds` is regenerated only after the SMBIOS patch itself succeeds; a failed
  SMBIOS write leaves the cached CHID list alone.
- **Type 4 processor ID.** The 8-byte processor ID in SMBIOS type 4 is still randomized in place (never all
  `0x00` / all `0xFF`); `tests.cpp` pins the layout and the non-sentinel invariant. Deeper CPUID realism is on the
  roadmap in `docs/RESEARCH-NOTES.md`.

## Auto update (1.3, hardened in 1.68)

`spectre --check-update` queries `https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest`
over HTTPS (WinHTTP, 6-8 s timeouts), compares the tag with the version built into the exe and prints
`current / latest` plus the short release notes. `spectre --update` does the same, then downloads
`SHA256SUMS.txt`, `SHA256SUMS.txt.sig` and `spectre.exe`. It checks the ECDSA P-256 signature over
the checksum file, the SHA-256 of the exe, the GitHub asset digest and the asset size. Only GitHub
hosts over https are allowed and redirects are checked one by one. The verified exe is written next
to the running exe, hashed again from disk, then swapped in (`spectre.exe` is renamed to
`spectre.exe.old` first, so a failed swap rolls back and the old file stays available).
`spectre --rollback-update` puts the old exe back. The dialog does the same check at launch and
installs a newer release by itself on a worker thread; the button then reads **Restart to use X.Y**.
Offline or rate-limited, the check fails cleanly and changes nothing. Tests: 2018 checks.

## SMBIOS header hygiene (1.3)

After patching the SMBIOS table, spectre keeps the `RawSMBIOSData` header truthful: when the header
`Length` is zero or larger than the stored blob it is rewritten to the real table size (the report
line says `header fixed N`). Field lengths, string indexes and structure offsets are untouched.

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
| `InstallDate` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | new random date in the past (REG_DWORD epoch); `--tune-bounds` keeps it within +-180 days |
| `InstallTime` | same key | new REG_QWORD FILETIME for the same second as `InstallDate`, original sub-second part kept |
| `WinSqmFirstSessionStartTime` | `HKLM\SOFTWARE\Microsoft\SQMClient` | shifted by the same time delta as `InstallTime` (REG_QWORD FILETIME) |
| `NetworkInterfaceInstallTimestamp` | NIC class keys under `Control\Class\{4d36e972-...}` | shifted by the same time delta (REG_QWORD FILETIME) |
| `IE Installed Date` | `HKLM\SOFTWARE\Microsoft\Internet Explorer\Migration` | shifted by the same time delta (REG_BINARY 8-byte FILETIME) |
| `ClientUUID` / `PersistenceIdentifier` | `HKLM\SOFTWARE\NVIDIA Corporation\Global` | new numeric id (`NNNN-NNNNN-NNNN-NNNNNNNNN`) when the value exists |
| `BuildGUID` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | new random GUID, same shape (braces and letter case kept) |
| `ChipsetMatchID` | `HKLM\SOFTWARE\NVIDIA Corporation\Global\CoProcManager` | new decimal id, same length, when the value exists |
| `UserModeDriverGUID` | GPU class keys under `Control\Class\{4d36e968-...}\<nnnn>` | new random GUID, same shape, when the value exists |
| `ComputerHardwareProductId` | `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` | new CHID-shaped GUID when the value exists |
| `AccountDomainSid` / `PingID` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` | new value with the same type and length when the value exists (binary SID keeps its 8-byte header, SID string keeps its prefix and part count) |
| `WindowsAIKHash` | `HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI` | same length random bytes when the value exists |
| `RandomSeed` | `HKLM\SYSTEM\CurrentControlSet\Services\TPM\ODUID` | same length random bytes when the value exists |
| DiskPeripheral id | `HKLM\HARDWARE\DESCRIPTION\System\MultifunctionAdapter\0\DiskController\0\DiskPeripheral\<n>\Identifier` | new 8 hex digits, suffix and case kept (`e80b8b8f-00000000-A`); volatile cache, best effort |
| Disk serial cache | `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port <n>\Scsi Bus <n>\Target Id <n>\Logical Unit Id <n>` | `SerialNumber` gets new hex digits with the same groups and case (`0025_3856_3190_CA9F.`); `DeviceIdentifierPage` (`eui.` + the same digits) follows, header kept; volatile cache, best effort |
| BIOS date caches | `HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSReleaseDate`, `HKLM\SYSTEM\HardwareConfig\Current\BIOSReleaseDate` | same new date as the registry `BIOSReleaseDate` and the SMBIOS type 0 string |
| HardwareConfig GUID | `HKLM\SYSTEM\HardwareConfig\{GUID}` + `LastConfig` | profile key copied to a new GUID, old key removed, `LastConfig` moved; `--restore` moves the key back; follows the new SMBIOS UUID when the SMBIOS spoof runs (1.98) |
| HardwareCache ids | `HKCU\SOFTWARE\Microsoft\DeveloperTools\HardwareCache` | `HardDriveSerialNumber` gets new hex digits (same groups and case) and follows the matching SCSI disk serial; `MachineGuid` copies the new MachineGuid; `Uuid` gets a new GUID (same shape, version and variant nibble kept) (1.98) |
| MachineGuid.txt | `C:\Windows\System32\restore\MachineGuid.txt` | same new MachineGuid as the registry, braced uppercase UTF-16LE; original bytes saved in the backup `files` list |
| WAT MachineId | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store\MachineId` | new text with the same length and character classes, when the value exists |
| Monitor EDID serial | `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\*\*\Device Parameters\EDID` | new numeric serial (`0x0C..0x0F`) and `0xFF` serial text (same shape), base block checksum fixed; timings and model stay |
| `SusClientId` / `SusClientIdValidation` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` | new GUID when the value exists |
| SMBIOS UUID | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` | 16-byte version-4 UUID in place, SMBIOS byte order; the same text is used for the HardwareConfig key name and the DevDiv `Installation\UUID` mirror (1.98) |
| SMBIOS serials | same blob, types 1 / 2 / 3 | system serial, baseboard serial + asset tag, chassis serial + asset tag; same length, printable, same string index |
| SMBIOS processor ID | same blob, type 4 offset `0x08..0x0F` | opt-in with `--cpu-id`: 8 random bytes (never all 0x00 / all 0xFF); off by default (F5) |
| SMBIOS BIOS release date | same blob, type 0 offset `0x08` (string index) | new date string with the same length as the registry `BIOSReleaseDate` (`MM/DD/YYYY` or `MM/DD/YY`); WMI `Win32_BIOS.ReleaseDate` reads it |
| SMBIOS memory | same blob, type 17 offsets `0x18/0x19/0x1A` | serial, asset tag and part number (same length, placeholder strings skipped) |
| SMBIOS OEM strings | same blob, type 11 | printable OEM strings replaced with same-shape values |
| `ComputerHardwareIds` | `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` | written with the SMBIOS spoof: 2-4 deterministic UUID v5 CHIDs derived from the patched serial (`{XXXXXXXX-XXXX-5XXX-YXXX-XXXXXXXXXXXX}`, REG_MULTI_SZ), only when the value already exists; keeps the existing letter case (1.98); backed up |
| `ComputerHardwareId` (single) | same key | new CHID GUID when the value exists; keeps the old braces and letter case (1.98) |
| `BIOSReleaseDate` | same key | random `MM/DD/YYYY` date (2020-2025) when the value exists |
| `Dhcpv6DUID` | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters` | random binary bytes, same length, keeps first byte (DUID type) |
| `Tcpip\Parameters\Hostname` / `NV Hostname` | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` | mirrors the new hostname when present; written after the hostname change (1.97) |
| WMSDK `ComputerName` / EventLog `LastComputerName` | `HKCU\SOFTWARE\Microsoft\Windows Media\WMSDK\General` and `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\State` | mirrors the new hostname when present (1.97) |
| GDID `ValidDeviceId` | `HKEY_USERS\.DEFAULT` and `S-1-5-18` `Software\Microsoft\IdentityCRL\DeviceIdentities\production\<SID>` | new 16-char id (`02` + lowercase letters and digits); all copies of one SID get the same value, different SIDs get different values (1.97) |
| Tracing control `Guid` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Tracing\Microsoft\Profile\Profile`, `...\FirewallAPI\FirewallAPI` (plus `WOW6432Node` copies), `...\NCDTrace\UmBusDriver\CtlGuid`, `...\PlugPlay\SETUPAPI\PlugPlay` | new GUID with the same shape; paired 64/32-bit copies get the same new GUID (1.97) |
| NVIDIA Installer `SystemID` | `HKLM\SOFTWARE\NVIDIA Corporation\Installer2` | new GUID with the same shape and case (1.97) |
| BootCKCL `GUID` | `HKLM\SYSTEM\CurrentControlSet\Control\Diagnostics\Performance\BootCKCLSettings` | new braced GUID (1.97) |
| IE `ProductId` / DefaultProductKey `ProductId` | `HKLM\SOFTWARE\Microsoft\Internet Explorer\Registration` and `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DefaultProductKey` | new retail or OEM id with the same shape: `AA` stays, retail digits random, OEM `AAOEM` stays (1.97) |
| WMSDK `UniqueID` / `VolumeSerialNumber` | `HKCU\SOFTWARE\Microsoft\Windows Media\WMSDK\General` | new GUID and new random DWORD when present (1.97) |
| OneSettings `deviceId` | every `QueryParameters` `deviceid` / `deviceId` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings`, `...\Windows NT\CurrentVersion\OneSettings` and their `WOW6432Node` copies | the same new value as `SQM MachineId`, with each copy's old braces and letter case kept (1.98) |
| `SQM MachineId` / `BuildGUID` (WOW64) | `HKLM\SOFTWARE\WOW6432Node\Microsoft\SQMClient` and `...\Windows NT\CurrentVersion` | copies the new 64-bit value with the old copy's braces and case (1.98) |
| DevDiv caches | `HKCU\Software\Microsoft\DevDiv` and `...\DevDiv\Installation` | `DevMachineId` copies `DeveloperTools` `deviceid`; `MachineGuid` copies the new MachineGuid; `InstallationId` is a new plain GUID; `UUID` copies the new SMBIOS UUID; `DriveSerialNumber` copies the matching SCSI disk serial (1.98) |
| Office `MotherboardUUID` | `HKCU\Software\Microsoft\Office\Common\ClientTelemetry` | copies the new `HardwareCache` `Uuid` with the old braces and case (1.98) |
| Blizzard Error `UserUUID` | `HKCU\Software\Blizzard Entertainment\Blizzard Error` | new plain GUID when present (1.98) |
| WMP DMR `SerialNumber` / `UDN` | `HKCU\Software\Microsoft\MediaPlayer\Preferences\DMR` | new GUID with the old braces and case when present (1.98) |
| Launcher caches | `%LOCALAPPDATA%` / `%APPDATA%`: Ubisoft, Riot Client, Epic WebCache, Fortnite WebCache, Discord, Xbox, NVIDIA GfeSDK, Microsoft Feeds / Feeds Cache, INetCache, INetCookies, WebCache, XboxLive AuthStateCache.dat | files removed (`cleanLauncherCaches`), skipped by `--no-caches`; `--clean` and `--clean --only caches` clear them (1.85) |
| Volume serial | NTFS (`0x48`), FAT12/16 (`0x27`), FAT32 (`0x43`), exFAT (`0x64`) boot sector, 512 or 4096 byte sectors | new 32-bit serial, verified by re-reading the sector; ReFS skipped; read-only commands open the volume read-only (1.87) |
| MAC address | `NetworkAddress` on real Ethernet/Wi-Fi NIC class entries only | real vendor OUI kept for universal NICs, last 3 bytes randomized; when `PermanentAddress` is missing the live adapter MAC is read by `NetCfgInstanceId`; the old override is only a last resort, so a wrong-OUI or LAA override heals on the next spoof (1.98); LAA NICs keep the LAA bit; virtual/VPN/Bluetooth/debug adapters skipped |
| Hostname (opt-in, `--hostname`) | `SetComputerNameExW` | `DESKTOP-XXXXXXX` |
| Traces (`--traces`) | `%TEMP%`, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`, `Prefetch`, `%LOCALAPPDATA%\D3DSCache`, `CrashDumps`, WER report archive/queue + `WER\Temp`, `Recent` + Jump Lists (`AutomaticDestinations`, `CustomDestinations`), `%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db` + `iconcache_*.db` + `ExplorerStartupLog*.etl`, `%LOCALAPPDATA%\IconCache.db`, `%LOCALAPPDATA%\Microsoft\Windows\Caches`, `C:\ProgramData\Microsoft\Windows\Caches`, `ConnectedDevicesPlatform`, `Windows\History`, `Windows\Notifications`, `LiveKernelReports`, `Minidump`, `MEMORY.DMP`, `Diagnosis\ETLLogs` + `EventTranscript`, `Logs\CBS`, `RecentFileCache.bcf`, service profile traces, NVIDIA App `Logs` + `SessionLogs`, GPU shader caches (NVIDIA, AMD, Intel), `Temporary Internet Files`, PowerShell history, setupapi logs, DNS, ARP, USN journal, launcher caches | best-effort delete + cache flush; `--clean --only files,registry,network,logs,caches` picks what to clear; `--clean --json` prints machine output; `--clean --quarantine` moves files to `%ProgramData%\Spectre\quarantine\<id>` instead of deleting (1.87); `--clean --all-users` also clears other user profiles' file traces and registry hives (1.88) |
| Registry traces | `RunMRU`, `RecentDocs`, `UserAssist`, `MountPoints2`, `bam\State\UserSettings\*` + `bam\UserSettings` + `dam\State\UserSettings` + `dam\UserSettings`, `DiagTrack\SettingsRequests`, `Dfrg\Statistics`, `BitBucket\Volume` + `LastEnum`, `MountPoints2\CPC\Volume`, `Compatibility Assistant\Store` + `Persisted`, `FeatureUsage`, `ComDlg32`, `TypedPaths`, `WordWheelQuery`, `MuiCache`, `ShellBags` (`BagMRU` + `Bags`), `AppCompatFlags\Custom` + `InstalledSDB`, ShimCache, EAC registry values (`EasyAntiCheat_EOS`, `EasyAntiCheat`, service `Attestation`), `ApplicationAssociationToasts`, `StreamMRU`, Search `RecentApps`, ReadyBoost `EMDMgmt`, `Windows Portable Devices\Devices` subkeys, Office MRU (`File MRU`, `Place MRU`, `Reading Locations`, `TrustRecords`), `AutoplayHandlers\UserChosenExecuteHandlers`, `TrayNotify` | values / keys removed (backup not needed, they are usage history); TPM quote key and service settings stay; `--clean --display-cache` also clears `GraphicsDrivers\Configuration`, `Connectivity`, `ScaleFactors` subkeys (1.87); `--clean --all-users` also cleans the other user hives (1.88) |
| Network history | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`, `Signatures\Unmanaged`, `Signatures\Managed` | subkeys removed (SSID / gateway MAC / timestamps); the machine reconnects as a new network profile. Not restored by `--restore` |
| Event logs | Application, System | `ClearEventLog` best effort (Security is skipped; it needs extra rights) |

Options: `--profile full,quick,stealth,security,guard`, `--only registry,smbios,edid,mac,volume,hostname`, `--skip registry,smbios,edid,mac,volume,hostname,traces,caches`, `--dry-run`, `--allow-system-volume`, `--temporary`, `--traces`, `--new-identity`, `--seed HEX`, `--seed-show`, `--seed-save NAME`, `--seed-use NAME`, `--seed-delete NAME`, `--seed-list`, `--tune-bounds`, `--guard`, `--cpu-id`, `--no-caches`, `--silent`, `--force` (skip the anti-cheat preflight). `--clean --only files,registry,network,logs,caches` picks what to clear; `--clean --json` prints machine output; `--clean --quarantine` moves files to the quarantine folder; `--clean --all-users` also clears other user profiles (files and registry hives); `--clean --display-cache` also clears the monitor display cache.
Quarantine: `--quarantine-list`, `--quarantine-restore ID` (`--dry-run` supported), `--quarantine-delete ID`.
Auto-rotate: `--rotate-enable --rotate-hours N`, `--rotate-disable`, `--rotate-status`, `--rotate-run`, `--rotate-task-install`, `--rotate-task-remove`, `--rotate-task-status`.
Restore preview: `--restore --dry-run` (reads only, writes nothing).
Read-only: `--list`, `--audit`, `--audit-json`, `--audit-html FILE`, `--consistency`, `--doctor`, `--verify`, `--backup-status`, `--rotate-status`, `--clean --dry-run`, `--quarantine-list`, `--quarantine-restore ID --dry-run`.

## Safety

- Before the first write, the original registry value (type + bytes, or "value did not exist"),
  the original boot sector (512 or 4096 bytes) and the original hostname are saved to
  `C:\ProgramData\Spectre\backup.json`.
- Repeated spoofs keep the first backup, so `--restore` always returns to the pre-Spectre state.
- `--dry-run` prints every value it would write and touches nothing.
- Volume write path: the running Windows volume is skipped by default. With
  `--allow-system-volume` (or the GUI checkbox), the original boot sector is persisted to
  `backup.json` before the write, the sector is re-read right before writing (abort if it changed),
  then the volume is locked and written through it; if the volume cannot be locked, it writes the
  same sector through `\\.\PhysicalDriveN` at the partition offset. Every write is read
  back and compared, and the serial is re-read afterwards. The new serial shows up after a
  reboot/remount. `--restore` always writes the saved original sector back. A volume with an
  unknown filesystem or a bad `55 AA` signature is skipped; ReFS is skipped too (its serial is
  not in the boot sector).
- SMBIOS patching only overwrites bytes inside existing fields. Structure lengths, string lengths
  and string indices never change, so the table still parses.

## What it does not cover

These come from hardware or kernel-only interfaces and a user-mode tool cannot change them:

- Disk firmware serial / ATA IDENTIFY data (`IOCTL_STORAGE_QUERY_PROPERTY`, SMART, NVMe Identify)
- TPM identifiers and EK certificate
- GPU serial / UUID (NVIDIA SMIL, registry-less queries)
- CPUID / processor ID
- RAM SPD serials
- Monitor EDID read live from the monitor (DDC/I2C); spectre only changes the registry cache serial
- EFI NVRAM variables
- TPM-bound EAC quote key (`Tpm\PlatformQuoteKeys\EacQuoteKey`): clearing it needs a TPM clear, so `--clean` leaves it alone

Anti-cheat drivers also read directly from the storage stack and firmware, so do not expect a
user-mode spoofer to hide a banned machine from a kernel anti-cheat. Treat spectre as an
identifier randomizer for testing, privacy and tooling, not as a guarantee.

## Notes

- SMBIOS, hostname and volume serial changes show up everywhere after a reboot; MAC overrides
  apply when the adapter restarts.
- The SMBIOS path needs read/write on `mssmbios\Data` (elevated prompt).
- Build: `build.bat` (MSVC, C++20, `/W4 /permissive-`). Output `build\spectre.exe`.
- Version: **1.102** (repo agent round 4: retry boost after cooldown, stale block pruning, per-context status lines and ready counts, new actions `refresh_agent_docs` and `prune_stale_blocks`, new checks `agent_docs` and `renders_valid`, deps fails on floating workflow pins). `spectre --check-update` and `spectre --update` report the version; the dialog shows the update buttons.
- Tests: `tests.bat` covers SMBIOS table patching (types 0/1/2/3/4/11/17), the validator,
  audit helpers, the HTML report, the auto-rotate task XML, the restore preview, the system
  volume guard, the CHID count parser, the hostname shape, UUID v4/v5 shape and vectors, MAC OUI
  helpers, CHID derivation, serial/product-id generators, hex encoding, and the repo agent
  (rate math, context and recency rates, confidence, failure streaks, cooldown backoff,
  streak penalty, recent hit rate, retry boost, ready and stale block counts, blocking
  and unblocking, memory JSON, fixture cycles, every action, release notes and checksum
  comment sync, docs links, repo wiring, agent docs, render PNG checks, floating pins).
  They do not touch the registry or the real `%ProgramData%\Spectre` folder: file-path tests run
  against a throwaway `SPECTRE_DATA_DIR` under `%TEMP%`.
- `third_party/json` is nlohmann/json (MIT), used for the backup file.
- Release assets are built by `.github/workflows/release.yml` on every `v*` tag: `spectre.exe`, `SHA256SUMS.txt` and the signed `SHA256SUMS.txt.sig`. The root `SHA256SUMS.txt` mirrors the current release assets (`spectre.exe`).
- Test count: `build\spectre-tests.exe` prints `4629 checks, 0 failures`.
