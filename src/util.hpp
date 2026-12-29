#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include "audit.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace spectre {

std::wstring widen(const std::string& text);
std::string utf8(const std::wstring& text);

bool isAdmin();
bool enablePrivilege(const wchar_t* name);
bool relaunchElevated(const std::wstring& args);
std::string winError(DWORD code = GetLastError());

// 1.11: stable identity RNG. When a seed is set, every random* helper below is
// a pure function of that seed (SplitMix64 + xoshiro256**), so a spoof can
// reproduce the same identity instead of rotating every hardware anchor on
// each run (a wholesale rotation across anchors is a stronger anomaly than a
// single drifting value). clearRandomSeed() restores the OS CSPRNG.
void setRandomSeed(uint64_t seed);
void clearRandomSeed();
bool randomSeedActive();
uint64_t newRandomSeed();

bool randomBytes(uint8_t* out, size_t count);
std::string randomHex(size_t count);
std::string randomAlnum(size_t length);
std::string randomSerial(size_t length);
// 1.6: random serial that keeps the original character classes (digit/upper/lower)
// and punctuation, so OEM serial patterns (Dell/HP/Lenovo shapes) still look native.
std::string randomSerialLike(const std::string& original);
std::string randomGuid();                       // {xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx}
std::string randomGuidPlain();                  // xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx (MachineGuid, SusClientId)
std::string randomMac(bool colon);              // locally administered, unicast
// 1.8: MAC helpers for vendor-OUI-preserving spoofing (docs/KERNEL-RESEARCH.md
// rank 4). A physical NIC keeps its real OUI if it is a universal unicast
// address; only the last 3 bytes are randomized. Already locally-administered
// adapters keep the LAA bit and randomize the suffix.
bool parseMac(const std::string& text, uint8_t out[6]);
std::string formatMac(const uint8_t mac[6], bool colon);
bool macIsMulticast(const uint8_t mac[6]);
bool macIsLocallyAdministered(const uint8_t mac[6]);
std::string deriveMacFromOriginal(const std::string& original, bool colon);
// 1.8: adapters a user-mode spoofer should never touch (virtual, VPN, tunnel,
// Bluetooth, Wi-Fi Direct, Npcap, kernel debug, WAN miniport).
bool shouldSpoofNic(const std::string& description);
// 1.71: pure shape checks used by --consistency. They only look at the text,
// never at the registry or disk. requiredVersion: 0 = any, 4 or 5 = that UUID
// version nibble, plus the RFC 4122 variant nibble.
bool isGuidText(const std::string& text, bool braced, bool upper, int requiredVersion);
bool isProductIdShape(const std::string& text);
// 1.97: product id shape that also allows OEM ids (letters in the last 3 chars).
bool isProductIdLike(const std::string& text);
bool isBiosDateShape(const std::string& text, int nowYear);
// 1.74: "YYYY-MM-DD" date shape (2005..nowYear, real month/day). Pure, tested.
bool isIsoDateShape(const std::string& text, int nowYear);
// 1.74: "MM/DD/YYYY" -> "YYYY-MM-DD". Empty when the input is not a date. Pure.
std::string biosDateToIso(const std::string& text);
bool isHostnameShape(const std::string& text);
// 1.71: pick the adapter MAC whose GUID matches instanceId (braces and case
// are ignored). Empty when nothing matches. Pure.
std::string matchAdapterMac(const std::vector<std::pair<std::string, std::string>>& adapters,
    const std::string& instanceId);
// 1.71: live MAC of the adapter with this NetCfgInstanceId (GetAdaptersInfo).
// Empty when the adapter is missing or the call fails.
std::string adapterMacForInstance(const std::string& instanceId);
std::string randomProductId();
// 1.77: NVIDIA ClientUUID / PersistenceIdentifier look like 4 digit groups
// joined by dashes (for example 2564-19497-7326-359023337). Pure, tested.
std::string randomNvidiaId();
// 1.78: random GUID in the same shape as the original value: braces and
// letter case are kept, the version is 4. Pure, tested.
std::string randomGuidLike(const std::string& original);
// 1.78: random decimal id with the same length (first digit not zero). Pure, tested.
std::string randomDigits(size_t count);
// 1.78: random bytes with the same length. A binary SID keeps its 8-byte
// header (revision, sub-authority count, NT authority), the rest changes. Pure, tested.
std::vector<uint8_t> randomBinaryId(const std::vector<uint8_t>& original);
// 1.78: text SID "S-1-5-21-a-b-c-d" with the same part count and random
// numbers. Empty when the text is not a SID. Pure, tested.
std::string randomSidText(const std::string& original);
// 1.79: disk peripheral id shape "e80b8b8f-00000000-A" (8 hex digits, dash,
// suffix). Pure, tested.
bool isDiskIdShape(const std::string& text);
// 1.79: new disk peripheral id: keep the suffix, randomize the 8 hex digits
// (same case). Empty when the text does not match. Pure, tested.
std::string randomDiskIdLike(const std::string& original);
// 1.79: --clean summary line. dryRun says "would remove" instead of "removed".
std::string cleanSummaryLine(int files, bool dryRun);
// 1.80: disk serial cache shape "0025_3856_3190_CA9F." (hex groups joined by
// underscores, trailing dot). Pure, tested.
bool isDiskSerialShape(const std::string& text);
// 1.80: new disk serial with the same group layout and letter case. Pure, tested.
std::string randomDiskSerialLike(const std::string& original);
// 1.80: SCSI VPD page 0x80 cache ("eui." + the serial hex digits). Replaces
// the digits with newSerial (same length and case). False when the page does
// not have that shape. Pure, tested.
bool patchDeviceIdentifierPage(std::vector<uint8_t>& page, const std::string& newSerial);
// 1.81: plain GUID with the same version and variant nibble as the original
// (DeveloperTools\HardwareCache Uuid is a v1 UUID). Empty when the text is
// not a plain GUID. Pure, tested.
std::string randomUuidLike(const std::string& original);
// 1.94: random GUID like the original with braces, case and the version and
// variant nibbles kept (OneDrive device ids). Empty when the text is not a GUID. Pure, tested.
std::string randomUuidStyled(const std::string& original);
// 1.94: write a plain GUID with the braces and letter case of an old value
// (OneDrive MachineGuidCollection copy of MachineGuid). Pure, tested.
std::string guidTextLike(const std::string& plainGuid, const std::string& original);
// 1.98: write any GUID text with the braces and letter case of an old value
// (mirror copies such as HardwareCache, Office, DevDiv, SQM WOW64). Empty when
// either text is not a GUID. Pure, tested.
std::string restyleGuid(const std::string& guid, const std::string& original);
// 1.98: compare two GUID texts ignoring braces and letter case. Pure, tested.
bool sameGuidNoCase(const std::string& a, const std::string& b);
// 1.98: compare two disk serial caches ignoring letter case and outer spaces.
// Pure, tested.
bool sameDiskSerial(const std::string& a, const std::string& b);
// 1.98: copy the hex digits of newSerial into the separators and letter case
// of oldTemplate (DevDiv and HardwareCache disk serial mirrors). Pure, tested.
std::string restyleDiskSerial(const std::string& newSerial, const std::string& oldTemplate);
// 1.98: pick the base MAC for a new override: real adapter MAC (permanent,
// then live) first, old override only as a last resort. Pure, tested.
std::string pickMacBase(const std::string& permanent, const std::string& live,
    const std::string& overrideValue);
// 1.95: Xbox Network Device ID shape: 16 uppercase hex digits that start with F.
// Pure, tested.
bool isXboxDeviceId(const std::string& text);
// 1.95: new Xbox Network Device ID (F + 15 uppercase hex digits). Empty when
// the old text does not have that shape. Pure, tested.
std::string randomXboxDeviceId(const std::string& original);
// 1.97: GDID ValidDeviceId shape: 16 chars that start with 02 (lowercase
// letters and digits). Pure, tested.
bool isValidDeviceIdShape(const std::string& text);
// 1.97: new ValidDeviceId with the same prefix and character classes. Empty
// when the old text does not have that shape. Pure, tested.
std::string randomValidDeviceIdLike(const std::string& original);
// 1.97: new product id like the original: digits stay digits, letters stay
// letters (AAOEM keeps letters, AA996 keeps digits). Empty on a bad shape. Pure, tested.
std::string randomProductIdLike(const std::string& original);
// 1.81: random text with the same length and character classes: hex stays
// hex (same case), digits stay digits, letters stay letters, other chars
// (dashes, braces) stay. Used for the WAT MachineId. Pure, tested.
std::string randomTextLike(const std::string& original);
// 1.81: WAT MachineId shape: non-empty text with only letters, digits and
// - _ { } characters. Pure, tested.
bool isMachineIdShape(const std::string& text);
// 1.81: MachineGuid.txt file text: UTF-16LE "{GUID}". Returns the GUID text
// (braced, as written) or empty when the bytes do not have that shape. Pure, tested.
std::string parseMachineGuidFile(const std::vector<uint8_t>& bytes);
// 1.81: bytes for MachineGuid.txt from a plain GUID (braced uppercase,
// UTF-16LE, no newline). Empty when the GUID is not plain hex. Pure, tested.
std::vector<uint8_t> machineGuidFileBytes(const std::string& plainGuid);
// 1.70: random CHID in the real Windows shape: uppercase UUID v5 in braces.
std::string randomChid();
// 1.98: random CHID styled like the old value (Windows writes lowercase
// braced CHIDs on many installs). Empty when the old text is not a GUID.
// Pure, tested.
std::string randomChidLike(const std::string& original);
// 1.70: count entries in a REG_MULTI_SZ ComputerHardwareIds value. Empty or
// unreadable input returns 10; the result is clamped to 1..32.
int chidCountFromMultiSz(const std::vector<uint8_t>& bytes);
// 1.70: new PC name: DESKTOP- plus 7 letters/digits (15 chars, NetBIOS-safe).
std::wstring randomHostname();
// 1.74: new Windows InstallDate epoch (REG_DWORD). Stays in the past and after
// the original install when possible. tuneBounds keeps it within +-180 days of
// the original. Pure, tested.
uint32_t randomInstallDate(uint32_t original, uint32_t now, uint32_t rnd, bool tuneBounds);
// 1.74: epoch seconds -> "YYYY-MM-DD" (UTC). 0 -> "". Pure, tested.
std::string formatEpochDate(uint32_t epoch);
// 1.76: Windows FILETIME (100 ns ticks since 1601-01-01 UTC) -> epoch seconds.
// 0 when the value is 0 or before 1970. Pure, tested.
uint32_t filetimeToEpoch(uint64_t filetime);
// 1.76: new InstallTime for a new InstallDate epoch. Keeps the original
// sub-second part so InstallTime / 10^7 - 11644473600 == epoch. Pure, tested.
uint64_t installTimeForDate(uint32_t epoch, uint64_t originalFiletime);
// 1.76: shift a FILETIME by delta ticks (100 ns). 0 when the input is 0 or the
// result would be before 1601. Pure, tested.
uint64_t shiftFiletime(uint64_t filetime, int64_t delta);
// 1.76: FILETIME -> "YYYY-MM-DD HH:MM:SS" (UTC). 0 -> "". Pure, tested.
std::string formatFiletimeDate(uint64_t filetime);
// 1.74: "10.0.26200.9711" from the registry version values. Pure, tested.
std::string windowsBuildLabel(int major, int minor, int build, int ubr);
// 1.74: "Windows 11 Pro" when the build is 22000+ and the registry still says
// "Windows 10 ...". Pure, tested.
std::string windowsEditionLabel(const std::string& productName, int build);
// 1.75: "Windows 11 Pro 25H2" from ProductName, build and DisplayVersion.
// Empty when ProductName is empty. Pure, tested.
std::string windowsFullLabel(const std::string& productName, int build, const std::string& displayVersion);
// 1.75: compare the registry "MM/DD/YYYY" BIOS date with the SMBIOS type 0
// string, which can be "MM/DD/YYYY" or the older "MM/DD/YY". Pure, tested.
bool biosDatesMatch(const std::string& registryDate, const std::string& smbiosDate);
// 1.9: random hex string of `bytes` bytes, uppercase, no separators (EFI var ids, DUID blobs).
std::string randomHexUpper(size_t bytes);                       // {XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX} uppercase
// 1.8: deterministic CHID derived from a serial: the same serial always yields
// the same GUID, so the cached list can be regenerated without drifting from
// what Windows would compute for the SMBIOS table. UUID v4 shape.
std::string derivedChid(const std::string& seed);
// 1.8: RFC 4122 UUID v5 (SHA-1) formatter over a namespace + name, used for
// ComputerHardwareIds entries. Real CHIDs are v5-shaped; v4-shaped FIPS/serial
// hashes are an anomaly (docs/KERNEL-RESEARCH.md rank 3). Pure helper.
std::string chidV5(const std::string& namespaceId, const std::string& name);

std::string hexEncode(const std::vector<uint8_t>& data);
std::vector<uint8_t> hexDecode(const std::string& text);

// Registry helpers. root is one of HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT.
bool regRead(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD& type, std::vector<uint8_t>& data);
bool regWrite(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD type, const std::vector<uint8_t>& data);
bool regDelete(HKEY root, const std::wstring& subkey, const std::wstring& value);
bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    std::wstring& out);
bool regWriteString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    const std::wstring& text);
std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& subkey);
// 1.92: value names of one key. Read-only.
std::vector<std::wstring> regValueNames(HKEY root, const std::wstring& subkey);
std::wstring rootName(HKEY root);
HKEY rootFromName(const std::wstring& name);

std::string exeDir();
std::string dataDir();
bool ensureDir(const std::string& path);
std::string timestamp();
// 1.45: --watch separator between status passes. Pure.
std::string watchSeparator(long long epoch);
// 1.46: status-bar chip wording after a doctor run. Pure.
std::string doctorChipLine(int passed, int total);
// 1.48: persisted doctor result (doctor-last.txt in the data dir).
void saveDoctorStamp(int passed, int total);
// Returns false when no stamp exists yet.
bool loadDoctorStamp(int& passed, int& total, long long& epoch);
bool runHidden(const std::wstring& commandLine);
// 1.69: run a hidden command and get its exit code. Returns false when the
// process cannot start or does not finish in time.
bool runHiddenWait(const std::wstring& commandLine, DWORD& exitCode);

// 1.24: preflight diagnostics. Pure formatting helpers so the checks can be
// exercised without touching the registry or disk.
struct DoctorCheck { std::string name; bool ok; std::string detail; };
std::string doctorFormat(const DoctorCheck& c);        // "[OK]/[FAIL] name - detail"
std::string doctorVerdict(int passed, int total);       // "ready N/N" or "issues N/M"
// 1.27: --doctor --json. Human output stays untouched; this builds the
// machine-readable twin over the same DoctorCheck list.
// 1.38: the shared battery behind --doctor and the GUI doctor button.
std::vector<DoctorCheck> collectDoctorChecks();
std::string doctorJson(const std::vector<DoctorCheck>& checks);

// 1.87: anti-cheat process and service names. Pure, tested.
bool isAntiCheatName(const std::string& name);
// 1.87: running anti-cheat processes and services ("EasyAntiCheat (service)").
// Read-only. Empty when none is running.
std::vector<std::string> runningAntiCheatItems();
// 1.87: one-line doctor detail for the anti-cheat check. Pure, tested.
std::string antiCheatDoctorLine(const std::vector<std::string>& running);
// 1.87: security posture read from the registry (VBS, HVCI, Secure Boot, TPM,
// driver blocklist). Read-only.
struct SecurityPosture {
    bool vbs = false;
    bool hvci = false;
    bool secureBoot = false;
    bool tpm = false;
    bool blocklist = false;
    bool blocklistKnown = false;
};
SecurityPosture readSecurityPosture();
// 1.87: one-line security summary for --doctor. Pure, tested.
std::string securityPostureLine(const SecurityPosture& posture);

// 1.26: rotate config. The last spoof timestamp and the optional interval live
// in rotate.txt so --verify and the next run can decide without touching the
// registry. Pure helpers for the scheduling math and the line format.
struct RotateConfig { bool enabled = false; int intervalHours = 0; long long lastEpoch = 0; };
std::string rotateConfigLine(const RotateConfig& c);      // "enabled=1 hours=48 last=1734691200"
bool rotateConfigParse(const std::string& line, RotateConfig& out);
// 1.27: rotate.txt file I/O shared by the CLI and the GUI auto-rotate panel.
// load returns false (with defaults in `out`) when the file does not exist;
// a corrupt line still parses back to defaults via rotateConfigParse.
bool loadRotateConfigFile(RotateConfig& out);
bool saveRotateConfigFile(const RotateConfig& c);
// Pure: true when a rotation is due. Not enabled -> never; bad interval ->
// never (fail closed); otherwise now - last >= interval hours. A last of 0
// (never spoofed under this config) counts as due so the first run happens.
bool rotateDue(const RotateConfig& c, long long nowEpoch);
std::string rotateStatusLine(const RotateConfig& c, long long nowEpoch);
// 1.49: status-bar chip wording for the auto-rotate schedule. Pure.
std::string rotateChipLine(const RotateConfig& c, long long nowEpoch);

// 1.69: auto-rotate that runs on a schedule. The Windows task runs
// "spectre.exe --rotate-run --silent" at logon and every hour; --rotate-run
// only spoofs when rotateDue() says it is time. Pure builders so tests pin the
// task XML and the command line without touching Task Scheduler.
std::string rotateTaskName(); // "SpectreAutoRotate"
std::string rotateTaskCommandLine(const std::string& exePath, const std::string& extraArgs = "");
std::string rotateTaskXml(const std::string& exePath, const std::string& userId,
    const std::string& extraArgs = "");
std::string rotateTaskStatusLine(bool installed); // "installed" | "not installed"
std::string currentExePath();
std::string currentUserSam(); // DOMAIN\User
bool rotateTaskInstalled();
bool installRotateTask(const std::string& extraArgs, std::string& error);
bool removeRotateTask(std::string& error);

// 1.74: temporary spoof. A one-shot logon task runs "spectre.exe --restore
// --silent" at the next logon; --restore removes the task when it finishes.
std::string tempRestoreTaskName(); // "SpectreTempRestore"
std::string tempRestoreTaskCommandLine(const std::string& exePath);
std::string tempRestoreTaskXml(const std::string& exePath, const std::string& userId);
bool tempRestoreTaskInstalled();
bool installTempRestoreTask(std::string& error);
bool removeTempRestoreTask(std::string& error);

// 1.26: named backup profiles. Each slot stores a full copy of backup.json in
// %ProgramData%\Spectreackups\<name>.json with its own sha256 sidecar.
std::string backupProfileDir();
bool backupProfilePath(const std::string& name, std::string& out); // rejects bad names
bool backupProfileSave(const std::string& name, std::string& error);
std::vector<std::string> backupProfileList();
bool backupProfileRestore(const std::string& name, std::string& error);
std::string backupProfileStatusLine(const std::string& name, const std::string& found,
    const std::string& health);

// 1.26: drift verification helpers (pure, for --verify). Compares the audit
// snapshot saved at the last spoof against the current one, per device class.
struct VerifyDrift { std::string device; std::string before; std::string after; };
// Buckets an audit label into a device class: disk, smbios, volume, mac,
// registry, hostname or other. Pure.
std::string verifyDeviceClass(const std::string& label);
// Pure: drift lines between two audits (same rules as auditDiff but bucketed
// per device and ignoring hardware labels a user-mode spoof cannot move).
std::vector<VerifyDrift> verifyDrift(const std::vector<AuditEntry>& before,
    const std::vector<AuditEntry>& after);
std::string verifyLine(const VerifyDrift& d);   // "drift disk0/diskN before -> after"
std::string verifyVerdict(const std::vector<VerifyDrift>& drift);

// 1.26: JSON output helpers. Shared string escaping and a key-value object
// builder so every --json output uses the same quoting rules.
std::string jsonEscape(const std::string& text);
std::string jsonObject(const std::vector<std::pair<std::string, std::string>>& fields);

// 1.24: spoof/restore/clean history log. One line per run, appended to
// %ProgramData%\Spectre\history.log. Pure helpers for formatting/parsing.
struct SpoofHistoryEntry { std::string timestamp; std::string action; std::string profile; std::string seed; };
std::string spoofHistoryLine(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed);
std::vector<SpoofHistoryEntry> parseSpoofHistory(const std::string& text);
// 1.66: cadence stats over the parsed history. "day" is the YYYYMMDD-* prefix
// of each timestamp; a streak is consecutive calendar days with at least one
// run. lastEpoch is the newest run's epoch day (days since 1970-01-01), 0
// when the history is empty. Pure.
struct HistoryStreak {
    int current = 0;
    int longest = 0;
    int active_days = 0;
    long long last_epoch_day = 0;
};
HistoryStreak historyStreak(const std::vector<SpoofHistoryEntry>& entries);
// 1.66: cadence stats over the parsed history. "day" is the YYYYMMDD-* prefix
// of each timestamp; a streak is consecutive calendar days with at least one

// 1.41: restore summary chip line for the GUI: "restored 2 h ago" style
// wording from the restore epoch file (0 = never). Pure.
std::string restoreAgeLine(long long nowEpoch, long long lastEpoch);

// 1.44: click hint for a status chip (empty = no hint). Pure.
std::string chipTipFor(const std::string& chipText);
// 1.60: destructive buttons (restore, clean traces) arm on the first click
// and run only on a second click inside the window. The armed tick is
// GetTickCount64() of the first click; 0 means not armed. A backwards clock
// (now < armed) reads as expired.
bool confirmWindowOpen(unsigned long long armedTick, unsigned long long nowTick, unsigned long long windowMs);
// 1.60: the log line naming the arm: "<action> armed - click again within Ns to run it".
std::string confirmArmLine(const std::string& action, unsigned long long windowMs);

// 1.40: action label for chips and summaries: restore/spoof/verify become
// single words with a stable capitalisation; unknown actions pass through.
std::string historyActionLabel(const std::string& action);

// 1.39: one line of human text summarising the history log for the status
// chips: "3 runs, last: restore 2025-03-02 09:15" or "no runs yet".
std::string historySummaryLine(const std::vector<SpoofHistoryEntry>& entries);

// 1.29: shared history log path (CLI and GUI read the same file).
std::string spoofHistoryPath();

// 1.30: epoch of the last completed verify (0 = never). Every --verify and
// the GUI Verify now stamp %ProgramData%/Spectre/verify-last.txt.
long long lastVerifyEpoch();
// 1.27: --history --json. Stable fields per entry: timestamp, action, profile.
// Same array-in-a-string convention as the 1.26 --json output (jsonObject).
std::string historyJson(const std::vector<SpoofHistoryEntry>& entries);

// 1.28: history as CSV for spreadsheets. Header row first, RFC 4180 quoting
// (a quote inside a field doubles), same field order as historyJson.
std::string historyCsv(const std::vector<SpoofHistoryEntry>& entries);

// 1.32: keep only entries at or after "since" (YYYY-MM-DD or full timestamp).
// Entries whose timestamp fails lexicographic comparison against the prefix
// are dropped; timestamps are zero-padded and sortable, so a string compare
// against the same-width prefix is exact. Pure, tested.
std::vector<SpoofHistoryEntry> historySince(const std::vector<SpoofHistoryEntry>& entries,
    const std::string& since);

// 1.28: parses the audit snapshot --audit-json writes (flat scan over
// "label"/"value" pairs, labels unique). Returns what it could recover; an
// empty result means the snapshot is missing or malformed.
std::vector<AuditEntry> parseAuditSnapshotText(const std::string& text);

// 1.30: machine-readable rotate status. Same fields the human line carries.
// 1.69: taskInstalled adds the Windows task state.
std::string rotateStatusJson(const RotateConfig& c, long long nowEpoch, bool taskInstalled = false);

// 1.30: tone bucket for the GUI verify chip from the last verify epoch:
// 0 muted (never verified), 1 success (under 24 h), 2 warning (older).
int verifyChipTone(long long nowEpoch, long long lastEpoch);

// 1.28: human line for the verify panel: "last verify 2h 5m ago" / "never
// verified". Pure so tests pin the wording.
std::string verifyAgeLine(long long now, long long lastEpoch);
// Appends one capped line to %ProgramData%\Spectre\history.log (real I/O).
void appendSpoofHistory(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed);

} // namespace spectre

