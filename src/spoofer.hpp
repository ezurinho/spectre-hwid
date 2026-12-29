#pragma once

#include "backup.hpp"
#include "audit.hpp"
#include "quarantine.hpp"

#include <string>
#include <vector>

namespace spectre {

struct SpoofOptions {
    bool registry = true; // MachineGuid, HwProfileGuid, ProductId, SQM, WU client id
    bool smbios = true;   // SMBIOS table in the registry (UUID, board/system/chassis serials)
    bool volume = true;   // NTFS volume serial in the boot sector
    bool mac = true;      // NetworkAddress override per NIC
    bool hostname = false;
    bool traces = false;
    bool dryRun = false;
    bool smbiosProcessorId = false; // 1.8: opt-in only; random CPUID disagrees with the live CPU (F5)
    bool efi = true;          // 1.9: registry-cached EFI variables (boot order / vendor ids)
    bool cleanCaches = true;  // 1.9: launcher caches (Ubisoft / Riot / Epic / Discord / Xbox)
    bool newIdentity = false; // 1.11: rotate the stable identity seed instead of reusing it
    bool tuneBounds = false;  // 1.16: widen BIOS date/year bounds so the spoofed date looks native
    bool guard = false;       // 1.19: guard mode, rotates the identity seed on every spoof
    bool allowSystemVolume = false; // 1.70: opt-in raw write to the running Windows volume
    bool temporary = false; // 1.74: install a one-shot logon task that restores the backup
    bool edid = true;       // 1.77: monitor EDID serial in the registry cache
    bool force = false;     // 1.87: run even when an anti-cheat process or service is running
    std::string runCommand; // 1.92: --run <exe>: start this app after the spoof, restore when it exits
};

struct SpoofReport {
    std::vector<std::string> applied;
    std::vector<std::string> skipped;
    std::vector<std::string> failed;
    bool ok() const { return failed.empty(); }
};

SpoofReport runSpoof(const SpoofOptions& options, Backup& backup);
SpoofReport runRestore(Backup& backup);

// 1.92: records the original value, then writes the new one. Tested.
bool writeRegValue(Backup& backup, HKEY root, const std::wstring& path, const std::wstring& name,
    DWORD type, const std::vector<uint8_t>& data, bool dryRun);
// 1.92: renames a registry value keeping its type and data. Records the old
// value and the new name so --restore puts both back. Tested.
bool renameRegValue(Backup& backup, HKEY root, const std::wstring& path, const std::wstring& oldName,
    const std::wstring& newName, DWORD type, const std::vector<uint8_t>& data, bool dryRun);
// 1.92: writes the saved registry values back (type 0 deletes the value). Tested.
void restoreRegistry(Backup& backup, SpoofReport& report);

// 1.69: --restore --dry-run. Compares the backup with the current values and
// reports what restore would change. Reads only, writes nothing.
SpoofReport previewRestore(Backup& backup);
// 1.69: short readable form of a backup value for the restore preview.
std::string restoreValuePreview(DWORD type, const std::vector<uint8_t>& bytes);

// 1.11: stable identity seed persisted in %ProgramData%\Spectre\identity.seed.
// Every spoof reuses the same seed so all derived anchors (GUIDs, serials, MACs,
// CHIDs, EFI ids) stay consistent run after run; --new-identity rotates it and
// --restore deletes it.
std::string identitySeedPath();
uint64_t loadOrCreateIdentitySeed(bool rotate, bool* created = nullptr);
void clearIdentitySeed();
// 1.14: portable identity bundle: export writes the seed (+ version/timestamp)
// to a file; import validates the 16-hex seed and replaces the local one.
bool exportIdentityBundle(const std::string& path, std::string& error);
bool importIdentityBundle(const std::string& path, std::string& error);
// 1.85: parse a 16-char hex identity seed (0x prefix allowed, zero rejected).
// Pure, tested.
bool parseIdentitySeedHex(const std::string& text, uint64_t& seed);
// 1.85: store a 16-char hex identity seed as the stable identity. Tested.
bool setIdentitySeedHex(const std::string& text, std::string& error);
// 1.86: named identity seeds (one seed per identity). Names are 1-32 chars:
// letters, digits, '-' and '_'. Pure, tested.
bool validSeedName(const std::string& name);
// 1.86: path of a saved seed slot: <data dir>\seeds\<name>.seed. Pure, tested.
std::string seedSlotPath(const std::string& name);
// 1.86: save the current identity seed under a name. Tested.
bool saveIdentitySeedSlot(const std::string& name, std::string& error);
// 1.86: switch the stable identity to a saved seed. Tested.
bool useIdentitySeedSlot(const std::string& name, std::string& error);
// 1.86: delete a saved seed. Tested.
bool deleteIdentitySeedSlot(const std::string& name, std::string& error);
// 1.86: saved seed names, sorted. Tested.
std::vector<std::string> listIdentitySeedSlots();
// 1.86: hex value of a saved seed; false when it does not exist. Tested.
bool readIdentitySeedSlotHex(const std::string& name, std::string& hex);
// 1.86: current identity seed as 16 hex chars; false when none exists. Tested.
bool currentIdentitySeedHex(std::string& hex);

// 1.70: the drive letter Windows runs from (uppercase, 'C' fallback).
wchar_t systemVolumeLetter();
// 1.70: true when letter is the running Windows volume (case-insensitive).
bool isSystemVolumeLetter(wchar_t letter, wchar_t systemLetter);
// 1.70: empty when the write is allowed; otherwise the skip note.
std::string volumeGuardNote(wchar_t letter, wchar_t systemLetter, bool allow);

// Prints the values a fingerprinter reads first. Read-only.
void printIdentifiers();

// 1.8: read-only audit snapshot of every identifier a fingerprinter reads
// (registry, SMBIOS cache, volume serials, disk storage descriptors, NIC
// overrides, hostname, CHIDs). No elevation required; nothing is written.
std::vector<AuditEntry> collectAudit();

// 1.83: --clean categories. Pick what to clear with --clean --only files,registry.
// 1.85: caches adds the launcher and browser caches.
constexpr unsigned kCleanFiles = 1u;
constexpr unsigned kCleanRegistry = 2u;
constexpr unsigned kCleanNetwork = 4u;
constexpr unsigned kCleanLogs = 8u;
constexpr unsigned kCleanCaches = 16u;
// 1.94: anticheat is a focus category: only anti-cheat traces (EAC, BattlEye,
// Vanguard, EA AC, Fortnite, Call of Duty, VALORANT, Epic). Not in kCleanAll.
constexpr unsigned kCleanAntiCheat = 32u;
constexpr unsigned kCleanAll = kCleanFiles | kCleanRegistry | kCleanNetwork | kCleanLogs | kCleanCaches;

// 1.83: parse a --clean --only list (files, registry, network, logs, caches, anticheat, all). Pure, tested.
unsigned parseCleanCategories(const std::string& list, bool& valid);
// 1.83: readable list for the --clean --only line. Pure, tested.
std::string cleanCategoryList(unsigned categories);
// 1.86: --clean --json machine output. Pure, tested.
// 1.87: quarantineId adds "quarantine":"<id>" when files were moved there.
std::string cleanJson(bool dryRun, unsigned categories, int removed, const std::vector<std::string>& notes,
    const std::string& quarantineId = "");

// 1.87: optional quarantine sink for --clean --quarantine.
struct CleanQuarantine {
    bool active = false;
    std::string id;
    std::string created;
    std::vector<QuarantineFile> files;
    std::vector<QuarantineKey> keys; // 1.89: saved registry key trees
    int moved = 0;
    int failed = 0;
};

// Clears common local traces (temp files, prefetch, DNS/ARP caches, RDP MRU).
// 1.79: dryRun counts what would be removed and deletes nothing.
// 1.83: categories picks what to clear (kCleanAll by default).
// 1.87: allUsers also clears file traces of other user profiles; quarantine
// moves files to the quarantine folder instead of deleting them; displayCache
// also clears the monitor display cache keys. quarantineId receives the
// session id when files were moved.
// 1.88: allUsers also loads the other user registry hives (NTUSER.DAT) and
// clears their per-user trace keys.
// 1.89: usbHistory also clears old USB device history (connected devices stay);
// rebootDelete also deletes locked traces (Amcache, SRUM) on the next reboot.
// 1.90: deviceHistory clears old USB, HID and Bluetooth device history (the
// old usbHistory flag is the same switch); eventLogs clears the trace event
// log channels (never Security).
int cleanTraces(std::vector<std::string>& notes, bool dryRun = false, unsigned categories = kCleanAll,
    bool allUsers = false, bool quarantine = false, bool displayCache = false,
    std::string* quarantineId = nullptr, bool deviceHistory = false, bool rebootDelete = false,
    bool eventLogs = false);

// 1.87: other user profile names (skips the current user and system profiles).
// Pure, tested.
std::vector<std::string> otherUserProfileNames(const std::vector<std::string>& names,
    const std::string& currentUser);
// 1.87: folders of one user profile that --clean --all-users clears. Pure, tested.
std::vector<std::string> otherUserTraceDirs(const std::string& profileDir);
// 1.87: cache folders of one user profile (--clean --only caches --all-users).
// Pure, tested.
std::vector<std::string> otherUserCacheDirs(const std::string& profileDir);
// 1.87: files of one user profile that --clean --all-users removes. Pure, tested.
std::vector<std::string> otherUserTraceFiles(const std::string& profileDir);
// 1.87: other user profile folders under usersRoot. Read-only. Tested.
std::vector<std::string> otherUserProfileDirs(const std::string& usersRoot, const std::string& currentUser);
// 1.88: users folder from the current profile path (C:\Users\me -> C:\Users).
// Falls back to C:\Users. Pure, tested.
std::string usersRootFromProfile(const std::string& userProfile);
// 1.88: registry hive file of one user profile: <profileDir>\NTUSER.DAT. Pure, tested.
std::string otherUserHivePath(const std::string& profileDir);
// 1.88: temporary key name under HKEY_USERS while a profile hive is loaded:
// "SpectreOther_" + letters, digits and '_' only, max 32 chars. Pure, tested.
std::string otherUserHiveKeyName(const std::string& profileName);
// 1.87: monitor display cache keys under HKLM (GraphicsDrivers Configuration,
// Connectivity, ScaleFactors). --clean --display-cache clears their subkeys.
// 1.89: MonitorDataStore holds per-monitor serial keys (HDR / color settings).
// Pure, tested.
std::vector<std::wstring> displayCacheTargets();

// 1.90: registry roots of the device history: Enum\USB, Enum\USBSTOR, Enum\HID,
// Enum\BTHENUM, Enum\BTHLE and Enum\BTHLEDevice. 1.91: Enum\SCSI. Pure, tested.
std::vector<std::wstring> deviceHistoryRoots();
// 1.90: true when the device instance is connected right now (CM API).
// Tested with a missing id.
bool deviceInstancePresent(const std::wstring& instanceId);
// 1.90: true when a paired Bluetooth MAC is in the present instance list.
// Pure, tested.
bool bluetoothMacPresent(const std::wstring& mac, const std::vector<std::wstring>& presentInstances);
// 1.90: "1 old device" / "34 old devices" / "" for the audit line. Pure, tested.
std::string deviceHistoryCountText(int stale);
// 1.90: note line for --clean --device-history. Pure, tested.
std::string deviceHistoryNote(int stale, bool dryRun, bool quarantine);
// 1.90: old device counts per family. 1.91: storage history (old SCSI disks
// and old STORAGE\Volume instances). Read-only.
int scanUsbHistory();
int scanHidHistory();
int scanBluetoothHistory();
int scanStorageHistory();
int scanDeviceHistory();
// 1.90: removes old device keys (USB, HID, Bluetooth) and old paired Bluetooth
// devices / link keys. 1.91: old SCSI disks and old volume instances.
// Connected devices stay. With quarantine each removed key tree is saved as a
// .hiv file first.
int cleanDeviceHistory(std::vector<std::string>& notes, bool dryRun, CleanQuarantine* q);

// 1.91: Windows Global Device Identifier (GDID) helpers. LID is 16 hex chars
// with a 0018 prefix (device PUID). Pure, tested.
bool isGdidHex(const std::string& text);
std::string randomGdidLike(const std::string& old);
// 1.91: count of DeviceId values under IdentityCRL\Immersive\production\Token.
// Read-only.
int scanGdidTokens();
// 1.92: GDID Property value names (one value per GDID). Read-only.
std::vector<std::string> gdidPropertyNames();
int scanGdidProperties();
// 1.92: machine GDID LID copy (HKEY_USERS .DEFAULT or S-1-5-18). Read-only.
std::string readGdidMachineLid();
// 1.92: count of GDID NegativeCache subkeys and DeviceIdentities log subkeys.
// Read-only.
int scanGdidNegativeCache();
int scanGdidDeviceLogs();
// 1.97: GDID ValidDeviceId copies under DeviceIdentities\production\<SID>
// in HKEY_USERS .DEFAULT and S-1-5-18. Read-only.
struct GdidValidDeviceIdCopy {
    std::string hive;
    std::string sid;
    std::string value;
};
std::vector<GdidValidDeviceIdCopy> gdidValidDeviceIdCopies();
// 1.98: OneSettings QueryParameters deviceid copies (all subkeys of the
// OneSettings trees). Each copy holds the same Windows device id as SQM
// MachineId. Read-only.
struct OneSettingsDeviceIdCopy {
    std::wstring path;
    std::wstring name;
    std::string value;
};
std::vector<OneSettingsDeviceIdCopy> oneSettingsDeviceIdCopies();
// 1.97: WPP tracing control GUIDs under CurrentVersion\Tracing. Pure, tested.
struct TracingGuidTarget {
    const wchar_t* path;
    const char* label;
    const char* group;
};
std::vector<TracingGuidTarget> tracingGuidTargets();
// 1.97: hostname mirror values written with the hostname spoof. Pure, tested.
struct HostnameMirrorTarget {
    HKEY root;
    const wchar_t* path;
    const wchar_t* name;
    const char* label;
};
std::vector<HostnameMirrorTarget> hostnameMirrorTargets();
// 1.92: --spoof --run note lines. Pure, tested.
std::string runStartNote(const std::string& command);
std::string runTargetNote(const std::string& command, bool dryRun);
// 1.93: --clean --run note lines. Pure, tested.
std::string cleanRunNote(const std::string& command, bool dryRun);

// 1.90: trace event log channels that --clean --event-logs clears. Pure, tested.
std::vector<std::wstring> eventLogTraceChannels();
// 1.90: log file name of a channel: / becomes %4, plus .evtx. Pure, tested.
std::wstring eventLogFileName(const std::wstring& channel);
// 1.90: note line for --clean --event-logs. Pure, tested.
std::string eventLogNote(int channels, uint64_t bytes, int failed, bool dryRun);
// 1.90: count and size of the trace event log files on this PC. Read-only.
int countEventLogFiles(uint64_t& bytes);
// 1.90: clears the trace event log channels (EvtClearLog). Never Security.
int cleanEventLogs(std::vector<std::string>& notes, bool dryRun, bool includeSystemLogs);

// 1.90: browser cache folders (Edge, Chrome, Brave, Opera, Vivaldi, Chromium,
// Firefox). Read-only.
std::vector<std::string> browserCacheDirs(const std::string& localAppData, const std::string& appData);
// 1.91: launcher web cache and log folders (Steam, Battle.net, EA, Origin,
// GOG, Rockstar, Xbox app, Ubisoft). Read-only.
std::vector<std::string> launcherWebCacheDirs(const std::string& localAppData, const std::string& appData);
// 1.90: Firefox crash dump folders of the current user. Read-only.
std::vector<std::string> firefoxCrashDirs(const std::string& appData);
// 1.90: true for the AppCompat inventory DB files (DeviceCensus.db, Inventory*.db).
// Pure, tested.
bool isAppCompatInventoryFile(const std::string& name);
// 1.90: last logged-on user values under Authentication\LogonUI. Pure, tested.
std::vector<std::wstring> logonUiTraceValues();
// 1.90: count of LogonUI last-user values and SessionData subkeys. Read-only.
int scanLogonUiTrace();

// 1.89: files that --clean --reboot-delete deletes now or schedules for the
// next reboot (Amcache.hve and its logs, SRUM database and logs). Pure, tested.
std::vector<std::string> rebootDeleteTargets();
// 1.89: true for the SRUM files in C:\Windows\System32\sru. Pure, tested.
bool isSruTraceFile(const std::string& name);
// 1.89: "1 file, 7 MB" / "12 files, 36 MB" / "". Pure, tested.
std::string traceSizeText(int files, uint64_t bytes);
// 1.89: registers a file for deletion at the next reboot
// (MoveFileEx MOVEFILE_DELAY_UNTIL_REBOOT). Needs an elevated prompt.
bool scheduleDeleteOnReboot(const std::string& path);
// 1.89: note line for --clean --reboot-delete. Pure, tested.
std::string lockedTracesNote(int deleted, int scheduled, int failed, bool dryRun);

// 1.82: files that --clean removes: PowerShell history and setupapi logs.
// Each entry is { label, path }. Pure, tested.
std::vector<std::pair<std::string, std::string>> traceFileTargets(const std::string& appdata);
// 1.83: extra trace files: the old icon cache and RecentFileCache.bcf.
// 1.85: kernel memory dump. Pure, tested.
std::vector<std::pair<std::string, std::string>> traceSystemFiles(const std::string& localAppData);
// 1.83: folders that --clean clears, built from the env paths. Pure, tested.
std::vector<std::string> traceDirTargets(const std::string& temp, const std::string& local,
    const std::string& appdata, const std::string& programData);
// 1.94: LocalLow folder next to LocalAppData (CryptnetUrlCache). Pure, tested.
std::string localLowFromLocal(const std::string& localAppData);
// 1.94: Fortnite Saved\webcache* folders (webcache_7727 and WebCache). Read-only. Tested.
std::vector<std::string> fortniteWebCacheDirs(const std::string& savedDir);
// 1.95: Epic Games Launcher Saved\DeviceIdCache* folders. Read-only. Tested.
std::vector<std::string> epicDeviceIdCacheDirs(const std::string& localAppData);
// 1.95: Epic Games Launcher Saved\webcache* folders. Read-only. Tested.
std::vector<std::string> epicWebCacheDirs(const std::string& localAppData);
// 1.95: Xbox package cache folders (GamingServices, Game Bar overlay, Xbox app). Pure, tested.
std::vector<std::string> xboxCacheDirs(const std::string& localAppData);
// 1.95: Battle.net Agent log folders under ProgramData. Read-only. Tested.
std::vector<std::string> battleNetAgentLogDirs(const std::string& programData);
// 1.95: Windows Diagnosis store files (EventStore.db* and events*.rbs) under
// ProgramData\Microsoft\Diagnosis. Read-only. Tested.
std::vector<std::string> diagnosisStoreFiles(const std::string& programData);
// 1.94: Activision crash_reports folders under LocalAppData\Activision. Read-only. Tested.
std::vector<std::string> activisionCrashDirs(const std::string& localAppData);
// 1.94: anti-cheat trace folders (EAC, BattlEye, Vanguard, EA AC, Fortnite,
// Call of Duty, VALORANT, Epic). Pure, tested.
std::vector<std::string> antiCheatTraceDirs(const std::string& localAppData, const std::string& appData,
    const std::string& programData);
// 1.94: anti-cheat trace folders of one other user profile. Pure, tested.
std::vector<std::string> otherUserAntiCheatDirs(const std::string& profileDir);

// 1.84: registry trace targets that --clean clears. kTraceValues clears every
// value, kTraceMru keeps the MRU list headers, kTraceTree deletes the key tree,
// kTraceValue deletes one named value. 1.86: kTraceSubkeys deletes the subkeys
// and keeps the key itself.
enum TraceRegKind { kTraceValues = 0, kTraceMru = 1, kTraceTree = 2, kTraceValue = 3, kTraceSubkeys = 4 };
struct TraceRegTarget {
    const char* label;
    HKEY root;
    const wchar_t* path;
    TraceRegKind kind;
    const wchar_t* value;
};
// 1.84: Taskband, Search history, GameDVR, AppCompatFlags Layers, DiagTrack
// event log state and the old Explorer MRU keys. 1.85: EAC registry values.
// 1.86: app toasts, StreamMRU, Search recent apps, ReadyBoost and portable
// devices. 1.88: autoplay handlers and TrayNotify. Pure, tested.
std::vector<TraceRegTarget> traceRegistryTargets();
// 1.94: anti-cheat registry trace targets (EAC keys, HKLM + HKCU). Pure, tested.
std::vector<TraceRegTarget> antiCheatRegistryTargets();

// 1.9: clears game launcher caches (Ubisoft, Riot, Epic, Discord, Xbox) that
// cache machine ids. Returns files removed; notes gets one line per entry.
// 1.79: dryRun counts what would be removed and deletes nothing.
// 1.87: quarantine moves files to the quarantine folder instead of deleting.
int cleanLauncherCaches(std::vector<std::string>& notes, bool dryRun = false,
    CleanQuarantine* quarantine = nullptr);

// 1.90: clears browser caches (Edge, Chrome, Brave, Opera, Vivaldi, Chromium,
// Firefox). 1.91: also launcher web caches and logs. Only with traces or
// --clean caches, not with a plain spoof.
int cleanBrowserCaches(std::vector<std::string>& notes, bool dryRun = false,
    CleanQuarantine* quarantine = nullptr);

// 1.9: builder for the Dhcpv6DUID binary blob (14 bytes, DUID-LLT style).
std::vector<uint8_t> randomDuids(size_t size);

// 1.16: BIOS date bounds (year, month, day) clamped to a plausible PC lifetime.
// Random BIOSReleaseDate on a machine whose original date is 2025 looks staged;
// this keeps the spoofed date within +-3 years of the original.
void applyBoundsTune(int originalYear, int originalMonth, int originalDay,
    int& year, int& month, int& day);

// 1.75: new BIOS release date "MM/DD/YYYY" from two random bytes. Same range
// as before (2020..2025); tuneBounds keeps it within +-3 years of the original.
// Pure, tested.
std::string randomBiosDate(const std::string& original, uint8_t r0, uint8_t r1, bool tuneBounds);

} // namespace spectre
