#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

// 1.87: reversible clean. --clean --quarantine moves files into
// %ProgramData%\Spectre\quarantine\<id>\files instead of deleting them and
// writes a manifest so --quarantine-restore can put them back.
// 1.89: registry key trees (old USB device keys) are saved as .hiv files
// under <id>\registry and restored with RegRestoreKey.
namespace spectre {

struct QuarantineFile {
    std::string from;
    std::string to;
    uint64_t size = 0;
};

// 1.89: one saved registry key tree. path is "HKLM\SYSTEM\..." and to is
// "registry\key-1.hiv" (relative to the session folder).
struct QuarantineKey {
    std::string path;
    std::string to;
};

struct QuarantineEntry {
    std::string id;
    std::string created;
    int files = 0;
    int keys = 0;
    uint64_t bytes = 0;
};

// Quarantine folder: <data dir>\quarantine.
std::string quarantineRoot();
// True when id is 8-32 chars of digits, '-' or '_' and has at least one digit.
// Pure, tested.
bool validQuarantineId(const std::string& id);
// New id from an epoch (UTC): YYYYMMDD-HHMMSS. Pure, tested.
std::string quarantineIdForEpoch(long long epoch);
// Relative stored path for an original path: "C:\Users\a\b.txt" ->
// "C\Users\a\b.txt". Pure, tested.
std::string quarantineStoredRel(const std::string& original);
// Full stored path: <root>\<id>\files\<rel>. Pure, tested.
std::string quarantineStoredPath(const std::string& root, const std::string& id, const std::string& original);
// Moves one file into quarantine. Tested.
bool quarantineMoveFile(const std::string& id, const std::string& original, std::string& storedRel,
    uint64_t& size, std::string& error);
// Writes manifest.json for a session. Tested.
bool quarantineWriteManifest(const std::string& id, const std::string& created,
    const std::vector<QuarantineFile>& files, std::string& error,
    const std::vector<QuarantineKey>& keys = {});
// Lists sessions, newest first. Tested.
std::vector<QuarantineEntry> quarantineList();
// One readable line for --quarantine-list. Pure, tested.
std::string quarantineEntryLine(const QuarantineEntry& entry);
// Restores the files and key trees of one session. Tested.
bool quarantineRestore(const std::string& id, std::vector<std::string>& notes, bool dryRun, std::string& error);
// Deletes one session. Tested.
bool quarantineDelete(const std::string& id, std::string& error);

// 1.89: hive file name for saved key number index (1-based):
// "registry\key-1.hiv". Pure, tested.
std::string quarantineKeyHiveRel(int index);
// 1.89: splits "HKLM\SYSTEM\..." into root and subkey. Pure, tested.
bool parseQuarantineKeyPath(const std::string& path, HKEY& root, std::wstring& subkey);
// 1.89: saves one registry key tree into the session folder with RegSaveKey.
// Needs SeBackupPrivilege. Tested.
bool quarantineSaveKeyTree(const std::string& id, const std::string& keyPath, const std::string& hiveRel,
    std::string& error);
// 1.89: restores one saved key tree with RegRestoreKey. Needs SeRestorePrivilege.
// Tested.
bool quarantineRestoreKeyTree(const std::string& id, const std::string& keyPath, const std::string& hiveRel,
    std::string& error);
// 1.89: "2 files", "1 file, 3 keys", "2 keys". Pure, tested.
std::string quarantineMovedText(int files, int keys);

} // namespace spectre
