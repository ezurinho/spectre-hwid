#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

// 1.87: reversible clean. --clean --quarantine moves files into
// %ProgramData%\Spectre\quarantine\<id>\files instead of deleting them and
// writes a manifest so --quarantine-restore can put them back.
namespace spectre {

struct QuarantineFile {
    std::string from;
    std::string to;
    uint64_t size = 0;
};

struct QuarantineEntry {
    std::string id;
    std::string created;
    int files = 0;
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
    const std::vector<QuarantineFile>& files, std::string& error);
// Lists sessions, newest first. Tested.
std::vector<QuarantineEntry> quarantineList();
// One readable line for --quarantine-list. Pure, tested.
std::string quarantineEntryLine(const QuarantineEntry& entry);
// Restores the files of one session. Tested.
bool quarantineRestore(const std::string& id, std::vector<std::string>& notes, bool dryRun, std::string& error);
// Deletes one session. Tested.
bool quarantineDelete(const std::string& id, std::string& error);

} // namespace spectre
