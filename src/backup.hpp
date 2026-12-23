#pragma once

#include "util.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace spectre {

// First-run snapshot of everything the spoofer is about to touch. Every record
// is written once and kept across repeated spoofs, so --restore always returns
// the machine to the values it had before Spectre first ran.
// 1.23: backup integrity. A sidecar file (backup.json.sha256) stores the digest of
// the last backup this tool wrote. A backup whose digest no longer matches is
// reported as tampered/changed and --restore refuses it unless --force is given.
struct BackupHealth {
    bool present = false;
    bool sidecar = false;
    bool verified = false;
    int registry = 0;
    int sectors = 0;
    bool hostname = false;
    bool productId = false;
    std::string created;
    std::string sha256;
    std::string line; // one-line human summary
};

// Pure: health of a backup from its JSON text and the sidecar text (empty when absent).
BackupHealth backupHealth(const std::string& jsonText, const std::string& sidecarText);
// 1.27: health of a named slot (file + sidecar), same rules as the live backup.
// A bad name or a missing file reads as not present, never as verified.
BackupHealth backupSlotHealth(const std::string& name);
// Pure: restore is allowed unless the backup changed and --force was not given.
bool restoreAllowed(bool tampered, bool force);

class Backup {
public:
    nlohmann::json data;
    bool tampered = false; // 1.23: sidecar exists and does not match the file
    std::string actualSha256;

    // Loads the existing backup, or starts a new one.
    bool loadOrCreate();
    bool save() const;
    bool exists() const;
    std::string path() const;
    std::string sidecarPath() const;
    // 1.23: checks backup.json against backup.json.sha256; sets `tampered`.
    bool verifyIntegrity();
    BackupHealth health() const;
    void clearRestored(); // moves the file aside after a successful restore

    bool hasRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value) const;
    void recordRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value);

    bool hasBootSector(const std::wstring& volume) const;
    void recordBootSector(const std::wstring& volume, uint32_t disk, uint64_t offset,
        const std::vector<uint8_t>& sector);

    // 1.80: a subkey that was copied to a new name and removed (HardwareConfig).
    bool hasRenamedKey(const std::wstring& from) const;
    void recordRenamedKey(HKEY root, const std::wstring& from, const std::wstring& to);

    // 1.81: a file that was changed (MachineGuid.txt). Keeps the first bytes.
    bool hasFile(const std::wstring& path) const;
    void recordFile(const std::wstring& path, const std::vector<uint8_t>& bytes);

    void recordHostname(const std::wstring& name);
    bool hasHostname() const;

private:
    static std::string backupPath();
};

} // namespace spectre
