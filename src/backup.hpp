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
class Backup {
public:
    nlohmann::json data;

    // Loads the existing backup, or starts a new one.
    bool loadOrCreate();
    bool save() const;
    bool exists() const;
    std::string path() const;
    void clearRestored(); // moves the file aside after a successful restore

    bool hasRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value) const;
    void recordRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value);

    bool hasBootSector(const std::wstring& volume) const;
    void recordBootSector(const std::wstring& volume, uint32_t disk, uint64_t offset,
        const std::vector<uint8_t>& sector);

    void recordHostname(const std::wstring& name);
    bool hasHostname() const;

private:
    static std::string backupPath();
};

} // namespace spectre
