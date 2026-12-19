#include "backup.hpp"

#include <fstream>

namespace spectre {

std::string Backup::backupPath()
{
    return dataDir() + "\\backup.json";
}

bool Backup::loadOrCreate()
{
    const std::string file = backupPath();
    std::ifstream in(file);
    if (in) {
        try {
            in >> data;
        } catch (const std::exception&) {
            data = nlohmann::json::object();
        }
    }
    if (!data.is_object()) data = nlohmann::json::object();
    if (!data.contains("version")) data["version"] = 1;
    if (!data.contains("registry") || !data["registry"].is_array()) data["registry"] = nlohmann::json::array();
    if (!data.contains("boot_sectors") || !data["boot_sectors"].is_array())
        data["boot_sectors"] = nlohmann::json::array();
    if (!data.contains("created")) data["created"] = timestamp();
    return true;
}

bool Backup::save() const
{
    // 1.4: crash-safe write. The JSON goes to backup.json.tmp first and is then
    // moved over backup.json with MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
    // so a crash or a full disk never leaves a half-written backup.
    if (!ensureDir(dataDir())) return false;
    const std::string target = backupPath();
    const std::wstring tmpPath = widen(target + ".tmp");
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << data.dump(2);
        out.flush();
        if (!out.good()) {
            out.close();
            DeleteFileW(tmpPath.c_str());
            return false;
        }
    }
    if (!MoveFileExW(tmpPath.c_str(), widen(target).c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    return true;
}

bool Backup::exists() const
{
    std::ifstream in(backupPath());
    return in.good();
}

std::string Backup::path() const
{
    return backupPath();
}

void Backup::clearRestored()
{
    wchar_t oldPath[MAX_PATH]{};
    MultiByteToWideChar(CP_UTF8, 0, backupPath().c_str(), -1, oldPath, MAX_PATH);
    const std::string archived = dataDir() + "\\backup-restored-" + timestamp() + ".json";
    std::wstring wide = widen(archived);
    MoveFileExW(oldPath, wide.c_str(), MOVEFILE_REPLACE_EXISTING);
    data = nlohmann::json::object();
}

bool Backup::hasRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value) const
{
    const std::string rootText = utf8(rootName(root));
    const std::string pathText = utf8(subkey);
    const std::string valueText = utf8(value);
    for (const auto& entry : data["registry"]) {
        if (entry.value("root", "") == rootText && entry.value("path", "") == pathText
            && entry.value("name", "") == valueText)
            return true;
    }
    return false;
}

void Backup::recordRegistry(HKEY root, const std::wstring& subkey, const std::wstring& value)
{
    if (hasRegistry(root, subkey, value)) return;

    DWORD type = 0;
    std::vector<uint8_t> bytes;
    nlohmann::json entry = {
        { "root", utf8(rootName(root)) },
        { "path", utf8(subkey) },
        { "name", utf8(value) },
        { "type", 0 },
        { "data", "" }
    };
    if (regRead(root, subkey, value, type, bytes)) {
        entry["type"] = static_cast<int>(type);
        entry["data"] = hexEncode(bytes);
    }
    data["registry"].push_back(std::move(entry));
}

bool Backup::hasBootSector(const std::wstring& volume) const
{
    const std::string text = utf8(volume);
    for (const auto& entry : data["boot_sectors"]) {
        if (entry.value("volume", "") == text) return true;
    }
    return false;
}

void Backup::recordBootSector(const std::wstring& volume, uint32_t disk, uint64_t offset,
    const std::vector<uint8_t>& sector)
{
    if (hasBootSector(volume)) return;
    data["boot_sectors"].push_back({
        { "volume", utf8(volume) },
        { "disk", disk },
        { "offset", offset },
        { "sector", hexEncode(sector) }
    });
}

void Backup::recordHostname(const std::wstring& name)
{
    if (!hasHostname()) data["hostname"] = utf8(name);
}

bool Backup::hasHostname() const
{
    return data.contains("hostname") && data["hostname"].is_string() && !data["hostname"].get<std::string>().empty();
}

} // namespace spectre
