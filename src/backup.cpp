#include "backup.hpp"

#include "selfupdate.hpp"

#include <fstream>

namespace {
std::string readTextFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::string();
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
std::string firstToken(const std::string& text)
{
    std::string out;
    for (char c : text) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!out.empty()) break;
            continue;
        }
        out.push_back(c);
    }
    return out;
}
} // namespace

namespace spectre {

std::string Backup::backupPath()
{
    return dataDir() + "\\backup.json";
}

BackupHealth backupHealth(const std::string& jsonText, const std::string& sidecarText)
{
    BackupHealth h;
    h.present = !jsonText.empty();
    const std::string expected = firstToken(sidecarText);
    h.sidecar = !expected.empty();
    if (!h.present) {
        h.line = "no backup yet";
        return h;
    }
    h.sha256 = sha256Hex(jsonText);
    h.verified = h.sidecar && h.sha256 == expected;
    if (h.sidecar && !h.verified) {
        // A edited/corrupted file must read as CHANGED before any parse error.
        h.line = "CHANGED since it was written (sha256 mismatch) - restore needs --force";
        return h;
    }
    try {
        const nlohmann::json j = nlohmann::json::parse(jsonText);
        if (j.is_object()) {
            if (j.contains("registry") && j["registry"].is_array())
                h.registry = static_cast<int>(j["registry"].size());
            if (j.contains("boot_sectors") && j["boot_sectors"].is_array())
                h.sectors = static_cast<int>(j["boot_sectors"].size());
            h.hostname = j.contains("hostname") && j["hostname"].is_string();
            for (const auto& e : j.value("registry", nlohmann::json::array())) {
                if (e.value("name", "") == "DigitalProductId") h.productId = true;
            }
            h.created = j.value("created", "");
        }
    } catch (const std::exception&) {
        h.line = "backup file is not valid JSON";
        return h;
    }
    if (h.verified) {
        h.line = "verified " + h.sha256.substr(0, 12) + ".. - " + std::to_string(h.registry)
            + " registry, " + std::to_string(h.sectors) + " boot sector";
        if (h.sectors != 1) h.line += "s";
    } else if (h.sidecar) {
        h.line = "CHANGED since it was written (sha256 mismatch) - restore needs --force";
    } else {
        h.line = "no checksum file - integrity unverified (" + h.sha256.substr(0, 12) + "..)";
    }
    return h;
}

bool restoreAllowed(bool tampered, bool force)
{
    return !tampered || force;
}

// 1.27: slot integrity marker for the GUI panel. Reads the slot file and its
// sidecar and applies the exact same rules as backupHealth on the live backup,
// so a slot that reads verified here is one --restore would accept.
BackupHealth backupSlotHealth(const std::string& name)
{
    BackupHealth missing;
    std::string target;
    if (!backupProfilePath(name, target)) {
        missing.line = "bad slot name";
        return missing;
    }
    BackupHealth health = backupHealth(readTextFile(target), readTextFile(target + ".sha256"));
    if (!health.present) health.line = "no slot saved yet";
    return health;
}

std::string Backup::sidecarPath() const
{
    return backupPath() + ".sha256";
}

bool Backup::verifyIntegrity()
{
    tampered = false;
    const std::string text = readTextFile(backupPath());
    actualSha256 = text.empty() ? std::string() : sha256Hex(text);
    const std::string expected = firstToken(readTextFile(sidecarPath()));
    if (expected.empty()) return true; // legacy backup without sidecar: allowed
    if (actualSha256 != expected) {
        tampered = true;
        return false;
    }
    return true;
}

BackupHealth Backup::health() const
{
    return backupHealth(readTextFile(backupPath()), readTextFile(sidecarPath()));
}

bool Backup::loadOrCreate()
{
    const std::string file = backupPath();
    verifyIntegrity();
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
    if (!data.contains("renamed_keys") || !data["renamed_keys"].is_array())
        data["renamed_keys"] = nlohmann::json::array();
    if (!data.contains("files") || !data["files"].is_array())
        data["files"] = nlohmann::json::array();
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
    // 1.23: sidecar digest of the exact bytes written, moved atomically too.
    const std::string digest = sha256Hex(readTextFile(target));
    if (!digest.empty()) {
        const std::wstring shaTmp = widen(sidecarPath() + ".tmp");
        {
            std::ofstream out(shaTmp, std::ios::binary | std::ios::trunc);
            if (out) {
                out << digest << "  backup.json\n";
                out.flush();
            }
        }
        MoveFileExW(shaTmp.c_str(), widen(sidecarPath()).c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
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

bool Backup::hasRenamedKey(const std::wstring& from) const
{
    if (!data.contains("renamed_keys") || !data["renamed_keys"].is_array()) return false;
    const std::string fromText = utf8(from);
    for (const auto& entry : data["renamed_keys"]) {
        if (entry.value("from", "") == fromText) return true;
    }
    return false;
}

void Backup::recordRenamedKey(HKEY root, const std::wstring& from, const std::wstring& to)
{
    if (hasRenamedKey(from)) return;
    if (!data.contains("renamed_keys") || !data["renamed_keys"].is_array())
        data["renamed_keys"] = nlohmann::json::array();
    data["renamed_keys"].push_back({
        { "root", utf8(rootName(root)) },
        { "from", utf8(from) },
        { "to", utf8(to) }
    });
}

bool Backup::hasFile(const std::wstring& path) const
{
    if (!data.contains("files") || !data["files"].is_array()) return false;
    const std::string pathText = utf8(path);
    for (const auto& entry : data["files"]) {
        if (entry.value("path", "") == pathText) return true;
    }
    return false;
}

void Backup::recordFile(const std::wstring& path, const std::vector<uint8_t>& bytes)
{
    if (hasFile(path)) return;
    if (!data.contains("files") || !data["files"].is_array())
        data["files"] = nlohmann::json::array();
    data["files"].push_back({
        { "path", utf8(path) },
        { "data", hexEncode(bytes) }
    });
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
