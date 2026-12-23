#include "quarantine.hpp"

#include "util.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace spectre {

namespace {

std::string manifestPath(const std::string& id)
{
    return quarantineRoot() + "\\" + id + "\\manifest.json";
}

bool readManifest(const std::string& id, nlohmann::json& out, std::string& error)
{
    const std::string path = manifestPath(id);
    std::ifstream in(widen(path), std::ios::binary);
    if (!in) {
        error = "quarantine " + id + " not found";
        return false;
    }
    try {
        in >> out;
    } catch (...) {
        error = "quarantine " + id + " manifest is not valid JSON";
        return false;
    }
    if (!out.is_object() || !out.contains("files") || !out["files"].is_array()) {
        error = "quarantine " + id + " manifest has no file list";
        return false;
    }
    return true;
}

bool moveFile(const std::string& from, const std::string& to, std::string& error)
{
    std::error_code ec;
    const std::filesystem::path src = std::filesystem::path(widen(from));
    const std::filesystem::path dst = std::filesystem::path(widen(to));
    std::filesystem::create_directories(dst.parent_path(), ec);
    if (ec) {
        error = "cannot create folder: " + ec.message();
        return false;
    }
    ec.clear();
    std::filesystem::rename(src, dst, ec);
    if (!ec) return true;
    ec.clear();
    std::filesystem::copy_file(src, dst, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        error = "move failed: " + ec.message();
        return false;
    }
    std::error_code removeEc;
    std::filesystem::remove(src, removeEc);
    return true;
}

} // namespace

std::string quarantineRoot()
{
    return dataDir() + "\\quarantine";
}

bool validQuarantineId(const std::string& id)
{
    if (id.size() < 8 || id.size() > 32) return false;
    bool hasDigit = false;
    for (char c : id) {
        if (c >= '0' && c <= '9') { hasDigit = true; continue; }
        if (c == '-' || c == '_') continue;
        return false;
    }
    return hasDigit;
}

std::string quarantineIdForEpoch(long long epoch)
{
    const std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
    gmtime_s(&tm, &t);
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d-%02d%02d%02d",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

std::string quarantineStoredRel(const std::string& original)
{
    std::string rel;
    size_t start = 0;
    while (start <= original.size()) {
        size_t end = original.find_first_of("\\/", start);
        if (end == std::string::npos) end = original.size();
        std::string part = original.substr(start, end - start);
        if (!part.empty() && part != ".") {
            if (part == "..") part = "_up_";
            if (!part.empty() && part.back() == ':') part.pop_back();
            if (!part.empty()) {
                if (!rel.empty()) rel += '\\';
                rel += part;
            }
        }
        if (end == original.size()) break;
        start = end + 1;
    }
    return rel;
}

std::string quarantineStoredPath(const std::string& root, const std::string& id, const std::string& original)
{
    return root + "\\" + id + "\\files\\" + quarantineStoredRel(original);
}

bool quarantineMoveFile(const std::string& id, const std::string& original, std::string& storedRel,
    uint64_t& size, std::string& error)
{
    if (!validQuarantineId(id)) {
        error = "bad quarantine id";
        return false;
    }
    storedRel = quarantineStoredRel(original);
    if (storedRel.empty()) {
        error = "empty path";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path src = std::filesystem::path(widen(original));
    size = std::filesystem::is_regular_file(src, ec) ? static_cast<uint64_t>(std::filesystem::file_size(src, ec)) : 0;
    const std::string full = quarantineStoredPath(quarantineRoot(), id, original);
    return moveFile(original, full, error);
}

bool quarantineWriteManifest(const std::string& id, const std::string& created,
    const std::vector<QuarantineFile>& files, std::string& error)
{
    if (!validQuarantineId(id)) {
        error = "bad quarantine id";
        return false;
    }
    nlohmann::json doc;
    doc["version"] = 1;
    doc["id"] = id;
    doc["created"] = created;
    doc["files"] = nlohmann::json::array();
    for (const QuarantineFile& file : files) {
        doc["files"].push_back({ {"from", file.from}, {"to", file.to}, {"size", file.size} });
    }
    const std::string path = manifestPath(id);
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(widen(tmp), std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot write " + tmp;
            return false;
        }
        out << doc.dump(2);
    }
    std::error_code ec;
    std::filesystem::rename(std::filesystem::path(widen(tmp)), std::filesystem::path(widen(path)), ec);
    if (ec) {
        std::filesystem::remove(std::filesystem::path(widen(tmp)), ec);
        error = "cannot write " + path;
        return false;
    }
    return true;
}

std::vector<QuarantineEntry> quarantineList()
{
    std::vector<QuarantineEntry> entries;
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(quarantineRoot()));
    if (!std::filesystem::exists(root, ec)) return entries;
    for (const auto& dir : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (!dir.is_directory(ec)) continue;
        const std::string id = utf8(dir.path().filename().wstring());
        if (!validQuarantineId(id)) continue;
        nlohmann::json doc;
        std::string error;
        if (!readManifest(id, doc, error)) continue;
        QuarantineEntry entry;
        entry.id = id;
        entry.created = doc.value("created", "");
        for (const auto& file : doc["files"]) {
            ++entry.files;
            entry.bytes += file.value("size", static_cast<uint64_t>(0));
        }
        entries.push_back(entry);
    }
    std::sort(entries.begin(), entries.end(), [](const QuarantineEntry& a, const QuarantineEntry& b) {
        return a.id > b.id;
    });
    return entries;
}

std::string quarantineEntryLine(const QuarantineEntry& entry)
{
    const unsigned long long mb = (entry.bytes + 1024ull * 1024ull - 1) / (1024ull * 1024ull);
    char buf[160]{};
    std::snprintf(buf, sizeof(buf), "%s  %d %s  %llu MB  %s", entry.id.c_str(), entry.files,
        entry.files == 1 ? "file" : "files", mb, entry.created.c_str());
    return buf;
}

bool quarantineRestore(const std::string& id, std::vector<std::string>& notes, bool dryRun, std::string& error)
{
    if (!validQuarantineId(id)) {
        error = "bad quarantine id";
        return false;
    }
    nlohmann::json doc;
    if (!readManifest(id, doc, error)) return false;

    const std::string root = quarantineRoot();
    int restored = 0;
    int kept = 0;
    int missing = 0;
    nlohmann::json remaining = nlohmann::json::array();
    for (const auto& file : doc["files"]) {
        const std::string from = file.value("from", "");
        const std::string to = file.value("to", "");
        if (from.empty() || to.empty()) continue;
        const std::string src = root + "\\" + id + "\\files\\" + to;
        std::error_code ec;
        if (!std::filesystem::exists(std::filesystem::path(widen(src)), ec)) {
            ++missing;
            continue;
        }
        if (std::filesystem::exists(std::filesystem::path(widen(from)), ec)) {
            ++kept;
            remaining.push_back(file);
            continue;
        }
        if (dryRun) {
            ++restored;
            continue;
        }
        std::string moveError;
        if (moveFile(src, from, moveError)) {
            ++restored;
        } else {
            ++kept;
            remaining.push_back(file);
            notes.push_back("quarantine " + id + ": kept " + from + " (" + moveError + ")");
        }
    }
    if (dryRun) {
        notes.push_back("quarantine " + id + ": would restore " + std::to_string(restored) + " files"
            + (kept ? ", " + std::to_string(kept) + " kept (target exists)" : "")
            + (missing ? ", " + std::to_string(missing) + " missing" : ""));
        return true;
    }
    if (remaining.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(root + "\\" + id)), ec);
        notes.push_back("quarantine " + id + ": restored " + std::to_string(restored) + " files");
    } else {
        doc["files"] = remaining;
        std::ofstream out(widen(manifestPath(id)), std::ios::binary | std::ios::trunc);
        if (out) out << doc.dump(2);
        notes.push_back("quarantine " + id + ": restored " + std::to_string(restored) + " files, kept "
            + std::to_string(kept) + " (target exists)");
    }
    if (missing > 0) notes.push_back("quarantine " + id + ": " + std::to_string(missing) + " files missing");
    return true;
}

bool quarantineDelete(const std::string& id, std::string& error)
{
    if (!validQuarantineId(id)) {
        error = "bad quarantine id";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path dir = std::filesystem::path(widen(quarantineRoot() + "\\" + id));
    if (!std::filesystem::exists(dir, ec)) {
        error = "quarantine " + id + " not found";
        return false;
    }
    std::filesystem::remove_all(dir, ec);
    if (ec) {
        error = "cannot delete quarantine " + id + ": " + ec.message();
        return false;
    }
    return true;
}

} // namespace spectre
