#include "config.hpp"
#include "util.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace spectre {

namespace {

SpoofOptions makeOptions(bool registry, bool smbios, bool volume, bool mac,
    bool hostname, bool traces, bool dryRun)
{
    SpoofOptions opt;
    opt.registry = registry;
    opt.smbios = smbios;
    opt.volume = volume;
    opt.mac = mac;
    opt.hostname = hostname;
    opt.traces = traces;
    opt.dryRun = dryRun;
    return opt;
}

std::string lower(std::string text)
{
    for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

std::string trim(const std::string& text)
{
    size_t a = 0;
    size_t b = text.size();
    while (a < b && std::isspace(static_cast<unsigned char>(text[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(text[b - 1]))) --b;
    return text.substr(a, b - a);
}

bool validName(const std::string& name)
{
    if (name.empty() || name.size() > 24) return false;
    for (char c : name) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_')) return false;
    }
    return true;
}

} // namespace

std::string encodeOptions(const SpoofOptions& o)
{
    std::string out;
    out += o.registry ? 'r' : '-';
    out += o.smbios ? 's' : '-';
    out += o.volume ? 'v' : '-';
    out += o.mac ? 'm' : '-';
    out += o.hostname ? 'h' : '-';
    out += o.traces ? 't' : '-';
    out += o.cleanCaches ? 'c' : '-';
    out += o.efi ? 'e' : '-';
    return out;
}

SpoofOptions decodeOptions(const std::string& text, bool& ok)
{
    // 1.9: 8-char form adds caches (c) and efi (e); 6-char old profiles still load.
    ok = text.size() == 6 || text.size() == 8;
    if (!ok) return SpoofOptions{};
    const char* chars = text.c_str();
    const char* pattern = "rsvmhtce";
    for (size_t i = 0; i < text.size(); ++i) {
        if (chars[i] != '-' && chars[i] != pattern[i]) { ok = false; return SpoofOptions{}; }
    }
    auto on = [&](int i, char flag) { return text.size() > static_cast<size_t>(i) && chars[i] == flag; };
    SpoofOptions out = makeOptions(on(0, 'r'), on(1, 's'), on(2, 'v'), on(3, 'm'),
        on(4, 'h'), on(5, 't'), false);
    out.cleanCaches = text.size() == 8 ? on(6, 'c') : true;
    out.efi = text.size() == 8 ? on(7, 'e') : true;
    return out;
}

std::vector<ProfileEntry> builtinProfiles()
{
    return {
        {"full", "registry + SMBIOS + volume + MAC + hostname + traces",
            makeOptions(true, true, true, true, true, true, false), false},
        {"quick", "registry + MAC + volume (no SMBIOS, no traces)",
            makeOptions(true, false, true, true, false, false, false), false},
        {"stealth", "registry + SMBIOS + volume + MAC + traces, keeps hostname",
            makeOptions(true, true, true, true, false, true, false), false},
    };
}

std::string profilesPath()
{
    return dataDir() + "\\profiles.txt";
}

std::vector<ProfileEntry> loadProfiles()
{
    std::vector<ProfileEntry> out = builtinProfiles();
    std::ifstream in(profilesPath());
    if (!in) return out;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream parts(line);
        std::string name;
        std::string flags;
        std::getline(parts, name, '|');
        std::getline(parts, flags, '|');
        std::string description;
        std::getline(parts, description);
        name = trim(name);
        flags = trim(flags);
        if (!validName(name)) continue;
        bool builtin = false;
        for (const auto& entry : out) {
            if (entry.name == name) { builtin = true; break; }
        }
        if (builtin) continue;
        bool ok = false;
        SpoofOptions opt = decodeOptions(flags, ok);
        if (!ok) continue;
        out.push_back({name, trim(description), opt, true});
    }
    return out;
}

const ProfileEntry* findProfile(const std::string& name)
{
    static std::vector<ProfileEntry> cache;
    cache = loadProfiles();
    const std::string key = lower(name);
    for (const auto& entry : cache) {
        if (lower(entry.name) == key) return &entry;
    }
    return nullptr;
}

bool saveCustomProfile(const std::string& name, const std::string& description,
    const SpoofOptions& options, std::string& error)
{
    if (!validName(name)) {
        error = "profile name must be 1-24 letters, digits, - or _";
        return false;
    }
    for (const auto& entry : builtinProfiles()) {
        if (lower(entry.name) == lower(name)) {
            error = "profile name is reserved (built-in)";
            return false;
        }
    }
    std::string kept;
    {
        std::ifstream in(profilesPath());
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            const size_t bar = line.find('|');
            if (bar != std::string::npos && lower(trim(line.substr(0, bar))) == lower(name)) continue;
            kept += line + "\n";
        }
    }
    ensureDir(dataDir());
    kept += name + "|" + encodeOptions(options) + "|" + description + "\n";
    std::ofstream out(profilesPath(), std::ios::binary | std::ios::trunc);
    if (!out) {
        error = "cannot write " + profilesPath();
        return false;
    }
    out << "# name|rsvmht|description\n" << kept;
    return static_cast<bool>(out);
}

bool removeCustomProfile(const std::string& name, std::string& error)
{
    for (const auto& entry : builtinProfiles()) {
        if (lower(entry.name) == lower(name)) {
            error = "built-in profile cannot be removed";
            return false;
        }
    }
    std::ifstream in(profilesPath());
    if (!in) {
        error = "no custom profiles saved";
        return false;
    }
    std::string kept;
    bool removed = false;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        const size_t bar = line.find('|');
        if (bar != std::string::npos && lower(trim(line.substr(0, bar))) == lower(name)) {
            removed = true;
            continue;
        }
        kept += line + "\n";
    }
    if (!removed) {
        error = "no custom profile named " + name;
        return false;
    }
    std::ofstream out(profilesPath(), std::ios::binary | std::ios::trunc);
    if (!out) {
        error = "cannot write " + profilesPath();
        return false;
    }
    out << "# name|rsvmht|description\n" << kept;
    return static_cast<bool>(out);
}

bool applyOnlyList(const std::string& list, SpoofOptions& options)
{
    options.registry = options.smbios = options.mac = options.volume = options.hostname = false;
    size_t start = 0;
    while (start <= list.size()) {
        const size_t comma = list.find(',', start);
        std::string token = trim(lower(list.substr(start, comma == std::string::npos ? std::string::npos : comma - start)));
        if (token == "registry") options.registry = true;
        else if (token == "smbios") options.smbios = true;
        else if (token == "mac") options.mac = true;
        else if (token == "volume") options.volume = true;
        else if (token == "hostname") options.hostname = true;
        else if (token == "caches") options.cleanCaches = true;
        else if (token == "nocaches") options.cleanCaches = false;
        else if (!token.empty()) return false;
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return true;
}

} // namespace spectre
