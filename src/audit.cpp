#include "audit.hpp"

#include <cstdio>

namespace spectre {

namespace {

bool startsWith(const std::string& text, const char* prefix)
{
    const size_t n = std::char_traits<char>::length(prefix);
    return text.size() >= n && text.compare(0, n, prefix) == 0;
}

const char* const kUserModePrefixes[] = {
    "registry", "smbios", "Volume", "NIC", "Hostname", "ComputerHardwareIds", "trace"
};

} // namespace

bool auditValueMissing(const std::string& value)
{
    if (value.empty()) return true;
    return value.front() == '(' && value.back() == ')';
}

bool auditIsUserMode(const std::string& label)
{
    for (const char* prefix : kUserModePrefixes) {
        if (startsWith(label, prefix)) return true;
    }
    return false;
}

AuditCounts auditSummarize(const std::vector<AuditEntry>& entries)
{
    AuditCounts counts;
    for (const AuditEntry& entry : entries) {
        const bool missing = !entry.present || auditValueMissing(entry.value);
        if (missing) ++counts.missing;
        else ++counts.present;
        if (auditIsUserMode(entry.label)) ++counts.userMode;
        else ++counts.hardware;
    }
    return counts;
}

std::string auditSummaryLine(const AuditCounts& counts)
{
    char buffer[128]{};
    std::snprintf(buffer, sizeof(buffer), "entries %d, present %d, missing %d, user-mode %d, hardware %d",
        counts.present + counts.missing, counts.present, counts.missing, counts.userMode, counts.hardware);
    return buffer;
}

std::string storageDeviceLabel(const std::string& vendor, const std::string& product,
    const std::string& revision)
{
    auto trim = [](const std::string& text) {
        size_t a = 0, b = text.size();
        while (a < b && (text[a] == ' ' || text[a] == '\t' || text[a] == '\0')) ++a;
        while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\0')) --b;
        return text.substr(a, b - a);
    };
    const std::string v = trim(vendor), p = trim(product), r = trim(revision);
    if (v.empty() && p.empty() && r.empty()) return {};
    std::string out = v;
    if (!p.empty()) { if (!out.empty()) out += ' '; out += p; }
    if (!r.empty()) { if (!out.empty()) out += ' '; out += r; }
    return out;
}

bool isPlaceholderSerial(const std::string& serial)
{
    static const char* const kPlaceholders[] = {
        "to be filled by o.e.m.", "to be filled by oem", "default string", "system serial number",
        "system product name", "none", "not applicable", "not specified", "n/a", "unknown", "0",
        "0123456789", "1234567890", "xxxxxxxxxxxx", "base board serial number", "chassis serial number"
    };
    std::string lower;
    lower.reserve(serial.size());
    for (char ch : serial) {
        if (ch >= 'A' && ch <= 'Z') lower.push_back(static_cast<char>(ch - 'A' + 'a'));
        else lower.push_back(ch);
    }
    // trim spaces
    size_t a = 0, b = lower.size();
    while (a < b && lower[a] == ' ') ++a;
    while (b > a && lower[b - 1] == ' ') --b;
    lower = lower.substr(a, b - a);
    if (lower.empty()) return true;
    for (const char* p : kPlaceholders) if (lower == p) return true;
    return false;
}

std::string auditFormat(const std::vector<AuditEntry>& entries)
{
    std::string out;
    out += "AUDIT  (user-mode = changed by spectre, hardware = firmware/WMI/disk, survives a user-mode spoof)\n";
    for (const AuditEntry& entry : entries) {
        const bool userMode = auditIsUserMode(entry.label);
        const bool missing = !entry.present || auditValueMissing(entry.value);
        out += "  ";
        out += userMode ? "[u] " : "[h] ";
        char label[40]{};
        std::snprintf(label, sizeof(label), "%-20s", entry.label.c_str());
        out += label;
        out += ": ";
        out += missing ? "(not set)" : entry.value;
        out += "\n";
    }
    out += "  ";
    out += auditSummaryLine(auditSummarize(entries));
    out += "\n";
    return out;
}

} // namespace spectre
