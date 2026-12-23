#include "audit.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <sstream>

namespace spectre {

namespace {

bool startsWith(const std::string& text, const char* prefix)
{
    const size_t n = std::char_traits<char>::length(prefix);
    return text.size() >= n && text.compare(0, n, prefix) == 0;
}

const char* const kUserModePrefixes[] = {
    "registry", "smbios", "monitor", "Volume", "NIC", "Hostname", "ComputerHardwareIds", "trace", "file"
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
    // 1.74: pad every label to the longest one so the values line up and long
    // NIC names are never cut off.
    size_t width = 0;
    for (const AuditEntry& entry : entries) width = std::max(width, entry.label.size());
    for (const AuditEntry& entry : entries) {
        const bool userMode = auditIsUserMode(entry.label);
        const bool missing = !entry.present || auditValueMissing(entry.value);
        out += "  ";
        out += userMode ? "[u] " : "[h] ";
        out += entry.label;
        if (entry.label.size() < width) out.append(width - entry.label.size(), ' ');
        out += ": ";
        out += missing ? "(not set)" : entry.value;
        out += "\n";
    }
    out += "  ";
    out += auditSummaryLine(auditSummarize(entries));
    out += "\n";
    return out;
}

std::string auditJson(const std::vector<AuditEntry>& entries)
{
    const AuditCounts counts = auditSummarize(entries);
    std::ostringstream out;
    out << "{\n  \"summary\": \"" << auditSummaryLine(counts) << "\",\n";
    const AuditScore score = auditScore(entries);
    out << "  \"score\": " << score.score << ",\n  \"suspicious\": " << score.suspicious
        << ",\n  \"verdict\": \"" << score.verdict << "\",\n  \"entries\": [\n";
    auto esc = [](const std::string& s) {
        std::string o;
        for (char c : s) {
            if (c == '"' || c == '\\') { o += '\\'; o += c; }
            else if (static_cast<unsigned char>(c) >= 0x20) { o += c; }
            else { o += ' '; }
        }
        return o;
    };
    for (size_t i = 0; i < entries.size(); ++i) {
        const AuditEntry& e = entries[i];
        out << "    {\"label\": \"" << esc(e.label) << "\", \"value\": \"" << esc(e.value)
            << "\", \"present\": " << (e.present ? "true" : "false")
            << ", \"userMode\": " << (auditIsUserMode(e.label) ? "true" : "false") << "}";
        if (i + 1 < entries.size()) out << ",";
        out << "\n";
    }
    out << "  ]\n}\n";
    return out.str();
}

namespace {

bool looksPlaceholder(const std::string& value)
{
    if (value.empty()) return true;
    std::string lower;
    for (char c : value) lower.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c));
    if (lower.find("default string") != std::string::npos) return true;
    if (lower.find("to be filled") != std::string::npos) return true;
    if (lower.find("system serial number") != std::string::npos) return true;
    if (lower.find("00000000-0000-0000-0000-000000000000") != std::string::npos) return true;
    return false;
}

} // namespace

AuditScore auditScore(const std::vector<AuditEntry>& entries)
{
    AuditScore out;
    int userMode = 0;
    int bad = 0;
    for (const AuditEntry& e : entries) {
        if (!auditIsUserMode(e.label)) continue;
        // 1.83: trace entries are not identifiers. A clean PC has no EAC logs or
        // crash dumps, so a missing trace must not lower the realism score.
        if (startsWith(e.label, "trace")) continue;
        ++userMode;
        const bool missing = !e.present || auditValueMissing(e.value);
        if (missing) { ++out.missing; continue; }
        if (looksPlaceholder(e.value)) { ++out.suspicious; }
    }
    bad = out.missing + out.suspicious * 2;
    out.score = userMode > 0 ? 100 - (bad * 100) / userMode : 0;
    if (out.score < 0) out.score = 0;
    if (bad == 0) out.verdict = "clean";
    else if (out.score >= 60) out.verdict = "mixed";
    else out.verdict = "factory";
    return out;
}

std::string auditScoreLine(const AuditScore& score)
{
    char buffer[160]{};
    std::snprintf(buffer, sizeof(buffer), "realism %d/100  verdict %s  suspicious %d  missing %d",
        score.score, score.verdict.c_str(), score.suspicious, score.missing);
    return buffer;
}


std::vector<AuditDiffLine> auditDiff(const std::vector<AuditEntry>& before,
    const std::vector<AuditEntry>& after, int* drift)
{
    std::vector<AuditDiffLine> lines;
    int changes = 0;
    for (const AuditEntry& b : before) {
        bool found = false;
        for (const AuditEntry& a : after) {
            if (a.label != b.label) continue;
            found = true;
            const bool same = (b.present == a.present) && (b.value == a.value);
            lines.push_back(AuditDiffLine{ b.label, b.value, a.value, same ? "same" : "changed" });
            if (!same) ++changes;
            break;
        }
        if (!found) {
            lines.push_back(AuditDiffLine{ b.label, b.value, "", "removed" });
            ++changes;
        }
    }
    for (const AuditEntry& a : after) {
        bool found = false;
        for (const AuditEntry& b : before) if (b.label == a.label) { found = true; break; }
        if (!found) {
            lines.push_back(AuditDiffLine{ a.label, "", a.value, "added" });
            ++changes;
        }
    }
    if (drift) *drift = changes;
    return lines;
}
// 1.63: trend over the last `n` scores (newest minus oldest in the window).
int auditHistoryTrend(const std::vector<AuditHistoryEntry>& history, size_t n) {
    if (history.size() < 2) return 0;
    const size_t window = (n > 0 && n < history.size()) ? n : history.size();
    const AuditHistoryEntry& oldest = history[history.size() - window];
    const AuditHistoryEntry& newest = history.back();
    return newest.score - oldest.score;
}

std::string auditDiffFormat(const std::vector<AuditDiffLine>& lines)
{
    std::string out;
    for (const AuditDiffLine& line : lines) {
        if (line.kind == "same") continue;
        out += "  " + line.kind;
        if (line.kind == "changed") {
            out += "  " + line.label + ": " + line.before + " -> " + line.after;
        } else if (line.kind == "added") {
            out += "  " + line.label + ": " + line.after;
        } else {
            out += "  " + line.label + ": " + line.before;
        }
        out += "\n";
    }
    return out;
}

std::string auditCompareLine(const AuditScore& before, const AuditScore& after, int* delta)
{
    const int d = after.score - before.score;
    if (delta) *delta = d;
    if (d > 0) return "improved by " + std::to_string(d);
    if (d < 0) return "regressed by " + std::to_string(-d);
    return "unchanged";
}

std::string auditHistoryLine(const AuditHistoryEntry& entry)
{
    return std::to_string(entry.epoch) + " " + std::to_string(entry.score) + " " + entry.verdict;
}

bool auditHistoryParse(const std::string& line, AuditHistoryEntry* out)
{
    long long epoch = 0;
    int score = 0;
    std::string verdict;
    std::istringstream in(line);
    if (!(in >> epoch >> score >> verdict) || verdict.empty()) return false;
    if (score < 0) score = 0;
    if (score > 100) score = 100;
    AuditHistoryEntry entry;
    entry.epoch = epoch;
    entry.score = score;
    entry.verdict = verdict;
    if (out) *out = entry;
    return true;
}

AuditTrend auditTrend(const std::vector<AuditHistoryEntry>& history)
{
    AuditTrend trend;
    if (history.empty()) {
        trend.direction = "baseline";
        return trend;
    }
    trend.current = history.back().score;
    trend.best = history.back().score;
    for (const AuditHistoryEntry& entry : history)
        if (entry.score > trend.best) trend.best = entry.score;
    if (history.size() < 2) {
        trend.direction = "baseline";
        return trend;
    }
    trend.hasPrevious = true;
    trend.delta = history.back().score - history[history.size() - 2].score;
    if (trend.delta > 0) trend.direction = "improving";
    else if (trend.delta < 0) trend.direction = "declining";
    else trend.direction = "stable";
    return trend;
}

std::string scoreChipLine(bool hasHistory, const AuditTrend& trend)
{
    if (!hasHistory) return "score: none yet";
    std::string out = "score: " + std::to_string(trend.current);
    if (trend.hasPrevious) {
        out += trend.delta > 0 ? " (+" + std::to_string(trend.delta) + ")"
             : trend.delta < 0 ? " (" + std::to_string(trend.delta) + ")"
             : " (=)";
        out += " " + trend.direction;
    }
    return out;
}

// 1.58: the last `cap` recorded scores, chronological, for the chip sparkline.
std::vector<int> scoreSparkBars(const std::vector<AuditHistoryEntry>& history, size_t cap) {
    std::vector<int> bars;
    if (cap == 0 || history.empty()) return bars;
    const size_t start = history.size() > cap ? history.size() - cap : 0;
    bars.reserve(history.size() - start);
    for (size_t i = start; i < history.size(); ++i) bars.push_back(history[i].score);
    return bars;
}

// 1.58: "min 62 - avg 78 - max 95" over the spark bars, empty when none.
std::string scoreSparkStats(const std::vector<int>& bars) {
    if (bars.empty()) return {};
    int lo = bars[0], hi = bars[0], sum = 0;
    for (const int v : bars) {
        if (v < lo) lo = v;
        if (v > hi) hi = v;
        sum += v;
    }
    const int avg = (sum + static_cast<int>(bars.size()) / 2) / static_cast<int>(bars.size());
    return "min " + std::to_string(lo) + " - avg " + std::to_string(avg) +
           " - max " + std::to_string(hi);
}

// 1.59: the whole history as CSV ("epoch,score,verdict" rows).
std::string auditHistoryCsv(const std::vector<AuditHistoryEntry>& history) {
    std::string out = "epoch,score,verdict\n";
    for (const AuditHistoryEntry& e : history) {
        // A verdict could carry a comma (it does not today); quote it so a
        // future change can never poison the columns.
        out += std::to_string(e.epoch) + "," + std::to_string(e.score) + ",\"";
        for (const char c : e.verdict) {
            if (c == '"') out += "\"";
            out += c;
        }
        out += "\"\n";
    }
    return out;
}

// 1.61: summary numbers over the recorded history.
AuditHistoryStats auditHistoryStats(const std::vector<AuditHistoryEntry>& history) {
    AuditHistoryStats s;
    s.count = history.size();
    if (history.empty()) return s;
    int sum = 0;
    for (const AuditHistoryEntry& e : history) {
        sum += e.score;
        if (e.score > s.best) s.best = e.score;
    }
    s.last = history.back().score;
    s.avg = (sum + static_cast<int>(history.size()) / 2) / static_cast<int>(history.size());
    return s;
}

// 1.62: the last `n` runs as human lines (newest first).
std::vector<std::string> auditHistoryTailLines(const std::vector<AuditHistoryEntry>& history,
                                               size_t n) {
    std::vector<std::string> lines;
    if (n == 0 || history.empty()) return lines;
    const size_t start = history.size() > n ? history.size() - n : 0;
    lines.reserve(history.size() - start);
    for (size_t i = history.size(); i > start; --i) {
        const AuditHistoryEntry& e = history[i - 1];
        lines.push_back(std::to_string(e.epoch) + "  " + std::to_string(e.score) +
                        "  " + e.verdict);
    }
    return lines;
}

std::string auditMaskId(const std::string& value)
{
    static const char* kMask = "\xE2\x80\xA2"; // U+2022 bullet
    std::vector<std::pair<char, bool>> chars; // kept character + is alphanumeric
    size_t n = 0;
    for (unsigned char ch : value) {
        const bool alnum = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        if (alnum) { chars.push_back({ static_cast<char>(ch), true }); ++n; }
        else if (ch >= 0x20 && ch < 0x7F) chars.push_back({ static_cast<char>(ch), false });
        else chars.push_back({ '?', false });
    }
    size_t head = 0, tail = 0;
    if (n >= 9) { head = 4; tail = 4; }
    else if (n >= 5) { head = 2; tail = 2; }
    else if (n >= 3) { head = 1; tail = 0; } // tiny ids: 1 or 2 characters hide whole
    std::string out;
    out.reserve(chars.size() * 2);
    size_t ordinal = 0;
    for (const auto& c : chars) {
        if (!c.second) { out += c.first; continue; }
        const bool visible = ordinal < head || (tail > 0 && ordinal >= n - tail);
        out += visible ? std::string(1, c.first) : std::string(kMask);
        ++ordinal;
    }
    return out;
}

namespace {

std::string htmlEscape(const std::string& text)
{
    std::string out;
    out.reserve(text.size() + 16);
    for (char c : text) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out += c; break;
        }
    }
    return out;
}

std::string utcStamp(long long epoch)
{
    const std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
    if (gmtime_s(&tm, &t) != 0) return "unknown time";
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

void htmlRow(std::ostringstream& out, const AuditEntry& entry)
{
    const bool missing = !entry.present || auditValueMissing(entry.value);
    out << "      <tr><td>" << htmlEscape(entry.label) << "</td>"
        << "<td class=\"val" << (missing ? " missing" : "") << "\">"
        << (missing ? std::string("(not set)") : htmlEscape(auditMaskId(entry.value)))
        << "</td><td class=\"state\"><span class=\"dot " << (missing ? "off" : "on") << "\"></span>"
        << (missing ? "missing" : "set") << "</td></tr>\n";
}

} // namespace

std::string auditHtmlReport(const std::vector<AuditEntry>& entries, const AuditScore& score,
    const std::string& version, long long epoch)
{
    const AuditCounts counts = auditSummarize(entries);
    const std::string verdictClass = score.verdict == "clean" ? "good"
        : (score.verdict == "mixed" ? "warn" : "bad");
    int scoreValue = score.score;
    if (scoreValue < 0) scoreValue = 0;
    if (scoreValue > 100) scoreValue = 100;
    const std::string safeVersion = version.empty() ? "?" : htmlEscape(version);
    std::ostringstream out;
    out << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        << "<title>spectre audit report</title>\n<style>\n"
        << ":root { color-scheme: dark; }\n"
        << "* { box-sizing: border-box; }\n"
        << "body { margin: 0; background: #0a0e13; color: #e6edf3; font: 15px/1.5 \"Segoe UI\", system-ui, -apple-system, sans-serif; }\n"
        << ".wrap { max-width: 920px; margin: 0 auto; padding: 32px 20px 48px; }\n"
        << "header { display: flex; align-items: center; gap: 14px; margin-bottom: 24px; }\n"
        << ".mark { width: 42px; height: 42px; border-radius: 13px; background: linear-gradient(135deg, #3ddc97, #1f9d6b); color: #06130d; font-weight: 800; font-size: 22px; display: grid; place-items: center; }\n"
        << ".word { font-size: 22px; font-weight: 700; letter-spacing: 0.16em; }\n"
        << ".sub { color: #8b98a5; font-size: 13px; }\n"
        << ".card { background: #111821; border: 1px solid #1e2933; border-radius: 16px; padding: 20px 22px; margin-bottom: 18px; }\n"
        << ".score { display: flex; flex-wrap: wrap; align-items: center; gap: 22px; }\n"
        << ".big { font-size: 46px; font-weight: 700; line-height: 1; }\n"
        << ".big small { font-size: 18px; color: #8b98a5; font-weight: 500; }\n"
        << ".chip { display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; }\n"
        << ".chip.good { background: rgba(61,220,151,0.14); color: #3ddc97; }\n"
        << ".chip.warn { background: rgba(251,191,36,0.14); color: #fbbf24; }\n"
        << ".chip.bad { background: rgba(248,113,113,0.14); color: #f87171; }\n"
        << ".bar { height: 8px; border-radius: 999px; background: #1b2530; overflow: hidden; margin-top: 14px; }\n"
        << ".bar span { display: block; height: 100%; background: linear-gradient(90deg, #1f9d6b, #3ddc97); border-radius: 999px; }\n"
        << ".stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-top: 16px; }\n"
        << ".stat { background: #0d141c; border: 1px solid #1b2530; border-radius: 12px; padding: 10px 12px; }\n"
        << ".stat b { display: block; font-size: 20px; }\n"
        << ".stat span { color: #8b98a5; font-size: 12px; }\n"
        << "h2 { font-size: 15px; margin: 0 0 4px; }\n"
        << ".note { color: #8b98a5; font-size: 13px; margin: 0 0 14px; }\n"
        << "table { width: 100%; border-collapse: collapse; font-size: 13.5px; }\n"
        << "th { text-align: left; color: #8b98a5; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; padding: 6px 8px; border-bottom: 1px solid #1e2933; }\n"
        << "td { padding: 8px; border-bottom: 1px solid #161f28; vertical-align: top; }\n"
        << "tr:last-child td { border-bottom: 0; }\n"
        << "td.val { font-family: \"Cascadia Mono\", Consolas, monospace; font-size: 12.5px; color: #cfe3f5; word-break: break-all; }\n"
        << "td.val.missing { color: #6b7785; font-style: italic; }\n"
        << "td.state { white-space: nowrap; color: #8b98a5; }\n"
        << ".dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }\n"
        << ".dot.on { background: #3ddc97; }\n"
        << ".dot.off { background: #f87171; }\n"
        << "footer { color: #6b7785; font-size: 12px; text-align: center; margin-top: 22px; }\n"
        << "@media (max-width: 560px) { .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); } .big { font-size: 38px; } }\n"
        << "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        << "<header><div class=\"mark\">S</div><div><div class=\"word\">SPECTRE</div>"
        << "<div class=\"sub\">Audit report &middot; version " << safeVersion
        << " &middot; " << utcStamp(epoch) << "</div></div></header>\n"
        << "<div class=\"card\">\n  <div class=\"score\">\n"
        << "    <div class=\"big\">" << scoreValue << "<small>/100</small></div>\n"
        << "    <div><div class=\"chip " << verdictClass << "\">" << htmlEscape(score.verdict)
        << "</div><div class=\"sub\" style=\"margin-top:6px\">Realism score: how natural the user-mode IDs look.</div></div>\n"
        << "  </div>\n  <div class=\"bar\"><span style=\"width:" << scoreValue << "%\"></span></div>\n"
        << "  <div class=\"stats\">\n"
        << "    <div class=\"stat\"><b>" << counts.present << "</b><span>present</span></div>\n"
        << "    <div class=\"stat\"><b>" << counts.missing << "</b><span>missing</span></div>\n"
        << "    <div class=\"stat\"><b>" << counts.userMode << "</b><span>user-mode</span></div>\n"
        << "    <div class=\"stat\"><b>" << counts.hardware << "</b><span>hardware</span></div>\n"
        << "  </div>\n</div>\n";
    auto section = [&](const char* title, const char* note, bool userMode) {
        out << "<div class=\"card\">\n  <h2>" << title << "</h2>\n"
            << "  <p class=\"note\">" << note << "</p>\n"
            << "  <table>\n    <thead><tr><th>ID</th><th>Value (masked)</th><th>State</th></tr></thead>\n    <tbody>\n";
        int rows = 0;
        for (const AuditEntry& entry : entries) {
            if (auditIsUserMode(entry.label) != userMode) continue;
            htmlRow(out, entry);
            ++rows;
        }
        if (rows == 0) out << "      <tr><td colspan=\"3\" class=\"val missing\">no entries</td></tr>\n";
        out << "    </tbody>\n  </table>\n</div>\n";
    };
    section("User-mode IDs", "These live in Windows. spectre can change them.", true);
    section("Hardware IDs", "These come from firmware, disks and devices. A user-mode tool cannot change them.", false);
    out << "<footer>Values are masked: only the first and last characters show. "
        << "Run spectre --audit to see full values.</footer>\n</div>\n</body>\n</html>\n";
    return out.str();
}

} // namespace spectre
