#pragma once

#include <cstdint>
#include <string>
#include <vector>

// 1.8: audit model for `spectre --audit`. What a fingerprinter reads on this
// machine, what is currently spoofed, and what is hardware/firmware-backed so
// it can stay the same after a user-mode spoof (the gap kernel/EFI spoofers
// cover). Pure helpers live here so tests.cpp covers them without a window.
namespace spectre {

struct AuditEntry {
    std::string label;
    std::string value;
    bool present = false; // false when the value is missing ("(not set)")
};

struct AuditCounts {
    int userMode = 0;     // registry / SMBIOS cache / volume / MAC override / hostname
    int hardware = 0;     // firmware, WMI, disk serial, TPM, GPU (not changed in user mode)
    int present = 0;
    int missing = 0;
};

// Classifies an audit label into the "user-mode writable" bucket or the
// "hardware / firmware backed" bucket. Unknown labels count as hardware.
bool auditIsUserMode(const std::string& label);

// Counts present vs missing entries and how many of each bucket there are.
AuditCounts auditSummarize(const std::vector<AuditEntry>& entries);

// Stable machine-readable one-line summary, e.g.
// "entries 23, present 21, missing 2, user-mode 14, hardware 9".
std::string auditSummaryLine(const AuditCounts& counts);
// 1.13: JSON snapshot of the audit for scripts/tooling (label, value, present, userMode).
std::string auditJson(const std::vector<AuditEntry>& entries);
// 1.69: masked form of an id: first and last characters stay, the rest becomes
// a bullet. Shared by the GUI "Copy masked IDs" button and the HTML report.
std::string auditMaskId(const std::string& value);
// 1.13: 0-100 realism score: how natural the user-mode IDs look. Penalises
// all-zero GUIDs, "Default string" serials, placeholder memory serials and
// blank user-mode fields (everything a spoofer should have replaced).
struct AuditScore {
    int score = 0;        // 0..100
    int suspicious = 0;   // user-mode entries that still look like factory/placeholder values
    int missing = 0;      // user-mode entries missing
    std::string verdict;  // "clean" | "mixed" | "factory"
};
AuditScore auditScore(const std::vector<AuditEntry>& entries);
std::string auditScoreLine(const AuditScore& score);
// 1.69: standalone HTML audit report for --audit-html FILE. Self-contained
// (inline CSS, no scripts, no external files), values masked. Pure, tested.
std::string auditHtmlReport(const std::vector<AuditEntry>& entries, const AuditScore& score,
    const std::string& version, long long epoch);
// 1.14: compare two audits entry by entry (before / after spoof).
// kind: "same" | "changed" | "added" | "removed"; drift counts changed/added/removed.
struct AuditDiffLine {
    std::string label;
    std::string before;
    std::string after;
    std::string kind;
};
std::vector<AuditDiffLine> auditDiff(const std::vector<AuditEntry>& before,
    const std::vector<AuditEntry>& after, int* drift = nullptr);
std::string auditDiffFormat(const std::vector<AuditDiffLine>& lines);

// 1.19: compare two realism scores for `--audit-compare A.json B.json`.
// Returns "improved by N", "regressed by N" or "unchanged" plus the delta
// (B.score - A.score).
std::string auditCompareLine(const AuditScore& before, const AuditScore& after, int* delta = nullptr);

// 1.20: history of audit realism scores for `--audit-score` (one line per run:
// "<epoch> <score> <verdict>"). Pure helpers so the trend is unit tested.
struct AuditHistoryEntry {
    long long epoch = 0;
    int score = 0;
    std::string verdict;
};
std::string auditHistoryLine(const AuditHistoryEntry& entry);
bool auditHistoryParse(const std::string& line, AuditHistoryEntry* out);
// Trend over the last N entries: current score, best score, delta vs previous
// ("+N" / "-N" / "0") and "improving" | "declining" | "stable".
struct AuditTrend {
    bool hasPrevious = false;
    int current = 0;
    int best = 0;
    int delta = 0;
    std::string direction; // "improving" | "declining" | "stable" | "baseline"
};
AuditTrend auditTrend(const std::vector<AuditHistoryEntry>& history);
// 1.51: status-bar chip wording for the recorded realism score. Pure.
std::string scoreChipLine(bool hasHistory, const AuditTrend& trend);
// 1.58: the last `cap` recorded scores, chronological, for the chip sparkline.
std::vector<int> scoreSparkBars(const std::vector<AuditHistoryEntry>& history, size_t cap = 8);
// 1.58: "min 62 - avg 78 - max 95" over the spark bars, empty when none.
std::string scoreSparkStats(const std::vector<int>& bars);
// 1.59: the whole history as CSV ("epoch,score,verdict" rows) for scripts and
// spreadsheets. The header row always reads epoch,score,verdict; entries keep
// their stored order (oldest first). Empty history still yields the header.
std::string auditHistoryCsv(const std::vector<AuditHistoryEntry>& history);
// 1.61: summary numbers over the recorded history. Empty history reports
// count 0 and every number 0; best/last are the max and the most recent score.
struct AuditHistoryStats {
    size_t count = 0;
    int best = 0;
    int last = 0;
    int avg = 0; // half-up rounded
};
AuditHistoryStats auditHistoryStats(const std::vector<AuditHistoryEntry>& history);
// 1.62: the last `n` runs as human lines (newest first), one per entry:
// "1700003600  88  clean". An empty history yields an empty vector.
std::vector<std::string> auditHistoryTailLines(const std::vector<AuditHistoryEntry>& history, size_t n);
// 1.63: trend over the last `n` scores (all of them when 0): first minus
// last of the window, oldest vs newest. Positive means the machine's last
// runs got cleaner. Returns 0 when the window has fewer than 2 entries.
int auditHistoryTrend(const std::vector<AuditHistoryEntry>& history, size_t n);

// True when the value is a spoofable-id placeholder we never want to print
// as if it were a real identifier (empty or the "(...)" markers).
bool auditValueMissing(const std::string& value);

// Formats the full audit report (plain text, ASCII) for `--audit`.
std::string auditFormat(const std::vector<AuditEntry>& entries);

// 1.8: formats a storage descriptor device string (already trimmed) into
// "vendorProduct revision" or empty when all parts are blank. Pure helper.
std::string storageDeviceLabel(const std::string& vendor, const std::string& product,
    const std::string& revision);

// 1.8: true when an SMBIOS serial string looks like a placeholder/vendor
// default that no spoofer needs to touch ("To Be Filled By O.E.M.", "Default
// string", "System Serial Number", "None", "0", ...). Pure helper.
bool isPlaceholderSerial(const std::string& serial);

} // namespace spectre
