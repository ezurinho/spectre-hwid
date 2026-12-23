#pragma once

#include "audit.hpp"

#include <string>
#include <vector>

// 1.71: identity consistency check for `spectre --consistency`.
// It answers one question: do the current IDs look real and agree with each
// other? Shape checks catch spoof artifacts (braced MachineGuid, v4 CHID,
// locally administered MAC on a vendor adapter, ...). Cross checks compare
// values that Windows keeps in sync (hostname mirrors, SMBIOS cache vs
// firmware). Pure helpers live here so tests.cpp covers them without a window.
namespace spectre {

struct NicMacInfo {
    std::string desc;
    std::string overrideMac;  // NetworkAddress value (empty = none)
    std::string permanentMac; // PermanentAddress value (empty = unknown)
    std::string adapterMac;   // live adapter MAC (empty = unknown)
};

struct ConsistencyInput {
    std::vector<AuditEntry> entries;
    std::vector<std::string> chids; // ComputerHardwareIds entries
    std::vector<NicMacInfo> nics;
    std::string liveHostname;
    std::string tcpipHostname;
    std::string tcpipNvHostname;
    std::string pendingComputerName;
    std::string activeComputerName; // 1.74: ActiveComputerName value (boot-time name)
    int nowYear = 2026;
    uint32_t nowEpoch = 0; // 1.74: current epoch seconds (0 = skip future checks)
    uint32_t installDateEpoch = 0; // 1.76: InstallDate raw epoch (0 = skip)
    uint32_t installTimeEpoch = 0; // 1.76: InstallTime as epoch seconds (0 = skip)
    uint32_t sqmFirstSessionEpoch = 0; // 1.76: WinSqmFirstSessionStartTime as epoch seconds (0 = skip)
};

struct ConsistencyFinding {
    std::string code;    // stable id, e.g. "machine-guid-shape"
    std::string level;   // "issue" | "note"
    std::string message; // short basic English
};

struct ConsistencyReport {
    std::vector<ConsistencyFinding> findings;
    int checks = 0;
    int issues = 0;
    int notes = 0;
    bool clean() const { return issues == 0; }
};

// Pure checks over the input. No registry, disk or network access.
ConsistencyReport consistencyCheck(const ConsistencyInput& input);
// Live probe: collectAudit() plus the hostname mirrors, CHID list and NIC MACs.
ConsistencyInput collectConsistencyInput();
// "  ! message" for an issue, "  . message" for a note.
std::string consistencyLine(const ConsistencyFinding& finding);
// "clean - N checks passed" or "N issue(s), M note(s) (K checks)".
std::string consistencySummaryLine(const ConsistencyReport& report);
// One-line JSON for scripts: command, clean, issues, notes, checks, items.
std::string consistencyJson(const ConsistencyReport& report);

} // namespace spectre
