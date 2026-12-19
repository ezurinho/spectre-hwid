#pragma once

#include "backup.hpp"
#include "audit.hpp"

#include <string>
#include <vector>

namespace spectre {

struct SpoofOptions {
    bool registry = true; // MachineGuid, HwProfileGuid, ProductId, SQM, WU client id
    bool smbios = true;   // SMBIOS table in the registry (UUID, board/system/chassis serials)
    bool volume = true;   // NTFS volume serial in the boot sector
    bool mac = true;      // NetworkAddress override per NIC
    bool hostname = false;
    bool traces = false;
    bool dryRun = false;
    bool smbiosProcessorId = false; // 1.8: opt-in only; random CPUID disagrees with the live CPU (F5)
};

struct SpoofReport {
    std::vector<std::string> applied;
    std::vector<std::string> skipped;
    std::vector<std::string> failed;
    bool ok() const { return failed.empty(); }
};

SpoofReport runSpoof(const SpoofOptions& options, Backup& backup);
SpoofReport runRestore(Backup& backup);

// Prints the values a fingerprinter reads first. Read-only.
void printIdentifiers();

// 1.8: read-only audit snapshot of every identifier a fingerprinter reads
// (registry, SMBIOS cache, volume serials, disk storage descriptors, NIC
// overrides, hostname, CHIDs). No elevation required; nothing is written.
std::vector<AuditEntry> collectAudit();

// Clears common local traces (temp files, prefetch, DNS/ARP caches, RDP MRU).
int cleanTraces(std::vector<std::string>& notes);

} // namespace spectre
