#pragma once

#include "backup.hpp"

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

// Clears common local traces (temp files, prefetch, DNS/ARP caches, RDP MRU).
int cleanTraces(std::vector<std::string>& notes);

} // namespace spectre
