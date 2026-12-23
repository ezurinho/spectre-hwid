#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// 1.87: volume boot sector helpers. Reads and patches the volume serial for
// NTFS, FAT12/16, FAT32 and exFAT, at 512 or 4096 byte sectors. Pure helpers,
// tested. ReFS keeps its serial outside the boot sector and is skipped.
namespace spectre {

struct VolumeBootInfo {
    std::string fs;          // "NTFS", "FAT12/16", "FAT32" or "exFAT"
    uint32_t serial = 0;
    size_t serialOffset = 0;
    uint32_t sectorSize = 512;
};

// Reads the filesystem type and serial from a boot sector. Returns false with
// a reason when the sector is too short, has no 55 AA signature, is ReFS or
// uses an unknown filesystem.
bool parseVolumeBootSector(const std::vector<uint8_t>& sector, VolumeBootInfo& out, std::string& error);

// Writes a new serial at the filesystem offset. Only the 4 serial bytes change.
bool patchVolumeBootSector(std::vector<uint8_t>& sector, uint32_t serial, VolumeBootInfo& out, std::string& error);

// Audit text for one volume: "0EF4D367 (NTFS, cache 0EF4D367)" or
// "0EF4D367 (NTFS, cache 11223344 differs)". Pure, tested.
std::string volumeAuditText(bool hasRaw, uint32_t raw, const std::string& fs,
    bool hasCached, uint32_t cached);

} // namespace spectre
