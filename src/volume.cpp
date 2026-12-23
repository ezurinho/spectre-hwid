#include "volume.hpp"

#include <cstdio>
#include <cstring>

namespace spectre {

namespace {

uint32_t readLe32(const std::vector<uint8_t>& bytes, size_t offset)
{
    return static_cast<uint32_t>(bytes[offset])
        | (static_cast<uint32_t>(bytes[offset + 1]) << 8)
        | (static_cast<uint32_t>(bytes[offset + 2]) << 16)
        | (static_cast<uint32_t>(bytes[offset + 3]) << 24);
}

bool isPowerOfTwo(uint32_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

// FAT12/16/32 BPB sanity check, used when the filesystem label string is
// missing or blank. FAT32 has 0 root entries and a 0 16-bit FAT size.
bool fatBpbLooksValid(const std::vector<uint8_t>& sector)
{
    const uint32_t bytesPerSector = static_cast<uint32_t>(sector[0x0B])
        | (static_cast<uint32_t>(sector[0x0C]) << 8);
    if (bytesPerSector != 512 && bytesPerSector != 1024 && bytesPerSector != 2048 && bytesPerSector != 4096)
        return false;
    if (!isPowerOfTwo(sector[0x0D])) return false; // sectors per cluster
    const uint32_t reserved = static_cast<uint32_t>(sector[0x0E])
        | (static_cast<uint32_t>(sector[0x0F]) << 8);
    if (reserved == 0) return false;
    const uint8_t fats = sector[0x10];
    if (fats != 1 && fats != 2) return false;
    const uint8_t media = sector[0x15];
    if (media != 0xF0 && media < 0xF8) return false;
    return true;
}

} // namespace

bool parseVolumeBootSector(const std::vector<uint8_t>& sector, VolumeBootInfo& out, std::string& error)
{
    out = VolumeBootInfo{};
    if (sector.size() < 512) {
        error = "boot sector is too short";
        return false;
    }
    if (sector[510] != 0x55 || sector[511] != 0xAA) {
        error = "boot sector signature is invalid";
        return false;
    }
    out.sectorSize = static_cast<uint32_t>(sector.size());

    if (std::memcmp(sector.data() + 3, "NTFS    ", 8) == 0) {
        out.fs = "NTFS";
        out.serialOffset = 0x48;
    } else if (std::memcmp(sector.data() + 3, "EXFAT   ", 8) == 0) {
        out.fs = "exFAT";
        out.serialOffset = 0x64;
    } else if (std::memcmp(sector.data() + 3, "ReFS    ", 8) == 0) {
        error = "ReFS volume serial is not in the boot sector, skipped";
        return false;
    } else if (std::memcmp(sector.data() + 0x52, "FAT32   ", 8) == 0) {
        out.fs = "FAT32";
        out.serialOffset = 0x43;
    } else if (std::memcmp(sector.data() + 0x36, "FAT12   ", 8) == 0
        || std::memcmp(sector.data() + 0x36, "FAT16   ", 8) == 0) {
        out.fs = "FAT12/16";
        out.serialOffset = 0x27;
    } else if (fatBpbLooksValid(sector)) {
        const uint32_t rootEntries = static_cast<uint32_t>(sector[0x11])
            | (static_cast<uint32_t>(sector[0x12]) << 8);
        const uint32_t fat16Size = static_cast<uint32_t>(sector[0x16])
            | (static_cast<uint32_t>(sector[0x17]) << 8);
        if (rootEntries == 0 && fat16Size == 0) {
            out.fs = "FAT32";
            out.serialOffset = 0x43;
        } else {
            out.fs = "FAT12/16";
            out.serialOffset = 0x27;
        }
    } else {
        error = "unknown filesystem";
        return false;
    }

    out.serial = readLe32(sector, out.serialOffset);
    return true;
}

bool patchVolumeBootSector(std::vector<uint8_t>& sector, uint32_t serial, VolumeBootInfo& out, std::string& error)
{
    if (!parseVolumeBootSector(sector, out, error)) return false;
    sector[out.serialOffset] = static_cast<uint8_t>(serial & 0xFF);
    sector[out.serialOffset + 1] = static_cast<uint8_t>((serial >> 8) & 0xFF);
    sector[out.serialOffset + 2] = static_cast<uint8_t>((serial >> 16) & 0xFF);
    sector[out.serialOffset + 3] = static_cast<uint8_t>((serial >> 24) & 0xFF);
    out.serial = serial;
    return true;
}

std::string volumeAuditText(bool hasRaw, uint32_t raw, const std::string& fs,
    bool hasCached, uint32_t cached)
{
    char buf[96]{};
    if (hasRaw) {
        if (hasCached && cached != raw) {
            std::snprintf(buf, sizeof(buf), "%08X (%s, cache %08X differs)", raw, fs.c_str(), cached);
        } else if (hasCached) {
            std::snprintf(buf, sizeof(buf), "%08X (%s, cache %08X)", raw, fs.c_str(), cached);
        } else {
            std::snprintf(buf, sizeof(buf), "%08X (%s)", raw, fs.c_str());
        }
        return buf;
    }
    if (hasCached) {
        std::snprintf(buf, sizeof(buf), "(not readable, cache %08X)", cached);
        return buf;
    }
    return {};
}

} // namespace spectre
