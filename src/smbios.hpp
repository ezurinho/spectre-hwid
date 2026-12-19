#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace spectre {

struct SmbiosPatchResult {
    int structures = 0;
    int uuidPatched = 0;
    int serialsPatched = 0;
    int processorIdsPatched = 0;
    int checksumPatched = 0;     // 1.3: set when the header Length had to be fixed
};

// Patches a raw SMBIOS table (the SMBiosData registry blob: the 8 byte
// RawSMBIOSData header followed by the DMI structures).
//
// Only the byte content of existing fields is replaced, never the layout:
// UUIDs are re-randomized in place as version 4, and serial / asset strings are
// replaced by random strings of exactly the same length. That keeps every
// structure length, string index and offset intact, so Windows and anything
// parsing the table still walk it correctly.
bool patchSmbiosTable(std::vector<uint8_t>& blob, SmbiosPatchResult& result,
    std::string& message);

// Generates the 16 bytes of a version 4 UUID in SMBIOS wire order.
void fillSmbiosUuid(uint8_t out[16]);

// Version 4 UUID bytes from a seed value, for tests.
void fillSmbiosUuidSeeded(uint8_t out[16], uint32_t seed);

} // namespace spectre
