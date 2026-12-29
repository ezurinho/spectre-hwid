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
    int placeholdersSkipped = 0; // 1.8: vendor placeholder serials left alone ("Default string", ...)
    int memorySerialsPatched = 0; // 1.8: type 17 memory serial / part / asset strings
    int oemStringsPatched = 0;   // 1.8: type 11 OEM strings
    int biosDatePatched = 0;     // 1.75: type 0 BIOS release date string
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

// 1.8: same patch with opt-in switches. Processor ID randomization is off by
// default because a random 8-byte CPUID disagrees with the live CPU and is an
// obvious "fake platform" signal (docs/KERNEL-RESEARCH.md rank 2, F5).
struct SmbiosPatchOptions {
    bool processorId = false;
    bool oemStrings = true;
    bool memory = true;
    std::string biosDate; // 1.75: new "MM/DD/YYYY" for type 0; empty = leave alone
    std::string uuid;     // 1.98: exact new type 1 UUID text; empty = random v4
};
bool patchSmbiosTableEx(std::vector<uint8_t>& blob, SmbiosPatchResult& result,
    std::string& message, const SmbiosPatchOptions& options);

// 1.75: new text for the SMBIOS type 0 BIOS release date string. The table
// stores it as "MM/DD/YYYY" or the older "MM/DD/YY", so the replacement keeps
// the same length. Empty when the original is not a date string. Pure, tested.
std::string smbiosBiosDateReplacement(const std::string& original, const std::string& newDate);

// 1.8: pure validator for a raw SMBIOS table (RawSMBIOSData blob). Checks the
// header length fits, each structure length >= 4, double-NUL string sets inside
// the table, string indexes in range, and a type 127 end marker. Returns false
// and fills error on the first violation.
bool validateSmbiosTable(const std::vector<uint8_t>& blob, std::string& error);

// Generates the 16 bytes of a version 4 UUID in SMBIOS wire order.
void fillSmbiosUuid(uint8_t out[16]);

// Version 4 UUID bytes from a seed value, for tests.
void fillSmbiosUuidSeeded(uint8_t out[16], uint32_t seed);

// 1.98: SMBIOS type 1 UUID bytes (wire order) <-> canonical lowercase GUID
// text, so the registry mirrors that copy the system UUID can follow it.
// Pure, tested.
std::string smbiosUuidToText(const uint8_t uuid[16]);
bool smbiosUuidFromText(const std::string& text, uint8_t out[16]);

} // namespace spectre
