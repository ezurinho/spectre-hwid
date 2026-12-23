#pragma once

#include <cstdint>
#include <string>
#include <vector>

// 1.77: monitor EDID helpers for the registry cache
// (HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<monitor>\<instance>\Device Parameters\EDID).
// Only the serial fields and the base block checksum are touched, so the
// timings and capabilities stay the same. Pure helpers, tested.
namespace spectre {

struct EdidPatchResult {
    bool patched = false;
    bool numericSerial = false;
    bool textSerial = false;
    bool checksumFixed = false;
    uint32_t oldSerial = 0;
    uint32_t newSerial = 0;
    std::string oldText;
    std::string newText;
};

// True when the blob is at least 128 bytes and starts with the EDID header
// 00 FF FF FF FF FF FF 00.
bool isEdidBase(const std::vector<uint8_t>& edid);

// Numeric serial at 0x0C..0x0F (little-endian). 0 when the blob is too small.
uint32_t edidNumericSerial(const std::vector<uint8_t>& edid);

// Serial text from the 0xFF descriptor (13 ASCII chars, trailing spaces and
// newline trimmed). Empty when there is no 0xFF descriptor or it is blank.
std::string edidTextSerial(const std::vector<uint8_t>& edid);

// Base block checksum: the first 128 bytes sum to 0 mod 256.
bool edidChecksumOk(const std::vector<uint8_t>& edid);

// Fix byte 0x7F so the first 128 bytes sum to 0 mod 256.
void fixEdidChecksum(std::vector<uint8_t>& edid);

// New numeric serial from a seed. Never 0 and never 0xFFFFFFFF. Pure.
uint32_t edidSerialFromSeed(uint32_t seed);

// New 13-char serial text with the same shape as the original: letters and
// digits become random uppercase letters/digits, spaces and the newline stay.
// Empty when the original has no letters or digits. Pure.
std::string edidSerialTextLike(const std::string& original, uint32_t seed);

// Patch one EDID base block in place: numeric serial, 0xFF serial text (when it
// has letters or digits) and the base block checksum. Extension blocks are
// left alone. Returns false when the blob is not an EDID base block.
bool patchEdidSerial(std::vector<uint8_t>& edid, uint32_t seed, EdidPatchResult& result);

} // namespace spectre
