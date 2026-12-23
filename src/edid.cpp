#include "edid.hpp"

#include <cstring>

namespace spectre {

namespace {

const uint8_t kEdidHeader[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
const size_t kDescriptorOffsets[4] = { 0x36, 0x48, 0x5A, 0x6C };

uint32_t nextSeed(uint32_t& state)
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

// Finds the 18-byte display descriptor with this tag. Returns its offset or 0.
size_t findDescriptor(const std::vector<uint8_t>& edid, uint8_t tag)
{
    if (edid.size() < 128) return 0;
    for (size_t off : kDescriptorOffsets) {
        if (edid[off] == 0 && edid[off + 1] == 0 && edid[off + 2] == 0 && edid[off + 3] == tag)
            return off;
    }
    return 0;
}

} // namespace

bool isEdidBase(const std::vector<uint8_t>& edid)
{
    if (edid.size() < 128) return false;
    return std::memcmp(edid.data(), kEdidHeader, sizeof(kEdidHeader)) == 0;
}

uint32_t edidNumericSerial(const std::vector<uint8_t>& edid)
{
    if (edid.size() < 128) return 0;
    return static_cast<uint32_t>(edid[0x0C])
        | (static_cast<uint32_t>(edid[0x0D]) << 8)
        | (static_cast<uint32_t>(edid[0x0E]) << 16)
        | (static_cast<uint32_t>(edid[0x0F]) << 24);
}

std::string edidTextSerial(const std::vector<uint8_t>& edid)
{
    const size_t off = findDescriptor(edid, 0xFF);
    if (off == 0) return {};
    std::string text(edid.begin() + static_cast<long long>(off + 5),
        edid.begin() + static_cast<long long>(off + 18));
    while (!text.empty()) {
        const char c = text.back();
        if (c == ' ' || c == '\n' || c == '\r' || c == '\0') text.pop_back();
        else break;
    }
    return text;
}

bool edidChecksumOk(const std::vector<uint8_t>& edid)
{
    if (edid.size() < 128) return false;
    unsigned sum = 0;
    for (size_t i = 0; i < 128; ++i) sum += edid[i];
    return (sum & 0xFF) == 0;
}

void fixEdidChecksum(std::vector<uint8_t>& edid)
{
    if (edid.size() < 128) return;
    unsigned sum = 0;
    for (size_t i = 0; i < 127; ++i) sum += edid[i];
    edid[0x7F] = static_cast<uint8_t>((0x100 - (sum & 0xFF)) & 0xFF);
}

uint32_t edidSerialFromSeed(uint32_t seed)
{
    uint32_t state = seed ? seed : 0x9E3779B9u;
    uint32_t value = nextSeed(state);
    if (value == 0) value = 0x10000001u;
    if (value == 0xFFFFFFFFu) value = 0xFFFFFFFEu;
    return value;
}

std::string edidSerialTextLike(const std::string& original, uint32_t seed)
{
    std::string out = original;
    uint32_t state = seed ? seed : 0x9E3779B9u;
    static const char kAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    bool any = false;
    for (char& c : out) {
        const bool digit = c >= '0' && c <= '9';
        const bool upper = c >= 'A' && c <= 'Z';
        const bool lower = c >= 'a' && c <= 'z';
        if (!digit && !upper && !lower) continue;
        any = true;
        c = kAlphabet[nextSeed(state) % 36];
    }
    return any ? out : std::string();
}

bool patchEdidSerial(std::vector<uint8_t>& edid, uint32_t seed, EdidPatchResult& result)
{
    result = EdidPatchResult{};
    if (!isEdidBase(edid)) return false;
    result.oldSerial = edidNumericSerial(edid);
    result.newSerial = edidSerialFromSeed(seed);
    for (int i = 0; i < 4; ++i)
        edid[0x0C + i] = static_cast<uint8_t>(result.newSerial >> (8 * i));
    result.numericSerial = result.newSerial != result.oldSerial;
    result.oldText = edidTextSerial(edid);
    result.newText = result.oldText;
    const size_t off = findDescriptor(edid, 0xFF);
    if (off != 0) {
        const std::string original(edid.begin() + static_cast<long long>(off + 5),
            edid.begin() + static_cast<long long>(off + 18));
        if (original.size() == 13) {
            const std::string next = edidSerialTextLike(original, seed ^ 0x9E3779B9u);
            if (!next.empty() && next != original) {
                std::memcpy(edid.data() + off + 5, next.data(), 13);
                result.newText = edidTextSerial(edid);
                result.textSerial = true;
            }
        }
    }
    const uint8_t before = edid[0x7F];
    fixEdidChecksum(edid);
    result.checksumFixed = edid[0x7F] != before;
    result.patched = true;
    return true;
}

} // namespace spectre
