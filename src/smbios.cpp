#include "smbios.hpp"

#include "util.hpp"

#include <cstring>

namespace spectre {

namespace {

uint32_t nextRandom(uint32_t& state)
{
    // xorshift32: used only to build a UUID; production uses fillSmbiosUuid.
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

void fillUuidFrom(uint8_t out[16], uint32_t& state)
{
    for (int i = 0; i < 16; i += 4) {
        const uint32_t v = nextRandom(state);
        out[i] = static_cast<uint8_t>(v);
        out[i + 1] = static_cast<uint8_t>(v >> 8);
        out[i + 2] = static_cast<uint8_t>(v >> 16);
        out[i + 3] = static_cast<uint8_t>(v >> 24);
    }
    // SMBIOS stores the first three UUID fields little-endian, so the version
    // nibble (time_hi_and_version, high byte of bytes 6..7) is byte 7, and the
    // variant bits sit in byte 8 like every other layout.
    out[7] = static_cast<uint8_t>((out[7] & 0x0F) | 0x40);
    out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
    // Avoid the all-zero / all-FF sentinels.
    if (out[6] == 0 && out[7] == 0x40 && out[8] == 0x80 && out[9] == 0) out[10] = 0x5A;
}

struct StringRef {
    size_t offset = 0;
    size_t length = 0;
    bool valid = false;
};

// Walks the string-set of one structure. Index 0 is the empty string (no
// offset). Strings run to a single NUL; an empty string ends the set.
StringRef stringAt(const std::vector<uint8_t>& blob, size_t stringsStart, size_t end, int index)
{
    StringRef ref;
    if (index <= 0) return ref;
    size_t pos = stringsStart;
    int current = 1;
    while (pos < end) {
        if (blob[pos] == 0) break; // end of string-set
        size_t stop = pos;
        while (stop < end && blob[stop] != 0) ++stop;
        if (current == index) {
            ref.offset = pos;
            ref.length = stop - pos;
            ref.valid = true;
            return ref;
        }
        ++current;
        pos = stop + 1;
    }
    return ref;
}

bool replaceString(std::vector<uint8_t>& blob, const StringRef& ref, const std::string& text)
{
    if (!ref.valid || text.size() != ref.length) return false;
    std::memcpy(blob.data() + ref.offset, text.data(), text.size());
    return true;
}

} // namespace

void fillSmbiosUuidSeeded(uint8_t out[16], uint32_t seed)
{
    uint32_t state = seed ? seed : 0x9E3779B9u;
    fillUuidFrom(out, state);
}

void fillSmbiosUuid(uint8_t out[16])
{
    if (!randomBytes(out, 16)) {
        fillSmbiosUuidSeeded(out, GetTickCount() ^ static_cast<uint32_t>(GetCurrentProcessId()));
        return;
    }
    out[7] = static_cast<uint8_t>((out[7] & 0x0F) | 0x40);
    out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
    if (out[6] == 0 && out[7] == 0x40 && out[8] == 0x80 && out[9] == 0) out[10] = 0x5A;
}

bool patchSmbiosTable(std::vector<uint8_t>& blob, SmbiosPatchResult& result, std::string& message)
{
    result = SmbiosPatchResult{};
    if (blob.size() < 8 + 4) {
        message = "SMBIOS blob is too small";
        return false;
    }

    // RawSMBIOSData: Used20CallingMethod(1), Major(1), Minor(1), DmiRevision(1), Length(4).
    uint32_t tableLength = 0;
    std::memcpy(&tableLength, blob.data() + 4, sizeof(tableLength));
    const size_t end = (8 + static_cast<size_t>(tableLength) < blob.size())
        ? 8 + static_cast<size_t>(tableLength)
        : blob.size();

    size_t pos = 8;
    while (pos + 4 <= end) {
        const uint8_t type = blob[pos];
        const uint8_t length = blob[pos + 1];
        if (length < 4 || pos + length > end) break;

        // Locate the end of the double-NUL terminated string-set.
        size_t stringsStart = pos + length;
        size_t scan = stringsStart;
        while (scan + 1 < end && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
        size_t next = (scan + 1 < end) ? scan + 2 : end;
        if (next <= pos) break; // malformed, stop to avoid a loop

        auto patchSerial = [&](int fieldOffset) {
            if (length <= fieldOffset) return;
            const int index = blob[pos + fieldOffset];
            const StringRef ref = stringAt(blob, stringsStart, next, index);
            if (!ref.valid || ref.length == 0) return;
            // Keep printable serials only; garbage strings are left alone.
            bool printable = true;
            for (size_t i = 0; i < ref.length; ++i) {
                const uint8_t c = blob[ref.offset + i];
                if (c < 0x20 || c > 0x7E) { printable = false; break; }
            }
            if (!printable) return;
            // 1.6: keep the OEM pattern (digits stay digits, uppercase stays
            // uppercase, separators stay) instead of a generic serial.
            const std::string original(blob.begin() + static_cast<long long>(ref.offset),
                blob.begin() + static_cast<long long>(ref.offset + ref.length));
            const std::string replacement = randomSerialLike(original);
            if (replacement != original && replaceString(blob, ref, replacement)) ++result.serialsPatched;
        };

        if (type == 1) {
            // System Information: 04 Manufacturer, 05 Product, 06 Version,
            // 07 Serial, 08 UUID[16], 18 WakeUpType, 19 SKU, 1A Family.
            if (length >= 0x19) {
                uint8_t uuid[16]{};
                fillSmbiosUuid(uuid);
                std::memcpy(blob.data() + pos + 0x08, uuid, 16);
                ++result.uuidPatched;
            }
            patchSerial(0x07);
            ++result.structures;
        } else if (type == 2) {
            // Baseboard Information: 05 Product, 06 Version, 07 Serial, 08 Asset Tag.
            if (length >= 0x0F) {
                patchSerial(0x07);
                patchSerial(0x08);
                ++result.structures;
            }
        } else if (type == 3) {
            // System Enclosure: 07 Serial, 08 Asset Tag.
            if (length >= 0x0D) {
                patchSerial(0x07);
                patchSerial(0x08);
                ++result.structures;
            }
        } else if (type == 4) {
            // Processor Information: 08..0F Processor ID (8 byte raw CPUID).
            if (length >= 0x1A) {
                uint8_t id[8]{};
                bool ok = false;
                for (int attempt = 0; attempt < 8 && !ok; ++attempt) {
                    if (!randomBytes(id, sizeof(id))) break;
                    bool allZero = true, allFF = true;
                    for (uint8_t b : id) {
                        if (b != 0) allZero = false;
                        if (b != 0xFF) allFF = false;
                    }
                    ok = !allZero && !allFF;
                }
                if (ok) {
                    std::memcpy(blob.data() + pos + 0x08, id, sizeof(id));
                    ++result.processorIdsPatched;
                    ++result.structures;
                }
            }
        }

        if (type == 127) break; // end-of-table marker
        pos = next;
    }

    if (result.structures == 0) {
        message = "no SMBIOS type 1/2/3/4 structure found";
        return false;
    }

    // 1.3: keep the header Length truthful. Fingerprinters compare it with the
    // bytes actually stored; when it is zero (or beyond the blob) point it at
    // the walked table size.
    if (tableLength == 0 || 8 + static_cast<size_t>(tableLength) > blob.size()) {
        tableLength = static_cast<uint32_t>(blob.size() - 8);
        std::memcpy(blob.data() + 4, &tableLength, sizeof(tableLength));
        ++result.checksumPatched;
    }
    message = "structures " + std::to_string(result.structures)
        + ", uuid " + std::to_string(result.uuidPatched)
        + ", serials " + std::to_string(result.serialsPatched)
        + ", processor ids " + std::to_string(result.processorIdsPatched)
        + ", header fixed " + std::to_string(result.checksumPatched);
    return true;
}

} // namespace spectre
