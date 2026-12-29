#include "smbios.hpp"

#include "audit.hpp"
#include "util.hpp"

#include <cstdio>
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

// 1.98: SMBIOS wire order -> canonical lowercase GUID text.
std::string smbiosUuidToText(const uint8_t uuid[16])
{
    char out[40]{};
    std::snprintf(out, sizeof(out),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        uuid[3], uuid[2], uuid[1], uuid[0], uuid[5], uuid[4], uuid[7], uuid[6],
        uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
    return out;
}

// 1.98: canonical GUID text -> SMBIOS wire order. Braces, dashes and spaces
// are ignored; the hex digits must be 32 characters.
bool smbiosUuidFromText(const std::string& text, uint8_t out[16])
{
    std::string hex;
    hex.reserve(32);
    for (char c : text) {
        if (c == '{' || c == '}' || c == '-' || c == ' ') continue;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        hex.push_back(c);
    }
    if (hex.size() != 32) return false;
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return static_cast<uint8_t>(c - 'A' + 10);
    };
    auto byteAt = [&](size_t at) {
        return static_cast<uint8_t>((nib(hex[at]) << 4) | nib(hex[at + 1]));
    };
    out[0] = byteAt(6); out[1] = byteAt(4); out[2] = byteAt(2); out[3] = byteAt(0);
    out[4] = byteAt(10); out[5] = byteAt(8);
    out[6] = byteAt(14); out[7] = byteAt(12);
    out[8] = byteAt(16); out[9] = byteAt(18);
    out[10] = byteAt(20); out[11] = byteAt(22); out[12] = byteAt(24);
    out[13] = byteAt(26); out[14] = byteAt(28); out[15] = byteAt(30);
    return true;
}

bool patchSmbiosTable(std::vector<uint8_t>& blob, SmbiosPatchResult& result, std::string& message)
{
    SmbiosPatchOptions defaults;
    return patchSmbiosTableEx(blob, result, message, defaults);
}

std::string smbiosBiosDateReplacement(const std::string& original, const std::string& newDate)
{
    if (newDate.size() != 10 || newDate[2] != '/' || newDate[5] != '/') return {};
    auto digits = [](const std::string& text, size_t from, size_t to) {
        for (size_t i = from; i < to; ++i) {
            if (text[i] < '0' || text[i] > '9') return false;
        }
        return true;
    };
    if (original.size() == 10) {
        if (original[2] != '/' || original[5] != '/' || !digits(original, 0, 2)
            || !digits(original, 3, 5) || !digits(original, 6, 10)) return {};
        return newDate;
    }
    if (original.size() == 8) {
        if (original[2] != '/' || original[5] != '/' || !digits(original, 0, 2)
            || !digits(original, 3, 5) || !digits(original, 6, 8)) return {};
        return newDate.substr(0, 6) + newDate.substr(8, 2);
    }
    return {};
}

bool validateSmbiosTable(const std::vector<uint8_t>& blob, std::string& error)
{
    error.clear();
    if (blob.size() < 12) { error = "SMBIOS blob is too small"; return false; }
    uint32_t tableLength = 0;
    std::memcpy(&tableLength, blob.data() + 4, sizeof(tableLength));
    if (tableLength == 0 || 8 + static_cast<size_t>(tableLength) > blob.size()) {
        error = "SMBIOS header Length does not fit the blob";
        return false;
    }
    const size_t end = 8 + static_cast<size_t>(tableLength);
    size_t pos = 8;
    bool sawEnd = false;
    int count = 0;
    while (pos + 4 <= end) {
        const uint8_t type = blob[pos];
        const uint8_t length = blob[pos + 1];
        if (length < 4) { error = "structure length < 4 at offset " + std::to_string(pos); return false; }
        if (pos + length > end) { error = "structure runs past the table at offset " + std::to_string(pos); return false; }
        const size_t stringsStart = pos + length;
        size_t scan = stringsStart;
        while (scan + 1 < end && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
        if (scan + 1 >= end) { error = "string set not terminated at offset " + std::to_string(pos); return false; }
        const size_t next = scan + 2;
        // String indexes in the fixed part must exist in the set.
        for (size_t i = 4; i < length; ++i) {
            const uint8_t idx = blob[pos + i];
            if (idx == 0) continue;
            const StringRef ref = stringAt(blob, stringsStart, next, idx);
            if (!ref.valid) {
                // only enforce on known string-index fields of types 1/2/3/11/17
                if (type == 1 && (i == 0x04 || i == 0x05 || i == 0x06 || i == 0x07 || i == 0x19 || i == 0x1A)) {
                    error = "type 1 string index out of range at offset " + std::to_string(pos);
                    return false;
                }
                if (type == 2 && (i == 0x05 || i == 0x06 || i == 0x07 || i == 0x08)) {
                    error = "type 2 string index out of range at offset " + std::to_string(pos);
                    return false;
                }
                if (type == 3 && (i == 0x07 || i == 0x08)) {
                    error = "type 3 string index out of range at offset " + std::to_string(pos);
                    return false;
                }
                if (type == 17 && (i == 0x18 || i == 0x19 || i == 0x1A)) {
                    error = "type 17 string index out of range at offset " + std::to_string(pos);
                    return false;
                }
            }
        }
        ++count;
        if (type == 127) { sawEnd = true; break; }
        pos = next;
    }
    if (!sawEnd) { error = "no type 127 end marker"; return false; }
    if (count == 0) { error = "no structures"; return false; }
    return true;
}

bool patchSmbiosTableEx(std::vector<uint8_t>& blob, SmbiosPatchResult& result, std::string& message,
    const SmbiosPatchOptions& options)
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

        auto patchSerial = [&](int fieldOffset, int& counter) {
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
            const std::string original(blob.begin() + static_cast<long long>(ref.offset),
                blob.begin() + static_cast<long long>(ref.offset + ref.length));
            // 1.8: vendor placeholders ("Default string", "To Be Filled By O.E.M.",
            // "0", blank) carry no identity; rewriting them makes a spoofed table
            // look LESS native. Leave them alone and count them.
            if (isPlaceholderSerial(original)) {
                ++result.placeholdersSkipped;
                return;
            }
            // 1.6: keep the OEM pattern (digits stay digits, uppercase stays
            // uppercase, separators stay) instead of a generic serial.
            const std::string replacement = randomSerialLike(original);
            if (replacement != original && replaceString(blob, ref, replacement)) ++counter;
        };

        if (type == 0) {
            // BIOS Information: 04 Vendor, 05 Version, 08 BIOS Release Date
            // (string index). WMI Win32_BIOS.ReleaseDate reads this string.
            if (length > 0x08 && !options.biosDate.empty()) {
                const int index = blob[pos + 0x08];
                const StringRef ref = stringAt(blob, stringsStart, next, index);
                if (ref.valid && ref.length > 0) {
                    const std::string original(blob.begin() + static_cast<long long>(ref.offset),
                        blob.begin() + static_cast<long long>(ref.offset + ref.length));
                    const std::string replacement = smbiosBiosDateReplacement(original, options.biosDate);
                    if (!replacement.empty() && replacement != original
                        && replaceString(blob, ref, replacement)) {
                        ++result.biosDatePatched;
                        ++result.structures;
                    }
                }
            }
        } else if (type == 1) {
            // System Information: 04 Manufacturer, 05 Product, 06 Version,
            // 07 Serial, 08 UUID[16], 18 WakeUpType, 19 SKU, 1A Family.
            if (length >= 0x19) {
                uint8_t uuid[16]{};
                if (options.uuid.empty() || !smbiosUuidFromText(options.uuid, uuid))
                    fillSmbiosUuid(uuid);
                std::memcpy(blob.data() + pos + 0x08, uuid, 16);
                ++result.uuidPatched;
            }
            patchSerial(0x07, result.serialsPatched);
            ++result.structures;
        } else if (type == 2) {
            // Baseboard Information: 05 Product, 06 Version, 07 Serial, 08 Asset Tag.
            if (length >= 0x0F) {
                patchSerial(0x07, result.serialsPatched);
                patchSerial(0x08, result.serialsPatched);
                ++result.structures;
            }
        } else if (type == 3) {
            // System Enclosure: 07 Serial, 08 Asset Tag.
            if (length >= 0x0D) {
                patchSerial(0x07, result.serialsPatched);
                patchSerial(0x08, result.serialsPatched);
                ++result.structures;
            }
        } else if (type == 11) {
            // OEM Strings (04 Count, 05.. string indices). These carry vendor
            // markers ("OEM", "EDK2", "Lenovo", "Dell System") that fingerprinter
            // tables use to match real machines; 1.8 rewrites printable entries.
            if (options.oemStrings && length >= 0x05) {
                const int count = blob[pos + 0x04];
                const size_t maxFields = static_cast<size_t>(length) - 0x05;
                const size_t entries = static_cast<size_t>(count) < maxFields ? static_cast<size_t>(count) : maxFields;
                for (size_t i = 0; i < entries; ++i) {
                    const int index = blob[pos + 0x05 + i];
                    const StringRef ref = stringAt(blob, stringsStart, next, index);
                    if (!ref.valid || ref.length == 0) continue;
                    const std::string original(blob.begin() + static_cast<long long>(ref.offset),
                        blob.begin() + static_cast<long long>(ref.offset + ref.length));
                    bool printable = true;
                    for (char c : original) if (c < 0x20 || c > 0x7E) printable = false;
                    if (!printable) continue;
                    const std::string replacement = randomSerialLike(original);
                    if (replacement != original && replaceString(blob, ref, replacement))
                        ++result.oemStringsPatched;
                }
                if (entries > 0) ++result.structures;
            }
        } else if (type == 17) {
            // Memory Device: 18 Serial Number, 19 Asset Tag, 1A Part Number,
            // 1B..1C Manufacturer string index. Part numbers and serials are
            // read by WMI Win32_PhysicalMemory (SerialNumber / PartNumber).
            if (options.memory && length >= 0x1C) {
                int before = result.serialsPatched;
                patchSerial(0x18, result.memorySerialsPatched);
                patchSerial(0x19, result.memorySerialsPatched);
                patchSerial(0x1A, result.memorySerialsPatched);
                if (result.memorySerialsPatched > before) ++result.structures;
            }
        } else if (type == 4) {
            // Processor Information: 08..0F Processor ID (8 byte raw CPUID).
            if (options.processorId && length >= 0x1A) {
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
        message = "no SMBIOS type 0/1/2/3/4/11/17 structure found";
        return false;
    }
    {
        std::string validationError;
        if (!validateSmbiosTable(blob, validationError)) {
            message = "patched table failed validation: " + validationError;
            return false;
        }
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
        + ", memory ids " + std::to_string(result.memorySerialsPatched)
        + ", OEM strings " + std::to_string(result.oemStringsPatched)
        + ", BIOS date " + std::to_string(result.biosDatePatched)
        + ", placeholders skipped " + std::to_string(result.placeholdersSkipped)
        + ", header fixed " + std::to_string(result.checksumPatched);
    return true;
}

} // namespace spectre
