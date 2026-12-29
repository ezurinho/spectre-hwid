#include "util.hpp"
#include "selfupdate.hpp"

#include <winsock2.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <vector>

#include <nlohmann/json.hpp>

namespace spectre {

std::wstring widen(const std::string& text)
{
    if (text.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(),
        static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
        out.data(), needed);
    return out;
}

std::string utf8(const std::wstring& text)
{
    if (text.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
        out.data(), needed, nullptr, nullptr);
    return out;
}

bool isAdmin()
{
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID group = nullptr;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &group))
        return false;
    CheckTokenMembership(nullptr, group, &admin);
    FreeSid(group);
    return admin != FALSE;
}

bool enablePrivilege(const wchar_t* name)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;

    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr)
            && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

bool relaunchElevated(const std::wstring& args)
{
    wchar_t exe[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) return false;
    const HINSTANCE result = ShellExecuteW(nullptr, L"runas", exe, args.c_str(), nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

std::string winError(DWORD code)
{
    char buffer[512]{};
    const DWORD flags = FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD n = FormatMessageA(flags, nullptr, code, 0, buffer, sizeof(buffer), nullptr);
    std::string text = n ? std::string(buffer, n) : ("error " + std::to_string(code));
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ' || text.back() == '.'))
        text.pop_back();
    return text + " (" + std::to_string(code) + ")";
}

// ---- randomness -------------------------------------------------------------

namespace {

struct IdentityRng {
    bool active = false;
    uint64_t state[4]{};
};

IdentityRng& identityRng()
{
    static IdentityRng rng;
    return rng;
}

std::mutex& identityMutex()
{
    static std::mutex mutex;
    return mutex;
}

uint64_t splitmix64(uint64_t& x)
{
    uint64_t z = (x += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

uint64_t rotl64(uint64_t x, int k)
{
    return (x << k) | (x >> (64 - k));
}

uint64_t xoshiroNext(uint64_t s[4])
{
    const uint64_t result = rotl64(s[1] * 5, 7) * 9;
    const uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl64(s[3], 45);
    return result;
}

} // namespace

void setRandomSeed(uint64_t seed)
{
    std::lock_guard<std::mutex> lock(identityMutex());
    IdentityRng& rng = identityRng();
    uint64_t x = seed ? seed : 0x9E3779B97F4A7C15ull;
    for (int i = 0; i < 4; ++i) rng.state[i] = splitmix64(x);
    rng.active = true;
}

void clearRandomSeed()
{
    std::lock_guard<std::mutex> lock(identityMutex());
    identityRng().active = false;
}

bool randomSeedActive()
{
    std::lock_guard<std::mutex> lock(identityMutex());
    return identityRng().active;
}

uint64_t newRandomSeed()
{
    uint64_t seed = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&seed), sizeof(seed),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 && seed != 0)
        return seed;
    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    seed = static_cast<uint64_t>(qpc.QuadPart) ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32)
        ^ GetTickCount64();
    return seed ? seed : 0xA5A5A5A5A5A5A5A5ull;
}

bool randomBytes(uint8_t* out, size_t count)
{
    if (count == 0) return true;
    {
        std::lock_guard<std::mutex> lock(identityMutex());
        IdentityRng& rng = identityRng();
        if (rng.active) {
            size_t offset = 0;
            while (offset < count) {
                const uint64_t word = xoshiroNext(rng.state);
                const size_t chunk = (count - offset < sizeof(word)) ? (count - offset) : sizeof(word);
                std::memcpy(out + offset, &word, chunk);
                offset += chunk;
            }
            return true;
        }
    }
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(count),
               BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

static uint32_t randomU32()
{
    uint32_t value = 0;
    if (!randomBytes(reinterpret_cast<uint8_t*>(&value), sizeof(value))) value = GetTickCount();
    return value;
}

std::string randomHex(size_t count)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) out.push_back(digits[randomU32() & 0xF]);
    return out;
}

std::string randomAlnum(size_t length)
{
    static const char charset[] = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    std::string out;
    out.reserve(length);
    for (size_t i = 0; i < length; ++i) out.push_back(charset[randomU32() % (sizeof(charset) - 1)]);
    return out;
}

// Serial-like: leading letter, then uppercase alphanumerics. OEM serials are
// printable ASCII and space padded; keeping the same shape avoids anomaly rules.
std::string randomSerial(size_t length)
{
    if (length == 0) return {};
    static const char letters[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const char rest[] = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    std::string out;
    out.reserve(length);
    out.push_back(letters[randomU32() % (sizeof(letters) - 1)]);
    for (size_t i = 1; i < length; ++i) out.push_back(rest[randomU32() % (sizeof(rest) - 1)]);
    return out;
}

std::string randomSerialLike(const std::string& original)
{
    if (original.empty()) return {};
    static const char upper[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const char lower[] = "abcdefghijkmnpqrstuvwxyz";
    static const char digits[] = "0123456789";
    const char* hex = "0123456789ABCDEF";
    auto looksHex = [&]() {
        for (char c : original) {
            if (c == ' ' || c == '-') continue;
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    };
    const bool isHex = looksHex();
    std::string out = original;
    for (int attempt = 0; attempt < 8; ++attempt) {
        for (size_t i = 0; i < original.size(); ++i) {
            const char c = original[i];
            if (c >= '0' && c <= '9') out[i] = digits[randomU32() % (sizeof(digits) - 1)];
            else if (c >= 'A' && c <= 'Z')
                out[i] = isHex ? hex[10 + randomU32() % 6] : upper[randomU32() % (sizeof(upper) - 1)];
            else if (c >= 'a' && c <= 'z')
                out[i] = isHex ? static_cast<char>(hex[10 + randomU32() % 6] - 'A' + 'a')
                               : lower[randomU32() % (sizeof(lower) - 1)];
            else out[i] = c; // punctuation, spaces and padding stay put
        }
        if (out != original) break;
    }
    if (out == original) {
        // Extremely short input (one digit, one letter): force a difference.
        for (size_t i = 0; i < out.size(); ++i) {
            if (out[i] >= '0' && out[i] <= '9') { out[i] = digits[(out[i] - '0' + 1 + randomU32() % 8) % 10]; break; }
            if (out[i] >= 'A' && out[i] <= 'Z') { out[i] = upper[(out[i] - 'A' + 1 + randomU32() % 20) % (sizeof(upper) - 1)]; break; }
            if (out[i] >= 'a' && out[i] <= 'z') { out[i] = lower[(out[i] - 'a' + 1 + randomU32() % 20) % (sizeof(lower) - 1)]; break; }
        }
    }
    return out;
}

std::string randomGuid()
{
    uint8_t b[16]{};
    randomBytes(b, sizeof(b));
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40); // version 4
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80); // RFC 4122 variant
    char out[40]{};
    std::snprintf(out, sizeof(out),
        "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}

std::string randomGuidPlain()
{
    const std::string braced = randomGuid();
    return braced.substr(1, braced.size() - 2);
}

std::string randomMac(bool colon)
{
    uint8_t b[6]{};
    randomBytes(b, sizeof(b));
    b[0] = static_cast<uint8_t>((b[0] & 0xFC) | 0x02); // locally administered, unicast
    char out[32]{};
    if (colon)
        std::snprintf(out, sizeof(out), "%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
    else
        std::snprintf(out, sizeof(out), "%02X%02X%02X%02X%02X%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
    return out;
}

// Same shape as a retail product id: 00330-80000-00000-AA123
std::string randomProductId()
{
    char out[48]{};
    auto group = [](int digits) {
        std::string s;
        for (int i = 0; i < digits; ++i) s.push_back(static_cast<char>('0' + randomU32() % 10));
        return s;
    };
    const int first = 10000 + static_cast<int>(randomU32() % 90000);
    std::snprintf(out, sizeof(out), "%05d-%s-%s-AA%03d", first, group(5).c_str(), group(5).c_str(),
        static_cast<int>(randomU32() % 1000));
    return out;
}

std::string randomNvidiaId()
{
    auto group = [](int digits) {
        std::string s;
        for (int i = 0; i < digits; ++i) {
            int d = static_cast<int>(randomU32() % 10);
            if (i == 0 && d == 0) d = 1 + static_cast<int>(randomU32() % 9);
            s.push_back(static_cast<char>('0' + d));
        }
        return s;
    };
    return group(4) + "-" + group(5) + "-" + group(4) + "-" + group(9);
}

// 1.78: keep the shape of the original GUID (braces, letter case).
std::string randomGuidLike(const std::string& original)
{
    std::string guid = randomGuid();
    const bool braced = original.size() >= 2 && original.front() == '{' && original.back() == '}';
    bool upper = false;
    for (char c : original) {
        if (c >= 'A' && c <= 'F') { upper = true; break; }
    }
    if (upper) {
        for (char& c : guid) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    if (!braced) guid = guid.substr(1, guid.size() - 2);
    return guid;
}

std::string randomDigits(size_t count)
{
    std::string out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        int d = static_cast<int>(randomU32() % 10);
        if (i == 0 && d == 0) d = 1 + static_cast<int>(randomU32() % 9);
        out.push_back(static_cast<char>('0' + d));
    }
    return out;
}

std::vector<uint8_t> randomBinaryId(const std::vector<uint8_t>& original)
{
    std::vector<uint8_t> out = original;
    if (out.empty()) return out;
    size_t keep = 0;
    // Binary SID: revision 1, at least one sub-authority, NT authority (5),
    // then one DWORD per sub-authority.
    if (out.size() >= 8 && out[0] == 1 && out[1] >= 1
        && out[2] == 0 && out[3] == 0 && out[4] == 0 && out[5] == 0 && out[6] == 0 && out[7] == 5
        && out.size() == 8 + static_cast<size_t>(out[1]) * 4) {
        keep = 8;
    }
    if (out.size() > keep) randomBytes(out.data() + keep, out.size() - keep);
    return out;
}

std::string randomSidText(const std::string& original)
{
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= original.size()) {
        const size_t dash = original.find('-', start);
        parts.push_back(original.substr(start, dash == std::string::npos ? std::string::npos : dash - start));
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    if (parts.size() < 7 || parts[0] != "S" || parts[1] != "1" || parts[2] != "5" || parts[3] != "21") return {};
    for (size_t i = 4; i < parts.size(); ++i) {
        if (parts[i].empty()) return {};
        for (char c : parts[i]) if (c < '0' || c > '9') return {};
    }
    std::string out = "S-1-5-21";
    for (size_t i = 4; i < parts.size(); ++i) out += "-" + randomDigits(10);
    return out;
}

bool isDiskIdShape(const std::string& text)
{
    if (text.size() < 10 || text[8] != '-') return false;
    for (size_t i = 0; i < 8; ++i) {
        const char c = text[i];
        const bool digit = c >= '0' && c <= '9';
        const bool lowerHex = c >= 'a' && c <= 'f';
        const bool upperHex = c >= 'A' && c <= 'F';
        if (!digit && !lowerHex && !upperHex) return false;
    }
    return true;
}

std::string randomDiskIdLike(const std::string& original)
{
    if (!isDiskIdShape(original)) return {};
    bool upper = false;
    for (size_t i = 0; i < 8; ++i) {
        if (original[i] >= 'A' && original[i] <= 'F') upper = true;
    }
    std::string out = randomHex(8);
    if (upper) {
        for (char& c : out) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    out += original.substr(8);
    return out;
}

std::string cleanSummaryLine(int files, bool dryRun)
{
    return std::string(dryRun ? "+ would remove " : "+ removed ") + std::to_string(files) + " files";
}

bool isDiskSerialShape(const std::string& text)
{
    if (text.size() < 3 || text.back() != '.') return false;
    const std::string body = text.substr(0, text.size() - 1);
    size_t group = 0;
    for (char c : body) {
        if (c == '_') {
            if (group == 0) return false;
            group = 0;
            continue;
        }
        const bool digit = c >= '0' && c <= '9';
        const bool lowerHex = c >= 'a' && c <= 'f';
        const bool upperHex = c >= 'A' && c <= 'F';
        if (!digit && !lowerHex && !upperHex) return false;
        ++group;
    }
    return group > 0;
}

std::string randomDiskSerialLike(const std::string& original)
{
    if (!isDiskSerialShape(original)) return {};
    bool upper = false, lower = false;
    for (char c : original) {
        if (c >= 'A' && c <= 'F') upper = true;
        if (c >= 'a' && c <= 'f') lower = true;
    }
    const char* alphabet = upper ? "0123456789ABCDEF" : lower ? "0123456789abcdef" : "0123456789";
    const size_t base = upper || lower ? 16 : 10;
    std::string out = original;
    for (char& c : out) {
        if (c == '_' || c == '.') continue;
        c = alphabet[randomU32() % base];
    }
    if (out == original) {
        const size_t at = out.find_first_not_of("_.");
        if (at != std::string::npos) out[at] = alphabet[(out[at] == alphabet[0]) ? 1 : 0];
    }
    return out;
}

bool patchDeviceIdentifierPage(std::vector<uint8_t>& page, const std::string& newSerial)
{
    if (page.size() < 13) return false;
    if (page[8] != 'e' || page[9] != 'u' || page[10] != 'i' || page[11] != '.') return false;
    std::string digits;
    for (char c : newSerial) {
        if (c == '_' || c == '.') continue;
        digits.push_back(c);
    }
    if (digits.empty() || page.size() - 12 != digits.size()) return false;
    bool upper = false, lower = false;
    for (size_t i = 12; i < page.size(); ++i) {
        const uint8_t c = page[i];
        const bool digit = c >= '0' && c <= '9';
        const bool lowerHex = c >= 'a' && c <= 'f';
        const bool upperHex = c >= 'A' && c <= 'F';
        if (!digit && !lowerHex && !upperHex) return false;
        if (upperHex) upper = true;
        if (lowerHex) lower = true;
    }
    for (size_t i = 0; i < digits.size(); ++i) {
        char c = digits[i];
        if (upper && c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        if (lower && !upper && c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        page[12 + i] = static_cast<uint8_t>(c);
    }
    return true;
}

std::string randomUuidLike(const std::string& original)
{
    const bool lower = isGuidText(original, false, false, 0);
    const bool upper = !lower && isGuidText(original, false, true, 0);
    if (!lower && !upper) return {};
    std::string guid = randomGuidPlain();
    if (upper) {
        for (char& c : guid) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    // Keep the version and variant nibble of the original so a v1 UUID stays v1.
    for (size_t pos : { static_cast<size_t>(14), static_cast<size_t>(19) }) {
        const char c = original[pos];
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (hex) guid[pos] = c;
    }
    if (guid == original) {
        const char first = guid[0];
        guid[0] = first == '0' ? '1' : '0';
    }
    return guid;
}

std::string randomUuidStyled(const std::string& original)
{
    if (original.empty()) return {};
    const bool braced = original.size() == 38 && original.front() == '{' && original.back() == '}';
    const std::string inner = braced ? original.substr(1, 36) : original;
    std::string next = randomUuidLike(inner);
    if (next.empty()) return {};
    if (braced) next = "{" + next + "}";
    return next;
}

std::string guidTextLike(const std::string& plainGuid, const std::string& original)
{
    const bool lower = isGuidText(plainGuid, false, false, 0);
    const bool upper = !lower && isGuidText(plainGuid, false, true, 0);
    if (!lower && !upper) return {};
    const bool braced = original.size() >= 2 && original.front() == '{' && original.back() == '}';
    bool wantUpper = false;
    for (char c : original) {
        if (c >= 'A' && c <= 'F') { wantUpper = true; break; }
    }
    std::string out = plainGuid;
    if (wantUpper) {
        for (char& c : out) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
    }
    if (braced) out = "{" + out + "}";
    return out;
}

// 1.98: write any GUID text (braced or plain, any case) with the braces and
// letter case of an old value. Used by the mirror caches that copy a value
// spectre already rotated (HardwareCache, Office, DevDiv, SQM WOW64).
std::string restyleGuid(const std::string& guid, const std::string& original)
{
    const bool bracedIn = guid.size() == 38 && guid.front() == '{' && guid.back() == '}';
    const std::string inner = bracedIn ? guid.substr(1, 36) : guid;
    const bool lower = isGuidText(inner, false, false, 0);
    const bool upper = !lower && isGuidText(inner, false, true, 0);
    if (!lower && !upper) return {};
    const bool wantBraced = original.size() == 38 && original.front() == '{' && original.back() == '}';
    const bool oldLower = isGuidText(original, wantBraced, false, 0);
    const bool oldUpper = !oldLower && isGuidText(original, wantBraced, true, 0);
    if (!oldLower && !oldUpper) return {};
    const bool wantUpper = oldUpper;
    std::string out = inner;
    if (wantUpper) {
        for (char& c : out) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
    } else {
        for (char& c : out) {
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        }
    }
    if (wantBraced) out = "{" + out + "}";
    return out;
}

bool sameGuidNoCase(const std::string& a, const std::string& b)
{
    auto inner = [](const std::string& text) {
        std::string out;
        for (char c : text) {
            if (c == '{' || c == '}' || c == ' ') continue;
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
            out.push_back(c);
        }
        return out;
    };
    const std::string x = inner(a), y = inner(b);
    return !x.empty() && x == y;
}

bool sameDiskSerial(const std::string& a, const std::string& b)
{
    auto trim = [](const std::string& text) {
        size_t first = 0, last = text.size();
        while (first < last && (text[first] == ' ' || text[first] == '\t')) ++first;
        while (last > first && (text[last - 1] == ' ' || text[last - 1] == '\t')) --last;
        std::string out = text.substr(first, last - first);
        for (char& c : out) {
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        }
        return out;
    };
    const std::string x = trim(a), y = trim(b);
    return !x.empty() && x == y;
}

std::string restyleDiskSerial(const std::string& newSerial, const std::string& oldTemplate)
{
    if (!isDiskSerialShape(newSerial) || !isDiskSerialShape(oldTemplate)) return {};
    if (newSerial.size() != oldTemplate.size()) return {};
    std::string out = newSerial;
    for (size_t i = 0; i < out.size(); ++i) {
        const char t = oldTemplate[i];
        if (t == '_' || t == '.') {
            out[i] = t;
            continue;
        }
        char c = out[i];
        if (t >= 'a' && t <= 'z') {
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        } else if (t >= 'A' && t <= 'Z') {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
        out[i] = c;
    }
    return out;
}

bool isXboxDeviceId(const std::string& text)
{
    if (text.size() != 16 || text[0] != 'F') return false;
    for (char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string randomXboxDeviceId(const std::string& original)
{
    if (!isXboxDeviceId(original)) return {};
    std::string out = "F" + randomHexUpper(8).substr(0, 15);
    if (out == original) out[15] = out[15] == '0' ? '1' : '0';
    return out;
}

// 1.97: GDID ValidDeviceId copies look like 02cqapajortelqsc.
bool isValidDeviceIdShape(const std::string& text)
{
    if (text.size() != 16 || text[0] != '0' || text[1] != '2') return false;
    for (size_t i = 2; i < text.size(); ++i) {
        const char c = text[i];
        const bool lower = c >= 'a' && c <= 'z';
        const bool digit = c >= '0' && c <= '9';
        if (!lower && !digit) return false;
    }
    return true;
}

std::string randomValidDeviceIdLike(const std::string& original)
{
    if (!isValidDeviceIdShape(original)) return {};
    std::string out = original;
    for (size_t i = 2; i < out.size(); ++i) {
        const char c = original[i];
        if (c >= '0' && c <= '9') out[i] = static_cast<char>('0' + randomU32() % 10);
        else out[i] = static_cast<char>('a' + randomU32() % 26);
    }
    if (out == original) {
        for (size_t i = 2; i < out.size(); ++i) {
            const char c = original[i];
            if (c >= '0' && c <= '9') { out[i] = c == '0' ? '1' : '0'; break; }
            out[i] = c == 'a' ? 'b' : 'a';
            break;
        }
    }
    return out;
}

std::string randomProductIdLike(const std::string& original)
{
    if (!isProductIdLike(original)) return {};
    std::string out = original;
    const bool oemSuffix = original.size() == 23 && original.compare(20, 3, "OEM") == 0;
    for (size_t i = 0; i < out.size(); ++i) {
        if (i == 18 || i == 19) continue;
        if (oemSuffix && i >= 20) continue;
        const char c = original[i];
        if (c >= '0' && c <= '9') out[i] = static_cast<char>('0' + randomU32() % 10);
        else if (c >= 'A' && c <= 'Z') out[i] = static_cast<char>('A' + randomU32() % 26);
    }
    if (out == original) {
        for (size_t i = 0; i < 17; ++i) {
            const char c = original[i];
            if (c >= '0' && c <= '9') { out[i] = c == '0' ? '1' : '0'; break; }
        }
    }
    return out;
}

std::string randomTextLike(const std::string& original)
{
    if (original.empty()) return {};
    static const char* kLowerHex = "0123456789abcdef";
    static const char* kUpperHex = "0123456789ABCDEF";
    std::string out = original;
    for (char& c : out) {
        if (c >= '0' && c <= '9') c = static_cast<char>('0' + randomU32() % 10);
        else if (c >= 'a' && c <= 'f') c = kLowerHex[randomU32() % 16];
        else if (c >= 'A' && c <= 'F') c = kUpperHex[randomU32() % 16];
        else if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + randomU32() % 26);
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + randomU32() % 26);
    }
    if (out == original) {
        for (char& c : out) {
            if (c >= '0' && c <= '9') { c = c == '9' ? '0' : static_cast<char>(c + 1); break; }
            if (c >= 'a' && c <= 'z') { c = c == 'z' ? 'a' : static_cast<char>(c + 1); break; }
            if (c >= 'A' && c <= 'Z') { c = c == 'Z' ? 'A' : static_cast<char>(c + 1); break; }
        }
    }
    return out;
}

bool isMachineIdShape(const std::string& text)
{
    if (text.empty()) return false;
    for (char c : text) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || c == '-' || c == '_' || c == '{' || c == '}';
        if (!ok) return false;
    }
    return true;
}

std::string parseMachineGuidFile(const std::vector<uint8_t>& bytes)
{
    if (bytes.size() < 4 || bytes.size() % 2 != 0) return {};
    std::string out;
    for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
        const uint16_t ch = static_cast<uint16_t>(bytes[i] | (bytes[i + 1] << 8));
        if (ch == '\r' || ch == '\n' || ch == 0) continue;
        if (ch < 0x20 || ch > 0x7E) return {};
        out.push_back(static_cast<char>(ch));
    }
    if (!isGuidText(out, true, false, 0) && !isGuidText(out, true, true, 0)) return {};
    return out;
}

std::vector<uint8_t> machineGuidFileBytes(const std::string& plainGuid)
{
    if (!isGuidText(plainGuid, false, false, 0) && !isGuidText(plainGuid, false, true, 0)) return {};
    std::string text = "{" + plainGuid + "}";
    for (char& c : text) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    std::vector<uint8_t> bytes;
    bytes.reserve(text.size() * 2);
    for (char c : text) {
        bytes.push_back(static_cast<uint8_t>(c));
        bytes.push_back(0);
    }
    return bytes;
}

// 1.70: real CHIDs are UUID v5 shaped. Build one from random bytes so a
// fresh value never looks like a v4 GUID next to the derived entries.
std::string randomChid()
{
    uint8_t b[16]{};
    randomBytes(b, sizeof(b));
    char name[40]{};
    std::snprintf(name, sizeof(name),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return chidV5("{9c8e7b4a-2f3d-4b6a-9e1c-5d7f8a2b3c4d}", std::string("spectre:random:") + name);
}

// 1.98: Windows writes ComputerHardwareId and ComputerHardwareIds as lowercase
// braced GUIDs on many installs. Keep the original case and braces so a spoof
// does not change the value style.
std::string randomChidLike(const std::string& original)
{
    return restyleGuid(randomChid(), original);
}

// 1.70: count the GUIDs in a REG_MULTI_SZ ComputerHardwareIds value. Real
// Windows lists have many entries; keeping the old count avoids a short,
// suspicious list. Empty or broken input falls back to 10.
int chidCountFromMultiSz(const std::vector<uint8_t>& bytes)
{
    const size_t cells = bytes.size() / sizeof(wchar_t);
    if (cells < 2) return 10;
    std::wstring text(cells, L'\0');
    std::memcpy(text.data(), bytes.data(), cells * sizeof(wchar_t));
    int entries = 0;
    size_t i = 0;
    while (i < cells) {
        const size_t start = i;
        while (i < cells && text[i] != L'\0') ++i;
        if (i > start) ++entries;
        if (i >= cells) break;
        ++i;
        if (i < cells && text[i] == L'\0') break;
    }
    if (entries < 1) return 10;
    if (entries > 32) return 32;
    return entries;
}

std::wstring randomHostname()
{
    return L"DESKTOP-" + widen(randomAlnum(7));
}

// 1.74: new Windows InstallDate epoch. Keeps the date in the past and after
// the original install when possible. Pure, tested.
uint32_t randomInstallDate(uint32_t original, uint32_t now, uint32_t rnd, bool tuneBounds)
{
    const uint32_t day = 86400u;
    if (now < day * 2) return original;
    uint32_t low = 0;
    uint32_t high = now - day;
    if (original == 0 || original > now) {
        low = now > day * 365 ? now - day * 365 : day;
    } else if (tuneBounds) {
        const uint32_t back = original > day * 180 ? original - day * 180 : day;
        const uint32_t fwd = original + day * 180;
        low = std::max(back, now > day * 365 * 5 ? now - day * 365 * 5 : day);
        high = std::min(fwd, now - day);
    } else {
        low = std::max(original, now > day * 365 * 3 ? now - day * 365 * 3 : day);
        high = now - day;
    }
    if (low > high) low = high;
    const uint32_t span = high - low + 1;
    uint32_t value = low + (span > 0 ? rnd % span : 0);
    if (value == original && span > 1) value = low + ((rnd + 1) % span);
    return value;
}

std::string formatEpochDate(uint32_t epoch)
{
    if (epoch == 0) return {};
    const std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
    if (gmtime_s(&tm, &t) != 0) return {};
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    return buf;
}

uint32_t filetimeToEpoch(uint64_t filetime)
{
    const uint64_t unixEpoch = 11644473600ULL;
    if (filetime < unixEpoch * 10000000ULL) return 0;
    const uint64_t seconds = filetime / 10000000ULL - unixEpoch;
    if (seconds > 0xFFFFFFFFULL) return 0;
    return static_cast<uint32_t>(seconds);
}

uint64_t installTimeForDate(uint32_t epoch, uint64_t originalFiletime)
{
    const uint64_t unixEpoch = 11644473600ULL;
    return (static_cast<uint64_t>(epoch) + unixEpoch) * 10000000ULL + (originalFiletime % 10000000ULL);
}

uint64_t shiftFiletime(uint64_t filetime, int64_t delta)
{
    if (filetime == 0) return 0;
    if (delta < 0) {
        const uint64_t back = static_cast<uint64_t>(-(delta + 1)) + 1ULL;
        if (back >= filetime) return 0;
        return filetime - back;
    }
    return filetime + static_cast<uint64_t>(delta);
}

std::string formatFiletimeDate(uint64_t filetime)
{
    const uint32_t epoch = filetimeToEpoch(filetime);
    if (epoch == 0) return {};
    const std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
    if (gmtime_s(&tm, &t) != 0) return {};
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

std::string windowsBuildLabel(int major, int minor, int build, int ubr)
{
    if (major <= 0) return {};
    std::string out = std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(build);
    if (ubr > 0) out += "." + std::to_string(ubr);
    return out;
}

std::string windowsEditionLabel(const std::string& productName, int build)
{
    if (productName.empty()) return {};
    if (build >= 22000 && productName.rfind("Windows 10", 0) == 0)
        return "Windows 11" + productName.substr(10);
    return productName;
}

std::string windowsFullLabel(const std::string& productName, int build, const std::string& displayVersion)
{
    std::string edition = windowsEditionLabel(productName, build);
    if (edition.empty()) return {};
    if (!displayVersion.empty()) edition += " " + displayVersion;
    return edition;
}

bool biosDatesMatch(const std::string& registryDate, const std::string& smbiosDate)
{
    if (registryDate.empty() || smbiosDate.empty()) return false;
    if (registryDate == smbiosDate) return true;
    if (registryDate.size() == 10 && smbiosDate.size() == 8)
        return smbiosDate == registryDate.substr(0, 6) + registryDate.substr(8, 2);
    return false;
}

// 1.71: pure shape checks for --consistency. They read text only, so the tests
// can pin every rule without touching the registry or disk.
bool isGuidText(const std::string& text, bool braced, bool upper, int requiredVersion)
{
    std::string body = text;
    if (braced) {
        if (body.size() != 38 || body.front() != '{' || body.back() != '}') return false;
        body = body.substr(1, 36);
    } else {
        if (body.size() != 36) return false;
    }
    for (size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
            continue;
        }
        const bool digit = c >= '0' && c <= '9';
        const bool lowerHex = c >= 'a' && c <= 'f';
        const bool upperHex = c >= 'A' && c <= 'F';
        if (!digit && !(upper ? upperHex : lowerHex)) return false;
    }
    if (requiredVersion != 0) {
        const char ver = body[14];
        if (ver != static_cast<char>('0' + requiredVersion)) return false;
        const char variant = body[19];
        const char v = (variant >= 'A' && variant <= 'F') ? static_cast<char>(variant - 'A' + 'a') : variant;
        if (v != '8' && v != '9' && v != 'a' && v != 'b') return false;
    }
    return true;
}

bool isProductIdShape(const std::string& text)
{
    if (text.size() != 23) return false;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (i == 5 || i == 11 || i == 17) {
            if (c != '-') return false;
        } else if (i == 18 || i == 19) {
            if (c != 'A') return false;
        } else if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

// 1.97: retail and OEM product ids: 00330-80000-00000-AA996 or
// 00328-90000-00000-AAOEM.
bool isProductIdLike(const std::string& text)
{
    if (text.size() != 23) return false;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (i == 5 || i == 11 || i == 17) {
            if (c != '-') return false;
            continue;
        }
        if (i == 18 || i == 19) {
            if (c != 'A') return false;
            continue;
        }
        if (i >= 20) {
            const bool digit = c >= '0' && c <= '9';
            const bool upper = c >= 'A' && c <= 'Z';
            if (!digit && !upper) return false;
            continue;
        }
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool isBiosDateShape(const std::string& text, int nowYear)
{
    if (text.size() != 10 || text[2] != '/' || text[5] != '/') return false;
    for (size_t i = 0; i < text.size(); ++i) {
        if (i == 2 || i == 5) continue;
        if (text[i] < '0' || text[i] > '9') return false;
    }
    const int month = (text[0] - '0') * 10 + (text[1] - '0');
    const int day = (text[3] - '0') * 10 + (text[4] - '0');
    const int year = (text[6] - '0') * 1000 + (text[7] - '0') * 100 + (text[8] - '0') * 10 + (text[9] - '0');
    if (month < 1 || month > 12) return false;
    if (day < 1 || day > 31) return false;
    if (year < 2005 || year > nowYear + 1) return false;
    return true;
}

bool isIsoDateShape(const std::string& text, int nowYear)
{
    if (text.size() != 10 || text[4] != '-' || text[7] != '-') return false;
    for (size_t i = 0; i < text.size(); ++i) {
        if (i == 4 || i == 7) continue;
        if (text[i] < '0' || text[i] > '9') return false;
    }
    const int year = (text[0] - '0') * 1000 + (text[1] - '0') * 100 + (text[2] - '0') * 10 + (text[3] - '0');
    const int month = (text[5] - '0') * 10 + (text[6] - '0');
    const int day = (text[8] - '0') * 10 + (text[9] - '0');
    if (month < 1 || month > 12) return false;
    if (day < 1 || day > 31) return false;
    if (year < 2005 || year > nowYear) return false;
    return true;
}

std::string biosDateToIso(const std::string& text)
{
    if (text.size() != 10 || text[2] != '/' || text[5] != '/') return {};
    for (size_t i = 0; i < text.size(); ++i) {
        if (i == 2 || i == 5) continue;
        if (text[i] < '0' || text[i] > '9') return {};
    }
    return text.substr(6, 4) + "-" + text.substr(0, 2) + "-" + text.substr(3, 2);
}

bool isHostnameShape(const std::string& text)
{
    if (text.empty() || text.size() > 15) return false;
    if (text.front() == '-' || text.back() == '-') return false;
    bool hasLetter = false;
    for (char c : text) {
        if (c >= 'A' && c <= 'Z') hasLetter = true;
        else if (c >= 'a' && c <= 'z') hasLetter = true;
        else if (c >= '0' && c <= '9') {}
        else if (c == '-') {}
        else return false;
    }
    return hasLetter;
}

namespace {

std::string guidKey(const std::string& text)
{
    std::string out;
    for (char c : text) {
        if (c == '{' || c == '}' || c == ' ' || c == '\t') continue;
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        out.push_back(c);
    }
    return out;
}

} // namespace

std::string matchAdapterMac(const std::vector<std::pair<std::string, std::string>>& adapters,
    const std::string& instanceId)
{
    const std::string key = guidKey(instanceId);
    if (key.empty()) return {};
    for (const auto& adapter : adapters) {
        if (guidKey(adapter.first) == key) return adapter.second;
    }
    return {};
}

std::string adapterMacForInstance(const std::string& instanceId)
{
    if (instanceId.empty()) return {};
    ULONG size = 0;
    if (GetAdaptersInfo(nullptr, &size) != ERROR_BUFFER_OVERFLOW || size == 0) return {};
    std::vector<uint8_t> buffer(size);
    if (GetAdaptersInfo(reinterpret_cast<PIP_ADAPTER_INFO>(buffer.data()), &size) != NO_ERROR) return {};
    std::vector<std::pair<std::string, std::string>> adapters;
    for (PIP_ADAPTER_INFO info = reinterpret_cast<PIP_ADAPTER_INFO>(buffer.data()); info; info = info->Next) {
        if (info->AddressLength != 6) continue;
        adapters.emplace_back(info->AdapterName, formatMac(info->Address, false));
    }
    return matchAdapterMac(adapters, instanceId);
}

namespace {

uint64_t fnv1a64(const std::string& text, uint64_t seed)
{
    uint64_t h = seed;
    for (unsigned char c : text) {
        h ^= c;
        h *= 0x100000001B3ull;
    }
    return h;
}

} // namespace

// SHA-1 in ~50 lines: BCrypt is already linked but a local implementation keeps
// chidV5 working from the test harness and any context without BCrypt state.
namespace {

void sha1Block(const uint8_t block[64], uint32_t h[5])
{
    uint32_t w[80]{};
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) | (static_cast<uint32_t>(block[i * 4 + 1]) << 16)
            | (static_cast<uint32_t>(block[i * 4 + 2]) << 8) | static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) {
        const uint32_t v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (v << 1) | (v >> 31);
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f = 0, k = 0;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        const uint32_t temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = temp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void sha1(const std::string& data, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    size_t pos = 0;
    while (pos + 64 <= data.size()) {
        uint8_t block[64];
        std::memcpy(block, data.data() + pos, 64);
        sha1Block(block, h);
        pos += 64;
    }
    uint8_t tail[128]{};
    const size_t rest = data.size() - pos;
    if (rest) std::memcpy(tail, data.data() + pos, rest);
    tail[rest] = 0x80;
    const size_t total = (rest + 1 + 8 <= 64) ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(data.size()) * 8;
    for (int i = 0; i < 8; ++i) tail[total - 8 + i] = static_cast<uint8_t>(bits >> (56 - i * 8));
    uint8_t block[64];
    std::memcpy(block, tail, 64);
    sha1Block(block, h);
    if (total == 128) {
        std::memcpy(block, tail + 64, 64);
        sha1Block(block, h);
    }
    for (int i = 0; i < 5; ++i) {
        out[i * 4] = static_cast<uint8_t>(h[i] >> 24);
        out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
        out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
    }
}

} // namespace

// 1.8: RFC 4122 UUID v5: SHA-1(namespace bytes || name), version 5, variant 10.
std::string chidV5(const std::string& namespaceId, const std::string& name)
{
    uint8_t ns[16]{};
    bool haveNs = false;
    {
        // Accept a 38-char braced GUID, 36-char plain GUID or raw 16 bytes.
        std::string hex;
        for (char c : namespaceId) {
            if (c == '{' || c == '}' || c == '-') continue;
            hex.push_back(c);
        }
        if (hex.size() == 32) {
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            bool ok = true;
            for (int i = 0; i < 16; ++i) {
                const int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
                if (hi < 0 || lo < 0) { ok = false; break; }
                ns[i] = static_cast<uint8_t>((hi << 4) | lo);
            }
            haveNs = ok;
        }
        if (!haveNs) {
            // fallback namespace: 6ba7b810-9dad-11d1-80b4-00c04fd430c8 (DNS)
            const uint8_t dns[16] = { 0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8 };
            std::memcpy(ns, dns, 16);
        }
    }
    std::string input;
    input.reserve(16 + name.size());
    input.append(reinterpret_cast<const char*>(ns), 16);
    input.append(name);
    uint8_t digest[20]{};
    sha1(input, digest);
    uint8_t b[16]{};
    std::memcpy(b, digest, 16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x50);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char out[40]{};
    std::snprintf(out, sizeof(out),
        "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}

// 1.8: deterministic CHID derived from a serial: same input -> same GUID (v5).
std::string derivedChid(const std::string& seed)
{
    return chidV5("{9c8e7b4a-2f3d-4b6a-9e1c-5d7f8a2b3c4d}", "spectre:" + seed);
}

bool parseMac(const std::string& text, uint8_t out[6])
{
    std::string hex;
    for (char c : text) {
        if (c == ':' || c == '-' || c == ' ') continue;
        hex.push_back(c);
    }
    if (hex.size() != 12) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 6; ++i) {
        const int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string formatMac(const uint8_t mac[6], bool colon)
{
    char out[32]{};
    if (colon)
        std::snprintf(out, sizeof(out), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    else
        std::snprintf(out, sizeof(out), "%02X%02X%02X%02X%02X%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return out;
}

bool macIsMulticast(const uint8_t mac[6]) { return (mac[0] & 0x01) != 0; }
bool macIsLocallyAdministered(const uint8_t mac[6]) { return (mac[0] & 0x02) != 0; }

// 1.8: physical NICs keep their vendor OUI; the suffix is randomized. The
// result is always a unicast, non-zero MAC that differs from the input.
std::string deriveMacFromOriginal(const std::string& original, bool colon)
{
    uint8_t mac[6]{};
    if (!parseMac(original, mac)) return randomMac(colon);
    const bool laa = macIsLocallyAdministered(mac);
    for (int attempt = 0; attempt < 16; ++attempt) {
        uint8_t next[6]{};
        std::memcpy(next, mac, 3);
        if (!randomBytes(next + 3, 3)) {
            next[3] = static_cast<uint8_t>(randomU32() & 0xFF);
            next[4] = static_cast<uint8_t>(randomU32() & 0xFF);
            next[5] = static_cast<uint8_t>(randomU32() & 0xFF);
        }
        // Preserve OUI semantics: universal stays universal, LAA stays LAA,
        // multicast is never produced (physical NICs are unicast).
        if (laa) next[0] = static_cast<uint8_t>(next[0] | 0x02);
        else next[0] = static_cast<uint8_t>(next[0] & ~0x02);
        next[0] = static_cast<uint8_t>(next[0] & 0xFE);
        bool same = true, nonzero = false;
        for (int i = 0; i < 6; ++i) {
            if (next[i] != mac[i]) same = false;
            if (next[i] != 0) nonzero = true;
        }
        if (!same && nonzero) return formatMac(next, colon);
    }
    return randomMac(colon);
}

// 1.98: always derive the next override from the real adapter MAC when it is
// known. A leftover override with a wrong OUI or LAA bit then heals on the next
// spoof instead of being copied forward.
std::string pickMacBase(const std::string& permanent, const std::string& live,
    const std::string& overrideValue)
{
    uint8_t mac[6]{};
    if (parseMac(permanent, mac)) return permanent;
    if (parseMac(live, mac)) return live;
    if (parseMac(overrideValue, mac)) return overrideValue;
    return {};
}

// 1.8: skip virtual / tunnel / debug / Bluetooth / Wi-Fi Direct adapters so
// we only touch real Ethernet / Wi-Fi hardware (kernel research rank 4).
bool shouldSpoofNic(const std::string& description)
{
    std::string lower;
    lower.reserve(description.size());
    for (char c : description) lower.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    static const char* const kSkip[] = {
        "wan miniport", "virtual", "vmware", "hyper-v", "virtualbox", "loopback", "tap-", "tap ",
        "vpn", "bluetooth", "wi-fi direct", "wifi direct", "kernel debug", "npcap", "pcap",
        "teredo", "isatap", "6to4", "tunnel", "microsoft wi-fi", "apple mobile device ethernet", "pseudo"
    };
    for (const char* pat : kSkip) if (lower.find(pat) != std::string::npos) return false;
    static const char* const kKeep[] = {
        "realtek", "intel", "ethernet", "wireless", "wi-fi", "wifi", "802.11", "gbe", "gigabit",
        "killer", "broadcom", "atheros", "mediatek", "marvell", "usb gbe"
    };
    for (const char* pat : kKeep) if (lower.find(pat) != std::string::npos) return true;
    return false;
}

std::string randomHexUpper(size_t bytes)
{
    uint8_t buffer[64]{};
    if (bytes > sizeof(buffer)) bytes = sizeof(buffer);
    randomBytes(buffer, bytes);
    static const char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes * 2);
    for (size_t i = 0; i < bytes; ++i) {
        out.push_back(digits[buffer[i] >> 4]);
        out.push_back(digits[buffer[i] & 0xF]);
    }
    return out;
}

std::string hexEncode(const std::vector<uint8_t>& data)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t byte : data) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0xF]);
    }
    return out;
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<uint8_t> hexDecode(const std::string& text)
{
    std::vector<uint8_t> out;
    if (text.size() % 2 != 0) return out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        const int hi = nibble(text[i]);
        const int lo = nibble(text[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

// ---- registry ---------------------------------------------------------------

bool regRead(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD& type, std::vector<uint8_t>& data)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return false;

    DWORD size = 0;
    DWORD actualType = 0;
    LONG status = RegQueryValueExW(key, value.c_str(), nullptr, &actualType, nullptr, &size);
    if (status != ERROR_SUCCESS && status != ERROR_MORE_DATA) {
        RegCloseKey(key);
        return false;
    }

    data.resize(size + 2, 0); // room for a string terminator that may not be counted
    status = RegQueryValueExW(key, value.c_str(), nullptr, &actualType, data.data(), &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) return false;
    data.resize(size);
    type = actualType;
    return true;
}

bool regWrite(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD type, const std::vector<uint8_t>& data)
{
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
            nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    const LONG status = RegSetValueExW(key, value.c_str(), 0, type, data.data(),
        static_cast<DWORD>(data.size()));
    RegCloseKey(key);
    return status == ERROR_SUCCESS;
}

bool regDelete(HKEY root, const std::wstring& subkey, const std::wstring& value)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return false;
    const LONG status = RegDeleteValueW(key, value.c_str());
    RegCloseKey(key);
    return status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND;
}

bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    std::wstring& out)
{
    DWORD type = 0;
    std::vector<uint8_t> data;
    if (!regRead(root, subkey, value, type, data)) return false;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
    const size_t chars = data.size() / sizeof(wchar_t);
    out.assign(reinterpret_cast<const wchar_t*>(data.data()), chars);
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return true;
}

bool regWriteString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    const std::wstring& text)
{
    std::vector<uint8_t> bytes((text.size() + 1) * sizeof(wchar_t), 0);
    memcpy(bytes.data(), text.c_str(), text.size() * sizeof(wchar_t));
    return regWrite(root, subkey, value, REG_SZ, bytes);
}

std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& subkey)
{
    std::vector<std::wstring> names;
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &key)
        != ERROR_SUCCESS)
        return names;

    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        const LONG status = RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) break;
        names.emplace_back(name, length);
    }
    RegCloseKey(key);
    return names;
}

// 1.92: value names of one key (GDID Property names are the identifiers).
std::vector<std::wstring> regValueNames(HKEY root, const std::wstring& subkey)
{
    std::vector<std::wstring> names;
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return names;

    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        const LONG status = RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) break;
        names.emplace_back(name, length);
    }
    RegCloseKey(key);
    return names;
}

std::wstring rootName(HKEY root)
{
    if (root == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (root == HKEY_CURRENT_USER) return L"HKCU";
    if (root == HKEY_CLASSES_ROOT) return L"HKCR";
    if (root == HKEY_USERS) return L"HKU"; // 1.92: machine GDID LID backup
    return L"HKLM";
}

HKEY rootFromName(const std::wstring& name)
{
    if (name == L"HKCU") return HKEY_CURRENT_USER;
    if (name == L"HKCR") return HKEY_CLASSES_ROOT;
    if (name == L"HKU") return HKEY_USERS; // 1.92
    return HKEY_LOCAL_MACHINE;
}

// ---- paths ------------------------------------------------------------------

std::string exeDir()
{
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring wide(path);
    const size_t slash = wide.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return ".";
    return utf8(wide.substr(0, slash));
}

std::string dataDir()
{
    // 1.20: SPECTRE_DATA_DIR overrides the state folder so tests/CI can run
    // --audit-score / --audit-reset without touching %ProgramData%\Spectre.
    wchar_t overrideBuf[MAX_PATH]{};
    const DWORD overrideLen = GetEnvironmentVariableW(L"SPECTRE_DATA_DIR", overrideBuf, MAX_PATH);
    if (overrideLen && overrideLen < MAX_PATH) return utf8(std::wstring(overrideBuf, overrideLen));
    wchar_t buffer[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(L"ProgramData", buffer, MAX_PATH);
    std::wstring base = n ? std::wstring(buffer, n) : L"C:\\ProgramData";
    return utf8(base + L"\\Spectre");
}

bool ensureDir(const std::string& path)
{
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(widen(path)), ec);
    return !ec;
}

std::string timestamp()
{
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char out[32]{};
    std::snprintf(out, sizeof(out), "%04d%02d%02d-%02d%02d%02d", st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);
    return out;
}

std::string watchSeparator(long long epoch)
{
    std::tm tmv{};
#ifdef _WIN32
    localtime_s(&tmv, &epoch);
#else
    localtime_r(&epoch, &tmv);
#endif
    char buf[64]{};
    std::strftime(buf, sizeof(buf), "---- %Y-%m-%d %H:%M:%S ----", &tmv);
    return buf;
}

std::string doctorChipLine(int passed, int total)
{
    const int failed = total - passed;
    if (total <= 0) return "doctor: no checks";
    if (failed == 0) return "doctor: " + std::to_string(passed) + " ok";
    return "doctor: " + std::to_string(failed) + " failed";
}

void saveDoctorStamp(int passed, int total)
{
    ensureDir(dataDir());
    std::ofstream out(widen(dataDir() + "\\doctor-last.txt"), std::ios::binary | std::ios::trunc);
    if (!out) return;
    out << passed << ' ' << total << ' ' << std::time(nullptr);
}

bool loadDoctorStamp(int& passed, int& total, long long& epoch)
{
    std::ifstream in(widen(dataDir() + "\\doctor-last.txt"));
    if (!in) return false;
    long long p = 0, tt = 0, e = 0;
    if (!(in >> p >> tt >> e)) return false;
    if (p < 0 || tt <= 0) return false;
    passed = static_cast<int>(p);
    total = static_cast<int>(tt);
    epoch = e;
    return true;
}

bool runHiddenWait(const std::wstring& commandLine, DWORD& exitCode)
{
    exitCode = static_cast<DWORD>(-1);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = commandLine;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    const DWORD waited = WaitForSingleObject(pi.hProcess, 15000);
    if (waited == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return waited == WAIT_OBJECT_0;
}

bool runHidden(const std::wstring& commandLine)
{
    DWORD exitCode = 0;
    return runHiddenWait(commandLine, exitCode);
}

// ---- 1.24: doctor + spoof history -----------------------------------------

std::string doctorFormat(const DoctorCheck& c)
{
    std::string out = c.ok ? "[OK]   " : "[FAIL] ";
    out += c.name;
    if (!c.detail.empty()) out += " - " + c.detail;
    return out;
}

std::string doctorVerdict(int passed, int total)
{
    if (total <= 0) return "ready 0/0";
    if (passed == total) return "ready " + std::to_string(passed) + "/" + std::to_string(total);
    return "issues " + std::to_string(passed) + "/" + std::to_string(total);
}

std::string spoofHistoryLine(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed)
{
    std::string line = timestamp.empty() ? std::string("unknown") : timestamp;
    line += " " + (action.empty() ? std::string("action") : action);
    line += " profile=" + (profile.empty() ? std::string("none") : profile);
    if (!seed.empty()) line += " seed=" + seed;
    return line;
}

// 1.66: cadence stats. Timestamps look like 20261222-140505; the day is the
// first 8 characters. Epoch day = days(diff(from 1970), via the usual
// civil-from-days arithmetic on the y/m/d fields).
static long long epoch_day(int y, int m, int d) {
    y -= m <= 2;
    const long long era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? -3 : 9)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097LL + static_cast<long long>(doe) - 719468LL;
}

HistoryStreak historyStreak(const std::vector<SpoofHistoryEntry>& entries) {
    HistoryStreak s;
    std::vector<long long> days;
    for (const SpoofHistoryEntry& e : entries) {
        if (e.timestamp.size() < 8) continue;
        const int y = std::atoi(e.timestamp.substr(0, 4).c_str());
        const int m = std::atoi(e.timestamp.substr(4, 2).c_str());
        const int d = std::atoi(e.timestamp.substr(6, 2).c_str());
        if (y <= 0 || m < 1 || m > 12 || d < 1 || d > 31) continue;
        days.push_back(epoch_day(y, m, d));
    }
    if (days.empty()) return s;
    std::sort(days.begin(), days.end());
    days.erase(std::unique(days.begin(), days.end()), days.end());
    s.active_days = static_cast<int>(days.size());
    s.last_epoch_day = days.back();
    int run = 1;
    for (size_t i = 1; i < days.size(); ++i) {
        if (days[i] == days[i - 1] + 1) {
            ++run;
        } else {
            s.longest = (run > s.longest) ? run : s.longest;
            run = 1;
        }
    }
    s.longest = (run > s.longest) ? run : s.longest;
    // the current streak counts back only if the last day is today or yesterday
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const long long today = epoch_day(st.wYear, st.wMonth, st.wDay);
    if (days.back() >= today - 1) {
        s.current = run;
    } else {
        s.current = 0;
    }
    return s;
}

// 1.66: cadence stats. Timestamps look like 20261222-140505; the day is the
// first 8 characters. Epoch day = days(diff(from 1970), via the usual
// civil-from-days arithmetic on the y/m/d fields).
void appendSpoofHistory(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed)
{
    ensureDir(dataDir());
    std::vector<std::string> lines;
    {
        std::ifstream in(widen(dataDir() + "\\history.log"));
        std::string line;
        while (std::getline(in, line)) if (!line.empty()) lines.push_back(line);
    }
    lines.push_back(spoofHistoryLine(timestamp, action, profile, seed));
    while (lines.size() > 200) lines.erase(lines.begin());
    std::ofstream out(widen(dataDir() + "\\history.log"), std::ios::binary | std::ios::trunc);
    for (const std::string& line : lines) out << line << "\n";
}

long long lastVerifyEpoch()
{
    std::ifstream in(widen(dataDir() + "\\verify-last.txt"));
    if (!in) return 0;
    long long epoch = 0;
    in >> epoch;
    return epoch;
}

std::string spoofHistoryPath()
{
    return dataDir() + "\\history.log";
}

std::vector<SpoofHistoryEntry> parseSpoofHistory(const std::string& text)
{
    std::vector<SpoofHistoryEntry> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        SpoofHistoryEntry e;
        std::istringstream ls(line);
        ls >> e.timestamp >> e.action;
        std::string tok;
        while (ls >> tok) {
            if (tok.rfind("profile=", 0) == 0) e.profile = tok.substr(8);
            else if (tok.rfind("seed=", 0) == 0) e.seed = tok.substr(5);
        }
        out.push_back(e);
    }
    return out;
}

// ===== 1.26: rotate config =====

std::string rotateConfigLine(const RotateConfig& c)
{
    // Compact single line, machine written and machine read. Missing parts
    // parse back to defaults, so partial files never crash a run.
    std::ostringstream out;
    out << "enabled=" << (c.enabled ? 1 : 0) << " hours=" << c.intervalHours
        << " last=" << c.lastEpoch;
    return out.str();
}

bool rotateConfigParse(const std::string& line, RotateConfig& out)
{
    out = RotateConfig();
    std::istringstream in(line);
    std::string tok;
    bool any = false;
    while (in >> tok) {
        if (tok.rfind("enabled=", 0) == 0) { out.enabled = tok.substr(8) == "1"; any = true; }
        else if (tok.rfind("hours=", 0) == 0) {
            try { out.intervalHours = std::stoi(tok.substr(6)); any = true; } catch (...) {}
        } else if (tok.rfind("last=", 0) == 0) {
            try { out.lastEpoch = std::stoll(tok.substr(5)); any = true; } catch (...) {}
        }
    }
    return any;
}

bool rotateDue(const RotateConfig& c, long long nowEpoch)
{
    // Fail closed: not enabled or a non-positive interval means the user never
    // asked for rotation, so the answer is always "not due".
    if (!c.enabled || c.intervalHours <= 0) return false;
    if (c.lastEpoch <= 0) return true;
    const long long interval = static_cast<long long>(c.intervalHours) * 3600LL;
    return (nowEpoch - c.lastEpoch) >= interval;
}

std::string rotateStatusLine(const RotateConfig& c, long long nowEpoch)
{
    if (!c.enabled || c.intervalHours <= 0)
        return "auto-rotate off (set it with --rotate-enable --rotate-hours N)";
    std::ostringstream out;
    out << "auto-rotate every " << c.intervalHours << "h, ";
    if (c.lastEpoch <= 0) out << "no spoof recorded yet";
    else {
        const long long elapsed = nowEpoch - c.lastEpoch;
        if (elapsed < 0) out << "clock moved back " << -elapsed << "s";
        else {
            const long long interval = static_cast<long long>(c.intervalHours) * 3600LL;
            const long long remaining = interval - elapsed;
            out << (rotateDue(c, nowEpoch) ? "due now"
                : "next in " + std::to_string(remaining / 3600LL) + "h"
                  + std::to_string((remaining % 3600LL) / 60LL) + "m");
        }
    }
    return out.str();
}

std::string rotateChipLine(const RotateConfig& c, long long nowEpoch)
{
    if (!c.enabled || c.intervalHours <= 0) return "rotate: off";
    long long next = c.lastEpoch + c.intervalHours * 3600;
    if (nowEpoch >= next) return "rotate: due now";
    const long long mins = (next - nowEpoch) / 60;
    char buf[48]{};
    if (mins >= 60) std::snprintf(buf, sizeof(buf), "rotate: next in %dh%02dm", static_cast<int>(mins / 60), static_cast<int>(mins % 60));
    else std::snprintf(buf, sizeof(buf), "rotate: next in %dm", static_cast<int>(mins));
    return buf;
}

// ===== 1.69: auto-rotate task (Windows Task Scheduler) =====

namespace {

std::string xmlEscape(const std::string& text)
{
    std::string out;
    out.reserve(text.size());
    for (char c : text) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&apos;"; break;
        default: out += c; break;
        }
    }
    return out;
}

} // namespace

namespace {

// 1.74: shared task XML builder for the auto-rotate task and the one-shot
// temporary restore task. repetitionXml is empty for a one-shot logon task.
std::string taskXml(const std::string& exePath, const std::string& userId, const std::string& args,
    const std::string& description, const std::string& repetitionXml)
{
    const size_t slash = exePath.find_last_of("\\/");
    const std::string workDir = slash == std::string::npos ? std::string(".") : exePath.substr(0, slash);
    std::ostringstream out;
    out << "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"
        << "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n"
        << "  <RegistrationInfo>\r\n"
        << "    <Author>spectre</Author>\r\n"
        << "    <Description>" << xmlEscape(description) << "</Description>\r\n"
        << "  </RegistrationInfo>\r\n"
        << "  <Triggers>\r\n"
        << "    <LogonTrigger>\r\n"
        << "      <Enabled>true</Enabled>\r\n"
        << "      <UserId>" << xmlEscape(userId) << "</UserId>\r\n"
        << repetitionXml
        << "    </LogonTrigger>\r\n"
        << "  </Triggers>\r\n"
        << "  <Principals>\r\n"
        << "    <Principal id=\"Author\">\r\n"
        << "      <UserId>" << xmlEscape(userId) << "</UserId>\r\n"
        << "      <LogonType>InteractiveToken</LogonType>\r\n"
        << "      <RunLevel>HighestAvailable</RunLevel>\r\n"
        << "    </Principal>\r\n"
        << "  </Principals>\r\n"
        << "  <Settings>\r\n"
        << "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        << "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        << "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        << "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        << "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
        << "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        << "    <IdleSettings>\r\n"
        << "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n"
        << "      <RestartOnIdle>false</RestartOnIdle>\r\n"
        << "    </IdleSettings>\r\n"
        << "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        << "    <Enabled>true</Enabled>\r\n"
        << "    <Hidden>true</Hidden>\r\n"
        << "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        << "    <WakeToRun>false</WakeToRun>\r\n"
        << "    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>\r\n"
        << "    <Priority>7</Priority>\r\n"
        << "  </Settings>\r\n"
        << "  <Actions Context=\"Author\">\r\n"
        << "    <Exec>\r\n"
        << "      <Command>\"" << xmlEscape(exePath) << "\"</Command>\r\n"
        << "      <Arguments>" << xmlEscape(args) << "</Arguments>\r\n"
        << "      <WorkingDirectory>" << xmlEscape(workDir) << "</WorkingDirectory>\r\n"
        << "    </Exec>\r\n"
        << "  </Actions>\r\n"
        << "</Task>\r\n";
    return out.str();
}

bool taskInstalled(const std::string& name)
{
    DWORD code = 0;
    const std::wstring cmd = L"schtasks.exe /Query /TN \"" + widen(name) + L"\"";
    return runHiddenWait(cmd, code) && code == 0;
}

bool installTask(const std::string& name, const std::string& xml, std::string& error)
{
    wchar_t tempBuf[MAX_PATH]{};
    const DWORD tempLen = GetTempPathW(MAX_PATH, tempBuf);
    const std::string tempDir = tempLen ? utf8(std::wstring(tempBuf, tempLen)) : ".";
    const std::string xmlPath = tempDir + "spectre-task-" + std::to_string(GetCurrentProcessId()) + ".xml";
    {
        std::ofstream out(widen(xmlPath), std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot write " + xmlPath;
            return false;
        }
        const unsigned char bom[2] = { 0xFF, 0xFE };
        out.write(reinterpret_cast<const char*>(bom), 2);
        const std::wstring wideXml = widen(xml);
        out.write(reinterpret_cast<const char*>(wideXml.data()),
            static_cast<std::streamsize>(wideXml.size() * sizeof(wchar_t)));
        out.flush();
        if (!out.good()) {
            out.close();
            DeleteFileW(widen(xmlPath).c_str());
            error = "cannot write " + xmlPath;
            return false;
        }
    }
    DWORD code = 0;
    const std::wstring cmd = L"schtasks.exe /Create /TN \"" + widen(name)
        + L"\" /XML \"" + widen(xmlPath) + L"\" /F";
    const bool ran = runHiddenWait(cmd, code);
    DeleteFileW(widen(xmlPath).c_str());
    if (!ran || code != 0) {
        error = "schtasks /Create failed (exit " + std::to_string(code) + ") - run as administrator";
        return false;
    }
    return true;
}

bool removeTask(const std::string& name, std::string& error)
{
    DWORD code = 0;
    const std::wstring cmd = L"schtasks.exe /Delete /TN \"" + widen(name) + L"\" /F";
    const bool ran = runHiddenWait(cmd, code);
    if (!ran || code != 0) {
        error = "schtasks /Delete failed (exit " + std::to_string(code) + ") - run as administrator";
        return false;
    }
    return true;
}

} // namespace

std::string rotateTaskName()
{
    return "SpectreAutoRotate";
}

std::string rotateTaskCommandLine(const std::string& exePath, const std::string& extraArgs)
{
    size_t start = 0;
    while (start < extraArgs.size() && extraArgs[start] == ' ') ++start;
    const std::string extra = extraArgs.substr(start);
    std::string out = "\"" + exePath + "\" --rotate-run --silent";
    if (!extra.empty()) out += " " + extra;
    return out;
}

std::string rotateTaskXml(const std::string& exePath, const std::string& userId,
    const std::string& extraArgs)
{
    size_t start = 0;
    while (start < extraArgs.size() && extraArgs[start] == ' ') ++start;
    const std::string extra = extraArgs.substr(start);
    std::string args = "--rotate-run --silent";
    if (!extra.empty()) args += " " + extra;
    const std::string repetition =
        "      <Repetition>\r\n"
        "        <Interval>PT1H</Interval>\r\n"
        "        <StopAtDurationEnd>false</StopAtDurationEnd>\r\n"
        "      </Repetition>\r\n";
    return taskXml(exePath, userId, args, "Runs spectre auto-rotate when it is due.", repetition);
}

std::string rotateTaskStatusLine(bool installed)
{
    return installed ? "installed" : "not installed";
}

std::string currentExePath()
{
    wchar_t path[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    return n ? utf8(std::wstring(path, n)) : std::string();
}

std::string currentUserSam()
{
    wchar_t domain[256]{};
    wchar_t user[256]{};
    if (GetEnvironmentVariableW(L"USERDOMAIN", domain, 256)
        && GetEnvironmentVariableW(L"USERNAME", user, 256)) {
        const std::string d = utf8(std::wstring(domain));
        const std::string u = utf8(std::wstring(user));
        if (!d.empty() && !u.empty()) return d + "\\" + u;
    }
    wchar_t name[256]{};
    DWORD size = 256;
    if (GetUserNameW(name, &size)) return utf8(std::wstring(name));
    return ".";
}

bool rotateTaskInstalled()
{
    return taskInstalled(rotateTaskName());
}

bool installRotateTask(const std::string& extraArgs, std::string& error)
{
    const std::string exe = currentExePath();
    if (exe.empty()) {
        error = "cannot find the spectre.exe path";
        return false;
    }
    return installTask(rotateTaskName(), rotateTaskXml(exe, currentUserSam(), extraArgs), error);
}

bool removeRotateTask(std::string& error)
{
    return removeTask(rotateTaskName(), error);
}

// 1.74: temporary spoof. One-shot logon task that restores the backup.
std::string tempRestoreTaskName()
{
    return "SpectreTempRestore";
}

std::string tempRestoreTaskCommandLine(const std::string& exePath)
{
    return "\"" + exePath + "\" --restore --silent";
}

std::string tempRestoreTaskXml(const std::string& exePath, const std::string& userId)
{
    return taskXml(exePath, userId, "--restore --silent",
        "Restores the original IDs at the next logon (temporary spoof).", "");
}

bool tempRestoreTaskInstalled()
{
    return taskInstalled(tempRestoreTaskName());
}

bool installTempRestoreTask(std::string& error)
{
    const std::string exe = currentExePath();
    if (exe.empty()) {
        error = "cannot find the spectre.exe path";
        return false;
    }
    return installTask(tempRestoreTaskName(), tempRestoreTaskXml(exe, currentUserSam()), error);
}

bool removeTempRestoreTask(std::string& error)
{
    return removeTask(tempRestoreTaskName(), error);
}

// ===== 1.27: rotate.txt file I/O (shared by CLI and GUI panel) =====

bool loadRotateConfigFile(RotateConfig& out)
{
    out = RotateConfig();
    std::ifstream in(widen(dataDir() + "\\rotate.txt"));
    std::string line;
    if (!std::getline(in, line)) return false;
    rotateConfigParse(line, out);
    return true;
}

bool saveRotateConfigFile(const RotateConfig& c)
{
    if (!ensureDir(dataDir())) return false;
    std::ofstream out(widen(dataDir() + "\\rotate.txt"), std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << rotateConfigLine(c) << "\n";
    return static_cast<bool>(out);
}

// ===== 1.26: named backup profiles =====

std::string backupProfileDir()
{
    return dataDir() + "\\backups";
}

bool backupProfilePath(const std::string& name, std::string& out)
{
    // The name becomes a file name: keep it to safe characters and a sane
    // length so a crafted --backup-save name cannot escape the folder.
    if (name.empty() || name.size() > 64) return false;
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    if (name == "." || name == "..") return false;
    out = backupProfileDir() + "\\" + name + ".json";
    return true;
}

bool backupProfileSave(const std::string& name, std::string& error)
{
    std::string target;
    if (!backupProfilePath(name, target)) {
        error = "bad profile name (use letters, numbers, - _ .)";
        return false;
    }
    const std::string source = dataDir() + "\\backup.json";
    std::ifstream in(widen(source), std::ios::binary);
    if (!in) {
        error = "no backup yet - run --spoof first";
        return false;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    if (text.empty()) {
        error = "backup file is empty - run --spoof first";
        return false;
    }
    // Refuse to store a backup whose sidecar says it changed: a named slot
    // must always hold a verified snapshot, never a suspect one.
    std::ifstream sidecarIn(widen(source + ".sha256"), std::ios::binary);
    std::string sidecar((std::istreambuf_iterator<char>(sidecarIn)), std::istreambuf_iterator<char>());
    const std::string expected = sidecar.substr(0, sidecar.find(' '));
    if (!expected.empty() && sha256Hex(text) != expected) {
        error = "backup.json changed since Spectre wrote it - run --restore --force first";
        return false;
    }
    if (!ensureDir(backupProfileDir())) {
        error = "cannot create " + backupProfileDir();
        return false;
    }
    // Sidecar carries the source backup digest so the slot inherits the same
    // integrity check --restore uses.
    std::ofstream out(widen(target), std::ios::binary | std::ios::trunc);
    if (!out) {
        error = "cannot write " + target;
        return false;
    }
    out << text;
    out.flush();
    if (!out.good()) {
        error = "write failed for " + target;
        return false;
    }
    std::ofstream sideOut(widen(target + ".sha256"), std::ios::binary | std::ios::trunc);
    if (sideOut) sideOut << expected << "  " << name << ".json" << std::endl;
    return true;
}

std::vector<std::string> backupProfileList()
{
    std::vector<std::string> out;
    WIN32_FIND_DATAW data{};
    const std::wstring filter = widen(backupProfileDir()) + L"\\*.json";
    HANDLE find = FindFirstFileW(filter.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return out;
    do {
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string name = utf8(data.cFileName);
        if (name.size() > 5 && name.compare(name.size() - 5, 5, ".json") == 0)
            out.push_back(name.substr(0, name.size() - 5));
    } while (FindNextFileW(find, &data));
    FindClose(find);
    return out;
}

bool backupProfileRestore(const std::string& name, std::string& error)
{
    std::string target;
    if (!backupProfilePath(name, target)) {
        error = "bad profile name (use letters, numbers, - _ .)";
        return false;
    }
    std::ifstream in(widen(target), std::ios::binary);
    if (!in) {
        error = "no backup profile named " + name + " (see --backup-list)";
        return false;
    }
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    if (text.empty()) {
        error = "backup profile " + name + " is empty";
        return false;
    }
    // Fail closed: a slot whose sidecar no longer matches is refused. The
    // sidecar digest was written from the source backup, so a mismatch means
    // the file was edited or truncated after it was saved.
    std::ifstream sidecarIn(widen(target + ".sha256"), std::ios::binary);
    std::string sidecar((std::istreambuf_iterator<char>(sidecarIn)), std::istreambuf_iterator<char>());
    const std::string expected = sidecar.substr(0, sidecar.find(' '));
    if (expected.empty()) {
        error = "backup profile " + name + " has no checksum sidecar";
        return false;
    }
    if (sha256Hex(text) != expected) {
        error = "backup profile " + name + " changed since it was saved (sha256 mismatch)";
        return false;
    }
    try {
        const auto parsed = nlohmann::json::parse(text);
        if (!parsed.is_object()) {
            error = "backup profile " + name + " is not a backup file";
            return false;
        }
    } catch (const std::exception&) {
        error = "backup profile " + name + " is not valid JSON";
        return false;
    }
    // Copy over the live backup and refresh its sidecar, then --restore
    // proceeds with its own integrity checks and puts everything back.
    const std::string live = dataDir() + "\\backup.json";
    {
        std::ofstream out(widen(live), std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot write " + live;
            return false;
        }
        out << text;
        out.flush();
        if (!out.good()) {
            error = "write failed for " + live;
            return false;
        }
    }
    const std::string digest = sha256Hex(text);
    std::ofstream sideOut(widen(live + ".sha256"), std::ios::binary | std::ios::trunc);
    if (sideOut) sideOut << digest << "  backup.json" << std::endl;
    return true;
}

std::string backupProfileStatusLine(const std::string& name, const std::string& found,
    const std::string& health)
{
    return name + ": " + (found.empty() ? "not found" : health);
}

// ===== 1.26: drift verification =====

std::string verifyDeviceClass(const std::string& label)
{
    if (label.rfind("disk", 0) == 0) return "disk";
    if (label.rfind("smbios", 0) == 0) return "smbios";
    if (label.rfind("Volume", 0) == 0) return "volume";
    if (label.rfind("NIC", 0) == 0) return "mac";
    if (label.rfind("registry", 0) == 0) return "registry";
    if (label.rfind("ComputerHardwareIds", 0) == 0) return "registry";
    if (label.rfind("Hostname", 0) == 0) return "hostname";
    if (label.rfind("monitor", 0) == 0) return "monitor"; // 1.77: EDID serial
    if (label.rfind("file", 0) == 0) return "file"; // 1.81: MachineGuid.txt
    return "other";
}

std::vector<VerifyDrift> verifyDrift(const std::vector<AuditEntry>& before,
    const std::vector<AuditEntry>& after)
{
    std::vector<VerifyDrift> out;
    for (const AuditEntry& b : before) {
        const std::string cls = verifyDeviceClass(b.label);
        // Hardware labels are not user-mode writable; drift there is not
        // evidence the spoof decayed, so verification ignores them.
        if (cls == "other") continue;
        const AuditEntry* match = nullptr;
        for (const AuditEntry& a : after) {
            if (a.label == b.label) { match = &a; break; }
        }
        const std::string afterValue = match ? match->value : "(removed)";
        if (afterValue != b.value) {
            out.push_back(VerifyDrift{b.label, b.value, afterValue});
        }
    }
    for (const AuditEntry& a : after) {
        bool known = false;
        for (const AuditEntry& b : before) if (b.label == a.label) { known = true; break; }
        if (!known && verifyDeviceClass(a.label) != "other")
            out.push_back(VerifyDrift{a.label, "(new)", a.value});
    }
    return out;
}

std::string verifyLine(const VerifyDrift& d)
{
    return "drift " + d.device + ": " + d.before + " -> " + d.after;
}

std::string verifyVerdict(const std::vector<VerifyDrift>& drift)
{
    if (drift.empty()) return "clean (no user-mode drift since the last spoof)";
    return "drift " + std::to_string(drift.size()) + " value(s) since the last spoof";
}

// ===== 1.27: --history --json =====

std::vector<SpoofHistoryEntry> historySince(const std::vector<SpoofHistoryEntry>& entries,
    const std::string& since)
{
    std::vector<SpoofHistoryEntry> out;
    if (since.empty()) return entries;
    for (const SpoofHistoryEntry& e : entries) {
        // compare only the width we were given: "2025-01" filters by month,
        // "2025-01-20" by day, a full timestamp exactly.
        const size_t w = std::min(since.size(), e.timestamp.size());
        if (e.timestamp.compare(0, w, since, 0, w) >= 0) out.push_back(e);
    }
    return out;
}

std::string restoreAgeLine(long long nowEpoch, long long lastEpoch)
{
    if (lastEpoch <= 0) return "never restored";
    long long age = nowEpoch - lastEpoch;
    if (age < 0) age = 0;
    const long long mins = age / 60;
    if (mins < 60) return std::to_string(mins) + (mins == 1 ? " min ago" : " min ago");
    const long long hours = mins / 60;
    if (hours < 48) return std::to_string(hours) + (hours == 1 ? " h ago" : " h ago");
    const long long days = hours / 24;
    return std::to_string(days) + (days == 1 ? " day ago" : " days ago");
}

std::string chipTipFor(const std::string& chipText)
{
    if (chipText.empty()) return {};
    // history chip: "N runs, last ..." (may embed "min ago") or "no runs yet".
    if (chipText == "no runs yet" || chipText.find(" runs,") != std::string::npos)
        return "Exports the run history to spectre-history.csv";
    const bool isVerify = chipText.rfind("never verified", 0) == 0
        || chipText.find("min ago") != std::string::npos
        || chipText.find("h ago") != std::string::npos
        || chipText.find("day ago") != std::string::npos
        || chipText.find("days ago") != std::string::npos;
    if (isVerify) return "Runs the drift check now";
    if (chipText.rfind("never restored", 0) == 0) return "No restore has run yet";
    return {};
}

bool confirmWindowOpen(unsigned long long armedTick, unsigned long long nowTick, unsigned long long windowMs) {
    if (armedTick == 0 || windowMs == 0) return false;
    if (nowTick < armedTick) return false;
    return nowTick - armedTick < windowMs;
}

std::string confirmArmLine(const std::string& action, unsigned long long windowMs) {
    return action + " armed - click again within " + std::to_string(windowMs / 1000ULL) +
           "s to run it";
}

std::string historyActionLabel(const std::string& action)
{
    if (action == "restore") return "restore";
    if (action == "spoof") return "spoof";
    if (action == "verify") return "verify";
    if (action == "rotate") return "rotate";
    return action.empty() ? std::string("action") : action;
}

std::string historySummaryLine(const std::vector<SpoofHistoryEntry>& entries)
{
    if (entries.empty()) return "no runs yet";
    const SpoofHistoryEntry& last = entries.back();
    std::string line = std::to_string(entries.size()) + (entries.size() == 1 ? " run, last: " : " runs, last: ");
    line += historyActionLabel(last.action);
    line += " " + last.timestamp;
    return line;
}

std::string historyCsv(const std::vector<SpoofHistoryEntry>& entries)
{
    std::string out = "timestamp,action,profile,seed\n";
    auto field = [](std::string v) {
        std::string q = "\"";
        for (const char c : v) {
            if (c == '"') q += "\"\"";
            else q.push_back(c);
        }
        return q + "\"";
    };
    for (const SpoofHistoryEntry& e : entries) {
        out += field(e.timestamp) + "," + field(e.action) + "," + field(e.profile) + ","
            + field(e.seed) + "\n";
    }
    return out;
}

std::vector<AuditEntry> parseAuditSnapshotText(const std::string& text)
{
    std::vector<AuditEntry> out;
    size_t pos = 0;
    auto readString = [&](size_t cursor, std::string& value) -> size_t {
        // Returns the position just past the closing quote, or npos on failure.
        size_t quote = text.find('"', cursor);
        if (quote == std::string::npos) return std::string::npos;
        ++quote;
        value.clear();
        while (quote < text.size()) {
            const char c = text[quote];
            if (c == '\\' && quote + 1 < text.size()) { value.push_back(text[quote + 1]); quote += 2; continue; }
            if (c == '"') { return quote + 1; }
            value.push_back(c);
            ++quote;
        }
        return std::string::npos;
    };
    while ((pos = text.find("\"label\"", pos)) != std::string::npos) {
        size_t cursor = pos + 7;
        std::string label;
        cursor = readString(cursor, label);
        if (cursor == std::string::npos) break;
        const size_t valuePos = text.find("\"value\"", cursor);
        if (valuePos == std::string::npos) break;
        std::string value;
        const size_t vcur = readString(valuePos + 7, value);
        if (vcur == std::string::npos) break;
        bool present = !auditValueMissing(value);
        const size_t presentPos = text.find("\"present\"", vcur);
        if (presentPos != std::string::npos) {
            const size_t truePos = text.find("true", presentPos);
            const size_t falsePos = text.find("false", presentPos);
            present = truePos != std::string::npos && (falsePos == std::string::npos || truePos < falsePos);
        }
        out.push_back(AuditEntry{label, value, present});
        pos = vcur;
    }
    return out;
}

std::string rotateStatusJson(const RotateConfig& c, long long nowEpoch, bool taskInstalled)
{
    const bool due = rotateDue(c, nowEpoch);
    std::vector<std::pair<std::string, std::string>> fields = {
        {"command", "rotate-status"},
        {"enabled", c.enabled ? "true" : "false"},
        {"interval_hours", std::to_string(c.intervalHours)},
        {"due", due ? "true" : "false"},
        {"task", taskInstalled ? "installed" : "not installed"},
    };
    fields.push_back({"last", std::to_string(c.lastEpoch)});
    std::string human = rotateStatusLine(c, nowEpoch);
    // JSON-safe: strip quotes if a future wording ever grows one.
    std::string safe;
    for (const char ch : human) { if (ch != '"') safe.push_back(ch); }
    fields.push_back({"status", safe});
    return jsonObject(fields);
}

int verifyChipTone(long long nowEpoch, long long lastEpoch)
{
    if (lastEpoch <= 0 || nowEpoch < lastEpoch) return 0; // never / clock skew -> muted
    return (nowEpoch - lastEpoch) < 24 * 3600LL ? 1 : 2;
}

std::string verifyAgeLine(long long now, long long lastEpoch)
{
    if (lastEpoch <= 0) return "never verified";
    if (now < lastEpoch) return "last verify (clock skew)";
    const long long age = now - lastEpoch;
    if (age < 90) return "last verify just now";
    char buf[64]{};
    if (age < 90 * 60)
        std::snprintf(buf, sizeof(buf), "last verify %lldm ago", age / 60);
    else if (age < 48 * 3600)
        std::snprintf(buf, sizeof(buf), "last verify %lldh %lldm ago", age / 3600, (age % 3600) / 60);
    else
        std::snprintf(buf, sizeof(buf), "last verify %lldd ago", age / 86400);
    return buf;
}

std::string historyJson(const std::vector<SpoofHistoryEntry>& entries)
{
    std::string items;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (i) items += ",";
        items += jsonObject({{"timestamp", entries[i].timestamp},
                             {"action", entries[i].action},
                             {"profile", entries[i].profile}});
    }
    return jsonObject({{"command", "history"},
                       {"count", std::to_string(entries.size())},
                       {"entries", "[" + items + "]"}});
}

// ===== 1.26: JSON helpers =====

std::string jsonEscape(const std::string& text)
{
    std::string out;
    out.reserve(text.size() + 8);
    for (char c : text) {
        switch (c) {
        case '"': out += "\\"; out += '"'; break;
        case 0x5C: out += "\\\\"; break;
        case 0x0A: out += "\n"; break;
        case 0x0D: out += "\r"; break;
        case 0x09: out += "\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[8]{};
                std::snprintf(buf, sizeof(buf), "\\u%04X", static_cast<unsigned char>(c));
                out += buf;
            } else {
                out += c;
            }
        }
    }
    return out;
}

std::string jsonObject(const std::vector<std::pair<std::string, std::string>>& fields)
{
    std::string out = "{";
    bool first = true;
    for (const auto& field : fields) {
        if (!first) out += ",";
        first = false;
        out += '"';
        out += jsonEscape(field.first);
        out += '"';
        out += ':';
        // numbers; everything else is a JSON string.
        const std::string& v = field.second;
        bool numeric = !v.empty() && v != "-" && v != "." &&
            v.find_first_not_of("0123456789.-") == std::string::npos;
        // Reject leading-zero multi-digit forms ("0123") so nothing that a
        // strict parser would flag as malformed prints as a bare number.
        if (numeric && v == "-0") numeric = false;
        if (numeric && v.size() > 1 && v[0] == '0' && v.find_first_of(".-") != 1) numeric = false;
        if (numeric && v.size() > 2 && v.compare(0, 2, "-0") == 0 && v[2] != '.') numeric = false;
        // A '-' anywhere but a leading sign is text ("20261220-023159"), not a
        // number; a bare 20261220-023159 would not parse back as JSON.
        if (numeric) {
            const size_t dash = v.find('-');
            if (dash != std::string::npos && dash != 0) numeric = false;
        }
        if (numeric) out += v;
        else {
            out += '"';
            out += jsonEscape(v);
            out += '"';
        }
    }
    out += "}";
    return out;
}

// ===== 1.87: anti-cheat preflight and security posture =====

bool isAntiCheatName(const std::string& name)
{
    std::string lower;
    lower.reserve(name.size());
    for (char c : name) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    while (!lower.empty() && (lower.back() == ' ' || lower.back() == '\t')) lower.pop_back();
    if (lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".exe") == 0)
        lower.resize(lower.size() - 4);
    static const char* kExact[] = {
        "easyanticheat", "easyanticheat_eos", "easyanticheat_eos_service",
        "beservice", "beservice_x64", "battleye", "battleyesvc", "bedaisy",
        "vgc", "vgtray", "vgk", "vanguard", "riot vanguard",
        "faceitclient", "faceit_ac", "faceit",
        "ace-base", "ace-guard client", "ace-guard", "sguard64", "sguard",
        "x3.xem", "xigncode", "xigncode3",
        "gameguard.des", "gamemon.des", "gameguard", "nprotect",
        "eseadriver2", "eseadriver",
        "eaanticheat", "eaanticheat.service", "eaanticheat service", "javelin",
        "ricochet", "start_protected_game"
    };
    for (const char* exact : kExact) {
        if (lower == exact) return true;
    }
    static const char* kContains[] = {
        "easyanticheat", "battleye", "faceit", "xigncode", "gameguard", "gamemon",
        "nprotect", "vanguard", "ace-base", "ace-guard", "sguard", "eseadriver",
        "eaanticheat", "javelin"
    };
    for (const char* part : kContains) {
        if (lower.find(part) != std::string::npos) return true;
    }
    return false;
}

std::vector<std::string> runningAntiCheatItems()
{
    std::vector<std::string> items;
    auto add = [&items](const std::string& item) {
        if (std::find(items.begin(), items.end(), item) == items.end()) items.push_back(item);
    };

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                const std::string exe = utf8(entry.szExeFile);
                if (isAntiCheatName(exe)) add(exe + " (process)");
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (scm) {
        DWORD needed = 0, returned = 0, resume = 0;
        EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL, nullptr, 0, &needed, &returned, &resume, nullptr);
        if (needed > 0) {
            std::vector<uint8_t> buffer(needed);
            if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER,
                    SERVICE_STATE_ALL, buffer.data(), needed, &needed, &returned, &resume, nullptr)) {
                auto* services = reinterpret_cast<LPENUM_SERVICE_STATUS_PROCESSW>(buffer.data());
                for (DWORD i = 0; i < returned; ++i) {
                    if (services[i].ServiceStatusProcess.dwCurrentState != SERVICE_RUNNING) continue;
                    const std::string name = utf8(services[i].lpServiceName ? services[i].lpServiceName : L"");
                    const std::string display = utf8(services[i].lpDisplayName ? services[i].lpDisplayName : L"");
                    if (!isAntiCheatName(name) && !isAntiCheatName(display)) continue;
                    add((display.empty() ? name : display) + " (service)");
                }
            }
        }
        CloseServiceHandle(scm);
    }
    return items;
}

std::string antiCheatDoctorLine(const std::vector<std::string>& running)
{
    if (running.empty()) return "none running";
    std::string out;
    for (size_t i = 0; i < running.size(); ++i) {
        if (i) out += ", ";
        out += running[i];
    }
    out += running.size() == 1 ? " is running - close the game first" : " are running - close the game first";
    return out;
}

SecurityPosture readSecurityPosture()
{
    SecurityPosture posture;
    auto readDword = [](const wchar_t* path, const wchar_t* name, uint32_t& value) {
        DWORD type = 0;
        std::vector<uint8_t> data;
        if (!regRead(HKEY_LOCAL_MACHINE, path, name, type, data) || type != REG_DWORD || data.size() != 4)
            return false;
        std::memcpy(&value, data.data(), sizeof(value));
        return true;
    };
    uint32_t value = 0;
    if (readDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
            L"EnableVirtualizationBasedSecurity", value))
        posture.vbs = value == 1;
    if (readDword(L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            L"Enabled", value))
        posture.hvci = value == 1;
    if (readDword(L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            L"UEFISecureBootEnabled", value))
        posture.secureBoot = value == 1;
    HKEY tpm = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM", 0, KEY_READ, &tpm) == ERROR_SUCCESS) {
        posture.tpm = true;
        RegCloseKey(tpm);
    }
    if (readDword(L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
            L"VulnerableDriverBlocklistEnable", value)) {
        posture.blocklistKnown = true;
        posture.blocklist = value != 0;
    }
    return posture;
}

std::string securityPostureLine(const SecurityPosture& posture)
{
    std::string out = "secure boot ";
    out += posture.secureBoot ? "on" : "off";
    out += ", vbs ";
    out += posture.vbs ? "on" : "off";
    out += ", hvci ";
    out += posture.hvci ? "on" : "off";
    out += ", tpm ";
    out += posture.tpm ? "present" : "absent";
    out += ", driver blocklist ";
    out += posture.blocklistKnown ? (posture.blocklist ? "on" : "off") : "not set";
    return out;
}

// ===== 1.27: --doctor --json =====

// 1.38: shared check battery so the GUI doctor button runs exactly what the
// CLI --doctor runs.
std::vector<DoctorCheck> collectDoctorChecks()
{
    std::vector<DoctorCheck> checks;
    auto add = [&](const std::string& name, bool ok, const std::string& detail) {
        checks.push_back(DoctorCheck{name, ok, detail});
    };

    std::wstring product;
    const bool hasWindows = regReadString(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName", product);
    std::string windowsLabel = hasWindows ? utf8(product) : "version not readable";
    if (hasWindows) {
        // 1.75: Windows 11 still says "Windows 10 Pro" in ProductName, so use
        // the build number and DisplayVersion like --audit does.
        std::wstring buildText, displayVersion;
        int build = 0;
        if (regReadString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                L"CurrentBuildNumber", buildText))
            build = std::atoi(utf8(buildText).c_str());
        regReadString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            L"DisplayVersion", displayVersion);
        const std::string full = windowsFullLabel(utf8(product), build, utf8(displayVersion));
        if (!full.empty()) windowsLabel = full;
    }
    add("windows", hasWindows, windowsLabel);

    const bool admin = isAdmin();
    add("elevated", admin, admin ? "yes" : "no (registry/SMBIOS/volume writes need elevation)");

    bool dataWritable = ensureDir(dataDir());
    if (dataWritable) {
        const std::string probe = dataDir() + "\\doctor.tmp";
        std::ofstream out(widen(probe), std::ios::binary | std::ios::trunc);
        dataWritable = static_cast<bool>(out);
        out.close();
        std::error_code ec;
        std::filesystem::remove(std::filesystem::path(widen(probe)), ec);
    }
    add("data folder", dataWritable, dataDir());

    Backup backup;
    const BackupHealth health = backup.health();
    const bool changed = health.sidecar && !health.verified;
    add("backup", health.present && !changed,
        health.present ? (changed ? "CHANGED since Spectre wrote it" : health.line)
                       : std::string("none yet (created on the first spoof)"));

    // 1.35: history log readable with a row count so a corrupted or locked
    // file surfaces before an export depends on it.
    {
        std::ifstream hIn(widen(spoofHistoryPath()));
        size_t rows = 0;
        if (hIn) {
            std::stringstream hBuf;
            hBuf << hIn.rdbuf();
            rows = parseSpoofHistory(hBuf.str()).size();
        }
        add("history log", static_cast<bool>(hIn) && rows > 0,
            hIn ? (rows ? std::to_string(rows) + " run(s) recorded"
                        : "file exists but no rows parse")
                : "no history yet (written on the first spoof)");
    }

    // 1.31: verify baseline staleness — the drift check is only meaningful
    // against a snapshot that exists and was recently measured.
    {
        const bool snapshot = std::filesystem::exists(std::filesystem::path(
            widen(dataDir() + "\\audit-last.json")));
        const long long last = lastVerifyEpoch();
        const long long now = static_cast<long long>(std::time(nullptr));
        const bool stale = last > 0 && (now - last) > 7 * 24 * 3600LL;
        add("verify baseline", snapshot && !stale,
            !snapshot ? "no snapshot yet (run --spoof or --audit-save)"
                      : verifyAgeLine(now, last));
    }
    // 1.31: rotate schedule consistency — enabled with no recorded run would
    // make the fail-closed math fire on the first tick, so surface it early.
    {
        RotateConfig rc;
        loadRotateConfigFile(rc);
        const bool ok = !rc.enabled || (rc.intervalHours >= 6 && rc.lastEpoch > 0);
        add("rotate schedule", ok, rotateStatusLine(rc, static_cast<long long>(std::time(nullptr))));
    }

    HKEY smbiosKey = nullptr;
    const bool smbiosReadable = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data", 0, KEY_READ, &smbiosKey) == ERROR_SUCCESS;
    if (smbiosKey) RegCloseKey(smbiosKey);
    add("smbios key", smbiosReadable, smbiosReadable ? "readable" : "not readable");

    ULARGE_INTEGER freeBytes{};
    const bool diskOk = GetDiskFreeSpaceExW(L"C:\\", nullptr, nullptr, &freeBytes) != 0;
    const unsigned long long freeMb = freeBytes.QuadPart / (1024ull * 1024ull);
    add("system disk", diskOk && freeMb > 100,
        diskOk ? std::to_string(freeMb) + " MB free" : std::string("free space not readable"));

    // 1.87: anti-cheat preflight and security posture. A running anti-cheat
    // blocks a real spoof (close the game first); the rest is info.
    const std::vector<std::string> runningAc = runningAntiCheatItems();
    add("anti-cheat", runningAc.empty(), antiCheatDoctorLine(runningAc));
    const SecurityPosture posture = readSecurityPosture();
    add("secure boot", true, posture.secureBoot ? "on" : "off");
    add("vbs", true, posture.vbs ? "on" : "off");
    add("hvci", true, posture.hvci ? "on" : "off");
    add("tpm", true, posture.tpm ? "present" : "absent");
    add("driver blocklist", true, posture.blocklistKnown ? (posture.blocklist ? "on" : "off") : "not set");

    return checks;
}

std::string doctorJson(const std::vector<DoctorCheck>& checks)
{
    int passed = 0;
    std::string items;
    for (size_t i = 0; i < checks.size(); ++i) {
        if (checks[i].ok) ++passed;
        if (i) items += ",";
        items += jsonObject({{"name", checks[i].name},
                             {"ok", checks[i].ok ? "true" : "false"},
                             {"detail", checks[i].detail}});
    }
    return jsonObject({{"command", "doctor"},
                       {"passed", std::to_string(passed)},
                       {"total", std::to_string(checks.size())},
                       {"verdict", doctorVerdict(passed, static_cast<int>(checks.size()))},
                       {"checks", "[" + items + "]"}});
}

} // namespace spectre

