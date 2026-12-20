#include "util.hpp"

#include <bcrypt.h>
#include <shellapi.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <vector>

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

// ComputerHardwareIds entry: uppercase GUID in braces, version 4 shape.
std::string randomChid()
{
    uint8_t b[16]{};
    randomBytes(b, sizeof(b));
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40); // version 4
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80); // RFC 4122 variant
    char out[40]{};
    std::snprintf(out, sizeof(out),
        "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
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
    const bool multicast = macIsMulticast(mac);
    const bool laa = macIsLocallyAdministered(mac);
    for (int attempt = 0; attempt < 16; ++attempt) {
        uint8_t next[6]{};
        std::memcpy(next, mac, 3);
        if (randomBytes(next + 3, 3)) {
            next[3] = static_cast<uint8_t>(next[3] & 0x7F); // keep suffix printable-ish 7-bit? no: no constraint
        } else {
            next[3] = static_cast<uint8_t>(randomU32() & 0xFF);
            next[4] = static_cast<uint8_t>(randomU32() & 0xFF);
            next[5] = static_cast<uint8_t>(randomU32() & 0xFF);
        }
        // Preserve OUI semantics: universal stays universal, LAA stays LAA,
        // multicast is never produced (physical NICs are unicast).
        next[0] = static_cast<uint8_t>((next[0] & 0xFE) | (multicast ? 0 : 0));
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

std::wstring rootName(HKEY root)
{
    if (root == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (root == HKEY_CURRENT_USER) return L"HKCU";
    if (root == HKEY_CLASSES_ROOT) return L"HKCR";
    return L"HKLM";
}

HKEY rootFromName(const std::wstring& name)
{
    if (name == L"HKCU") return HKEY_CURRENT_USER;
    if (name == L"HKCR") return HKEY_CLASSES_ROOT;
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

bool runHidden(const std::wstring& commandLine)
{
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = commandLine;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 15000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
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

} // namespace spectre

