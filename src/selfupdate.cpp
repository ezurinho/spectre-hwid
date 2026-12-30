#include "selfupdate.hpp"

#include "util.hpp"

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

namespace spectre {

const char* versionString()
{
    return "1.101";
}

namespace {

std::string trim(const std::string& text)
{
    size_t a = 0, b = text.size();
    while (a < b && (text[a] == ' ' || text[a] == '\t' || text[a] == '\r' || text[a] == '\n')) ++a;
    while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\r' || text[b - 1] == '\n')) --b;
    return text.substr(a, b - a);
}

std::string lower(std::string text)
{
    for (char& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return text;
}

std::wstring lowerWide(std::wstring text)
{
    for (wchar_t& c : text) if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    return text;
}

bool startsWithNoCase(const std::wstring& text, const std::wstring& prefix)
{
    if (text.size() < prefix.size()) return false;
    return lowerWide(text.substr(0, prefix.size())) == lowerWide(prefix);
}

int hexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hexToBytes(const std::string& hex, std::vector<unsigned char>& out)
{
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hexNibble(hex[i]);
        const int lo = hexNibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return true;
}

// 1.68: raw SHA-256 digest (32 bytes) with BCrypt.
bool sha256Digest(const std::string& data, std::vector<unsigned char>& digest)
{
    digest.clear();
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
        DWORD objSize = 0, cb = 0, hashSize = 0;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(objSize), &cb, 0);
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(hashSize), &cb, 0);
        std::vector<uint8_t> obj(objSize);
        digest.assign(hashSize, 0);
        if (BCryptCreateHash(alg, &hash, obj.data(), objSize, nullptr, 0, 0) >= 0) {
            if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                    static_cast<ULONG>(data.size()), 0) >= 0
                && BCryptFinishHash(hash, digest.data(), hashSize, 0) >= 0) {
                ok = true;
            }
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if (!ok) digest.clear();
    return ok;
}

bool parseHex4(const std::string& json, size_t at, unsigned& out)
{
    if (at + 4 > json.size()) return false;
    unsigned value = 0;
    for (size_t i = 0; i < 4; ++i) {
        const int nibble = hexNibble(json[at + i]);
        if (nibble < 0) return false;
        value = (value << 4) | static_cast<unsigned>(nibble);
    }
    out = value;
    return true;
}

void appendUtf8(std::string& out, unsigned cp)
{
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

// Minimal JSON string reader: returns the decoded value of the string that
// starts at the first '"' at or after `from`, and moves `from` past the closing
// quote. Handles the escapes GitHub sends in release bodies.
bool readJsonString(const std::string& json, size_t& from, std::string& out)
{
    size_t i = json.find('"', from);
    if (i == std::string::npos) return false;
    out.clear();
    ++i;
    while (i < json.size()) {
        const char c = json[i];
        if (c == '\\' && i + 1 < json.size()) {
            const char e = json[i + 1];
            if (e == 'u') {
                unsigned cp = 0;
                if (parseHex4(json, i + 2, cp)) {
                    i += 6;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 5 < json.size()
                        && json[i] == '\\' && json[i + 1] == 'u') {
                        unsigned low = 0;
                        if (parseHex4(json, i + 2, low) && low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            i += 6;
                        }
                    }
                    appendUtf8(out, cp);
                } else {
                    out.push_back('?');
                    i += 2;
                }
                continue;
            }
            switch (e) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            default: out.push_back(e); break;
            }
            i += 2;
            continue;
        }
        if (c == '"') {
            from = i + 1;
            return true;
        }
        out.push_back(c);
        ++i;
    }
    return false;
}

bool skipJsonValue(const std::string& text, size_t& cursor)
{
    while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t'
               || text[cursor] == '\n' || text[cursor] == '\r'))
        ++cursor;
    if (cursor >= text.size()) return false;
    const char c = text[cursor];
    if (c == '"') {
        std::string tmp;
        return readJsonString(text, cursor, tmp);
    }
    if (c == '{' || c == '[') {
        const char open = c, close = (c == '{') ? '}' : ']';
        int depth = 0;
        bool inString = false;
        while (cursor < text.size()) {
            const char ch = text[cursor];
            if (inString) {
                if (ch == '\\' && cursor + 1 < text.size()) { cursor += 2; continue; }
                if (ch == '"') inString = false;
            } else if (ch == '"') {
                inString = true;
            } else if (ch == open) {
                ++depth;
            } else if (ch == close) {
                --depth;
                if (depth == 0) { ++cursor; return true; }
            }
            ++cursor;
        }
        return false;
    }
    while (cursor < text.size() && text[cursor] != ',' && text[cursor] != '}' && text[cursor] != ']')
        ++cursor;
    return true;
}

// Walks the "assets" array of the GitHub release JSON. Each element is an
// object with "name", "browser_download_url", "digest" and "size" (plus nested
// "uploader" etc.), so parse keys as strings and skip nested values instead of
// scanning braces.
void collectAssets(const std::string& json, UpdateInfo& info)
{
    const size_t assets = json.find("\"assets\"");
    if (assets == std::string::npos) return;
    size_t pos = json.find('[', assets);
    if (pos == std::string::npos) return;
    ++pos;
    while (pos < json.size()) {
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n'
                   || json[pos] == '\r' || json[pos] == ','))
            ++pos;
        if (pos >= json.size() || json[pos] == ']') break;
        if (json[pos] != '{') break;
        ++pos;
        std::string name, url, digest;
        size_t size = 0;
        while (pos < json.size()) {
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n'
                       || json[pos] == '\r' || json[pos] == ','))
                ++pos;
            if (pos >= json.size() || json[pos] == '}') { ++pos; break; }
            if (json[pos] != '"') { ++pos; continue; }
            std::string key;
            if (!readJsonString(json, pos, key)) break;
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n'
                       || json[pos] == '\r'))
                ++pos;
            if (pos < json.size() && json[pos] == ':') ++pos;
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n'
                       || json[pos] == '\r'))
                ++pos;
            if (pos >= json.size()) break;
            if (json[pos] == '"') {
                std::string value;
                if (!readJsonString(json, pos, value)) break;
                if (key == "name") name = value;
                else if (key == "browser_download_url") url = value;
                else if (key == "digest") digest = value;
            } else if (key == "size" && json[pos] >= '0' && json[pos] <= '9') {
                size_t value = 0;
                while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
                    value = value * 10 + static_cast<size_t>(json[pos] - '0');
                    ++pos;
                }
                size = value;
            } else if (!skipJsonValue(json, pos)) {
                break;
            }
        }
        if (!name.empty() && !url.empty()) {
            if (name == "spectre.exe") {
                info.exeUrl = url;
                info.exeSize = size;
                info.exeDigest.clear();
                const std::string prefix = "sha256:";
                if (digest.size() == prefix.size() + 64 && lower(digest.substr(0, prefix.size())) == prefix) {
                    const std::string hex = lower(digest.substr(prefix.size()));
                    bool allHex = true;
                    for (char c : hex) {
                        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { allHex = false; break; }
                    }
                    if (allHex) info.exeDigest = hex;
                }
            } else if (name == "SHA256SUMS.txt") {
                info.sumsUrl = url;
            } else if (name == "SHA256SUMS.txt.sig") {
                info.sigUrl = url;
            }
        }
    }
}

// 1.68: only GitHub hosts over https. Redirects are followed by hand so a
// bad Location can never send the updater to another host or to plain http.
bool winHttpGet(const std::wstring& url, std::string& body, std::string& error, size_t maxBytes = 4 * 1024 * 1024)
{
    std::wstring current = url;
    for (int hop = 0; hop < 6; ++hop) {
        if (!isAllowedUpdateUrl(current)) { error = "blocked URL"; return false; }
        const std::wstring rest = current.substr(8); // after "https://"
        const size_t slash = rest.find_first_of(L"/?#");
        std::wstring host = slash == std::wstring::npos ? rest : rest.substr(0, slash);
        std::wstring path = slash == std::wstring::npos ? L"/" : rest.substr(slash);
        if (!path.empty() && path[0] != L'/') path = L"/" + path;
        const size_t colon = host.find(L':');
        if (colon != std::wstring::npos) host = host.substr(0, colon);

        HINTERNET session = WinHttpOpen(L"spectre-updater/1.68", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) { error = "WinHttpOpen failed"; return false; }
        WinHttpSetTimeouts(session, 6000, 6000, 6000, 8000);

        HINTERNET connect = WinHttpConnect(session, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!connect) {
            WinHttpCloseHandle(session);
            error = "WinHttpConnect failed";
            return false;
        }
        HINTERNET request = WinHttpOpenRequest(connect, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!request) {
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            error = "WinHttpOpenRequest failed";
            return false;
        }
        DWORD disableRedirects = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disableRedirects, sizeof(disableRedirects));
        WinHttpAddRequestHeaders(request, L"User-Agent: spectre-updater\r\nAccept: */*\r\n",
            static_cast<DWORD>(-1L), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

        bool ok = false;
        bool redirect = false;
        std::wstring nextUrl;
        if (WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0)
            && WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0, size = sizeof(status);
            WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
            if (status >= 300 && status < 400) {
                wchar_t location[4096]{};
                DWORD locationBytes = sizeof(location);
                if (WinHttpQueryHeaders(request, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                        location, &locationBytes, WINHTTP_NO_HEADER_INDEX)) {
                    if (resolveRedirectTarget(current, location, nextUrl)) redirect = true;
                    else error = "blocked redirect";
                } else {
                    error = "redirect without Location";
                }
            } else if (status >= 200 && status < 300) {
                body.clear();
                DWORD available = 0;
                bool over = false;
                while (WinHttpQueryDataAvailable(request, &available) && available > 0) {
                    std::vector<char> buffer(available);
                    DWORD read = 0;
                    if (!WinHttpReadData(request, buffer.data(), available, &read) || read == 0) break;
                    body.append(buffer.data(), read);
                    if (body.size() > maxBytes) { over = true; break; }
                }
                if (over) error = "response too large";
                else ok = true;
            } else {
                error = "HTTP " + std::to_string(status);
            }
        } else {
            error = "request failed (" + std::to_string(GetLastError()) + ")";
        }
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        if (ok) return true;
        if (redirect) { current = nextUrl; continue; }
        return false;
    }
    error = "too many redirects";
    return false;
}

// 1.68: ECDSA P-256 public key (X || Y, 64 bytes) for SHA256SUMS.txt.sig.
// The private key lives only in the GitHub Actions secret SPECTRE_SIGNING_KEY.
const unsigned char kUpdatePublicKey[64] = {
    0x06, 0x2b, 0x0c, 0x5e, 0xb3, 0x44, 0xbc, 0x78, 0x71, 0x14, 0xd7, 0x80, 0xf2, 0xcb, 0xc4, 0x96,
    0x21, 0x5d, 0x55, 0x96, 0xc3, 0x07, 0x8e, 0xa5, 0xf2, 0xad, 0x67, 0x09, 0xa0, 0x7c, 0xcb, 0x55,
    0xb6, 0xd5, 0x95, 0xaa, 0x4d, 0xfa, 0x1a, 0x92, 0x83, 0x6e, 0xaf, 0x68, 0xf2, 0xc4, 0x23, 0xb3,
    0xd5, 0x55, 0x49, 0x18, 0x2c, 0x86, 0xda, 0x71, 0x82, 0xf6, 0x4a, 0x56, 0xaa, 0x0d, 0x27, 0x72,
};

// 1.68: download SHA256SUMS.txt + its signature, check the signature, then
// download spectre.exe and check its hash, GitHub digest and size. Any
// missing or bad piece stops the update (fail closed).
bool downloadVerified(const UpdateInfo& info, const HttpGetFn& httpGet, std::string& binary,
    std::string& expected, std::string& message)
{
    if (info.exeUrl.empty()) {
        message = "release has no spectre.exe asset";
        return false;
    }
    if (info.sumsUrl.empty()) {
        message = "release has no SHA256SUMS.txt asset";
        return false;
    }
    if (info.sigUrl.empty()) {
        message = "release has no SHA256SUMS.txt.sig asset";
        return false;
    }
    std::string sumsText, error;
    if (!httpGet(widen(info.sumsUrl), sumsText, error, 256 * 1024)) {
        message = "SHA256SUMS.txt could not be downloaded" + (error.empty() ? std::string() : " (" + error + ")");
        return false;
    }
    std::string sigText;
    if (!httpGet(widen(info.sigUrl), sigText, error, 4 * 1024)) {
        message = "SHA256SUMS.txt.sig could not be downloaded" + (error.empty() ? std::string() : " (" + error + ")");
        return false;
    }
    if (!verifySumsSignature(sumsText, sigText)) {
        message = "SHA256SUMS.txt signature is not valid";
        return false;
    }
    expected = checksumFor(sumsText, "spectre.exe");
    if (expected.empty()) {
        message = "SHA256SUMS.txt has no line for spectre.exe";
        return false;
    }
    if (!httpGet(widen(info.exeUrl), binary, error, 32 * 1024 * 1024)) {
        message = "spectre.exe download failed (" + error + ")";
        return false;
    }
    const std::string actual = sha256Hex(binary);
    if (actual.empty() || lower(actual) != expected) {
        message = "checksum mismatch: expected " + expected + ", got " + (actual.empty() ? "?" : actual);
        return false;
    }
    if (!info.exeDigest.empty() && lower(info.exeDigest) != actual) {
        message = "GitHub digest mismatch: expected " + lower(info.exeDigest) + ", got " + actual;
        return false;
    }
    if (info.exeSize != 0 && binary.size() != info.exeSize) {
        message = "size mismatch: expected " + std::to_string(info.exeSize) + " bytes, got "
            + std::to_string(binary.size());
        return false;
    }
    if (binary.size() < 2 || binary[0] != 'M' || binary[1] != 'Z') {
        message = "the update is not a Windows executable (MZ header missing)";
        return false;
    }
    return true;
}

} // namespace

std::string sha256Hex(const std::string& data)
{
    std::vector<unsigned char> digest;
    if (!sha256Digest(data, digest)) return {};
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (unsigned char b : digest) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0xF]);
    }
    return out;
}

std::string normalizeVersion(const std::string& tag)
{
    std::string text = trim(tag);
    if (!text.empty() && (text[0] == 'v' || text[0] == 'V')) text.erase(0, 1);
    // Drop a "release-" / "release_" prefix when present.
    if (text.size() > 8 && lower(text.substr(0, 8)) == "release-") text.erase(0, 8);
    // Keep digits and dots ("release-1.2.0" -> "1.2.0"), stop at the first
    // character that is neither.
    std::string out;
    for (char c : text) {
        if ((c >= '0' && c <= '9') || c == '.') out.push_back(c);
        else break;
    }
    while (!out.empty() && out.back() == '.') out.pop_back();
    if (out.empty() || out[0] == '.') return {};
    return out;
}

namespace {
std::vector<int> versionParts(const std::string& text)
{
    std::vector<int> parts;
    int current = 0;
    bool any = false;
    for (char c : text) {
        if (c >= '0' && c <= '9') {
            current = current * 10 + (c - '0');
            any = true;
        } else if (c == '.') {
            if (!any) return {};
            parts.push_back(current);
            current = 0;
            any = false;
        } else {
            return {};
        }
    }
    if (!any) return {};
    parts.push_back(current);
    return parts;
}
} // namespace

bool isNewerVersion(const std::string& candidate, const std::string& current)
{
    const std::vector<int> a = versionParts(normalizeVersion(candidate));
    const std::vector<int> b = versionParts(normalizeVersion(current));
    if (a.empty() || b.empty()) return false;
    const size_t n = a.size() > b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; ++i) {
        const int x = i < a.size() ? a[i] : 0;
        const int y = i < b.size() ? b[i] : 0;
        if (x != y) return x > y;
    }
    return false;
}

bool parseLatestRelease(const std::string& json, UpdateInfo& info)
{
    info.tag.clear();
    info.latest.clear();
    info.exeUrl.clear();
    info.sumsUrl.clear();
    info.sigUrl.clear();
    info.exeDigest.clear();
    info.exeSize = 0;
    info.notes.clear();
    info.available = false;
    info.checked = true;
    info.error.clear();

    size_t tagPos = json.find("\"tag_name\"");
    if (tagPos == std::string::npos) return false;
    size_t cursor = tagPos + 10; // just past the key: skip ':' and whitespace
    while (cursor < json.size() && (json[cursor] == ' ' || json[cursor] == ':' || json[cursor] == '\t'
               || json[cursor] == '\n' || json[cursor] == '\r'))
        ++cursor;
    std::string tag;
    if (!readJsonString(json, cursor, tag)) return false;
    info.tag = tag;
    info.latest = normalizeVersion(tag);

    size_t bodyPos = json.find("\"body\"");
    if (bodyPos != std::string::npos) {
        size_t from = bodyPos + 6;
        std::string body;
        if (readJsonString(json, from, body)) {
            body = trim(body);
            if (body.size() > 400) body = body.substr(0, 400) + "...";
            info.notes = body;
        }
    }
    collectAssets(json, info);
    info.available = !info.latest.empty() && !info.exeUrl.empty() && !info.sumsUrl.empty() && !info.sigUrl.empty();
    return true;
}

std::string checksumFor(const std::string& sumsText, const std::string& assetName)
{
    const std::string want = lower(assetName);
    size_t pos = 0;
    while (pos < sumsText.size()) {
        const size_t end = sumsText.find('\n', pos);
        const std::string line = trim(sumsText.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
        pos = end == std::string::npos ? sumsText.size() : end + 1;
        if (line.empty()) continue;
        // "<hash>  <name>" or "<hash> *<name>"
        const size_t space = line.find_first_of(" \t");
        if (space == std::string::npos) continue;
        const std::string hash = lower(line.substr(0, space));
        std::string name = trim(line.substr(space));
        if (!name.empty() && name[0] == '*') name.erase(0, 1);
        if (lower(name) == want && hash.size() == 64) return hash;
    }
    return {};
}

bool verifySumsSignatureWithKey(const std::string& sumsText, const std::string& sigHex,
    const unsigned char* publicKey, size_t publicKeyLen)
{
    if (!publicKey || publicKeyLen != 64) return false;
    const std::string clean = trim(sigHex);
    if (clean.size() != 128) return false;
    std::vector<unsigned char> sig;
    if (!hexToBytes(clean, sig) || sig.size() != 64) return false;
    std::vector<unsigned char> digest;
    if (!sha256Digest(sumsText, digest) || digest.size() != 32) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) >= 0) {
        BCRYPT_ECCKEY_BLOB header{};
        header.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
        header.cbKey = 32;
        std::vector<unsigned char> blob(sizeof(header) + 64);
        std::memcpy(blob.data(), &header, sizeof(header));
        std::memcpy(blob.data() + sizeof(header), publicKey, 64);
        if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(),
                static_cast<ULONG>(blob.size()), 0) >= 0) {
            ok = BCryptVerifySignature(key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                sig.data(), static_cast<ULONG>(sig.size()), 0) >= 0;
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return ok;
}

bool verifySumsSignature(const std::string& sumsText, const std::string& sigHex)
{
    return verifySumsSignatureWithKey(sumsText, sigHex, kUpdatePublicKey, sizeof(kUpdatePublicKey));
}

bool isAllowedUpdateUrl(const std::wstring& url)
{
    if (!startsWithNoCase(url, L"https://")) return false;
    const std::wstring rest = url.substr(8);
    const size_t end = rest.find_first_of(L"/?#");
    const std::wstring authority = end == std::wstring::npos ? rest : rest.substr(0, end);
    if (authority.empty()) return false;
    if (authority.find(L'@') != std::wstring::npos) return false;
    for (wchar_t c : authority) {
        if (c <= 0x20 || c == 0x7F) return false;
    }
    std::wstring host = lowerWide(authority);
    const size_t colon = host.find(L':');
    if (colon != std::wstring::npos) {
        if (host.substr(colon) != L":443") return false;
        host = host.substr(0, colon);
    }
    if (host == L"github.com" || host == L"api.github.com") return true;
    const std::wstring suffix = L".githubusercontent.com";
    if (host.size() > suffix.size() && host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0)
        return true;
    return false;
}

bool resolveRedirectTarget(const std::wstring& baseUrl, const std::wstring& location, std::wstring& out)
{
    std::wstring loc = location;
    size_t a = 0, b = loc.size();
    while (a < b && (loc[a] == L' ' || loc[a] == L'\t' || loc[a] == L'\r' || loc[a] == L'\n')) ++a;
    while (b > a && (loc[b - 1] == L' ' || loc[b - 1] == L'\t' || loc[b - 1] == L'\r' || loc[b - 1] == L'\n')) --b;
    loc = loc.substr(a, b - a);
    if (loc.empty()) return false;
    std::wstring candidate;
    if (startsWithNoCase(loc, L"https://")) {
        candidate = loc;
    } else if (loc.rfind(L"//", 0) == 0) {
        candidate = L"https:" + loc;
    } else if (loc[0] == L'/') {
        const size_t scheme = baseUrl.find(L"://");
        if (scheme == std::wstring::npos) return false;
        const size_t pathStart = baseUrl.find_first_of(L"/?#", scheme + 3);
        const std::wstring origin = pathStart == std::wstring::npos ? baseUrl : baseUrl.substr(0, pathStart);
        candidate = origin + loc;
    } else {
        return false;
    }
    if (!isAllowedUpdateUrl(candidate)) return false;
    out = candidate;
    return true;
}

UpdateInfo checkForUpdateWith(const HttpGetFn& httpGet, const std::string& currentVersion)
{
    UpdateInfo info;
    info.current = currentVersion;
    const std::wstring url = L"https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest";
    std::string body, error;
    if (!httpGet(url, body, error, 4 * 1024 * 1024)) {
        info.error = error;
        info.checked = false;
        return info;
    }
    if (!parseLatestRelease(body, info)) {
        info.error = "release feed had no tag_name";
        info.checked = false;
        return info;
    }
    info.checked = true;
    const bool newer = isNewerVersion(info.latest, info.current);
    const bool complete = !info.exeUrl.empty() && !info.sumsUrl.empty() && !info.sigUrl.empty();
    info.available = newer && complete;
    if (newer && !complete) {
        std::string missing;
        if (info.exeUrl.empty()) missing += "spectre.exe ";
        if (info.sumsUrl.empty()) missing += "SHA256SUMS.txt ";
        if (info.sigUrl.empty()) missing += "SHA256SUMS.txt.sig ";
        info.error = "release " + info.tag + " is missing " + trim(missing);
    }
    return info;
}

bool verifyUpdateWith(const UpdateInfo& info, const HttpGetFn& httpGet, std::string& message)
{
    if (!info.checked) {
        message = "update check failed: " + info.error;
        return false;
    }
    std::string binary, expected;
    if (!downloadVerified(info, httpGet, binary, expected, message)) return false;
    message = "verified " + (info.latest.empty() ? std::string("latest") : info.latest)
        + " (" + std::to_string(binary.size()) + " bytes, sha256 " + expected.substr(0, 12) + "...)";
    return true;
}

bool applyUpdateWith(const UpdateInfo& info, const HttpGetFn& httpGet, const std::wstring& exePath,
    std::string& message)
{
    if (!info.checked) {
        message = "update check failed: " + info.error;
        return false;
    }
    if (info.latest.empty() || !isNewerVersion(info.latest, info.current)) {
        message = "already up to date (" + info.current + ")";
        return true;
    }
    std::string binary, expected;
    if (!downloadVerified(info, httpGet, binary, expected, message)) return false;

    const std::wstring oldPath = exePath + L".old";
    const std::wstring newPath = exePath + L".new";

    HANDLE file = CreateFileW(newPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        message = "cannot write " + utf8(newPath) + ": " + winError();
        return false;
    }
    DWORD written = 0;
    const BOOL wrote = WriteFile(file, binary.data(), static_cast<DWORD>(binary.size()), &written, nullptr);
    if (wrote && written == binary.size()) FlushFileBuffers(file);
    CloseHandle(file);
    if (!wrote || written != binary.size()) {
        DeleteFileW(newPath.c_str());
        message = "writing the new exe failed";
        return false;
    }

    // 1.64: re-hash the staged file from disk right before the swap; the
    // bytes in memory were verified, but a bad write already proved it can
    // lie (written == size is not corruption-free).
    std::string staged;
    {
        std::ifstream in(newPath, std::ios::binary);
        staged.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    if (staged.size() != binary.size() || staged.size() < 2 || staged[0] != 'M' || staged[1] != 'Z') {
        DeleteFileW(newPath.c_str());
        message = "the staged update is not a Windows executable (MZ header missing)";
        return false;
    }
    if (lower(sha256Hex(staged)) != expected) {
        DeleteFileW(newPath.c_str());
        message = "the staged update no longer matches its checksum; re-run the update";
        return false;
    }

    DeleteFileW(oldPath.c_str());
    if (!MoveFileExW(exePath.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(newPath.c_str());
        message = "cannot rename the running exe (" + winError() + ")";
        return false;
    }
    if (!MoveFileExW(newPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(oldPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
        DeleteFileW(newPath.c_str());
        message = "cannot put the new exe in place (" + winError() + ")";
        return false;
    }
    message = "updated " + info.current + " -> " + info.latest + ", previous exe kept as " + utf8(oldPath);
    return true;
}

bool rollbackUpdateAt(const std::wstring& exePath, std::string& message)
{
    const std::wstring oldPath = exePath + L".old";
    const std::wstring newPath = exePath + L".new";
    if (GetFileAttributesW(oldPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        message = "no previous exe to roll back to (" + utf8(oldPath) + " is missing)";
        return false;
    }
    DeleteFileW(newPath.c_str());
    if (!MoveFileExW(exePath.c_str(), newPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        message = "cannot move the current exe aside (" + winError() + ")";
        return false;
    }
    if (!MoveFileExW(oldPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(newPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
        message = "cannot put the previous exe back (" + winError() + ")";
        return false;
    }
    DeleteFileW(newPath.c_str());
    message = "rolled back to the previous exe";
    return true;
}

UpdateInfo checkForUpdate()
{
    return checkForUpdateWith(winHttpGet, versionString());
}

bool verifyUpdate(const UpdateInfo& info, std::string& message)
{
    return verifyUpdateWith(info, winHttpGet, message);
}

bool applyUpdate(const UpdateInfo& info, std::string& message)
{
    wchar_t module[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, module, MAX_PATH)) {
        message = "cannot locate the running exe";
        return false;
    }
    return applyUpdateWith(info, winHttpGet, std::wstring(module), message);
}

bool rollbackUpdate(std::string& message)
{
    wchar_t module[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, module, MAX_PATH)) {
        message = "cannot locate the running exe";
        return false;
    }
    return rollbackUpdateAt(std::wstring(module), message);
}

// 1.64: interrupted-swap recovery, called once at startup. Decides with the
// pure plan, acts with MoveFileEx; never touches a healthy install.
void recoverInterruptedUpdateAt(const std::wstring& exePath)
{
    const std::wstring newPath = exePath + L".new";
    const std::wstring oldPath = exePath + L".old";
    const auto exists = [](const std::wstring& path) {
        return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    };
    const bool exeExists = exists(exePath);
    const bool newExists = exists(newPath);
    const bool oldExists = exists(oldPath);
    switch (recoveryPlan(exeExists, newExists, oldExists)) {
        case RecoveryPlan::RestoreNew:
            MoveFileExW(newPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
            DeleteFileW(oldPath.c_str());
            break;
        case RecoveryPlan::RestoreOld:
            MoveFileExW(oldPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
            DeleteFileW(newPath.c_str());
            break;
        case RecoveryPlan::Nothing:
            // 1.68: a healthy exe with a stale staged file: drop the staged copy.
            if (exeExists && newExists) DeleteFileW(newPath.c_str());
            break;
    }
}

void recoverInterruptedUpdate()
{
    wchar_t module[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, module, MAX_PATH)) return;
    recoverInterruptedUpdateAt(std::wstring(module));
}

} // namespace spectre
