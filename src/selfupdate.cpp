#include "selfupdate.hpp"

#include "util.hpp"

#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <cstring>
#include <vector>

namespace spectre {



const char* versionString()
{
    return "1.64";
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
            switch (e) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u':
                if (i + 5 < json.size()) out += "?"; // keep it textual; release notes are ASCII
                i += 5;
                break;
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

bool extractJsonString(const std::string& text, const std::string& key, std::string& out)
{
    // 1.14: find "key": then read the JSON string value that follows (skips
    // nested objects such as "uploader":{...} that broke the old brace scan).
    const std::string needle = "\"" + key + "\"";
    size_t pos = text.find(needle);
    while (pos != std::string::npos) {
        size_t cursor = pos + needle.size();
        while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t'
                   || text[cursor] == '\n' || text[cursor] == '\r'))
            ++cursor;
        if (cursor < text.size() && text[cursor] == ':') {
            ++cursor;
            while (cursor < text.size() && (text[cursor] == ' ' || text[cursor] == '\t'
                       || text[cursor] == '\n' || text[cursor] == '\r'))
                ++cursor;
            if (cursor < text.size() && text[cursor] == '"')
                return readJsonString(text, cursor, out);
        }
        pos = text.find(needle, pos + needle.size());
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
// object with "name" and "browser_download_url" (plus nested "uploader" etc.),
// so parse keys as strings and skip nested values instead of scanning braces.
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
        std::string name, url;
        while (pos < json.size()) {
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n'
                       || json[pos] == '\r' || json[pos] == ','))
                ++pos;
            if (pos >= json.size() || json[pos] == '}') { ++pos; break; }
            if (json[pos] != '"') { ++pos; continue; }
            std::string key;
            const size_t keyStart = pos;
            if (!readJsonString(json, pos, key)) break;
            (void)keyStart;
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
            } else if (!skipJsonValue(json, pos)) {
                break;
            }
        }
        if (!name.empty() && !url.empty()) {
            if (name == "spectre.exe") info.exeUrl = url;
            else if (name == "SHA256SUMS.txt") info.sumsUrl = url;
        }
        if (info.exeUrl.empty() == false && info.sumsUrl.empty() == false) continue;
    }
}

bool winHttpGet(const std::wstring& url, std::string& body, std::string& error, size_t maxBytes = 4 * 1024 * 1024)
{
    std::wstring host, path;
    if (url.rfind(L"https://", 0) == 0) host = url.substr(8);
    else if (url.rfind(L"http://", 0) == 0) host = url.substr(7);
    else { error = "unsupported URL"; return false; }
    const size_t slash = host.find(L'/');
    if (slash != std::wstring::npos) {
        path = host.substr(slash);
        host = host.substr(0, slash);
    } else {
        path = L"/";
    }

    HINTERNET session = WinHttpOpen(L"spectre-updater/1.3", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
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
    WinHttpAddRequestHeaders(request, L"User-Agent: spectre-updater\r\nAccept: */*\r\n",
        static_cast<DWORD>(-1L), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

    bool ok = false;
    if (WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0)
        && WinHttpReceiveResponse(request, nullptr)) {
        DWORD status = 0, size = sizeof(status);
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX);
        if (status >= 200 && status < 300) {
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
    return ok;
}

} // namespace

std::string sha256Hex(const std::string& data)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return out;
    DWORD objSize = 0, cb = 0, hashSize = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objSize), sizeof(objSize), &cb, 0);
    BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(hashSize), &cb, 0);
    std::vector<uint8_t> obj(objSize);
    std::vector<uint8_t> digest(hashSize);
    if (BCryptCreateHash(alg, &hash, obj.data(), objSize, nullptr, 0, 0) >= 0) {
        if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                static_cast<ULONG>(data.size()), 0) >= 0
            && BCryptFinishHash(hash, digest.data(), hashSize, 0) >= 0) {
            static const char digits[] = "0123456789abcdef";
            for (uint8_t b : digest) {
                out.push_back(digits[b >> 4]);
                out.push_back(digits[b & 0xF]);
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

namespace {

} // namespace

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
    info.notes.clear();
    info.available = false;
    info.checked = true;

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
    info.available = !info.latest.empty() && !info.exeUrl.empty();
    (void)info.available; // final availability is decided against `current` in checkForUpdate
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

UpdateInfo checkForUpdate()
{
    UpdateInfo info;
    info.current = versionString();
    const std::wstring url = L"https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest";
    std::string body, error;
    if (!winHttpGet(url, body, error)) {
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
    info.available = isNewerVersion(info.latest, info.current) && !info.exeUrl.empty();
    return info;
}

bool verifyUpdate(const UpdateInfo& info, std::string& message)
{
    if (!info.checked) {
        message = "update check failed: " + info.error;
        return false;
    }
    if (info.exeUrl.empty()) {
        message = "release has no spectre.exe asset";
        return false;
    }
    std::string sumsText, error;
    if (info.sumsUrl.empty() || !winHttpGet(widen(info.sumsUrl), sumsText, error, 256 * 1024)) {
        message = "SHA256SUMS.txt could not be downloaded" + (error.empty() ? std::string() : " (" + error + ")");
        return false;
    }
    const std::string expected = checksumFor(sumsText, "spectre.exe");
    if (expected.empty()) {
        message = "SHA256SUMS.txt has no line for spectre.exe";
        return false;
    }
    std::string binary;
    if (!winHttpGet(widen(info.exeUrl), binary, error, 32 * 1024 * 1024)) {
        message = "spectre.exe download failed (" + error + ")";
        return false;
    }
    const std::string actual = ::spectre::sha256Hex(binary);
    if (actual.empty() || lower(actual) != expected) {
        message = "checksum mismatch: expected " + expected + ", got " + (actual.empty() ? "?" : actual);
        return false;
    }
    message = "verified " + (info.latest.empty() ? std::string("latest") : info.latest)
        + " (" + std::to_string(binary.size()) + " bytes, sha256 " + actual.substr(0, 12) + "...)";
    return true;
}

bool applyUpdate(const UpdateInfo& info, std::string& message)
{
    if (!info.checked) {
        message = "update check failed: " + info.error;
        return false;
    }
    if (!info.available) {
        message = "already up to date (" + info.current + ")";
        return true;
    }
    if (info.exeUrl.empty()) {
        message = "release has no spectre.exe asset";
        return false;
    }

    std::string sumsText, error;
    if (info.sumsUrl.empty() || !winHttpGet(widen(info.sumsUrl), sumsText, error, 256 * 1024)) {
        message = "SHA256SUMS.txt could not be downloaded" + (error.empty() ? std::string() : " (" + error + ")");
        return false;
    }
    const std::string expected = checksumFor(sumsText, "spectre.exe");
    if (expected.empty()) {
        message = "SHA256SUMS.txt has no line for spectre.exe";
        return false;
    }

    std::string binary;
    if (!winHttpGet(widen(info.exeUrl), binary, error, 32 * 1024 * 1024)) {
        message = "spectre.exe download failed (" + error + ")";
        return false;
    }
    const std::string actual = ::spectre::sha256Hex(binary);
    if (actual.empty() || lower(actual) != expected) {
        message = "checksum mismatch: expected " + expected + ", got " + (actual.empty() ? "?" : actual);
        return false;
    }

    wchar_t module[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, module, MAX_PATH)) {
        message = "cannot locate the running exe";
        return false;
    }
    const std::wstring exePath(module);
    const std::wstring oldPath = exePath + L".old";
    const std::wstring newPath = exePath + L".new";

    HANDLE file = CreateFileW(newPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        message = "cannot write " + utf8(newPath) + ": " + winError();
        return false;
    }
    DWORD written = 0;
    const BOOL wrote = WriteFile(file, binary.data(), static_cast<DWORD>(binary.size()), &written, nullptr);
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
    if (staged.size() < 2 || staged[0] != 'M' || staged[1] != 'Z') {
        DeleteFileW(newPath.c_str());
        message = "the staged update is not a Windows executable (MZ header missing)";
        return false;
    }
    if (lower(::spectre::sha256Hex(staged)) != expected) {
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
    message = "updated " + info.current + " -> " + info.latest + ", previous exe kept as spectre.exe.old";
    return true;
}

// 1.64: interrupted-swap recovery, called once at startup. Decides with the
// pure plan, acts with MoveFileEx; never touches a healthy install.
void recoverInterruptedUpdate() {
    wchar_t module[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, module, MAX_PATH)) return;
    const std::wstring exePath(module);
    const std::wstring newPath = exePath + L".new";
    const std::wstring oldPath = exePath + L".old";
    const auto exists = [](const std::wstring& path) {
        DWORD attrs = GetFileAttributesW(path.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES;
    };
    switch (recoveryPlan(exists(exePath), exists(newPath), exists(oldPath))) {
        case RecoveryPlan::RestoreNew:
            MoveFileExW(newPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
            DeleteFileW(oldPath.c_str());
            break;
        case RecoveryPlan::RestoreOld:
            MoveFileExW(oldPath.c_str(), exePath.c_str(), MOVEFILE_REPLACE_EXISTING);
            DeleteFileW(newPath.c_str());
            break;
        case RecoveryPlan::Nothing:
            break;
    }
}

} // namespace spectre
