#pragma once
#include "config.hpp"

#include <cstddef>
#include <functional>
#include <string>

namespace spectre {

// 1.3: real auto update. Queries the public GitHub release feed for
// ezurinho/spectre-hwid, compares the tag with the version built into this exe,
// downloads the new spectre.exe plus SHA256SUMS.txt, verifies the checksum and
// swaps the exe in place (the running file is renamed to .old first, so a
// failed swap can be rolled back by the user).
// 1.64: what to do about an interrupted update, decided purely from what
// exists on disk. The swap is rename/rename; a crash between the two renames
// leaves the exe missing with either the staged .new or the previous .old
// still present.
enum class RecoveryPlan { Nothing, RestoreNew, RestoreOld };
inline RecoveryPlan recoveryPlan(bool exeExists, bool newExists, bool oldExists) {
    if (exeExists) return RecoveryPlan::Nothing;
    if (newExists) return RecoveryPlan::RestoreNew;
    if (oldExists) return RecoveryPlan::RestoreOld;
    return RecoveryPlan::Nothing;
}

// 1.64: startup recovery for a crashed update swap (see recoveryPlan).
void recoverInterruptedUpdate();
// 1.68: same recovery on a given exe path (used by tests).
void recoverInterruptedUpdateAt(const std::wstring& exePath);

struct UpdateInfo {
    std::string current;   // "1.3"
    std::string latest;    // "1.4" (empty when the lookup failed)
    std::string tag;       // "v1.4"
    std::string exeUrl;    // browser_download_url for spectre.exe
    std::string sumsUrl;   // browser_download_url for SHA256SUMS.txt
    std::string sigUrl;    // 1.68: browser_download_url for SHA256SUMS.txt.sig
    std::string exeDigest; // 1.68: sha256 hex from the GitHub asset digest field
    size_t exeSize = 0;    // 1.68: asset size in bytes (0 when unknown)
    std::string notes;     // release body, trimmed
    bool available = false;
    bool checked = false;  // false when the network lookup failed
    std::string error;
};

const char* versionString();                 // "1.3"

// 1.23: SHA-256 of a byte string as lowercase hex (BCrypt). Empty on failure.
std::string sha256Hex(const std::string& data);

// Pure helpers (covered by tests.cpp).
// "v1.2" -> "1.2"; "release-1.2.0" -> "1.2.0"; anything else -> "".
std::string normalizeVersion(const std::string& tag);
// True when `candidate` is a newer dotted version than `current`.
bool isNewerVersion(const std::string& candidate, const std::string& current);
// Finds "spectre.exe" / "SHA256SUMS.txt" / "SHA256SUMS.txt.sig" download URLs,
// the asset digest and size, and the body in the GitHub "releases/latest" JSON.
// Returns false when the JSON has no tag_name.
bool parseLatestRelease(const std::string& json, UpdateInfo& info);
// Picks the expected hash for `assetName` from a sha256sums file ("<hex>  <name>").
std::string checksumFor(const std::string& sumsText, const std::string& assetName);

// 1.68: update safety helpers (covered by tests.cpp).
// Checks an ECDSA P-256 signature (raw r||s, 64 bytes, hex text) over the
// SHA256SUMS.txt bytes with the public key built into this exe.
bool verifySumsSignature(const std::string& sumsText, const std::string& sigHex);
// Same check with a caller-supplied public key (64 bytes X||Y), for tests.
bool verifySumsSignatureWithKey(const std::string& sumsText, const std::string& sigHex,
    const unsigned char* publicKey, size_t publicKeyLen);
// True when the URL is https and the host is a GitHub host we trust.
bool isAllowedUpdateUrl(const std::wstring& url);
// Resolves a redirect Location against the current URL. Fails closed on
// non-https, unknown hosts or malformed values.
bool resolveRedirectTarget(const std::wstring& baseUrl, const std::wstring& location, std::wstring& out);

// 1.68: HTTP getter type so tests can run the whole update path offline.
using HttpGetFn = std::function<bool(const std::wstring& url, std::string& body, std::string& error, size_t maxBytes)>;

// 1.68: testable core with an injected HTTP getter.
UpdateInfo checkForUpdateWith(const HttpGetFn& httpGet, const std::string& currentVersion);
bool verifyUpdateWith(const UpdateInfo& info, const HttpGetFn& httpGet, std::string& message);
bool applyUpdateWith(const UpdateInfo& info, const HttpGetFn& httpGet, const std::wstring& exePath, std::string& message);

// 1.68: put the previous exe back (spectre.exe.old -> spectre.exe).
bool rollbackUpdateAt(const std::wstring& exePath, std::string& message);

// 1.14: dry-run of the update path: check + download + verify SHA256, write nothing.
bool verifyUpdate(const UpdateInfo& info, std::string& message);

// Real network lookup (HTTPS via WinHTTP). Never throws.
UpdateInfo checkForUpdate();
// Downloads, verifies and swaps the exe. Returns true when the new exe is in
// place; `message` explains the outcome either way.
bool applyUpdate(const UpdateInfo& info, std::string& message);
// 1.68: roll back to the previous exe kept as spectre.exe.old.
bool rollbackUpdate(std::string& message);

} // namespace spectre
