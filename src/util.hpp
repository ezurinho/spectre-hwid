#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace spectre {

std::wstring widen(const std::string& text);
std::string utf8(const std::wstring& text);

bool isAdmin();
bool enablePrivilege(const wchar_t* name);
bool relaunchElevated(const std::wstring& args);
std::string winError(DWORD code = GetLastError());

// 1.11: stable identity RNG. When a seed is set, every random* helper below is
// a pure function of that seed (SplitMix64 + xoshiro256**), so a spoof can
// reproduce the same identity instead of rotating every hardware anchor on
// each run (a wholesale rotation across anchors is a stronger anomaly than a
// single drifting value). clearRandomSeed() restores the OS CSPRNG.
void setRandomSeed(uint64_t seed);
void clearRandomSeed();
bool randomSeedActive();
uint64_t newRandomSeed();

bool randomBytes(uint8_t* out, size_t count);
std::string randomHex(size_t count);
std::string randomAlnum(size_t length);
std::string randomSerial(size_t length);
// 1.6: random serial that keeps the original character classes (digit/upper/lower)
// and punctuation, so OEM serial patterns (Dell/HP/Lenovo shapes) still look native.
std::string randomSerialLike(const std::string& original);
std::string randomGuid();                       // {xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx}
std::string randomGuidPlain();                  // xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx (MachineGuid, SusClientId)
std::string randomMac(bool colon);              // locally administered, unicast
// 1.8: MAC helpers for vendor-OUI-preserving spoofing (docs/KERNEL-RESEARCH.md
// rank 4). A physical NIC keeps its real OUI if it is a universal unicast
// address; only the last 3 bytes are randomized. Already locally-administered
// adapters keep the LAA bit and randomize the suffix.
bool parseMac(const std::string& text, uint8_t out[6]);
std::string formatMac(const uint8_t mac[6], bool colon);
bool macIsMulticast(const uint8_t mac[6]);
bool macIsLocallyAdministered(const uint8_t mac[6]);
std::string deriveMacFromOriginal(const std::string& original, bool colon);
// 1.8: adapters a user-mode spoofer should never touch (virtual, VPN, tunnel,
// Bluetooth, Wi-Fi Direct, Npcap, kernel debug, WAN miniport).
bool shouldSpoofNic(const std::string& description);
std::string randomProductId();
// 1.9: random uppercase hex id (EFI variable ids, MsdmUuid-style)
std::string randomChid();
// 1.9: random hex string of `bytes` bytes, uppercase, no separators (EFI var ids, DUID blobs).
std::string randomHexUpper(size_t bytes);                       // {XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX} uppercase
// 1.8: deterministic CHID derived from a serial: the same serial always yields
// the same GUID, so the cached list can be regenerated without drifting from
// what Windows would compute for the SMBIOS table. UUID v4 shape.
std::string derivedChid(const std::string& seed);
// 1.8: RFC 4122 UUID v5 (SHA-1) formatter over a namespace + name, used for
// ComputerHardwareIds entries. Real CHIDs are v5-shaped; v4-shaped FIPS/serial
// hashes are an anomaly (docs/KERNEL-RESEARCH.md rank 3). Pure helper.
std::string chidV5(const std::string& namespaceId, const std::string& name);

std::string hexEncode(const std::vector<uint8_t>& data);
std::vector<uint8_t> hexDecode(const std::string& text);

// Registry helpers. root is one of HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT.
bool regRead(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD& type, std::vector<uint8_t>& data);
bool regWrite(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD type, const std::vector<uint8_t>& data);
bool regDelete(HKEY root, const std::wstring& subkey, const std::wstring& value);
bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    std::wstring& out);
bool regWriteString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    const std::wstring& text);
std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& subkey);
std::wstring rootName(HKEY root);
HKEY rootFromName(const std::wstring& name);

std::string exeDir();
std::string dataDir();
bool ensureDir(const std::string& path);
std::string timestamp();
bool runHidden(const std::wstring& commandLine);

// 1.24: preflight diagnostics. Pure formatting helpers so the checks can be
// exercised without touching the registry or disk.
struct DoctorCheck { std::string name; bool ok; std::string detail; };
std::string doctorFormat(const DoctorCheck& c);        // "[OK]/[FAIL] name - detail"
std::string doctorVerdict(int passed, int total);       // "ready N/N" or "issues N/M"

// 1.24: spoof/restore/clean history log. One line per run, appended to
// %ProgramData%\Spectre\history.log. Pure helpers for formatting/parsing.
struct SpoofHistoryEntry { std::string timestamp; std::string action; std::string profile; std::string seed; };
std::string spoofHistoryLine(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed);
std::vector<SpoofHistoryEntry> parseSpoofHistory(const std::string& text);
// Appends one capped line to %ProgramData%\Spectre\history.log (real I/O).
void appendSpoofHistory(const std::string& timestamp, const std::string& action,
    const std::string& profile, const std::string& seed);

} // namespace spectre

