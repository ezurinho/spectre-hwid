#include "spoofer.hpp"

#include <fstream>

#include "smbios.hpp"
#include "edid.hpp"
#include "volume.hpp"
#include "quarantine.hpp"

#include <winioctl.h>
#include <shellapi.h>
#include <cfgmgr32.h>
#include <winevt.h>

#include <algorithm>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <filesystem>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace spectre {

namespace {

const wchar_t* kCryptography = L"SOFTWARE\\Microsoft\\Cryptography";
const wchar_t* kHwProfiles = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
const wchar_t* kCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
const wchar_t* kSqmClient = L"SOFTWARE\\Microsoft\\SQMClient";
const wchar_t* kWindowsUpdate = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
const wchar_t* kMssmbios = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
const wchar_t* kNetClass = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
const wchar_t* kNvidiaGlobal = L"SOFTWARE\\NVIDIA Corporation\\Global"; // 1.77
const wchar_t* kNvidiaCoProc = L"SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager"; // 1.78
const wchar_t* kDisplayClass = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}"; // 1.78
const wchar_t* kTpmWmi = L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI"; // 1.78
const wchar_t* kTpmOduid = L"SYSTEM\\CurrentControlSet\\Services\\TPM\\ODUID"; // 1.78
const wchar_t* kDisplayEnum = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY"; // 1.77
const wchar_t* kSystemInformation = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
const wchar_t* kTcpip6 = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
const wchar_t* kIdentityExtended = L"SOFTWARE\\Microsoft\\IdentityCRL\\ExtendedProperties"; // 1.91
const wchar_t* kIdentityToken = L"SOFTWARE\\Microsoft\\IdentityCRL\\Immersive\\production\\Token"; // 1.91
const wchar_t* kIdentityProperty = L"SOFTWARE\\Microsoft\\IdentityCRL\\Immersive\\production\\Property"; // 1.92
const wchar_t* kTcpip = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
const wchar_t* kDeveloperTools = L"SOFTWARE\\Microsoft\\DeveloperTools"; // 1.94
const wchar_t* kXboxLive = L"SOFTWARE\\Microsoft\\XboxLive"; // 1.95
// 1.96: WPP recorder trace GUIDs (keyboard and mouse drivers plus the
// Win32k WPP parameters) and the MSI installer cache value.
struct WppTraceTarget { const wchar_t* path; const wchar_t* label; };
const WppTraceTarget kWppTraceTargets[] = {
    { L"SYSTEM\\CurrentControlSet\\Services\\kbdhid\\Parameters", L"kbdhid" },
    { L"SYSTEM\\CurrentControlSet\\Services\\kbdclass\\Parameters", L"kbdclass" },
    { L"SYSTEM\\CurrentControlSet\\Services\\mouhid\\Parameters", L"mouhid" },
    { L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\Win32kWPP\\Parameters", L"Win32kWPP" },
};
const wchar_t* kMsiDependencies = L"Software\\Classes\\Installer\\Dependencies"; // 1.96
// 1.97: tracing control GUIDs, GDID ValidDeviceId, NVIDIA installer id,
// boot performance GUID, IE / DefaultProductKey ids, WMSDK ids, OneSettings id
// and the EventLog hostname mirror.
// 1.98: OneSettings keeps the device id under every QueryParameters subkey
// (appcompat, WSD PushButtonReset, UpdateAgent, ...), not only one path.
const wchar_t* const kOneSettingsRoots[] = {
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings",
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\OneSettings",
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\OneSettings",
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\OneSettings",
};
// 1.98: 32-bit registry view copies, DevDiv / Office / Blizzard / WMP caches.
const wchar_t* kSqmClientWow = L"SOFTWARE\\WOW6432Node\\Microsoft\\SQMClient";
const wchar_t* kCurrentVersionWow = L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion";
const wchar_t* kDevDiv = L"Software\\Microsoft\\DevDiv";
const wchar_t* kDevDivInstall = L"Software\\Microsoft\\DevDiv\\Installation";
const wchar_t* kOfficeTelemetry = L"Software\\Microsoft\\Office\\Common\\ClientTelemetry";
const wchar_t* kBlizzardError = L"Software\\Blizzard Entertainment\\Blizzard Error";
const wchar_t* kMediaPlayerDmr = L"Software\\Microsoft\\MediaPlayer\\Preferences\\DMR";
const wchar_t* kDefaultProductKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey";
const wchar_t* kIeRegistration = L"SOFTWARE\\Microsoft\\Internet Explorer\\Registration";
const wchar_t* kBootCkcl = L"SYSTEM\\CurrentControlSet\\Control\\Diagnostics\\Performance\\BootCKCLSettings";
const wchar_t* kNvidiaInstaller = L"SOFTWARE\\NVIDIA Corporation\\Installer2";
const wchar_t* kWmsdkGeneral = L"SOFTWARE\\Microsoft\\Windows Media\\WMSDK\\General";
const wchar_t* kEventLogState = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\State";
const wchar_t* kOneDrive = L"SOFTWARE\\Microsoft\\OneDrive"; // 1.94
const wchar_t* kOneDriveQos = L"SOFTWARE\\Microsoft\\OneDrive\\QoS"; // 1.94
struct OneDriveIdTarget { const wchar_t* path; const wchar_t* name; };
const OneDriveIdTarget kOneDriveIds[] = { // 1.94
    { kOneDrive, L"DeviceIdForODC" },
    { kOneDrive, L"OriginatorIdForODC" },
    { kOneDrive, L"BoxIdForOffice" },
    { kOneDrive, L"OfficeOriginatorID" },
    { kOneDrive, L"SCOOBECorrelationId" },
    { kOneDriveQos, L"UUID" },
    { kOneDriveQos, L"UMID" },
};

} // namespace

std::vector<uint8_t> stringBytes(const std::wstring& text)
{
    std::vector<uint8_t> bytes((text.size() + 1) * sizeof(wchar_t), 0);
    std::memcpy(bytes.data(), text.c_str(), text.size() * sizeof(wchar_t));
    return bytes;
}

// Records the original value, then writes the new one.
bool writeRegValue(Backup& backup, HKEY root, const std::wstring& path, const std::wstring& name,
    DWORD type, const std::vector<uint8_t>& data, bool dryRun)
{
    backup.recordRegistry(root, path, name);
    if (dryRun) return true;
    return regWrite(root, path, name, type, data);
}

// 1.92: renames a registry value (same type and data). Records the old value
// and the new name so --restore puts both back. Writes the new value first,
// then deletes the old one; if the delete fails the new value is removed.
bool renameRegValue(Backup& backup, HKEY root, const std::wstring& path, const std::wstring& oldName,
    const std::wstring& newName, DWORD type, const std::vector<uint8_t>& data, bool dryRun)
{
    if (oldName == newName) return true;
    backup.recordRegistry(root, path, oldName);
    backup.recordRegistry(root, path, newName);
    if (dryRun) return true;
    if (!regWrite(root, path, newName, type, data)) return false;
    if (!regDelete(root, path, oldName)) {
        regDelete(root, path, newName);
        return false;
    }
    return true;
}

namespace {

int deleteKeyTree(HKEY parent, const std::wstring& path, bool dryRun);

bool keyExists(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

// 1.80: copies every value and child key of src into dst.
bool copyKeyTree(HKEY src, HKEY dst)
{
    bool ok = true;
    for (DWORD index = 0; ok; ++index) {
        wchar_t name[512]{};
        DWORD nameLen = 512;
        DWORD type = 0;
        DWORD size = 0;
        const LONG rc = RegEnumValueW(src, index, name, &nameLen, nullptr, &type, nullptr, &size);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) { ok = false; break; }
        std::vector<uint8_t> data(size);
        if (size > 0 && RegQueryValueExW(src, name, nullptr, &type, data.data(), &size) != ERROR_SUCCESS) {
            ok = false;
            break;
        }
        if (RegSetValueExW(dst, name, 0, type, data.empty() ? nullptr : data.data(), size) != ERROR_SUCCESS) {
            ok = false;
            break;
        }
    }
    for (DWORD index = 0; ok; ++index) {
        wchar_t name[512]{};
        DWORD nameLen = 512;
        const LONG rc = RegEnumKeyExW(src, index, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) { ok = false; break; }
        HKEY srcChild = nullptr;
        HKEY dstChild = nullptr;
        if (RegOpenKeyExW(src, name, 0, KEY_READ, &srcChild) != ERROR_SUCCESS) { ok = false; break; }
        if (RegCreateKeyExW(dst, name, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &dstChild, nullptr) != ERROR_SUCCESS) {
            RegCloseKey(srcChild);
            ok = false;
            break;
        }
        ok = copyKeyTree(srcChild, dstChild);
        RegCloseKey(srcChild);
        RegCloseKey(dstChild);
    }
    return ok;
}

bool copyKeyTreePath(HKEY root, const std::wstring& fromPath, const std::wstring& toPath)
{
    HKEY src = nullptr;
    if (RegOpenKeyExW(root, fromPath.c_str(), 0, KEY_READ, &src) != ERROR_SUCCESS) return false;
    HKEY dst = nullptr;
    if (RegCreateKeyExW(root, toPath.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &dst, nullptr) != ERROR_SUCCESS) {
        RegCloseKey(src);
        return false;
    }
    const bool ok = copyKeyTree(src, dst);
    RegCloseKey(dst);
    RegCloseKey(src);
    return ok;
}

std::string macWithColons(const std::string& hex)
{
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        if (!out.empty()) out.push_back(':');
        out.append(hex, i, 2);
    }
    return out;
}

// 1.81: C:\Windows\System32\restore\MachineGuid.txt keeps a copy of the
// MachineGuid from setup.
std::wstring machineGuidFilePath()
{
    wchar_t dir[MAX_PATH]{};
    const UINT n = GetWindowsDirectoryW(dir, MAX_PATH);
    std::wstring path = n ? std::wstring(dir, n) : std::wstring(L"C:\\Windows");
    path += L"\\System32\\restore\\MachineGuid.txt";
    return path;
}

bool readFileBytes(const std::wstring& path, std::vector<uint8_t>& bytes)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

bool writeFileBytes(const std::wstring& path, const std::vector<uint8_t>& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    return out.good();
}

// 1.81: deletes the NTFS USN change journal on one volume (file activity
// history that anti-cheat scanners read). Windows recreates it. dryRun only
// checks that a journal exists. Returns false with error "no journal" when
// the volume has no active journal.
bool deleteUsnJournal(wchar_t letter, bool dryRun, std::string& error)
{
    const std::wstring volume = std::wstring(L"\\\\.\\") + letter + L":";
    HANDLE handle = CreateFileW(volume.c_str(), dryRun ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE),
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = winError();
        return false;
    }
    USN_JOURNAL_DATA_V0 journal{};
    DWORD bytes = 0;
    const bool active = DeviceIoControl(handle, FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
        &journal, sizeof(journal), &bytes, nullptr) != FALSE;
    if (dryRun || !active) {
        CloseHandle(handle);
        if (!active) { error = "no journal"; return false; }
        return true;
    }
    DELETE_USN_JOURNAL_DATA del{};
    del.UsnJournalID = journal.UsnJournalID;
    del.DeleteFlags = USN_DELETE_FLAG_DELETE;
    const bool ok = DeviceIoControl(handle, FSCTL_DELETE_USN_JOURNAL, &del, sizeof(del), nullptr, 0, &bytes, nullptr) != FALSE;
    if (!ok) error = winError();
    CloseHandle(handle);
    return ok;
}

// 1.98: true when the text is a GUID in any shape (braced or plain, any case).
bool isGuidAny(const std::string& text)
{
    return isGuidText(text, true, false, 0) || isGuidText(text, true, true, 0)
        || isGuidText(text, false, false, 0) || isGuidText(text, false, true, 0);
}

bool pathEndsWithNoCase(const std::wstring& path, const wchar_t* suffix)
{
    const size_t n = std::wcslen(suffix);
    if (path.size() < n) return false;
    return _wcsicmp(path.c_str() + path.size() - n, suffix) == 0;
}

// 1.98: walk one OneSettings tree and collect every QueryParameters deviceid
// (deviceid or deviceId) value.
void scanOneSettingsTree(HKEY root, const std::wstring& path, int depth,
    std::vector<OneSettingsDeviceIdCopy>& out)
{
    if (depth > 6) return;
    if (pathEndsWithNoCase(path, L"\\QueryParameters")) {
        for (const std::wstring& name : regValueNames(root, path)) {
            std::wstring lower = name;
            for (wchar_t& c : lower) {
                if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
            }
            if (lower != L"deviceid") continue;
            std::wstring value;
            if (!regReadString(root, path, name.c_str(), value)) continue;
            const std::string text = utf8(value);
            if (text.empty()) continue;
            out.push_back(OneSettingsDeviceIdCopy{ path, name, text });
        }
    }
    if (depth == 6) return;
    for (const std::wstring& sub : regSubkeys(root, path))
        scanOneSettingsTree(root, path + L"\\" + sub, depth + 1, out);
}

void spoofRegistryIds(Backup& backup, const SpoofOptions& opt, SpoofReport& report,
    const std::string& biosDate, const std::string& smbiosUuid)
{
    struct Entry {
        const wchar_t* path;
        const wchar_t* name;
        DWORD type;
        std::vector<uint8_t> data;
        std::string display;
        bool onlyIfExists;
    };

    auto textEntry = [](const wchar_t* path, const wchar_t* name, const std::string& value, bool onlyIfExists) {
        return Entry{ path, name, REG_SZ, stringBytes(widen(value)), value, onlyIfExists };
    };

    // 1.3: value contracts match what Windows actually writes on a healthy
    // install. MachineGuid and SusClientId are plain (unbraced) GUIDs;
    // HwProfileGuid and SQM MachineId keep braces. DigitalProductId is left
    // alone by default because rewriting it can break activation; it is only
    // (still) backed up when present.
    // 1.81: the new MachineGuid is also written to MachineGuid.txt below.
    const std::string newMachineGuid = randomGuidPlain();
    const std::string newSqmMachineId = randomGuid(); // 1.98: reused by WOW64 and OneSettings copies
    const std::vector<Entry> entries = {
        textEntry(kCryptography, L"MachineGuid", newMachineGuid, false),
        textEntry(kHwProfiles, L"HwProfileGuid", randomGuid(), false),
        textEntry(kCurrentVersion, L"ProductId", randomProductId(), false),
        textEntry(kSqmClient, L"MachineId", newSqmMachineId, false),
        textEntry(kWindowsUpdate, L"SusClientId", randomGuidPlain(), true),
        textEntry(kWindowsUpdate, L"SusClientIdValidation", randomGuidPlain(), true),
        // 1.89: Windows Update trace id (plain GUID, only when present).
        textEntry(kWindowsUpdate, L"TraceId", randomGuidPlain(), true),
        textEntry(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup", L"Pid", randomProductId(), true),
        textEntry(L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", randomProductId(), true),
        // 1.77: NVIDIA telemetry ids (btbd/hwid and other spoofers change them).
        textEntry(kNvidiaGlobal, L"ClientUUID", randomNvidiaId(), true),
        textEntry(kNvidiaGlobal, L"PersistenceIdentifier", randomNvidiaId(), true),
    };

    for (const Entry& e : entries) {
        DWORD existingType = 0;
        std::vector<uint8_t> probe;
        const bool exists = regRead(HKEY_LOCAL_MACHINE, e.path, e.name, existingType, probe);
        if (e.onlyIfExists && !exists) {
            report.skipped.push_back(utf8(e.name) + ": not present");
            continue;
        }
        // SusClientIdValidation is binary on real installs; leave its bytes
        // alone rather than typing a GUID over activation material.
        if (std::wstring(e.name) == L"SusClientIdValidation" && exists && existingType == REG_BINARY) {
            report.skipped.push_back("SusClientIdValidation: binary value kept");
            continue;
        }
        // 1.89: TraceId is a plain string GUID on real installs; keep other shapes.
        if (std::wstring(e.name) == L"TraceId" && exists && existingType != REG_SZ && existingType != REG_EXPAND_SZ) {
            report.skipped.push_back("TraceId: non-string value kept");
            continue;
        }
        if (writeRegValue(backup, HKEY_LOCAL_MACHINE, e.path, e.name, e.type, e.data, opt.dryRun))
            report.applied.push_back(std::string("registry ") + utf8(e.name) + " -> " + e.display);
        else
            report.failed.push_back(std::string("registry ") + utf8(e.name) + ": " + winError());
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> key;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DigitalProductId", type, key))
            report.skipped.push_back("DigitalProductId: left untouched (activation)");
    }
    // 1.91: Windows Global Device Identifier (GDID). LID is a 16 hex device
    // PUID (0018 prefix); the Token subkeys keep a DeviceId copy.
    {
        std::wstring lid;
        if (regReadString(HKEY_CURRENT_USER, kIdentityExtended, L"LID", lid)) {
            const std::string oldLid = utf8(lid);
            if (!isGdidHex(oldLid)) {
                report.skipped.push_back("GDID LID: shape kept");
            } else {
                const std::string newLid = randomGdidLike(oldLid);
                if (writeRegValue(backup, HKEY_CURRENT_USER, kIdentityExtended, L"LID", REG_SZ,
                        stringBytes(widen(newLid)), opt.dryRun))
                    report.applied.push_back("registry GDID LID -> " + newLid);
                else
                    report.failed.push_back("registry GDID LID: " + winError());
                int tokens = 0;
                for (const std::wstring& sub : regSubkeys(HKEY_CURRENT_USER, kIdentityToken)) {
                    const std::wstring path = std::wstring(kIdentityToken) + L"\\" + sub;
                    std::wstring deviceId;
                    if (!regReadString(HKEY_CURRENT_USER, path, L"DeviceId", deviceId)) continue;
                    if (!isGdidHex(utf8(deviceId))) continue;
                    if (writeRegValue(backup, HKEY_CURRENT_USER, path, L"DeviceId", REG_SZ,
                            stringBytes(widen(newLid)), opt.dryRun))
                        ++tokens;
                    else
                        report.failed.push_back("registry GDID DeviceId: " + winError());
                }
                if (tokens > 0)
                    report.applied.push_back("registry GDID DeviceId -> " + std::to_string(tokens) + " token(s)");
            }
        } else {
            report.skipped.push_back("GDID LID: not present");
        }
    }
    // 1.92: GDID Property values. Each value name is a GDID; the data stays.
    {
        int renamed = 0;
        for (const std::wstring& name : regValueNames(HKEY_CURRENT_USER, kIdentityProperty)) {
            const std::string oldName = utf8(name);
            if (!isGdidHex(oldName)) continue;
            DWORD type = 0;
            std::vector<uint8_t> data;
            if (!regRead(HKEY_CURRENT_USER, kIdentityProperty, name.c_str(), type, data)) continue;
            const std::string newName = randomGdidLike(oldName);
            if (renameRegValue(backup, HKEY_CURRENT_USER, kIdentityProperty, name, widen(newName), type, data, opt.dryRun))
                ++renamed;
            else
                report.failed.push_back("registry GDID Property: " + winError());
        }
        if (renamed > 0)
            report.applied.push_back("registry GDID Property -> " + std::to_string(renamed) + " value(s)");
    }
    // 1.92: machine GDID LID copies under HKEY_USERS (.DEFAULT and S-1-5-18).
    {
        const wchar_t* kMachineSids[] = { L".DEFAULT", L"S-1-5-18" };
        const std::string oldMachineLid = readGdidMachineLid();
        if (oldMachineLid.empty()) {
            report.skipped.push_back("GDID machine LID: not present");
        } else if (!isGdidHex(oldMachineLid)) {
            report.skipped.push_back("GDID machine LID: shape kept");
        } else {
            const std::string newMachineLid = randomGdidLike(oldMachineLid);
            int written = 0;
            for (const wchar_t* sid : kMachineSids) {
                const std::wstring path = std::wstring(sid) + L"\\" + kIdentityExtended;
                std::wstring lid;
                if (!regReadString(HKEY_USERS, path, L"LID", lid)) continue;
                if (!isGdidHex(utf8(lid))) continue;
                if (writeRegValue(backup, HKEY_USERS, path, L"LID", REG_SZ,
                        stringBytes(widen(newMachineLid)), opt.dryRun))
                    ++written;
                else
                    report.skipped.push_back("GDID machine LID: access denied on " + utf8(sid));
            }
            if (written > 0)
                report.applied.push_back("registry GDID machine LID -> " + newMachineLid);
        }
    }

    // 1.97: GDID ValidDeviceId copies under DeviceIdentities. Each SID keeps
    // one 16-char id (02 + lowercase letters and digits) in .DEFAULT and
    // S-1-5-18. Every copy of one SID gets the same new value.
    {
        const std::vector<GdidValidDeviceIdCopy> copies = gdidValidDeviceIdCopies();
        if (copies.empty()) {
            report.skipped.push_back("GDID ValidDeviceId: not present");
        } else {
            std::vector<std::string> sids;
            for (const GdidValidDeviceIdCopy& copy : copies) {
                if (std::find(sids.begin(), sids.end(), copy.sid) == sids.end()) sids.push_back(copy.sid);
            }
            int changed = 0;
            int skippedShape = 0;
            for (const std::string& sid : sids) {
                std::string oldValue;
                for (const GdidValidDeviceIdCopy& copy : copies) {
                    if (copy.sid != sid) continue;
                    if (isValidDeviceIdShape(copy.value)) { oldValue = copy.value; break; }
                }
                if (oldValue.empty()) {
                    ++skippedShape;
                    continue;
                }
                const std::string next = randomValidDeviceIdLike(oldValue);
                for (const GdidValidDeviceIdCopy& copy : copies) {
                    if (copy.sid != sid || !isValidDeviceIdShape(copy.value)) continue;
                    const std::wstring path = widen(copy.hive)
                        + L"\\Software\\Microsoft\\IdentityCRL\\DeviceIdentities\\production\\" + widen(copy.sid);
                    if (writeRegValue(backup, HKEY_USERS, path, L"ValidDeviceId", REG_SZ,
                            stringBytes(widen(next)), opt.dryRun))
                        ++changed;
                    else
                        report.failed.push_back("registry GDID ValidDeviceId: " + winError());
                }
            }
            if (changed > 0)
                report.applied.push_back("registry GDID ValidDeviceId -> " + std::to_string(changed) + " value(s)");
            if (skippedShape > 0)
                report.skipped.push_back("GDID ValidDeviceId: shape kept");
        }
    }

    // 1.78: BuildGUID. Windows writes a GUID here (all f's on many retail
    // installs, a real GUID on some builds). Keep the same shape.
    // 1.98: the 32-bit view (WOW6432Node) keeps its own copy; write the same
    // new GUID there when it exists.
    {
        std::wstring buildGuid;
        std::string newBuildGuid;
        if (regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"BuildGUID", buildGuid)) {
            newBuildGuid = randomGuidLike(utf8(buildGuid));
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kCurrentVersion, L"BuildGUID", REG_SZ,
                    stringBytes(widen(newBuildGuid)), opt.dryRun))
                report.applied.push_back("registry BuildGUID -> " + newBuildGuid);
            else
                report.failed.push_back("registry BuildGUID: " + winError());
        } else {
            report.skipped.push_back("BuildGUID: not present");
        }
        std::wstring buildGuidWow;
        if (regReadString(HKEY_LOCAL_MACHINE, kCurrentVersionWow, L"BuildGUID", buildGuidWow)) {
            const std::string oldWow = utf8(buildGuidWow);
            const std::string next = !newBuildGuid.empty() ? restyleGuid(newBuildGuid, oldWow)
                : randomGuidLike(oldWow);
            if (next.empty()) {
                report.skipped.push_back("BuildGUID (WOW64): shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kCurrentVersionWow, L"BuildGUID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry BuildGUID (WOW64) -> " + next);
            } else {
                report.failed.push_back("registry BuildGUID (WOW64): " + winError());
            }
        } else {
            report.skipped.push_back("BuildGUID (WOW64): not present");
        }
    }
    // 1.98: SQM MachineId 32-bit view copy (WOW6432Node). Follows the new
    // 64-bit value so the old machine id does not stay in the 32-bit view.
    {
        std::wstring sqmWow;
        if (regReadString(HKEY_LOCAL_MACHINE, kSqmClientWow, L"MachineId", sqmWow)) {
            const std::string next = restyleGuid(newSqmMachineId, utf8(sqmWow));
            if (next.empty()) {
                report.skipped.push_back("SQM MachineId (WOW64): shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSqmClientWow, L"MachineId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry SQM MachineId (WOW64) -> " + next);
            } else {
                report.failed.push_back("registry SQM MachineId (WOW64): " + winError());
            }
        } else {
            report.skipped.push_back("SQM MachineId (WOW64): not present");
        }
    }

    // 1.92: Windows InstallationID (plain GUID on installs that have one).
    {
        std::wstring installId;
        if (!regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallationID", installId)) {
            report.skipped.push_back("InstallationID: not present");
        } else if (installId.empty()) {
            report.skipped.push_back("InstallationID: not set");
        } else {
            const std::string oldId = utf8(installId);
            const bool shapeOk = isGuidText(oldId, false, false, 0) || isGuidText(oldId, false, true, 0);
            if (!shapeOk) {
                report.skipped.push_back("InstallationID: shape kept");
            } else {
                const std::string next = randomGuidPlain();
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallationID", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    report.applied.push_back("registry InstallationID -> " + next);
                else
                    report.failed.push_back("registry InstallationID: " + winError());
            }
        }
    }
    // 1.78: NVIDIA ChipsetMatchID (CoProcManager). Decimal id, same length.
    {
        std::wstring chipset;
        if (regReadString(HKEY_LOCAL_MACHINE, kNvidiaCoProc, L"ChipsetMatchID", chipset)) {
            const std::string old = utf8(chipset);
            const std::string next = randomDigits(old.size() >= 4 ? old.size() : 16);
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kNvidiaCoProc, L"ChipsetMatchID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                report.applied.push_back("registry NVIDIA ChipsetMatchID -> " + next);
            else
                report.failed.push_back("registry NVIDIA ChipsetMatchID: " + winError());
        } else {
            report.skipped.push_back("NVIDIA ChipsetMatchID: not present");
        }
    }
    // 1.78: GPU driver GUID (UserModeDriverGUID) in each display class key.
    {
        int changed = 0;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayClass)) {
            if (sub.size() != 4) continue;
            bool digits = true;
            for (wchar_t c : sub) if (c < L'0' || c > L'9') digits = false;
            if (!digits) continue;
            const std::wstring path = std::wstring(kDisplayClass) + L"\\" + sub;
            std::wstring guid;
            if (!regReadString(HKEY_LOCAL_MACHINE, path, L"UserModeDriverGUID", guid)) continue;
            const std::string next = randomGuidLike(utf8(guid));
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, path, L"UserModeDriverGUID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                ++changed;
            else
                report.failed.push_back("registry UserModeDriverGUID: " + winError());
        }
        if (changed > 0)
            report.applied.push_back("registry UserModeDriverGUID -> " + std::to_string(changed) + " adapter(s)");
        else
            report.skipped.push_back("UserModeDriverGUID: not present");
    }
    // 1.78: ComputerHardwareProductId (newer Windows builds). CHID shape.
    {
        std::wstring productId;
        if (regReadString(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareProductId", productId)) {
            const std::string next = randomChid();
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareProductId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                report.applied.push_back("registry ComputerHardwareProductId -> " + next);
            else
                report.failed.push_back("registry ComputerHardwareProductId: " + winError());
        } else {
            report.skipped.push_back("ComputerHardwareProductId: not present");
        }
    }
    // 1.78: Windows Update client ids (AccountDomainSid, PingID). Only on
    // domain / WSUS machines. Keep the type and length; a binary SID keeps its
    // header, a SID string keeps its prefix and part count.
    {
        struct WuId { const wchar_t* name; bool sid; };
        const WuId wuIds[] = { { L"AccountDomainSid", true }, { L"PingID", false } };
        for (const WuId& id : wuIds) {
            DWORD type = 0;
            std::vector<uint8_t> raw;
            const std::string label = std::string("registry WU ") + utf8(id.name);
            if (!regRead(HKEY_LOCAL_MACHINE, kWindowsUpdate, id.name, type, raw)) {
                report.skipped.push_back(std::string(utf8(id.name)) + ": not present");
                continue;
            }
            if (type == REG_BINARY && raw.size() >= 4) {
                const std::vector<uint8_t> next = randomBinaryId(raw);
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kWindowsUpdate, id.name, REG_BINARY, next, opt.dryRun))
                    report.applied.push_back(label + " -> " + std::to_string(next.size()) + " random bytes");
                else
                    report.failed.push_back(label + ": " + winError());
            } else if (type == REG_SZ) {
                std::wstring text;
                if (regReadString(HKEY_LOCAL_MACHINE, kWindowsUpdate, id.name, text)) {
                    const std::string old = utf8(text);
                    std::string next;
                    if (id.sid) {
                        next = randomSidText(old);
                    } else if (isGuidText(old, true, false, 0) || isGuidText(old, false, false, 0)
                        || isGuidText(old, true, true, 0) || isGuidText(old, false, true, 0)) {
                        next = randomGuidLike(old);
                    }
                    if (next.empty()) {
                        report.skipped.push_back(label + ": shape not known, left alone");
                    } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kWindowsUpdate, id.name, REG_SZ,
                            stringBytes(widen(next)), opt.dryRun)) {
                        report.applied.push_back(label + " -> " + next);
                    } else {
                        report.failed.push_back(label + ": " + winError());
                    }
                }
            } else {
                report.skipped.push_back(label + ": type not handled, left alone");
            }
        }
    }
    // 1.78: TPM cached ids. WindowsAIKHash (SHA-1 or SHA-256 of the AIK) and
    // ODUID RandomSeed. Same length random bytes, only when present.
    {
        struct TpmValue { const wchar_t* path; const wchar_t* name; const char* label; };
        const TpmValue tpmValues[] = {
            { kTpmWmi, L"WindowsAIKHash", "registry TPM AIK hash" },
            { kTpmOduid, L"RandomSeed", "registry TPM ODUID seed" },
        };
        for (const TpmValue& tv : tpmValues) {
            DWORD type = 0;
            std::vector<uint8_t> raw;
            if (!regRead(HKEY_LOCAL_MACHINE, tv.path, tv.name, type, raw) || type != REG_BINARY || raw.empty()) {
                report.skipped.push_back(std::string(utf8(tv.name)) + ": not present");
                continue;
            }
            std::vector<uint8_t> next(raw.size(), 0);
            if (!randomBytes(next.data(), next.size())) {
                report.failed.push_back(std::string(tv.label) + ": random failed");
                continue;
            }
            if (next == raw) next[0] ^= 0x5A;
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, tv.path, tv.name, REG_BINARY, next, opt.dryRun))
                report.applied.push_back(std::string(tv.label) + " -> " + std::to_string(next.size()) + " random bytes");
            else
                report.failed.push_back(std::string(tv.label) + ": " + winError());
        }
    }
    // 1.79: disk peripheral id cache (HARDWARE\DESCRIPTION). Shape
    // "<8 hex>-00000000-A"; the hex part is the disk signature. Volatile
    // cache: Windows rebuilds it at boot, so this is best effort.
    {
        const wchar_t* kDiskPeripheral = L"HARDWARE\\DESCRIPTION\\System\\MultifunctionAdapter\\0\\DiskController\\0\\DiskPeripheral";
        int changed = 0;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDiskPeripheral)) {
            const std::wstring path = std::wstring(kDiskPeripheral) + L"\\" + sub;
            std::wstring id;
            if (!regReadString(HKEY_LOCAL_MACHINE, path, L"Identifier", id)) continue;
            const std::string next = randomDiskIdLike(utf8(id));
            if (next.empty()) continue;
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, path, L"Identifier", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                ++changed;
            else
                report.failed.push_back("registry DiskPeripheral Identifier: " + winError());
        }
        if (changed > 0)
            report.applied.push_back("registry DiskPeripheral id -> " + std::to_string(changed) + " disk(s)");
        else
            report.skipped.push_back("DiskPeripheral id: not present");
    }
    // 1.80: disk serial cache under HARDWARE\DEVICEMAP\Scsi (EAC reads it).
    // SerialNumber is "XXXX_XXXX_...." and DeviceIdentifierPage is the VPD
    // page 0x80 ("eui." + the same hex digits). Volatile cache, best effort.
    // 1.98: keep old -> new pairs so HardwareCache and DevDiv mirrors get the
    // same new serial as the disk they copy.
    std::vector<std::pair<std::string, std::string>> diskSerialPairs;
    {
        const wchar_t* kScsi = L"HARDWARE\\DEVICEMAP\\Scsi";
        int disks = 0;
        int pages = 0;
        for (const std::wstring& port : regSubkeys(HKEY_LOCAL_MACHINE, kScsi)) {
            const std::wstring portPath = std::wstring(kScsi) + L"\\" + port;
            for (const std::wstring& bus : regSubkeys(HKEY_LOCAL_MACHINE, portPath)) {
                const std::wstring busPath = portPath + L"\\" + bus;
                for (const std::wstring& target : regSubkeys(HKEY_LOCAL_MACHINE, busPath)) {
                    const std::wstring targetPath = busPath + L"\\" + target;
                    for (const std::wstring& lun : regSubkeys(HKEY_LOCAL_MACHINE, targetPath)) {
                        const std::wstring lunPath = targetPath + L"\\" + lun;
                        std::wstring serial;
                        if (!regReadString(HKEY_LOCAL_MACHINE, lunPath, L"SerialNumber", serial)) continue;
                        const std::string nextSerial = randomDiskSerialLike(utf8(serial));
                        if (nextSerial.empty()) continue;
                        diskSerialPairs.push_back({ utf8(serial), nextSerial });
                        if (writeRegValue(backup, HKEY_LOCAL_MACHINE, lunPath, L"SerialNumber", REG_SZ,
                                stringBytes(widen(nextSerial)), opt.dryRun))
                            ++disks;
                        else
                            report.failed.push_back("registry disk SerialNumber: " + winError());
                        DWORD type = 0;
                        std::vector<uint8_t> page;
                        if (regRead(HKEY_LOCAL_MACHINE, lunPath, L"DeviceIdentifierPage", type, page)
                            && type == REG_BINARY && patchDeviceIdentifierPage(page, nextSerial)) {
                            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, lunPath, L"DeviceIdentifierPage", REG_BINARY, page, opt.dryRun))
                                ++pages;
                            else
                                report.failed.push_back("registry disk DeviceIdentifierPage: " + winError());
                        }
                    }
                }
            }
        }
        if (disks > 0)
            report.applied.push_back("registry disk serial cache -> " + std::to_string(disks) + " disk(s)"
                + (pages > 0 ? ", " + std::to_string(pages) + " id page(s)" : ""));
        else
            report.skipped.push_back("disk serial cache: not present");
    }
    // 1.80: HardwareConfig GUID (btbd/hwid). Windows keeps the hardware
    // profile under SYSTEM\HardwareConfig\{GUID} and points LastConfig at it.
    // Copy the profile to a new GUID, remove the old key, then move LastConfig.
    {
        std::wstring lastConfig;
        if (regReadString(HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig", L"LastConfig", lastConfig)) {
            const std::string oldGuid = utf8(lastConfig);
            // 1.98: Windows names this key after the SMBIOS system UUID. When
            // the SMBIOS spoof runs, follow the new UUID instead of a random one.
            const std::string newGuid = smbiosUuid.empty() ? randomGuid() : ("{" + smbiosUuid + "}");
            const std::wstring oldPath = L"SYSTEM\\HardwareConfig\\" + lastConfig;
            const std::wstring newPath = L"SYSTEM\\HardwareConfig\\" + widen(newGuid);
            if (isGuidText(oldGuid, true, false, 0) && oldGuid != newGuid
                && keyExists(HKEY_LOCAL_MACHINE, oldPath)) {
                backup.recordRenamedKey(HKEY_LOCAL_MACHINE, oldPath, newPath);
                bool ok = true;
                if (!opt.dryRun) {
                    ok = copyKeyTreePath(HKEY_LOCAL_MACHINE, oldPath, newPath);
                    if (ok) ok = deleteKeyTree(HKEY_LOCAL_MACHINE, oldPath, false) > 0;
                }
                if (ok && writeRegValue(backup, HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig", L"LastConfig",
                        REG_SZ, stringBytes(widen(newGuid)), opt.dryRun))
                    report.applied.push_back("registry HardwareConfig GUID -> " + newGuid);
                else
                    report.failed.push_back("registry HardwareConfig GUID: " + winError());
            } else {
                report.skipped.push_back("HardwareConfig GUID: not a GUID key");
            }
        } else {
            report.skipped.push_back("HardwareConfig GUID: not present");
        }
    }
    // 1.81: DeveloperTools\HardwareCache (HKCU). Windows Developer Tools
    // caches the disk serial, the MachineGuid and a UUID here. Anti-cheat
    // scanners read it, so it must follow the new values.
    // 1.98: the disk serial follows the SCSI cache of the matching disk and
    // MachineGuid follows the new MachineGuid (before, each was an unrelated
    // random value, so the caches disagreed with the registry).
    std::string newHwCacheUuid;
    {
        const wchar_t* kHardwareCache = L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache";
        int changed = 0;
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kHardwareCache, L"HardDriveSerialNumber", value)) {
            const std::string old = utf8(value);
            std::string next;
            for (const auto& pair : diskSerialPairs) {
                if (!sameDiskSerial(pair.first, old)) continue;
                next = restyleDiskSerial(pair.second, old);
                break;
            }
            if (next.empty()) next = randomDiskSerialLike(old);
            if (!next.empty()) {
                if (writeRegValue(backup, HKEY_CURRENT_USER, kHardwareCache, L"HardDriveSerialNumber", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    ++changed;
                else
                    report.failed.push_back("registry HardwareCache disk serial: " + winError());
            }
        }
        if (regReadString(HKEY_CURRENT_USER, kHardwareCache, L"MachineGuid", value)) {
            const std::string next = guidTextLike(newMachineGuid, utf8(value));
            if (!next.empty()) {
                if (writeRegValue(backup, HKEY_CURRENT_USER, kHardwareCache, L"MachineGuid", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    ++changed;
                else
                    report.failed.push_back("registry HardwareCache MachineGuid: " + winError());
            }
        }
        if (regReadString(HKEY_CURRENT_USER, kHardwareCache, L"Uuid", value)) {
            const std::string next = randomUuidLike(utf8(value));
            if (!next.empty()) {
                newHwCacheUuid = next;
                if (writeRegValue(backup, HKEY_CURRENT_USER, kHardwareCache, L"Uuid", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    ++changed;
                else
                    report.failed.push_back("registry HardwareCache Uuid: " + winError());
            }
        }
        if (changed > 0)
            report.applied.push_back("registry HardwareCache ids -> " + std::to_string(changed) + " value(s)");
        else
            report.skipped.push_back("HardwareCache ids: not present");
    }
    // 1.94: DeveloperTools\deviceid (HKCU). Microsoft device id used by .NET,
    // vcpkg and other tools; a plain lowercase UUID. Rotate it with the rest.
    std::string newDevToolsId;
    {
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kDeveloperTools, L"deviceid", value)) {
            const std::string next = randomUuidLike(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("DeveloperTools deviceid: shape kept");
            } else {
                newDevToolsId = next;
                if (writeRegValue(backup, HKEY_CURRENT_USER, kDeveloperTools, L"deviceid", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    report.applied.push_back("registry DeveloperTools deviceid -> " + next);
                else
                    report.failed.push_back("registry DeveloperTools deviceid: " + winError());
            }
        } else {
            report.skipped.push_back("DeveloperTools deviceid: not present");
        }
    }
    // 1.98: Visual Studio DevDiv caches. DevMachineId copies DeveloperTools
    // deviceid, Installation\MachineGuid copies MachineGuid, InstallationId is
    // its own UUID and DriveSerialNumber copies the matching disk serial.
    {
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kDevDiv, L"DevMachineId", value)) {
            const std::string next = !newDevToolsId.empty() ? restyleGuid(newDevToolsId, utf8(value))
                : randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("DevDiv DevMachineId: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kDevDiv, L"DevMachineId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry DevDiv DevMachineId -> " + next);
            } else {
                report.failed.push_back("registry DevDiv DevMachineId: " + winError());
            }
        } else {
            report.skipped.push_back("DevDiv DevMachineId: not present");
        }
        if (regReadString(HKEY_CURRENT_USER, kDevDivInstall, L"MachineGuid", value)) {
            const std::string next = restyleGuid(newMachineGuid, utf8(value));
            if (next.empty()) {
                report.skipped.push_back("DevDiv MachineGuid: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kDevDivInstall, L"MachineGuid", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry DevDiv MachineGuid -> " + next);
            } else {
                report.failed.push_back("registry DevDiv MachineGuid: " + winError());
            }
        } else {
            report.skipped.push_back("DevDiv MachineGuid: not present");
        }
        if (regReadString(HKEY_CURRENT_USER, kDevDivInstall, L"InstallationId", value)) {
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("DevDiv InstallationId: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kDevDivInstall, L"InstallationId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry DevDiv InstallationId -> " + next);
            } else {
                report.failed.push_back("registry DevDiv InstallationId: " + winError());
            }
        } else {
            report.skipped.push_back("DevDiv InstallationId: not present");
        }
        if (regReadString(HKEY_CURRENT_USER, kDevDivInstall, L"DriveSerialNumber", value)) {
            const std::string old = utf8(value);
            std::string next;
            for (const auto& pair : diskSerialPairs) {
                if (!sameDiskSerial(pair.first, old)) continue;
                next = restyleDiskSerial(pair.second, old);
                break;
            }
            if (next.empty()) next = randomDiskSerialLike(old);
            if (next.empty()) {
                report.skipped.push_back("DevDiv DriveSerial: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kDevDivInstall, L"DriveSerialNumber", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry DevDiv DriveSerial -> " + next);
            } else {
                report.failed.push_back("registry DevDiv DriveSerial: " + winError());
            }
        } else {
            report.skipped.push_back("DevDiv DriveSerial: not present");
        }
    }
    // 1.98: Office ClientTelemetry MotherboardUUID copies the HardwareCache
    // motherboard UUID. Follow the same new value.
    {
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kOfficeTelemetry, L"MotherboardUUID", value)) {
            const std::string next = !newHwCacheUuid.empty() ? restyleGuid(newHwCacheUuid, utf8(value))
                : randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("Office MotherboardUUID: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kOfficeTelemetry, L"MotherboardUUID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry Office MotherboardUUID -> " + next);
            } else {
                report.failed.push_back("registry Office MotherboardUUID: " + winError());
            }
        } else {
            report.skipped.push_back("Office MotherboardUUID: not present");
        }
    }
    // 1.98: Blizzard Error reporter UserUUID (plain GUID) and the Windows
    // Media Player DMR serial and UDN (braced GUIDs). Crash and device ids,
    // rotated with the rest when present.
    {
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kBlizzardError, L"UserUUID", value)) {
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("Blizzard Error UserUUID: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kBlizzardError, L"UserUUID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry Blizzard Error UserUUID -> " + next);
            } else {
                report.failed.push_back("registry Blizzard Error UserUUID: " + winError());
            }
        } else {
            report.skipped.push_back("Blizzard Error UserUUID: not present");
        }
        struct DmrTarget { const wchar_t* name; const char* label; };
        const DmrTarget dmrTargets[] = {
            { L"SerialNumber", "registry WMP DMR serial" },
            { L"UDN", "registry WMP DMR UDN" },
        };
        for (const DmrTarget& target : dmrTargets) {
            if (!regReadString(HKEY_CURRENT_USER, kMediaPlayerDmr, target.name, value)) {
                report.skipped.push_back(std::string(target.label) + ": not present");
                continue;
            }
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back(std::string(target.label) + ": shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kMediaPlayerDmr, target.name, REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back(std::string(target.label) + " -> " + next);
            } else {
                report.failed.push_back(std::string(target.label) + ": " + winError());
            }
        }
    }
    // 1.94: OneDrive cached device ids (HKCU). MachineGuidCollection keeps an
    // old MachineGuid copy; the ODC / Office / QoS values are per-device ids.
    {
        std::wstring value;
        int present = 0;
        int otherChanged = 0;
        if (regReadString(HKEY_CURRENT_USER, kOneDrive, L"MachineGuidCollection", value)) {
            ++present;
            const std::string next = guidTextLike(newMachineGuid, utf8(value));
            if (next.empty()) {
                report.skipped.push_back("OneDrive MachineGuidCollection: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kOneDrive, L"MachineGuidCollection", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry OneDrive MachineGuid -> " + next);
            } else {
                report.failed.push_back("registry OneDrive MachineGuid: " + winError());
            }
        }
        for (const OneDriveIdTarget& id : kOneDriveIds) {
            if (!regReadString(HKEY_CURRENT_USER, id.path, id.name, value)) continue;
            ++present;
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back(std::string("OneDrive ") + utf8(id.name) + ": shape kept");
                continue;
            }
            if (writeRegValue(backup, HKEY_CURRENT_USER, id.path, id.name, REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                ++otherChanged;
            else
                report.failed.push_back(std::string("registry OneDrive ") + utf8(id.name) + ": " + winError());
        }
        if (otherChanged > 0)
            report.applied.push_back("registry OneDrive ids -> " + std::to_string(otherChanged) + " value(s)");
        else if (present == 0)
            report.skipped.push_back("OneDrive ids: not present");
    }
    // 1.95: Xbox Network Device ID (HKLM). 16 uppercase hex digits that start
    // with F. Missing or different shapes are skipped and reported.
    {
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, kXboxLive, L"DeviceId", value)) {
            const std::string next = randomXboxDeviceId(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("XboxLive DeviceId: shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kXboxLive, L"DeviceId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry XboxLive DeviceId -> " + next);
            } else {
                report.failed.push_back("registry XboxLive DeviceId: " + winError());
            }
        } else {
            report.skipped.push_back("XboxLive DeviceId: not present");
        }
    }
    // 1.96: WPP recorder trace GUIDs (HKLM). The keyboard and mouse drivers
    // and the Win32k WPP parameters keep a per-install trace GUID. Missing
    // values and different shapes are skipped and reported.
    {
        int changed = 0;
        int present = 0;
        for (const WppTraceTarget& target : kWppTraceTargets) {
            std::wstring value;
            if (!regReadString(HKEY_LOCAL_MACHINE, target.path, L"WppRecorder_TraceGuid", value)) continue;
            ++present;
            const std::string old = utf8(value);
            const bool shapeOk = isGuidText(old, true, false, 0) || isGuidText(old, true, true, 0)
                || isGuidText(old, false, false, 0) || isGuidText(old, false, true, 0);
            if (!shapeOk) {
                report.skipped.push_back(std::string("WppRecorder TraceGuid ") + utf8(target.label) + ": shape kept");
                continue;
            }
            const std::string next = randomGuidLike(old);
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, target.path, L"WppRecorder_TraceGuid", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                ++changed;
            } else {
                report.failed.push_back(std::string("registry WppRecorder TraceGuid ") + utf8(target.label) + ": " + winError());
            }
        }
        if (changed > 0) report.applied.push_back("registry WppRecorder TraceGuid -> " + std::to_string(changed) + " value(s)");
        if (present == 0) report.skipped.push_back("WppRecorder TraceGuid: not present");
    }
    // 1.96: MSI installer cache value (HKCU). Same length random bytes, only
    // when present.
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kMsiDependencies, L"MSICache", type, raw) && type == REG_BINARY && !raw.empty()) {
            std::vector<uint8_t> next(raw.size(), 0);
            if (!randomBytes(next.data(), next.size())) {
                report.failed.push_back("registry MSI cache: random failed");
            } else {
                if (next == raw) next[0] ^= 0x5A;
                if (writeRegValue(backup, HKEY_CURRENT_USER, kMsiDependencies, L"MSICache", REG_BINARY, next, opt.dryRun))
                    report.applied.push_back("registry MSI cache -> " + std::to_string(next.size()) + " random bytes");
                else
                    report.failed.push_back("registry MSI cache: " + winError());
            }
        } else {
            report.skipped.push_back("MSI cache: not present");
        }
    }
    // 1.97: Windows Media SDK ids (HKCU). UniqueID is a GUID and
    // VolumeSerialNumber is a DWORD. ComputerName is a hostname mirror and
    // follows the hostname spoof.
    {
        std::wstring value;
        if (regReadString(HKEY_CURRENT_USER, kWmsdkGeneral, L"UniqueID", value)) {
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("WMSDK UniqueID: shape kept");
            } else if (writeRegValue(backup, HKEY_CURRENT_USER, kWmsdkGeneral, L"UniqueID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry WMSDK UniqueID -> " + next);
            } else {
                report.failed.push_back("registry WMSDK UniqueID: " + winError());
            }
        } else {
            report.skipped.push_back("WMSDK UniqueID: not present");
        }
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kWmsdkGeneral, L"VolumeSerialNumber", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t old = 0;
            std::memcpy(&old, raw.data(), sizeof(old));
            uint8_t r[4]{};
            randomBytes(r, 4);
            uint32_t next = 0;
            std::memcpy(&next, r, sizeof(next));
            if (next == 0) next = 1;
            if (next == old) next ^= 0x5A5A5A5Au;
            std::vector<uint8_t> bytes(4, 0);
            std::memcpy(bytes.data(), &next, sizeof(next));
            if (writeRegValue(backup, HKEY_CURRENT_USER, kWmsdkGeneral, L"VolumeSerialNumber", REG_DWORD, bytes, opt.dryRun))
                report.applied.push_back("registry WMSDK VolumeSerialNumber -> " + std::to_string(next));
            else
                report.failed.push_back("registry WMSDK VolumeSerialNumber: " + winError());
        } else {
            report.skipped.push_back("WMSDK VolumeSerialNumber: not present");
        }
    }
    // 1.97: WPP tracing control GUIDs under CurrentVersion\Tracing. Profile
    // and FirewallAPI also have a WOW6432Node copy; both copies get the same
    // new GUID. NCDTrace and PlugPlay have one key each.
    {
        const std::vector<TracingGuidTarget> targets = tracingGuidTargets();
        for (size_t i = 0; i < targets.size(); ) {
            size_t end = i + 1;
            while (end < targets.size() && std::strcmp(targets[end].group, targets[i].group) == 0) ++end;
            std::string old;
            for (size_t j = i; j < end; ++j) {
                std::wstring value;
                if (!regReadString(HKEY_LOCAL_MACHINE, targets[j].path, L"Guid", value)) continue;
                if (old.empty()) old = utf8(value);
            }
            if (old.empty()) {
                report.skipped.push_back(std::string("Tracing ") + targets[i].group + ": not present");
                i = end;
                continue;
            }
            const bool shapeOk = isGuidText(old, true, false, 0) || isGuidText(old, true, true, 0)
                || isGuidText(old, false, false, 0) || isGuidText(old, false, true, 0);
            if (!shapeOk) {
                report.skipped.push_back(std::string("Tracing ") + targets[i].group + ": shape kept");
                i = end;
                continue;
            }
            const std::string next = randomGuidLike(old);
            int written = 0;
            for (size_t j = i; j < end; ++j) {
                std::wstring value;
                if (!regReadString(HKEY_LOCAL_MACHINE, targets[j].path, L"Guid", value)) continue;
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, targets[j].path, L"Guid", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    ++written;
                else
                    report.failed.push_back(std::string("registry Tracing ") + targets[j].label + ": " + winError());
            }
            if (written > 0) {
                report.applied.push_back(std::string("registry Tracing ") + targets[i].group + " -> " + next
                    + (written > 1 ? " (" + std::to_string(written) + " keys)" : ""));
            }
            i = end;
        }
    }
    // 1.97: NVIDIA installer SystemID (HKLM). A plain GUID (uppercase here).
    {
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, kNvidiaInstaller, L"SystemID", value)) {
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("NVIDIA Installer SystemID: shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kNvidiaInstaller, L"SystemID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry NVIDIA Installer SystemID -> " + next);
            } else {
                report.failed.push_back("registry NVIDIA Installer SystemID: " + winError());
            }
        } else {
            report.skipped.push_back("NVIDIA Installer SystemID: not present");
        }
    }
    // 1.97: boot performance GUID (BootCKCLSettings), a braced GUID.
    {
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, kBootCkcl, L"GUID", value)) {
            const std::string next = randomUuidStyled(utf8(value));
            if (next.empty()) {
                report.skipped.push_back("BootCKCL GUID: shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kBootCkcl, L"GUID", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back("registry BootCKCL GUID -> " + next);
            } else {
                report.failed.push_back("registry BootCKCL GUID: " + winError());
            }
        } else {
            report.skipped.push_back("BootCKCL GUID: not present");
        }
    }
    // 1.97: IE Registration and DefaultProductKey ProductId values. Keep the
    // retail / OEM shape (AA996 stays digits, AAOEM stays letters).
    {
        struct ProductIdTarget { const wchar_t* path; const char* label; };
        const ProductIdTarget productTargets[] = {
            { kIeRegistration, "IE ProductId" },
            { kDefaultProductKey, "DefaultProductKey ProductId" },
        };
        for (const ProductIdTarget& target : productTargets) {
            std::wstring value;
            if (!regReadString(HKEY_LOCAL_MACHINE, target.path, L"ProductId", value)) {
                report.skipped.push_back(std::string(target.label) + ": not present");
                continue;
            }
            const std::string next = randomProductIdLike(utf8(value));
            if (next.empty()) {
                report.skipped.push_back(std::string(target.label) + ": shape kept");
            } else if (writeRegValue(backup, HKEY_LOCAL_MACHINE, target.path, L"ProductId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun)) {
                report.applied.push_back(std::string("registry ") + target.label + " -> " + next);
            } else {
                report.failed.push_back(std::string("registry ") + target.label + ": " + winError());
            }
        }
    }
    // 1.97: Windows Update OneSettings deviceId (HKLM, plain GUID, newer builds).
    // 1.98: every OneSettings QueryParameters deviceid/deviceId copy holds the
    // same Windows device id as SQM MachineId (appcompat, WSD PushButtonReset,
    // UpdateAgent, ...). Write the same new SQM MachineId to all of them and
    // keep each copy's braces and letter case.
    {
        const std::vector<OneSettingsDeviceIdCopy> copies = oneSettingsDeviceIdCopies();
        int written = 0;
        int skippedShape = 0;
        for (const OneSettingsDeviceIdCopy& copy : copies) {
            const std::string next = restyleGuid(newSqmMachineId, copy.value);
            if (next.empty()) {
                ++skippedShape;
                continue;
            }
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, copy.path, copy.name, REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                ++written;
            else
                report.failed.push_back("registry OneSettings deviceId: " + winError());
        }
        if (written > 0)
            report.applied.push_back("registry OneSettings deviceId -> " + newSqmMachineId
                + " (" + std::to_string(written) + " value(s))");
        if (skippedShape > 0)
            report.skipped.push_back("OneSettings deviceId: shape kept");
        if (copies.empty())
            report.skipped.push_back("OneSettings deviceId: not present");
    }
    // 1.81: Windows Activation Technologies MachineId (EAC GetMachineId reads
    // it). Only exists on Windows 10 and older builds; new text with the same
    // length and character classes.
    {
        const wchar_t* kWatStore = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows Activation Technologies\\AdminObject\\Store";
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, kWatStore, L"MachineId", value)) {
            const std::string next = randomTextLike(utf8(value));
            if (!next.empty()) {
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kWatStore, L"MachineId", REG_SZ,
                        stringBytes(widen(next)), opt.dryRun))
                    report.applied.push_back("registry WAT MachineId -> " + next);
                else
                    report.failed.push_back("registry WAT MachineId: " + winError());
            }
        } else {
            report.skipped.push_back("WAT MachineId: not present");
        }
    }
    // 1.81: MachineGuid.txt keeps a copy of the MachineGuid from setup. Write
    // the same new GUID (braced uppercase, UTF-16LE) so the file matches.
    {
        const std::wstring path = machineGuidFilePath();
        std::vector<uint8_t> bytes;
        if (readFileBytes(path, bytes)) {
            const std::string current = parseMachineGuidFile(bytes);
            const std::vector<uint8_t> next = machineGuidFileBytes(newMachineGuid);
            if (!current.empty() && !next.empty()) {
                backup.recordFile(path, bytes);
                const std::string nextText = parseMachineGuidFile(next);
                if (opt.dryRun || writeFileBytes(path, next))
                    report.applied.push_back("file MachineGuid.txt -> " + nextText);
                else
                    report.failed.push_back("file MachineGuid.txt: " + winError());
            } else {
                report.skipped.push_back("MachineGuid.txt: not a GUID");
            }
        } else {
            report.skipped.push_back("MachineGuid.txt: not present");
        }
    }

    // 1.9: Dhcpv6DUID (binary, keep byte length and REG type) is the IPv6
    // privacy identifier; only exists on machines with IPv6 configured.
    {
        DWORD type = 0;
        std::vector<uint8_t> duid;
        if (regRead(HKEY_LOCAL_MACHINE, kTcpip6, L"Dhcpv6DUID", type, duid) && type == REG_BINARY && duid.size() >= 4) {
            std::vector<uint8_t> next = duid;
            if (randomBytes(next.data(), next.size())) {
                next[0] = duid[0]; // keep DUID type prefix if it looks like one
                if (next != duid) {
                    if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kTcpip6, L"Dhcpv6DUID", REG_BINARY, next, opt.dryRun))
                        report.applied.push_back("registry Dhcpv6DUID -> " + std::to_string(next.size()) + " random bytes");
                    else
                        report.failed.push_back("registry Dhcpv6DUID: " + winError());
                }
            }
        } else {
            report.skipped.push_back("Dhcpv6DUID: not present");
        }
    }
    // 1.9: single ComputerHardwareId (UUID v5 shaped) kept consistent with the
    // ComputerHardwareIds list when it exists.
    // 1.98: keep the original case and braces (Windows writes lowercase braced
    // CHIDs on many installs).
    {
        std::wstring chid;
        if (regReadString(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareId", chid)) {
            std::string next = randomChidLike(utf8(chid));
            if (next.empty()) next = randomChid();
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareId", REG_SZ,
                    stringBytes(widen(next)), opt.dryRun))
                report.applied.push_back("registry ComputerHardwareId -> " + next);
            else
                report.failed.push_back("registry ComputerHardwareId: " + winError());
        }
    }
    // 1.9: BIOS release date (type 0 BIOS Information is mirrored here by
    // Windows; a random date looks more native than a constant).
    // 1.16: with tuneBounds, keep the new date within +-3 years of the original
    // so a 2025 machine does not suddenly report a 2020 BIOS.
    // 1.75: runSpoof builds the date once and passes the same text to the
    // SMBIOS type 0 string, so WMI and the registry agree.
    {
        std::wstring dateText;
        if (regReadString(HKEY_LOCAL_MACHINE, kSystemInformation, L"BIOSReleaseDate", dateText)
            && !biosDate.empty()) {
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSystemInformation, L"BIOSReleaseDate", REG_SZ,
                    stringBytes(widen(biosDate)), opt.dryRun))
                report.applied.push_back("registry BIOSReleaseDate -> " + biosDate);
            else
                report.failed.push_back("registry BIOSReleaseDate: " + winError());
            // 1.80: the same date in the two caches EAC reads: the volatile
            // HARDWARE\DESCRIPTION\System\BIOS mirror and HardwareConfig\Current.
            struct DateCache { const wchar_t* path; const char* label; };
            const DateCache caches[] = {
                { L"HARDWARE\\DESCRIPTION\\System\\BIOS", "registry BIOS cache date" },
                { L"SYSTEM\\HardwareConfig\\Current", "registry HardwareConfig BIOS date" },
            };
            for (const DateCache& c : caches) {
                std::wstring existing;
                if (!regReadString(HKEY_LOCAL_MACHINE, c.path, L"BIOSReleaseDate", existing)) continue;
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, c.path, L"BIOSReleaseDate", REG_SZ,
                        stringBytes(widen(biosDate)), opt.dryRun))
                    report.applied.push_back(std::string(c.label) + " -> " + biosDate);
                else
                    report.failed.push_back(std::string(c.label) + ": " + winError());
            }
        }
    }

    // 1.74: Windows InstallDate (REG_DWORD epoch). Some fingerprinters use it
    // as a weak machine id. Keep it in the past and after the original install.
    // 1.76: InstallTime (REG_QWORD FILETIME) and the other install-time stamps
    // (SQM first session, NIC install time, IE install date) move with it, so
    // the dates stay consistent with each other.
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallDate", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t original = 0;
            std::memcpy(&original, raw.data(), sizeof(original));
            const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
            uint8_t r[4]{};
            randomBytes(r, 4);
            uint32_t rnd = 0;
            std::memcpy(&rnd, r, sizeof(rnd));
            const uint32_t next = randomInstallDate(original, now, rnd, opt.tuneBounds);
            std::vector<uint8_t> bytes(4, 0);
            std::memcpy(bytes.data(), &next, sizeof(next));
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallDate", REG_DWORD, bytes, opt.dryRun))
                report.applied.push_back("registry InstallDate -> " + formatEpochDate(next));
            else
                report.failed.push_back("registry InstallDate: " + winError());

            uint64_t oldInstallTime = 0;
            bool haveOldInstallTime = false;
            {
                DWORD t = 0;
                std::vector<uint8_t> ft;
                if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallTime", t, ft)
                    && t == REG_QWORD && ft.size() == 8) {
                    std::memcpy(&oldInstallTime, ft.data(), sizeof(oldInstallTime));
                    haveOldInstallTime = oldInstallTime > 0;
                }
            }
            int64_t delta = 0;
            bool haveDelta = false;
            if (haveOldInstallTime) {
                const uint64_t newFt = installTimeForDate(next, oldInstallTime);
                std::vector<uint8_t> ftBytes(8, 0);
                std::memcpy(ftBytes.data(), &newFt, sizeof(newFt));
                if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallTime", REG_QWORD, ftBytes, opt.dryRun))
                    report.applied.push_back("registry InstallTime -> " + formatFiletimeDate(newFt));
                else
                    report.failed.push_back("registry InstallTime: " + winError());
                delta = static_cast<int64_t>(newFt - oldInstallTime);
                haveDelta = delta != 0;
            } else {
                report.skipped.push_back("InstallTime: not present");
                if (original > 0 && original <= now) {
                    delta = static_cast<int64_t>(next - original) * 10000000LL;
                    haveDelta = delta != 0;
                }
            }
            if (haveDelta) {
                // SQM first session start (FILETIME QWORD).
                {
                    DWORD t = 0;
                    std::vector<uint8_t> v;
                    if (regRead(HKEY_LOCAL_MACHINE, kSqmClient, L"WinSqmFirstSessionStartTime", t, v)
                        && t == REG_QWORD && v.size() == 8) {
                        uint64_t old = 0;
                        std::memcpy(&old, v.data(), sizeof(old));
                        const uint64_t shifted = shiftFiletime(old, delta);
                        if (shifted != 0 && shifted != old) {
                            std::vector<uint8_t> out(8, 0);
                            std::memcpy(out.data(), &shifted, sizeof(shifted));
                            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSqmClient,
                                    L"WinSqmFirstSessionStartTime", REG_QWORD, out, opt.dryRun))
                                report.applied.push_back("registry WinSqmFirstSessionStartTime -> " + formatFiletimeDate(shifted));
                            else
                                report.failed.push_back("registry WinSqmFirstSessionStartTime: " + winError());
                        }
                    }
                }
                // NIC install timestamps (FILETIME QWORD per NIC class key).
                {
                    int shifted = 0;
                    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
                        if (sub.size() != 4) continue;
                        bool digits = true;
                        for (wchar_t c : sub) if (c < L'0' || c > L'9') digits = false;
                        if (!digits) continue;
                        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
                        DWORD t = 0;
                        std::vector<uint8_t> v;
                        if (!regRead(HKEY_LOCAL_MACHINE, path, L"NetworkInterfaceInstallTimestamp", t, v)
                            || t != REG_QWORD || v.size() != 8) continue;
                        uint64_t old = 0;
                        std::memcpy(&old, v.data(), sizeof(old));
                        const uint64_t nextFt = shiftFiletime(old, delta);
                        if (nextFt == 0 || nextFt == old) continue;
                        std::vector<uint8_t> out(8, 0);
                        std::memcpy(out.data(), &nextFt, sizeof(nextFt));
                        if (writeRegValue(backup, HKEY_LOCAL_MACHINE, path,
                                L"NetworkInterfaceInstallTimestamp", REG_QWORD, out, opt.dryRun))
                            ++shifted;
                        else
                            report.failed.push_back("registry NetworkInterfaceInstallTimestamp: " + winError());
                    }
                    if (shifted > 0)
                        report.applied.push_back("registry NetworkInterfaceInstallTimestamp -> "
                            + std::to_string(shifted) + " adapter(s)");
                }
                // IE install date (REG_BINARY 8-byte FILETIME).
                {
                    const wchar_t* kIeMigration = L"SOFTWARE\\Microsoft\\Internet Explorer\\Migration";
                    DWORD t = 0;
                    std::vector<uint8_t> v;
                    if (regRead(HKEY_LOCAL_MACHINE, kIeMigration, L"IE Installed Date", t, v)
                        && t == REG_BINARY && v.size() == 8) {
                        uint64_t old = 0;
                        std::memcpy(&old, v.data(), sizeof(old));
                        const uint64_t nextFt = shiftFiletime(old, delta);
                        if (nextFt != 0 && nextFt != old) {
                            std::vector<uint8_t> out(8, 0);
                            std::memcpy(out.data(), &nextFt, sizeof(nextFt));
                            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kIeMigration,
                                    L"IE Installed Date", REG_BINARY, out, opt.dryRun))
                                report.applied.push_back("registry IE Installed Date -> " + formatFiletimeDate(nextFt));
                            else
                                report.failed.push_back("registry IE Installed Date: " + winError());
                        }
                    }
                }
            }
        } else {
            report.skipped.push_back("InstallDate: not present");
        }
    }

    // 1.9: registry-cached EFI variables (Windows keeps a copy under
    // HKLM\SYSTEM\CurrentControlSet\Control\Nls? no: EFI variables live under
    // HKLM\SYSTEM\CurrentControlSet\Services\... the firmware cache is
    // HKLM\SYSTEM\CurrentControlSet\Control\Nls\... none. The user-mode copy
    // is under HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation plus the
    // SecureBoot UEFI variable cache in HKLM\SYSTEM\CurrentControlSet\Control\Nls.
    // The reliable, existing value is the product-key / UUID cache:
    // HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform
    // isn't an identifier; instead touch the EFI boot variables under
    // HKLM\SYSTEM\CurrentControlSet\Control\Nls? (nothing stable).
    // We keep the efi switch for the boot-order id exported by some tools:
    // HKLM\SYSTEM\CurrentControlSet\Control\SystemBootDevice\* has none either.
    // So the efi flag only controls the BootOrder cache when present:
    {
        const wchar_t* bootOrderPath = L"SYSTEM\\CurrentControlSet\\Control\\SystemBootDevice";
        DWORD bt = 0;
        std::vector<uint8_t> bv;
        if (opt.efi && regRead(HKEY_LOCAL_MACHINE, bootOrderPath, L"BootOrder", bt, bv) && !bv.empty()) {
            report.skipped.push_back("EFI BootOrder: left untouched (boot-critical)");
        }
    }
}

void spoofSmbios(Backup& backup, const SpoofOptions& opt, SpoofReport& report,
    const std::string& biosDate, const std::string& smbiosUuid)
{
    DWORD type = 0;
    std::vector<uint8_t> blob;
    if (!regRead(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", type, blob)
        || type != REG_BINARY || blob.size() < 16) {
        report.failed.push_back("smbios: SMBiosData is not readable (" + winError() + ")");
        return;
    }

    std::vector<uint8_t> patched = blob;
    SmbiosPatchResult result;
    std::string message;
    SmbiosPatchOptions patchOptions;
    patchOptions.processorId = opt.smbiosProcessorId;
    patchOptions.biosDate = biosDate; // 1.75: type 0 release date matches the registry mirror
    patchOptions.uuid = smbiosUuid;   // 1.98: exact UUID so the registry mirrors can follow it
    if (!patchSmbiosTableEx(patched, result, message, patchOptions)) {
        report.failed.push_back("smbios: " + message);
        return;
    }
    // 1.98: DevDiv\Installation\UUID caches the SMBIOS system UUID. Follow the
    // patched UUID so the old one does not stay in the Visual Studio cache.
    auto syncDevDivUuid = [&]() {
        std::wstring old;
        if (!regReadString(HKEY_CURRENT_USER, kDevDivInstall, L"UUID", old)) {
            report.skipped.push_back("DevDiv Installation UUID: not present");
            return;
        }
        const std::string next = restyleGuid(smbiosUuid, utf8(old));
        if (next.empty()) {
            report.skipped.push_back("DevDiv Installation UUID: shape kept");
            return;
        }
        if (writeRegValue(backup, HKEY_CURRENT_USER, kDevDivInstall, L"UUID", REG_SZ,
                stringBytes(widen(next)), opt.dryRun))
            report.applied.push_back("registry DevDiv Installation UUID -> " + next);
        else
            report.failed.push_back("registry DevDiv Installation UUID: " + winError());
    };
    if (opt.dryRun) {
        report.applied.push_back("smbios (dry run): " + message);
        syncDevDivUuid();
        return;
    }
    backup.recordRegistry(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData");
    if (!regWrite(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", REG_BINARY, patched)) {
        report.failed.push_back("smbios: write failed (" + winError() + ")");
        return;
    }
    report.applied.push_back("smbios " + message + " (visible after reboot)");
    syncDevDivUuid();
}

// ComputerHardwareIds is derived from the SMBIOS table. When the SMBIOS spoof
// runs, regenerate it so the cached list matches the patched table. Only
// written when the value already exists; it is a REG_MULTI_SZ of GUIDs.
void spoofChid(Backup& backup, const SpoofOptions& opt, SpoofReport& report, const std::string& seed)
{
    DWORD type = 0;
    std::vector<uint8_t> current;
    if (!regRead(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds", type, current)) {
        report.skipped.push_back("registry ComputerHardwareIds: not present");
        return;
    }

    // 1.70: keep the number of entries Windows already had (usually 10).
    const int count = chidCountFromMultiSz(current);
    // 1.98: keep the case and braces of the existing CHIDs (Windows writes
    // lowercase braced CHIDs on many installs).
    std::string chidTemplate;
    {
        const size_t cells = current.size() / sizeof(wchar_t);
        if (cells > 0) {
            std::wstring text(cells, L'\0');
            std::memcpy(text.data(), current.data(), cells * sizeof(wchar_t));
            size_t stop = 0;
            while (stop < cells && text[stop] != L'\0') ++stop;
            if (stop > 0) chidTemplate = utf8(text.substr(0, stop));
        }
    }
    std::wstring multi;
    std::string first;
    for (int i = 0; i < count; ++i) {
        // 1.8: deterministic per table serial so entries can be reproduced
        // from the patched SMBIOS identity (same serial -> same CHID family).
        std::string chid = seed.empty() ? randomChid()
            : derivedChid(seed + "#chid" + std::to_string(i));
        if (!chidTemplate.empty()) {
            const std::string styled = restyleGuid(chid, chidTemplate);
            if (!styled.empty()) chid = styled;
        }
        if (i == 0) first = chid;
        multi += widen(chid);
        multi.push_back(L'\0');
    }
    multi.push_back(L'\0'); // double NUL terminator for REG_MULTI_SZ
    std::vector<uint8_t> bytes(multi.size() * sizeof(wchar_t), 0);
    std::memcpy(bytes.data(), multi.data(), multi.size() * sizeof(wchar_t));

    if (writeRegValue(backup, HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds",
            REG_MULTI_SZ, bytes, opt.dryRun))
        report.applied.push_back("registry ComputerHardwareIds -> " + std::to_string(count)
            + " CHIDs (" + first + ", ...)");
    else
        report.failed.push_back("registry ComputerHardwareIds: " + winError());
}

// 1.77: monitor EDID serial in the registry cache. Windows stores the raw
// EDID under Enum\DISPLAY\<monitor>\<instance>\Device Parameters\EDID. Only
// the serial fields and the base block checksum change, so timings and
// capabilities stay the same. The same monitor under two instances gets the
// same new serial.
void spoofEdid(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    std::map<std::vector<uint8_t>, std::pair<std::vector<uint8_t>, std::string>> seen;
    int monitors = 0;
    int patched = 0;
    for (const std::wstring& mon : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayEnum)) {
        const std::wstring monPath = std::wstring(kDisplayEnum) + L"\\" + mon;
        for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, monPath)) {
            const std::wstring dpPath = monPath + L"\\" + inst + L"\\Device Parameters";
            DWORD type = 0;
            std::vector<uint8_t> edid;
            if (!regRead(HKEY_LOCAL_MACHINE, dpPath, L"EDID", type, edid)
                || type != REG_BINARY || !isEdidBase(edid))
                continue;
            ++monitors;
            const std::vector<uint8_t> base(edid.begin(), edid.begin() + 128);
            std::vector<uint8_t> next = edid;
            std::string line;
            auto it = seen.find(base);
            const bool first = it == seen.end();
            if (!first) {
                std::copy(it->second.first.begin(), it->second.first.end(), next.begin());
                line = it->second.second;
            } else {
                uint8_t r[4]{};
                randomBytes(r, 4);
                uint32_t seed = 0;
                std::memcpy(&seed, r, sizeof(seed));
                EdidPatchResult result;
                if (!patchEdidSerial(next, seed, result)) continue;
                line = "monitor EDID " + utf8(mon) + " serial -> " + std::to_string(result.newSerial)
                    + (result.newText.empty() ? std::string() : " (" + result.newText + ")");
                seen[base] = { std::vector<uint8_t>(next.begin(), next.begin() + 128), line };
            }
            if (writeRegValue(backup, HKEY_LOCAL_MACHINE, dpPath, L"EDID", REG_BINARY, next, opt.dryRun)) {
                ++patched;
                if (first) report.applied.push_back(line);
            } else {
                report.failed.push_back("monitor EDID " + utf8(mon) + ": " + winError());
            }
        }
    }
    if (monitors == 0)
        report.skipped.push_back("monitor EDID: no monitor EDID found");
    else if (patched == 0 && report.failed.empty())
        report.skipped.push_back("monitor EDID: nothing patched");
}

void spoofMac(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    int done = 0;
    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
        if (sub.size() != 4) continue;
        bool digits = true;
        for (wchar_t c : sub) if (c < L'0' || c > L'9') digits = false;
        if (!digits) continue;

        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
        std::wstring desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, path, L"DriverDesc", desc)) continue;

        // 1.8: only real Ethernet/Wi-Fi hardware; virtual, VPN, Bluetooth,
        // Wi-Fi Direct and debug adapters are left alone (kernel research rank 4).
        if (!shouldSpoofNic(utf8(desc))) {
            report.skipped.push_back("mac " + utf8(desc) + ": virtual/tunnel adapter, left alone");
            continue;
        }

        // 1.8: keep the vendor OUI of the real NIC (universal) or its LAA bit;
        // only the last 3 bytes change. A random 02: OUI is a spoof marker.
        // 1.98: always derive from the real adapter MAC (permanent address, then
        // the live adapter MAC) even when an old override exists, so a leftover
        // wrong-OUI or locally administered override heals on the next spoof.
        std::wstring current;
        const bool hasOverride = regReadString(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", current) && !current.empty();
        std::string original;
        {
            // PermanentAddress is a REG_SZ "AABBCCDDEEFF"-style string on some drivers.
            std::wstring permanent;
            if (regReadString(HKEY_LOCAL_MACHINE, path, L"PermanentAddress", permanent) && !permanent.empty())
                original = utf8(permanent);
            // 1.71: some drivers have no PermanentAddress value. Ask Windows for
            // the live adapter MAC by NetCfgInstanceId so the vendor OUI is kept
            // instead of falling back to a 02: locally administered address.
            std::string live;
            if (original.empty()) {
                std::wstring instanceId;
                if (regReadString(HKEY_LOCAL_MACHINE, path, L"NetCfgInstanceId", instanceId) && !instanceId.empty())
                    live = adapterMacForInstance(utf8(instanceId));
            }
            const std::string base = pickMacBase(original, live, hasOverride ? utf8(current) : std::string());
            const std::string mac = base.empty() ? randomMac(false) : deriveMacFromOriginal(base, false);
            if (!writeRegValue(backup, HKEY_LOCAL_MACHINE, path, L"NetworkAddress", REG_SZ,
                    stringBytes(widen(mac)), opt.dryRun)) {
                report.failed.push_back("mac " + utf8(desc) + ": " + winError());
                continue;
            }
            ++done;
            report.applied.push_back("mac " + utf8(desc) + " -> " + macWithColons(mac)
                + " (override; restart the adapter or reboot)");
        }
    }
    if (done == 0 && report.failed.empty()) report.skipped.push_back("mac: no NIC class entries found");
}

// ---- volume serial ----------------------------------------------------------

struct VolumeInfo {
    wchar_t letter = 0;
    uint32_t serial = 0;
    uint32_t disk = 0;
    uint64_t offset = 0;
    std::string fs;              // 1.87: NTFS, FAT12/16, FAT32 or exFAT
    uint32_t sectorSize = 512;   // 1.87: 512 or 4096 (4Kn)
    size_t serialOffset = 0;     // 1.87: filesystem serial offset
    std::vector<uint8_t> sector; // full boot sector (512 or 4096 bytes)
};

// 1.87: forWrite opens the volume with write access (only --spoof needs it);
// read-only callers (--list, --audit, --doctor) open with GENERIC_READ only.
bool readVolumeInfo(wchar_t letter, VolumeInfo& out, std::string& error, bool forWrite = false)
{
    const std::wstring volume = std::wstring(L"\\\\.\\") + letter + L":";
    HANDLE handle = CreateFileW(volume.c_str(), forWrite ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = "open " + utf8(std::wstring(1, letter)) + ": " + winError();
        return false;
    }

    // 1.87: ask the volume for its logical sector size (4Kn drives use 4096).
    uint32_t sectorSize = 512;
    {
        std::vector<uint8_t> geometry(sizeof(DISK_GEOMETRY_EX) + 64, 0);
        DWORD returned = 0;
        if (DeviceIoControl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                geometry.data(), static_cast<DWORD>(geometry.size()), &returned, nullptr)
            && returned >= sizeof(DISK_GEOMETRY_EX)) {
            DISK_GEOMETRY_EX geo{};
            std::memcpy(&geo, geometry.data(), sizeof(geo));
            const uint32_t bytes = geo.Geometry.BytesPerSector;
            if (bytes == 512 || bytes == 1024 || bytes == 2048 || bytes == 4096) sectorSize = bytes;
        }
    }

    alignas(4096) uint8_t buffer[4096]{};

    // Disk number and partition offset, used by the physical-drive fallback.
    uint8_t extents[1024]{};
    DWORD returned = 0;
    uint32_t disk = 0;
    uint64_t offset = 0;
    if (DeviceIoControl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
            extents, sizeof(extents), &returned, nullptr) && returned >= sizeof(DISK_EXTENT)) {
        uint32_t count = 0;
        std::memcpy(&count, extents, sizeof(count));
        if (count >= 1) {
            DISK_EXTENT first{};
            std::memcpy(&first, extents + sizeof(DWORD), sizeof(first));
            disk = first.DiskNumber;
            offset = first.StartingOffset.QuadPart;
        }
    }

    LARGE_INTEGER zero{};
    SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN);
    DWORD got = 0;
    const bool readOk = ReadFile(handle, buffer, sectorSize, &got, nullptr) && got == sectorSize;
    CloseHandle(handle);
    if (!readOk) {
        error = "read " + utf8(std::wstring(1, letter)) + ": " + winError();
        return false;
    }

    std::vector<uint8_t> sector(buffer, buffer + sectorSize);
    VolumeBootInfo boot;
    std::string parseError;
    if (!parseVolumeBootSector(sector, boot, parseError)) {
        error = utf8(std::wstring(1, letter)) + ": " + parseError;
        return false;
    }

    out.letter = letter;
    out.serial = boot.serial;
    out.disk = disk;
    out.offset = offset;
    out.fs = boot.fs;
    out.sectorSize = sectorSize;
    out.serialOffset = boot.serialOffset;
    out.sector = std::move(sector);
    return true;
}

bool readAlignedSector(HANDLE handle, uint64_t offset, uint32_t size, std::vector<uint8_t>& sector)
{
    if (size != 512 && size != 1024 && size != 2048 && size != 4096) return false;
    alignas(4096) uint8_t buffer[4096]{};
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) return false;
    DWORD got = 0;
    if (!ReadFile(handle, buffer, size, &got, nullptr) || got != size) return false;
    sector.assign(buffer, buffer + size);
    return true;
}

bool writeAlignedSector(HANDLE handle, uint64_t offset, const std::vector<uint8_t>& sector)
{
    const size_t size = sector.size();
    if (size != 512 && size != 1024 && size != 2048 && size != 4096) return false;
    alignas(4096) uint8_t buffer[4096]{};
    std::memcpy(buffer, sector.data(), size);
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) return false;
    DWORD written = 0;
    if (!WriteFile(handle, buffer, static_cast<DWORD>(size), &written, nullptr) || written != size) return false;
    FlushFileBuffers(handle);
    // Read the sector back so a silent short write or a driver that ignored
    // the request is reported instead of counted as success.
    std::vector<uint8_t> check;
    if (!readAlignedSector(handle, offset, static_cast<uint32_t>(size), check)) return false;
    return check.size() == size && std::memcmp(check.data(), sector.data(), size) == 0;
}

// Writes the boot sector back (512 or 4096 bytes). Prefers a locked volume
// write; when the volume is the running system disk and cannot be locked,
// writes the same sector through the physical disk at the partition offset.
bool writeBootSector(wchar_t letter, uint32_t disk, uint64_t offset,
    const std::vector<uint8_t>& sector, std::string& error)
{
    if (sector.size() != 512 && sector.size() != 1024 && sector.size() != 2048 && sector.size() != 4096) {
        error = "sector size is not supported";
        return false;
    }

    const std::wstring volume = std::wstring(L"\\\\.\\") + letter + L":";
    HANDLE handle = CreateFileW(volume.c_str(), GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
        DWORD bytes = 0;
        const bool locked = DeviceIoControl(handle, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr) != FALSE;
        bool ok = false;
        if (locked) {
            ok = writeAlignedSector(handle, 0, sector);
            if (!ok) error = "volume write: " + winError();
            DeviceIoControl(handle, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
        }
        CloseHandle(handle);
        if (ok) return true;
        if (!locked && error.empty()) error = "volume is in use, trying the physical disk";
    }

    const std::wstring physical = L"\\\\.\\PhysicalDrive" + std::to_wstring(disk);
    HANDLE raw = CreateFileW(physical.c_str(), GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        error = "open " + utf8(physical) + ": " + winError();
        return false;
    }
    const bool ok = writeAlignedSector(raw, offset, sector);
    if (!ok) error = "physical write: " + winError();
    CloseHandle(raw);
    return ok;
}

void spoofVolume(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    const DWORD mask = GetLogicalDrives();
    const wchar_t systemLetter = systemVolumeLetter();
    for (wchar_t letter = L'C'; letter <= L'Z'; ++letter) {
        if ((mask & (1u << (letter - L'A'))) == 0) continue;
        const std::wstring root = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
        const std::string guard = volumeGuardNote(letter, systemLetter, opt.allowSystemVolume);
        if (!guard.empty()) {
            report.skipped.push_back(guard);
            continue;
        }

        VolumeInfo info;
        std::string error;
        if (!readVolumeInfo(letter, info, error, true)) {
            report.skipped.push_back("volume " + error);
            continue;
        }

        uint32_t next = 0;
        for (int attempt = 0; attempt < 8 && (next == 0 || next == info.serial); ++attempt) {
            randomBytes(reinterpret_cast<uint8_t*>(&next), sizeof(next));
        }
        if (next == 0 || next == info.serial) next = info.serial ^ 0x5A5A5A5A;

        const std::string label = utf8(std::wstring(1, letter)) + ":";
        if (opt.dryRun) {
            char text[128]{};
            std::snprintf(text, sizeof(text), "%08X -> %08X (%s)", info.serial, next, info.fs.c_str());
            report.applied.push_back("volume " + label + " serial " + text + " (dry run)");
            continue;
        }

        backup.recordBootSector(std::wstring(1, letter) + L":", info.disk, info.offset, info.sector);
        // Persist the original sector before the raw write: a crash between
        // the write and the end-of-run backup save would otherwise lose the
        // only copy of the original serial.
        if (!backup.save()) {
            report.failed.push_back("volume " + label + ": cannot save backup before writing the boot sector");
            continue;
        }

        // Re-read right before writing: if another tool changed the sector
        // since the first read, stop instead of overwriting it blindly.
        VolumeInfo current;
        std::string currentError;
        if (!readVolumeInfo(letter, current, currentError, true) || current.sector != info.sector) {
            report.failed.push_back("volume " + label + ": boot sector changed while preparing the write");
            continue;
        }

        std::vector<uint8_t> patched = info.sector;
        VolumeBootInfo boot;
        std::string patchError;
        if (!patchVolumeBootSector(patched, next, boot, patchError)) {
            report.failed.push_back("volume " + label + ": " + patchError);
            continue;
        }
        std::string writeError;
        if (!writeBootSector(letter, info.disk, info.offset, patched, writeError)) {
            report.failed.push_back("volume " + label + ": " + writeError);
            continue;
        }

        VolumeInfo verify;
        std::string verifyError;
        if (!readVolumeInfo(letter, verify, verifyError) || verify.serial != next) {
            report.failed.push_back("volume " + label + ": write did not stick (" + verifyError + ")");
            continue;
        }
        char text[128]{};
        std::snprintf(text, sizeof(text), "%08X -> %08X (%s)", info.serial, next, info.fs.c_str());
        report.applied.push_back("volume " + label + " serial " + text + " (visible after reboot/remount)");
    }
}

void spoofHostname(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    wchar_t current[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    std::wstring oldName;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, current, &size)) oldName.assign(current, size);

    const std::wstring next = randomHostname();
    auto writeMirrors = [&]() {
        for (const HostnameMirrorTarget& target : hostnameMirrorTargets()) {
            std::wstring existing;
            if (!regReadString(target.root, target.path, target.name, existing)) continue;
            if (writeRegValue(backup, target.root, target.path, target.name, REG_SZ,
                    stringBytes(next), opt.dryRun))
                report.applied.push_back(std::string("registry ") + target.label + " -> " + utf8(next));
            else
                report.failed.push_back(std::string("registry ") + target.label + ": " + winError());
        }
    };
    if (opt.dryRun) {
        report.applied.push_back("hostname -> " + utf8(next) + " (dry run)");
        writeMirrors();
        return;
    }
    backup.recordHostname(oldName);
    // 1.70: set DNS and NetBIOS names together so they never disagree.
    const BOOL dnsOk = SetComputerNameExW(ComputerNamePhysicalDnsHostname, next.c_str());
    const BOOL netbiosOk = SetComputerNameExW(ComputerNamePhysicalNetBIOS, next.c_str());
    if (!dnsOk || !netbiosOk) {
        report.failed.push_back("hostname: " + winError());
        return;
    }
    // 1.97: the hostname mirrors get the new name, not the old one. Before,
    // this block ran before the rename and wrote the live (old) name.
    writeMirrors();
    report.applied.push_back("hostname " + utf8(oldName) + " -> " + utf8(next) + " (visible after reboot)");
}

// ---- restore ----------------------------------------------------------------

// 1.80: moves a renamed subkey back. Runs in reverse order so a key renamed
// more than once walks back to its first name.
void restoreRenamedKeys(Backup& backup, SpoofReport& report)
{
    if (!backup.data.contains("renamed_keys") || !backup.data["renamed_keys"].is_array()) return;
    const auto& list = backup.data["renamed_keys"];
    for (auto it = list.rbegin(); it != list.rend(); ++it) {
        const HKEY root = rootFromName(widen(it->value("root", "HKLM")));
        const std::wstring from = widen(it->value("from", ""));
        const std::wstring to = widen(it->value("to", ""));
        if (from.empty() || to.empty()) continue;
        if (!keyExists(root, to)) {
            if (keyExists(root, from)) continue; // already back
            report.failed.push_back("restore key " + utf8(from) + ": renamed key missing");
            continue;
        }
        bool ok = copyKeyTreePath(root, to, from);
        if (ok) ok = deleteKeyTree(root, to, false) > 0;
        if (ok) report.applied.push_back("restored key " + utf8(from));
        else report.failed.push_back("restore key " + utf8(from) + ": " + winError());
    }
}

// 1.81: writes back files changed by the spoof (MachineGuid.txt).
void restoreFiles(Backup& backup, SpoofReport& report)
{
    if (!backup.data.contains("files") || !backup.data["files"].is_array()) return;
    for (const auto& entry : backup.data["files"]) {
        const std::wstring path = widen(entry.value("path", ""));
        if (path.empty()) continue;
        const std::vector<uint8_t> bytes = hexDecode(entry.value("data", ""));
        if (!writeFileBytes(path, bytes)) {
            report.failed.push_back("restore file " + utf8(path) + ": " + winError());
            continue;
        }
        report.applied.push_back("restored file " + utf8(path));
    }
}

} // namespace

void restoreRegistry(Backup& backup, SpoofReport& report)
{
    for (const auto& entry : backup.data["registry"]) {
        const HKEY root = rootFromName(widen(entry.value("root", "HKLM")));
        const std::wstring path = widen(entry.value("path", ""));
        const std::wstring name = widen(entry.value("name", ""));
        const int type = entry.value("type", 0);
        const std::string label = entry.value("root", "") + "\\" + entry.value("path", "") + "\\" + entry.value("name", "");

        bool ok = false;
        if (type == 0) {
            ok = regDelete(root, path, name);
        } else {
            const std::vector<uint8_t> bytes = hexDecode(entry.value("data", ""));
            ok = regWrite(root, path, name, static_cast<DWORD>(type), bytes);
        }
        if (ok) report.applied.push_back("restored " + label);
        else report.failed.push_back("restore " + label + ": " + winError());
    }
}

namespace {

void restoreBootSectors(Backup& backup, SpoofReport& report)
{
    for (const auto& entry : backup.data["boot_sectors"]) {
        const std::string volume = entry.value("volume", "");
        if (volume.empty()) continue;
        const uint32_t disk = entry.value("disk", 0);
        const uint64_t offset = entry.value("offset", 0);
        const std::vector<uint8_t> sector = hexDecode(entry.value("sector", ""));
        std::string error;
        const bool sizeOk = sector.size() == 512 || sector.size() == 1024 || sector.size() == 2048 || sector.size() == 4096;
        if (!sizeOk || !writeBootSector(volume[0], disk, offset, sector, error)) {
            report.failed.push_back("restore volume " + volume + ": " + (error.empty() ? "bad backup" : error));
            continue;
        }
        report.applied.push_back("restored volume " + volume + " boot sector");
    }
}

void restoreHostname(Backup& backup, SpoofReport& report)
{
    if (!backup.hasHostname()) return;
    const std::wstring name = widen(backup.data["hostname"].get<std::string>());
    const BOOL dnsOk = SetComputerNameExW(ComputerNamePhysicalDnsHostname, name.c_str());
    const BOOL netbiosOk = SetComputerNameExW(ComputerNamePhysicalNetBIOS, name.c_str());
    if (dnsOk && netbiosOk)
        report.applied.push_back("restored hostname " + utf8(name) + " (visible after reboot)");
    else
        report.failed.push_back("restore hostname: " + winError());
}

// ---- reporting helpers ------------------------------------------------------

std::string smbiosString(const std::vector<uint8_t>& blob, size_t stringsStart, size_t end, int index)
{
    if (index <= 0) return {};
    size_t pos = stringsStart;
    int current = 1;
    while (pos < end && blob[pos] != 0) {
        size_t stop = pos;
        while (stop < end && blob[stop] != 0) ++stop;
        if (current == index) return std::string(reinterpret_cast<const char*>(blob.data() + pos), stop - pos);
        ++current;
        pos = stop + 1;
    }
    return {};
}

void printSmbiosSummary()
{
    DWORD type = 0;
    std::vector<uint8_t> blob;
    if (!regRead(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", type, blob) || blob.size() < 12) {
        std::printf("  SMBIOS table        : not readable\n");
        return;
    }
    uint32_t length = 0;
    std::memcpy(&length, blob.data() + 4, sizeof(length));
    const size_t end = (8 + static_cast<size_t>(length) < blob.size()) ? 8 + length : blob.size();

    size_t pos = 8;
    while (pos + 4 <= end) {
        const uint8_t stype = blob[pos];
        const uint8_t slen = blob[pos + 1];
        if (slen < 4 || pos + slen > end) break;
        size_t stringsStart = pos + slen;
        size_t scan = stringsStart;
        while (scan + 1 < end && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
        size_t next = (scan + 1 < end) ? scan + 2 : end;

        if (stype == 1 && slen >= 0x19) {
            std::string serial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
            std::string product = smbiosString(blob, stringsStart, next, blob[pos + 0x05]);
            char uuid[64]{};
            const uint8_t* u = blob.data() + pos + 0x08;
            std::snprintf(uuid, sizeof(uuid),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            std::printf("  System product      : %s\n", product.empty() ? "(empty)" : product.c_str());
            std::printf("  System serial       : %s\n", serial.empty() ? "(empty)" : serial.c_str());
            std::printf("  System UUID         : %s\n", uuid);
        } else if (stype == 2 && slen >= 0x0F) {
            std::string serial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
            std::printf("  Baseboard serial    : %s\n", serial.empty() ? "(empty)" : serial.c_str());
        } else if (stype == 3 && slen >= 0x0D) {
            std::string serial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
            std::printf("  Chassis serial      : %s\n", serial.empty() ? "(empty)" : serial.c_str());
        } else if (stype == 4 && slen >= 0x1A) {
            uint64_t processorId = 0;
            std::memcpy(&processorId, blob.data() + pos + 0x08, sizeof(processorId));
            std::printf("  Processor ID        : %016llX\n", static_cast<unsigned long long>(processorId));
        }
        if (stype == 127) break;
        pos = next;
    }
}

void printVolumeSerials()
{
    const DWORD mask = GetLogicalDrives();
    bool any = false;
    for (wchar_t letter = L'C'; letter <= L'Z'; ++letter) {
        if ((mask & (1u << (letter - L'A'))) == 0) continue;
        const std::wstring root = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
        VolumeInfo info;
        std::string error;
        if (!readVolumeInfo(letter, info, error)) continue;
        std::printf("  Volume %c: serial      : %08X (%s)\n", static_cast<char>(letter), info.serial, info.fs.c_str());
        any = true;
    }
    if (!any) std::printf("  Volume serials      : none readable\n");
}

void printMacs()
{
    struct Row { std::string desc; std::string value; };
    std::vector<Row> rows;
    size_t width = 0;
    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
        if (sub.size() != 4) continue;
        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
        std::wstring desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, path, L"DriverDesc", desc)) continue;
        std::wstring override;
        const bool hasOverride = regReadString(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", override);
        Row row{ utf8(desc), hasOverride ? "override " + macWithColons(utf8(override)) : "(hardware MAC)" };
        width = std::max(width, row.desc.size());
        rows.push_back(row);
    }
    // 1.74: pad NIC names to the longest one so long adapter names line up.
    for (const Row& row : rows) {
        std::printf("  NIC %s", row.desc.c_str());
        if (row.desc.size() < width) std::printf("%*s", static_cast<int>(width - row.desc.size()), "");
        std::printf(": %s\n", row.value.c_str());
    }
}

void printValue(const char* label, HKEY root, const wchar_t* path, const wchar_t* name)
{
    std::wstring value;
    if (regReadString(root, path, name, value))
        std::printf("  %-20s: %s\n", label, utf8(value).c_str());
    else
        std::printf("  %-20s: (not set)\n", label);
}

} // namespace

wchar_t systemVolumeLetter()
{
    wchar_t dir[MAX_PATH]{};
    const UINT n = GetWindowsDirectoryW(dir, MAX_PATH);
    if (n >= 2 && dir[1] == L':') {
        wchar_t c = dir[0];
        if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - L'a' + L'A');
        if (c >= L'A' && c <= L'Z') return c;
    }
    return L'C';
}

bool isSystemVolumeLetter(wchar_t letter, wchar_t systemLetter)
{
    auto up = [](wchar_t c) {
        if (c >= L'a' && c <= L'z') return static_cast<wchar_t>(c - L'a' + L'A');
        return c;
    };
    return up(letter) == up(systemLetter);
}

std::string volumeGuardNote(wchar_t letter, wchar_t systemLetter, bool allow)
{
    if (allow || !isSystemVolumeLetter(letter, systemLetter)) return "";
    wchar_t up = letter;
    if (up >= L'a' && up <= L'z') up = static_cast<wchar_t>(up - L'a' + L'A');
    return "volume " + std::string(1, static_cast<char>(up))
        + ": system volume skipped (use --allow-system-volume to write it)";
}

void applyBoundsTune(int originalYear, int originalMonth, int originalDay,
    int& year, int& month, int& day)
{
    if (originalYear < 2005 || originalYear > 2030) return;
    if (year < originalYear - 3) year = originalYear - 3;
    if (year > originalYear + 3) year = originalYear + 3;
    if (year < 2005) year = 2005;
    if (year > 2030) year = 2030;
    if (month < 1) month = 1;
    if (month > 12) month = 12;
    if (day < 1) day = 1;
    if (day > 28) day = 28;
    (void)originalMonth;
    (void)originalDay;
}

std::string randomBiosDate(const std::string& original, uint8_t r0, uint8_t r1, bool tuneBounds)
{
    int origYear = 0, origMonth = 0, origDay = 0;
    {
        std::istringstream dateIn(original);
        char slash1 = 0, slash2 = 0;
        if (!(dateIn >> origMonth >> slash1 >> origDay >> slash2 >> origYear)
            || slash1 != '/' || slash2 != '/')
            origYear = 0;
    }
    int year = 2020 + (r0 % 6), month = 1 + (r0 % 12), day = 1 + (r1 % 28);
    if (tuneBounds) applyBoundsTune(origYear, origMonth, origDay, year, month, day);
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%02d/%02d/%04d", month, day, year);
    return buf;
}

SpoofReport runSpoof(const SpoofOptions& options, Backup& backup)
{
    SpoofReport report;
    // 1.87: refuse a real spoof while an anti-cheat process or service is
    // running. --force skips the check; dry run writes nothing and is allowed.
    if (!options.dryRun && !options.force) {
        const std::vector<std::string> running = runningAntiCheatItems();
        if (!running.empty()) {
            std::string list;
            for (size_t i = 0; i < running.size(); ++i) {
                if (i) list += ", ";
                list += running[i];
            }
            report.failed.push_back("anti-cheat running: " + list + " - close the game first, or pass --force");
            return report;
        }
    }
    // 1.11: deterministic identity. Real hardware keeps the same anchors across
    // sessions; rotating every value on each spoof looks like a wholesale
    // rotation to a composite HWID scorer. The seed lives on disk; --new-identity
    // rotates it on purpose, dry-run touches nothing.
    struct SeedGuard {
        bool active = false;
        ~SeedGuard() { if (active) clearRandomSeed(); }
    } seedGuard;
    if (!options.dryRun) {
        bool created = false;
        const uint64_t seed = loadOrCreateIdentitySeed(options.newIdentity || options.guard, &created);
        setRandomSeed(seed);
        seedGuard.active = true;
        char line[80]{};
        std::snprintf(line, sizeof(line), "identity profile %016llx (%s)",
            static_cast<unsigned long long>(seed), created ? "new" : "reused");
        report.applied.push_back(line);
    }
    // 1.75: one new BIOS date for the registry mirror and the SMBIOS type 0
    // string, so Win32_BIOS.ReleaseDate and BIOSReleaseDate agree.
    std::string biosDate;
    {
        std::wstring dateText;
        if (regReadString(HKEY_LOCAL_MACHINE, kSystemInformation, L"BIOSReleaseDate", dateText)) {
            uint8_t r[2]{};
            randomBytes(r, 2);
            biosDate = randomBiosDate(utf8(dateText), r[0], r[1], options.tuneBounds);
        }
    }
    // 1.98: one new SMBIOS UUID for the table, the HardwareConfig key name and
    // the DevDiv Installation UUID mirror.
    std::string smbiosUuid;
    if (options.smbios) {
        uint8_t uuid[16]{};
        fillSmbiosUuid(uuid);
        smbiosUuid = smbiosUuidToText(uuid);
    }
    if (options.registry) spoofRegistryIds(backup, options, report, biosDate, smbiosUuid);
    if (options.smbios) {
        const size_t failedBefore = report.failed.size();
        spoofSmbios(backup, options, report, biosDate, smbiosUuid);
        // 1.3: regenerate CHIDs only when the SMBIOS patch itself succeeded, so
        // the cached list never points at a table that was left alone.
        if (report.failed.size() == failedBefore) {
            std::string chidSeed;
            DWORD seedType = 0;
            std::vector<uint8_t> table;
            if (regRead(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", seedType, table)) {
                // pull the type 1 serial as the identity seed
                uint32_t tableLength = 0;
                std::memcpy(&tableLength, table.data() + 4, sizeof(tableLength));
                const size_t tableEnd = (8 + static_cast<size_t>(tableLength) < table.size()) ? 8 + tableLength : table.size();
                size_t p = 8;
                while (p + 4 <= tableEnd) {
                    const uint8_t st = table[p], sl = table[p + 1];
                    if (sl < 4 || p + sl > tableEnd) break;
                    const size_t strings = p + sl;
                    size_t scan = strings;
                    while (scan + 1 < tableEnd && !(table[scan] == 0 && table[scan + 1] == 0)) ++scan;
                    const size_t next = (scan + 1 < tableEnd) ? scan + 2 : tableEnd;
                    if (st == 1 && sl >= 0x08) { chidSeed = smbiosString(table, strings, next, table[p + 0x07]); break; }
                    if (st == 127) break;
                    p = next;
                }
            }
            spoofChid(backup, options, report, chidSeed);
        }
        else report.skipped.push_back("ComputerHardwareIds: skipped because the SMBIOS patch failed");
    }
    if (options.edid) spoofEdid(backup, options, report); // 1.77
    if (options.mac) spoofMac(backup, options, report);
    if (options.volume) spoofVolume(backup, options, report);
    if (options.hostname) spoofHostname(backup, options, report);

    if (!options.dryRun) {
        if (!backup.save()) report.failed.push_back("could not write backup to " + backup.path());
    }
    // 1.74: temporary spoof. A one-shot logon task restores the backup at the
    // next logon; --restore removes the task when it runs.
    if (options.temporary) {
        if (options.dryRun) {
            report.applied.push_back("temporary: would restore at the next logon (dry run)");
        } else if (report.ok()) {
            std::string error;
            if (installTempRestoreTask(error))
                report.applied.push_back("temporary: restore runs at the next logon (" + tempRestoreTaskName() + ")");
            else
                report.failed.push_back("temporary: " + error);
        }
    }
    // 1.3: a dry run must be side-effect free: trace cleaning is skipped and
    // only reported (research P0).
    if (options.traces && options.dryRun) {
        report.applied.push_back("traces: would clean temp, prefetch, DNS/ARP, shell history, setupapi logs, Explorer history, jump lists, MuiCache, ShellBags, boot logs, update logs, WDI, USO, Delivery Optimization, WinSAT, NVIDIA telemetry, shader caches, WMI logs, Recycle Bin, Taskband, Search history, GameDVR, AppCompatFlags Layers, EAC registry, EAC/BattlEye/Vanguard logs, EA AC cache and crash dumps, EAC roaming cache, Cryptnet cache, Fortnite webcache and crash config, Epic device id cache and web caches, Xbox caches, CrashReportClient logs, OneDrive and Battle.net Agent logs, Diagnosis store, PCA logs, Windows Update id, SoftwareDistribution cache, launcher caches, browser caches and USN journal (dry run)");
    } else if (options.traces) {
        std::vector<std::string> notes;
        const int removed = cleanTraces(notes);
        report.applied.push_back("traces: removed " + std::to_string(removed) + " files");
        for (const std::string& note : notes) report.applied.push_back("traces: " + note);
    }
    // 1.9: launcher caches (Ubisoft / Riot / Epic / Discord / Xbox) that cache
    // machine ids; only with traces or explicitly, and never in dry run.
    // 1.85: --traces already clears them through the caches category.
    if (options.cleanCaches && !options.traces && options.dryRun) {
        report.applied.push_back("caches: would clean launcher caches (Ubisoft, Riot, Epic, Discord, Xbox) (dry run)");
    } else if (options.cleanCaches && !options.traces) {
        std::vector<std::string> notes;
        const int removed = cleanLauncherCaches(notes);
        report.applied.push_back("caches: removed " + std::to_string(removed) + " files");
        for (const std::string& note : notes) report.applied.push_back("caches: " + note);
    }
    return report;
}

std::string identitySeedPath()
{
    return dataDir() + "\\identity.seed";
}

namespace {

bool readSeedFile(const std::string& path, uint64_t& out)
{
    std::ifstream in(widen(path));
    if (!in) return false;
    std::string text;
    in >> text;
    if (text.empty() || text.size() > 16) return false;
    uint64_t value = 0;
    for (char c : text) {
        int digit = -1;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        value = (value << 4) | static_cast<uint64_t>(digit);
    }
    if (value == 0) return false;
    out = value;
    return true;
}

bool writeSeedFile(const std::string& path, uint64_t seed)
{
    if (!ensureDir(dataDir())) return false;
    const std::wstring tmp = widen(path + ".tmp");
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        char buffer[32]{};
        std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(seed));
        out << buffer;
        out.flush();
        if (!out.good()) {
            out.close();
            DeleteFileW(tmp.c_str());
            return false;
        }
    }
    if (!MoveFileExW(tmp.c_str(), widen(path).c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

bool readIdentitySeedFile(uint64_t& out)
{
    return readSeedFile(identitySeedPath(), out);
}

bool writeIdentitySeedFile(uint64_t seed)
{
    return writeSeedFile(identitySeedPath(), seed);
}

} // namespace

uint64_t loadOrCreateIdentitySeed(bool rotate, bool* created)
{
    uint64_t seed = 0;
    if (!rotate && readIdentitySeedFile(seed) && seed != 0) {
        if (created) *created = false;
        return seed;
    }
    seed = newRandomSeed();
    if (seed == 0) seed = 0xA5A5A5A5A5A5A5A5ull;
    writeIdentitySeedFile(seed);
    if (created) *created = true;
    return seed;
}

void clearIdentitySeed()
{
    DeleteFileW(widen(identitySeedPath()).c_str());
}

bool exportIdentityBundle(const std::string& path, std::string& error)
{
    uint64_t seed = 0;
    if (!readIdentitySeedFile(seed)) {
        error = "no identity profile yet - run --spoof once first";
        return false;
    }
    std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
    if (!out) {
        error = "cannot write " + path;
        return false;
    }
    char buffer[96]{};
    std::snprintf(buffer, sizeof(buffer), "spectre-identity v1\nseed=%016llx\n",
        static_cast<unsigned long long>(seed));
    out << buffer;
    out.flush();
    if (!out.good()) {
        error = "write failed for " + path;
        return false;
    }
    return true;
}

bool parseIdentitySeedHex(const std::string& text, uint64_t& seed)
{
    size_t a = 0, b = text.size();
    while (a < b && (text[a] == ' ' || text[a] == '\t' || text[a] == '\r' || text[a] == '\n')) ++a;
    while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\r' || text[b - 1] == '\n')) --b;
    std::string value = text.substr(a, b - a);
    if (value.size() > 2 && value[0] == '0' && (value[1] == 'x' || value[1] == 'X'))
        value = value.substr(2);
    if (value.size() != 16) return false;
    uint64_t parsed = 0;
    for (char c : value) {
        int digit = -1;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        parsed = (parsed << 4) | static_cast<uint64_t>(digit);
    }
    if (parsed == 0) return false;
    seed = parsed;
    return true;
}

bool setIdentitySeedHex(const std::string& text, std::string& error)
{
    uint64_t seed = 0;
    if (!parseIdentitySeedHex(text, seed)) {
        error = "seed must be 16 hex chars and not zero";
        return false;
    }
    if (!writeIdentitySeedFile(seed)) {
        error = "cannot store the identity seed";
        return false;
    }
    return true;
}

bool validSeedName(const std::string& name)
{
    if (name.empty() || name.size() > 32) return false;
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

std::string seedSlotPath(const std::string& name)
{
    return dataDir() + "\\seeds\\" + name + ".seed";
}

bool saveIdentitySeedSlot(const std::string& name, std::string& error)
{
    if (!validSeedName(name)) {
        error = "seed name must be 1-32 letters, digits, - or _";
        return false;
    }
    uint64_t seed = 0;
    if (!readIdentitySeedFile(seed)) {
        error = "no identity seed yet - run --spoof or --seed HEX first";
        return false;
    }
    if (!ensureDir(dataDir() + "\\seeds") || !writeSeedFile(seedSlotPath(name), seed)) {
        error = "cannot store the seed";
        return false;
    }
    return true;
}

bool useIdentitySeedSlot(const std::string& name, std::string& error)
{
    if (!validSeedName(name)) {
        error = "seed name must be 1-32 letters, digits, - or _";
        return false;
    }
    uint64_t seed = 0;
    if (!readSeedFile(seedSlotPath(name), seed)) {
        error = "no saved seed named " + name;
        return false;
    }
    if (!writeIdentitySeedFile(seed)) {
        error = "cannot store the identity seed";
        return false;
    }
    return true;
}

bool deleteIdentitySeedSlot(const std::string& name, std::string& error)
{
    if (!validSeedName(name)) {
        error = "seed name must be 1-32 letters, digits, - or _";
        return false;
    }
    if (!DeleteFileW(widen(seedSlotPath(name)).c_str())) {
        error = "no saved seed named " + name;
        return false;
    }
    return true;
}

std::vector<std::string> listIdentitySeedSlots()
{
    std::vector<std::string> names;
    std::error_code ec;
    const std::filesystem::path dir = std::filesystem::path(widen(dataDir() + "\\seeds"));
    if (!std::filesystem::exists(dir, ec)) return names;
    for (const auto& entry : std::filesystem::directory_iterator(dir,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (entry.path().extension() != L".seed") continue;
        const std::string name = utf8(entry.path().stem().wstring());
        if (validSeedName(name)) names.push_back(name);
    }
    std::sort(names.begin(), names.end());
    return names;
}

bool readIdentitySeedSlotHex(const std::string& name, std::string& hex)
{
    if (!validSeedName(name)) return false;
    uint64_t seed = 0;
    if (!readSeedFile(seedSlotPath(name), seed)) return false;
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(seed));
    hex = buffer;
    return true;
}

bool currentIdentitySeedHex(std::string& hex)
{
    uint64_t seed = 0;
    if (!readIdentitySeedFile(seed)) return false;
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(seed));
    hex = buffer;
    return true;
}

bool importIdentityBundle(const std::string& path, std::string& error)
{
    std::ifstream in(widen(path));
    if (!in) {
        error = "cannot read " + path;
        return false;
    }
    std::string line;
    std::string seedText;
    bool headerOk = false;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (line == "spectre-identity v1") { headerOk = true; continue; }
        if (line.rfind("seed=", 0) == 0) seedText = line.substr(5);
    }
    if (!headerOk) {
        error = "missing spectre-identity v1 header";
        return false;
    }
    uint64_t seed = 0;
    if (!parseIdentitySeedHex(seedText, seed)) {
        error = "seed must be 16 hex chars and not zero";
        return false;
    }
    if (!writeIdentitySeedFile(seed)) {
        error = "cannot store the identity seed";
        return false;
    }
    return true;
}

SpoofReport runRestore(Backup& backup)
{
    SpoofReport report;
    if (!backup.exists()) {
        report.failed.push_back("no backup found at " + backup.path());
        return report;
    }
    backup.loadOrCreate();
    restoreRenamedKeys(backup, report);
    restoreFiles(backup, report);
    restoreRegistry(backup, report);
    restoreBootSectors(backup, report);
    restoreHostname(backup, report);
    if (report.ok()) {
        backup.clearRestored();
        clearIdentitySeed();
        report.applied.push_back("stable identity profile cleared");
        // 1.74: a temporary spoof leaves a one-shot restore task; drop it now.
        if (tempRestoreTaskInstalled()) {
            std::string error;
            if (removeTempRestoreTask(error))
                report.applied.push_back("removed temporary restore task (" + tempRestoreTaskName() + ")");
            else
                report.skipped.push_back("temporary restore task: " + error);
        }
    }
    return report;
}

std::string restoreValuePreview(DWORD type, const std::vector<uint8_t>& bytes)
{
    if (type == 0) return "(not set)";
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        std::wstring text;
        const size_t chars = bytes.size() / sizeof(wchar_t);
        const wchar_t* raw = reinterpret_cast<const wchar_t*>(bytes.data());
        for (size_t i = 0; i < chars && raw[i] != L'\0'; ++i) text.push_back(raw[i]);
        std::string out = utf8(text);
        if (out.empty()) return "(empty)";
        if (out.size() > 64) out = out.substr(0, 61) + "...";
        return out;
    }
    if (type == REG_DWORD && bytes.size() >= 4) {
        uint32_t value = 0;
        std::memcpy(&value, bytes.data(), sizeof(value));
        return std::to_string(value);
    }
    if (type == REG_MULTI_SZ) {
        std::string out;
        const size_t chars = bytes.size() / sizeof(wchar_t);
        const wchar_t* raw = reinterpret_cast<const wchar_t*>(bytes.data());
        size_t pos = 0;
        while (pos < chars && raw[pos] != L'\0') {
            size_t stop = pos;
            while (stop < chars && raw[stop] != L'\0') ++stop;
            if (!out.empty()) out += " | ";
            out += utf8(std::wstring(raw + pos, stop - pos));
            pos = stop + 1;
        }
        if (out.empty()) return "(empty)";
        if (out.size() > 64) out = out.substr(0, 61) + "...";
        return out;
    }
    return std::to_string(bytes.size()) + " bytes";
}

SpoofReport previewRestore(Backup& backup)
{
    SpoofReport report;
    if (!backup.exists()) {
        report.failed.push_back("no backup found at " + backup.path());
        return report;
    }
    backup.loadOrCreate();
    for (const auto& entry : backup.data["registry"]) {
        const HKEY root = rootFromName(widen(entry.value("root", "HKLM")));
        const std::wstring path = widen(entry.value("path", ""));
        const std::wstring name = widen(entry.value("name", ""));
        const DWORD type = static_cast<DWORD>(entry.value("type", 0));
        const std::vector<uint8_t> original = hexDecode(entry.value("data", ""));
        const std::string label = entry.value("root", "") + "\\" + entry.value("path", "")
            + "\\" + entry.value("name", "");
        DWORD currentType = 0;
        std::vector<uint8_t> current;
        const bool exists = regRead(root, path, name, currentType, current);
        if (type == 0) {
            if (exists)
                report.applied.push_back("would delete " + label + " (now "
                    + restoreValuePreview(currentType, current) + ")");
            else
                report.skipped.push_back("already original " + label + " (not set)");
            continue;
        }
        if (exists && currentType == type && current == original) {
            report.skipped.push_back("already original " + label + ": "
                + restoreValuePreview(type, original));
        } else {
            report.applied.push_back("would restore " + label + ": "
                + (exists ? restoreValuePreview(currentType, current) : std::string("(not set)"))
                + " -> " + restoreValuePreview(type, original));
        }
    }
    if (backup.data.contains("renamed_keys") && backup.data["renamed_keys"].is_array()) {
        const auto& list = backup.data["renamed_keys"];
        for (auto it = list.rbegin(); it != list.rend(); ++it) {
            const HKEY root = rootFromName(widen(it->value("root", "HKLM")));
            const std::wstring from = widen(it->value("from", ""));
            const std::wstring to = widen(it->value("to", ""));
            if (from.empty() || to.empty()) continue;
            if (keyExists(root, to))
                report.applied.push_back("would restore key " + utf8(from));
            else
                report.skipped.push_back("already original key " + utf8(from));
        }
    }
    if (backup.data.contains("files") && backup.data["files"].is_array()) {
        for (const auto& entry : backup.data["files"]) {
            const std::wstring path = widen(entry.value("path", ""));
            if (path.empty()) continue;
            const std::vector<uint8_t> original = hexDecode(entry.value("data", ""));
            std::vector<uint8_t> current;
            if (readFileBytes(path, current) && current == original)
                report.skipped.push_back("already original file " + utf8(path));
            else
                report.applied.push_back("would restore file " + utf8(path));
        }
    }
    for (const auto& entry : backup.data["boot_sectors"]) {
        const std::string volume = entry.value("volume", "");
        if (volume.empty()) continue;
        const std::vector<uint8_t> sector = hexDecode(entry.value("sector", ""));
        if (sector.size() < 0x4C) {
            report.failed.push_back("restore volume " + volume + ": bad backup");
            continue;
        }
        uint32_t originalSerial = 0;
        std::memcpy(&originalSerial, sector.data() + 0x48, sizeof(originalSerial));
        VolumeInfo current;
        std::string error;
        if (!readVolumeInfo(static_cast<wchar_t>(volume[0]), current, error)) {
            report.failed.push_back("restore volume " + volume + ": " + error);
            continue;
        }
        char before[16]{};
        char after[16]{};
        std::snprintf(before, sizeof(before), "%08X", current.serial);
        std::snprintf(after, sizeof(after), "%08X", originalSerial);
        if (current.serial == originalSerial)
            report.skipped.push_back("already original volume " + volume + " serial " + before);
        else
            report.applied.push_back("would restore volume " + volume + " serial "
                + std::string(before) + " -> " + after);
    }
    if (backup.hasHostname()) {
        const std::string original = backup.data["hostname"].get<std::string>();
        wchar_t current[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
        const std::string now = GetComputerNameExW(ComputerNamePhysicalDnsHostname, current, &size)
            ? utf8(std::wstring(current, size)) : std::string();
        if (!now.empty() && _wcsicmp(widen(now).c_str(), widen(original).c_str()) == 0)
            report.skipped.push_back("already original hostname " + now);
        else
            report.applied.push_back("would restore hostname "
                + (now.empty() ? std::string("(unknown)") : now) + " -> " + original);
    }
    return report;
}

std::vector<HostnameMirrorTarget> hostnameMirrorTargets()
{
    return {
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname", "Hostname" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname", "NV Hostname" },
        { HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows Media\\WMSDK\\General", L"ComputerName", "WMSDK ComputerName" },
        { HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\State", L"LastComputerName", "EventLog LastComputerName" },
    };
}

std::vector<TracingGuidTarget> tracingGuidTargets()
{
    return {
        { L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\Profile\\Profile", "Profile", "Profile" },
        { L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\Profile\\Profile", "Profile (WOW64)", "Profile" },
        { L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\FirewallAPI\\FirewallAPI", "FirewallAPI", "FirewallAPI" },
        { L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\FirewallAPI\\FirewallAPI", "FirewallAPI (WOW64)", "FirewallAPI" },
        { L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\NCDTrace\\UmBusDriver\\CtlGuid", "NCDTrace", "NCDTrace" },
        { L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Tracing\\Microsoft\\PlugPlay\\SETUPAPI\\PlugPlay", "PlugPlay", "PlugPlay" },
    };
}

void printIdentifiers()
{
    printValue("MachineGuid", HKEY_LOCAL_MACHINE, kCryptography, L"MachineGuid");
    printValue("HwProfileGuid", HKEY_LOCAL_MACHINE, kHwProfiles, L"HwProfileGuid");
    printValue("ProductId", HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductId");
    printValue("Setup Pid", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup", L"Pid");
    printValue("SQM MachineId", HKEY_LOCAL_MACHINE, kSqmClient, L"MachineId");
    printValue("SQM MachineId (WOW64)", HKEY_LOCAL_MACHINE, kSqmClientWow, L"MachineId"); // 1.98
    printValue("WU SusClientId", HKEY_LOCAL_MACHINE, kWindowsUpdate, L"SusClientId");
    printValue("WU TraceId", HKEY_LOCAL_MACHINE, kWindowsUpdate, L"TraceId"); // 1.89
    printValue("GDID LID", HKEY_CURRENT_USER, kIdentityExtended, L"LID"); // 1.91
    {
        // 1.92: GDID Property value names and the machine LID copies.
        const int props = scanGdidProperties();
        if (props > 0) std::printf("  %-20s: %d value(s)\n", "GDID Property", props);
        else std::printf("  %-20s: (not set)\n", "GDID Property");
        const std::string machineLid = readGdidMachineLid();
        if (!machineLid.empty()) std::printf("  %-20s: %s\n", "GDID machine LID", machineLid.c_str());
        else std::printf("  %-20s: (not set)\n", "GDID machine LID");
    }
    {
        // 1.97: GDID ValidDeviceId copies (one per SID, mirrored in two hives).
        const std::vector<GdidValidDeviceIdCopy> copies = gdidValidDeviceIdCopies();
        std::vector<std::string> sids;
        std::string first;
        for (const GdidValidDeviceIdCopy& copy : copies) {
            if (first.empty()) first = copy.value;
            if (std::find(sids.begin(), sids.end(), copy.sid) == sids.end()) sids.push_back(copy.sid);
        }
        if (!sids.empty())
            std::printf("  %-20s: %zu value(s) (%s%s)\n", "GDID ValidDeviceId", sids.size(), first.c_str(),
                sids.size() > 1 ? ", ..." : "");
        else
            std::printf("  %-20s: (not set)\n", "GDID ValidDeviceId");
    }
    {
        // 1.92: Windows InstallationID (plain GUID, empty on many installs).
        std::wstring installId;
        if (regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallationID", installId) && !installId.empty())
            std::printf("  %-20s: %s\n", "InstallationID", utf8(installId).c_str());
        else
            std::printf("  %-20s: (not set)\n", "InstallationID");
    }
    printValue("BIOSReleaseDate", HKEY_LOCAL_MACHINE, kSystemInformation, L"BIOSReleaseDate"); // 1.75
    printValue("NVIDIA ClientUUID", HKEY_LOCAL_MACHINE, kNvidiaGlobal, L"ClientUUID"); // 1.77
    printValue("NVIDIA PersistId", HKEY_LOCAL_MACHINE, kNvidiaGlobal, L"PersistenceIdentifier");
    printValue("BuildGUID", HKEY_LOCAL_MACHINE, kCurrentVersion, L"BuildGUID"); // 1.78
    printValue("BuildGUID (WOW64)", HKEY_LOCAL_MACHINE, kCurrentVersionWow, L"BuildGUID"); // 1.98
    printValue("NVIDIA ChipsetId", HKEY_LOCAL_MACHINE, kNvidiaCoProc, L"ChipsetMatchID"); // 1.78
    {
        std::string gpuGuid;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayClass)) {
            if (sub.size() != 4) continue;
            bool digits = true;
            for (wchar_t c : sub) if (c < L'0' || c > L'9') digits = false;
            if (!digits) continue;
            std::wstring value;
            if (regReadString(HKEY_LOCAL_MACHINE, std::wstring(kDisplayClass) + L"\\" + sub, L"UserModeDriverGUID", value)) {
                gpuGuid = utf8(value);
                break;
            }
        }
        if (!gpuGuid.empty())
            std::printf("  %-20s: %s\n", "GPU DriverGUID", gpuGuid.c_str());
        else
            std::printf("  %-20s: (not set)\n", "GPU DriverGUID");
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kTpmWmi, L"WindowsAIKHash", type, raw) && !raw.empty())
            std::printf("  %-20s: %zu bytes (%s...)\n", "TPM AIK hash", raw.size(), hexEncode(raw).substr(0, 12).c_str());
        else
            std::printf("  %-20s: (not set)\n", "TPM AIK hash");
    }
    {
        const wchar_t* kDiskPeripheral = L"HARDWARE\\DESCRIPTION\\System\\MultifunctionAdapter\\0\\DiskController\\0\\DiskPeripheral";
        std::string diskId;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDiskPeripheral)) {
            std::wstring value;
            if (regReadString(HKEY_LOCAL_MACHINE, std::wstring(kDiskPeripheral) + L"\\" + sub, L"Identifier", value)) {
                diskId = utf8(value);
                break;
            }
        }
        if (!diskId.empty())
            std::printf("  %-20s: %s\n", "DiskPeripheral id", diskId.c_str());
        else
            std::printf("  %-20s: (not set)\n", "DiskPeripheral id");
    }
    // 1.80: disk serial cache (HARDWARE\DEVICEMAP\Scsi) and the two BIOS date caches.
    {
        const wchar_t* kScsi = L"HARDWARE\\DEVICEMAP\\Scsi";
        for (const std::wstring& port : regSubkeys(HKEY_LOCAL_MACHINE, kScsi)) {
            const std::wstring portPath = std::wstring(kScsi) + L"\\" + port;
            std::string serial;
            for (const std::wstring& bus : regSubkeys(HKEY_LOCAL_MACHINE, portPath)) {
                const std::wstring busPath = portPath + L"\\" + bus;
                for (const std::wstring& target : regSubkeys(HKEY_LOCAL_MACHINE, busPath)) {
                    const std::wstring targetPath = busPath + L"\\" + target;
                    for (const std::wstring& lun : regSubkeys(HKEY_LOCAL_MACHINE, targetPath)) {
                        std::wstring value;
                        if (regReadString(HKEY_LOCAL_MACHINE, targetPath + L"\\" + lun, L"SerialNumber", value)) {
                            serial = utf8(value);
                            break;
                        }
                    }
                    if (!serial.empty()) break;
                }
                if (!serial.empty()) break;
            }
            if (serial.empty()) continue;
            std::string id = utf8(port);
            if (id.rfind("Scsi Port ", 0) == 0) id = id.substr(10);
            std::printf("  %-20s: %s\n", ("disk serial " + id).c_str(), serial.c_str());
        }
    }
    printValue("BIOS cache date", HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSReleaseDate");
    printValue("HWConfig BIOS date", HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig\\Current", L"BIOSReleaseDate");
    printValue("HWConfig GUID", HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig", L"LastConfig");
    printValue("HWCache disk serial", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"HardDriveSerialNumber");
    printValue("HWCache MachineGuid", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"MachineGuid");
    printValue("HWCache Uuid", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"Uuid");
    // 1.94: Developer Tools device id and the OneDrive copy of MachineGuid.
    printValue("DevTools deviceid", HKEY_CURRENT_USER, kDeveloperTools, L"deviceid");
    printValue("OneDrive MachineGuid", HKEY_CURRENT_USER, kOneDrive, L"MachineGuidCollection");
    // 1.98: DevDiv, Office, Blizzard Error and WMP DMR cached ids.
    printValue("DevDiv DevMachineId", HKEY_CURRENT_USER, kDevDiv, L"DevMachineId");
    printValue("DevDiv MachineGuid", HKEY_CURRENT_USER, kDevDivInstall, L"MachineGuid");
    printValue("DevDiv InstallationId", HKEY_CURRENT_USER, kDevDivInstall, L"InstallationId");
    printValue("DevDiv Install UUID", HKEY_CURRENT_USER, kDevDivInstall, L"UUID");
    printValue("DevDiv DriveSerial", HKEY_CURRENT_USER, kDevDivInstall, L"DriveSerialNumber");
    printValue("Office MotherboardUUID", HKEY_CURRENT_USER, kOfficeTelemetry, L"MotherboardUUID");
    printValue("Blizzard UserUUID", HKEY_CURRENT_USER, kBlizzardError, L"UserUUID");
    printValue("WMP DMR serial", HKEY_CURRENT_USER, kMediaPlayerDmr, L"SerialNumber");
    printValue("WMP DMR UDN", HKEY_CURRENT_USER, kMediaPlayerDmr, L"UDN");
    // 1.95: Xbox Network Device ID.
    printValue("XboxLive DeviceId", HKEY_LOCAL_MACHINE, kXboxLive, L"DeviceId");
    // 1.96: WPP recorder trace GUIDs and the MSI cache value.
    for (const WppTraceTarget& target : kWppTraceTargets)
        printValue((std::string("WppTrace ") + utf8(target.label)).c_str(), HKEY_LOCAL_MACHINE, target.path, L"WppRecorder_TraceGuid");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kMsiDependencies, L"MSICache", type, raw) && !raw.empty())
            std::printf("  %-20s: %zu bytes (%s...)\n", "MSI cache", raw.size(), hexEncode(raw).substr(0, 12).c_str());
        else
            std::printf("  %-20s: (not set)\n", "MSI cache");
    }
    printValue("WAT MachineId", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows Activation Technologies\\AdminObject\\Store", L"MachineId");
    // 1.97: tracing GUIDs, NVIDIA installer id, BootCKCL GUID, IE and
    // DefaultProductKey ids, WMSDK ids, OneSettings deviceId and the EventLog
    // hostname mirror.
    for (const TracingGuidTarget& target : tracingGuidTargets()) {
        if (std::strstr(target.label, "WOW64")) continue;
        printValue((std::string("Tracing ") + target.label).c_str(), HKEY_LOCAL_MACHINE, target.path, L"Guid");
    }
    printValue("NVIDIA SystemID", HKEY_LOCAL_MACHINE, kNvidiaInstaller, L"SystemID");
    printValue("BootCKCL GUID", HKEY_LOCAL_MACHINE, kBootCkcl, L"GUID");
    printValue("IE ProductId", HKEY_LOCAL_MACHINE, kIeRegistration, L"ProductId");
    printValue("DefaultKey ProductId", HKEY_LOCAL_MACHINE, kDefaultProductKey, L"ProductId");
    printValue("WMSDK UniqueID", HKEY_CURRENT_USER, kWmsdkGeneral, L"UniqueID");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kWmsdkGeneral, L"VolumeSerialNumber", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t n = 0;
            std::memcpy(&n, raw.data(), sizeof(n));
            std::printf("  %-20s: %u\n", "WMSDK VolumeSerial", n);
        } else {
            std::printf("  %-20s: (not set)\n", "WMSDK VolumeSerial");
        }
    }
    {
        // 1.98: every OneSettings QueryParameters deviceid copy.
        const std::vector<OneSettingsDeviceIdCopy> copies = oneSettingsDeviceIdCopies();
        if (!copies.empty()) {
            const std::string suffix = copies.size() > 1
                ? " (" + std::to_string(copies.size()) + " value(s))" : std::string();
            std::printf("  %-20s: %s%s\n", "OneSettings deviceId", copies[0].value.c_str(), suffix.c_str());
        } else {
            std::printf("  %-20s: (not set)\n", "OneSettings deviceId");
        }
    }
    printValue("LastComputerName", HKEY_LOCAL_MACHINE, kEventLogState, L"LastComputerName");
    {
        std::vector<uint8_t> bytes;
        const std::string text = readFileBytes(machineGuidFilePath(), bytes) ? parseMachineGuidFile(bytes) : std::string();
        if (!text.empty()) std::printf("  %-20s: %s\n", "MachineGuid.txt", text.c_str());
        else std::printf("  %-20s: (not set)\n", "MachineGuid.txt");
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallDate", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t epoch = 0;
            std::memcpy(&epoch, raw.data(), sizeof(epoch));
            std::printf("  %-20s: %s\n", "InstallDate", formatEpochDate(epoch).c_str());
        } else {
            std::printf("  %-20s: (not set)\n", "InstallDate");
        }
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallTime", type, raw)
            && type == REG_QWORD && raw.size() == 8) {
            uint64_t ft = 0;
            std::memcpy(&ft, raw.data(), sizeof(ft));
            std::printf("  %-20s: %s\n", "InstallTime", formatFiletimeDate(ft).c_str());
        } else {
            std::printf("  %-20s: (not set)\n", "InstallTime");
        }
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> key;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DigitalProductId", type, key) && !key.empty())
            std::printf("  %-20s: present (%zu bytes)\n", "DigitalProductId", key.size());
        else
            std::printf("  %-20s: (not set)\n", "DigitalProductId");
    }

    {
        DWORD type = 0;
        std::vector<uint8_t> chids;
        if (regRead(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds", type, chids) && !chids.empty()) {
            const size_t chars = chids.size() / sizeof(wchar_t);
            const wchar_t* text = reinterpret_cast<const wchar_t*>(chids.data());
            int count = 0;
            std::wstring first;
            size_t pos = 0;
            while (pos < chars && text[pos] != L'\0') {
                size_t stop = pos;
                while (stop < chars && text[stop] != L'\0') ++stop;
                if (count == 0) first.assign(text + pos, stop - pos);
                ++count;
                pos = stop + 1;
            }
            if (count > 0)
                std::printf("  %-20s: %d entries (%s%s)\n", "ComputerHardwareIds", count,
                    utf8(first).c_str(), count > 1 ? ", ..." : "");
            else
                std::printf("  %-20s: (empty)\n", "ComputerHardwareIds");
        } else {
            std::printf("  %-20s: (not set)\n", "ComputerHardwareIds");
        }
    }
    // 1.77: monitor EDID serials from the registry cache.
    {
        std::vector<std::string> seenMonitors;
        for (const std::wstring& mon : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayEnum)) {
            const std::wstring monPath = std::wstring(kDisplayEnum) + L"\\" + mon;
            for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, monPath)) {
                const std::wstring dpPath = monPath + L"\\" + inst + L"\\Device Parameters";
                DWORD type = 0;
                std::vector<uint8_t> edid;
                if (!regRead(HKEY_LOCAL_MACHINE, dpPath, L"EDID", type, edid)
                    || type != REG_BINARY || !isEdidBase(edid))
                    continue;
                const std::string id = utf8(mon);
                if (std::find(seenMonitors.begin(), seenMonitors.end(), id) != seenMonitors.end()) continue;
                seenMonitors.push_back(id);
                const std::string text = edidTextSerial(edid);
                const std::string value = std::to_string(edidNumericSerial(edid))
                    + (text.empty() ? std::string() : " (" + text + ")");
                std::printf("  %-20s: %s\n", ("monitor " + id).c_str(), value.c_str());
            }
        }
    }

    wchar_t host[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, host, &size))
        std::printf("  %-20s: %s\n", "Hostname", utf8(std::wstring(host, size)).c_str());

    printSmbiosSummary();
    printVolumeSerials();
    printMacs();
}

namespace {

// Deletes a key and every child key below it, best effort. Returns the number
// of keys removed. 1.79: with dryRun it counts the keys that exist and deletes
// nothing.
int deleteKeyTree(HKEY parent, const std::wstring& path, bool dryRun = false)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(parent, path.c_str(), 0, dryRun ? KEY_READ : KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> subs;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        subs.emplace_back(name);
    }
    int removed = 0;
    for (const std::wstring& sub : subs) removed += deleteKeyTree(key, sub, dryRun);
    RegCloseKey(key);
    if (dryRun) return removed + 1;
    if (RegDeleteKeyExW(parent, path.c_str(), KEY_WOW64_64KEY, 0) == ERROR_SUCCESS) ++removed;
    return removed;
}

// Deletes every value under a key except the MRU list headers.
int clearMruValues(HKEY root, const std::wstring& path, bool dryRun = false)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, dryRun ? KEY_READ : KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        if (_wcsicmp(name, L"MRUList") == 0 || _wcsicmp(name, L"MRUListEx") == 0) continue;
        names.emplace_back(name);
    }
    int deleted = 0;
    for (const std::wstring& name : names) {
        if (dryRun) { ++deleted; continue; }
        if (RegDeleteValueW(key, name.c_str()) == ERROR_SUCCESS) ++deleted;
    }
    RegCloseKey(key);
    return deleted;
}

int clearAllValues(HKEY root, const std::wstring& path, bool dryRun = false)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, dryRun ? KEY_READ : KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        names.emplace_back(name);
    }
    int deleted = 0;
    for (const std::wstring& name : names) {
        if (dryRun) { ++deleted; continue; }
        if (RegDeleteValueW(key, name.c_str()) == ERROR_SUCCESS) ++deleted;
    }
    RegCloseKey(key);
    return deleted;
}

// 1.83: read-only count of the values under one key (for the audit trace lines).
int countRegValues(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    int count = 0;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        ++count;
    }
    RegCloseKey(key);
    return count;
}

// 1.83: "1 entry" / "N entries" for the trace notes and audit lines.
std::string entryCountText(int entries)
{
    return std::to_string(entries) + (entries == 1 ? " entry" : " entries");
}

// 1.83: read-only count of every value and subkey below one key.
int countRegTree(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    int count = 0;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        ++count;
    }
    std::vector<std::wstring> subs;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        subs.emplace_back(name);
    }
    RegCloseKey(key);
    for (const std::wstring& sub : subs) {
        ++count;
        count += countRegTree(root, path + L"\\" + sub);
    }
    return count;
}

// 1.92: count of keys in a key tree (same count deleteKeyTree reports).
int countRegKeys(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> subs;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        subs.emplace_back(name);
    }
    RegCloseKey(key);
    int count = 1;
    for (const std::wstring& sub : subs) count += countRegKeys(root, path + L"\\" + sub);
    return count;
}

// 1.84: read-only count of FileExts\*\OpenWithList values (last apps used per
// file type).
int countOpenWithListValues()
{
    const std::wstring base = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts";
    int count = 0;
    for (const std::wstring& ext : regSubkeys(HKEY_CURRENT_USER, base))
        count += countRegValues(HKEY_CURRENT_USER, base + L"\\" + ext + L"\\OpenWithList");
    return count;
}

// 1.84: clear FileExts\*\OpenWithList values. UserChoice and OpenWithProgids
// stay, so default apps keep working. 1.88: root lets the same code clean
// another user's loaded hive.
int clearOpenWithListHistory(HKEY root, bool dryRun)
{
    const std::wstring base = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts";
    int entries = 0;
    for (const std::wstring& ext : regSubkeys(root, base))
        entries += clearAllValues(root, base + L"\\" + ext + L"\\OpenWithList", dryRun);
    return entries;
}

} // namespace

namespace {

std::string trimmed(const std::string& text)
{
    size_t a = 0, b = text.size();
    while (a < b && (text[a] == ' ' || text[a] == '\0')) ++a;
    while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\0')) --b;
    return text.substr(a, b - a);
}

void addAuditEntry(std::vector<AuditEntry>& out, const std::string& label, const std::string& value)
{
    AuditEntry entry;
    entry.label = label;
    entry.value = value;
    entry.present = !value.empty();
    out.push_back(entry);
}

// 1.86: read-only count of values under every subkey of one key (BAM/DAM).
int countSubkeyValues(HKEY root, const std::wstring& path)
{
    int count = 0;
    for (const std::wstring& sub : regSubkeys(root, path))
        count += countRegValues(root, path + L"\\" + sub);
    return count;
}

// 1.86: Office MRU keys under <userRoot>\Software\Microsoft\Office\<ver>\<app>.
// Each entry is { path, tree }: tree keys are deleted, others clear values.
// 1.88: userRoot lets the same code clean another user's loaded hive.
std::vector<std::pair<std::wstring, bool>> officeMruTargets(HKEY userRoot)
{
    std::vector<std::pair<std::wstring, bool>> out;
    const std::wstring root = L"Software\\Microsoft\\Office";
    for (const std::wstring& ver : regSubkeys(userRoot, root)) {
        for (const std::wstring& app : regSubkeys(userRoot, root + L"\\" + ver)) {
            const std::wstring base = root + L"\\" + ver + L"\\" + app;
            out.push_back({ base + L"\\File MRU", false });
            out.push_back({ base + L"\\Place MRU", false });
            out.push_back({ base + L"\\Reading Locations", true });
            out.push_back({ base + L"\\Security\\Trusted Documents\\TrustRecords", false });
        }
    }
    return out;
}

} // namespace

std::vector<AuditEntry> collectAudit()
{
    std::vector<AuditEntry> out;
    auto regString = [&](const std::string& label, HKEY root, const wchar_t* path, const wchar_t* name) {
        std::wstring value;
        addAuditEntry(out, label, regReadString(root, path, name, value) ? utf8(value) : "");
    };
    regString("registry MachineGuid", HKEY_LOCAL_MACHINE, kCryptography, L"MachineGuid");
    regString("registry HwProfileGuid", HKEY_LOCAL_MACHINE, kHwProfiles, L"HwProfileGuid");
    regString("registry ProductId", HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductId");
    regString("registry Setup Pid", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup", L"Pid");
    regString("registry SQM MachineId", HKEY_LOCAL_MACHINE, kSqmClient, L"MachineId");
    regString("registry SQM MachineId (WOW64)", HKEY_LOCAL_MACHINE, kSqmClientWow, L"MachineId"); // 1.98
    regString("registry SusClientId", HKEY_LOCAL_MACHINE, kWindowsUpdate, L"SusClientId");
    regString("registry WU TraceId", HKEY_LOCAL_MACHINE, kWindowsUpdate, L"TraceId"); // 1.89
    regString("registry GDID", HKEY_CURRENT_USER, kIdentityExtended, L"LID"); // 1.91
    {
        const int gdidTokens = scanGdidTokens();
        addAuditEntry(out, "registry GDID tokens", gdidTokens > 0 ? entryCountText(gdidTokens) : "");
    }
    {
        // 1.92: GDID Property value names and the machine LID copies.
        const int gdidProps = scanGdidProperties();
        addAuditEntry(out, "registry GDID Property", gdidProps > 0 ? entryCountText(gdidProps) : "");
        addAuditEntry(out, "registry GDID machine LID", readGdidMachineLid());
    }
    {
        // 1.97: GDID ValidDeviceId copies (one id per SID, mirrored in two hives).
        const std::vector<GdidValidDeviceIdCopy> copies = gdidValidDeviceIdCopies();
        std::vector<std::string> sids;
        for (const GdidValidDeviceIdCopy& copy : copies)
            if (std::find(sids.begin(), sids.end(), copy.sid) == sids.end()) sids.push_back(copy.sid);
        addAuditEntry(out, "registry GDID ValidDeviceId", !sids.empty() ? entryCountText(static_cast<int>(sids.size())) : "");
    }
    regString("registry InstallationID", HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallationID"); // 1.92
    regString("registry NVIDIA ClientUUID", HKEY_LOCAL_MACHINE, kNvidiaGlobal, L"ClientUUID"); // 1.77
    regString("registry NVIDIA PersistenceId", HKEY_LOCAL_MACHINE, kNvidiaGlobal, L"PersistenceIdentifier");
    // 1.78: BuildGUID, NVIDIA ChipsetMatchID, GPU driver GUID, WU client ids,
    // ComputerHardwareProductId and the TPM cached ids.
    regString("registry BuildGUID", HKEY_LOCAL_MACHINE, kCurrentVersion, L"BuildGUID");
    regString("registry BuildGUID (WOW64)", HKEY_LOCAL_MACHINE, kCurrentVersionWow, L"BuildGUID"); // 1.98
    regString("registry NVIDIA ChipsetMatchID", HKEY_LOCAL_MACHINE, kNvidiaCoProc, L"ChipsetMatchID");
    {
        std::string gpuGuid;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayClass)) {
            if (sub.size() != 4) continue;
            bool digits = true;
            for (wchar_t c : sub) if (c < L'0' || c > L'9') digits = false;
            if (!digits) continue;
            std::wstring value;
            if (regReadString(HKEY_LOCAL_MACHINE, std::wstring(kDisplayClass) + L"\\" + sub, L"UserModeDriverGUID", value)) {
                gpuGuid = utf8(value);
                break;
            }
        }
        addAuditEntry(out, "registry GPU UserModeDriverGUID", gpuGuid);
    }
    {
        auto regAny = [&](const std::string& label, const wchar_t* name) {
            DWORD type = 0;
            std::vector<uint8_t> raw;
            if (!regRead(HKEY_LOCAL_MACHINE, kWindowsUpdate, name, type, raw)) {
                addAuditEntry(out, label, "");
                return;
            }
            if (type == REG_SZ || type == REG_EXPAND_SZ) {
                std::wstring text;
                if (regReadString(HKEY_LOCAL_MACHINE, kWindowsUpdate, name, text)) {
                    addAuditEntry(out, label, utf8(text));
                    return;
                }
            }
            if (type == REG_BINARY)
                addAuditEntry(out, label, std::to_string(raw.size()) + " bytes (" + hexEncode(raw).substr(0, 12) + "...)");
            else
                addAuditEntry(out, label, std::to_string(raw.size()) + " bytes");
        };
        regAny("registry WU AccountDomainSid", L"AccountDomainSid");
        regAny("registry WU PingID", L"PingID");
    }
    regString("registry ComputerHardwareProductId", HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareProductId");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kTpmWmi, L"WindowsAIKHash", type, raw) && !raw.empty())
            addAuditEntry(out, "registry TPM AIK hash", std::to_string(raw.size()) + " bytes (" + hexEncode(raw).substr(0, 12) + "...)");
        else
            addAuditEntry(out, "registry TPM AIK hash", "");
        raw.clear();
        if (regRead(HKEY_LOCAL_MACHINE, kTpmOduid, L"RandomSeed", type, raw) && !raw.empty())
            addAuditEntry(out, "registry TPM ODUID seed", std::to_string(raw.size()) + " bytes");
        else
            addAuditEntry(out, "registry TPM ODUID seed", "");
    }
    {
        const wchar_t* kDiskPeripheral = L"HARDWARE\\DESCRIPTION\\System\\MultifunctionAdapter\\0\\DiskController\\0\\DiskPeripheral";
        std::string diskId;
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kDiskPeripheral)) {
            std::wstring value;
            if (regReadString(HKEY_LOCAL_MACHINE, std::wstring(kDiskPeripheral) + L"\\" + sub, L"Identifier", value)) {
                diskId = utf8(value);
                break;
            }
        }
        addAuditEntry(out, "registry DiskPeripheral id", diskId);
    }
    // 1.80: the two BIOS date caches EAC reads, and the disk serial cache.
    regString("registry BIOS cache date", HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSReleaseDate");
    regString("registry HardwareConfig BIOS date", HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig\\Current", L"BIOSReleaseDate");
    regString("registry HardwareConfig GUID", HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig", L"LastConfig");
    // 1.81: HardwareCache (HKCU), WAT MachineId and MachineGuid.txt.
    regString("registry HardwareCache disk serial", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"HardDriveSerialNumber");
    regString("registry HardwareCache MachineGuid", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"MachineGuid");
    regString("registry HardwareCache Uuid", HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\DeveloperTools\\HardwareCache", L"Uuid");
    // 1.94: Developer Tools device id and OneDrive cached device ids.
    regString("registry DeveloperTools deviceid", HKEY_CURRENT_USER, kDeveloperTools, L"deviceid");
    regString("registry OneDrive MachineGuid", HKEY_CURRENT_USER, kOneDrive, L"MachineGuidCollection");
    // 1.98: DevDiv, Office, Blizzard Error and WMP DMR cached ids.
    regString("registry DevDiv DevMachineId", HKEY_CURRENT_USER, kDevDiv, L"DevMachineId");
    regString("registry DevDiv MachineGuid", HKEY_CURRENT_USER, kDevDivInstall, L"MachineGuid");
    regString("registry DevDiv InstallationId", HKEY_CURRENT_USER, kDevDivInstall, L"InstallationId");
    regString("registry DevDiv Installation UUID", HKEY_CURRENT_USER, kDevDivInstall, L"UUID");
    regString("registry DevDiv DriveSerial", HKEY_CURRENT_USER, kDevDivInstall, L"DriveSerialNumber");
    regString("registry Office MotherboardUUID", HKEY_CURRENT_USER, kOfficeTelemetry, L"MotherboardUUID");
    regString("registry Blizzard Error UserUUID", HKEY_CURRENT_USER, kBlizzardError, L"UserUUID");
    regString("registry WMP DMR serial", HKEY_CURRENT_USER, kMediaPlayerDmr, L"SerialNumber");
    regString("registry WMP DMR UDN", HKEY_CURRENT_USER, kMediaPlayerDmr, L"UDN");
    {
        int oneDriveIds = 0;
        for (const OneDriveIdTarget& id : kOneDriveIds) {
            std::wstring text;
            if (regReadString(HKEY_CURRENT_USER, id.path, id.name, text)) ++oneDriveIds;
        }
        addAuditEntry(out, "registry OneDrive ids", oneDriveIds > 0 ? std::to_string(oneDriveIds) + " value(s)" : "");
    }
    // 1.95: Xbox Network Device ID.
    regString("registry XboxLive DeviceId", HKEY_LOCAL_MACHINE, kXboxLive, L"DeviceId");
    // 1.96: WPP recorder trace GUIDs and the MSI cache value.
    for (const WppTraceTarget& target : kWppTraceTargets)
        regString(std::string("registry WppRecorder ") + utf8(target.label), HKEY_LOCAL_MACHINE, target.path, L"WppRecorder_TraceGuid");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kMsiDependencies, L"MSICache", type, raw) && !raw.empty())
            addAuditEntry(out, "registry MSI cache", std::to_string(raw.size()) + " bytes (" + hexEncode(raw).substr(0, 12) + "...)");
        else
            addAuditEntry(out, "registry MSI cache", "");
    }
    // 1.97: tracing GUIDs, NVIDIA installer id, BootCKCL GUID, IE and
    // DefaultProductKey ids, WMSDK ids, OneSettings deviceId and the EventLog
    // hostname mirror.
    for (const TracingGuidTarget& target : tracingGuidTargets())
        regString(std::string("registry Tracing ") + target.label, HKEY_LOCAL_MACHINE, target.path, L"Guid");
    regString("registry NVIDIA Installer SystemID", HKEY_LOCAL_MACHINE, kNvidiaInstaller, L"SystemID");
    regString("registry BootCKCL GUID", HKEY_LOCAL_MACHINE, kBootCkcl, L"GUID");
    regString("registry IE ProductId", HKEY_LOCAL_MACHINE, kIeRegistration, L"ProductId");
    regString("registry DefaultProductKey ProductId", HKEY_LOCAL_MACHINE, kDefaultProductKey, L"ProductId");
    regString("registry WMSDK UniqueID", HKEY_CURRENT_USER, kWmsdkGeneral, L"UniqueID");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_CURRENT_USER, kWmsdkGeneral, L"VolumeSerialNumber", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t n = 0;
            std::memcpy(&n, raw.data(), sizeof(n));
            addAuditEntry(out, "registry WMSDK VolumeSerial", std::to_string(n));
        } else {
            addAuditEntry(out, "registry WMSDK VolumeSerial", "");
        }
    }
    {
        // 1.98: OneSettings QueryParameters deviceid copies. The audit entry
        // keeps the first value for the shape check; the copies entry shows
        // how many keys carry it.
        const std::vector<OneSettingsDeviceIdCopy> copies = oneSettingsDeviceIdCopies();
        addAuditEntry(out, "registry OneSettings deviceId", copies.empty() ? std::string() : copies[0].value);
        addAuditEntry(out, "registry OneSettings copies", copies.empty() ? std::string() : entryCountText(static_cast<int>(copies.size())));
    }
    regString("registry EventLog LastComputerName", HKEY_LOCAL_MACHINE, kEventLogState, L"LastComputerName");
    regString("registry WAT MachineId", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows Activation Technologies\\AdminObject\\Store", L"MachineId");
    {
        std::vector<uint8_t> bytes;
        const std::string text = readFileBytes(machineGuidFilePath(), bytes) ? parseMachineGuidFile(bytes) : std::string();
        addAuditEntry(out, "file MachineGuid.txt", text);
    }
    {
        const wchar_t* kScsi = L"HARDWARE\\DEVICEMAP\\Scsi";
        for (const std::wstring& port : regSubkeys(HKEY_LOCAL_MACHINE, kScsi)) {
            const std::wstring portPath = std::wstring(kScsi) + L"\\" + port;
            std::string serial;
            for (const std::wstring& bus : regSubkeys(HKEY_LOCAL_MACHINE, portPath)) {
                const std::wstring busPath = portPath + L"\\" + bus;
                for (const std::wstring& target : regSubkeys(HKEY_LOCAL_MACHINE, busPath)) {
                    const std::wstring targetPath = busPath + L"\\" + target;
                    for (const std::wstring& lun : regSubkeys(HKEY_LOCAL_MACHINE, targetPath)) {
                        std::wstring value;
                        if (regReadString(HKEY_LOCAL_MACHINE, targetPath + L"\\" + lun, L"SerialNumber", value)) {
                            serial = utf8(value);
                            break;
                        }
                    }
                    if (!serial.empty()) break;
                }
                if (!serial.empty()) break;
            }
            if (serial.empty()) continue;
            std::string id = utf8(port);
            if (id.rfind("Scsi Port ", 0) == 0) id = id.substr(10);
            addAuditEntry(out, "registry disk serial " + id, serial);
        }
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> duid;
        if (regRead(HKEY_LOCAL_MACHINE, kTcpip6, L"Dhcpv6DUID", type, duid) && !duid.empty())
            addAuditEntry(out, "registry Dhcpv6DUID", std::to_string(duid.size()) + " bytes (" + hexEncode(duid).substr(0, 12) + "...)");
        else
            addAuditEntry(out, "registry Dhcpv6DUID", "");
    }
    regString("registry ComputerHardwareId", HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareId");
    regString("registry BIOSReleaseDate", HKEY_LOCAL_MACHINE, kSystemInformation, L"BIOSReleaseDate");
    regString("registry SystemManufacturer", HKEY_LOCAL_MACHINE, kSystemInformation, L"SystemManufacturer");
    regString("registry SystemProductName", HKEY_LOCAL_MACHINE, kSystemInformation, L"SystemProductName");
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallDate", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            uint32_t epoch = 0;
            std::memcpy(&epoch, raw.data(), sizeof(epoch));
            addAuditEntry(out, "registry InstallDate", formatEpochDate(epoch));
        } else {
            addAuditEntry(out, "registry InstallDate", "");
        }
    }
    // 1.76: InstallTime (FILETIME) and the SQM first session time must agree
    // with InstallDate.
    {
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallTime", type, raw)
            && type == REG_QWORD && raw.size() == 8) {
            uint64_t ft = 0;
            std::memcpy(&ft, raw.data(), sizeof(ft));
            addAuditEntry(out, "registry InstallTime", formatFiletimeDate(ft));
        } else {
            addAuditEntry(out, "registry InstallTime", "");
        }
        raw.clear();
        if (regRead(HKEY_LOCAL_MACHINE, kSqmClient, L"WinSqmFirstSessionStartTime", type, raw)
            && type == REG_QWORD && raw.size() == 8) {
            uint64_t ft = 0;
            std::memcpy(&ft, raw.data(), sizeof(ft));
            addAuditEntry(out, "registry SQM FirstSession", formatFiletimeDate(ft));
        } else {
            addAuditEntry(out, "registry SQM FirstSession", "");
        }
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> key;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DigitalProductId", type, key) && !key.empty())
            addAuditEntry(out, "registry DigitalProductId", std::to_string(key.size()) + " bytes (activation blob)");
        else
            addAuditEntry(out, "registry DigitalProductId", "");
    }
    {
        DWORD type = 0;
        std::vector<uint8_t> chids;
        std::string summary;
        if (regRead(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds", type, chids) && !chids.empty()) {
            const size_t chars = chids.size() / sizeof(wchar_t);
            const wchar_t* text = reinterpret_cast<const wchar_t*>(chids.data());
            int count = 0;
            std::wstring first;
            size_t pos = 0;
            while (pos < chars && text[pos] != L'\0') {
                size_t stop = pos;
                while (stop < chars && text[stop] != L'\0') ++stop;
                if (count == 0) first.assign(text + pos, stop - pos);
                ++count;
                pos = stop + 1;
            }
            if (count > 0) {
                // UUID version nibble of the first entry, i.e. char 15 of "{XXXXXXXX-XXXX-V...}".
                const std::string f = utf8(first);
                const char ver = f.size() > 15 ? f[15] : '?';
                summary = std::to_string(count) + " entries (" + f.substr(0, 9) + "..., v" + std::string(1, ver)
                    + (ver == '5' ? " shape ok" : ver == '4' ? " v4 anomaly" : " unknown shape") + ")";
            }
        }
        addAuditEntry(out, "ComputerHardwareIds", summary);
    }

    // SMBIOS cached table in the registry (what Win32_ComputerSystemProduct /
    // Win32_BaseBoard read after a reboot). Firmware-backed, so [h] would be
    // wrong: it is changed by spectre -> label starts with "smbios".
    {
        DWORD type = 0;
        std::vector<uint8_t> blob;
        if (regRead(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", type, blob) && blob.size() >= 12) {
            uint32_t length = 0;
            std::memcpy(&length, blob.data() + 4, sizeof(length));
            const size_t tableEnd = (8 + static_cast<size_t>(length) < blob.size()) ? 8 + length : blob.size();
            size_t pos = 8;
            std::string sysSerial, boardSerial, chassisSerial, uuidText, memSerial, memPart, oemStrings, biosDate;
            int memCount = 0;
            while (pos + 4 <= tableEnd) {
                const uint8_t stype = blob[pos];
                const uint8_t slen = blob[pos + 1];
                if (slen < 4 || pos + slen > tableEnd) break;
                const size_t stringsStart = pos + slen;
                size_t scan = stringsStart;
                while (scan + 1 < tableEnd && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
                const size_t next = (scan + 1 < tableEnd) ? scan + 2 : tableEnd;
                if (stype == 0 && slen > 0x08) {
                    // BIOS Information: 08 BIOS Release Date (string index).
                    biosDate = smbiosString(blob, stringsStart, next, blob[pos + 0x08]);
                } else if (stype == 1 && slen >= 0x19) {
                    sysSerial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
                    const uint8_t* u = blob.data() + pos + 0x08;
                    char uuid[64]{};
                    std::snprintf(uuid, sizeof(uuid),
                        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
                    uuidText = uuid;
                } else if (stype == 2 && slen >= 0x0F) {
                    boardSerial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
                } else if (stype == 3 && slen >= 0x0D) {
                    chassisSerial = smbiosString(blob, stringsStart, next, blob[pos + 0x07]);
                } else if (stype == 17 && slen >= 0x1B) {
                    // Memory Device: 18 Serial Number (string), 19 Asset Tag, 1A Part Number.
                    ++memCount;
                    if (memSerial.empty()) memSerial = smbiosString(blob, stringsStart, next, blob[pos + 0x18]);
                    if (memPart.empty()) memPart = smbiosString(blob, stringsStart, next, blob[pos + 0x1A]);
                } else if (stype == 11 && slen >= 0x05) {
                    // OEM Strings: 04 Count.
                    oemStrings = std::to_string(blob[pos + 0x04]) + " strings";
                }
                if (stype == 127) break;
                pos = next;
            }
            // 1.8: live firmware table (GetSystemFirmwareTable 'RSMB') vs the
            // cached registry copy. Both are read-only; a mismatch is the best
            // explanation of why a user-mode spoof still looks unchanged to WMI.
            {
                const UINT fwSize = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
                if (fwSize >= 12) {
                    std::vector<uint8_t> fw(fwSize);
                    const UINT got = GetSystemFirmwareTable('RSMB', 0, fw.data(), fwSize);
                    if (got >= 12) {
                        fw.resize(got);
                        uint32_t fl = 0;
                        std::memcpy(&fl, fw.data() + 4, sizeof(fl));
                        const size_t fend = (8 + static_cast<size_t>(fl) < fw.size()) ? 8 + fl : fw.size();
                        std::string fwUuid, fwSerial, fwBiosDate;
                        size_t fp = 8;
                        while (fp + 4 <= fend) {
                            const uint8_t st = fw[fp], sl = fw[fp + 1];
                            if (sl < 4 || fp + sl > fend) break;
                            const size_t ss = fp + sl;
                            size_t scan = ss;
                            while (scan + 1 < fend && !(fw[scan] == 0 && fw[scan + 1] == 0)) ++scan;
                            const size_t nx = (scan + 1 < fend) ? scan + 2 : fend;
                            if (st == 0 && sl > 0x08) {
                                fwBiosDate = smbiosString(fw, ss, nx, fw[fp + 0x08]);
                            } else if (st == 1 && sl >= 0x19) {
                                fwSerial = smbiosString(fw, ss, nx, fw[fp + 0x07]);
                                const uint8_t* u = fw.data() + fp + 0x08;
                                char ub[64]{};
                                std::snprintf(ub, sizeof(ub),
                                    "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                                    u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
                                fwUuid = ub;
                                break;
                            }
                            if (st == 127) break;
                            fp = nx;
                        }
                        addAuditEntry(out, "hw firmware SMBIOS UUID", fwUuid);
                        addAuditEntry(out, "hw firmware SMBIOS serial", fwSerial);
                        addAuditEntry(out, "hw firmware BIOS date", fwBiosDate);
                        if (!fwUuid.empty() && !uuidText.empty() && fwUuid != uuidText)
                            addAuditEntry(out, "smbios cache vs firmware", "DIFFERS (cache " + uuidText + " vs fw " + fwUuid + ")");
                        else if (!fwUuid.empty() && fwUuid == uuidText)
                            addAuditEntry(out, "smbios cache vs firmware", "same");
                    }
                }
            }
            addAuditEntry(out, "smbios System UUID", uuidText);
            addAuditEntry(out, "smbios System serial", sysSerial);
            addAuditEntry(out, "smbios Baseboard serial", boardSerial);
            addAuditEntry(out, "smbios Chassis serial", chassisSerial);
            addAuditEntry(out, "smbios Memory serial", memSerial);
            addAuditEntry(out, "smbios Memory part", memPart);
            addAuditEntry(out, "smbios OEM strings", oemStrings);
            addAuditEntry(out, "smbios BIOS release date", biosDate);
        } else {
            addAuditEntry(out, "smbios System UUID", "");
            addAuditEntry(out, "smbios System serial", "");
            addAuditEntry(out, "smbios Baseboard serial", "");
            addAuditEntry(out, "smbios Chassis serial", "");
            addAuditEntry(out, "smbios Memory serial", "");
            addAuditEntry(out, "smbios Memory part", "");
            addAuditEntry(out, "smbios OEM strings", "");
            addAuditEntry(out, "smbios BIOS release date", "");
        }
    }

    // 1.77: monitor EDID serial in the registry cache. One entry per monitor
    // model (the same monitor can appear under two instance keys).
    {
        std::vector<std::string> seenMonitors;
        for (const std::wstring& mon : regSubkeys(HKEY_LOCAL_MACHINE, kDisplayEnum)) {
            const std::wstring monPath = std::wstring(kDisplayEnum) + L"\\" + mon;
            for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, monPath)) {
                const std::wstring dpPath = monPath + L"\\" + inst + L"\\Device Parameters";
                DWORD type = 0;
                std::vector<uint8_t> edid;
                if (!regRead(HKEY_LOCAL_MACHINE, dpPath, L"EDID", type, edid)
                    || type != REG_BINARY || !isEdidBase(edid))
                    continue;
                const std::string id = utf8(mon);
                if (std::find(seenMonitors.begin(), seenMonitors.end(), id) != seenMonitors.end()) continue;
                seenMonitors.push_back(id);
                const uint32_t serial = edidNumericSerial(edid);
                const std::string text = edidTextSerial(edid);
                addAuditEntry(out, "monitor EDID " + id, std::to_string(serial)
                    + (text.empty() ? std::string() : " (" + text + ")"));
            }
        }
    }

    // Volume serials (boot sector, read-only) + physical disk storage
    // descriptor (vendor / product / revision). The storage descriptor comes
    // from the drive firmware and is what kernel spoofers filter. 1.87: shows
    // the filesystem and the cached serial next to the raw one.
    {
        const DWORD mask = GetLogicalDrives();
        for (wchar_t letter = L'C'; letter <= L'Z'; ++letter) {
            if ((mask & (1u << (letter - L'A'))) == 0) continue;
            const std::wstring root = std::wstring(1, letter) + L":\\";
            if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
            VolumeInfo info;
            std::string error;
            const bool hasRaw = readVolumeInfo(letter, info, error);
            DWORD cachedSerial = 0;
            const bool hasCached = GetVolumeInformationW(root.c_str(), nullptr, 0, &cachedSerial,
                nullptr, nullptr, nullptr, 0) != FALSE;
            const std::string value = volumeAuditText(hasRaw, info.serial, info.fs, hasCached, cachedSerial);
            addAuditEntry(out, std::string("Volume ") + static_cast<char>(letter) + ":", value);
        }
    }

    // Hardware/firmware identifiers read straight from the OS. spectre in user
    // mode never changes these; kernel/EFI spoofers (btbd/hwid, mutante,
    // negativespoofer, EASY-HWID-SPOOFER) hook or patch these layers instead.
    {
        // Physical disk serial + storage descriptor via read-only IOCTLs.
        for (int disk = 0; disk < 8; ++disk) {
            const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(disk);
            HANDLE handle = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                OPEN_EXISTING, 0, nullptr);
            if (handle == INVALID_HANDLE_VALUE) continue;
            std::vector<uint8_t> buffer(1024, 0);
            DWORD returned = 0;
            if (DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, nullptr, 0, buffer.data(),
                    static_cast<DWORD>(buffer.size()), &returned, nullptr)
                && returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                STORAGE_DEVICE_DESCRIPTOR desc{};
                std::memcpy(&desc, buffer.data(), sizeof(desc));
                auto copyField = [&](DWORD offset) {
                    std::string out;
                    if (offset == 0 || offset >= returned) return out;
                    size_t end = offset;
                    while (end < returned && buffer[end] != 0) ++end;
                    out.assign(reinterpret_cast<const char*>(buffer.data() + offset), end - offset);
                    return out;
                };
                const std::string label = storageDeviceLabel(copyField(desc.VendorIdOffset),
                    copyField(desc.ProductIdOffset), copyField(desc.ProductRevisionOffset));
                if (!label.empty()) addAuditEntry(out, "disk" + std::to_string(disk) + " storage", label);
                if (desc.SerialNumberOffset && desc.SerialNumberOffset < returned) {
                    const std::string serial = copyField(desc.SerialNumberOffset);
                    if (!serial.empty()) addAuditEntry(out, "disk" + std::to_string(disk) + " serial", serial);
                }
            }
            CloseHandle(handle);
        }
        // USBSTOR device serials (disk & usb, kernel spoofers hook this key/IOCTL).
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE,
                 L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR")) {
            if (sub.rfind(L"Disk&Ven_", 0) != 0) continue;
            const std::wstring path = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\") + sub;
            for (const std::wstring& instance : regSubkeys(HKEY_LOCAL_MACHINE, path)) {
                std::wstring friendly;
                if (regReadString(HKEY_LOCAL_MACHINE, path + L"\\" + instance, L"FriendlyName", friendly))
                    addAuditEntry(out, "hw USB disk", utf8(friendly));
                else
                    addAuditEntry(out, "hw USB disk", utf8(sub));
            }
        }
        // SMBIOS BIOS vendor/version (type 0) is firmware-backed; read from cache.
        DWORD type = 0;
        std::vector<uint8_t> blob;
        if (regRead(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", type, blob) && blob.size() >= 12) {
            uint32_t length = 0;
            std::memcpy(&length, blob.data() + 4, sizeof(length));
            const size_t tableEnd = (8 + static_cast<size_t>(length) < blob.size()) ? 8 + length : blob.size();
            size_t pos = 8;
            while (pos + 4 <= tableEnd) {
                const uint8_t stype = blob[pos];
                const uint8_t slen = blob[pos + 1];
                if (slen < 4 || pos + slen > tableEnd) break;
                const size_t stringsStart = pos + slen;
                size_t scan = stringsStart;
                while (scan + 1 < tableEnd && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
                const size_t next = (scan + 1 < tableEnd) ? scan + 2 : tableEnd;
                if (stype == 0 && slen >= 0x12) {
                    const std::string vendor = smbiosString(blob, stringsStart, next, blob[pos + 0x04]);
                    const std::string version = smbiosString(blob, stringsStart, next, blob[pos + 0x05]);
                    std::string bios = vendor;
                    if (!version.empty()) { if (!bios.empty()) bios += ' '; bios += version; }
                    addAuditEntry(out, "hw BIOS", bios);
                    break;
                }
                if (stype == 127) break;
                pos = next;
            }
        }
    }

    // MAC overrides per NIC class key.
    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
        if (sub.size() != 4) continue;
        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
        std::wstring desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, path, L"DriverDesc", desc)) continue;
        std::wstring override;
        const bool hasOverride = regReadString(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", override);
        addAuditEntry(out, "NIC " + utf8(desc), hasOverride ? macWithColons(utf8(override)) : "(hardware MAC)");
    }

    wchar_t host[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, host, &size))
        addAuditEntry(out, "Hostname", utf8(std::wstring(host, size)));

    // 1.10: Easy Anti-Cheat (EOS) on-disk and registry trace artifacts
    // (docs/EAC-RESEARCH.md, sources pinned in jhon2f/fortnite-ac-reversal
    // docs/58_cleaner_ban_traces.md). Read-only: presence and size only.
    {
        const std::wstring eacRoot = L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS";
        // 1.85: count values and subkeys, not only subkeys. The EOS key holds
        // its state in values (ProductsInstalled, ErrRpt_*).
        const int eacEntries = countRegTree(HKEY_LOCAL_MACHINE, eacRoot);
        addAuditEntry(out, "trace EAC registry", eacEntries > 0 ? entryCountText(eacEntries) : "");
        struct ValueProbe { const char* label; const wchar_t* path; const wchar_t* name; const wchar_t* altPath; };
        const ValueProbe probes[] = {
            { "trace EAC ErrRpt_LastInitTime", L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS", L"ErrRpt_LastInitTime", nullptr },
            { "trace EAC ProductsInstalled", L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS", L"ProductsInstalled", nullptr },
            // 1.85: the live attestation state is under the service key; the
            // software key is the old location and stays as a fallback.
            { "trace EAC QuoteKeyStatus", L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation", L"QuoteKeyStatus", L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS\\Attestation" },
            { "trace EAC QuoteKeyStatusCode", L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation", L"QuoteKeyStatusCode", L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS\\Attestation" },
            { "trace EAC TPM quote key", L"SYSTEM\\CurrentControlSet\\Services\\Tpm\\PlatformQuoteKeys", L"EacQuoteKey", nullptr },
        };
        for (const ValueProbe& probe : probes) {
            DWORD type = 0;
            std::vector<uint8_t> data;
            std::string value;
            const wchar_t* usedPath = probe.path;
            bool found = regRead(HKEY_LOCAL_MACHINE, probe.path, probe.name, type, data) && !data.empty();
            if (!found && probe.altPath) {
                type = 0;
                data.clear();
                usedPath = probe.altPath;
                found = regRead(HKEY_LOCAL_MACHINE, probe.altPath, probe.name, type, data) && !data.empty();
            }
            if (found) {
                if (type == REG_DWORD && data.size() == 4) {
                    uint32_t n = 0;
                    std::memcpy(&n, data.data(), sizeof(n));
                    value = std::to_string(n);
                } else if (type == REG_QWORD && data.size() == 8) {
                    uint64_t n = 0;
                    std::memcpy(&n, data.data(), sizeof(n));
                    char buf[32]{};
                    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(n));
                    value = buf;
                } else if (type == REG_SZ || type == REG_MULTI_SZ) {
                    std::wstring text;
                    if (regReadString(HKEY_LOCAL_MACHINE, usedPath, probe.name, text)) value = utf8(text);
                }
                if (value.empty()) value = std::to_string(data.size()) + " bytes";
            }
            addAuditEntry(out, probe.label, value);
        }
        // 1.85: service-local attestation state and the classic EAC keys.
        const int eacAttestation = countRegTree(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation");
        addAuditEntry(out, "trace EAC service attestation", eacAttestation > 0 ? entryCountText(eacAttestation) : "");
        const int eacClassic = countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat")
            + countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat")
            + countRegTree(HKEY_CURRENT_USER, L"Software\\EasyAntiCheat");
        addAuditEntry(out, "trace EAC classic registry", eacClassic > 0 ? entryCountText(eacClassic) : "");
        auto envDir = [](const wchar_t* name) {
            wchar_t buffer[MAX_PATH]{};
            const DWORD n = GetEnvironmentVariableW(name, buffer, MAX_PATH);
            return n ? std::wstring(buffer, n) : std::wstring();
        };
        struct DirProbe { const char* label; std::wstring path; };
        const std::wstring local = envDir(L"LOCALAPPDATA");
        const std::wstring appdata = envDir(L"APPDATA");
        const std::wstring programData = envDir(L"ProgramData");
        std::vector<DirProbe> dirs = {
            { "trace EAC logs", L"C:\\ProgramData\\Epic\\EasyAntiCheat\\Logs" },
            { "trace Fortnite logs", local + L"\\FortniteGame\\Saved\\Logs" },
            { "trace Fortnite crashes", local + L"\\FortniteGame\\Saved\\Crashes" },
            // 1.94: EAC roaming cache and PCA launch logs.
            { "trace EAC roaming cache", appdata + L"\\EasyAntiCheat" },
            { "trace PCA logs", L"C:\\Windows\\appcompat\\pca" },
            // 1.91: Roblox client logs.
            { "trace Roblox logs", local + L"\\Roblox\\logs" },
            // 1.92: TokenBroker cache, Discord logs and Epic crash reports.
            { "trace TokenBroker cache", local + L"\\Microsoft\\TokenBroker\\Cache" },
            { "trace Discord logs", appdata + L"\\Discord\\logs" },
            { "trace Epic crashes", local + L"\\EpicGamesLauncher\\Saved\\Crashes" },
            // 1.93: WDI, USO, Delivery Optimization, WinSAT and Vanguard logs.
            { "trace WDI logs", L"C:\\Windows\\System32\\WDI" },
            { "trace USO logs", L"C:\\ProgramData\\USOShared\\Logs" },
            { "trace Delivery Optimization", L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization" },
            { "trace WinSAT", L"C:\\Windows\\Performance\\WinSAT\\DataStore" },
            { "trace Vanguard logs", L"C:\\Program Files\\Riot Vanguard\\Logs" },
            { "trace PowerShell history", appdata + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt" },
            { "trace setupapi log", L"C:\\Windows\\INF\\setupapi.dev.log" },
            // 1.90: offline setup log and UPnP device cache.
            { "trace setupapi offline", L"C:\\Windows\\INF\\setupapi.offline.log" },
            { "trace WER machine reports", L"C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive" },
            // 1.83: more trace sources that --clean removes.
            { "trace WER temp", L"C:\\ProgramData\\Microsoft\\Windows\\WER\\Temp" },
            { "trace LiveKernelReports", L"C:\\Windows\\LiveKernelReports" },
            { "trace ETLLogs", L"C:\\ProgramData\\Microsoft\\Diagnosis\\ETLLogs" },
            { "trace RecentFileCache", L"C:\\Windows\\AppCompat\\Programs\\RecentFileCache.bcf" },
            { "trace ActivityHistory", local + L"\\ConnectedDevicesPlatform" },
            { "trace IconCache", local + L"\\IconCache.db" },
            // 1.85: icon cache DBs and the kernel memory dump.
            { "trace Windows Caches", local + L"\\Microsoft\\Windows\\Caches" },
            { "trace Memory dump", L"C:\\Windows\\MEMORY.DMP" },
            { "trace CBS logs", L"C:\\Windows\\Logs\\CBS" },
            { "trace Notifications", local + L"\\Microsoft\\Windows\\Notifications" },
            { "trace History", local + L"\\Microsoft\\Windows\\History" },
            // 1.84: boot logs, update logs, setup logs and service profile traces.
            { "trace MeasuredBoot", L"C:\\Windows\\Logs\\MeasuredBoot" },
            { "trace WindowsUpdate logs", L"C:\\Windows\\Logs\\WindowsUpdate" },
            { "trace waasmedic logs", L"C:\\Windows\\Logs\\waasmedic" },
            { "trace SIH logs", L"C:\\Windows\\Logs\\SIH" },
            { "trace NetSetup logs", L"C:\\Windows\\Logs\\NetSetup" },
            { "trace WinREAgent logs", L"C:\\Windows\\Logs\\WinREAgent" },
            { "trace DISM logs", L"C:\\Windows\\Logs\\DISM" },
            { "trace MoSetup logs", L"C:\\Windows\\Logs\\MoSetup" },
            { "trace Panther logs", L"C:\\Windows\\Panther" },
            { "trace System32 logs", L"C:\\Windows\\System32\\LogFiles" },
            { "trace Diagnosis temp", L"C:\\ProgramData\\Microsoft\\Diagnosis\\Temp" },
            // 1.88: WMI trace logs and the machine-wide icon cache DBs.
            { "trace WMI logs", L"C:\\Windows\\System32\\LogFiles\\WMI" },
            { "trace ProgramData caches", L"C:\\ProgramData\\Microsoft\\Windows\\Caches" },
        };
        auto countFilesIn = [](const std::wstring& path) -> int {
            const DWORD attrs = GetFileAttributesW(path.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) return -1;
            if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return 1;
            int files = 0;
            std::error_code ec;
            std::filesystem::recursive_directory_iterator it(std::filesystem::path(path),
                std::filesystem::directory_options::skip_permission_denied, ec);
            const std::filesystem::recursive_directory_iterator end;
            for (; it != end && !ec && files < 10000; it.increment(ec))
                if (it->is_regular_file(ec)) ++files;
            return files;
        };
        auto fileCountText = [](int files) {
            return files > 0 ? std::to_string(files) + (files == 1 ? " file" : " files") : std::string();
        };
        for (const DirProbe& probe : dirs) {
            if (probe.path.size() <= 12) continue;
            addAuditEntry(out, probe.label, fileCountText(countFilesIn(probe.path)));
        }
        // 1.92: game crash reports and logs (Activision, VALORANT).
        {
            auto addCount = [](int& total, int n) { if (n > 0) total += n; };
            // 1.94: all Activision crash_reports folders (Call of Duty, MWIII, bootstrapper).
            int activision = 0;
            for (const std::string& dir : activisionCrashDirs(utf8(local)))
                addCount(activision, countFilesIn(widen(dir)));
            addAuditEntry(out, "trace Activision crashes", fileCountText(activision));
            int valorant = 0;
            for (const wchar_t* sub : { L"\\VALORANT\\Saved\\Logs", L"\\VALORANT\\Saved\\Crashes" }) {
                addCount(valorant, countFilesIn(local + sub));
            }
            addAuditEntry(out, "trace VALORANT logs", fileCountText(valorant));
            // 1.93: BattlEye logs (local and ProgramData).
            int battlEye = 0;
            addCount(battlEye, countFilesIn(local + L"\\BattlEye"));
            addCount(battlEye, countFilesIn(L"C:\\ProgramData\\BattlEye"));
            addAuditEntry(out, "trace BattlEye logs", fileCountText(battlEye));
            // 1.94: EAC ProgramData / local folders (classic + EOS), Fortnite
            // webcache_* folders and the CryptnetUrlCache of all profiles.
            int eacProgramData = 0;
            addCount(eacProgramData, countFilesIn(L"C:\\ProgramData\\EasyAntiCheat"));
            addCount(eacProgramData, countFilesIn(L"C:\\ProgramData\\EasyAntiCheat_EOS"));
            addAuditEntry(out, "trace EAC ProgramData", fileCountText(eacProgramData));
            int eacLocal = 0;
            addCount(eacLocal, countFilesIn(local + L"\\EasyAntiCheat_EOS"));
            addCount(eacLocal, countFilesIn(local + L"\\EasyAntiCheat"));
            addAuditEntry(out, "trace EAC local cache", fileCountText(eacLocal));
            int fortniteWeb = 0;
            for (const std::string& dir : fortniteWebCacheDirs(utf8(local) + "\\FortniteGame\\Saved"))
                addCount(fortniteWeb, countFilesIn(widen(dir)));
            addAuditEntry(out, "trace Fortnite webcache", fileCountText(fortniteWeb));
            int cryptnet = 0;
            const std::wstring localLow = widen(localLowFromLocal(utf8(local)));
            if (!localLow.empty()) addCount(cryptnet, countFilesIn(localLow + L"\\Microsoft\\CryptnetUrlCache"));
            addCount(cryptnet, countFilesIn(L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
            addCount(cryptnet, countFilesIn(L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
            addCount(cryptnet, countFilesIn(L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
            // 1.95: SysWOW64 Cryptnet cache.
            addCount(cryptnet, countFilesIn(L"C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
            addAuditEntry(out, "trace Cryptnet cache", fileCountText(cryptnet));
            // 1.95: EA Javelin cache + installer tool and crash dumps.
            int eaAc = 0;
            addCount(eaAc, countFilesIn(appdata + L"\\EA\\AC"));
            addCount(eaAc, countFilesIn(appdata + L"\\EAAntiCheat.Installer.Tool"));
            addAuditEntry(out, "trace EA AC cache", fileCountText(eaAc));
            int eaCrashes = 0;
            addCount(eaCrashes, countFilesIn(L"C:\\ProgramData\\eaanticheat\\Crashdumps"));
            addAuditEntry(out, "trace EA AC crashes", fileCountText(eaCrashes));
            // 1.95: Epic device id cache (scan), Epic caches, Fortnite crash config,
            // CrashReportClient logs, Xbox caches, OneDrive logs, Battle.net Agent
            // logs and the Diagnosis store.
            int epicDevice = 0;
            for (const std::string& dir : epicDeviceIdCacheDirs(utf8(local)))
                addCount(epicDevice, countFilesIn(widen(dir)));
            addAuditEntry(out, "trace Epic device id cache", fileCountText(epicDevice));
            int epicCache = 0;
            for (const std::string& dir : epicWebCacheDirs(utf8(local)))
                addCount(epicCache, countFilesIn(widen(dir)));
            addCount(epicCache, countFilesIn(local + L"\\EpicGamesLauncher\\Saved\\HardwareSurvey"));
            addCount(epicCache, countFilesIn(local + L"\\EpicGamesLauncher\\Saved\\Config\\CrashReportClient"));
            addCount(epicCache, countFilesIn(local + L"\\EpicGamesLauncher\\HiddenWebhelperCache"));
            addCount(epicCache, countFilesIn(L"C:\\ProgramData\\Epic\\SocialBackendCache"));
            addAuditEntry(out, "trace Epic caches", fileCountText(epicCache));
            int fortniteConfig = 0;
            addCount(fortniteConfig, countFilesIn(local + L"\\FortniteGame\\Saved\\Config\\CrashReportClient"));
            addAuditEntry(out, "trace Fortnite config", fileCountText(fortniteConfig));
            int crashReportClient = 0;
            addCount(crashReportClient, countFilesIn(local + L"\\CrashReportClient\\Saved\\Logs"));
            addAuditEntry(out, "trace CrashReportClient logs", fileCountText(crashReportClient));
            int xbox = 0;
            for (const std::string& dir : xboxCacheDirs(utf8(local)))
                addCount(xbox, countFilesIn(widen(dir)));
            addCount(xbox, countFilesIn(L"C:\\ProgramData\\Microsoft\\XboxLive\\NSALCache"));
            addAuditEntry(out, "trace Xbox caches", fileCountText(xbox));
            int oneDriveLogs = 0;
            addCount(oneDriveLogs, countFilesIn(local + L"\\Microsoft\\OneDrive\\logs"));
            addCount(oneDriveLogs, countFilesIn(local + L"\\Microsoft\\OneDrive\\setup\\logs"));
            addCount(oneDriveLogs, countFilesIn(L"C:\\Windows\\System32\\LogFiles\\CloudFiles"));
            addAuditEntry(out, "trace OneDrive logs", fileCountText(oneDriveLogs));
            int battleLogs = 0;
            for (const std::string& dir : battleNetAgentLogDirs(utf8(programData)))
                addCount(battleLogs, countFilesIn(widen(dir)));
            addAuditEntry(out, "trace Battle.net logs", fileCountText(battleLogs));
            int diagFiles = 0;
            uint64_t diagBytes = 0;
            for (const std::string& file : diagnosisStoreFiles(utf8(programData))) {
                std::error_code fileEc;
                if (!std::filesystem::is_regular_file(std::filesystem::path(widen(file)), fileEc)) continue;
                ++diagFiles;
                std::error_code sizeEc;
                const auto fileBytes = std::filesystem::file_size(std::filesystem::path(widen(file)), sizeEc);
                if (!sizeEc) diagBytes += fileBytes;
            }
            addAuditEntry(out, "trace Diagnosis store", traceSizeText(diagFiles, diagBytes));
        }
        // 1.84: NVIDIA telemetry, service profile traces and the Recycle Bin.
        {
            const wchar_t* nvidiaDirs[] = {
                L"C:\\ProgramData\\NVIDIA Corporation\\NvTelemetry",
                L"C:\\ProgramData\\NVIDIA Corporation\\DisplayDriverRAS",
                L"C:\\ProgramData\\NVIDIA Corporation\\GameSessionTelemetry",
                L"C:\\ProgramData\\NVIDIA Corporation\\FrameViewSDK",
                L"C:\\ProgramData\\NVIDIA Corporation\\GfnRuntimeSdk",
                // 1.86: NVIDIA App logs and session logs.
                L"C:\\ProgramData\\NVIDIA Corporation\\NVIDIA App\\Logs",
                L"C:\\ProgramData\\NVIDIA Corporation\\NVIDIA App\\SessionLogs",
            };
            int nvidia = 0;
            for (const wchar_t* dir : nvidiaDirs) {
                const int n = countFilesIn(dir);
                if (n > 0) nvidia += n;
            }
            addAuditEntry(out, "trace NVIDIA telemetry", fileCountText(nvidia));
            // 1.88: GPU shader caches (NVIDIA, AMD, Intel).
            int shader = 0;
            for (const wchar_t* sub : { L"\\NVIDIA\\DXCache", L"\\NVIDIA\\GLCache", L"\\NVIDIA\\NV_Cache",
                    L"\\AMD\\DxCache", L"\\AMD\\GLCache", L"\\Intel\\ShaderCache" }) {
                const int n = countFilesIn(local + sub);
                if (n > 0) shader += n;
            }
            addAuditEntry(out, "trace shader caches", fileCountText(shader));
            // 1.90: browser caches (Edge, Chrome, Brave, Opera, Firefox) and
            // Firefox crash dumps.
            int browser = 0;
            for (const std::string& dir : browserCacheDirs(utf8(local), utf8(appdata))) {
                const int n = countFilesIn(widen(dir));
                if (n > 0) browser += n;
            }
            addAuditEntry(out, "trace browser caches", fileCountText(browser));
            // 1.91: launcher web caches and logs (Steam, Battle.net, EA, Origin,
            // GOG, Rockstar, Xbox app, Ubisoft).
            int launcherWeb = 0;
            for (const std::string& dir : launcherWebCacheDirs(utf8(local), utf8(appdata))) {
                const int n = countFilesIn(widen(dir));
                if (n > 0) launcherWeb += n;
            }
            addAuditEntry(out, "trace launcher web caches", fileCountText(launcherWeb));
            int firefoxCrashes = 0;
            for (const std::string& dir : firefoxCrashDirs(utf8(appdata))) {
                const int n = countFilesIn(widen(dir));
                if (n > 0) firefoxCrashes += n;
            }
            addAuditEntry(out, "trace Firefox crashes", fileCountText(firefoxCrashes));
            const wchar_t* serviceDirs[] = {
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Notifications",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\History",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\D3DSCache",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Temp",
                // 1.85: service profile activity history, icon caches and IE cache.
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Caches",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCache",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\ConnectedDevicesPlatform",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\History",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\History",
                // 1.86: LocalService icon cache.
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Caches",
                // 1.88: more service profile traces.
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Temp",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WebCache",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCookies",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WER",
                L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Explorer",
                L"C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Local\\Temp",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\WebCache",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Notifications",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\CrashDumps",
                L"C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\D3DSCache",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\WebCache",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Notifications",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\CrashDumps",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\D3DSCache",
                L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Caches",
            };
            int service = 0;
            for (const wchar_t* dir : serviceDirs) {
                const int n = countFilesIn(dir);
                if (n > 0) service += n;
            }
            addAuditEntry(out, "trace service profile", fileCountText(service));
            const int bin = countFilesIn(L"C:\\$Recycle.Bin");
            addAuditEntry(out, "trace Recycle Bin", fileCountText(bin > 0 ? bin : 0));
        }
        // 1.82: registry trace sources that --clean removes.
        // 1.83: MuiCache, ShellBags, AppCompatFlags and Jump Lists.
        {
            const int compat = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store");
            addAuditEntry(out, "trace Compatibility Assistant", compat > 0 ? entryCountText(compat) : "");
            DWORD type = 0;
            std::vector<uint8_t> blob;
            if (regRead(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
                    L"AppCompatCache", type, blob) && !blob.empty())
                addAuditEntry(out, "trace ShimCache", std::to_string(blob.size()) + " bytes");
            else
                addAuditEntry(out, "trace ShimCache", "");
            std::string usnError;
            const wchar_t sys = systemVolumeLetter();
            if (deleteUsnJournal(sys, true, usnError))
                addAuditEntry(out, "trace USN journal", std::string("active on ") + static_cast<char>(sys) + ":");
            else
                addAuditEntry(out, "trace USN journal", "");
            const int mui = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache");
            addAuditEntry(out, "trace MuiCache", mui > 0 ? entryCountText(mui) : "");
            const int bags = countRegTree(HKEY_CURRENT_USER, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU")
                + countRegTree(HKEY_CURRENT_USER, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags")
                + countRegTree(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\Shell\\BagMRU")
                + countRegTree(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\Shell\\Bags")
                + countRegTree(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU")
                + countRegTree(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags");
            addAuditEntry(out, "trace ShellBags", bags > 0 ? entryCountText(bags) : "");
            const int appcompat = countRegValues(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted")
                + countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom")
                + countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\InstalledSDB");
            addAuditEntry(out, "trace AppCompatFlags", appcompat > 0 ? entryCountText(appcompat) : "");
            const int jumpAuto = countFilesIn(appdata + L"\\Microsoft\\Windows\\Recent\\AutomaticDestinations");
            const int jumpCustom = countFilesIn(appdata + L"\\Microsoft\\Windows\\Recent\\CustomDestinations");
            const int jump = (jumpAuto > 0 ? jumpAuto : 0) + (jumpCustom > 0 ? jumpCustom : 0);
            addAuditEntry(out, "trace Jump Lists", fileCountText(jump));
            // 1.84: Taskband, FileExts, Search history, GameDVR, compat layers
            // and the DiagTrack event log state.
            const int taskband = countRegValues(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband")
                + countRegValues(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband\\AuxilliaryPins");
            addAuditEntry(out, "trace Taskband", taskband > 0 ? entryCountText(taskband) : "");
            const int openWith = countOpenWithListValues();
            addAuditEntry(out, "trace FileExts OpenWithList", openWith > 0 ? entryCountText(openWith) : "");
            const int searchHistory = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\JumplistData");
            addAuditEntry(out, "trace Search history", searchHistory > 0 ? entryCountText(searchHistory) : "");
            DWORD gameType = 0;
            std::vector<uint8_t> gameData;
            int gameDvr = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR\\Debug");
            if (regRead(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR",
                    L"LastGameActivity", gameType, gameData))
                ++gameDvr;
            addAuditEntry(out, "trace GameDVR", gameDvr > 0 ? entryCountText(gameDvr) : "");
            const int layers = countRegValues(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers")
                + countRegValues(HKEY_LOCAL_MACHINE,
                    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers");
            addAuditEntry(out, "trace AppCompatFlags Layers", layers > 0 ? entryCountText(layers) : "");
            const int diagEventLog = countRegValues(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack\\SevilleEventlogManager");
            addAuditEntry(out, "trace DiagTrack event log state", diagEventLog > 0 ? entryCountText(diagEventLog) : "");
            // 1.86: BAM/DAM, app toasts, Office MRU, portable devices, ReadyBoost,
            // Search recent apps, StreamMRU and Explorer startup logs.
            const int bam = countSubkeyValues(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings")
                + countSubkeyValues(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings")
                + countSubkeyValues(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings")
                + countSubkeyValues(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings");
            addAuditEntry(out, "trace BAM", bam > 0 ? entryCountText(bam) : "");
            const int toasts = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts");
            addAuditEntry(out, "trace ApplicationAssociationToasts", toasts > 0 ? entryCountText(toasts) : "");
            int office = 0;
            for (const auto& target : officeMruTargets(HKEY_CURRENT_USER)) {
                office += target.second ? countRegTree(HKEY_CURRENT_USER, target.first)
                                        : countRegValues(HKEY_CURRENT_USER, target.first);
            }
            addAuditEntry(out, "trace Office MRU", office > 0 ? entryCountText(office) : "");
            const int wpd = countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices");
            addAuditEntry(out, "trace Portable devices", wpd > 0 ? entryCountText(wpd) : "");
            const int emd = countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt");
            addAuditEntry(out, "trace ReadyBoost history", emd > 0 ? entryCountText(emd) : "");
            const int recentApps = countRegTree(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps");
            addAuditEntry(out, "trace Search recent apps", recentApps > 0 ? entryCountText(recentApps) : "");
            const int streamMru = countRegValues(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StreamMRU");
            addAuditEntry(out, "trace StreamMRU", streamMru > 0 ? entryCountText(streamMru) : "");
            // 1.88: autoplay handler history and the tray icon cache.
            const int autoplay = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers\\UserChosenExecuteHandlers");
            addAuditEntry(out, "trace Autoplay handlers", autoplay > 0 ? entryCountText(autoplay) : "");
            const int trayNotify = countRegValues(HKEY_CURRENT_USER,
                L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TrayNotify");
            addAuditEntry(out, "trace TrayNotify", trayNotify > 0 ? entryCountText(trayNotify) : "");
            int startupLogs = 0;
            {
                std::error_code ec;
                const std::filesystem::path dir = std::filesystem::path(local + L"\\Microsoft\\Windows\\Explorer");
                if (std::filesystem::exists(dir, ec)) {
                    for (const auto& entry : std::filesystem::directory_iterator(dir,
                            std::filesystem::directory_options::skip_permission_denied, ec)) {
                        const std::wstring name = entry.path().filename().wstring();
                        if (name.rfind(L"ExplorerStartupLog", 0) == 0 && entry.path().extension() == L".etl") ++startupLogs;
                    }
                }
            }
            addAuditEntry(out, "trace Explorer startup logs", fileCountText(startupLogs));
            // 1.87: monitor display cache and other user profiles.
            int displayEntries = 0;
            for (const std::wstring& path : displayCacheTargets())
                displayEntries += countRegTree(HKEY_LOCAL_MACHINE, path);
            addAuditEntry(out, "trace Display cache", displayEntries > 0 ? entryCountText(displayEntries) : "");
            {
                wchar_t userBuf[256]{};
                const DWORD userLen = GetEnvironmentVariableW(L"USERNAME", userBuf, 256);
                const std::string currentUser = userLen ? utf8(std::wstring(userBuf, userLen)) : std::string();
                wchar_t profileBuf[MAX_PATH]{};
                const DWORD profileLen = GetEnvironmentVariableW(L"USERPROFILE", profileBuf, MAX_PATH);
                const std::string usersRoot = usersRootFromProfile(profileLen ? utf8(std::wstring(profileBuf, profileLen)) : std::string());
                const std::vector<std::string> profiles = otherUserProfileDirs(usersRoot, currentUser);
                int otherFiles = 0;
                int otherHives = 0;
                for (const std::string& profile : profiles) {
                    const int temp = countFilesIn(std::wstring(widen(profile)) + L"\\AppData\\Local\\Temp");
                    const int recent = countFilesIn(std::wstring(widen(profile)) + L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent");
                    if (temp > 0) otherFiles += temp;
                    if (recent > 0) otherFiles += recent;
                    std::error_code hiveEc;
                    if (std::filesystem::is_regular_file(std::filesystem::path(widen(otherUserHivePath(profile))), hiveEc))
                        ++otherHives;
                }
                std::string value;
                if (!profiles.empty()) {
                    value = std::to_string(profiles.size()) + (profiles.size() == 1 ? " profile" : " profiles");
                    if (otherFiles > 0) value += ", " + std::to_string(otherFiles) + (otherFiles == 1 ? " file" : " files");
                }
                addAuditEntry(out, "trace other users", value);
                addAuditEntry(out, "trace other user hives", otherHives > 0
                    ? std::to_string(otherHives) + (otherHives == 1 ? " hive" : " hives") : "");
            }
            // 1.89: Windows Update ids, Windows Update download cache, old USB
            // device history and the locked traces (Amcache, SRUM).
            {
                int wuIds = 0;
                for (const wchar_t* name : { L"SusClientId", L"SusClientIdValidation", L"TraceId" }) {
                    DWORD wuType = 0;
                    std::vector<uint8_t> wuData;
                    if (regRead(HKEY_LOCAL_MACHINE, kWindowsUpdate, name, wuType, wuData)) ++wuIds;
                }
                addAuditEntry(out, "trace Windows Update id", wuIds > 0 ? entryCountText(wuIds) : "");
                addAuditEntry(out, "trace Windows Update download",
                    fileCountText(countFilesIn(L"C:\\Windows\\SoftwareDistribution\\Download")));
                addAuditEntry(out, "trace USB history", deviceHistoryCountText(scanUsbHistory()));
                // 1.90: HID and Bluetooth device history, trace event logs,
                // AppCompat inventory, LogonUI last user and UPnP devices.
                addAuditEntry(out, "trace HID history", deviceHistoryCountText(scanHidHistory()));
                addAuditEntry(out, "trace Bluetooth history", deviceHistoryCountText(scanBluetoothHistory()));
                addAuditEntry(out, "trace Storage history", deviceHistoryCountText(scanStorageHistory()));
                uint64_t eventLogBytes = 0;
                const int eventLogFiles = countEventLogFiles(eventLogBytes);
                addAuditEntry(out, "trace event logs", traceSizeText(eventLogFiles, eventLogBytes));
                int inventoryFiles = 0;
                uint64_t inventoryBytes = 0;
                {
                    std::error_code ec;
                    const std::filesystem::path appCompatDir = L"C:\\Windows\\AppCompat\\Programs";
                    if (std::filesystem::exists(appCompatDir, ec)) {
                        for (const auto& entry : std::filesystem::directory_iterator(appCompatDir,
                                std::filesystem::directory_options::skip_permission_denied, ec)) {
                            std::error_code fileEc;
                            if (!entry.is_regular_file(fileEc)) continue;
                            if (!isAppCompatInventoryFile(utf8(entry.path().filename().wstring()))) continue;
                            const uintmax_t fileBytes = std::filesystem::file_size(entry.path(), fileEc);
                            if (fileEc) continue;
                            ++inventoryFiles;
                            inventoryBytes += static_cast<uint64_t>(fileBytes);
                        }
                    }
                }
                addAuditEntry(out, "trace AppCompat inventory", traceSizeText(inventoryFiles, inventoryBytes));
                const int logonUi = scanLogonUiTrace();
                addAuditEntry(out, "trace LogonUI last user", logonUi > 0 ? entryCountText(logonUi) : "");
                int upnp = countRegTree(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\UPnP Device Host\\Devices");
                const int upnpFiles = countFilesIn(local + L"\\Microsoft\\Windows\\UPnP");
                if (upnpFiles > 0) upnp += upnpFiles;
                addAuditEntry(out, "trace UPnP devices", upnp > 0 ? entryCountText(upnp) : "");
                // 1.92: GDID negative cache and device logs.
                const int gdidNegCache = scanGdidNegativeCache();
                addAuditEntry(out, "trace GDID negative cache", gdidNegCache > 0 ? entryCountText(gdidNegCache) : "");
                const int gdidLogs = scanGdidDeviceLogs();
                addAuditEntry(out, "trace GDID device logs", gdidLogs > 0 ? entryCountText(gdidLogs) : "");
                int amcacheFiles = 0;
                uint64_t amcacheBytes = 0;
                for (const char* path : { "C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
                         "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1",
                         "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2" }) {
                    std::error_code ec;
                    const std::filesystem::path p = std::filesystem::path(widen(path));
                    if (!std::filesystem::is_regular_file(p, ec)) continue;
                    const uintmax_t fileBytes = std::filesystem::file_size(p, ec);
                    if (ec) continue;
                    ++amcacheFiles;
                    amcacheBytes += static_cast<uint64_t>(fileBytes);
                }
                addAuditEntry(out, "trace Amcache", traceSizeText(amcacheFiles, amcacheBytes));
                int sruFiles = 0;
                uint64_t sruBytes = 0;
                {
                    std::error_code ec;
                    const std::filesystem::path sruDir = L"C:\\Windows\\System32\\sru";
                    if (std::filesystem::exists(sruDir, ec)) {
                        for (const auto& entry : std::filesystem::directory_iterator(sruDir,
                                std::filesystem::directory_options::skip_permission_denied, ec)) {
                            std::error_code fileEc;
                            if (!entry.is_regular_file(fileEc)) continue;
                            if (!isSruTraceFile(utf8(entry.path().filename().wstring()))) continue;
                            const uintmax_t fileBytes = std::filesystem::file_size(entry.path(), fileEc);
                            if (fileEc) continue;
                            ++sruFiles;
                            sruBytes += static_cast<uint64_t>(fileBytes);
                        }
                    }
                }
                addAuditEntry(out, "trace SRUM", traceSizeText(sruFiles, sruBytes));
            }
        }
    }

    // Hardware/OS facts a fingerprinter reads through WMI, TPM or system calls.
    // User-mode spectre never changes these; they are listed so the user sees
    // the part that survives a user-mode spoof.
    {
        SYSTEM_INFO si{};
        GetNativeSystemInfo(&si);
        addAuditEntry(out, "hw CPU cores", std::to_string(si.dwNumberOfProcessors));
        wchar_t windowsDir[MAX_PATH]{};
        if (GetWindowsDirectoryW(windowsDir, MAX_PATH)) addAuditEntry(out, "hw Windows dir", utf8(windowsDir));
        // 1.74: read the real version from the registry. GetVersionExW reports
        // 6.2 on Windows 10/11 without a manifest, which made the audit wrong.
        int major = 0, minor = 0, build = 0, ubr = 0;
        auto regDword = [&](const wchar_t* name, int& value) {
            DWORD type = 0;
            std::vector<uint8_t> raw;
            if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, name, type, raw)
                && type == REG_DWORD && raw.size() == 4) {
                uint32_t n = 0;
                std::memcpy(&n, raw.data(), sizeof(n));
                value = static_cast<int>(n);
                return true;
            }
            return false;
        };
        if (!regDword(L"CurrentMajorVersionNumber", major)) {
            OSVERSIONINFOW version{};
            version.dwOSVersionInfoSize = sizeof(version);
#pragma warning(push)
#pragma warning(disable : 4996)
            if (GetVersionExW(&version)) {
                major = static_cast<int>(version.dwMajorVersion);
                minor = static_cast<int>(version.dwMinorVersion);
                build = static_cast<int>(version.dwBuildNumber);
            }
#pragma warning(pop)
        } else {
            regDword(L"CurrentMinorVersionNumber", minor);
            std::wstring buildText;
            if (regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"CurrentBuildNumber", buildText))
                build = std::atoi(utf8(buildText).c_str());
            regDword(L"UBR", ubr);
        }
        const std::string buildLabel = windowsBuildLabel(major, minor, build, ubr);
        if (!buildLabel.empty()) addAuditEntry(out, "hw Windows build", buildLabel);
        std::wstring productName;
        if (regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductName", productName)) {
            std::wstring displayVersion;
            regReadString(HKEY_LOCAL_MACHINE, kCurrentVersion, L"DisplayVersion", displayVersion);
            const std::string edition = windowsFullLabel(utf8(productName), build, utf8(displayVersion));
            if (!edition.empty()) addAuditEntry(out, "hw OS edition", edition);
        }
    }
    return out;
}

std::vector<uint8_t> randomDuids(size_t size)
{
    std::vector<uint8_t> out(size, 0);
    if (size > 0) randomBytes(out.data(), size);
    return out;
}

namespace {

// 1.87: delete a file, or move it into the quarantine session when one is
// active. Returns true when the file was removed or moved.
bool cleanRemoveFile(const std::filesystem::path& path, bool dryRun, CleanQuarantine* quarantine, std::error_code& ec)
{
    if (dryRun) return true;
    if (quarantine && quarantine->active) {
        std::string stored, error;
        uint64_t size = 0;
        const std::string original = utf8(path.wstring());
        if (!quarantineMoveFile(quarantine->id, original, stored, size, error)) {
            ++quarantine->failed;
            ec = std::make_error_code(std::errc::io_error);
            return false;
        }
        quarantine->files.push_back({ original, stored, size });
        ++quarantine->moved;
        return true;
    }
    return std::filesystem::remove(path, ec);
}

} // namespace

namespace {

int cleanCachePaths(const std::vector<std::string>& dirs, const std::vector<std::string>& files,
    std::vector<std::string>& notes, bool dryRun, CleanQuarantine* quarantine)
{
    int removed = 0;
    for (const std::string& dir : dirs) {
        std::error_code ec;
        const std::filesystem::path root = std::filesystem::path(widen(dir));
        if (!std::filesystem::exists(root, ec)) continue;
        int inDir = 0;
        std::filesystem::recursive_directory_iterator it(root,
            std::filesystem::directory_options::skip_permission_denied, ec);
        const std::filesystem::recursive_directory_iterator end;
        for (; it != end && !ec; it.increment(ec)) {
            std::error_code removeEc;
            if (!it->is_regular_file(removeEc)) continue;
            if (dryRun) { ++inDir; continue; }
            if (cleanRemoveFile(it->path(), dryRun, quarantine, removeEc)) ++inDir;
        }
        if (inDir > 0) notes.push_back(dir + ": " + std::to_string(inDir) + " files");
        removed += inDir;
    }
    for (const std::string& file : files) {
        std::error_code ec;
        const std::filesystem::path path = std::filesystem::path(widen(file));
        if (!std::filesystem::exists(path, ec)) continue;
        if (dryRun) {
            if (std::filesystem::is_regular_file(path, ec)) {
                notes.push_back(file + ": 1 file");
                ++removed;
            }
        } else if (cleanRemoveFile(path, dryRun, quarantine, ec)) {
            notes.push_back(file + ": 1 file");
            ++removed;
        }
    }
    return removed;
}

std::string envPathUtf8(const wchar_t* name)
{
    wchar_t buffer[MAX_PATH]{};
    const DWORD n = GetEnvironmentVariableW(name, buffer, MAX_PATH);
    return n ? utf8(std::wstring(buffer, n)) : std::string();
}

} // namespace

int cleanLauncherCaches(std::vector<std::string>& notes, bool dryRun, CleanQuarantine* quarantine)
{
    const std::string local = envPathUtf8(L"LOCALAPPDATA");
    const std::string appdata = envPathUtf8(L"APPDATA");
    const std::string programData = envPathUtf8(L"ProgramData");
    std::vector<std::string> dirs;
    std::vector<std::string> files;
    if (!local.empty() && local.size() > 10) {
        dirs.push_back(local + "\\UbisoftGameLauncher\\cache");
        // 1.91: Ubisoft Connect uses a folder name with spaces.
        dirs.push_back(local + "\\Ubisoft Game Launcher\\cache");
        dirs.push_back(local + "\\Riot Games\\Riot Client\\Cache");
        // 1.95: Epic device id cache, web caches, HardwareSurvey, crash config.
        for (const std::string& dir : epicWebCacheDirs(local)) dirs.push_back(dir);
        for (const std::string& dir : epicDeviceIdCacheDirs(local)) dirs.push_back(dir);
        dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\HardwareSurvey");
        dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\Config\\CrashReportClient");
        dirs.push_back(local + "\\EpicGamesLauncher\\HiddenWebhelperCache");
        dirs.push_back(local + "\\FortniteGame\\Saved\\PersistentDownloadDir\\WebCache");
        // 1.95: all Fortnite Saved\webcache* folders and crash config.
        for (const std::string& dir : fortniteWebCacheDirs(local + "\\FortniteGame\\Saved")) dirs.push_back(dir);
        dirs.push_back(local + "\\FortniteGame\\Saved\\Logs");
        dirs.push_back(local + "\\FortniteGame\\Saved\\Crashes");
        dirs.push_back(local + "\\FortniteGame\\Saved\\Config\\CrashReportClient");
        dirs.push_back(local + "\\CrashReportClient\\Saved\\Logs");
        dirs.push_back(local + "\\Discord\\Cache");
        dirs.push_back(local + "\\Discord\\GPUCache"); // 1.92
        dirs.push_back(local + "\\Packages\\Microsoft.XboxApp_8wekyb3d8bbwe\\LocalState\\Cache");
        // 1.95: Xbox package caches (GamingServices, Game Bar overlay, Xbox app).
        for (const std::string& dir : xboxCacheDirs(local)) dirs.push_back(dir);
        // 1.95: OneDrive setup and sync logs.
        dirs.push_back(local + "\\Microsoft\\OneDrive\\logs");
        dirs.push_back(local + "\\Microsoft\\OneDrive\\setup\\logs");
        // 1.79: more caches that hold machine ids (btbd/hwid list).
        dirs.push_back(local + "\\NVIDIA Corporation\\GfeSDK");
        dirs.push_back(local + "\\Microsoft\\Feeds");
        dirs.push_back(local + "\\Microsoft\\Feeds Cache");
        dirs.push_back(local + "\\Microsoft\\Windows\\INetCache");
        dirs.push_back(local + "\\Microsoft\\Windows\\INetCookies");
        dirs.push_back(local + "\\Microsoft\\Windows\\WebCache");
        files.push_back(local + "\\Microsoft\\XboxLive\\AuthStateCache.dat");
    }
    if (!appdata.empty() && appdata.size() > 10) {
        dirs.push_back(appdata + "\\Discord\\Cache");
        dirs.push_back(appdata + "\\Discord\\Code Cache");
        dirs.push_back(appdata + "\\Discord\\GPUCache"); // 1.92
    }
    if (!programData.empty() && programData.size() > 5) {
        // 1.95: Xbox Live cache, Epic cache, Battle.net Agent logs, CloudFiles log.
        dirs.push_back(programData + "\\Microsoft\\XboxLive\\NSALCache");
        dirs.push_back(programData + "\\Epic\\SocialBackendCache");
        for (const std::string& dir : battleNetAgentLogDirs(programData)) dirs.push_back(dir);
        dirs.push_back("C:\\Windows\\System32\\LogFiles\\CloudFiles");
    }
    return cleanCachePaths(dirs, files, notes, dryRun, quarantine);
}

// 1.90: browser caches (Edge, Chrome, Brave, Opera, Vivaldi, Chromium, Firefox).
// 1.91: also launcher web caches and logs (Steam, Battle.net, EA, Origin, GOG,
// Rockstar, Xbox app, Ubisoft). Only with traces or --clean caches, not with a
// plain spoof.
int cleanBrowserCaches(std::vector<std::string>& notes, bool dryRun, CleanQuarantine* quarantine)
{
    const std::string local = envPathUtf8(L"LOCALAPPDATA");
    const std::string appdata = envPathUtf8(L"APPDATA");
    std::vector<std::string> dirs = browserCacheDirs(local, appdata);
    for (const std::string& dir : launcherWebCacheDirs(local, appdata)) dirs.push_back(dir);
    return cleanCachePaths(dirs, {}, notes, dryRun, quarantine);
}

unsigned parseCleanCategories(const std::string& list, bool& valid)
{
    valid = false;
    unsigned mask = 0;
    size_t start = 0;
    while (start <= list.size()) {
        size_t comma = list.find(',', start);
        if (comma == std::string::npos) comma = list.size();
        const std::string token = trimmed(list.substr(start, comma - start));
        if (token.empty()) return 0;
        if (_stricmp(token.c_str(), "all") == 0) mask |= kCleanAll;
        else if (_stricmp(token.c_str(), "files") == 0) mask |= kCleanFiles;
        else if (_stricmp(token.c_str(), "registry") == 0) mask |= kCleanRegistry;
        else if (_stricmp(token.c_str(), "network") == 0) mask |= kCleanNetwork;
        else if (_stricmp(token.c_str(), "logs") == 0) mask |= kCleanLogs;
        else if (_stricmp(token.c_str(), "caches") == 0) mask |= kCleanCaches;
        else if (_stricmp(token.c_str(), "anticheat") == 0) mask |= kCleanAntiCheat; // 1.94
        else return 0;
        if (comma == list.size()) break;
        start = comma + 1;
    }
    if (mask == 0) return 0;
    valid = true;
    return mask;
}

std::string cleanCategoryList(unsigned categories)
{
    std::string out;
    auto add = [&out](const char* name) {
        if (!out.empty()) out += ", ";
        out += name;
    };
    if (categories & kCleanFiles) add("files");
    if (categories & kCleanRegistry) add("registry");
    if (categories & kCleanNetwork) add("network");
    if (categories & kCleanLogs) add("logs");
    if (categories & kCleanCaches) add("caches");
    if (categories & kCleanAntiCheat) add("anticheat"); // 1.94
    return out.empty() ? "none" : out;
}

std::string cleanJson(bool dryRun, unsigned categories, int removed, const std::vector<std::string>& notes,
    const std::string& quarantineId)
{
    std::string out = "{\"dryRun\":";
    out += dryRun ? "true" : "false";
    out += ",\"categories\":\"" + jsonEscape(cleanCategoryList(categories)) + "\"";
    out += ",\"removed\":" + std::to_string(removed);
    if (!quarantineId.empty()) out += ",\"quarantine\":\"" + jsonEscape(quarantineId) + "\"";
    out += ",\"notes\":[";
    for (size_t i = 0; i < notes.size(); ++i) {
        if (i) out += ",";
        out += "\"" + jsonEscape(notes[i]) + "\"";
    }
    out += "]}";
    return out;
}

// 1.87: other user profile names. Skips the current user and the system
// profiles that are not real user folders. Pure, tested.
std::vector<std::string> otherUserProfileNames(const std::vector<std::string>& names,
    const std::string& currentUser)
{
    auto lower = [](std::string text) {
        for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return text;
    };
    const std::string current = lower(currentUser);
    static const char* kSkip[] = {
        "public", "default", "default user", "all users", "defaultuser0",
        "wsiaccount", "wsiuser", "systemprofile", "localservice", "networkservice"
    };
    std::vector<std::string> out;
    for (const std::string& name : names) {
        if (name.empty()) continue;
        const std::string l = lower(name);
        if (l == current) continue;
        bool skip = false;
        for (const char* s : kSkip) {
            if (l == s) { skip = true; break; }
        }
        if (skip) continue;
        out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> otherUserProfileDirs(const std::string& usersRoot, const std::string& currentUser)
{
    std::vector<std::string> names;
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(usersRoot));
    if (std::filesystem::exists(root, ec)) {
        for (const auto& entry : std::filesystem::directory_iterator(root,
                std::filesystem::directory_options::skip_permission_denied, ec)) {
            if (entry.is_directory(ec)) names.push_back(utf8(entry.path().filename().wstring()));
        }
    }
    std::vector<std::string> out;
    for (const std::string& name : otherUserProfileNames(names, currentUser))
        out.push_back(usersRoot + "\\" + name);
    return out;
}

// 1.88: users folder from the current profile path (C:\Users\me -> C:\Users).
// Falls back to C:\Users when the path has no parent folder. Pure, tested.
std::string usersRootFromProfile(const std::string& userProfile)
{
    if (userProfile.size() < 4) return "C:\\Users";
    std::string trimmedProfile = userProfile;
    while (trimmedProfile.size() > 1 && (trimmedProfile.back() == '\\' || trimmedProfile.back() == '/'))
        trimmedProfile.pop_back();
    const size_t slash = trimmedProfile.find_last_of("\\/");
    if (slash == std::string::npos || slash < 2) return "C:\\Users";
    const std::string parent = trimmedProfile.substr(0, slash);
    if (parent.size() < 3) return "C:\\Users";
    return parent;
}

// 1.88: registry hive file of one user profile. Pure, tested.
std::string otherUserHivePath(const std::string& profileDir)
{
    if (profileDir.size() < 4) return std::string();
    return profileDir + "\\NTUSER.DAT";
}

// 1.88: temporary key name under HKEY_USERS while a profile hive is loaded.
// Letters, digits and '_' only, "SpectreOther_" prefix, max 32 chars. Pure, tested.
std::string otherUserHiveKeyName(const std::string& profileName)
{
    std::string out = "SpectreOther_";
    for (char c : profileName) {
        if (out.size() >= 32) break;
        const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        const bool digit = (c >= '0' && c <= '9');
        if (letter || digit || c == '_') out += c;
        else out += '_';
    }
    if (out == "SpectreOther_") out += "user";
    return out;
}

std::vector<std::string> otherUserTraceDirs(const std::string& profileDir)
{
    std::vector<std::string> dirs;
    if (profileDir.size() < 4) return dirs;
    const std::string local = profileDir + "\\AppData\\Local";
    const std::string roaming = profileDir + "\\AppData\\Roaming";
    dirs.push_back(local + "\\Temp");
    dirs.push_back(local + "\\D3DSCache");
    dirs.push_back(local + "\\CrashDumps");
    dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportArchive");
    dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportQueue");
    dirs.push_back(local + "\\Microsoft\\Windows\\History");
    dirs.push_back(local + "\\Microsoft\\Windows\\Notifications");
    dirs.push_back(local + "\\ConnectedDevicesPlatform");
    dirs.push_back(roaming + "\\Microsoft\\Windows\\Recent");
    // 1.94: EA AC cache, EAC roaming cache, Cryptnet cache and new game logs.
    dirs.push_back(roaming + "\\EA\\AC");
    dirs.push_back(roaming + "\\EasyAntiCheat");
    const std::string localLow = localLowFromLocal(local);
    if (!localLow.empty()) dirs.push_back(localLow + "\\Microsoft\\CryptnetUrlCache");
    for (const std::string& dir : fortniteWebCacheDirs(local + "\\FortniteGame\\Saved")) dirs.push_back(dir);
    // 1.95: Epic device id cache, web caches, crash config and Xbox caches.
    for (const std::string& dir : epicDeviceIdCacheDirs(local)) dirs.push_back(dir);
    for (const std::string& dir : epicWebCacheDirs(local)) dirs.push_back(dir);
    dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\HardwareSurvey");
    dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\Config\\CrashReportClient");
    dirs.push_back(local + "\\EpicGamesLauncher\\HiddenWebhelperCache");
    dirs.push_back(local + "\\FortniteGame\\Saved\\Config\\CrashReportClient");
    dirs.push_back(local + "\\CrashReportClient\\Saved\\Logs");
    for (const std::string& dir : xboxCacheDirs(local)) dirs.push_back(dir);
    dirs.push_back(local + "\\Microsoft\\OneDrive\\logs");
    dirs.push_back(local + "\\Microsoft\\OneDrive\\setup\\logs");
    for (const std::string& dir : activisionCrashDirs(local)) dirs.push_back(dir);
    return dirs;
}

std::vector<std::string> otherUserCacheDirs(const std::string& profileDir)
{
    std::vector<std::string> dirs;
    if (profileDir.size() < 4) return dirs;
    const std::string local = profileDir + "\\AppData\\Local";
    const std::string roaming = profileDir + "\\AppData\\Roaming";
    dirs.push_back(local + "\\Microsoft\\Windows\\INetCache");
    dirs.push_back(local + "\\Microsoft\\Windows\\INetCookies");
    dirs.push_back(local + "\\Microsoft\\Windows\\WebCache");
    dirs.push_back(local + "\\Microsoft\\Windows\\Caches");
    dirs.push_back(local + "\\FortniteGame\\Saved\\Logs");
    dirs.push_back(local + "\\FortniteGame\\Saved\\Crashes");
    dirs.push_back(local + "\\FortniteGame\\Saved\\WebCache");
    dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\Logs");
    dirs.push_back(local + "\\EpicGamesLauncher\\Saved\\WebCache");
    dirs.push_back(local + "\\EasyAntiCheat_EOS\\Cache");
    dirs.push_back(local + "\\Discord\\Cache");
    dirs.push_back(local + "\\NVIDIA Corporation\\GfeSDK");
    dirs.push_back(local + "\\Microsoft\\Feeds");
    dirs.push_back(local + "\\Microsoft\\Feeds Cache");
    dirs.push_back(local + "\\UbisoftGameLauncher\\cache");
    dirs.push_back(local + "\\Riot Games\\Riot Client\\Cache");
    dirs.push_back(local + "\\Packages\\Microsoft.XboxApp_8wekyb3d8bbwe\\LocalState\\Cache");
    dirs.push_back(roaming + "\\Discord\\Cache");
    dirs.push_back(roaming + "\\Discord\\Code Cache");
    // 1.95: Epic device id cache, web caches and Xbox caches.
    for (const std::string& dir : epicDeviceIdCacheDirs(local)) dirs.push_back(dir);
    for (const std::string& dir : epicWebCacheDirs(local)) dirs.push_back(dir);
    for (const std::string& dir : xboxCacheDirs(local)) dirs.push_back(dir);
    dirs.push_back(local + "\\CrashReportClient\\Saved\\Logs");
    dirs.push_back(local + "\\Microsoft\\OneDrive\\logs");
    dirs.push_back(local + "\\Microsoft\\OneDrive\\setup\\logs");
    // 1.88: shader caches and the old IE cache folder.
    dirs.push_back(local + "\\NVIDIA\\DXCache");
    dirs.push_back(local + "\\NVIDIA\\GLCache");
    dirs.push_back(local + "\\NVIDIA\\NV_Cache");
    dirs.push_back(local + "\\AMD\\DxCache");
    dirs.push_back(local + "\\AMD\\GLCache");
    dirs.push_back(local + "\\Intel\\ShaderCache");
    dirs.push_back(local + "\\Microsoft\\Windows\\Temporary Internet Files");
    // 1.90: browser caches of the default profile (Edge, Chrome, Brave, Opera).
    for (const char* rel : { "\\Microsoft\\Edge\\User Data\\Default", "\\Google\\Chrome\\User Data\\Default",
             "\\BraveSoftware\\Brave-Browser\\User Data\\Default" }) {
        for (const char* sub : { "\\Cache", "\\Code Cache", "\\GPUCache", "\\Service Worker" })
            dirs.push_back(local + rel + sub);
    }
    for (const char* sub : { "\\Cache", "\\Code Cache", "\\GPUCache", "\\Service Worker" })
        dirs.push_back(local + "\\Opera Software\\Opera Stable" + sub);
    return dirs;
}

std::vector<std::string> otherUserTraceFiles(const std::string& profileDir)
{
    std::vector<std::string> files;
    if (profileDir.size() < 4) return files;
    files.push_back(profileDir + "\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt");
    files.push_back(profileDir + "\\AppData\\Local\\Microsoft\\XboxLive\\AuthStateCache.dat");
    files.push_back(profileDir + "\\AppData\\Local\\IconCache.db");
    return files;
}

std::vector<std::wstring> displayCacheTargets()
{
    return {
        L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration",
        L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Connectivity",
        L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\ScaleFactors",
        // 1.89: per-monitor serial keys (HDR and color settings).
        L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\MonitorDataStore",
    };
}

std::vector<std::wstring> deviceHistoryRoots()
{
    return {
        L"SYSTEM\\CurrentControlSet\\Enum\\USB",
        L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
        // 1.90: HID devices and Bluetooth devices.
        L"SYSTEM\\CurrentControlSet\\Enum\\HID",
        L"SYSTEM\\CurrentControlSet\\Enum\\BTHENUM",
        L"SYSTEM\\CurrentControlSet\\Enum\\BTHLE",
        L"SYSTEM\\CurrentControlSet\\Enum\\BTHLEDevice",
        // 1.91: old disk device instances.
        L"SYSTEM\\CurrentControlSet\\Enum\\SCSI",
    };
}

bool deviceInstancePresent(const std::wstring& instanceId)
{
    if (instanceId.empty()) return false;
    DEVINST dev = 0;
    return CM_Locate_DevNodeW(&dev, const_cast<wchar_t*>(instanceId.c_str()), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS;
}

bool bluetoothMacPresent(const std::wstring& mac, const std::vector<std::wstring>& presentInstances)
{
    if (mac.empty()) return false;
    std::wstring upper;
    upper.reserve(mac.size());
    for (wchar_t c : mac) {
        if (c >= L'a' && c <= L'z') upper += static_cast<wchar_t>(c - 32);
        else upper += c;
    }
    for (const std::wstring& id : presentInstances) {
        std::wstring up;
        up.reserve(id.size());
        for (wchar_t c : id) {
            if (c >= L'a' && c <= L'z') up += static_cast<wchar_t>(c - 32);
            else up += c;
        }
        if (up.find(upper) != std::wstring::npos) return true;
    }
    return false;
}

std::string deviceHistoryCountText(int stale)
{
    if (stale <= 0) return std::string();
    return std::to_string(stale) + (stale == 1 ? " old device" : " old devices");
}

std::string deviceHistoryNote(int stale, bool dryRun, bool quarantine)
{
    if (stale <= 0) return std::string();
    std::string out = "Device history: " + std::to_string(stale) + (stale == 1 ? " old device" : " old devices");
    if (dryRun) out += " (dry run)";
    else if (quarantine) out += " moved to quarantine";
    else out += " removed";
    return out;
}

bool isGdidHex(const std::string& text)
{
    if (text.size() != 16) return false;
    for (char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return text.compare(0, 4, "0018") == 0;
}

std::string randomGdidLike(const std::string& old)
{
    if (isGdidHex(old)) return "0018" + randomHexUpper(6);
    return randomHexUpper(8);
}

std::vector<std::wstring> eventLogTraceChannels()
{
    return {
        // Device install, Plug and Play and storage.
        L"Microsoft-Windows-Kernel-PnP/Configuration",
        L"Microsoft-Windows-Kernel-PnP/Device Management",
        L"Microsoft-Windows-Kernel-PnP/Driver Watchdog",
        L"Microsoft-Windows-DeviceSetupManager/Admin",
        L"Microsoft-Windows-DeviceSetupManager/Operational",
        L"Microsoft-Windows-UserPnp/DeviceInstall",
        L"Microsoft-Windows-UserPnp/ActionCenter",
        L"Microsoft-Windows-Partition/Diagnostic",
        L"Microsoft-Windows-Storage-Storport/Operational",
        L"Microsoft-Windows-Storage-Storport/Health",
        L"Microsoft-Windows-Storage-ClassPnP/Operational",
        L"Microsoft-Windows-StorageManagement/Operational",
        L"Microsoft-Windows-StorageSpaces-Driver/Operational",
        L"Microsoft-Windows-StorageSpaces-Driver/Diagnostic",
        L"Microsoft-Windows-StorageSpaces-ManagementAgent/WHC",
        L"Microsoft-Windows-StorageVolume/Operational",
        L"Microsoft-Windows-StorageVolume/Diagnostic",
        L"Microsoft-Windows-Storsvc/Diagnostic",
        L"Microsoft-Windows-Ntfs/Operational",
        L"Microsoft-Windows-Ntfs/WHC",
        L"Microsoft-Windows-Kernel-StoreMgr/Operational",
        L"Microsoft-Windows-Kernel-ShimEngine/Operational",
        L"Microsoft-Windows-Kernel-Boot/Operational",
        L"Microsoft-Windows-Kernel-EventTracing/Admin",
        L"Microsoft-Windows-Kernel-IO/Operational",
        L"Microsoft-Windows-Kernel-Power/Thermal-Operational",
        L"Microsoft-Windows-Kernel-Processor-Power/Diagnostic",
        L"Microsoft-Windows-Kernel-Cache/Operational",
        L"Microsoft-Windows-Kernel-Dump/Operational",
        L"Microsoft-Windows-Kernel-LiveDump/Operational",
        L"Microsoft-Windows-Kernel-WHEA/Errors",
        L"Microsoft-Windows-Kernel-WHEA/Operational",
        L"Microsoft-Windows-KernelStreaming/Operational",
        L"Microsoft-Windows-Diagnostics-Performance/Operational",
        L"Microsoft-Windows-DiskDiagnostic/Operational",
        L"Microsoft-Windows-VHDMP-Operational",
        L"Microsoft-Windows-VolumeSnapshot-Driver/Operational",
        L"Microsoft-Windows-ReadyBoost/Operational",
        L"Microsoft-Windows-EnhancedStorage-EhStorClass/Operational",
        L"Microsoft-Windows-WPD-ClassInstaller/Operational",
        L"Microsoft-Windows-WPD-MTPClassDriver/Operational",
        L"Microsoft-Windows-PCI/Operational",
        L"Microsoft-Windows-UserModePowerService/Diagnostic",
        L"Microsoft-Windows-SleepStudy/Diagnostic",
        L"Microsoft-Windows-WerKernel/Operational",
        L"Microsoft-Windows-WER-Diag/Operational",
        L"Microsoft-Windows-WER-PayloadHealth/Operational",
        L"Microsoft-Windows-Fault-Tolerant-Heap/Operational",
        L"Microsoft-Windows-Resource-Exhaustion-Detector/Operational",
        L"Microsoft-Windows-Resource-Exhaustion-Resolver/Operational",
        L"Microsoft-Windows-RestartManager/Operational",
        // Network, Wi-Fi, firewall and file sharing.
        L"Microsoft-Windows-NetworkProfile/Operational",
        L"Microsoft-Windows-Dhcp-Client/Admin",
        L"Microsoft-Windows-Dhcpv6-Client/Admin",
        L"Microsoft-Windows-NlaSvc/Operational",
        L"Microsoft-Windows-NCSI/Operational",
        L"Microsoft-Windows-NcdAutoSetup/Operational",
        L"Microsoft-Windows-WLAN-AutoConfig/Operational",
        L"Microsoft-Windows-Wcmsvc/Operational",
        L"Microsoft-Windows-WFP/Operational",
        L"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        L"Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity",
        L"Microsoft-Windows-Windows Firewall With Advanced Security/FirewallDiagnostics",
        L"Microsoft-Windows-SMBClient/Operational",
        L"Microsoft-Windows-SMBClient/Security",
        L"Microsoft-Windows-SMBClient/Connectivity",
        L"Microsoft-Windows-SMBClient/Audit",
        L"Microsoft-Windows-SMBServer/Operational",
        L"Microsoft-Windows-SMBServer/Security",
        L"Microsoft-Windows-SMBServer/Connectivity",
        L"Microsoft-Windows-SMBServer/Audit",
        L"Microsoft-Windows-WinRM/Operational",
        L"Microsoft-Windows-VPN/Operational",
        L"Microsoft-Windows-IKE/Operational",
        L"Microsoft-Windows-HotspotAuth/Operational",
        L"Microsoft-Windows-WinINet-Config/ProxyConfigChanged",
        L"Microsoft-WindowsPhone-Connectivity-WiFiConnSvc-Channel",
        L"Microsoft-Windows-Time-Service/Operational",
        L"Microsoft-Windows-TZSync/Operational",
        // Windows Update, Store and apps.
        L"Microsoft-Windows-WindowsUpdateClient/Operational",
        L"Microsoft-Windows-Bits-Client/Operational",
        L"Microsoft-Windows-Store/Operational",
        L"Microsoft-Windows-AppXDeploymentServer/Operational",
        L"Microsoft-Windows-AppXDeploymentServer/Restricted",
        L"Microsoft-Windows-AppXDeployment/Operational",
        L"Microsoft-Windows-AppXDeployment-Server/Operational",
        L"Microsoft-Windows-AppxPackaging/Operational",
        L"Microsoft-Windows-AppModel-Runtime/Admin",
        L"Microsoft-Windows-AppReadiness/Admin",
        L"Microsoft-Windows-AppReadiness/Operational",
        L"Microsoft-Windows-StateRepository/Operational",
        L"Microsoft-Windows-StateRepository/Restricted",
        L"Microsoft-Windows-PushNotification-Platform/Admin",
        L"Microsoft-Windows-PushNotification-Platform/Operational",
        L"Microsoft-Client-Licensing-Platform/Admin",
        L"Microsoft-Windows-Application-Experience/Program-Telemetry",
        L"Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant",
        L"Microsoft-Windows-Application-Experience/Program-Inventory",
        L"Microsoft-Windows-Application-Experience/Steps-Recorder",
        L"Microsoft-Windows-Application-Experience/Program-Compatibility-Troubleshooter",
        L"Microsoft-Windows-Program-Compatibility-Assistant/CompatAfterUpgrade",
        // Shell, accounts, cloud and device registration.
        L"Microsoft-Windows-Shell-Core/Operational",
        L"Microsoft-Windows-Shell-Core/AppDefaults",
        L"Microsoft-Windows-Shell-Core/LogonTasksChannel",
        L"Microsoft-Windows-Shell-Core/ActionCenter",
        L"Microsoft-Windows-ShellCommon-StartLayoutPopulation/Operational",
        L"Microsoft-Windows-Shell-ConnectedAccountState/ActionCenter",
        L"Microsoft-Windows-TWinUI/Operational",
        L"Microsoft-Windows-Known Folders API Service",
        L"Microsoft-Windows-CloudStore/Operational",
        L"Microsoft-Windows-CloudStore/Initialization",
        L"Microsoft-Windows-CloudRestoreLauncher/Operational",
        L"Microsoft-Windows-CloudFiles-Filter/Operational",
        L"Microsoft-Windows-UserSettingsBackup-BackupUnitProcessor/Operational",
        L"Microsoft-Windows-UserSettingsBackup-Orchestrator/Operational",
        L"Microsoft-Windows-User Device Registration/Admin",
        L"Microsoft-Windows-AAD/Operational",
        L"Microsoft-Windows-LiveId/Operational",
        L"Microsoft-Windows-WebAuthN/Operational",
        L"Microsoft-Windows-HelloForBusiness/Operational",
        L"Microsoft-Windows-Biometrics/Operational",
        L"Microsoft-Windows-UniversalTelemetryClient/Operational",
        L"Microsoft-Windows-Privacy-Auditing/Operational",
        L"Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin",
        L"Microsoft-Windows-Provisioning-Diagnostics-Provider/AutoPilot",
        L"Microsoft-Windows-Provisioning-Diagnostics-Provider/ManagementService",
        L"Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
        L"Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Autopilot",
        L"Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Enrollment",
        L"Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational",
        L"Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Sync",
        L"Microsoft-Windows-Policy/Operational",
        L"Microsoft-Windows-GroupPolicy/Operational",
        L"Microsoft-Windows-MUI/Admin",
        L"Microsoft-Windows-MUI/Operational",
        // Audio, camera, print, sessions and tasks.
        L"Microsoft-Windows-Audio/Operational",
        L"Microsoft-Windows-Audio/CaptureMonitor",
        L"Microsoft-Windows-Audio/PlaybackManager",
        L"Microsoft-Windows-MF-FrameServer/Camera_DeviceMFT",
        L"Microsoft-Windows-MF-FrameServer/Camera_FrameServer",
        L"Microsoft-Windows-PrintService/Admin",
        L"Microsoft-Windows-BackgroundTaskInfrastructure/Operational",
        L"Microsoft-Windows-TaskScheduler/Maintenance",
        L"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        L"Microsoft-Windows-TerminalServices-LocalSessionManager/Admin",
        L"Microsoft-Windows-User Profile Service/Operational",
        L"Microsoft-Windows-Winlogon/Operational",
        // Scripts, WMI, code integrity and backups.
        L"Microsoft-Windows-WMI-Activity/Operational",
        L"Microsoft-Windows-PowerShell/Operational",
        L"Microsoft-Windows-PowerShell/Admin",
        L"Windows PowerShell",
        L"PowerShellCore/Operational",
        L"Microsoft-Windows-CodeIntegrity/Operational",
        L"Microsoft-Windows-Security-Mitigations/UserMode",
        L"Microsoft-Windows-Security-Mitigations/KernelMode",
        L"Microsoft-Windows-DeviceGuard/Operational",
        L"Microsoft-Windows-Security-LessPrivilegedAppContainer/Operational",
        L"Microsoft-Windows-Security-SPP-UX-Notifications/ActionCenter",
        L"Microsoft-Windows-WindowsBackup/ActionCenter",
        L"Microsoft-Windows-FileHistory-Core/WHC",
        L"Microsoft-Windows-WorkFolders/WHC",
        L"Microsoft-Windows-Forwarding/Operational",
        L"Microsoft-Windows-RemoteAssistance/Admin",
        L"Microsoft-Windows-RemoteAssistance/Operational",
        L"Microsoft-Windows-Diagnosis-DPS/Operational",
        L"Microsoft-Windows-Diagnosis-PCW/Operational",
        L"Microsoft-Windows-Diagnosis-Scheduled/Operational",
        L"Microsoft-Windows-Perflib/Operational",
        // Classic logs with device and setup traces.
        L"Setup",
        L"HardwareEvents",
        L"Internet Explorer",
    };
}

std::wstring eventLogFileName(const std::wstring& channel)
{
    std::wstring name;
    name.reserve(channel.size() + 5);
    for (wchar_t c : channel) {
        if (c == L'/') name += L"%4";
        else name += c;
    }
    name += L".evtx";
    return name;
}

std::string eventLogNote(int channels, uint64_t bytes, int failed, bool dryRun)
{
    if (dryRun) {
        if (channels <= 0) return std::string();
        uint64_t mb = bytes / (1024ull * 1024ull);
        if (mb == 0 && bytes > 0) mb = 1;
        return "Event logs: " + std::to_string(channels) + (channels == 1 ? " channel, " : " channels, ")
            + std::to_string(mb) + " MB (dry run)";
    }
    if (channels <= 0 && failed <= 0) return std::string();
    std::string out = "Event logs: " + std::to_string(channels)
        + (channels == 1 ? " channel cleared" : " channels cleared");
    if (failed > 0) out += ", " + std::to_string(failed) + " failed";
    return out;
}

std::vector<std::wstring> logonUiTraceValues()
{
    return { L"LastLoggedOnSAMUser", L"LastLoggedOnUser", L"LastLoggedOnUserSID", L"SelectedUserSID" };
}

bool isAppCompatInventoryFile(const std::string& name)
{
    if (name.empty()) return false;
    if (_stricmp(name.c_str(), "DeviceCensus.db") == 0) return true;
    const size_t n = name.size();
    if (n <= 3) return false;
    if (_stricmp(name.c_str() + n - 3, ".db") != 0) return false;
    return _strnicmp(name.c_str(), "Inventory", 9) == 0;
}

namespace {

std::vector<std::string> chromiumCacheSubdirs()
{
    return {
        "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
        "DawnWebGPUCache", "GrShaderCache", "ShaderCache", "GPUPersistentCache",
        "Service Worker", "Shared Dictionary",
    };
}

std::vector<std::string> firefoxCacheSubdirs()
{
    return { "cache2", "startupCache", "thumbnails", "jumpListCache", "safebrowsing", "remote-settings" };
}

void appendSubdirs(std::vector<std::string>& out, const std::string& base, const std::vector<std::string>& subs)
{
    for (const std::string& sub : subs) out.push_back(base + "\\" + sub);
}

void appendChromiumProfileCaches(std::vector<std::string>& out, const std::string& userData,
    const std::vector<std::string>& subs)
{
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(userData));
    if (!std::filesystem::is_directory(root, ec)) return;
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code dirEc;
        if (!entry.is_directory(dirEc)) continue;
        const std::string name = utf8(entry.path().filename().wstring());
        if (name != "Default" && name != "Guest Profile" && name != "System Profile"
            && name.rfind("Profile ", 0) != 0) continue;
        appendSubdirs(out, userData + "\\" + name, subs);
    }
}

} // namespace

std::vector<std::string> browserCacheDirs(const std::string& localAppData, const std::string& appData)
{
    std::vector<std::string> dirs;
    if (localAppData.size() > 10) {
        const std::vector<std::string> chromium = chromiumCacheSubdirs();
        for (const char* rel : { "\\Microsoft\\Edge\\User Data", "\\Google\\Chrome\\User Data",
                 "\\BraveSoftware\\Brave-Browser\\User Data", "\\Vivaldi\\User Data",
                 "\\Chromium\\User Data", "\\Yandex\\YandexBrowser\\User Data" }) {
            appendChromiumProfileCaches(dirs, localAppData + rel, chromium);
        }
        appendSubdirs(dirs, localAppData + "\\Opera Software\\Opera Stable", chromium);
        const std::string ffProfiles = localAppData + "\\Mozilla\\Firefox\\Profiles";
        std::error_code ec;
        const std::filesystem::path root = std::filesystem::path(widen(ffProfiles));
        if (std::filesystem::is_directory(root, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(root,
                    std::filesystem::directory_options::skip_permission_denied, ec)) {
                std::error_code dirEc;
                if (!entry.is_directory(dirEc)) continue;
                appendSubdirs(dirs, ffProfiles + "\\" + utf8(entry.path().filename().wstring()), firefoxCacheSubdirs());
            }
        }
    }
    if (appData.size() > 10) {
        const std::string ffProfiles = appData + "\\Mozilla\\Firefox\\Profiles";
        std::error_code ec;
        const std::filesystem::path root = std::filesystem::path(widen(ffProfiles));
        if (std::filesystem::is_directory(root, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(root,
                    std::filesystem::directory_options::skip_permission_denied, ec)) {
                std::error_code dirEc;
                if (!entry.is_directory(dirEc)) continue;
                dirs.push_back(ffProfiles + "\\" + utf8(entry.path().filename().wstring()) + "\\shader-cache");
            }
        }
    }
    return dirs;
}

std::vector<std::string> launcherWebCacheDirs(const std::string& localAppData, const std::string& appData)
{
    std::vector<std::string> dirs;
    if (localAppData.size() > 10) {
        for (const char* rel : {
                 "\\Steam\\htmlcache", "\\Steam\\logs",
                 "\\Battle.net\\BrowserCaches", "\\Battle.net\\Cache", "\\Battle.net\\Logs",
                 "\\Battle.net\\Telemetry", // 1.95
                 "\\Blizzard Entertainment\\Battle.net\\Cache",
                 "\\Electronic Arts\\EA Desktop\\CEF", "\\Electronic Arts\\EA Desktop\\Logs",
                 "\\Electronic Arts\\EA Desktop\\IGOCache",
                 "\\Origin\\Cache", "\\Origin\\Web Cache", "\\Origin\\ImageCache",
                 "\\Origin\\AvatarsCache", "\\Origin\\Logs",
                 "\\GOG.com\\Galaxy\\webcache", "\\GOG.com\\Galaxy\\logs",
                 "\\Rockstar Games\\Social Club\\Launcher\\Renderer",
                 "\\Rockstar Games\\Social Club\\Launcher\\logs",
                 "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalCache",
                 "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\EBWebView",
                 "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\Logs",
                 "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\DiagOutputDir",
                 "\\Ubisoft Game Launcher\\logs",
                 // 1.92: Riot Client logs, Windows Store cache and Discord logs.
                 "\\Riot Games\\Riot Client\\Logs",
                 "\\Packages\\Microsoft.WindowsStore_8wekyb3d8bbwe\\LocalCache",
                 "\\Packages\\Microsoft.WindowsStore_8wekyb3d8bbwe\\LocalState\\EBWebView",
                 "\\Discord\\logs" }) {
            dirs.push_back(localAppData + rel);
        }
    }
    if (appData.size() > 10) {
        for (const char* rel : { "\\Battle.net\\Cache", "\\Battle.net\\Logs", "\\Battle.net\\Telemetry",
                 // 1.92: Discord logs and shader caches (user data stays).
                 "\\Discord\\logs", "\\Discord\\DawnGraphiteCache", "\\Discord\\DawnWebGPUCache",
                 "\\Discord\\GrShaderCache", "\\Discord\\GPUPersistentCache", "\\Discord\\Service Worker" }) {
            dirs.push_back(appData + rel);
        }
    }
    return dirs;
}

std::vector<std::string> firefoxCrashDirs(const std::string& appData)
{
    std::vector<std::string> dirs;
    if (appData.size() <= 10) return dirs;
    const std::string ffProfiles = appData + "\\Mozilla\\Firefox\\Profiles";
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(ffProfiles));
    if (!std::filesystem::is_directory(root, ec)) return dirs;
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code dirEc;
        if (!entry.is_directory(dirEc)) continue;
        const std::string base = ffProfiles + "\\" + utf8(entry.path().filename().wstring());
        dirs.push_back(base + "\\crashes");
        dirs.push_back(base + "\\minidumps");
    }
    return dirs;
}

// 1.94: LocalLow folder next to LocalAppData (C:\Users\me\AppData\LocalLow).
std::string localLowFromLocal(const std::string& localAppData)
{
    std::string s = localAppData;
    while (s.size() > 1 && (s.back() == '\\' || s.back() == '/')) s.pop_back();
    if (s.size() < 8) return {};
    const size_t slash = s.find_last_of("\\/");
    if (slash == std::string::npos) return {};
    const std::string leaf = s.substr(slash + 1);
    if (_stricmp(leaf.c_str(), "Local") != 0) return {};
    return s.substr(0, slash) + "\\LocalLow";
}

namespace {

std::vector<std::string> childDirsWithPrefix(const std::string& base, const char* prefix)
{
    std::vector<std::string> dirs;
    if (base.size() < 4 || !prefix || !*prefix) return dirs;
    const size_t n = std::strlen(prefix);
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(base));
    if (!std::filesystem::is_directory(root, ec)) return dirs;
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code dirEc;
        if (!entry.is_directory(dirEc)) continue;
        const std::string name = utf8(entry.path().filename().wstring());
        if (name.size() < n || _strnicmp(name.c_str(), prefix, n) != 0) continue;
        dirs.push_back(utf8(entry.path().wstring()));
    }
    std::sort(dirs.begin(), dirs.end());
    return dirs;
}

} // namespace

// 1.94: Fortnite Saved\webcache* folders (webcache_7727, WebCache, ...).
std::vector<std::string> fortniteWebCacheDirs(const std::string& savedDir)
{
    return childDirsWithPrefix(savedDir, "webcache");
}

// 1.95: Epic Games Launcher Saved\DeviceIdCache* folders.
std::vector<std::string> epicDeviceIdCacheDirs(const std::string& localAppData)
{
    if (localAppData.size() <= 10) return {};
    return childDirsWithPrefix(localAppData + "\\EpicGamesLauncher\\Saved", "deviceidcache");
}

// 1.95: Epic Games Launcher Saved\webcache* folders.
std::vector<std::string> epicWebCacheDirs(const std::string& localAppData)
{
    if (localAppData.size() <= 10) return {};
    return childDirsWithPrefix(localAppData + "\\EpicGamesLauncher\\Saved", "webcache");
}

// 1.95: Xbox package caches (GamingServices, Game Bar overlay, Xbox app).
std::vector<std::string> xboxCacheDirs(const std::string& localAppData)
{
    std::vector<std::string> dirs;
    if (localAppData.size() <= 10) return dirs;
    for (const char* rel : {
        "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\AC",
        "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalCache",
        "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalState\\EBWebView",
        "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalState\\Logs",
        "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\AC",
        "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\LocalCache",
        "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\LocalState\\Logs",
        "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\LocalState\\DiagOutputDir",
        "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\AC",
    }) {
        dirs.push_back(localAppData + rel);
    }
    return dirs;
}

// 1.95: Battle.net Agent log folders under ProgramData\Battle.net\Agent.
std::vector<std::string> battleNetAgentLogDirs(const std::string& programData)
{
    std::vector<std::string> dirs;
    if (programData.size() <= 5) return dirs;
    const std::string agent = programData + "\\Battle.net\\Agent";
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(agent));
    if (!std::filesystem::is_directory(root, ec)) return dirs;
    const std::filesystem::path direct = root / L"Logs";
    std::error_code directEc;
    if (std::filesystem::is_directory(direct, directEc)) dirs.push_back(utf8(direct.wstring()));
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code dirEc;
        if (!entry.is_directory(dirEc)) continue;
        const std::string name = utf8(entry.path().filename().wstring());
        if (name.size() < 6 || _strnicmp(name.c_str(), "Agent.", 6) != 0) continue;
        const std::filesystem::path logs = entry.path() / L"Logs";
        std::error_code logEc;
        if (std::filesystem::is_directory(logs, logEc)) dirs.push_back(utf8(logs.wstring()));
    }
    std::sort(dirs.begin(), dirs.end());
    return dirs;
}

// 1.95: Windows Diagnosis store files (EventStore.db* and events*.rbs).
std::vector<std::string> diagnosisStoreFiles(const std::string& programData)
{
    std::vector<std::string> files;
    if (programData.size() <= 5) return files;
    const std::filesystem::path root = std::filesystem::path(widen(programData + "\\Microsoft\\Diagnosis"));
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec)) return files;
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code fileEc;
        if (!entry.is_regular_file(fileEc)) continue;
        const std::string name = utf8(entry.path().filename().wstring());
        const bool store = name.size() >= 13 && _strnicmp(name.c_str(), "EventStore.db", 13) == 0;
        const bool events = name.size() >= 11 && _strnicmp(name.c_str(), "events", 6) == 0
            && _stricmp(name.c_str() + name.size() - 4, ".rbs") == 0;
        if (!store && !events) continue;
        files.push_back(utf8(entry.path().wstring()));
    }
    std::sort(files.begin(), files.end());
    return files;
}

// 1.94: Activision crash_reports folders under LocalAppData\Activision.
std::vector<std::string> activisionCrashDirs(const std::string& localAppData)
{
    std::vector<std::string> dirs;
    if (localAppData.size() < 10) return dirs;
    const std::string base = localAppData + "\\Activision";
    std::error_code ec;
    const std::filesystem::path root = std::filesystem::path(widen(base));
    if (!std::filesystem::is_directory(root, ec)) return dirs;
    for (const auto& entry : std::filesystem::directory_iterator(root,
            std::filesystem::directory_options::skip_permission_denied, ec)) {
        std::error_code dirEc;
        if (!entry.is_directory(dirEc)) continue;
        const std::filesystem::path reports = entry.path() / L"crash_reports";
        std::error_code reportEc;
        if (!std::filesystem::is_directory(reports, reportEc)) continue;
        dirs.push_back(utf8(reports.wstring()));
    }
    return dirs;
}

// 1.94: anti-cheat trace folders shared by --clean, --traces, --audit and
// --clean --only anticheat.
std::vector<std::string> antiCheatTraceDirs(const std::string& localAppData, const std::string& appData,
    const std::string& programData)
{
    std::vector<std::string> dirs;
    if (localAppData.size() > 10) {
        dirs.push_back(localAppData + "\\FortniteGame\\Saved\\Logs");
        dirs.push_back(localAppData + "\\FortniteGame\\Saved\\Crashes");
        dirs.push_back(localAppData + "\\FortniteGame\\Saved\\WebCache");
        for (const std::string& dir : fortniteWebCacheDirs(localAppData + "\\FortniteGame\\Saved"))
            dirs.push_back(dir);
        dirs.push_back(localAppData + "\\EpicGamesLauncher\\Saved\\Logs");
        dirs.push_back(localAppData + "\\EpicGamesLauncher\\Saved\\Crashes");
        // 1.95: Epic device id cache and web caches, HardwareSurvey, crash config.
        for (const std::string& dir : epicDeviceIdCacheDirs(localAppData)) dirs.push_back(dir);
        for (const std::string& dir : epicWebCacheDirs(localAppData)) dirs.push_back(dir);
        dirs.push_back(localAppData + "\\EpicGamesLauncher\\Saved\\HardwareSurvey");
        dirs.push_back(localAppData + "\\EpicGamesLauncher\\Saved\\Config\\CrashReportClient");
        dirs.push_back(localAppData + "\\EpicGamesLauncher\\HiddenWebhelperCache");
        // 1.95: Fortnite crash config, standalone Unreal CrashReportClient logs.
        dirs.push_back(localAppData + "\\FortniteGame\\Saved\\Config\\CrashReportClient");
        dirs.push_back(localAppData + "\\CrashReportClient\\Saved\\Logs");
        dirs.push_back(localAppData + "\\EasyAntiCheat_EOS\\Cache");
        dirs.push_back(localAppData + "\\Activision\\Call of Duty\\crash_reports");
        dirs.push_back(localAppData + "\\Activision\\bootstrapper\\crash_reports");
        for (const std::string& dir : activisionCrashDirs(localAppData)) dirs.push_back(dir);
        dirs.push_back(localAppData + "\\VALORANT\\Saved\\Logs");
        dirs.push_back(localAppData + "\\VALORANT\\Saved\\Crashes");
        dirs.push_back(localAppData + "\\BattlEye");
        dirs.push_back(localAppData + "\\EasyAntiCheat");
        // 1.95: Xbox package caches (GamingServices, Game Bar overlay, Xbox app).
        for (const std::string& dir : xboxCacheDirs(localAppData)) dirs.push_back(dir);
    }
    if (appData.size() > 10) {
        dirs.push_back(appData + "\\EasyAntiCheat");
        dirs.push_back(appData + "\\EA\\AC");
        dirs.push_back(appData + "\\EAAntiCheat.Installer.Tool"); // 1.95
    }
    if (programData.size() > 5) {
        dirs.push_back(programData + "\\Epic\\EpicGamesLauncher\\Data\\Logs");
        dirs.push_back(programData + "\\Epic\\EasyAntiCheat\\Logs");
        dirs.push_back(programData + "\\Epic\\SocialBackendCache"); // 1.95
        dirs.push_back(programData + "\\EasyAntiCheat");
        dirs.push_back(programData + "\\EasyAntiCheat_EOS");
        dirs.push_back(programData + "\\BattlEye");
        // 1.95: EA Javelin crash dumps and Xbox Live cache.
        dirs.push_back(programData + "\\eaanticheat\\Crashdumps");
        dirs.push_back(programData + "\\Microsoft\\XboxLive\\NSALCache");
    }
    dirs.push_back("C:\\Program Files\\Riot Vanguard\\Logs");
    return dirs;
}

// 1.94: anti-cheat trace folders of one other user profile (no machine folders).
std::vector<std::string> otherUserAntiCheatDirs(const std::string& profileDir)
{
    std::vector<std::string> dirs;
    if (profileDir.size() < 4) return dirs;
    const std::string local = profileDir + "\\AppData\\Local";
    const std::string roaming = profileDir + "\\AppData\\Roaming";
    for (const std::string& dir : antiCheatTraceDirs(local, roaming, "")) {
        if (_strnicmp(dir.c_str(), "C:\\Program Files\\", 17) == 0) continue;
        dirs.push_back(dir);
    }
    return dirs;
}

std::vector<std::string> rebootDeleteTargets()
{
    return {
        "C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
        "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1",
        "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2",
        "C:\\Windows\\System32\\sru\\SRUDB.dat",
        "C:\\Windows\\System32\\sru\\SRUDB.jfm",
        "C:\\Windows\\System32\\sru\\SRU.chk",
        "C:\\Windows\\System32\\sru\\SRU.log",
        "C:\\Windows\\System32\\sru\\SRUtmp.log",
        "C:\\Windows\\System32\\sru\\SRUres00001.jrs",
        "C:\\Windows\\System32\\sru\\SRUres00002.jrs",
    };
}

bool isSruTraceFile(const std::string& name)
{
    if (name.empty()) return false;
    auto starts = [&name](const char* prefix) {
        const size_t n = std::strlen(prefix);
        return name.size() >= n && _strnicmp(name.c_str(), prefix, n) == 0;
    };
    auto ends = [&name](const char* suffix) {
        const size_t n = std::strlen(suffix);
        return name.size() >= n && _stricmp(name.c_str() + name.size() - n, suffix) == 0;
    };
    if (_stricmp(name.c_str(), "SRUDB.dat") == 0) return true;
    if (_stricmp(name.c_str(), "SRUDB.jfm") == 0) return true;
    if (_stricmp(name.c_str(), "SRU.chk") == 0) return true;
    if (starts("SRU") && ends(".log")) return true;
    if (starts("SRUres") && ends(".jrs")) return true;
    return false;
}

std::string traceSizeText(int files, uint64_t bytes)
{
    if (files <= 0) return std::string();
    uint64_t mb = bytes / (1024ull * 1024ull);
    if (mb == 0 && bytes > 0) mb = 1;
    return std::to_string(files) + (files == 1 ? " file, " : " files, ") + std::to_string(mb) + " MB";
}

bool scheduleDeleteOnReboot(const std::string& path)
{
    if (path.empty()) return false;
    return MoveFileExW(widen(path).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) != 0;
}

std::string lockedTracesNote(int deleted, int scheduled, int failed, bool dryRun)
{
    const int total = deleted + scheduled + failed;
    if (total <= 0) return std::string();
    if (dryRun)
        return "Locked traces: " + std::to_string(total) + (total == 1 ? " file (dry run)" : " files (dry run)");
    std::string out = "Locked traces: " + std::to_string(deleted) + " deleted, " + std::to_string(scheduled)
        + " scheduled for next reboot";
    if (failed > 0) out += ", " + std::to_string(failed) + " failed";
    return out;
}

std::vector<std::pair<std::string, std::string>> traceFileTargets(const std::string& appdata)
{
    std::vector<std::pair<std::string, std::string>> files;
    if (appdata.size() > 10)
        files.push_back({ "PowerShell history", appdata + "\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt" });
    files.push_back({ "setupapi logs", "C:\\Windows\\INF\\setupapi.dev.log" });
    files.push_back({ "setupapi logs", "C:\\Windows\\INF\\setupapi.setup.log" });
    files.push_back({ "setupapi logs", "C:\\Windows\\INF\\setupapi.app.log" });
    // 1.90: offline setup log (device installs during Windows setup / updates).
    files.push_back({ "setupapi logs", "C:\\Windows\\INF\\setupapi.offline.log" });
    // 1.94: Program Compatibility Assistant launch logs (Windows 11 22H2+).
    files.push_back({ "PCA logs", "C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt" });
    files.push_back({ "PCA logs", "C:\\Windows\\appcompat\\pca\\PcaGeneralDb0.txt" });
    files.push_back({ "PCA logs", "C:\\Windows\\appcompat\\pca\\PcaGeneralDb1.txt" });
    return files;
}

std::vector<std::pair<std::string, std::string>> traceSystemFiles(const std::string& localAppData)
{
    std::vector<std::pair<std::string, std::string>> files;
    if (localAppData.size() > 10)
        files.push_back({ "IconCache", localAppData + "\\IconCache.db" });
    files.push_back({ "RecentFileCache", "C:\\Windows\\AppCompat\\Programs\\RecentFileCache.bcf" });
    // 1.85: kernel crash dump (can hold machine ids and driver paths).
    files.push_back({ "Memory dump", "C:\\Windows\\MEMORY.DMP" });
    // 1.91: Rockstar Social Club launcher log.
    if (localAppData.size() > 10)
        files.push_back({ "Rockstar log", localAppData + "\\Rockstar Games\\Social Club\\ipc.log" });
    return files;
}

std::vector<std::string> traceDirTargets(const std::string& temp, const std::string& local,
    const std::string& appdata, const std::string& programData)
{
    std::vector<std::string> dirs;
    if (!temp.empty()) dirs.push_back(temp);
    if (local.size() > 10) dirs.push_back(local + "\\Temp");
    dirs.push_back("C:\\Windows\\Temp");
    dirs.push_back("C:\\Windows\\Prefetch");
    if (appdata.size() > 10) {
        dirs.push_back(appdata + "\\Microsoft\\Windows\\Recent");
        // 1.83: Jump Lists (per-app recent files).
        dirs.push_back(appdata + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations");
        dirs.push_back(appdata + "\\Microsoft\\Windows\\Recent\\CustomDestinations");
    }
    if (local.size() > 10) {
        dirs.push_back(local + "\\D3DSCache");
        dirs.push_back(local + "\\CrashDumps");
        dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportArchive");
        dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportQueue");
        // 1.83: activity history, old IE history and the notification database.
        dirs.push_back(local + "\\ConnectedDevicesPlatform");
        dirs.push_back(local + "\\Microsoft\\Windows\\History");
        dirs.push_back(local + "\\Microsoft\\Windows\\Notifications");
        // 1.85: icon cache DBs (cversions.*.db and {GUID}.*.db).
        dirs.push_back(local + "\\Microsoft\\Windows\\Caches");
        // 1.88: shader caches and the old IE cache folder.
        dirs.push_back(local + "\\NVIDIA\\DXCache");
        dirs.push_back(local + "\\NVIDIA\\GLCache");
        dirs.push_back(local + "\\NVIDIA\\NV_Cache");
        dirs.push_back(local + "\\AMD\\DxCache");
        dirs.push_back(local + "\\AMD\\GLCache");
        dirs.push_back(local + "\\Intel\\ShaderCache");
        dirs.push_back(local + "\\Microsoft\\Windows\\Temporary Internet Files");
        // 1.91: Roblox logs and the per-user UPnP device cache.
        dirs.push_back(local + "\\Roblox\\logs");
        dirs.push_back(local + "\\Microsoft\\Windows\\UPnP");
        // 1.92: TokenBroker cache. 1.94: Cryptnet certificate cache.
        dirs.push_back(local + "\\Microsoft\\TokenBroker\\Cache");
        const std::string localLow = localLowFromLocal(local);
        if (!localLow.empty()) dirs.push_back(localLow + "\\Microsoft\\CryptnetUrlCache");
        // 1.95: OneDrive setup and sync logs.
        dirs.push_back(local + "\\Microsoft\\OneDrive\\logs");
        dirs.push_back(local + "\\Microsoft\\OneDrive\\setup\\logs");
    }
    if (programData.size() > 5) {
        // 1.93: USO update logs. 1.94: anti-cheat folders moved to antiCheatTraceDirs.
        dirs.push_back(programData + "\\USOShared\\Logs");
        // 1.82: machine-wide WER reports (crash dumps with machine ids).
        dirs.push_back(programData + "\\Microsoft\\Windows\\WER\\ReportArchive");
        dirs.push_back(programData + "\\Microsoft\\Windows\\WER\\ReportQueue");
        // 1.83: WER temp files and telemetry logs.
        dirs.push_back(programData + "\\Microsoft\\Windows\\WER\\Temp");
        dirs.push_back(programData + "\\Microsoft\\Diagnosis\\ETLLogs");
        dirs.push_back(programData + "\\Microsoft\\Diagnosis\\EventTranscript");
        // 1.84: diagnosis temp files and NVIDIA telemetry folders.
        dirs.push_back(programData + "\\Microsoft\\Diagnosis\\Temp");
        dirs.push_back(programData + "\\NVIDIA Corporation\\NvTelemetry");
        dirs.push_back(programData + "\\NVIDIA Corporation\\DisplayDriverRAS");
        dirs.push_back(programData + "\\NVIDIA Corporation\\GameSessionTelemetry");
        dirs.push_back(programData + "\\NVIDIA Corporation\\FrameViewSDK");
        dirs.push_back(programData + "\\NVIDIA Corporation\\GfnRuntimeSdk");
        // 1.86: NVIDIA App logs and session logs.
        dirs.push_back(programData + "\\NVIDIA Corporation\\NVIDIA App\\Logs");
        dirs.push_back(programData + "\\NVIDIA Corporation\\NVIDIA App\\SessionLogs");
        // 1.88: machine-wide icon and thumbnail cache DBs.
        dirs.push_back(programData + "\\Microsoft\\Windows\\Caches");
        // 1.95: Battle.net Agent logs under ProgramData.
        for (const std::string& dir : battleNetAgentLogDirs(programData)) dirs.push_back(dir);
    }
    // 1.83: kernel crash dumps and CBS logs.
    dirs.push_back("C:\\Windows\\LiveKernelReports");
    dirs.push_back("C:\\Windows\\Minidump");
    dirs.push_back("C:\\Windows\\Logs\\CBS");
    // 1.84: boot logs (WBCL), update and setup logs, service profile traces.
    dirs.push_back("C:\\Windows\\Logs\\MeasuredBoot");
    dirs.push_back("C:\\Windows\\Logs\\WindowsUpdate");
    // 1.89: Windows Update download cache (files Windows Update downloaded).
    dirs.push_back("C:\\Windows\\SoftwareDistribution\\Download");
    dirs.push_back("C:\\Windows\\Logs\\waasmedic");
    dirs.push_back("C:\\Windows\\Logs\\SIH");
    dirs.push_back("C:\\Windows\\Logs\\NetSetup");
    dirs.push_back("C:\\Windows\\Logs\\WinREAgent");
    dirs.push_back("C:\\Windows\\Logs\\DISM");
    dirs.push_back("C:\\Windows\\Logs\\MoSetup");
    dirs.push_back("C:\\Windows\\Panther");
    dirs.push_back("C:\\Windows\\System32\\LogFiles");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Notifications");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\History");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\D3DSCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Temp");
    // 1.85: service profile activity history, icon caches and IE cache.
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\ConnectedDevicesPlatform");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\History");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\History");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Caches");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCache");
    // 1.86: LocalService icon cache and the service profile IE caches.
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Caches");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\INetCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\INetCache");
    // 1.88: more service profile traces (temp, web cache, cookies, WER,
    // Explorer cache, notifications, crash dumps and D3D shader cache).
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Temp");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WebCache");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCookies");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WER");
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Explorer");
    dirs.push_back("C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Local\\Temp");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\WebCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Notifications");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\CrashDumps");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\D3DSCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\WebCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Notifications");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\CrashDumps");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\D3DSCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Caches");
    // 1.93: WDI diagnostic logs, Delivery Optimization cache and WinSAT data.
    dirs.push_back("C:\\Windows\\System32\\WDI");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization");
    dirs.push_back("C:\\Windows\\Performance\\WinSAT\\DataStore");
    // 1.94: CryptnetUrlCache of the system and service profiles.
    dirs.push_back("C:\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache");
    dirs.push_back("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache");
    // 1.95: SysWOW64 Cryptnet cache and OneDrive CloudFiles log.
    dirs.push_back("C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache");
    dirs.push_back("C:\\Windows\\System32\\LogFiles\\CloudFiles");
    for (const std::string& dir : antiCheatTraceDirs(local, appdata, programData)) dirs.push_back(dir);
    return dirs;
}

// 1.94: anti-cheat registry traces (shared by the registry category and
// --clean --only anticheat). Values only: service config (Type, Start,
// ImagePath) and the TPM quote key under Tpm\PlatformQuoteKeys stay.
std::vector<TraceRegTarget> antiCheatRegistryTargets()
{
    return {
        { "EAC EOS registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS", kTraceValues, nullptr },
        { "EAC EOS attestation", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS\\Attestation", kTraceValues, nullptr },
        { "EAC EOS service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation", kTraceValues, nullptr },
        { "EAC registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat", kTraceValues, nullptr },
        { "EAC registry (WOW64)", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat", kTraceValues, nullptr },
        { "EAC user registry", HKEY_CURRENT_USER, L"Software\\EasyAntiCheat", kTraceValues, nullptr },
        { "EAC service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat\\Attestation", kTraceValues, nullptr },
    };
}

std::vector<TraceRegTarget> traceRegistryTargets()
{
    std::vector<TraceRegTarget> targets = {
        // 1.84: taskbar pins, search history, game DVR, compat layers and the
        // DiagTrack event log state.
        { "Taskband", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband", kTraceValues, nullptr },
        { "Taskband pins", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband\\AuxilliaryPins", kTraceValues, nullptr },
        { "Search history", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\JumplistData", kTraceValues, nullptr },
        { "GameDVR last game", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR", kTraceValue, L"LastGameActivity" },
        { "GameDVR debug", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR\\Debug", kTraceValues, nullptr },
        { "AppCompatFlags Layers", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", kTraceValues, nullptr },
        { "AppCompatFlags Layers (machine)", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", kTraceValues, nullptr },
        { "DiagTrack event log state", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack\\SevilleEventlogManager", kTraceValues, nullptr },
        { "Map Network Drive MRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", kTraceMru, nullptr },
        { "ComDlg32 FirstFolder", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\FirstFolder", kTraceMru, nullptr },
        { "ComDlg32 LastVisitedPidlMRULegacy", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRULegacy", kTraceMru, nullptr },
        { "ComDlg32 OpenSaveMRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSaveMRU", kTraceTree, nullptr },
        { "StartPage2", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartPage2", kTraceValues, nullptr },
        // 1.86: app toasts, media MRU, old Search recent apps, ReadyBoost
        // volume history and portable device history.
        { "ApplicationAssociationToasts", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts", kTraceValues, nullptr },
        { "StreamMRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StreamMRU", kTraceValues, nullptr },
        { "Search recent apps", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps", kTraceTree, nullptr },
        { "ReadyBoost history", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt", kTraceTree, nullptr },
        { "Portable devices", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices", kTraceSubkeys, nullptr },
        // 1.88: autoplay handler history and the tray icon cache (exe paths).
        { "Autoplay handlers", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers\\UserChosenExecuteHandlers", kTraceValues, nullptr },
        { "TrayNotify", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TrayNotify", kTraceValues, nullptr },
        // 1.89: Windows Update client ids. Windows makes new ones on the next
        // update check, so the PC stops being correlatable through Windows Update.
        { "Windows Update SusClientId", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", kTraceValue, L"SusClientId" },
        { "Windows Update SusClientIdValidation", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", kTraceValue, L"SusClientIdValidation" },
        { "Windows Update TraceId", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate", kTraceValue, L"TraceId" },
        // 1.90: UPnP device cache (devices seen on the local network).
        { "UPnP devices", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\UPnP Device Host\\Devices", kTraceSubkeys, nullptr },
        // 1.92: GDID negative cache (failed device id lookups per device).
        { "GDID negative cache", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\IdentityCRL\\NegativeCache", kTraceSubkeys, nullptr },
    };
    for (const TraceRegTarget& target : antiCheatRegistryTargets()) targets.push_back(target);
    return targets;
}

namespace {

// 1.88: SID of a user profile folder from ProfileList (empty when not found).
std::string profileSidForDir(const std::string& profileDir)
{
    const std::wstring base = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    for (const std::wstring& sid : regSubkeys(HKEY_LOCAL_MACHINE, base)) {
        std::wstring value;
        if (!regReadString(HKEY_LOCAL_MACHINE, base + L"\\" + sid, L"ProfileImagePath", value)) continue;
        std::string path = utf8(value);
        if (path.find('%') != std::string::npos) {
            wchar_t expanded[MAX_PATH]{};
            const DWORD n = ExpandEnvironmentStringsW(value.c_str(), expanded, MAX_PATH);
            if (n > 0 && n <= MAX_PATH) path = utf8(std::wstring(expanded, n - 1));
        }
        if (_stricmp(path.c_str(), profileDir.c_str()) == 0) return utf8(sid);
    }
    return std::string();
}

// 1.88: per-user registry trace cleanup. Runs the same targets for HKCU and
// for another user's loaded hive (HKEY_USERS\<sid>). Returns entries cleared.
int cleanUserRegistryTraces(HKEY userRoot, std::vector<std::string>& notes, bool dryRun)
{
    int total = 0;
    auto addNote = [&](const std::string& label, int entries) {
        if (entries > 0) {
            notes.push_back(label + ": " + entryCountText(entries));
            total += entries;
        }
    };

    // Explorer / shell history.
    struct MruTarget { const char* label; const wchar_t* path; };
    const MruTarget mruTargets[] = {
        { "RDP history", L"Software\\Microsoft\\Terminal Server Client\\Default" },
        { "Run dialog history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU" },
        { "RecentDocs history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs" },
    };
    for (const MruTarget& target : mruTargets)
        addNote(target.label, clearMruValues(userRoot, target.path, dryRun));

    // MountPoints2: one key per drive / share the user opened.
    {
        const std::wstring path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";
        HKEY key = nullptr;
        int entries = 0;
        if (RegOpenKeyExW(userRoot, path.c_str(), 0, dryRun ? KEY_READ : KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
            std::vector<std::wstring> subs;
            for (DWORD index = 0;; ++index) {
                wchar_t name[512]{};
                DWORD length = 512;
                if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                subs.emplace_back(name);
            }
            for (const std::wstring& sub : subs) {
                if (dryRun) { ++entries; continue; }
                if (deleteKeyTree(key, sub) > 0) ++entries;
            }
            RegCloseKey(key);
        }
        addNote("MountPoints2", entries);
    }

    // UserAssist: ROT13-encoded list of launched programs (each child key holds a
    // Count subkey with the run data).
    addNote("UserAssist history", deleteKeyTree(userRoot,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", dryRun) > 0 ? 1 : 0);

    // 1.79: volume history keys (btbd/hwid list).
    {
        struct KeyTarget { const char* label; const wchar_t* path; };
        const KeyTarget keyTargets[] = {
            { "BitBucket volume history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket\\Volume" },
            { "MountPoints2 volume history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\CPC\\Volume" },
        };
        for (const KeyTarget& target : keyTargets)
            addNote(target.label, deleteKeyTree(userRoot, target.path, dryRun));
    }

    // 1.81: Compatibility Assistant store: one value per program the user ran.
    addNote("Compatibility Assistant store", clearAllValues(userRoot,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", dryRun));

    // 1.82: Explorer usage history: program launch counts, file dialog MRU,
    // typed paths and search box history.
    {
        struct ClearTarget { const char* label; const wchar_t* path; };
        const ClearTarget valueTargets[] = {
            { "FeatureUsage AppSwitched", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppSwitched" },
            { "FeatureUsage AppLaunch", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppLaunch" },
            { "FeatureUsage AppBadgeUpdated", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppBadgeUpdated" },
            { "FeatureUsage ShowJumpView", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\ShowJumpView" },
            { "TypedPaths", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths" },
        };
        for (const ClearTarget& target : valueTargets)
            addNote(target.label, clearAllValues(userRoot, target.path, dryRun));
        const ClearTarget comDlgMruTargets[] = {
            { "ComDlg32 CIDSizeMRU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\CIDSizeMRU" },
            { "ComDlg32 LastVisitedPidlMRU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU" },
            { "WordWheelQuery", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery" },
        };
        for (const ClearTarget& target : comDlgMruTargets)
            addNote(target.label, clearMruValues(userRoot, target.path, dryRun));
        addNote("ComDlg32 OpenSavePidlMRU", deleteKeyTree(userRoot,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU", dryRun));
    }

    // 1.83: MuiCache: display names of every program the user ran.
    addNote("MuiCache", clearAllValues(userRoot,
        L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", dryRun));

    // 1.83: ShellBags: folder view history (BagMRU + Bags, current and legacy keys).
    {
        const wchar_t* bagKeys[] = {
            L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
            L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags",
            L"Software\\Microsoft\\Windows\\Shell\\BagMRU",
            L"Software\\Microsoft\\Windows\\Shell\\Bags",
            L"Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
            L"Software\\Microsoft\\Windows\\ShellNoRoam\\Bags",
        };
        int entries = 0;
        for (const wchar_t* path : bagKeys) entries += deleteKeyTree(userRoot, path, dryRun);
        addNote("ShellBags", entries);
    }

    // 1.83: AppCompatFlags: the persisted compatibility list.
    addNote("Compatibility Assistant persisted", clearAllValues(userRoot,
        L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted", dryRun));

    // 1.83: BitBucket LastEnum value (the Volume subkey is cleared above).
    addNote("BitBucket LastEnum", clearAllValues(userRoot,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket", dryRun));

    // 1.84: Taskband, Search history, GameDVR, AppCompatFlags Layers and the old
    // Explorer MRU keys. 1.85: EAC user registry. 1.86: app toasts, StreamMRU,
    // Search recent apps. 1.88: autoplay handlers and TrayNotify.
    for (const TraceRegTarget& target : traceRegistryTargets()) {
        if (target.root != HKEY_CURRENT_USER) continue;
        int entries = 0;
        if (target.kind == kTraceValues) {
            entries = clearAllValues(userRoot, target.path, dryRun);
        } else if (target.kind == kTraceMru) {
            entries = clearMruValues(userRoot, target.path, dryRun);
        } else if (target.kind == kTraceTree) {
            entries = deleteKeyTree(userRoot, target.path, dryRun);
        } else if (target.kind == kTraceSubkeys) {
            const std::wstring base = target.path;
            for (const std::wstring& sub : regSubkeys(userRoot, base))
                entries += deleteKeyTree(userRoot, base + L"\\" + sub, dryRun);
        } else if (target.kind == kTraceValue && target.value) {
            DWORD type = 0;
            std::vector<uint8_t> data;
            if (regRead(userRoot, target.path, target.value, type, data)) {
                if (dryRun || regDelete(userRoot, target.path, target.value)) entries = 1;
            }
        }
        addNote(target.label, entries);
    }

    // 1.84: FileExts OpenWithList: last apps used to open each file type.
    addNote("FileExts OpenWithList", clearOpenWithListHistory(userRoot, dryRun));

    // 1.86: Office MRU: recent documents, places, reading positions and
    // trusted documents.
    {
        int entries = 0;
        for (const auto& target : officeMruTargets(userRoot)) {
            entries += target.second ? deleteKeyTree(userRoot, target.first, dryRun)
                                     : clearAllValues(userRoot, target.first, dryRun);
        }
        addNote("Office MRU", entries);
    }
    return total;
}

// 1.90: counts old (not connected) device instances under the given Enum roots.
int scanEnumRoots(const std::vector<std::wstring>& roots)
{
    int stale = 0;
    for (const std::wstring& rootPath : roots) {
        const std::wstring enumName = rootPath.substr(rootPath.find_last_of(L'\\') + 1);
        for (const std::wstring& model : regSubkeys(HKEY_LOCAL_MACHINE, rootPath)) {
            const std::wstring modelPath = rootPath + L"\\" + model;
            for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, modelPath)) {
                if (deviceInstancePresent(enumName + L"\\" + model + L"\\" + inst)) continue;
                ++stale;
            }
        }
    }
    return stale;
}

int scanWpdUsbStores()
{
    int stale = 0;
    const std::wstring wpdRoot = L"SYSTEM\\CurrentControlSet\\Enum\\SWD\\WPDBUSENUM";
    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, wpdRoot)) {
        std::wstring upper = sub;
        for (wchar_t& c : upper) if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - 32);
        if (upper.find(L"USBSTOR") == std::wstring::npos) continue;
        if (deviceInstancePresent(L"SWD\\WPDBUSENUM\\" + sub)) continue;
        ++stale;
    }
    return stale;
}

std::vector<std::wstring> presentBluetoothInstances()
{
    std::vector<std::wstring> present;
    for (const wchar_t* rootPath : { L"SYSTEM\\CurrentControlSet\\Enum\\BTHENUM",
             L"SYSTEM\\CurrentControlSet\\Enum\\BTHLE", L"SYSTEM\\CurrentControlSet\\Enum\\BTHLEDevice" }) {
        const std::wstring root = rootPath;
        const std::wstring enumName = root.substr(root.find_last_of(L'\\') + 1);
        for (const std::wstring& model : regSubkeys(HKEY_LOCAL_MACHINE, root)) {
            const std::wstring modelPath = root + L"\\" + model;
            for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, modelPath)) {
                const std::wstring id = enumName + L"\\" + model + L"\\" + inst;
                if (deviceInstancePresent(id)) present.push_back(id);
            }
        }
    }
    return present;
}

int scanBluetoothPaired()
{
    const std::vector<std::wstring> present = presentBluetoothInstances();
    int stale = 0;
    const std::wstring devicesRoot = L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices";
    for (const std::wstring& mac : regSubkeys(HKEY_LOCAL_MACHINE, devicesRoot)) {
        if (!bluetoothMacPresent(mac, present)) ++stale;
    }
    const std::wstring keysRoot = L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Keys";
    for (const std::wstring& adapter : regSubkeys(HKEY_LOCAL_MACHINE, keysRoot)) {
        const std::wstring adapterPath = keysRoot + L"\\" + adapter;
        for (const std::wstring& mac : regSubkeys(HKEY_LOCAL_MACHINE, adapterPath)) {
            if (!bluetoothMacPresent(mac, present)) ++stale;
        }
    }
    return stale;
}

// 1.91: old volume instances under Enum\STORAGE\Volume. Old USB disks keep
// their serial in the instance id.
int scanStorageVolumes()
{
    int stale = 0;
    const std::wstring root = L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE\\Volume";
    for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, root)) {
        if (deviceInstancePresent(L"STORAGE\\Volume\\" + inst)) continue;
        ++stale;
    }
    return stale;
}

} // namespace

// 1.90: old device counts per family. 1.91: storage history. Read-only.
int scanUsbHistory()
{
    return scanEnumRoots({ L"SYSTEM\\CurrentControlSet\\Enum\\USB", L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR" })
        + scanWpdUsbStores();
}

int scanHidHistory()
{
    return scanEnumRoots({ L"SYSTEM\\CurrentControlSet\\Enum\\HID" });
}

int scanBluetoothHistory()
{
    return scanEnumRoots({ L"SYSTEM\\CurrentControlSet\\Enum\\BTHENUM", L"SYSTEM\\CurrentControlSet\\Enum\\BTHLE",
               L"SYSTEM\\CurrentControlSet\\Enum\\BTHLEDevice" })
        + scanBluetoothPaired();
}

int scanStorageHistory()
{
    return scanEnumRoots({ L"SYSTEM\\CurrentControlSet\\Enum\\SCSI" }) + scanStorageVolumes();
}

int scanDeviceHistory()
{
    return scanUsbHistory() + scanHidHistory() + scanBluetoothHistory() + scanStorageHistory();
}

// 1.91: count of GDID DeviceId copies under IdentityCRL Token subkeys. Read-only.
int scanGdidTokens()
{
    int count = 0;
    for (const std::wstring& sub : regSubkeys(HKEY_CURRENT_USER, kIdentityToken)) {
        DWORD type = 0;
        std::vector<uint8_t> data;
        if (regRead(HKEY_CURRENT_USER, std::wstring(kIdentityToken) + L"\\" + sub, L"DeviceId", type, data)) ++count;
    }
    return count;
}

// 1.92: GDID Property value names (one value per GDID). Read-only.
std::vector<std::string> gdidPropertyNames()
{
    std::vector<std::string> names;
    for (const std::wstring& name : regValueNames(HKEY_CURRENT_USER, kIdentityProperty)) {
        const std::string text = utf8(name);
        if (!text.empty()) names.push_back(text);
    }
    return names;
}

int scanGdidProperties()
{
    int count = 0;
    for (const std::string& name : gdidPropertyNames()) {
        if (isGdidHex(name)) ++count;
    }
    return count;
}

// 1.92: machine GDID LID copy (HKEY_USERS .DEFAULT or S-1-5-18). Read-only.
std::string readGdidMachineLid()
{
    for (const wchar_t* sid : { L".DEFAULT", L"S-1-5-18" }) {
        std::wstring lid;
        if (regReadString(HKEY_USERS, std::wstring(sid) + L"\\" + kIdentityExtended, L"LID", lid) && !lid.empty())
            return utf8(lid);
    }
    return std::string();
}

// 1.92: count of GDID NegativeCache keys (same count --clean reports). Read-only.
int scanGdidNegativeCache()
{
    const int keys = countRegKeys(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\IdentityCRL\\NegativeCache");
    return keys > 0 ? keys - 1 : 0;
}

// 1.92: count of GDID DeviceIdentities log subkeys (system profiles). Read-only.
int scanGdidDeviceLogs()
{
    int count = 0;
    for (const wchar_t* sid : { L".DEFAULT", L"S-1-5-18" }) {
        const std::wstring base = std::wstring(sid)
            + L"\\Software\\Microsoft\\IdentityCRL\\DeviceIdentities\\production\\Logs";
        count += static_cast<int>(regSubkeys(HKEY_USERS, base).size());
    }
    return count;
}

// 1.97: GDID ValidDeviceId copies under DeviceIdentities\production\<SID>.
std::vector<GdidValidDeviceIdCopy> gdidValidDeviceIdCopies()
{
    std::vector<GdidValidDeviceIdCopy> out;
    const wchar_t* base = L"\\Software\\Microsoft\\IdentityCRL\\DeviceIdentities\\production";
    for (const wchar_t* hive : { L".DEFAULT", L"S-1-5-18" }) {
        const std::wstring root = std::wstring(hive) + base;
        for (const std::wstring& sub : regSubkeys(HKEY_USERS, root)) {
            if (_wcsicmp(sub.c_str(), L"Logs") == 0) continue;
            std::wstring value;
            if (!regReadString(HKEY_USERS, root + L"\\" + sub, L"ValidDeviceId", value)) continue;
            const std::string text = utf8(value);
            if (text.empty()) continue;
            out.push_back(GdidValidDeviceIdCopy{ utf8(hive), utf8(sub), text });
        }
    }
    return out;
}

// 1.98: every OneSettings QueryParameters deviceid/deviceId copy under the
// OneSettings trees. All copies hold the same Windows device id as SQM
// MachineId. Read-only.
std::vector<OneSettingsDeviceIdCopy> oneSettingsDeviceIdCopies()
{
    std::vector<OneSettingsDeviceIdCopy> out;
    for (const wchar_t* rootPath : kOneSettingsRoots) {
        if (!keyExists(HKEY_LOCAL_MACHINE, rootPath)) continue;
        scanOneSettingsTree(HKEY_LOCAL_MACHINE, rootPath, 0, out);
    }
    return out;
}

// 1.92: --spoof --run note lines. Pure, tested.
std::string runStartNote(const std::string& command)
{
    if (command.empty()) return std::string();
    return "[run] starting " + command + " - the backup is restored when it exits";
}

std::string runTargetNote(const std::string& command, bool dryRun)
{
    if (command.empty()) return std::string();
    if (dryRun)
        return "[run] dry run: would start " + command + " after the spoof and restore the backup when it exits";
    return "[run] " + command + " exited - restoring original IDs";
}

// 1.93: --clean --run note lines. Pure, tested.
std::string cleanRunNote(const std::string& command, bool dryRun)
{
    if (command.empty()) return std::string();
    if (dryRun)
        return "[run] dry run: would start " + command + " after the clean";
    return "[run] started " + command;
}

// 1.90: count of LogonUI last-user values and SessionData subkeys. Read-only.
int scanLogonUiTrace()
{
    const wchar_t* kLogonUi = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI";
    int entries = 0;
    for (const std::wstring& name : logonUiTraceValues()) {
        DWORD type = 0;
        std::vector<uint8_t> data;
        if (regRead(HKEY_LOCAL_MACHINE, kLogonUi, name.c_str(), type, data)) ++entries;
    }
    const std::wstring sessionData = std::wstring(kLogonUi) + L"\\SessionData";
    entries += static_cast<int>(regSubkeys(HKEY_LOCAL_MACHINE, sessionData).size());
    return entries;
}

// 1.90: removes old device keys (USB, HID, Bluetooth) and old paired Bluetooth
// devices / link keys. Connected devices stay. With quarantine each removed
// key tree is saved as a .hiv file first.
int cleanDeviceHistory(std::vector<std::string>& notes, bool dryRun, CleanQuarantine* q)
{
    int stale = 0;
    int removed = 0;
    int failed = 0;
    int hiveIndex = 0;
    auto saveKey = [&](const std::string& keyPath) -> bool {
        if (!q || !q->active) return true;
        const std::string hiveRel = quarantineKeyHiveRel(++hiveIndex);
        std::string error;
        if (!quarantineSaveKeyTree(q->id, keyPath, hiveRel, error)) {
            ++failed;
            notes.push_back("Device history: could not save " + keyPath + " (" + error + ")");
            return false;
        }
        q->keys.push_back({ keyPath, hiveRel });
        return true;
    };
    for (const std::wstring& rootPath : deviceHistoryRoots()) {
        const std::wstring enumName = rootPath.substr(rootPath.find_last_of(L'\\') + 1);
        HKEY rootKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, rootPath.c_str(), 0,
                dryRun ? KEY_READ : KEY_ALL_ACCESS, &rootKey) != ERROR_SUCCESS)
            continue;
        for (const std::wstring& model : regSubkeys(HKEY_LOCAL_MACHINE, rootPath)) {
            const std::wstring modelPath = rootPath + L"\\" + model;
            HKEY modelKey = nullptr;
            if (RegOpenKeyExW(rootKey, model.c_str(), 0,
                    dryRun ? KEY_READ : KEY_ALL_ACCESS, &modelKey) != ERROR_SUCCESS)
                continue;
            const std::vector<std::wstring> instances = regSubkeys(HKEY_LOCAL_MACHINE, modelPath);
            std::vector<std::wstring> staleInstances;
            int presentCount = 0;
            for (const std::wstring& inst : instances) {
                if (deviceInstancePresent(enumName + L"\\" + model + L"\\" + inst)) { ++presentCount; continue; }
                staleInstances.push_back(inst);
            }
            if (staleInstances.empty()) { RegCloseKey(modelKey); continue; }
            stale += static_cast<int>(staleInstances.size());
            if (dryRun) { RegCloseKey(modelKey); continue; }
            const bool wholeModel = presentCount == 0 && staleInstances.size() == instances.size();
            if (wholeModel) {
                RegCloseKey(modelKey);
                if (saveKey("HKLM\\" + utf8(modelPath))) {
                    if (deleteKeyTree(rootKey, model) > 0) removed += static_cast<int>(staleInstances.size());
                    else failed += static_cast<int>(staleInstances.size());
                }
                continue;
            }
            for (const std::wstring& inst : staleInstances) {
                if (!saveKey("HKLM\\" + utf8(modelPath) + "\\" + utf8(inst))) continue;
                if (deleteKeyTree(modelKey, inst) > 0) ++removed; else ++failed;
            }
            RegCloseKey(modelKey);
        }
        RegCloseKey(rootKey);
    }
    const std::wstring wpdRoot = L"SYSTEM\\CurrentControlSet\\Enum\\SWD\\WPDBUSENUM";
    HKEY wpdKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wpdRoot.c_str(), 0,
            dryRun ? KEY_READ : KEY_ALL_ACCESS, &wpdKey) == ERROR_SUCCESS) {
        for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, wpdRoot)) {
            std::wstring upper = sub;
            for (wchar_t& c : upper) if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - 32);
            if (upper.find(L"USBSTOR") == std::wstring::npos) continue;
            if (deviceInstancePresent(L"SWD\\WPDBUSENUM\\" + sub)) continue;
            ++stale;
            if (dryRun) continue;
            if (!saveKey("HKLM\\" + utf8(wpdRoot) + "\\" + utf8(sub))) continue;
            if (deleteKeyTree(wpdKey, sub) > 0) ++removed; else ++failed;
        }
        RegCloseKey(wpdKey);
    }
    // 1.91: old volume instances under Enum\STORAGE\Volume (old USB disks keep
    // their serial in the instance id). Present volumes stay.
    const std::wstring storageRoot = L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE\\Volume";
    HKEY storageKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, storageRoot.c_str(), 0,
            dryRun ? KEY_READ : KEY_ALL_ACCESS, &storageKey) == ERROR_SUCCESS) {
        for (const std::wstring& inst : regSubkeys(HKEY_LOCAL_MACHINE, storageRoot)) {
            if (deviceInstancePresent(L"STORAGE\\Volume\\" + inst)) continue;
            ++stale;
            if (dryRun) continue;
            if (!saveKey("HKLM\\" + utf8(storageRoot) + "\\" + utf8(inst))) continue;
            if (deleteKeyTree(storageKey, inst) > 0) ++removed; else ++failed;
        }
        RegCloseKey(storageKey);
    }
    // 1.90: old paired Bluetooth devices and link keys. A paired device that is
    // not connected right now is removed too (pair it again to use it).
    const std::vector<std::wstring> present = presentBluetoothInstances();
    const std::wstring devicesRoot = L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices";
    HKEY devicesKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, devicesRoot.c_str(), 0,
            dryRun ? KEY_READ : KEY_ALL_ACCESS, &devicesKey) == ERROR_SUCCESS) {
        for (const std::wstring& mac : regSubkeys(HKEY_LOCAL_MACHINE, devicesRoot)) {
            if (bluetoothMacPresent(mac, present)) continue;
            ++stale;
            if (dryRun) continue;
            if (!saveKey("HKLM\\" + utf8(devicesRoot) + "\\" + utf8(mac))) continue;
            if (deleteKeyTree(devicesKey, mac) > 0) ++removed; else ++failed;
        }
        RegCloseKey(devicesKey);
    }
    const std::wstring keysRoot = L"SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Keys";
    HKEY keysKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keysRoot.c_str(), 0,
            dryRun ? KEY_READ : KEY_ALL_ACCESS, &keysKey) == ERROR_SUCCESS) {
        for (const std::wstring& adapter : regSubkeys(HKEY_LOCAL_MACHINE, keysRoot)) {
            const std::wstring adapterPath = keysRoot + L"\\" + adapter;
            HKEY adapterKey = nullptr;
            if (RegOpenKeyExW(keysKey, adapter.c_str(), 0,
                    dryRun ? KEY_READ : KEY_ALL_ACCESS, &adapterKey) != ERROR_SUCCESS)
                continue;
            for (const std::wstring& mac : regSubkeys(HKEY_LOCAL_MACHINE, adapterPath)) {
                if (bluetoothMacPresent(mac, present)) continue;
                ++stale;
                if (dryRun) continue;
                if (!saveKey("HKLM\\" + utf8(adapterPath) + "\\" + utf8(mac))) continue;
                if (deleteKeyTree(adapterKey, mac) > 0) ++removed; else ++failed;
            }
            RegCloseKey(adapterKey);
        }
        RegCloseKey(keysKey);
    }
    if (dryRun) {
        if (stale > 0) notes.push_back(deviceHistoryNote(stale, true, false));
    } else if (removed > 0) {
        notes.push_back(deviceHistoryNote(removed, false, q && q->active));
    }
    return removed;
}

// 1.90: count and size of the trace event log files on this PC. Read-only.
int countEventLogFiles(uint64_t& bytes)
{
    bytes = 0;
    int files = 0;
    const std::wstring logDir = L"C:\\Windows\\System32\\winevt\\Logs\\";
    for (const std::wstring& channel : eventLogTraceChannels()) {
        std::error_code ec;
        const std::filesystem::path file = std::filesystem::path(logDir + eventLogFileName(channel));
        if (!std::filesystem::is_regular_file(file, ec)) continue;
        const uintmax_t size = std::filesystem::file_size(file, ec);
        if (ec) continue;
        ++files;
        bytes += static_cast<uint64_t>(size);
    }
    return files;
}

// 1.90: clears the trace event log channels (EvtClearLog). Never Security.
int cleanEventLogs(std::vector<std::string>& notes, bool dryRun, bool includeSystemLogs)
{
    std::vector<std::wstring> channels = eventLogTraceChannels();
    if (includeSystemLogs) {
        channels.push_back(L"System");
        channels.push_back(L"Application");
    }
    const std::wstring logDir = L"C:\\Windows\\System32\\winevt\\Logs\\";
    int cleared = 0;
    int failed = 0;
    uint64_t bytes = 0;
    for (const std::wstring& channel : channels) {
        std::error_code ec;
        const std::filesystem::path file = std::filesystem::path(logDir + eventLogFileName(channel));
        if (!std::filesystem::is_regular_file(file, ec)) continue;
        if (dryRun) {
            const uintmax_t size = std::filesystem::file_size(file, ec);
            ++cleared;
            if (!ec) bytes += static_cast<uint64_t>(size);
            continue;
        }
        if (EvtClearLog(nullptr, channel.c_str(), nullptr, 0) == ERROR_SUCCESS) ++cleared;
        else ++failed;
    }
    const std::string note = eventLogNote(cleared, bytes, failed, dryRun);
    if (!note.empty()) notes.push_back(note);
    return cleared;
}

int cleanTraces(std::vector<std::string>& notes, bool dryRun, unsigned categories,
    bool allUsers, bool quarantine, bool displayCache, std::string* quarantineId,
    bool deviceHistory, bool rebootDelete, bool eventLogs)
{
    auto envPath = [](const wchar_t* name) {
        wchar_t buffer[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(name, buffer, MAX_PATH);
        return n ? utf8(std::wstring(buffer, n)) : std::string();
    };
    const std::string local = envPath(L"LOCALAPPDATA");
    const std::string appdata = envPath(L"APPDATA");
    const std::string programData = envPath(L"ProgramData");

    // 1.87: --clean --quarantine moves files into a session folder instead of
    // deleting them. Dry run never creates a session.
    CleanQuarantine q;
    if (quarantine && !dryRun) {
        q.active = true;
        const std::string base = timestamp();
        q.id = base;
        int suffix = 1;
        std::error_code idEc;
        while (std::filesystem::exists(std::filesystem::path(widen(quarantineRoot() + "\\" + q.id)), idEc))
            q.id = base + "-" + std::to_string(++suffix);
        q.created = base;
    }
    auto removeFile = [&](const std::filesystem::path& path, std::error_code& ec) {
        return cleanRemoveFile(path, dryRun, q.active ? &q : nullptr, ec);
    };

    int removed = 0;
    // 1.94: shared folder cleaner for --clean files and --clean --only anticheat.
    auto cleanTraceDirs = [&](std::vector<std::string> dirs) {
        // 1.79: TEMP and LOCALAPPDATA\Temp are often the same folder; count it once.
        std::vector<std::string> unique;
        for (const std::string& dir : dirs) {
            bool seen = false;
            for (const std::string& u : unique) {
                if (_stricmp(u.c_str(), dir.c_str()) == 0) { seen = true; break; }
            }
            if (!seen) unique.push_back(dir);
        }
        int total = 0;
        for (const std::string& dir : unique) {
            std::error_code ec;
            const std::filesystem::path root = std::filesystem::path(widen(dir));
            if (!std::filesystem::exists(root, ec)) continue;
            int inDir = 0;
            std::filesystem::recursive_directory_iterator it(root,
                std::filesystem::directory_options::skip_permission_denied, ec);
            const std::filesystem::recursive_directory_iterator end;
            for (; it != end && !ec; it.increment(ec)) {
                std::error_code removeEc;
                if (!it->is_regular_file(removeEc)) continue;
                if (dryRun) { ++inDir; continue; }
                if (removeFile(it->path(), removeEc)) ++inDir;
            }
            if (inDir > 0) notes.push_back(dir + ": " + std::to_string(inDir) + (inDir == 1 ? " file" : " files"));
            total += inDir;
        }
        return total;
    };
    if (categories & kCleanFiles) {
        std::vector<std::string> dirs = traceDirTargets(envPath(L"TEMP"), local, appdata, programData);
        // 1.90: Firefox crash dumps and minidumps of the current user.
        for (const std::string& dir : firefoxCrashDirs(appdata)) dirs.push_back(dir);
        removed += cleanTraceDirs(dirs);

        // Explorer thumbnail / icon cache and startup logs: only the files, not the directory.
        if (local.size() > 10) {
            const std::filesystem::path explorerDir = std::filesystem::path(widen(local)) / L"Microsoft" / L"Windows" / L"Explorer";
            std::error_code ec;
            if (std::filesystem::exists(explorerDir, ec)) {
                int inDir = 0;
                int startupLogs = 0;
                for (const auto& entry : std::filesystem::directory_iterator(explorerDir,
                        std::filesystem::directory_options::skip_permission_denied, ec)) {
                    const std::wstring name = entry.path().filename().wstring();
                    const bool cache = (name.rfind(L"thumbcache_", 0) == 0 || name.rfind(L"iconcache_", 0) == 0)
                        && entry.path().extension() == L".db";
                    // 1.86: Explorer startup logs (ETL).
                    const bool startup = name.rfind(L"ExplorerStartupLog", 0) == 0
                        && entry.path().extension() == L".etl";
                    if (!cache && !startup) continue;
                    if (dryRun) { if (cache) ++inDir; else ++startupLogs; continue; }
                    std::error_code removeEc;
                    if (removeFile(entry.path(), removeEc)) {
                        if (cache) ++inDir; else ++startupLogs;
                    }
                }
                if (inDir > 0) notes.push_back("thumbnail cache: " + std::to_string(inDir) + (inDir == 1 ? " file" : " files"));
                if (startupLogs > 0) notes.push_back("Explorer startup logs: " + std::to_string(startupLogs) + (startupLogs == 1 ? " file" : " files"));
                removed += inDir + startupLogs;
            }
        }

        // 1.82: PowerShell command history and SetupAPI device install logs.
        // 1.83: icon cache and the old RecentFileCache.
        {
            std::vector<std::pair<std::string, std::string>> files = traceFileTargets(appdata);
            for (const auto& extra : traceSystemFiles(local)) files.push_back(extra);
            // 1.95: Windows Diagnosis telemetry store (EventStore.db* and events*.rbs).
            for (const std::string& file : diagnosisStoreFiles(programData))
                files.push_back({ "Diagnosis store", file });
            for (const char* label : { "PowerShell history", "setupapi logs", "PCA logs", "IconCache", "RecentFileCache", "Memory dump", "Rockstar log", "Diagnosis store" }) {
                int count = 0;
                for (const auto& file : files) {
                    if (file.first != label) continue;
                    std::error_code ec;
                    const std::filesystem::path path = std::filesystem::path(widen(file.second));
                    if (!std::filesystem::is_regular_file(path, ec)) continue;
                    if (!dryRun && !removeFile(path, ec)) continue;
                    ++count;
                }
                if (count > 0) {
                    notes.push_back(std::string(label) + ": " + std::to_string(count) + (count == 1 ? " file" : " files"));
                    removed += count;
                }
            }
        }

        // 1.84: Recycle Bin: deleted files can still hold old tool names and
        // paths. Empty it with no prompt, no progress bar and no sound.
        {
            int binFiles = 0;
            std::error_code ec;
            const std::filesystem::path bin = L"C:\\$Recycle.Bin";
            if (std::filesystem::exists(bin, ec)) {
                std::filesystem::recursive_directory_iterator it(bin,
                    std::filesystem::directory_options::skip_permission_denied, ec);
                const std::filesystem::recursive_directory_iterator end;
                for (; it != end && !ec && binFiles < 100000; it.increment(ec))
                    if (it->is_regular_file(ec)) ++binFiles;
            }
            if (binFiles > 0) {
                const std::string note = "Recycle Bin: " + std::to_string(binFiles) + (binFiles == 1 ? " file" : " files")
                    + (q.active ? " (emptied, not quarantined)" : "");
                if (dryRun) {
                    notes.push_back(note);
                } else if (SUCCEEDED(SHEmptyRecycleBinW(nullptr, nullptr,
                        SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND))) {
                    notes.push_back(note);
                    removed += binFiles;
                }
            }
        }
    }

    // 1.94: --clean --only anticheat: anti-cheat logs, caches and EAC
    // registry. When files or registry are on, those blocks do the same work.
    if (categories & kCleanAntiCheat) {
        if (!(categories & (kCleanFiles | kCleanCaches))) {
            removed += cleanTraceDirs(antiCheatTraceDirs(local, appdata, programData));
        }
        if (!(categories & kCleanRegistry)) {
            for (const TraceRegTarget& target : antiCheatRegistryTargets()) {
                int entries = 0;
                if (target.kind == kTraceValues) {
                    entries = clearAllValues(target.root, target.path, dryRun);
                } else if (target.kind == kTraceMru) {
                    entries = clearMruValues(target.root, target.path, dryRun);
                } else if (target.kind == kTraceTree) {
                    entries = deleteKeyTree(target.root, target.path, dryRun);
                } else if (target.kind == kTraceSubkeys) {
                    const std::wstring base = target.path;
                    for (const std::wstring& sub : regSubkeys(target.root, base))
                        entries += deleteKeyTree(target.root, base + L"\\" + sub, dryRun);
                } else if (target.kind == kTraceValue && target.value) {
                    DWORD type = 0;
                    std::vector<uint8_t> data;
                    if (regRead(target.root, target.path, target.value, type, data)) {
                        if (dryRun || regDelete(target.root, target.path, target.value)) entries = 1;
                    }
                }
                if (entries > 0)
                    notes.push_back(std::string(target.label) + ": " + entryCountText(entries));
            }
        }
    }

    // 1.87: --clean --all-users: file traces of the other user profiles.
    // Registry hives of other users are not loaded, so only files are cleared.
    if (allUsers && (categories & (kCleanFiles | kCleanCaches | kCleanAntiCheat))) {
        wchar_t userBuf[256]{};
        const DWORD userLen = GetEnvironmentVariableW(L"USERNAME", userBuf, 256);
        const std::string currentUser = userLen ? utf8(std::wstring(userBuf, userLen)) : std::string();
        const std::vector<std::string> profiles = otherUserProfileDirs("C:\\Users", currentUser);
        int profilesWithFiles = 0;
        for (const std::string& profile : profiles) {
            std::vector<std::string> dirs;
            if (categories & kCleanFiles) {
                const std::vector<std::string> traceDirs = otherUserTraceDirs(profile);
                dirs.insert(dirs.end(), traceDirs.begin(), traceDirs.end());
            }
            if (categories & kCleanCaches) {
                const std::vector<std::string> cacheDirs = otherUserCacheDirs(profile);
                dirs.insert(dirs.end(), cacheDirs.begin(), cacheDirs.end());
            }
            if ((categories & kCleanAntiCheat) && !(categories & kCleanFiles)) {
                const std::vector<std::string> antiCheatDirs = otherUserAntiCheatDirs(profile);
                dirs.insert(dirs.end(), antiCheatDirs.begin(), antiCheatDirs.end());
            }
            int inProfile = 0;
            for (const std::string& dir : dirs) {
                std::error_code ec;
                const std::filesystem::path root = std::filesystem::path(widen(dir));
                if (!std::filesystem::exists(root, ec)) continue;
                std::filesystem::recursive_directory_iterator it(root,
                    std::filesystem::directory_options::skip_permission_denied, ec);
                const std::filesystem::recursive_directory_iterator end;
                for (; it != end && !ec; it.increment(ec)) {
                    std::error_code removeEc;
                    if (!it->is_regular_file(removeEc)) continue;
                    if (dryRun) { ++inProfile; continue; }
                    if (removeFile(it->path(), removeEc)) ++inProfile;
                }
            }
            if (categories & kCleanFiles) {
                for (const std::string& file : otherUserTraceFiles(profile)) {
                    std::error_code ec;
                    const std::filesystem::path path = std::filesystem::path(widen(file));
                    if (!std::filesystem::is_regular_file(path, ec)) continue;
                    if (dryRun) { ++inProfile; continue; }
                    if (removeFile(path, ec)) ++inProfile;
                }
                const std::filesystem::path explorerDir = std::filesystem::path(widen(profile))
                    / L"AppData" / L"Local" / L"Microsoft" / L"Windows" / L"Explorer";
                std::error_code ec;
                if (std::filesystem::exists(explorerDir, ec)) {
                    for (const auto& entry : std::filesystem::directory_iterator(explorerDir,
                            std::filesystem::directory_options::skip_permission_denied, ec)) {
                        const std::wstring name = entry.path().filename().wstring();
                        const bool cache = (name.rfind(L"thumbcache_", 0) == 0 || name.rfind(L"iconcache_", 0) == 0)
                            && entry.path().extension() == L".db";
                        const bool startup = name.rfind(L"ExplorerStartupLog", 0) == 0
                            && entry.path().extension() == L".etl";
                        if (!cache && !startup) continue;
                        if (dryRun) { ++inProfile; continue; }
                        std::error_code removeEc;
                        if (removeFile(entry.path(), removeEc)) ++inProfile;
                    }
                }
            }
            if (inProfile > 0) {
                const std::string name = utf8(std::filesystem::path(widen(profile)).filename().wstring());
                notes.push_back("other user " + name + ": " + std::to_string(inProfile) + (inProfile == 1 ? " file" : " files"));
                ++profilesWithFiles;
                removed += inProfile;
            }
        }
        if (profilesWithFiles == 0) notes.push_back("other users: no files to remove");
    }

    if (categories & kCleanNetwork) {
        if (dryRun) {
            notes.push_back("DNS cache: would flush");
            notes.push_back("ARP cache: would clear");
        } else {
            if (runHidden(L"ipconfig /flushdns")) notes.push_back("DNS cache flushed");
            if (runHidden(L"netsh interface ip delete arpcache")) notes.push_back("ARP cache cleared");
        }
    }

    if (categories & kCleanRegistry) {
        // 1.88: per-user registry traces (current user). The same helper runs
        // for the other user hives below when --all-users is on.
        cleanUserRegistryTraces(HKEY_CURRENT_USER, notes, dryRun);

        // BAM / DAM (Background / Desktop Activity Moderator): last-executed
        // binaries per user SID. 1.86: also the old bam\UserSettings path and
        // the DAM keys (connected standby devices).
        {
            const wchar_t* bamPaths[] = {
                L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
                L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings",
                L"SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings",
            };
            int entries = 0;
            for (const wchar_t* path : bamPaths) {
                for (const std::wstring& sid : regSubkeys(HKEY_LOCAL_MACHINE, path))
                    entries += clearAllValues(HKEY_LOCAL_MACHINE, std::wstring(path) + L"\\" + sid, dryRun);
            }
            if (entries > 0) notes.push_back("BAM/DAM history: " + entryCountText(entries));
        }

        // 1.79: telemetry / defrag keys (btbd/hwid list).
        {
            struct KeyTarget { const char* label; HKEY root; const wchar_t* path; };
            const KeyTarget keyTargets[] = {
                { "DiagTrack settings requests", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack\\SettingsRequests" },
                { "defrag statistics", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Dfrg\\Statistics" },
            };
            for (const KeyTarget& target : keyTargets) {
                const int entries = deleteKeyTree(target.root, target.path, dryRun);
                if (entries > 0)
                    notes.push_back(std::string(target.label) + ": " + entryCountText(entries));
            }
        }

        // 1.81: Compatibility Assistant store (machine): one value per program.
        {
            const int entries = clearAllValues(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", dryRun);
            if (entries > 0)
                notes.push_back("Compatibility Assistant store (machine): " + entryCountText(entries));
        }

        // 1.83: AppCompatFlags machine keys: compatibility shim entries.
        {
            struct CompatTarget { const char* label; HKEY root; const wchar_t* path; };
            const CompatTarget compatTargets[] = {
                { "AppCompatFlags Custom", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom" },
                { "AppCompatFlags InstalledSDB", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\InstalledSDB" },
            };
            for (const CompatTarget& target : compatTargets) {
                const int entries = deleteKeyTree(target.root, target.path, dryRun);
                if (entries > 0)
                    notes.push_back(std::string(target.label) + ": " + entryCountText(entries));
            }
        }

        // 1.81: ShimCache (AppCompatCache): one blob of programs that ran. Windows
        // rebuilds it at boot.
        {
            const wchar_t* kShim = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache";
            DWORD type = 0;
            std::vector<uint8_t> blob;
            if (regRead(HKEY_LOCAL_MACHINE, kShim, L"AppCompatCache", type, blob)) {
                if (dryRun)
                    notes.push_back("ShimCache (AppCompatCache): 1 entry");
                else if (regDelete(HKEY_LOCAL_MACHINE, kShim, L"AppCompatCache"))
                    notes.push_back("ShimCache (AppCompatCache) cleared");
                else
                    notes.push_back("ShimCache (AppCompatCache): " + winError());
            }
        }

        // 1.84: machine-wide trace targets (AppCompatFlags Layers, DiagTrack
        // event log state, EAC registry, ReadyBoost, portable devices).
        for (const TraceRegTarget& target : traceRegistryTargets()) {
            if (target.root != HKEY_LOCAL_MACHINE) continue;
            int entries = 0;
            if (target.kind == kTraceValues) {
                entries = clearAllValues(target.root, target.path, dryRun);
            } else if (target.kind == kTraceMru) {
                entries = clearMruValues(target.root, target.path, dryRun);
            } else if (target.kind == kTraceTree) {
                entries = deleteKeyTree(target.root, target.path, dryRun);
            } else if (target.kind == kTraceSubkeys) {
                const std::wstring base = target.path;
                for (const std::wstring& sub : regSubkeys(target.root, base))
                    entries += deleteKeyTree(target.root, base + L"\\" + sub, dryRun);
            } else if (target.kind == kTraceValue && target.value) {
                DWORD type = 0;
                std::vector<uint8_t> data;
                if (regRead(target.root, target.path, target.value, type, data)) {
                    if (dryRun || regDelete(target.root, target.path, target.value)) entries = 1;
                }
            }
            if (entries > 0)
                notes.push_back(std::string(target.label) + ": " + entryCountText(entries));
        }

        // 1.92: GDID device logs under the system profiles (HKEY_USERS).
        {
            int entries = 0;
            for (const wchar_t* sid : { L".DEFAULT", L"S-1-5-18" }) {
                const std::wstring base = std::wstring(sid)
                    + L"\\Software\\Microsoft\\IdentityCRL\\DeviceIdentities\\production\\Logs";
                for (const std::wstring& sub : regSubkeys(HKEY_USERS, base))
                    entries += deleteKeyTree(HKEY_USERS, base + L"\\" + sub, dryRun);
            }
            if (entries > 0) notes.push_back("GDID device logs: " + entryCountText(entries));
        }

        // 1.87: monitor display cache (GraphicsDrivers Configuration,
        // Connectivity, ScaleFactors). Subkeys only; the parent keys stay.
        // Opt-in: the monitor layout resets after a reboot.
        if (displayCache) {
            int entries = 0;
            for (const std::wstring& path : displayCacheTargets()) {
                for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, path))
                    entries += deleteKeyTree(HKEY_LOCAL_MACHINE, path + L"\\" + sub, dryRun);
            }
            if (entries > 0) notes.push_back("Display cache: " + entryCountText(entries));
        }

        // 1.90: last logged-on user trace (lock screen user name and SID).
        {
            const wchar_t* kLogonUi = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI";
            int entries = 0;
            for (const std::wstring& name : logonUiTraceValues()) {
                DWORD type = 0;
                std::vector<uint8_t> data;
                if (regRead(HKEY_LOCAL_MACHINE, kLogonUi, name.c_str(), type, data)) {
                    if (dryRun || regDelete(HKEY_LOCAL_MACHINE, kLogonUi, name.c_str())) ++entries;
                }
            }
            const std::wstring sessionData = std::wstring(kLogonUi) + L"\\SessionData";
            for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, sessionData))
                entries += deleteKeyTree(HKEY_LOCAL_MACHINE, sessionData + L"\\" + sub, dryRun);
            if (entries > 0) notes.push_back("LogonUI last user: " + entryCountText(entries));
        }

        // 1.89: old device history (opt-in). Connected devices stay.
        // 1.90: USB, HID and Bluetooth devices.
        if (deviceHistory) cleanDeviceHistory(notes, dryRun, q.active ? &q : nullptr);

        // 1.88: --clean --all-users also cleans the registry traces of the
        // other user profiles. A hive that is not loaded is loaded under
        // HKEY_USERS, cleaned and unloaded again. Dry run never loads a hive.
        if (allUsers) {
            wchar_t userBuf[256]{};
            const DWORD userLen = GetEnvironmentVariableW(L"USERNAME", userBuf, 256);
            const std::string currentUser = userLen ? utf8(std::wstring(userBuf, userLen)) : std::string();
            wchar_t profileBuf[MAX_PATH]{};
            const DWORD profileLen = GetEnvironmentVariableW(L"USERPROFILE", profileBuf, MAX_PATH);
            const std::string usersRoot = usersRootFromProfile(profileLen ? utf8(std::wstring(profileBuf, profileLen)) : std::string());
            const std::vector<std::string> profiles = otherUserProfileDirs(usersRoot, currentUser);
            int hivesCleaned = 0;
            bool hiveProblem = false;
            for (const std::string& profile : profiles) {
                const std::string name = utf8(std::filesystem::path(widen(profile)).filename().wstring());
                const std::string hive = otherUserHivePath(profile);
                std::error_code ec;
                if (!std::filesystem::is_regular_file(std::filesystem::path(widen(hive)), ec)) continue;
                const std::string sid = profileSidForDir(profile);
                const std::wstring tempKey = widen(otherUserHiveKeyName(name));
                HKEY root = nullptr;
                bool unloadAfter = false;
                if (!sid.empty() && RegOpenKeyExW(HKEY_USERS, widen(sid).c_str(), 0,
                        dryRun ? KEY_READ : KEY_ALL_ACCESS, &root) == ERROR_SUCCESS) {
                    // The user is logged in: clean the loaded hive in place.
                } else if (RegOpenKeyExW(HKEY_USERS, tempKey.c_str(), 0,
                        dryRun ? KEY_READ : KEY_ALL_ACCESS, &root) == ERROR_SUCCESS) {
                    // A hive left loaded by an earlier run: clean it and unload.
                    unloadAfter = true;
                } else if (dryRun) {
                    notes.push_back("other user " + name + ": registry hive would be cleaned");
                    continue;
                } else {
                    enablePrivilege(L"SeBackupPrivilege");
                    enablePrivilege(L"SeRestorePrivilege");
                    if (RegLoadKeyW(HKEY_USERS, tempKey.c_str(), widen(hive).c_str()) != ERROR_SUCCESS) {
                        notes.push_back("other user " + name + ": hive busy or locked");
                        hiveProblem = true;
                        continue;
                    }
                    if (RegOpenKeyExW(HKEY_USERS, tempKey.c_str(), 0, KEY_ALL_ACCESS, &root) != ERROR_SUCCESS) {
                        RegUnLoadKeyW(HKEY_USERS, tempKey.c_str());
                        notes.push_back("other user " + name + ": hive could not be opened");
                        hiveProblem = true;
                        continue;
                    }
                    unloadAfter = true;
                }
                std::vector<std::string> subNotes;
                const int entries = cleanUserRegistryTraces(root, subNotes, dryRun);
                RegCloseKey(root);
                if (unloadAfter) RegUnLoadKeyW(HKEY_USERS, tempKey.c_str());
                if (entries > 0) {
                    notes.push_back("other user " + name + ": " + entryCountText(entries) + " registry");
                    ++hivesCleaned;
                }
            }
            if (hivesCleaned == 0 && !dryRun && !hiveProblem)
                notes.push_back("other users: no registry traces to remove");
        }
    }

    // NetworkList: one key per network profile / signature seen by the machine
    // (SSID, gateway MAC, first/last connected timestamps). Usage history only.
    if (categories & kCleanNetwork) {
        struct NetTarget { const char* label; const wchar_t* path; };
        const NetTarget netTargets[] = {
            { "NetworkList profiles", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles" },
            { "NetworkList signatures (unmanaged)", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged" },
            { "NetworkList signatures (managed)", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Managed" },
        };
        for (const NetTarget& target : netTargets) {
            HKEY key = nullptr;
            int entries = 0;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, target.path, 0, dryRun ? KEY_READ : KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
                std::vector<std::wstring> subs;
                for (DWORD index = 0;; ++index) {
                    wchar_t name[512]{};
                    DWORD length = 512;
                    if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    subs.emplace_back(name);
                }
                for (const std::wstring& sub : subs) {
                    if (dryRun) { ++entries; continue; }
                    if (deleteKeyTree(key, sub) > 0) ++entries;
                }
                RegCloseKey(key);
            }
            if (entries > 0)
                notes.push_back(std::string(target.label) + ": " + entryCountText(entries));
        }
    }

    // 1.81: NTFS USN change journal on the system volume: file activity
    // history that anti-cheat scanners read. Windows recreates it.
    if (categories & kCleanFiles) {
        std::string error;
        const wchar_t sys = systemVolumeLetter();
        if (deleteUsnJournal(sys, dryRun, error)) {
            notes.push_back(std::string("USN journal on ") + static_cast<char>(sys)
                + (dryRun ? ": 1 journal" : ": deleted"));
        } else if (error != "no journal" && !error.empty()) {
            notes.push_back("USN journal: " + error);
        }
    }

    // 1.89: locked traces (Amcache.hve, SRUM database). Delete now when
    // possible; otherwise schedule the delete for the next reboot.
    if ((categories & kCleanFiles) && rebootDelete) {
        std::vector<std::string> targets = rebootDeleteTargets();
        std::error_code ec;
        const std::filesystem::path sruDir = L"C:\\Windows\\System32\\sru";
        if (std::filesystem::exists(sruDir, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(sruDir,
                    std::filesystem::directory_options::skip_permission_denied, ec)) {
                std::error_code fileEc;
                if (!entry.is_regular_file(fileEc)) continue;
                const std::string name = utf8(entry.path().filename().wstring());
                if (!isSruTraceFile(name)) continue;
                const std::string full = utf8(entry.path().wstring());
                if (std::find(targets.begin(), targets.end(), full) == targets.end()) targets.push_back(full);
            }
        }
        // 1.90: AppCompat inventory databases (device PnP / USB / app inventory).
        const std::filesystem::path appCompatDir = L"C:\\Windows\\AppCompat\\Programs";
        if (std::filesystem::exists(appCompatDir, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(appCompatDir,
                    std::filesystem::directory_options::skip_permission_denied, ec)) {
                std::error_code fileEc;
                if (!entry.is_regular_file(fileEc)) continue;
                const std::string name = utf8(entry.path().filename().wstring());
                if (!isAppCompatInventoryFile(name)) continue;
                const std::string full = utf8(entry.path().wstring());
                if (std::find(targets.begin(), targets.end(), full) == targets.end()) targets.push_back(full);
            }
        }
        int deletedNow = 0;
        int scheduled = 0;
        int failed = 0;
        for (const std::string& path : targets) {
            std::error_code fileEc;
            if (!std::filesystem::is_regular_file(std::filesystem::path(widen(path)), fileEc)) continue;
            if (dryRun) { ++scheduled; continue; }
            std::error_code removeEc;
            if (std::filesystem::remove(std::filesystem::path(widen(path)), removeEc)) { ++deletedNow; continue; }
            if (scheduleDeleteOnReboot(path)) ++scheduled; else ++failed;
        }
        const std::string note = lockedTracesNote(deletedNow, scheduled, failed, dryRun);
        if (!note.empty()) notes.push_back(note);
    }

    // Event logs: Application and System only. Security is left alone.
    if (categories & kCleanLogs) {
        if (dryRun) {
            notes.push_back("event logs: Application, System");
        } else {
            for (const wchar_t* log : { L"Application", L"System" }) {
                HANDLE handle = OpenEventLogW(nullptr, log);
                if (!handle) continue;
                if (ClearEventLogW(handle, nullptr))
                    notes.push_back(std::string("event log ") + utf8(log) + " cleared");
                CloseEventLog(handle);
            }
        }
    }

    // 1.90: trace event log channels (opt-in). Security is never touched.
    if (eventLogs) cleanEventLogs(notes, dryRun, !(categories & kCleanLogs));

    // 1.85: launcher caches (Ubisoft, Riot, Epic, Discord, Xbox) and the
    // browser / IE caches that hold machine ids.
    if (categories & kCleanCaches) {
        removed += cleanLauncherCaches(notes, dryRun, q.active ? &q : nullptr);
        removed += cleanBrowserCaches(notes, dryRun, q.active ? &q : nullptr);
    }

    // 1.87: write the quarantine manifest so --quarantine-restore can put the
    // files back. Dry run never creates a session.
    if (q.active) {
        if (!q.files.empty() || !q.keys.empty()) {
            std::string error;
            if (quarantineWriteManifest(q.id, q.created, q.files, error, q.keys)) {
                notes.push_back("quarantine " + q.id + ": "
                    + quarantineMovedText(q.moved, static_cast<int>(q.keys.size()))
                    + " moved - restore with --quarantine-restore " + q.id);
                if (quarantineId) *quarantineId = q.id;
            } else {
                notes.push_back("quarantine " + q.id + ": " + error);
            }
        } else {
            std::error_code ec;
            std::filesystem::remove_all(std::filesystem::path(widen(quarantineRoot() + "\\" + q.id)), ec);
        }
    }
    return removed;
}

} // namespace spectre
