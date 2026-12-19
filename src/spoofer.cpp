#include "spoofer.hpp"

#include "smbios.hpp"

#include <winioctl.h>

#include <cstdio>
#include <cstring>
#include <filesystem>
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
const wchar_t* kSystemInformation = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";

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

std::string macWithColons(const std::string& hex)
{
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        if (!out.empty()) out.push_back(':');
        out.append(hex, i, 2);
    }
    return out;
}

void spoofRegistryIds(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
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
    const std::vector<Entry> entries = {
        textEntry(kCryptography, L"MachineGuid", randomGuidPlain(), false),
        textEntry(kHwProfiles, L"HwProfileGuid", randomGuid(), false),
        textEntry(kCurrentVersion, L"ProductId", randomProductId(), false),
        textEntry(kSqmClient, L"MachineId", randomGuid(), false),
        textEntry(kWindowsUpdate, L"SusClientId", randomGuidPlain(), true),
        textEntry(kWindowsUpdate, L"SusClientIdValidation", randomGuidPlain(), true),
        textEntry(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup", L"Pid", randomProductId(), true),
        textEntry(L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion", L"ProductId", randomProductId(), true),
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
}

void spoofSmbios(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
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
    if (!patchSmbiosTable(patched, result, message)) {
        report.failed.push_back("smbios: " + message);
        return;
    }
    if (opt.dryRun) {
        report.applied.push_back("smbios (dry run): " + message);
        return;
    }
    backup.recordRegistry(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData");
    if (!regWrite(HKEY_LOCAL_MACHINE, kMssmbios, L"SMBiosData", REG_BINARY, patched)) {
        report.failed.push_back("smbios: write failed (" + winError() + ")");
        return;
    }
    report.applied.push_back("smbios " + message + " (visible after reboot)");
}

// ComputerHardwareIds is derived from the SMBIOS table. When the SMBIOS spoof
// runs, regenerate it so the cached list matches the patched table. Only
// written when the value already exists; it is a REG_MULTI_SZ of GUIDs.
void spoofChid(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    DWORD type = 0;
    std::vector<uint8_t> current;
    if (!regRead(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds", type, current)) {
        report.skipped.push_back("registry ComputerHardwareIds: not present");
        return;
    }

    uint8_t pick = 0;
    randomBytes(&pick, 1);
    const int count = 2 + static_cast<int>(pick % 3); // 2..4 entries
    std::wstring multi;
    std::string first;
    for (int i = 0; i < count; ++i) {
        const std::string chid = randomChid();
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

        const std::string mac = randomMac(false);
        if (!writeRegValue(backup, HKEY_LOCAL_MACHINE, path, L"NetworkAddress", REG_SZ,
                stringBytes(widen(mac)), opt.dryRun)) {
            report.failed.push_back("mac " + utf8(desc) + ": " + winError());
            continue;
        }
        ++done;
        report.applied.push_back("mac " + utf8(desc) + " -> " + macWithColons(mac)
            + " (override; restart the adapter or reboot)");
    }
    if (done == 0 && report.failed.empty()) report.skipped.push_back("mac: no NIC class entries found");
}

// ---- volume serial ----------------------------------------------------------

struct VolumeInfo {
    wchar_t letter = 0;
    uint32_t serial = 0;
    uint32_t disk = 0;
    uint64_t offset = 0;
    std::vector<uint8_t> sector; // 512 byte boot sector
};

bool readVolumeInfo(wchar_t letter, VolumeInfo& out, std::string& error)
{
    const std::wstring volume = std::wstring(L"\\\\.\\") + letter + L":";
    // 1.6: try read/write first (needed by --spoof), then fall back to a
    // read-only handle so --list can report volume serials without elevation.
    HANDLE handle = CreateFileW(volume.c_str(), GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        handle = CreateFileW(volume.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, nullptr);
    }
    if (handle == INVALID_HANDLE_VALUE) {
        error = "open " + utf8(std::wstring(1, letter)) + ": " + winError();
        return false;
    }

    alignas(4096) uint8_t buffer[512]{};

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
    const bool readOk = ReadFile(handle, buffer, 512, &got, nullptr) && got == 512;
    CloseHandle(handle);
    if (!readOk) {
        error = "read " + utf8(std::wstring(1, letter)) + ": " + winError();
        return false;
    }

    // NTFS boot sector: OEM id at 0x03, serial at 0x48, 0x55AA signature at 0x1FE.
    if (std::memcmp(buffer + 3, "NTFS    ", 8) != 0) {
        error = utf8(std::wstring(1, letter)) + ": not NTFS, skipped";
        return false;
    }
    if (buffer[510] != 0x55 || buffer[511] != 0xAA) {
        error = utf8(std::wstring(1, letter)) + ": boot sector signature is invalid";
        return false;
    }

    out.letter = letter;
    out.serial = 0;
    std::memcpy(&out.serial, buffer + 0x48, sizeof(out.serial));
    out.disk = disk;
    out.offset = offset;
    out.sector.assign(buffer, buffer + 512);
    return true;
}

bool writeAlignedSector(HANDLE handle, uint64_t offset, const std::vector<uint8_t>& sector)
{
    alignas(4096) uint8_t buffer[512]{};
    std::memcpy(buffer, sector.data(), 512);
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) return false;
    DWORD written = 0;
    if (!WriteFile(handle, buffer, 512, &written, nullptr) || written != 512) return false;
    FlushFileBuffers(handle);
    return true;
}

// Writes the 512 byte boot sector back. Prefers a locked volume write; when the
// volume is the running system disk and cannot be locked, writes the same
// sector through the physical disk at the partition offset.
bool writeBootSector(wchar_t letter, uint32_t disk, uint64_t offset,
    const std::vector<uint8_t>& sector, std::string& error)
{
    if (sector.size() != 512) {
        error = "sector is not 512 bytes";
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
    for (wchar_t letter = L'C'; letter <= L'Z'; ++letter) {
        if ((mask & (1u << (letter - L'A'))) == 0) continue;
        const std::wstring root = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;

        VolumeInfo info;
        std::string error;
        if (!readVolumeInfo(letter, info, error)) {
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
            char text[96]{};
            std::snprintf(text, sizeof(text), "%08X -> %08X", info.serial, next);
            report.applied.push_back("volume " + label + " serial " + text + " (dry run)");
            continue;
        }

        backup.recordBootSector(std::wstring(1, letter) + L":", info.disk, info.offset, info.sector);

        std::vector<uint8_t> patched = info.sector;
        std::memcpy(patched.data() + 0x48, &next, sizeof(next));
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
        char text[96]{};
        std::snprintf(text, sizeof(text), "%08X -> %08X", info.serial, next);
        report.applied.push_back("volume " + label + " serial " + text);
    }
}

void spoofHostname(Backup& backup, const SpoofOptions& opt, SpoofReport& report)
{
    wchar_t current[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    std::wstring oldName;
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, current, &size)) oldName.assign(current, size);

    const std::wstring next = L"DESKTOP-" + widen(randomAlnum(7));
    if (opt.dryRun) {
        report.applied.push_back("hostname -> " + utf8(next) + " (dry run)");
        return;
    }
    backup.recordHostname(oldName);
    if (!SetComputerNameExW(ComputerNamePhysicalDnsHostname, next.c_str())) {
        report.failed.push_back("hostname: " + winError());
        return;
    }
    report.applied.push_back("hostname " + utf8(oldName) + " -> " + utf8(next) + " (visible after reboot)");
}

// ---- restore ----------------------------------------------------------------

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

void restoreBootSectors(Backup& backup, SpoofReport& report)
{
    for (const auto& entry : backup.data["boot_sectors"]) {
        const std::string volume = entry.value("volume", "");
        if (volume.empty()) continue;
        const uint32_t disk = entry.value("disk", 0);
        const uint64_t offset = entry.value("offset", 0);
        const std::vector<uint8_t> sector = hexDecode(entry.value("sector", ""));
        std::string error;
        if (sector.size() != 512 || !writeBootSector(volume[0], disk, offset, sector, error)) {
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
    if (SetComputerNameExW(ComputerNamePhysicalDnsHostname, name.c_str()))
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
        std::printf("  Volume %c: serial      : %08X\n", static_cast<char>(letter), info.serial);
        any = true;
    }
    if (!any) std::printf("  Volume serials      : none readable\n");
}

void printMacs()
{
    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
        if (sub.size() != 4) continue;
        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
        std::wstring desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, path, L"DriverDesc", desc)) continue;
        std::wstring override;
        const bool hasOverride = regReadString(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", override);
        std::printf("  NIC %-28s: %s\n", utf8(desc).c_str(),
            hasOverride ? ("override " + macWithColons(utf8(override))).c_str() : "(hardware MAC)");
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

SpoofReport runSpoof(const SpoofOptions& options, Backup& backup)
{
    SpoofReport report;
    if (options.registry) spoofRegistryIds(backup, options, report);
    if (options.smbios) {
        const size_t failedBefore = report.failed.size();
        spoofSmbios(backup, options, report);
        // 1.3: regenerate CHIDs only when the SMBIOS patch itself succeeded, so
        // the cached list never points at a table that was left alone.
        if (report.failed.size() == failedBefore) spoofChid(backup, options, report);
        else report.skipped.push_back("ComputerHardwareIds: skipped because the SMBIOS patch failed");
    }
    if (options.mac) spoofMac(backup, options, report);
    if (options.volume) spoofVolume(backup, options, report);
    if (options.hostname) spoofHostname(backup, options, report);

    if (!options.dryRun) {
        if (!backup.save()) report.failed.push_back("could not write backup to " + backup.path());
    }
    // 1.3: a dry run must be side-effect free: trace cleaning is skipped and
    // only reported (research P0).
    if (options.traces && options.dryRun) {
        report.applied.push_back("traces: would clean temp, prefetch, DNS/ARP, RDP MRU and shell history (dry run)");
    } else if (options.traces) {
        std::vector<std::string> notes;
        const int removed = cleanTraces(notes);
        report.applied.push_back("traces: removed " + std::to_string(removed) + " files");
        for (const std::string& note : notes) report.applied.push_back("traces: " + note);
    }
    return report;
}

SpoofReport runRestore(Backup& backup)
{
    SpoofReport report;
    if (!backup.exists()) {
        report.failed.push_back("no backup found at " + backup.path());
        return report;
    }
    backup.loadOrCreate();
    restoreRegistry(backup, report);
    restoreBootSectors(backup, report);
    restoreHostname(backup, report);
    if (report.ok()) backup.clearRestored();
    return report;
}

void printIdentifiers()
{
    printValue("MachineGuid", HKEY_LOCAL_MACHINE, kCryptography, L"MachineGuid");
    printValue("HwProfileGuid", HKEY_LOCAL_MACHINE, kHwProfiles, L"HwProfileGuid");
    printValue("ProductId", HKEY_LOCAL_MACHINE, kCurrentVersion, L"ProductId");
    printValue("Setup Pid", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup", L"Pid");
    printValue("SQM MachineId", HKEY_LOCAL_MACHINE, kSqmClient, L"MachineId");
    printValue("WU SusClientId", HKEY_LOCAL_MACHINE, kWindowsUpdate, L"SusClientId");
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
// of keys removed.
int deleteKeyTree(HKEY parent, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(parent, path.c_str(), 0, KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    int removed = 0;
    for (;;) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumKeyExW(key, 0, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        removed += deleteKeyTree(key, name);
    }
    RegCloseKey(key);
    if (RegDeleteKeyExW(parent, path.c_str(), KEY_WOW64_64KEY, 0) == ERROR_SUCCESS) ++removed;
    return removed;
}

// Deletes every value under a key except the MRU list headers.
int clearMruValues(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        if (_wcsicmp(name, L"MRUList") == 0 || _wcsicmp(name, L"MRUListEx") == 0) continue;
        names.emplace_back(name);
    }
    int deleted = 0;
    for (const std::wstring& name : names)
        if (RegDeleteValueW(key, name.c_str()) == ERROR_SUCCESS) ++deleted;
    RegCloseKey(key);
    return deleted;
}

int clearAllValues(HKEY root, const std::wstring& path)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_ALL_ACCESS, &key) != ERROR_SUCCESS) return 0;
    std::vector<std::wstring> names;
    for (DWORD index = 0;; ++index) {
        wchar_t name[512]{};
        DWORD length = 512;
        if (RegEnumValueW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        names.emplace_back(name);
    }
    int deleted = 0;
    for (const std::wstring& name : names)
        if (RegDeleteValueW(key, name.c_str()) == ERROR_SUCCESS) ++deleted;
    RegCloseKey(key);
    return deleted;
}

} // namespace

int cleanTraces(std::vector<std::string>& notes)
{
    std::vector<std::string> dirs;
    auto envPath = [](const wchar_t* name) {
        wchar_t buffer[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(name, buffer, MAX_PATH);
        return n ? utf8(std::wstring(buffer, n)) : std::string();
    };

    for (const auto& candidate : { envPath(L"TEMP"), envPath(L"LOCALAPPDATA") + "\\Temp" })
        if (!candidate.empty()) dirs.push_back(candidate);
    dirs.push_back("C:\\Windows\\Temp");
    dirs.push_back("C:\\Windows\\Prefetch");
    const std::string recent = envPath(L"APPDATA") + "\\Microsoft\\Windows\\Recent";
    if (!recent.empty() && recent.size() > 30) dirs.push_back(recent);
    const std::string local = envPath(L"LOCALAPPDATA");
    if (!local.empty() && local.size() > 10) {
        dirs.push_back(local + "\\D3DSCache");
        dirs.push_back(local + "\\CrashDumps");
        dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportArchive");
        dirs.push_back(local + "\\Microsoft\\Windows\\WER\\ReportQueue");
    }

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
            if (it->is_regular_file(removeEc) && std::filesystem::remove(it->path(), removeEc)) ++inDir;
        }
        if (inDir > 0) notes.push_back(dir + ": " + std::to_string(inDir) + " files");
        removed += inDir;
    }

    // Explorer thumbnail / icon cache: only the cache files, not the directory.
    if (!local.empty() && local.size() > 10) {
        const std::filesystem::path explorerDir = std::filesystem::path(widen(local)) / L"Microsoft" / L"Windows" / L"Explorer";
        std::error_code ec;
        if (std::filesystem::exists(explorerDir, ec)) {
            int inDir = 0;
            for (const auto& entry : std::filesystem::directory_iterator(explorerDir,
                    std::filesystem::directory_options::skip_permission_denied, ec)) {
                const std::wstring name = entry.path().filename().wstring();
                const bool cache = (name.rfind(L"thumbcache_", 0) == 0 || name.rfind(L"iconcache_", 0) == 0)
                    && entry.path().extension() == L".db";
                if (!cache) continue;
                std::error_code removeEc;
                if (std::filesystem::remove(entry.path(), removeEc)) ++inDir;
            }
            if (inDir > 0) notes.push_back("thumbnail cache: " + std::to_string(inDir) + " files");
            removed += inDir;
        }
    }

    if (runHidden(L"ipconfig /flushdns")) notes.push_back("DNS cache flushed");
    if (runHidden(L"netsh interface ip delete arpcache")) notes.push_back("ARP cache cleared");

    // Explorer / shell history.
    struct MruTarget { const char* label; const wchar_t* path; };
    const MruTarget mruTargets[] = {
        { "RDP history", L"Software\\Microsoft\\Terminal Server Client\\Default" },
        { "Run dialog history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU" },
        { "RecentDocs history", L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs" },
    };
    for (const MruTarget& target : mruTargets) {
        const int entries = clearMruValues(HKEY_CURRENT_USER, target.path);
        if (entries > 0) notes.push_back(std::string(target.label) + ": " + std::to_string(entries) + " entries");
    }

    // MountPoints2: one key per drive / share the user opened.
    {
        const std::wstring path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";
        HKEY key = nullptr;
        int entries = 0;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
            std::vector<std::wstring> subs;
            for (DWORD index = 0;; ++index) {
                wchar_t name[512]{};
                DWORD length = 512;
                if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                subs.emplace_back(name);
            }
            for (const std::wstring& sub : subs)
                if (deleteKeyTree(key, sub) > 0) ++entries;
            RegCloseKey(key);
        }
        if (entries > 0) notes.push_back("MountPoints2: " + std::to_string(entries) + " entries");
    }

    // UserAssist: ROT13-encoded list of launched programs (each child key holds a
    // Count subkey with the run data).
    {
        const std::wstring path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
        const int entries = deleteKeyTree(HKEY_CURRENT_USER, path) > 0 ? 1 : 0;
        if (entries > 0) notes.push_back("UserAssist history cleared");
    }

    // BAM (Background Activity Moderator): last-executed binaries per user SID.
    {
        const std::wstring path = L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings";
        int entries = 0;
        for (const std::wstring& sid : regSubkeys(HKEY_LOCAL_MACHINE, path))
            entries += clearAllValues(HKEY_LOCAL_MACHINE, path + L"\\" + sid);
        if (entries > 0) notes.push_back("BAM history: " + std::to_string(entries) + " entries");
    }

    // NetworkList: one key per network profile / signature seen by the machine
    // (SSID, gateway MAC, first/last connected timestamps). Usage history only.
    {
        struct NetTarget { const char* label; const wchar_t* path; };
        const NetTarget netTargets[] = {
            { "NetworkList profiles", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles" },
            { "NetworkList signatures (unmanaged)", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged" },
            { "NetworkList signatures (managed)", L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Managed" },
        };
        for (const NetTarget& target : netTargets) {
            HKEY key = nullptr;
            int entries = 0;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, target.path, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
                std::vector<std::wstring> subs;
                for (DWORD index = 0;; ++index) {
                    wchar_t name[512]{};
                    DWORD length = 512;
                    if (RegEnumKeyExW(key, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                    subs.emplace_back(name);
                }
                for (const std::wstring& sub : subs)
                    if (deleteKeyTree(key, sub) > 0) ++entries;
                RegCloseKey(key);
            }
            if (entries > 0)
                notes.push_back(std::string(target.label) + ": " + std::to_string(entries) + " entries");
        }
    }

    // Event logs: Application and System only. Security is left alone.
    for (const wchar_t* log : { L"Application", L"System" }) {
        HANDLE handle = OpenEventLogW(nullptr, log);
        if (!handle) continue;
        if (ClearEventLogW(handle, nullptr))
            notes.push_back(std::string("event log ") + utf8(log) + " cleared");
        CloseEventLog(handle);
    }
    return removed;
}

} // namespace spectre
