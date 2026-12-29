#include "consistency.hpp"
#include "edid.hpp"
#include "spoofer.hpp"
#include "util.hpp"

#include <cstring>
#include <ctime>

namespace spectre {

namespace {

std::string entryValue(const std::vector<AuditEntry>& entries, const char* label)
{
    for (const AuditEntry& entry : entries) {
        if (entry.label == label) return entry.present ? entry.value : std::string();
    }
    return {};
}

std::string lowerText(const std::string& text)
{
    std::string out = text;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool sameTextNoCase(const std::string& a, const std::string& b)
{
    return lowerText(a) == lowerText(b);
}

bool allSameChar(const std::string& text, char wanted)
{
    for (char c : text) {
        if (c == '-') continue;
        if (c != wanted) return false;
    }
    return !text.empty();
}

bool isGuidAnyText(const std::string& text)
{
    return isGuidText(text, true, false, 0) || isGuidText(text, true, true, 0)
        || isGuidText(text, false, false, 0) || isGuidText(text, false, true, 0);
}

} // namespace

ConsistencyReport consistencyCheck(const ConsistencyInput& input)
{
    ConsistencyReport report;
    auto issue = [&](const std::string& code, const std::string& message) {
        report.findings.push_back(ConsistencyFinding{ code, "issue", message });
        ++report.issues;
    };
    auto note = [&](const std::string& code, const std::string& message) {
        report.findings.push_back(ConsistencyFinding{ code, "note", message });
        ++report.notes;
    };

    const std::string machineGuid = entryValue(input.entries, "registry MachineGuid");
    if (!machineGuid.empty()) {
        ++report.checks;
        if (!isGuidText(machineGuid, false, false, 4))
            issue("machine-guid-shape", "MachineGuid does not look like a plain lowercase v4 GUID");
    }

    const std::string hwProfileGuid = entryValue(input.entries, "registry HwProfileGuid");
    if (!hwProfileGuid.empty()) {
        ++report.checks;
        if (!isGuidText(hwProfileGuid, true, false, 4))
            issue("hw-profile-guid-shape", "HwProfileGuid does not look like a braced lowercase v4 GUID");
    }

    const std::string sqmMachineId = entryValue(input.entries, "registry SQM MachineId");
    if (!sqmMachineId.empty()) {
        ++report.checks;
        if (!isGuidText(sqmMachineId, true, false, 4))
            issue("sqm-machine-id-shape", "SQM MachineId does not look like a braced lowercase v4 GUID");
    }
    // 1.98: the 32-bit view keeps its own SQM MachineId copy and must match.
    const std::string sqmMachineIdWow = entryValue(input.entries, "registry SQM MachineId (WOW64)");
    if (!sqmMachineIdWow.empty()) {
        ++report.checks;
        const bool shapeOk = isGuidText(sqmMachineIdWow, true, false, 4) || isGuidText(sqmMachineIdWow, true, true, 4);
        if (!shapeOk)
            issue("sqm-machine-id-shape", "SQM MachineId (WOW64) does not look like a braced v4 GUID");
        if (!sqmMachineId.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(sqmMachineId, sqmMachineIdWow))
                issue("sqm-machine-id-mismatch", "SQM MachineId (WOW64) does not match the 64-bit SQM MachineId");
        }
    }

    const std::string susClientId = entryValue(input.entries, "registry SusClientId");
    if (!susClientId.empty()) {
        ++report.checks;
        if (!isGuidText(susClientId, false, false, 4))
            issue("sus-client-id-shape", "SusClientId does not look like a plain lowercase v4 GUID");
    }

    // 1.89: Windows Update TraceId is a plain lowercase v4 GUID too.
    const std::string wuTraceId = entryValue(input.entries, "registry WU TraceId");
    if (!wuTraceId.empty()) {
        ++report.checks;
        if (!isGuidText(wuTraceId, false, false, 4))
            issue("wu-trace-id-shape", "WU TraceId does not look like a plain lowercase v4 GUID");
    }

    // 1.91: Windows Global Device Identifier (GDID): 16 hex chars, 0018 prefix.
    const std::string gdid = entryValue(input.entries, "registry GDID");
    if (!gdid.empty()) {
        ++report.checks;
        if (!isGdidHex(gdid))
            issue("gdid-shape", "GDID LID is not 16 hex digits with a 0018 prefix");
    }
    // 1.92: machine GDID LID copy and GDID Property value names.
    const std::string machineLid = entryValue(input.entries, "registry GDID machine LID");
    if (!machineLid.empty()) {
        ++report.checks;
        if (!isGdidHex(machineLid))
            issue("gdid-machine-lid-shape", "GDID machine LID is not 16 hex digits with a 0018 prefix");
    }
    if (!input.gdidProperties.empty()) {
        ++report.checks;
        bool ok = true;
        for (const std::string& name : input.gdidProperties) {
            if (!isGdidHex(name)) { ok = false; break; }
        }
        if (!ok)
            issue("gdid-property-shape", "GDID Property has a value name that is not 16 hex digits with a 0018 prefix");
    }
    // 1.97: GDID ValidDeviceId copies: 16 chars starting with 02, and the
    // .DEFAULT and S-1-5-18 copies of one SID must match.
    for (const GdidValidDeviceIdCopy& copy : input.gdidValidDeviceIds) {
        if (copy.value.empty()) continue;
        ++report.checks;
        if (!isValidDeviceIdShape(copy.value))
            issue("gdid-valid-deviceid-shape", "GDID ValidDeviceId for " + copy.sid + " is not 16 chars starting with 02");
    }
    for (size_t i = 0; i < input.gdidValidDeviceIds.size(); ++i) {
        const GdidValidDeviceIdCopy& a = input.gdidValidDeviceIds[i];
        if (a.value.empty()) continue;
        for (size_t j = i + 1; j < input.gdidValidDeviceIds.size(); ++j) {
            const GdidValidDeviceIdCopy& b = input.gdidValidDeviceIds[j];
            if (b.value.empty() || b.sid != a.sid || b.hive == a.hive) continue;
            ++report.checks;
            if (a.value != b.value)
                issue("gdid-valid-deviceid-mismatch", "GDID ValidDeviceId copies for " + a.sid
                    + " differ between " + a.hive + " and " + b.hive);
        }
    }
    // 1.92: Windows InstallationID is a plain lowercase GUID.
    const std::string installationId = entryValue(input.entries, "registry InstallationID");
    if (!installationId.empty()) {
        ++report.checks;
        if (!isGuidText(installationId, false, false, 0))
            issue("installation-id-shape", "InstallationID does not look like a plain lowercase GUID");
    }

    // 1.78: BuildGUID is a GUID (all f's on many retail installs, a random
    // GUID after a spoof). Any case and braces are fine.
    const std::string buildGuid = entryValue(input.entries, "registry BuildGUID");
    if (!buildGuid.empty()) {
        ++report.checks;
        const bool ok = isGuidText(buildGuid, true, false, 0) || isGuidText(buildGuid, false, false, 0)
            || isGuidText(buildGuid, true, true, 0) || isGuidText(buildGuid, false, true, 0);
        if (!ok)
            issue("build-guid-shape", "BuildGUID does not look like a GUID");
    }
    // 1.98: the 32-bit view keeps its own BuildGUID copy and must match.
    const std::string buildGuidWow = entryValue(input.entries, "registry BuildGUID (WOW64)");
    if (!buildGuidWow.empty()) {
        ++report.checks;
        const bool ok = isGuidText(buildGuidWow, true, false, 0) || isGuidText(buildGuidWow, false, false, 0)
            || isGuidText(buildGuidWow, true, true, 0) || isGuidText(buildGuidWow, false, true, 0);
        if (!ok)
            issue("build-guid-shape", "BuildGUID (WOW64) does not look like a GUID");
        if (!buildGuid.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(buildGuid, buildGuidWow))
                issue("build-guid-mismatch", "BuildGUID (WOW64) does not match the 64-bit BuildGUID");
        }
    }

    // 1.78: NVIDIA ChipsetMatchID is a decimal id (16 digits on most boards).
    const std::string chipsetId = entryValue(input.entries, "registry NVIDIA ChipsetMatchID");
    if (!chipsetId.empty()) {
        ++report.checks;
        bool digits = chipsetId.size() >= 8;
        for (char c : chipsetId) if (c < '0' || c > '9') digits = false;
        if (!digits)
            issue("nvidia-chipset-shape", "NVIDIA ChipsetMatchID is not a decimal id");
    }

    // 1.78: GPU UserModeDriverGUID is a braced GUID.
    const std::string gpuGuid = entryValue(input.entries, "registry GPU UserModeDriverGUID");
    if (!gpuGuid.empty()) {
        ++report.checks;
        if (!isGuidText(gpuGuid, true, false, 0) && !isGuidText(gpuGuid, true, true, 0))
            issue("gpu-driver-guid-shape", "UserModeDriverGUID is not a braced GUID");
    }

    // 1.78: TPM AIK hash is a SHA-1 (20 bytes) or SHA-256 (32 bytes) hash.
    const std::string aikHash = entryValue(input.entries, "registry TPM AIK hash");
    if (!aikHash.empty()) {
        ++report.checks;
        int bytes = 0;
        size_t i = 0;
        while (i < aikHash.size() && aikHash[i] >= '0' && aikHash[i] <= '9') {
            bytes = bytes * 10 + (aikHash[i] - '0');
            ++i;
        }
        if (i == 0 || (bytes != 20 && bytes != 32))
            issue("tpm-aik-hash-shape", "TPM WindowsAIKHash is not a 20 or 32 byte hash");
    }

    // 1.79: disk peripheral id cache is "<8 hex>-00000000-A".
    const std::string diskId = entryValue(input.entries, "registry DiskPeripheral id");
    if (!diskId.empty()) {
        ++report.checks;
        if (!isDiskIdShape(diskId))
            issue("disk-peripheral-shape", "DiskPeripheral id does not look like 8 hex digits and a suffix");
    }

    const std::string biosDate = entryValue(input.entries, "registry BIOSReleaseDate");

    // 1.80: the two BIOS date caches EAC reads must match the registry
    // BIOSReleaseDate mirror.
    const std::string biosCacheDate = entryValue(input.entries, "registry BIOS cache date");
    if (!biosDate.empty() && !biosCacheDate.empty()) {
        ++report.checks;
        if (!biosDatesMatch(biosDate, biosCacheDate))
            issue("bios-cache-date-mismatch", "HARDWARE\\DESCRIPTION\\System\\BIOS BIOSReleaseDate does not match the registry BIOSReleaseDate");
    }
    const std::string hwConfigBiosDate = entryValue(input.entries, "registry HardwareConfig BIOS date");
    if (!biosDate.empty() && !hwConfigBiosDate.empty()) {
        ++report.checks;
        if (!biosDatesMatch(biosDate, hwConfigBiosDate))
            issue("hwconfig-bios-date-mismatch", "HardwareConfig\\Current BIOSReleaseDate does not match the registry BIOSReleaseDate");
    }
    const std::string hwConfigGuid = entryValue(input.entries, "registry HardwareConfig GUID");
    if (!hwConfigGuid.empty()) {
        ++report.checks;
        if (!isGuidText(hwConfigGuid, true, false, 0))
            issue("hwconfig-guid-shape", "HardwareConfig LastConfig is not a braced GUID");
    }

    // 1.80: disk serial cache entries must keep the "XXXX_XXXX." shape.
    for (const AuditEntry& entry : input.entries) {
        if (entry.label.rfind("registry disk serial ", 0) != 0) continue;
        if (!entry.present || entry.value.empty()) continue;
        ++report.checks;
        if (!isDiskSerialShape(entry.value))
            issue("disk-serial-shape", entry.label + " does not look like XXXX_XXXX_XXXX.");
    }

    // 1.81: HardwareCache (HKCU) keeps the disk serial and two GUIDs.
    const std::string hwCacheSerial = entryValue(input.entries, "registry HardwareCache disk serial");
    if (!hwCacheSerial.empty()) {
        ++report.checks;
        if (!isDiskSerialShape(hwCacheSerial))
            issue("hwcache-disk-serial-shape", "HardwareCache HardDriveSerialNumber does not look like XXXX_XXXX_XXXX.");
    }
    for (const char* label : { "registry HardwareCache MachineGuid", "registry HardwareCache Uuid" }) {
        const std::string value = entryValue(input.entries, label);
        if (value.empty()) continue;
        ++report.checks;
        if (!isGuidText(value, false, false, 0) && !isGuidText(value, false, true, 0))
            issue("hwcache-guid-shape", std::string(label) + " is not a plain GUID");
    }

    // 1.94: DeveloperTools deviceid and OneDrive MachineGuidCollection are
    // plain GUIDs. OneDrive also caches the MachineGuid and must match it.
    const std::string devToolsId = entryValue(input.entries, "registry DeveloperTools deviceid");
    if (!devToolsId.empty()) {
        ++report.checks;
        if (!isGuidText(devToolsId, false, false, 0) && !isGuidText(devToolsId, false, true, 0))
            issue("devtools-deviceid-shape", "DeveloperTools deviceid is not a plain GUID");
    }
    const std::string oneDriveGuid = entryValue(input.entries, "registry OneDrive MachineGuid");
    if (!oneDriveGuid.empty()) {
        ++report.checks;
        if (!isGuidText(oneDriveGuid, false, false, 0) && !isGuidText(oneDriveGuid, false, true, 0))
            issue("onedrive-machine-guid-shape", "OneDrive MachineGuidCollection is not a plain GUID");
        const std::string registryMachineGuid = entryValue(input.entries, "registry MachineGuid");
        if (!registryMachineGuid.empty()) {
            ++report.checks;
            if (!sameTextNoCase(oneDriveGuid, registryMachineGuid))
                issue("onedrive-machine-guid-mismatch", "OneDrive MachineGuidCollection does not match the registry MachineGuid");
        }
    }

    // 1.98: mirror caches that copy values spectre rotates must agree.
    const std::string hwCacheGuid = entryValue(input.entries, "registry HardwareCache MachineGuid");
    if (!hwCacheGuid.empty() && !oneDriveGuid.empty()) {
        ++report.checks;
        if (!sameGuidNoCase(hwCacheGuid, oneDriveGuid))
            issue("hwcache-onedrive-guid-mismatch", "HardwareCache MachineGuid does not match OneDrive MachineGuidCollection");
    }
    std::vector<std::string> diskSerials;
    for (const AuditEntry& entry : input.entries) {
        if (entry.label.rfind("registry disk serial ", 0) == 0 && entry.present && !entry.value.empty())
            diskSerials.push_back(entry.value);
    }
    if (!hwCacheSerial.empty() && !diskSerials.empty()) {
        ++report.checks;
        bool matched = false;
        for (const std::string& serial : diskSerials)
            if (sameDiskSerial(hwCacheSerial, serial)) { matched = true; break; }
        if (!matched)
            issue("hwcache-disk-serial-mismatch", "HardwareCache disk serial does not match any SCSI disk serial cache");
    }
    // 1.98: DevDiv caches. DevMachineId copies DeveloperTools deviceid,
    // MachineGuid copies MachineGuid, DriveSerialNumber copies a disk serial.
    auto checkPlainGuid = [&](const char* label, const char* code) -> std::string {
        const std::string value = entryValue(input.entries, label);
        if (value.empty()) return value;
        ++report.checks;
        if (!isGuidText(value, false, false, 0) && !isGuidText(value, false, true, 0))
            issue(code, std::string(label) + " is not a plain GUID");
        return value;
    };
    const std::string devDivMachineId = checkPlainGuid("registry DevDiv DevMachineId", "devdiv-devmachine-id-shape");
    if (!devDivMachineId.empty() && !devToolsId.empty()) {
        ++report.checks;
        if (!sameGuidNoCase(devDivMachineId, devToolsId))
            issue("devdiv-devmachine-id-mismatch", "DevDiv DevMachineId does not match DeveloperTools deviceid");
    }
    const std::string devDivMachineGuid = checkPlainGuid("registry DevDiv MachineGuid", "devdiv-machine-guid-shape");
    if (!devDivMachineGuid.empty()) {
        const std::string registryMachineGuid = entryValue(input.entries, "registry MachineGuid");
        if (!registryMachineGuid.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(devDivMachineGuid, registryMachineGuid))
                issue("devdiv-machine-guid-mismatch", "DevDiv MachineGuid does not match the registry MachineGuid");
        }
    }
    checkPlainGuid("registry DevDiv InstallationId", "devdiv-installation-id-shape");
    const std::string devDivUuid = checkPlainGuid("registry DevDiv Installation UUID", "devdiv-installation-uuid-shape");
    if (!devDivUuid.empty()) {
        std::string expected = entryValue(input.entries, "smbios System UUID");
        const std::string lowerCache = lowerText(expected);
        if (expected.empty() || allSameChar(lowerCache, '0') || allSameChar(lowerCache, 'f'))
            expected = entryValue(input.entries, "hw firmware SMBIOS UUID");
        if (!expected.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(devDivUuid, expected))
                issue("devdiv-installation-uuid-mismatch", "DevDiv Installation UUID does not match the SMBIOS system UUID");
        }
    }
    const std::string devDivDrive = entryValue(input.entries, "registry DevDiv DriveSerial");
    if (!devDivDrive.empty()) {
        ++report.checks;
        if (!isDiskSerialShape(devDivDrive))
            issue("devdiv-drive-serial-shape", "DevDiv DriveSerialNumber does not look like XXXX_XXXX_XXXX.");
        if (!diskSerials.empty()) {
            ++report.checks;
            bool matched = false;
            for (const std::string& serial : diskSerials)
                if (sameDiskSerial(devDivDrive, serial)) { matched = true; break; }
            if (!matched)
                issue("devdiv-drive-serial-mismatch", "DevDiv DriveSerialNumber does not match any SCSI disk serial cache");
        }
    }
    // 1.98: Office ClientTelemetry MotherboardUUID copies HardwareCache Uuid.
    const std::string officeUuid = entryValue(input.entries, "registry Office MotherboardUUID");
    if (!officeUuid.empty()) {
        ++report.checks;
        if (!isGuidAnyText(officeUuid))
            issue("office-motherboard-uuid-shape", "Office MotherboardUUID is not a GUID");
        const std::string hwCacheUuid = entryValue(input.entries, "registry HardwareCache Uuid");
        if (!hwCacheUuid.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(officeUuid, hwCacheUuid))
                issue("office-motherboard-uuid-mismatch", "Office MotherboardUUID does not match HardwareCache Uuid");
        }
    }
    // 1.98: Blizzard Error UserUUID is a plain GUID; WMP DMR serial and UDN
    // are GUIDs too.
    const std::string blizzardUuid = entryValue(input.entries, "registry Blizzard Error UserUUID");
    if (!blizzardUuid.empty()) {
        ++report.checks;
        if (!isGuidText(blizzardUuid, false, false, 0) && !isGuidText(blizzardUuid, false, true, 0))
            issue("blizzard-useruuid-shape", "Blizzard Error UserUUID is not a plain GUID");
    }
    for (const char* label : { "registry WMP DMR serial", "registry WMP DMR UDN" }) {
        const std::string value = entryValue(input.entries, label);
        if (value.empty()) continue;
        ++report.checks;
        if (!isGuidAnyText(value))
            issue("wmp-dmr-guid-shape", std::string(label) + " is not a GUID");
    }

    // 1.95: Xbox Network Device ID: 16 uppercase hex digits that start with F.
    const std::string xboxDeviceId = entryValue(input.entries, "registry XboxLive DeviceId");
    if (!xboxDeviceId.empty()) {
        ++report.checks;
        if (!isXboxDeviceId(xboxDeviceId))
            issue("xboxlive-deviceid-shape", "XboxLive DeviceId is not 16 uppercase hex digits starting with F");
    }

    // 1.96: WPP recorder trace GUIDs are braced or plain GUIDs.
    for (const char* label : { "registry WppRecorder kbdhid", "registry WppRecorder kbdclass",
             "registry WppRecorder mouhid", "registry WppRecorder Win32kWPP" }) {
        const std::string wppGuid = entryValue(input.entries, label);
        if (wppGuid.empty()) continue;
        ++report.checks;
        const bool ok = isGuidText(wppGuid, true, false, 0) || isGuidText(wppGuid, true, true, 0)
            || isGuidText(wppGuid, false, false, 0) || isGuidText(wppGuid, false, true, 0);
        if (!ok) issue("wpp-trace-guid-shape", std::string(label) + " is not a GUID");
    }

    // 1.97: WPP tracing control GUIDs and the WOW6432Node copies must match.
    for (const char* label : { "registry Tracing Profile", "registry Tracing Profile (WOW64)",
             "registry Tracing FirewallAPI", "registry Tracing FirewallAPI (WOW64)",
             "registry Tracing NCDTrace", "registry Tracing PlugPlay" }) {
        const std::string tracingGuid = entryValue(input.entries, label);
        if (tracingGuid.empty()) continue;
        ++report.checks;
        const bool ok = isGuidText(tracingGuid, true, false, 0) || isGuidText(tracingGuid, true, true, 0)
            || isGuidText(tracingGuid, false, false, 0) || isGuidText(tracingGuid, false, true, 0);
        if (!ok) issue("tracing-guid-shape", std::string(label) + " is not a GUID");
    }
    {
        struct TracingPair { const char* mainLabel; const char* wowLabel; };
        const TracingPair tracingPairs[] = {
            { "registry Tracing Profile", "registry Tracing Profile (WOW64)" },
            { "registry Tracing FirewallAPI", "registry Tracing FirewallAPI (WOW64)" },
        };
        for (const TracingPair& pair : tracingPairs) {
            const std::string mainGuid = entryValue(input.entries, pair.mainLabel);
            const std::string wowGuid = entryValue(input.entries, pair.wowLabel);
            if (mainGuid.empty() || wowGuid.empty()) continue;
            ++report.checks;
            if (!sameTextNoCase(mainGuid, wowGuid))
                issue("tracing-guid-mismatch", std::string(pair.wowLabel) + " does not match " + pair.mainLabel);
        }
    }

    // 1.97: NVIDIA installer SystemID and BootCKCL GUID.
    const std::string nvidiaInstallerId = entryValue(input.entries, "registry NVIDIA Installer SystemID");
    if (!nvidiaInstallerId.empty()) {
        ++report.checks;
        const bool ok = isGuidText(nvidiaInstallerId, true, false, 0) || isGuidText(nvidiaInstallerId, true, true, 0)
            || isGuidText(nvidiaInstallerId, false, false, 0) || isGuidText(nvidiaInstallerId, false, true, 0);
        if (!ok) issue("nvidia-installer-id-shape", "NVIDIA Installer SystemID is not a GUID");
    }
    const std::string bootCkclGuid = entryValue(input.entries, "registry BootCKCL GUID");
    if (!bootCkclGuid.empty()) {
        ++report.checks;
        if (!isGuidText(bootCkclGuid, true, false, 0) && !isGuidText(bootCkclGuid, true, true, 0))
            issue("bootckcl-guid-shape", "BootCKCL GUID is not a braced GUID");
    }

    // 1.97: IE Registration and DefaultProductKey ProductId (retail or OEM).
    const std::string ieProductId = entryValue(input.entries, "registry IE ProductId");
    if (!ieProductId.empty()) {
        ++report.checks;
        if (!isProductIdLike(ieProductId))
            issue("ie-product-id-shape", "IE ProductId does not look like 00000-00000-00000-AA000");
    }
    const std::string defaultProductId = entryValue(input.entries, "registry DefaultProductKey ProductId");
    if (!defaultProductId.empty()) {
        ++report.checks;
        if (!isProductIdLike(defaultProductId))
            issue("default-product-key-id-shape", "DefaultProductKey ProductId does not look like 00000-00000-00000-AA000");
    }

    // 1.97: WMSDK UniqueID and OneSettings deviceId are GUIDs.
    const std::string wmsdkUniqueId = entryValue(input.entries, "registry WMSDK UniqueID");
    if (!wmsdkUniqueId.empty()) {
        ++report.checks;
        const bool ok = isGuidText(wmsdkUniqueId, true, false, 0) || isGuidText(wmsdkUniqueId, true, true, 0)
            || isGuidText(wmsdkUniqueId, false, false, 0) || isGuidText(wmsdkUniqueId, false, true, 0);
        if (!ok) issue("wmsdk-uniqueid-shape", "WMSDK UniqueID is not a GUID");
    }
    const std::string oneSettingsId = entryValue(input.entries, "registry OneSettings deviceId");
    if (!oneSettingsId.empty()) {
        ++report.checks;
        const bool ok = isGuidText(oneSettingsId, true, false, 0) || isGuidText(oneSettingsId, true, true, 0)
            || isGuidText(oneSettingsId, false, false, 0) || isGuidText(oneSettingsId, false, true, 0);
        if (!ok) issue("onesettings-deviceid-shape", "OneSettings deviceId is not a GUID");
    }
    // 1.98: every OneSettings QueryParameters deviceid copy must be a GUID and
    // hold the same value as SQM MachineId (Windows uses the same device id).
    for (const OneSettingsDeviceIdCopy& copy : input.oneSettingsDeviceIds) {
        if (copy.value.empty()) continue;
        ++report.checks;
        const bool ok = isGuidText(copy.value, true, false, 0) || isGuidText(copy.value, true, true, 0)
            || isGuidText(copy.value, false, false, 0) || isGuidText(copy.value, false, true, 0);
        if (!ok) issue("onesettings-deviceid-shape", "OneSettings deviceId copy is not a GUID");
        if (!sqmMachineId.empty()) {
            ++report.checks;
            if (!sameGuidNoCase(copy.value, sqmMachineId))
                issue("onesettings-deviceid-mismatch", "OneSettings deviceId does not match the SQM MachineId");
        }
    }

    // 1.97: EventLog LastComputerName is a boot-time hostname copy. A
    // difference is a note, not an issue: Windows updates it at boot.
    const std::string eventLogName = entryValue(input.entries, "registry EventLog LastComputerName");
    if (!input.liveHostname.empty() && !eventLogName.empty() && !sameTextNoCase(input.liveHostname, eventLogName)) {
        ++report.checks;
        note("eventlog-hostname-differs", "EventLog LastComputerName differs from the live hostname (updated at boot)");
    }

    // 1.81: WAT MachineId is letters, digits and - _ { } only.
    const std::string watMachineId = entryValue(input.entries, "registry WAT MachineId");
    if (!watMachineId.empty()) {
        ++report.checks;
        if (!isMachineIdShape(watMachineId))
            issue("wat-machine-id-shape", "WAT MachineId has characters that do not look like an id");
    }

    // 1.81: MachineGuid.txt must be a braced GUID and match the registry MachineGuid.
    const std::string guidFile = entryValue(input.entries, "file MachineGuid.txt");
    if (!guidFile.empty()) {
        ++report.checks;
        if (!isGuidText(guidFile, true, false, 0) && !isGuidText(guidFile, true, true, 0))
            issue("machine-guid-file-shape", "MachineGuid.txt is not a braced GUID");
        const std::string registryMachineGuid = entryValue(input.entries, "registry MachineGuid");
        if (!registryMachineGuid.empty()) {
            ++report.checks;
            std::string a = guidFile.substr(1, guidFile.size() - 2);
            std::string b = registryMachineGuid;
            for (char& c : a) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
            for (char& c : b) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
            if (a != b)
                issue("machine-guid-file-mismatch", "MachineGuid.txt does not match the registry MachineGuid");
        }
    }

    const std::string productId = entryValue(input.entries, "registry ProductId");
    if (!productId.empty()) {
        ++report.checks;
        if (!isProductIdShape(productId))
            issue("product-id-shape", "ProductId does not look like 00000-00000-00000-AA000");
    }

    const std::string singleChid = entryValue(input.entries, "registry ComputerHardwareId");
    if (!singleChid.empty()) {
        ++report.checks;
        // 1.98: Windows writes the single value and the list as lowercase
        // braced GUIDs on many installs; accept either letter case.
        const bool ok = isGuidText(singleChid, true, true, 0) || isGuidText(singleChid, true, false, 0);
        if (!ok)
            issue("computer-hardware-id-shape", "ComputerHardwareId is not a braced GUID");
    }

    if (!input.chids.empty()) {
        ++report.checks;
        bool ok = true;
        for (const std::string& chid : input.chids) {
            if (!isGuidText(chid, true, true, 5) && !isGuidText(chid, true, false, 5)) { ok = false; break; }
        }
        if (!ok)
            issue("chid-shape", "ComputerHardwareIds has an entry that is not a braced v5 GUID");
    }

    if (!biosDate.empty()) {
        ++report.checks;
        if (!isBiosDateShape(biosDate, input.nowYear))
            issue("bios-date-shape", "BIOSReleaseDate is not a valid MM/DD/YYYY date");
    }

    // 1.75: WMI Win32_BIOS.ReleaseDate reads the SMBIOS type 0 date string.
    // It must match the registry BIOSReleaseDate mirror.
    const std::string smbiosBiosDate = entryValue(input.entries, "smbios BIOS release date");
    if (!biosDate.empty() && !smbiosBiosDate.empty()) {
        ++report.checks;
        if (!biosDatesMatch(biosDate, smbiosBiosDate))
            issue("bios-date-mismatch", "SMBIOS BIOS release date does not match the registry BIOSReleaseDate");
    }

    // 1.74: Windows InstallDate (YYYY-MM-DD). Must be a real date, not in the
    // future, and not before the BIOS release date.
    const std::string installDate = entryValue(input.entries, "registry InstallDate");
    if (!installDate.empty()) {
        ++report.checks;
        if (!isIsoDateShape(installDate, input.nowYear)) {
            issue("install-date-shape", "InstallDate is not a valid YYYY-MM-DD date");
        } else {
            if (input.nowEpoch > 0 && installDate > formatEpochDate(input.nowEpoch))
                issue("install-date-future", "InstallDate is in the future");
            const std::string biosIso = biosDateToIso(biosDate);
            if (!biosIso.empty() && installDate < biosIso)
                issue("install-date-before-bios", "InstallDate is before the BIOS release date");
        }
    }

    // 1.76: InstallTime (FILETIME) and InstallDate (epoch) must point at the
    // same second. EAC's env_worker compares them.
    if (input.installDateEpoch > 0 && input.installTimeEpoch > 0) {
        ++report.checks;
        if (input.installTimeEpoch != input.installDateEpoch)
            issue("install-time-mismatch", "InstallTime does not match InstallDate");
    }

    // 1.76: WinSqmFirstSessionStartTime is the first SQM session, minutes
    // before the install time. A spoofed InstallDate without it leaves the
    // real date behind.
    if (input.installTimeEpoch > 0 && input.sqmFirstSessionEpoch > 0) {
        ++report.checks;
        const uint32_t sqm = input.sqmFirstSessionEpoch;
        if (sqm > input.installTimeEpoch || input.installTimeEpoch - sqm > 86400u)
            issue("sqm-first-session-mismatch", "WinSqmFirstSessionStartTime is not near the install time");
    }

    const std::string smbiosUuid = entryValue(input.entries, "smbios System UUID");
    if (!smbiosUuid.empty()) {
        ++report.checks;
        const std::string lowerUuid = lowerText(smbiosUuid);
        const bool blank = allSameChar(lowerUuid, '0') || allSameChar(lowerUuid, 'f');
        if (blank || !isGuidText(lowerUuid, false, false, 0))
            issue("smbios-uuid-shape", "SMBIOS System UUID is blank or not a GUID");
    }

    if (!input.liveHostname.empty()) {
        ++report.checks;
        if (!isHostnameShape(input.liveHostname))
            issue("hostname-shape", "Hostname is not a valid Windows computer name");
    }

    if (!input.pendingComputerName.empty() && !input.tcpipNvHostname.empty()) {
        ++report.checks;
        if (!sameTextNoCase(input.pendingComputerName, input.tcpipNvHostname))
            issue("hostname-pending-mismatch", "pending hostname mirrors disagree (ComputerName vs NV Hostname)");
    }

    if (!input.liveHostname.empty() && !input.tcpipHostname.empty()) {
        ++report.checks;
        if (!sameTextNoCase(input.liveHostname, input.tcpipHostname))
            issue("hostname-live-mismatch", "Tcpip Hostname does not match the live hostname");
    }

    if (!input.liveHostname.empty() && !input.pendingComputerName.empty()
        && !sameTextNoCase(input.liveHostname, input.pendingComputerName)) {
        ++report.checks;
        note("hostname-pending-reboot", "hostname change pending reboot (live " + input.liveHostname
            + ", pending " + input.pendingComputerName + ")");
    }

    // 1.74: ActiveComputerName is the boot-time name. A mismatch means a
    // rename is waiting for a reboot.
    if (!input.liveHostname.empty() && !input.activeComputerName.empty()
        && !sameTextNoCase(input.liveHostname, input.activeComputerName)) {
        ++report.checks;
        note("hostname-active-pending", "active computer name differs from the live hostname (reboot pending)");
    }

    for (const NicMacInfo& nic : input.nics) {
        if (nic.overrideMac.empty()) continue;
        ++report.checks;
        uint8_t over[6]{};
        if (!parseMac(nic.overrideMac, over)) {
            issue("mac-override-shape", "NIC " + nic.desc + ": override is not a 12-digit hex MAC");
            continue;
        }
        if (macIsMulticast(over)) {
            issue("mac-override-multicast", "NIC " + nic.desc + ": override is a multicast MAC");
            continue;
        }
        bool allZero = true;
        bool allOnes = true;
        for (int i = 0; i < 6; ++i) {
            if (over[i] != 0) allZero = false;
            if (over[i] != 0xFF) allOnes = false;
        }
        if (allZero || allOnes) {
            issue("mac-override-invalid", "NIC " + nic.desc + ": override is an all-zero or broadcast MAC");
            continue;
        }
        uint8_t perm[6]{};
        if (!nic.permanentMac.empty() && parseMac(nic.permanentMac, perm)) {
            bool same = true;
            for (int i = 0; i < 6; ++i) {
                if (over[i] != perm[i]) same = false;
            }
            if (same) {
                issue("mac-override-same", "NIC " + nic.desc + ": override equals the permanent MAC");
            } else if (!macIsLocallyAdministered(perm) && macIsLocallyAdministered(over)) {
                issue("mac-override-laa", "NIC " + nic.desc
                    + ": override uses a locally administered address (02:) while the adapter has a vendor OUI");
            } else if (!macIsLocallyAdministered(perm) && !macIsLocallyAdministered(over)
                && (over[0] != perm[0] || over[1] != perm[1] || over[2] != perm[2])) {
                issue("mac-override-oui", "NIC " + nic.desc + ": override changed the vendor OUI");
            }
        }
    }

    // 1.77: monitor EDID cache. A bad base block checksum means a tool or a
    // spoof wrote bytes without fixing byte 0x7F.
    for (const EdidInfo& edid : input.edids) {
        ++report.checks;
        if (!edid.checksumOk)
            issue("edid-checksum", "monitor EDID " + edid.id + " checksum is not valid");
    }

    const std::string cacheVsFirmware = entryValue(input.entries, "smbios cache vs firmware");
    if (cacheVsFirmware.rfind("DIFFERS", 0) == 0) {
        ++report.checks;
        note("smbios-cache-firmware", "SMBIOS cache differs from the live firmware table (user-mode limit; WMI reads the cache after reboot)");
    }

    return report;
}

ConsistencyInput collectConsistencyInput()
{
    ConsistencyInput input;
    input.entries = collectAudit();
    input.gdidProperties = gdidPropertyNames(); // 1.92
    input.gdidValidDeviceIds = gdidValidDeviceIdCopies(); // 1.97
    input.oneSettingsDeviceIds = oneSettingsDeviceIdCopies(); // 1.98
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    localtime_s(&local, &now);
    input.nowYear = local.tm_year + 1900;
    input.nowEpoch = static_cast<uint32_t>(now);

    // 1.76: install-time stamps read straight from the registry.
    {
        const wchar_t* kCurrentVersion = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        const wchar_t* kSqmClient = L"SOFTWARE\\Microsoft\\SQMClient";
        DWORD type = 0;
        std::vector<uint8_t> raw;
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallDate", type, raw)
            && type == REG_DWORD && raw.size() == 4) {
            std::memcpy(&input.installDateEpoch, raw.data(), sizeof(input.installDateEpoch));
        }
        raw.clear();
        if (regRead(HKEY_LOCAL_MACHINE, kCurrentVersion, L"InstallTime", type, raw)
            && type == REG_QWORD && raw.size() == 8) {
            uint64_t ft = 0;
            std::memcpy(&ft, raw.data(), sizeof(ft));
            input.installTimeEpoch = filetimeToEpoch(ft);
        }
        raw.clear();
        if (regRead(HKEY_LOCAL_MACHINE, kSqmClient, L"WinSqmFirstSessionStartTime", type, raw)
            && type == REG_QWORD && raw.size() == 8) {
            uint64_t ft = 0;
            std::memcpy(&ft, raw.data(), sizeof(ft));
            input.sqmFirstSessionEpoch = filetimeToEpoch(ft);
        }
    }

    const wchar_t* kSystemInformation = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    const wchar_t* kTcpip = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    const wchar_t* kComputerName = L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName";
    const wchar_t* kActiveComputerName = L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
    const wchar_t* kNetClass = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

    {
        DWORD type = 0;
        std::vector<uint8_t> bytes;
        if (regRead(HKEY_LOCAL_MACHINE, kSystemInformation, L"ComputerHardwareIds", type, bytes) && !bytes.empty()) {
            const size_t cells = bytes.size() / sizeof(wchar_t);
            std::wstring text(cells, L'\0');
            std::memcpy(text.data(), bytes.data(), cells * sizeof(wchar_t));
            size_t pos = 0;
            while (pos < cells) {
                size_t stop = pos;
                while (stop < cells && text[stop] != L'\0') ++stop;
                if (stop > pos) input.chids.push_back(utf8(text.substr(pos, stop - pos)));
                if (stop >= cells) break;
                pos = stop + 1;
                if (pos < cells && text[pos] == L'\0') break;
            }
        }
    }

    {
        wchar_t host[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, host, &size))
            input.liveHostname = utf8(std::wstring(host, size));
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, kTcpip, L"Hostname", value)) input.tcpipHostname = utf8(value);
        value.clear();
        if (regReadString(HKEY_LOCAL_MACHINE, kTcpip, L"NV Hostname", value)) input.tcpipNvHostname = utf8(value);
        value.clear();
        if (regReadString(HKEY_LOCAL_MACHINE, kComputerName, L"ComputerName", value)) input.pendingComputerName = utf8(value);
        value.clear();
        if (regReadString(HKEY_LOCAL_MACHINE, kActiveComputerName, L"ComputerName", value)) input.activeComputerName = utf8(value);
    }

    for (const std::wstring& sub : regSubkeys(HKEY_LOCAL_MACHINE, kNetClass)) {
        if (sub.size() != 4) continue;
        bool digits = true;
        for (wchar_t c : sub) {
            if (c < L'0' || c > L'9') digits = false;
        }
        if (!digits) continue;
        const std::wstring path = std::wstring(kNetClass) + L"\\" + sub;
        std::wstring desc;
        if (!regReadString(HKEY_LOCAL_MACHINE, path, L"DriverDesc", desc)) continue;
        NicMacInfo nic;
        nic.desc = utf8(desc);
        std::wstring value;
        if (regReadString(HKEY_LOCAL_MACHINE, path, L"NetworkAddress", value)) nic.overrideMac = utf8(value);
        value.clear();
        if (regReadString(HKEY_LOCAL_MACHINE, path, L"PermanentAddress", value)) nic.permanentMac = utf8(value);
        value.clear();
        if (regReadString(HKEY_LOCAL_MACHINE, path, L"NetCfgInstanceId", value))
            nic.adapterMac = adapterMacForInstance(utf8(value));
        input.nics.push_back(nic);
    }

    // 1.77: monitor EDID cache entries (one per monitor model).
    {
        const wchar_t* kDisplayEnum = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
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
                bool seen = false;
                for (const EdidInfo& e : input.edids) if (e.id == id) { seen = true; break; }
                if (seen) continue;
                EdidInfo info;
                info.id = id;
                info.serial = edidNumericSerial(edid);
                info.text = edidTextSerial(edid);
                info.checksumOk = edidChecksumOk(edid);
                input.edids.push_back(info);
            }
        }
    }
    return input;
}

std::string consistencyLine(const ConsistencyFinding& finding)
{
    return (finding.level == "issue" ? "  ! " : "  . ") + finding.message;
}

std::string consistencySummaryLine(const ConsistencyReport& report)
{
    if (report.clean() && report.notes == 0)
        return "clean - " + std::to_string(report.checks) + " checks passed";
    if (report.clean())
        return "clean - " + std::to_string(report.checks) + " checks passed, "
            + std::to_string(report.notes) + " note(s)";
    return std::to_string(report.issues) + " issue(s), " + std::to_string(report.notes)
        + " note(s) (" + std::to_string(report.checks) + " checks)";
}

std::string consistencyJson(const ConsistencyReport& report)
{
    std::string items;
    for (size_t i = 0; i < report.findings.size(); ++i) {
        if (i) items += ",";
        items += jsonObject({
            {"code", report.findings[i].code},
            {"level", report.findings[i].level},
            {"message", report.findings[i].message},
        });
    }
    return jsonObject({
        {"command", "consistency"},
        {"clean", report.clean() ? "true" : "false"},
        {"issues", std::to_string(report.issues)},
        {"notes", std::to_string(report.notes)},
        {"checks", std::to_string(report.checks)},
        {"items", "[" + items + "]"},
    });
}

} // namespace spectre
