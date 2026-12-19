// Pure-helper tests: no registry, no disk, no elevation needed.
#include "smbios.hpp"
#include "config.hpp"
#include "gui.hpp"
#include "selfupdate.hpp"
#include "util.hpp"

#include <cstdio>
#include <cstring>
#include <cctype>
#include <vector>

using namespace spectre;

static int gFailures = 0;
static int gChecks = 0;

#define CHECK(cond) do { ++gChecks; if (!(cond)) { ++gFailures; \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

static void appendString(std::vector<uint8_t>& blob, const std::string& text)
{
    blob.insert(blob.end(), text.begin(), text.end());
    blob.push_back(0);
}

// Builds a minimal RawSMBIOSData blob with type 1, type 2 and an end marker.
static std::vector<uint8_t> makeBlob()
{
    std::vector<uint8_t> blob(8, 0);
    blob[1] = 3;
    blob[2] = 4;

    // Type 1, length 0x1B, strings: 1 manufacturer, 2 product, 3 version, 4 serial, 5 sku, 6 family.
    std::vector<uint8_t> t1(0x1B, 0);
    t1[0] = 1;
    t1[1] = 0x1B;
    t1[0x04] = 1;
    t1[0x05] = 2;
    t1[0x06] = 3;
    t1[0x07] = 4;
    for (int i = 0; i < 16; ++i) t1[0x08 + i] = 0xFF; // sentinel UUID that must be replaced
    t1[0x18] = 3;
    t1[0x19] = 5;
    t1[0x1A] = 6;
    blob.insert(blob.end(), t1.begin(), t1.end());
    appendString(blob, "Dell Inc.");
    appendString(blob, "OptiPlex 7090");
    appendString(blob, "1.0");
    appendString(blob, "ABC1234");
    appendString(blob, "SKU-01");
    appendString(blob, "OptiPlex");
    blob.push_back(0);

    // Type 2, length 0x0F, strings: 1 manufacturer, 2 product, 3 version, 4 serial, 5 asset.
    std::vector<uint8_t> t2(0x0F, 0);
    t2[0] = 2;
    t2[1] = 0x0F;
    t2[0x05] = 2;
    t2[0x06] = 3;
    t2[0x07] = 4;
    t2[0x08] = 5;
    blob.insert(blob.end(), t2.begin(), t2.end());
    appendString(blob, "Dell Inc.");
    appendString(blob, "0K3CM5");
    appendString(blob, "A00");
    appendString(blob, "BASE567");
    appendString(blob, "ASSET01");
    blob.push_back(0);

    // End of table.
    blob.push_back(127);
    blob.push_back(4);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);

    const uint32_t length = static_cast<uint32_t>(blob.size() - 8);
    std::memcpy(blob.data() + 4, &length, sizeof(length));
    return blob;
}

static std::string stringAt(const std::vector<uint8_t>& blob, size_t stringsStart, int index)
{
    size_t pos = stringsStart;
    int current = 1;
    while (pos < blob.size() && blob[pos] != 0) {
        size_t stop = pos;
        while (blob[stop] != 0) ++stop;
        if (current == index) return std::string(blob.begin() + static_cast<long long>(pos), blob.begin() + static_cast<long long>(stop));
        ++current;
        pos = stop + 1;
    }
    return {};
}

// Builds a blob with type 1, type 2, a type 4 processor (processor ID at 0x08)
// and the end marker.
static std::vector<uint8_t> makeProcessorBlob()
{
    std::vector<uint8_t> blob(8, 0);
    blob[1] = 3;
    blob[2] = 4;

    std::vector<uint8_t> t1(0x1B, 0);
    t1[0] = 1;
    t1[1] = 0x1B;
    t1[0x07] = 1;
    blob.insert(blob.end(), t1.begin(), t1.end());
    appendString(blob, "SER1234");
    blob.push_back(0);

    std::vector<uint8_t> t2(0x0F, 0);
    t2[0] = 2;
    t2[1] = 0x0F;
    t2[0x07] = 1;
    blob.insert(blob.end(), t2.begin(), t2.end());
    appendString(blob, "BASE999");
    blob.push_back(0);

    // Type 4, length 0x20: string index at 0x07, 8 byte processor ID at 0x08.
    std::vector<uint8_t> t4(0x20, 0);
    t4[0] = 4;
    t4[1] = 0x20;
    t4[0x04] = 3; // socket type
    t4[0x07] = 1; // socket designation string index
    const uint8_t knownId[8] = { 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44 };
    for (int i = 0; i < 8; ++i) t4[0x08 + i] = knownId[i];
    blob.insert(blob.end(), t4.begin(), t4.end());
    appendString(blob, "CPU0");
    blob.push_back(0);

    blob.push_back(127);
    blob.push_back(4);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);

    const uint32_t length = static_cast<uint32_t>(blob.size() - 8);
    std::memcpy(blob.data() + 4, &length, sizeof(length));
    return blob;
}

static void testProcessorId()
{
    std::vector<uint8_t> blob = makeProcessorBlob();
    const size_t originalSize = blob.size();
    // Locate the type 4 structure and its processor ID bytes before patching.
    size_t t4 = 0;
    for (size_t pos = 8; pos + 4 <= blob.size();) {
        const uint8_t type = blob[pos];
        const uint8_t len = blob[pos + 1];
        if (len < 4) break;
        if (type == 4) { t4 = pos; break; }
        size_t scan = pos + len;
        while (scan + 1 < blob.size() && !(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
        pos = scan + 2;
    }
    CHECK(t4 != 0);
    std::vector<uint8_t> before;
    if (t4 != 0) before.assign(blob.begin() + static_cast<long long>(t4 + 0x08),
        blob.begin() + static_cast<long long>(t4 + 0x10));

    SmbiosPatchResult result;
    std::string message;
    CHECK(patchSmbiosTable(blob, result, message));
    CHECK(blob.size() == originalSize);
    CHECK(result.structures == 3);
    CHECK(result.uuidPatched == 1);
    CHECK(result.serialsPatched == 2);
    CHECK(result.processorIdsPatched == 1);
    if (t4 != 0) {
        std::vector<uint8_t> after(blob.begin() + static_cast<long long>(t4 + 0x08),
            blob.begin() + static_cast<long long>(t4 + 0x10));
        CHECK(after != before);
        bool allZero = true, allFF = true;
        for (uint8_t b : after) {
            if (b != 0x00) allZero = false;
            if (b != 0xFF) allFF = false;
        }
        CHECK(!allZero && !allFF);
        CHECK(blob[t4] == 4 && blob[t4 + 1] == 0x20); // layout untouched
        CHECK(message.find("processor ids 1") != std::string::npos);
    }
}

int main()
{
    // ---- SMBIOS -----------------------------------------------------------------
    std::vector<uint8_t> blob = makeBlob();
    const size_t originalSize = blob.size();
    SmbiosPatchResult result;
    std::string message;
    CHECK(patchSmbiosTable(blob, result, message));
    CHECK(blob.size() == originalSize);
    CHECK(result.structures == 2);
    CHECK(result.uuidPatched == 1);
    CHECK(result.serialsPatched == 3); // type1 serial, type2 serial + asset

    // Structure lengths and string offsets must not move.
    CHECK(blob[8] == 1 && blob[9] == 0x1B);
    CHECK(blob[8 + 0x1B + 0x00] == 'D'); // "Dell Inc." left untouched
    CHECK(blob[8 + 0x1B + 0x08] == '.');

    // UUID: replaced, version 4 and RFC 4122 variant, in place.
    const uint8_t* uuid = blob.data() + 8 + 0x08;
    CHECK((uuid[7] & 0xF0) == 0x40);
    CHECK((uuid[8] & 0xC0) == 0x80);
    bool allFF = true;
    for (int i = 0; i < 16; ++i) if (uuid[i] != 0xFF) allFF = false;
    CHECK(!allFF);

    // Serial strings keep their length, change their content, stay printable.
    const std::string serial1 = stringAt(blob, 8 + 0x1B, 4);
    CHECK(serial1.size() == 7);
    CHECK(serial1 != "ABC1234");
    CHECK(serial1[0] >= 'A' && serial1[0] <= 'Z');
    // Walk to type 2 properly.
    size_t pos = 8;
    size_t type2Strings = 0;
    while (pos + 4 <= blob.size()) {
        const uint8_t type = blob[pos];
        const uint8_t len = blob[pos + 1];
        if (type == 2) { type2Strings = pos + len; break; }
        if (len < 4) break;
        size_t scan = pos + len;
        while (!(blob[scan] == 0 && blob[scan + 1] == 0)) ++scan;
        pos = scan + 2;
    }
    CHECK(type2Strings != 0);
    if (type2Strings != 0) {
        const std::string baseSerial = stringAt(blob, type2Strings, 4);
        const std::string asset = stringAt(blob, type2Strings, 5);
        CHECK(baseSerial.size() == 7 && baseSerial != "BASE567");
        CHECK(asset.size() == 7 && asset != "ASSET01");
    }

    // A second patch must keep producing different values.
    std::vector<uint8_t> first = blob;
    CHECK(patchSmbiosTable(blob, result, message));
    CHECK(blob != first);

    // Garbage input is rejected, not crashed on.
    std::vector<uint8_t> tiny(4, 0);
    CHECK(!patchSmbiosTable(tiny, result, message));
    std::vector<uint8_t> noStructs = { 0, 3, 4, 0, 4, 0, 0, 0, 127, 4, 0, 0, 0, 0 };
    CHECK(!patchSmbiosTable(noStructs, result, message));

    // ---- SMBIOS type 4 processor ID ---------------------------------------------
    testProcessorId();

    // ---- randomness -------------------------------------------------------------
    const std::string guid = randomGuid();
    CHECK(guid.size() == 38);
    CHECK(guid.front() == '{' && guid.back() == '}');
    CHECK(guid[15] == '4');
    CHECK(guid[20] == '8' || guid[20] == '9' || guid[20] == 'a' || guid[20] == 'b');
    CHECK(randomGuid() != guid);
    {
        // 1.3: MachineGuid / SusClientId are plain (unbraced) GUIDs on healthy installs.
        const std::string plain = randomGuidPlain();
        CHECK(plain.size() == 36);
        CHECK(plain.front() != '{' && plain.back() != '}');
        CHECK(plain[14] == '4');
        CHECK(plain[19] == '8' || plain[19] == '9' || plain[19] == 'a' || plain[19] == 'b');
        CHECK(randomGuidPlain() != plain);
    }

    auto hexValue = [](char c) { return c <= '9' ? c - '0' : c - 'A' + 10; };
    for (int i = 0; i < 64; ++i) {
        const std::string mac = randomMac(false);
        CHECK(mac.size() == 12);
        const int firstOctet = (hexValue(mac[0]) << 4) | hexValue(mac[1]);
        CHECK((firstOctet & 1) == 0);  // unicast
        CHECK((firstOctet & 2) == 2);  // locally administered
        CHECK(randomMac(true).size() == 17);
    }

    // 1.6: randomSerialLike keeps character classes and punctuation.
    {
        const std::string dell = "5CG1234AB";
        for (int i = 0; i < 40; ++i) {
            const std::string s = randomSerialLike(dell);
            CHECK(s.size() == dell.size());
            CHECK(s != dell);
            for (size_t k = 0; k < dell.size(); ++k) {
                if (dell[k] >= '0' && dell[k] <= '9') CHECK(s[k] >= '0' && s[k] <= '9');
                else CHECK(s[k] >= 'A' && s[k] <= 'Z');
            }
        }
        const std::string mixed = "AB-12-cd";
        const std::string m = randomSerialLike(mixed);
        CHECK(m.size() == mixed.size());
        CHECK(m[2] == '-' && m[5] == '-');
        CHECK(std::isdigit(static_cast<unsigned char>(m[3])) && std::isdigit(static_cast<unsigned char>(m[4])));
        CHECK(m[0] >= 'A' && m[0] <= 'Z' && m[6] >= 'a' && m[6] <= 'z');
        CHECK(randomSerialLike("").empty());
        const std::string hex = "A1B2C3";
        const std::string h = randomSerialLike(hex);
        CHECK(h.size() == hex.size());
        for (char c : h) CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'));
        CHECK(randomSerialLike("----").size() == 4);
    }

    const std::string pid = randomProductId();
    CHECK(pid.size() == 23);
    CHECK(pid[5] == '-' && pid[11] == '-' && pid[17] == '-');

    const std::string chid = randomChid();
    CHECK(chid.size() == 38);
    CHECK(chid.front() == '{' && chid.back() == '}');
    CHECK(chid[9] == '-' && chid[14] == '-' && chid[19] == '-' && chid[24] == '-');
    CHECK(chid[15] == '4'); // version 4
    CHECK(chid[20] == '8' || chid[20] == '9' || chid[20] == 'A' || chid[20] == 'B'); // RFC 4122 variant
    bool chidShapeOk = true;
    for (size_t i = 1; i + 1 < chid.size(); ++i) {
        const char c = chid[i];
        if (i == 9 || i == 14 || i == 19 || i == 24) continue;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) chidShapeOk = false;
    }
    CHECK(chidShapeOk);
    CHECK(randomChid() != chid);

    const std::string serial = randomSerial(12);
    CHECK(serial.size() == 12);
    for (char c : serial) CHECK((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'));
    CHECK(randomSerial(0).empty());

    // ---- hex --------------------------------------------------------------------
    const std::vector<uint8_t> data = { 0x00, 0x5A, 0xFF, 0x10 };
    CHECK(hexEncode(data) == "005aff10");
    CHECK(hexDecode("005aff10") == data);
    CHECK(hexDecode("zz").empty());
    CHECK(hexDecode("abc").empty());

    // Profiles: --only parsing feeds custom profiles, and every built-in is listed.
    {
        SpoofOptions o;
        CHECK(applyOnlyList("registry,mac", o));
        CHECK(o.registry && o.mac && !o.smbios && !o.volume && !o.hostname);
        CHECK(!applyOnlyList("registry,bogus", o));
        const std::vector<ProfileEntry> builtins = builtinProfiles();
        CHECK(builtins.size() == 3);
        bool hasFull = false, hasQuick = false, hasStealth = false;
        for (const auto& entry : builtins) {
            if (entry.name == "full") hasFull = entry.options.hostname && entry.options.traces;
            if (entry.name == "quick") hasQuick = !entry.options.smbios && !entry.options.traces;
            if (entry.name == "stealth") hasStealth = !entry.options.hostname && entry.options.traces;
        }
        CHECK(hasFull && hasQuick && hasStealth);
        CHECK(profilesPath().find("Spectre") != std::string::npos);
    }


    // GUI formatting helpers (spectre --gui): summary line, profile list, backup state.
    {
        SpoofOptions opt;
        opt.traces = true;
        opt.hostname = false;
        const std::string summary = guiSummaryText(opt);
        CHECK(summary.find("action: spoof") != std::string::npos);
        CHECK(summary.find("registry=on") != std::string::npos && summary.find("hostname=off") != std::string::npos);
        CHECK(summary.find("traces=on") != std::string::npos);
        opt.dryRun = true;
        CHECK(guiSummaryText(opt).find("action: dry run") != std::string::npos);
        const std::vector<ProfileEntry> all = loadProfiles();
        const std::vector<std::string> lines = guiProfileLines(all);
        CHECK(lines.size() == all.size() && !lines.empty());
        bool namedFull = false;
        for (const std::string& line : lines) {
            if (line.find("full (builtin)") == 0) namedFull = true;
        }
        CHECK(namedFull);
        CHECK(guiTitle().find("spectre") != std::string::npos);
        const std::string present = guiBackupState(true, "C:\\x\\backup.json");
        const std::string missing = guiBackupState(false, "C:\\x\\backup.json");
        CHECK(present.find("backup present") == 0 && missing.find("no backup yet") == 0);
    }

    // 1.3: auto update helpers (release JSON, version compare, checksum line).
    {
        CHECK(std::string(versionString()) == "1.7");
        CHECK(normalizeVersion("v1.2") == "1.2");
        CHECK(normalizeVersion("V2.0.1") == "2.0.1");
        CHECK(normalizeVersion("1.3") == "1.3");
        CHECK(normalizeVersion("release-1.2.0") == "1.2.0");
        CHECK(normalizeVersion("nightly").empty());
        CHECK(normalizeVersion("").empty());
        CHECK(isNewerVersion("1.4", "1.3"));
        CHECK(isNewerVersion("v1.10", "1.9"));
        CHECK(isNewerVersion("2", "1.3.9"));
        CHECK(!isNewerVersion("1.3", "1.3"));
        CHECK(!isNewerVersion("1.2", "1.3"));
        CHECK(!isNewerVersion("1.3.0", "1.3"));
        CHECK(!isNewerVersion("", "1.3"));
        CHECK(!isNewerVersion("1.4", ""));

        UpdateInfo info;
        info.current = versionString();
        const std::string feed =
            "{\"tag_name\":\"v9.9\",\"name\":\"spectre 9.9\",\"body\":\"Auto update fixed.\\nSmaller table.\","
            "\"assets\":[{\"name\":\"SHA256SUMS.txt\",\"browser_download_url\":\"https://example.test/SHA256SUMS.txt\"},"
            "{\"name\":\"README.md\",\"browser_download_url\":\"https://example.test/README.md\"},"
            "{\"name\":\"spectre.exe\",\"browser_download_url\":\"https://example.test/spectre.exe\"}]}";
        CHECK(parseLatestRelease(feed, info));
        CHECK(info.tag == "v9.9" && info.latest == "9.9" && !info.exeUrl.empty());
        CHECK(isNewerVersion(info.latest, info.current));
        CHECK(info.exeUrl == "https://example.test/spectre.exe");
        CHECK(info.sumsUrl == "https://example.test/SHA256SUMS.txt");
        CHECK(info.notes.find("Auto update fixed.") != std::string::npos);
        CHECK(!parseLatestRelease("{\"message\":\"Not Found\"}", info));
        CHECK(!parseLatestRelease("", info));

        UpdateInfo noAsset;
        CHECK(parseLatestRelease("{\"tag_name\":\"v1.5\",\"assets\":[]}", noAsset));
        CHECK(noAsset.latest == "1.5" && noAsset.exeUrl.empty() && !isNewerVersion(noAsset.latest, noAsset.current));

        const std::string sums =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  README.md\n"
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *spectre.exe\n"
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  SHA256SUMS.txt\n";
        CHECK(checksumFor(sums, "spectre.exe") == "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        CHECK(checksumFor(sums, "README.md") == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        CHECK(checksumFor(sums, "missing.exe").empty());
        CHECK(checksumFor("short  spectre.exe", "spectre.exe").empty());
    }

    // 1.7: dark GUI pure helpers (log tones, unique control ids, status chips).
    {
        CHECK(guiLogTone("[!] pick a profile first") == GuiToneDanger);
        CHECK(guiLogTone("  ! write failed") == GuiToneDanger);
        CHECK(guiLogTone("[dry run] profile full") == GuiToneWarning);
        CHECK(guiLogTone("[update] checking GitHub releases...") == GuiToneWarning);
        CHECK(guiLogTone("[i] log copied to the clipboard") == GuiToneMuted);
        CHECK(guiLogTone("  . skipped volume") == GuiToneMuted);
        CHECK(guiLogTone("  + registry MachineGuid") == GuiToneSuccess);
        CHECK(guiLogTone("[spoof] profile full") == GuiToneText);
        CHECK(guiLogTone("[clean] removed 3 files") == GuiToneText);
        CHECK(guiLogTone("[restore]") == GuiToneText);
        CHECK(guiLogTone("") == GuiToneText);

        const std::vector<int> ids = guiControlIds();
        CHECK(ids.size() >= 16);
        bool unique = true;
        for (size_t i = 0; i < ids.size(); ++i) {
            for (size_t j = i + 1; j < ids.size(); ++j) {
                if (ids[i] == ids[j]) unique = false;
            }
        }
        CHECK(unique);
        bool hasPreview = false, hasUpdateApply = false;
        for (int id : ids) {
            if (id == 115) hasPreview = true;
            if (id == 116) hasUpdateApply = true;
        }
        CHECK(hasPreview && hasUpdateApply);

        const std::vector<GuiChip> elevated = guiStatusChips(true, true);
        CHECK(elevated.size() == 2);
        CHECK(elevated[0].text == "elevated: yes" && elevated[0].tone == GuiToneSuccess);
        CHECK(elevated[1].text == "backup: present" && elevated[1].tone == GuiToneSuccess);
        const std::vector<GuiChip> plain = guiStatusChips(false, false);
        CHECK(plain.size() == 2);
        CHECK(plain[0].text == "elevated: no" && plain[0].tone == GuiToneDanger);
        CHECK(plain[1].text == "backup: none" && plain[1].tone == GuiToneMuted);
    }

    std::printf("\n%d checks, %d failures\n", gChecks, gFailures);
    return gFailures == 0 ? 0 : 1;
}
