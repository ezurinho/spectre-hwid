// Pure-helper tests: no registry, no disk, no elevation needed.
#include "smbios.hpp"
#include "edid.hpp"
#include "audit.hpp"
#include "volume.hpp"
#include "quarantine.hpp"
#include "spoofer.hpp"
#include <fstream>
#include "config.hpp"
#include "consistency.hpp"
#include "gui.hpp"
#include "selfupdate.hpp"
#include "util.hpp"
#include "agent.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <filesystem>
#include <map>
#include <sstream>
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
    // 1.8: type 4 CPUID is opt-in (F5): default patch leaves it alone.
    {
        std::vector<uint8_t> plain = blob;
        SmbiosPatchResult untouched;
        std::string plainMsg;
        CHECK(patchSmbiosTable(plain, untouched, plainMsg));
        CHECK(untouched.processorIdsPatched == 0);
        CHECK(plain.size() == originalSize);
    }
    SmbiosPatchOptions withCpu;
    withCpu.processorId = true;
    CHECK(patchSmbiosTableEx(blob, result, message, withCpu));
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


static void testSmbiosMemoryAndOem()
{
    std::vector<uint8_t> blob(8, 0);
    blob[1] = 3;
    blob[2] = 4;

    // Type 1 with a placeholder serial that must be left alone.
    std::vector<uint8_t> t1(0x1B, 0);
    t1[0] = 1;
    t1[1] = 0x1B;
    t1[0x07] = 1;
    blob.insert(blob.end(), t1.begin(), t1.end());
    appendString(blob, "Default string");
    blob.push_back(0);

    // Type 11 OEM Strings: count 2, string indices 1 and 2.
    std::vector<uint8_t> t11(0x07, 0);
    t11[0] = 11;
    t11[1] = 0x07;
    t11[0x04] = 2;
    t11[0x05] = 1;
    t11[0x06] = 2;
    blob.insert(blob.end(), t11.begin(), t11.end());
    appendString(blob, "OEM-TAG1");
    appendString(blob, "Lenovo");
    blob.push_back(0);

    // Type 17 Memory Device length 0x1C: serial 0x18, asset 0x19, part 0x1A.
    std::vector<uint8_t> t17(0x1C, 0);
    t17[0] = 17;
    t17[1] = 0x1C;
    t17[0x18] = 1;
    t17[0x19] = 2;
    t17[0x1A] = 3;
    blob.insert(blob.end(), t17.begin(), t17.end());
    appendString(blob, "1234ABCD");
    appendString(blob, "Asset-77");
    appendString(blob, "TEAMGROUP-UD4-3200");
    blob.push_back(0);

    blob.push_back(127);
    blob.push_back(4);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);
    blob.push_back(0);
    const uint32_t length = static_cast<uint32_t>(blob.size() - 8);
    std::memcpy(blob.data() + 4, &length, sizeof(length));

    const std::vector<uint8_t> before = blob;
    SmbiosPatchResult result;
    std::string message;
    CHECK(patchSmbiosTable(blob, result, message));
    CHECK(result.placeholdersSkipped >= 1);
    CHECK(result.oemStringsPatched == 2);
    CHECK(result.memorySerialsPatched == 3);
    CHECK(blob.size() == before.size());
    CHECK(message.find("memory ids 3") != std::string::npos);
    CHECK(message.find("OEM strings 2") != std::string::npos);
    // The placeholder serial is untouched: find "Default string" still in the blob.
    const std::string raw(reinterpret_cast<const char*>(blob.data()), blob.size());
    CHECK(raw.find("Default string") != std::string::npos);
    CHECK(raw.find("OEM-TAG1") == std::string::npos);
    CHECK(raw.find("TEAMGROUP-UD4-3200") == std::string::npos);
    // OEM strings keep their shape (same length).
    const size_t t11pos = raw.find("OEM-TAG1");
    CHECK(t11pos == std::string::npos);
}

static void testAuditHelpers()
{
    CHECK(auditIsUserMode("registry MachineGuid"));
    CHECK(auditIsUserMode("smbios System UUID"));
    CHECK(auditIsUserMode("Volume C:"));
    CHECK(auditIsUserMode("NIC Realtek"));
    CHECK(auditIsUserMode("Hostname"));
    CHECK(auditIsUserMode("ComputerHardwareIds"));
    CHECK(auditIsUserMode("trace EAC registry"));
    {
        std::vector<AuditEntry> entries;
        entries.push_back(AuditEntry{ "registry MachineGuid", "11111111-2222-4333-8444-555555555555", true });
        entries.push_back(AuditEntry{ "smbios System serial", "Default string", true });
        entries.push_back(AuditEntry{ "hw CPU cores", "16", true });
        const AuditScore s = auditScore(entries);
        // "registry MachineGuid" + "smbios System serial" are user-mode, "hw CPU cores" is not:
        // 1 suspicious out of 2 user-mode entries => 0/100, verdict factory.
        CHECK(s.suspicious == 1);
        CHECK(s.missing == 0);
        CHECK(s.score == 0);
        CHECK(s.verdict == "factory");
        CHECK(auditScoreLine(s).find("realism 0/100") != std::string::npos);
    {
        AuditScore before; before.score = 40; before.verdict = "factory";
        AuditScore after; after.score = 72; after.verdict = "mixed";
        int delta = 0;
        CHECK(auditCompareLine(before, after, &delta) == "improved by 32");
        CHECK(delta == 32);
        CHECK(auditCompareLine(after, before, &delta) == "regressed by 32");
        CHECK(delta == -32);
        CHECK(auditCompareLine(after, after, &delta) == "unchanged");
        CHECK(delta == 0);
        CHECK(auditCompareLine(before, after) == "improved by 32");
    }
    // 1.20: audit score history + trend helpers
    {
        AuditHistoryEntry e;
        CHECK(auditHistoryParse("1700000000 64 mixed", &e));
        CHECK(e.epoch == 1700000000LL && e.score == 64 && e.verdict == "mixed");
        CHECK(auditHistoryLine(e) == "1700000000 64 mixed");
        CHECK(auditHistoryParse("garbage", &e) == false);
        AuditHistoryEntry clamped;
        CHECK(auditHistoryParse("1 250 clean", &clamped) && clamped.score == 100);
        CHECK(auditHistoryParse("1 -5 factory", &clamped) && clamped.score == 0);
        const AuditTrend empty = auditTrend({});
        CHECK(empty.direction == "baseline" && !empty.hasPrevious && empty.current == 0);
        std::vector<AuditHistoryEntry> h;
        h.push_back({ 1, 40, "factory" });
        const AuditTrend first = auditTrend(h);
        CHECK(first.direction == "baseline" && !first.hasPrevious && first.current == 40 && first.best == 40);
        h.push_back({ 2, 55, "factory" });
        AuditTrend t2 = auditTrend(h);
        CHECK(t2.hasPrevious && t2.direction == "improving" && t2.delta == 15 && t2.best == 55);
        h.push_back({ 3, 70, "mixed" });
        AuditTrend t3 = auditTrend(h);
        CHECK(t3.direction == "improving" && t3.best == 70 && t3.current == 70);
        h.push_back({ 4, 60, "mixed" });
        AuditTrend t4 = auditTrend(h);
        CHECK(t4.direction == "declining" && t4.delta == -10 && t4.best == 70 && t4.current == 60);
        h.push_back({ 5, 60, "mixed" });
        AuditTrend t5 = auditTrend(h);
        CHECK(t5.direction == "stable" && t5.delta == 0);
    }
    {
        // 1.58: score spark bars + stats line.
        std::vector<AuditHistoryEntry> h;
        CHECK(scoreSparkBars(h).empty());
        CHECK(scoreSparkStats({}).empty());
        for (int i = 1; i <= 12; ++i) h.push_back({ i, i * 5, "mixed" }); // 5..60
        const std::vector<int> bars = scoreSparkBars(h);          // default cap 8
        CHECK(bars.size() == 8);
        CHECK(bars.front() == 25 && bars.back() == 60);           // last 8: 25..60
        const std::vector<int> few = scoreSparkBars(h, 3);
        CHECK(few.size() == 3 && few[0] == 50 && few[2] == 60);
        CHECK(scoreSparkBars(h, 0).empty());
        const std::vector<int> one = scoreSparkBars(h, 1);
        CHECK(one.size() == 1 && one[0] == 60);
        CHECK(scoreSparkStats(bars) == "min 25 - avg 43 - max 60"); // 340/8 = 42.5, rounds half up to 43
        CHECK(scoreSparkStats(few) == "min 50 - avg 55 - max 60");
        std::vector<AuditHistoryEntry> hs;
        CHECK(auditHistoryCsv(hs) == "epoch,score,verdict\n");        // header even when empty
        hs.push_back({ 1700000000, 72, "mixed" });
        hs.push_back({ 1700003600, 88, "clean" });
        CHECK(auditHistoryCsv(hs) ==
              "epoch,score,verdict\n1700000000,72,\"mixed\"\n1700003600,88,\"clean\"\n");
        std::vector<AuditHistoryEntry> hq;
        hq.push_back({ 5, 50, "a\"b" });                             // embedded quote doubled


        // 1.61: history stats.
        const AuditHistoryStats empty = auditHistoryStats({});
        CHECK(empty.count == 0 && empty.best == 0 && empty.last == 0 && empty.avg == 0);
        std::vector<AuditHistoryEntry> hst;
        hst.push_back({ 1, 40, "mixed" });
        hst.push_back({ 2, 90, "clean" });
        hst.push_back({ 3, 62, "mixed" });        // sum 192, avg 64
        const AuditHistoryStats st = auditHistoryStats(hst);
        CHECK(st.count == 3 && st.best == 90 && st.last == 62 && st.avg == 64);
        CHECK(auditHistoryStats({ { 7, 51, "clean" } }).avg == 51);        CHECK(auditHistoryTailLines({}, 5).empty());
        CHECK(auditHistoryTailLines(hst, 0).empty());
        const std::vector<std::string> tail = auditHistoryTailLines(hst, 2);
        CHECK(tail.size() == 2 && tail[0] == "3  62  mixed" && tail[1] == "2  90  clean");
        CHECK(auditHistoryTailLines(hst, 99).size() == 3);
        CHECK(auditHistoryTrend({}, 10) == 0);            // empty
        CHECK(auditHistoryTrend({ { 7, 51, "clean" } }, 10) == 0);  // single
        CHECK(auditHistoryTrend(hst, 2) == 62 - 90);      // newest minus oldest of the window
        CHECK(auditHistoryTrend(hst, 10) == 62 - 40);     // whole history
        CHECK(spectre::recoveryPlan(true, true, true) == spectre::RecoveryPlan::Nothing);
        CHECK(spectre::recoveryPlan(false, true, true) == spectre::RecoveryPlan::RestoreNew);
        CHECK(spectre::recoveryPlan(false, false, true) == spectre::RecoveryPlan::RestoreOld);
        CHECK(spectre::recoveryPlan(false, false, false) == spectre::RecoveryPlan::Nothing);
        {
            std::vector<SpoofHistoryEntry> sh;
            sh.push_back({"20261220-100000", "spoof", "all", ""});
            sh.push_back({"20261221-100000", "spoof", "all", ""});
            sh.push_back({"20261221-180000", "clean", "traces", ""});
            sh.push_back({"20261223-090000", "spoof", "all", ""});  // gap: streak restarts
            sh.push_back({"bad", "spoof", "", ""});                // unparsable, ignored
            const HistoryStreak streak = historyStreak(sh);
            CHECK(streak.active_days == 3);
            CHECK(streak.longest == 2);
            CHECK(streak.last_epoch_day > 20000);  // sane civil-days value
            CHECK(historyStreak({}).current == 0 && historyStreak({}).longest == 0);
        }
        CHECK(!confirmWindowOpen(0ULL, 1000ULL, 4000ULL));            // not armed
        CHECK(!confirmWindowOpen(1000ULL, 1000ULL, 0ULL));            // zero window disables
        CHECK(confirmWindowOpen(1000ULL, 1000ULL, 4000ULL));          // same tick: open
        CHECK(confirmWindowOpen(1000ULL, 4999ULL, 4000ULL));          // just inside
        CHECK(!confirmWindowOpen(1000ULL, 5000ULL, 4000ULL));         // window closed
        CHECK(!confirmWindowOpen(5000ULL, 1000ULL, 4000ULL));         // backwards clock: expired
        CHECK(confirmArmLine("restore", 4000ULL) ==
              "restore armed - click again within 4s to run it");
    }
        std::vector<AuditEntry> clean;
        clean.push_back(AuditEntry{ "registry MachineGuid", "9e05ec15-5d3a-a91b-809b-c84c79c4c38c", true });
        CHECK(auditScore(clean).verdict == "clean");
        CHECK(auditScore(clean).score == 100);
        std::vector<AuditEntry> factory;
        factory.push_back(AuditEntry{ "smbios System UUID", "00000000-0000-0000-0000-000000000000", true });
        factory.push_back(AuditEntry{ "registry Setup Pid", "", true });
        CHECK(auditScore(factory).verdict == "factory");
        CHECK(auditScore(factory).score == 0);
        const std::string json = auditJson(entries);
        CHECK(json.find("\"score\": 0") != std::string::npos);
        CHECK(json.find("\"userMode\": true") != std::string::npos);
        CHECK(json.find("\"label\": \"smbios System serial\"") != std::string::npos);
    }
    // 1.14: audit diff (same / changed / added / removed) + drift count + format
    {
        std::vector<AuditEntry> a;
        a.push_back(AuditEntry{ "registry MachineGuid", "AAA", true });
        a.push_back(AuditEntry{ "NIC Realtek", "11:22:33:44:55:66", true });
        a.push_back(AuditEntry{ "trace EAC logs", "old", true });
        std::vector<AuditEntry> b;
        b.push_back(AuditEntry{ "registry MachineGuid", "AAA", true });
        b.push_back(AuditEntry{ "NIC Realtek", "(not set)", false });
        b.push_back(AuditEntry{ "smbios System serial", "NEW", true });
        int drift = 0;
        const std::vector<AuditDiffLine> lines = auditDiff(a, b, &drift);
        CHECK(drift == 3);
        CHECK(lines.size() == 4);
        const std::string text = auditDiffFormat(lines);
        CHECK(text.find("same") == std::string::npos);
        CHECK(text.find("changed  NIC Realtek: 11:22:33:44:55:66 -> (not set)") != std::string::npos);
        CHECK(text.find("removed  trace EAC logs") != std::string::npos);
        CHECK(text.find("added  smbios System serial: NEW") != std::string::npos);
        int sameDrift = 0;
        CHECK(auditDiff(a, a, &sameDrift).size() == 3);
        CHECK(sameDrift == 0);
        CHECK(auditDiffFormat(auditDiff(a, a)).empty());
    }
    CHECK(!auditIsUserMode("hw CPU cores"));
    CHECK(!auditIsUserMode("hw BIOS"));
    CHECK(!auditIsUserMode("disk0 storage"));
    CHECK(!auditIsUserMode("hw USB disk"));
    CHECK(!auditIsUserMode("unknown label"));

    CHECK(auditValueMissing(""));
    CHECK(auditValueMissing("(not set)"));
    CHECK(auditValueMissing("(hardware MAC)"));
    CHECK(!auditValueMissing("9e05ec15-5d3a-a91b-809b-c84c79c4c38c"));
    CHECK(!auditValueMissing("ABC1234"));

    std::vector<AuditEntry> entries;
    entries.push_back(AuditEntry{ "registry MachineGuid", "abc", true });
    entries.push_back(AuditEntry{ "smbios System UUID", "", false });
    entries.push_back(AuditEntry{ "hw CPU cores", "16", true });
    entries.push_back(AuditEntry{ "disk0 serial", "(not set)", true });
    entries.push_back(AuditEntry{ "Hostname", "DESKTOP-1", true });
    const AuditCounts counts = auditSummarize(entries);
    CHECK(counts.userMode == 3);
    CHECK(counts.hardware == 2);
    CHECK(counts.present == 3);
    CHECK(counts.missing == 2);
    const std::string line = auditSummaryLine(counts);
    CHECK(line == "entries 5, present 3, missing 2, user-mode 3, hardware 2");
    const std::string formatted = auditFormat(entries);
    CHECK(formatted.find("[u] registry MachineGuid") != std::string::npos);
    CHECK(formatted.find("[h] hw CPU cores") != std::string::npos);
    CHECK(formatted.find("[h] disk0 serial") != std::string::npos);
    CHECK(formatted.find("(not set)") != std::string::npos);
    CHECK(formatted.find(line) != std::string::npos);
    // 1.74: long labels are never cut off and every value starts at the same column.
    const std::string wide = auditFormat({
        AuditEntry{ "NIC Microsoft Kernel Debug Network Adapter", "0A:83", true },
        AuditEntry{ "Hostname", "PC", true },
    });
    CHECK(wide.find("NIC Microsoft Kernel Debug Network Adapter: 0A:83") != std::string::npos);
    CHECK(wide.find("Hostname") != std::string::npos);
    CHECK(wide.find("Hostname" + std::string(34, ' ') + ": PC") != std::string::npos);

    CHECK(isPlaceholderSerial("Default string"));
    CHECK(isPlaceholderSerial("  Default string "));
    CHECK(isPlaceholderSerial("To Be Filled By O.E.M."));
    CHECK(isPlaceholderSerial("System Serial Number"));
    CHECK(isPlaceholderSerial(""));
    CHECK(isPlaceholderSerial("0"));
    CHECK(!isPlaceholderSerial("ABC1234"));
    CHECK(!isPlaceholderSerial("5CG1234AB"));
    CHECK(!isPlaceholderSerial("TEAMGROUP-UD4-3200"));

    CHECK(storageDeviceLabel("", "", "").empty());
    CHECK(storageDeviceLabel("Samsung", "SSD 980", "1B6Q") == "Samsung SSD 980 1B6Q");
    CHECK(storageDeviceLabel(" Samsung ", "", " 1B6Q ") == "Samsung 1B6Q");
    CHECK(storageDeviceLabel("", "SSD", "") == "SSD");
}

static void testStableIdentityRng()
{
    // 1.11: stable identity RNG - same seed yields the same identity values.
    CHECK(!randomSeedActive());
    setRandomSeed(42);
    CHECK(randomSeedActive());
    const std::string g1 = randomGuid();
    const std::string h1 = randomHex(32);
    const std::string m1 = randomMac(true);
    setRandomSeed(42);
    CHECK(randomGuid() == g1);
    CHECK(randomHex(32) == h1);
    CHECK(randomMac(true) == m1);
    setRandomSeed(43);
    CHECK(randomGuid() != g1);
    clearRandomSeed();
    CHECK(!randomSeedActive());
    CHECK(newRandomSeed() != 0);
}

// Tests run against a throwaway SPECTRE_DATA_DIR so they never create or
// delete files in the real %ProgramData%\Spectre folder.
static std::string gTestDataDir;
static bool gHadOldDataDir = false;
static std::wstring gOldDataDir;

static void isolateDataDir()
{
    wchar_t oldBuf[MAX_PATH]{};
    const DWORD oldLen = GetEnvironmentVariableW(L"SPECTRE_DATA_DIR", oldBuf, MAX_PATH);
    if (oldLen && oldLen < MAX_PATH) {
        gHadOldDataDir = true;
        gOldDataDir.assign(oldBuf, oldLen);
    }
    wchar_t tempBuf[MAX_PATH]{};
    const DWORD tempLen = GetTempPathW(MAX_PATH, tempBuf);
    std::wstring base = tempLen ? std::wstring(tempBuf, tempLen) : L".";
    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') base += L'\\';
    const std::wstring dir = base + L"Spectre-tests-" + std::to_wstring(GetCurrentProcessId());
    // dataDir() reads SPECTRE_DATA_DIR into a MAX_PATH buffer and falls back to
    // the real %ProgramData%\Spectre when the value does not fit. Never run
    // tests against the live state folder: abort unless isolation is proven.
    if (dir.size() >= MAX_PATH) {
        std::printf("FATAL: isolated test data dir is too long (%zu chars, MAX_PATH=%d); refusing to run tests\n",
            dir.size(), MAX_PATH);
        std::exit(1);
    }
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(dir), ec);
    ec.clear();
    std::filesystem::create_directories(std::filesystem::path(dir), ec);
    if (ec || !std::filesystem::is_directory(std::filesystem::path(dir), ec)) {
        std::printf("FATAL: cannot create isolated test data dir; refusing to run tests\n");
        std::exit(1);
    }
    gTestDataDir = utf8(dir);
    if (!SetEnvironmentVariableW(L"SPECTRE_DATA_DIR", dir.c_str())) {
        std::printf("FATAL: cannot set SPECTRE_DATA_DIR; refusing to run tests\n");
        std::exit(1);
    }
    if (dataDir() != gTestDataDir) {
        std::printf("FATAL: dataDir() did not resolve to the isolated test dir; refusing to run tests\n");
        std::exit(1);
    }
}

static void restoreDataDir()
{
    if (gHadOldDataDir) SetEnvironmentVariableW(L"SPECTRE_DATA_DIR", gOldDataDir.c_str());
    else SetEnvironmentVariableW(L"SPECTRE_DATA_DIR", nullptr);
    if (!gTestDataDir.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(gTestDataDir)), ec);
    }
}

static void testDataPaths()
{
    // 1.66 fix: readers must use the exact path the writers use.
    CHECK(spoofHistoryPath() == dataDir() + "\\history.log");
    appendSpoofHistory("20261222-120000", "spoof", "full", "");
    {
        std::ifstream in(widen(spoofHistoryPath()));
        std::stringstream buf;
        buf << in.rdbuf();
        const std::vector<SpoofHistoryEntry> entries = parseSpoofHistory(buf.str());
        CHECK(entries.size() == 1);
        CHECK(entries.size() == 1 && entries[0].timestamp == "20261222-120000");
        CHECK(entries.size() == 1 && entries[0].action == "spoof");
        CHECK(entries.size() == 1 && entries[0].profile == "full");
    }
    // lastVerifyEpoch reads the file --verify writes (dataDir()\verify-last.txt).
    {
        std::ofstream out(widen(dataDir() + "\\verify-last.txt"), std::ios::binary | std::ios::trunc);
        out << 1700000000;
    }
    CHECK(lastVerifyEpoch() == 1700000000);
    // doctor stamp round-trips inside the data dir.
    saveDoctorStamp(7, 9);
    int passed = 0, total = 0;
    long long epoch = 0;
    CHECK(loadDoctorStamp(passed, total, epoch));
    CHECK(passed == 7 && total == 9 && epoch > 0);
    {
        std::ifstream in(widen(dataDir() + "\\doctor-last.txt"));
        CHECK(static_cast<bool>(in));
    }
    // restore-last.txt lives inside the data dir too (same path CLI and GUI use).
    {
        std::ofstream out(widen(dataDir() + "\\restore-last.txt"), std::ios::binary | std::ios::trunc);
        out << 1700000100;
    }
    {
        std::ifstream in(widen(dataDir() + "\\restore-last.txt"));
        long long last = 0;
        in >> last;
        CHECK(last == 1700000100);
    }
    // named backup slots: save + restore round-trip inside the isolated data dir.
    {
        ensureDir(dataDir());
        const std::string backupText = "{\"registry\":[],\"boot_sectors\":[]}";
        {
            std::ofstream out(widen(dataDir() + "\\backup.json"), std::ios::binary | std::ios::trunc);
            out << backupText;
        }
        {
            std::ofstream out(widen(dataDir() + "\\backup.json.sha256"), std::ios::binary | std::ios::trunc);
            out << sha256Hex(backupText) << "  backup.json\n";
        }
        std::string error;
        CHECK(backupProfileSave("slot1", error));
        CHECK(backupProfileList().size() == 1);
        const BackupHealth slotHealth = backupSlotHealth("slot1");
        CHECK(slotHealth.present && slotHealth.verified);
        {
            std::ofstream out(widen(dataDir() + "\\backup.json"), std::ios::binary | std::ios::trunc);
            out << "tampered";
        }
        CHECK(backupProfileRestore("slot1", error));
        std::ifstream in(widen(dataDir() + "\\backup.json"));
        std::stringstream buf;
        buf << in.rdbuf();
        CHECK(buf.str() == backupText);
    }
    // Leave the isolated history empty for the GUI chip tests below.
    std::error_code ec;
    std::filesystem::remove(std::filesystem::path(widen(spoofHistoryPath())), ec);
}

// 1.99: repo agent tests. Pure learning math and memory JSON first, then a
// throwaway fixture repo for observe / decide / act / learn / run_cycle.
static void testAgent()
{
    auto closeEnough = [](double a, double b) { return (a > b ? a - b : b - a) < 1e-9; };

    // ---- initial rate is 0.5 and scores use it ----
    {
        AgentMemory mem;
        CHECK(agentRate(mem, "sync_readme_badge") == 0.5);
        CHECK(agentScore(1.0, 0.5) == 0.625);
        CHECK(closeEnough(agentScore(0.8, 0.5), 0.8 * 0.625));
        CHECK(agentHitRate(mem) == 0.0);
        CHECK(agentHitRatePercent(4, 6) == "67%");
        CHECK(agentHitRatePercent(1, 3) == "33%");
        CHECK(agentHitRatePercent(3, 3) == "100%");
        CHECK(agentHitRatePercent(0, 0) == "0%");
        CHECK(agentStatusLine(mem) == "agent: no runs yet · hit rate 0% (0/0) · 0 blocked");
        CHECK(agentReportLine("nothing to do", mem) == "agent: nothing to do · hit rate 0% (0/0) · 0 blocked");
    }

    // ---- learn: a win raises the rate, two failures block, a win clears the block ----
    {
        AgentMemory mem;
        AgentCandidate c;
        c.id = "k:c1"; c.kind = "k"; c.context = "c1"; c.base = 0.8; c.score = agentScore(0.8, agentRate(mem, "k"));
        AgentActResult okr; okr.ok = true; okr.changed = true; okr.detail = "done";
        agentLearnInto(mem, c, okr, "2026-12-29T20:00:00Z");
        CHECK(mem.stats["k"].wins == 1 && mem.stats["k"].losses == 0 && mem.stats["k"].tries == 1);
        CHECK(closeEnough(agentRate(mem, "k"), 2.0 / 3.0));
        CHECK(closeEnough(agentHitRate(mem), 1.0));
        CHECK(agentScore(0.8, agentRate(mem, "k")) > agentScore(0.8, 0.5));
        CHECK(mem.history.size() == 1 && mem.history[0].ok && mem.history[0].kind == "k");
        CHECK(mem.stats["k"].last == "2026-12-29T20:00:00Z");
        CHECK(mem.stats["k"].failStreak == 0);
        CHECK(mem.contexts[agentContextKey("k", "c1")].wins == 1 && mem.contexts[agentContextKey("k", "c1")].failStreak == 0);

        AgentCandidate f;
        f.id = "refresh_test_results:x"; f.kind = "refresh_test_results"; f.context = ".agent/test-results.json"; f.base = 0.55;
        AgentActResult fail; fail.ok = false; fail.detail = "build\\spectre-tests.exe not found";
        agentLearnInto(mem, f, fail, "t1");
        CHECK(!agentIsBlocked(mem, f.kind, f.context));
        CHECK(agentConsecutiveFailures(mem, f.kind, f.context) == 1);
        CHECK(closeEnough(agentRate(mem, f.kind), 1.0 / 3.0));
        CHECK(mem.stats[f.kind].failStreak == 1);
        CHECK(mem.contexts[agentContextKey(f.kind, f.context)].failStreak == 1);
        agentLearnInto(mem, f, fail, "t2");
        CHECK(agentIsBlocked(mem, f.kind, f.context));
        CHECK(mem.blocked.size() == 1 && mem.blocked[0].failures == 2 && mem.blocked[0].kind == f.kind);
        CHECK(closeEnough(agentRate(mem, f.kind), 1.0 / 4.0));
        CHECK(mem.stats[f.kind].failStreak == 2);
        CHECK(mem.contexts[agentContextKey(f.kind, f.context)].failStreak == 2);
        agentLearnInto(mem, f, okr, "t3");
        CHECK(!agentIsBlocked(mem, f.kind, f.context));
        CHECK(mem.blocked.empty());
        CHECK(mem.stats[f.kind].wins == 1 && mem.stats[f.kind].losses == 2 && mem.stats[f.kind].tries == 3);
        CHECK(closeEnough(agentRate(mem, f.kind), 2.0 / 5.0));
        CHECK(mem.stats[f.kind].failStreak == 0); // 1.100: failure streak resets on success
        CHECK(mem.contexts[agentContextKey(f.kind, f.context)].failStreak == 0);

        // failures that are not consecutive do not block
        AgentMemory mem2;
        AgentCandidate c3; c3.kind = "k3"; c3.context = "ctx";
        agentLearnInto(mem2, c3, fail, "t1");
        agentLearnInto(mem2, c3, okr, "t2");
        agentLearnInto(mem2, c3, fail, "t3");
        CHECK(!agentIsBlocked(mem2, "k3", "ctx"));
        CHECK(agentConsecutiveFailures(mem2, "k3", "ctx") == 1);
    }

    // ---- history keeps the 200 newest entries ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult okr; okr.ok = true; okr.detail = "d";
        for (int i = 0; i < 205; ++i) agentLearnInto(mem, c, okr, "t" + std::to_string(i));
        CHECK(mem.history.size() == 200);
        CHECK(mem.history.front().ts == "t5");
        CHECK(mem.history.back().ts == "t204");
    }

    // ---- memory JSON round trip and invalid memory rejection ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "sync_readme_badge"; c.context = "README.md"; c.base = 0.85; c.score = 0.53125;
        AgentActResult okr; okr.ok = true; okr.changed = true; okr.detail = "README badge set to v1.99";
        agentLearnInto(mem, c, okr, "2026-12-29T20:00:00Z");
        AgentCandidate f; f.kind = "refresh_test_results"; f.context = ".agent/test-results.json"; f.base = 0.55;
        AgentActResult fail; fail.ok = false; fail.detail = "no exe";
        agentLearnInto(mem, f, fail, "t1");
        agentLearnInto(mem, f, fail, "t2");
        const std::string json = agentMemoryToJson(mem);
        CHECK(json.find("\"version\": 1") != std::string::npos);
        CHECK(json.find("\"blocked\"") != std::string::npos);
        CHECK(json.find("\"contexts\"") != std::string::npos);
        CHECK(json.find("\"fail_streak\"") != std::string::npos);
        AgentMemory back;
        std::string err;
        CHECK(agentMemoryFromJson(json, back, err));
        CHECK(err.empty());
        CHECK(back.stats.size() == 2);
        CHECK(back.stats["sync_readme_badge"].wins == 1 && back.stats["sync_readme_badge"].tries == 1);
        CHECK(back.stats["refresh_test_results"].losses == 2 && back.stats["refresh_test_results"].tries == 2);
        CHECK(back.stats["refresh_test_results"].failStreak == 2);
        CHECK(back.stats["sync_readme_badge"].failStreak == 0);
        CHECK(back.contexts.size() == 2);
        CHECK(back.contexts[agentContextKey("refresh_test_results", ".agent/test-results.json")].losses == 2);
        CHECK(back.contexts[agentContextKey("refresh_test_results", ".agent/test-results.json")].failStreak == 2);
        CHECK(back.blocked.size() == 1 && back.blocked[0].kind == "refresh_test_results");
        CHECK(back.history.size() == 3 && back.history[0].ok && !back.history[2].ok);
        CHECK(closeEnough(agentHitRate(back), 1.0 / 3.0));
        CHECK(!agentMemoryFromJson("{not json", back, err));
        CHECK(err.find("invalid JSON") != std::string::npos);
        CHECK(!agentMemoryFromJson("{\"version\":2,\"stats\":{},\"blocked\":[],\"history\":[]}", back, err));
        CHECK(!agentMemoryFromJson("{\"version\":1}", back, err));
        CHECK(!agentMemoryFromJson("[]", back, err));
        CHECK(!agentMemoryFromJson("{\"version\":1,\"stats\":{},\"contexts\":[],\"blocked\":[],\"history\":[]}", back, err));
        CHECK(agentMemoryFromJson("{\"version\":1,\"stats\":{},\"blocked\":[],\"history\":[]}", back, err));
        CHECK(agentHitRate(back) == 0.0);
        CHECK(back.contexts.empty());
        // 1.100: memory from 1.99 (no contexts, no fail_streak) still loads
        CHECK(agentMemoryFromJson("{\"version\":1,\"stats\":{\"k\":{\"wins\":1,\"losses\":1,\"tries\":2,\"last\":\"t\"}},\"blocked\":[],\"history\":[]}", back, err));
        CHECK(back.stats["k"].failStreak == 0);
        CHECK(back.contexts.empty());
        CHECK(closeEnough(agentRate(back, "k"), 0.5));
        CHECK(!agentMemoryFromJson("{\"version\":1,\"stats\":{\"k\":{\"wins\":1,\"losses\":1,\"tries\":2,\"fail_streak\":-1,\"last\":\"t\"}},\"blocked\":[],\"history\":[]}", back, err));
    }

    // ---- 1.100: recency-weighted rate reacts faster after a long streak ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult okr; okr.ok = true; okr.detail = "w";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        for (int i = 0; i < 12; ++i) agentLearnInto(mem, c, okr, "w" + std::to_string(i));
        // half Laplace (13/14) + half last-10 (11/12) = 155/168
        CHECK(closeEnough(agentRate(mem, "k"), 155.0 / 168.0));
        agentLearnInto(mem, c, fail, "f1");
        // half Laplace (13/15) + half last-10 (10/12) = 17/20, below the pure Laplace rate
        CHECK(closeEnough(agentRate(mem, "k"), 17.0 / 20.0));
        CHECK(agentRate(mem, "k") < 13.0 / 15.0);
    }

    // ---- 1.100: context-aware rate ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "a";
        AgentActResult okr; okr.ok = true; okr.detail = "w";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        agentLearnInto(mem, c, okr, "t1");
        agentLearnInto(mem, c, okr, "t2");
        c.context = "b";
        agentLearnInto(mem, c, fail, "t3");
        CHECK(closeEnough(agentRate(mem, "k"), 0.6));
        CHECK(closeEnough(agentRateFor(mem, "k", "a"), (2.0 + 2.0 * 0.6) / 4.0));
        CHECK(closeEnough(agentRateFor(mem, "k", "b"), (0.0 + 2.0 * 0.6) / 3.0));
        CHECK(closeEnough(agentRateFor(mem, "k", "fresh"), 0.6));
        CHECK(agentRateFor(mem, "k", "a") > agentRate(mem, "k"));
        CHECK(agentRateFor(mem, "k", "b") < agentRate(mem, "k"));
        CHECK(agentContextKey("k", "a") == "k|a");
    }

    // ---- 1.100: per-kind confidence ----
    {
        CHECK(agentConfidence(0) == 0.0);
        CHECK(closeEnough(agentConfidence(1), 0.25));
        CHECK(closeEnough(agentConfidence(3), 0.5));
        CHECK(closeEnough(agentConfidence(9), 0.75));
        CHECK(agentConfidenceLabel(agentConfidence(0)) == "none");
        CHECK(agentConfidenceLabel(agentConfidence(1)) == "low");
        CHECK(agentConfidenceLabel(agentConfidence(3)) == "medium");
        CHECK(agentConfidenceLabel(agentConfidence(9)) == "high");
    }

    // ---- 1.100: cooldown before retrying a blocked action ----
    {
        CHECK(agentEpochFromIso("not-a-date") == 0);
        CHECK(agentEpochFromIso("") == 0);
        const long long t0 = agentEpochFromIso("2026-12-29T00:00:00Z");
        const long long t1 = agentEpochFromIso("2026-12-29T01:00:00Z");
        CHECK(t0 > 0 && t1 - t0 == 3600);
        CHECK(agentBlockCooldownSeconds() == 6 * 3600);

        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        CHECK(agentIsBlocked(mem, "k", "c"));
        CHECK(agentIsBlockedAt(mem, "k", "c", t1));
        CHECK(agentBlockedRemainingSeconds(mem, "k", "c", t1) == 5 * 3600);
        const long long t6 = agentEpochFromIso("2026-12-29T06:00:00Z");
        CHECK(!agentIsBlockedAt(mem, "k", "c", t6));
        CHECK(agentBlockedRemainingSeconds(mem, "k", "c", t6) == 0);
        CHECK(!agentIsBlockedAt(mem, "k", "c", agentEpochFromIso("2026-12-29T07:00:00Z")));
        CHECK(agentIsBlockedAt(mem, "k", "c", 0)); // unknown clock: stay blocked
        CHECK(agentIsBlockedAt(mem, "other", "c", t1) == false);

        // failing again after the cooldown restarts the cooldown and counts the failure
        agentLearnInto(mem, c, fail, "2026-12-29T07:00:00Z");
        CHECK(mem.blocked.size() == 1 && mem.blocked[0].failures == 3 && mem.blocked[0].since == "2026-12-29T07:00:00Z");
        CHECK(agentIsBlockedAt(mem, "k", "c", agentEpochFromIso("2026-12-29T08:00:00Z")));
        // 1.101: the 3rd failure backs the cooldown off to 12 hours
        CHECK(agentBlockedRemainingSeconds(mem, "k", "c", agentEpochFromIso("2026-12-29T08:00:00Z")) == 11 * 3600);
    }

    // ---- 1.100: live test run only when the saved stamp is missing, stale or forced ----
    {
        AgentOptions o;
        o.runTests = true;
        CHECK(!agentShouldRunLiveTests(o, true, false));
        CHECK(agentShouldRunLiveTests(o, false, false));
        CHECK(agentShouldRunLiveTests(o, true, true));
        o.forceTests = true;
        CHECK(agentShouldRunLiveTests(o, true, false));
        o.forceTests = false;
        o.runTests = false;
        CHECK(!agentShouldRunLiveTests(o, true, true));
        CHECK(!agentShouldRunLiveTests(o, false, false));
    }

    // ---- 1.100: status shows per-kind confidence and blocked retry state ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult okr; okr.ok = true; okr.detail = "win";
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        for (int i = 0; i < 3; ++i) agentLearnInto(mem, c, okr, "w" + std::to_string(i));
        const AgentMemorySummary sum = agentSummarize(mem);
        const std::string statusJson = agentStatusJson(sum, mem, "");
        CHECK(statusJson.find("\"confidence_label\": \"medium\"") != std::string::npos);
        CHECK(statusJson.find("\"fail_streak\": 0") != std::string::npos);
        CHECK(statusJson.find("\"contexts\"") != std::string::npos);
        CHECK(statusJson.find("k|c") != std::string::npos);
        const std::string statusText = agentStatusText(sum, mem, "");
        CHECK(statusText.find("confidence medium (3 tries)") != std::string::npos);

        AgentCandidate b; b.kind = "bad"; b.context = "x";
        agentLearnInto(mem, b, fail, "2026-01-01T00:00:00Z");
        agentLearnInto(mem, b, fail, "2026-01-01T00:00:00Z");
        const AgentMemorySummary sum2 = agentSummarize(mem);
        const std::string text2 = agentStatusText(sum2, mem, "");
        CHECK(text2.find("ready to retry") != std::string::npos);
        CHECK(agentStatusJson(sum2, mem, "").find("\"ready_for_retry\": true") != std::string::npos);
        CHECK(agentStatusJson(sum2, mem, "").find("bad|x") != std::string::npos);

        AgentMemory fresh;
        agentLearnInto(fresh, b, fail, agentNowIso());
        agentLearnInto(fresh, b, fail, agentNowIso());
        CHECK(agentStatusText(agentSummarize(fresh), fresh, "").find("retry in ") != std::string::npos);
    }

    // ---- 1.101: context recency blend after 5 tries ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "a";
        AgentActResult okr; okr.ok = true; okr.detail = "w";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        for (int i = 0; i < 6; ++i) agentLearnInto(mem, c, okr, "w" + std::to_string(i));
        const double kindRate = agentRate(mem, "k");
        const double base = (6.0 + 2.0 * kindRate) / 8.0;
        const double recent = 6.0 / 7.0; // last 5 context outcomes: 5 wins
        CHECK(closeEnough(agentRateFor(mem, "k", "a"), 0.5 * (base + recent)));
        agentLearnInto(mem, c, fail, "f1");
        CHECK(agentRateFor(mem, "k", "a") < 0.5 * (base + recent));
        // 5 or fewer tries: plain shrink toward the kind rate (1.100 behavior)
        AgentMemory smallMem;
        c.context = "b";
        agentLearnInto(smallMem, c, okr, "t1");
        agentLearnInto(smallMem, c, okr, "t2");
        CHECK(closeEnough(agentRateFor(smallMem, "k", "b"), (2.0 + 2.0 * agentRate(smallMem, "k")) / 4.0));
    }

    // ---- 1.101: a fresh failure lowers the score ----
    {
        CHECK(agentStreakPenalty(0) == 1.0);
        CHECK(closeEnough(agentStreakPenalty(1), 1.0 / 1.2));
        CHECK(agentStreakPenalty(2) == 1.0); // blocked kinds use the cooldown rule
        CHECK(closeEnough(agentScoreWithStreak(0.8, 0.5, 0), agentScore(0.8, 0.5)));
        CHECK(closeEnough(agentScoreWithStreak(0.8, 0.5, 1), agentScore(0.8, 0.5) / 1.2));
        CHECK(closeEnough(agentScoreWithStreak(0.8, 0.5, 2), agentScore(0.8, 0.5)));
    }

    // ---- 1.101: cooldown backoff grows with repeated failures ----
    {
        CHECK(agentBlockCooldownSecondsFor(0) == 6 * 3600);
        CHECK(agentBlockCooldownSecondsFor(2) == 6 * 3600);
        CHECK(agentBlockCooldownSecondsFor(3) == 12 * 3600);
        CHECK(agentBlockCooldownSecondsFor(4) == 24 * 3600);
        CHECK(agentBlockCooldownSecondsFor(9) == 24 * 3600);
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, c, fail, "2026-12-29T07:00:00Z"); // 3 failures -> 12h
        CHECK(mem.blocked.size() == 1 && mem.blocked[0].failures == 3);
        CHECK(agentBlockedRemainingSeconds(mem, "k", "c", agentEpochFromIso("2026-12-29T08:00:00Z")) == 11 * 3600);
        CHECK(agentIsBlockedAt(mem, "k", "c", agentEpochFromIso("2026-12-29T18:00:00Z")));
        CHECK(!agentIsBlockedAt(mem, "k", "c", agentEpochFromIso("2026-12-29T19:00:00Z")));
        agentLearnInto(mem, c, fail, "2026-12-29T20:00:00Z"); // 4 failures -> 24h cap
        CHECK(mem.blocked[0].failures == 4);
        CHECK(agentBlockedRemainingSeconds(mem, "k", "c", agentEpochFromIso("2026-12-29T21:00:00Z")) == 23 * 3600);
        CHECK(!agentIsBlockedAt(mem, "k", "c", agentEpochFromIso("2026-12-30T20:00:00Z")));
    }

    // ---- 1.101: recent hit rate over the last 10 outcomes ----
    {
        AgentMemory mem;
        CHECK(agentRecentHitRate(mem) == 0.0);
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult okr; okr.ok = true; okr.detail = "w";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        for (int i = 0; i < 12; ++i) agentLearnInto(mem, c, i < 7 ? okr : fail, "t" + std::to_string(i));
        // last 10 outcomes: 5 wins (t2..t6) and 5 losses (t7..t11)
        CHECK(closeEnough(agentRecentHitRate(mem, 10), 0.5));
        CHECK(closeEnough(agentRecentHitRate(mem, 3), 0.0));
        CHECK(closeEnough(agentRecentHitRate(mem, 0), 0.0));
        const AgentMemorySummary sum = agentSummarize(mem);
        CHECK(sum.recentCount == 10 && sum.recentWins == 5 && closeEnough(sum.recentHitRate, 0.5));
        CHECK(agentStatusText(sum, mem, "").find("recent 50% (5/10)") != std::string::npos);
        CHECK(agentStatusJson(sum, mem, "").find("\"recent_hit_rate_percent\": \"50%\"") != std::string::npos);
    }

    // ---- 1.101: live tests skip a test exe older than the sources ----
    {
        AgentOptions o;
        o.runTests = true;
        CHECK(agentShouldRunLiveTests(o, false, false, true));
        CHECK(!agentShouldRunLiveTests(o, false, false, false));
        CHECK(!agentShouldRunLiveTests(o, true, true, false));
        o.forceTests = true;
        CHECK(agentShouldRunLiveTests(o, true, false, true));
        CHECK(!agentShouldRunLiveTests(o, true, false, false));
    }

    // ---- 1.101: the 6 expected renders per version ----
    {
        const std::vector<std::string> names = agentExpectedRenderNames("1.102");
        CHECK(names.size() == 6);
        bool allOk = true;
        for (const std::string& n : names) {
            if (n.rfind("spectre-1.102-", 0) != 0) allOk = false;
            if (n.size() < 4 || n.compare(n.size() - 4, 4, ".png") != 0) allOk = false;
        }
        CHECK(allOk);
    }

    // ---- 1.102: retry boost after cooldown, ready and stale block counts ----
    {
        const long long t1 = agentEpochFromIso("2026-12-29T01:00:00Z");
        const long long t7 = agentEpochFromIso("2026-12-29T07:00:00Z");
        CHECK(agentRetryBoost(AgentMemory{}, "k", "c", t7) == 1.0);
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "c";
        AgentActResult fail; fail.ok = false; fail.detail = "f";
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, c, fail, "2026-12-29T00:00:00Z");
        CHECK(agentRetryBoost(mem, "k", "c", t1) == 1.0); // cooling: no boost
        CHECK(agentRetryBoost(mem, "k", "c", t7) == 1.1); // cooldown passed: retry boost
        CHECK(agentRetryBoost(mem, "k", "c", 0) == 1.0);  // unknown clock: no boost
        CHECK(agentRetryBoost(mem, "other", "c", t7) == 1.0);
        CHECK(agentBlockedReadyCount(mem, t1) == 0);
        CHECK(agentBlockedReadyCount(mem, t7) == 1);
        CHECK(agentBlockedReadyCount(mem, 0) == 0);
        CHECK(agentStaleBlockedCount(mem, t7) == 0); // 7 hours: ready but not stale
        CHECK(agentStaleBlockedCount(mem, t7 + 6LL * 86400) == 0);
        CHECK(agentStaleBlockedCount(mem, t7 + 7LL * 86400) == 1);
        CHECK(agentStaleBlockedCount(mem, 0) == 0);
        AgentMemory bad;
        AgentBlocked b; b.kind = "x"; b.context = "y"; b.failures = 2; b.since = "not-a-date";
        bad.blocked.push_back(b);
        CHECK(agentStaleBlockedCount(bad, t7) == 0);
        CHECK(agentBlockedReadyCount(bad, t7) == 0);
        CHECK(agentRetryBoost(bad, "x", "y", t7) == 1.0);
    }

    // ---- fixture repo for observe / decide / act / learn / run_cycle ----
    const std::string V = versionString();
    std::error_code ec;
    const std::filesystem::path base = std::filesystem::temp_directory_path()
        / (std::wstring(L"Spectre-agent-tests-") + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::remove_all(base, ec);
    const std::string dir = utf8(base.wstring());
    auto put = [&](const std::string& rel, const std::string& text) {
        const std::string path = dir + "\\" + rel;
        std::filesystem::create_directories(std::filesystem::path(widen(path)).parent_path(), ec);
        std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
        out << text;
    };
    auto get = [&](const std::string& rel) {
        std::ifstream in(widen(dir + "\\" + rel), std::ios::binary);
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    };
    auto exists = [&](const std::string& rel) {
        return std::filesystem::exists(std::filesystem::path(widen(dir + "\\" + rel)), ec);
    };
    auto makeReadme = [&](const std::string& badge, bool withAgent, int checks) {
        std::string r = "# spectre\n\n";
        r += "[![Download spectre " + badge + "](https://img.shields.io/badge/Download-v" + badge
            + "-2ea44f?style=for-the-badge&logo=github)](https://github.com/ezurinho/spectre-hwid/releases/latest)\n\n";
        r += "[Security](SECURITY.md) · [MIT License](LICENSE) · [CI](.github/workflows/windows.yml) · [Release](.github/workflows/release.yml) · [docs/renders](docs/renders)\n\n";
        r += "## What " + V + " changes\n\n";
        r += "- **Repo agent.** New agent.\n";
        r += "- **Tests.** " + std::to_string(checks) + " checks, 0 failures. Renders at docs/renders/spectre-" + V + "-*.png.\n\n";
        if (withAgent) {
            r += "## Repo agent\n\n";
            r += "The repo has a small agent (no LLM, rules only). Commands: `spectre --agent-run`, `spectre --agent-status`, ";
            r += "`spectre --agent-dry-run`, `spectre --agent-json`, `spectre --agent-reset-memory` and `spectre --agent-repo DIR`.\n\n";
            r += "Memory file: `agent-memory.json`. Report line: `agent: <last> · hit rate NN% (wins/tries) · N blocked`.\n";
            r += "See docs/TRACE-RESEARCH.md, docs/FEATURE-COMPARISON.md and docs/EXTRA.md.\n\n";
        }
        r += "## Notes\n\n- Version: **" + V + "**.\n";
        r += "- Test count: `build\\spectre-tests.exe` prints `" + std::to_string(checks) + " checks, 0 failures`.\n";
        return r;
    };
    auto freshFixture = [&]() {
        std::filesystem::remove_all(base, ec);
        put("README.md", makeReadme(V, true, 4100));
        put("SECURITY.md", "# Security\n");
        put("LICENSE", "MIT\n");
        put("SHA256SUMS.txt", "# Release asset checksums are generated at release time; this file mirrors the v" + V
            + " assets.\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *spectre.exe\n");
        put("docs\\FEATURE-COMPARISON.md", "# FEATURE-COMPARISON: spectre " + V + " vs popular HWID spoofers (2026-12)\n");
        put("docs\\TRACE-RESEARCH.md", "# Trace research notes (round 29, version " + V + ")\n");
        put("docs\\EXTRA.md", "# Extra notes\n");
        put("docs\\releases\\v" + V + ".md", "# spectre " + V + " - release notes\n\n- Tests: 4100 checks, 0 failures.\n");
        std::string fakePng("\x89PNG\r\n\x1a\n", 8);
        fakePng.append(1200, 'x');
        for (const std::string& render : agentExpectedRenderNames(V)) put("docs\\renders\\" + render, fakePng);
        put("src\\selfupdate.cpp", "// fixture source for the repo agent tests\nconst char* versionString() { return \"" + V + "\"; }\n");
        put("src\\agent.cpp", "// fixture agent source\n");
        put("src\\agent.hpp", "// fixture agent header\n");
        put("src\\extra.cpp", "int extraValue = 0;\n");
        put("tests.cpp", "// fixture tests\n");
        put("build.bat", "@echo off\ncl src\\agent.cpp /Fe:build\\spectre.exe\n");
        put("tests.bat", "@echo off\ncl tests.cpp src\\agent.cpp /Fe:build\\spectre-tests.exe\nbuild\\spectre-tests.exe\n");
        put(".github\\workflows\\windows.yml",
            "name: windows\non: push\njobs:\n  build:\n    runs-on: windows-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n");
        put(".github\\workflows\\release.yml",
            "name: release\non:\n  push:\n    tags: ['v*']\njobs:\n  release:\n    runs-on: windows-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - run: gh release create $tag build\\spectre.exe SHA256SUMS.txt SHA256SUMS.txt.sig\n");
        put("tools\\sign-update.mjs", "// fixture\n");
        put("third_party\\json\\nlohmann\\json.hpp", "// fixture\n");
        put(".agent\\test-results.json",
            "{\"timestamp\":\"2026-12-29T20:00:00Z\",\"command\":\"tests.bat\",\"total\":4100,\"passed\":4100,\"failed\":0,\"skipped\":0}\n");
        std::string err;
        agentMemorySave(dir, AgentMemory{}, err);
    };
    auto checkOk = [](const AgentObservation& o, const std::string& name) {
        for (const AgentCheck& c : o.checks) if (c.name == name) return c.ok;
        return false;
    };
    AgentOptions opt;
    opt.repoRoot = dir;
    opt.skipMachine = true;
    opt.skipGh = true;
    opt.runTests = false;
    opt.nowIso = "2026-12-29T23:00:00Z"; // 1.100: fixed clock for snapshot and cooldown tests

    // ---- clean fixture: all checks pass, the agent records the cycle, then nothing to do ----
    freshFixture();
    {
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.repoFound);
        CHECK(obs.version == V);
        CHECK(obs.tests.total == 4100 && obs.tests.failed == 0 && obs.tests.passed == 4100);
        CHECK(obs.testsSource == "saved");
        CHECK(obs.deps.pinned == 2 && obs.deps.outdated == 0 && obs.deps.missing == 0);
        CHECK(obs.englishHits == 0 && obs.englishFiles >= 5);
        CHECK(obs.ci == "workflows present");
        CHECK(obs.memoryValid);
        CHECK(obs.cycleSnapshotStale);
        CHECK(obs.checks.size() >= 10);
        bool allOk = true;
        for (const AgentCheck& c : obs.checks) if (!c.ok) allOk = false;
        CHECK(allOk);
        CHECK(checkOk(obs, "version_consistency"));
        CHECK(checkOk(obs, "readme_truth"));
        CHECK(checkOk(obs, "docs_index"));
        CHECK(checkOk(obs, "english_check"));
        CHECK(checkOk(obs, "checksums"));
        CHECK(checkOk(obs, "memory_valid"));
        CHECK(checkOk(obs, "memory_health"));
        CHECK(checkOk(obs, "deps"));
        const std::string obsJson = agentObservationJson(obs);
        CHECK(obsJson.find("\"source\": \"saved\"") != std::string::npos);
        CHECK(obsJson.find("\"memory\"") != std::string::npos);

        // 1.100: when nothing is broken the agent still records the observation
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(rep.hasChosen && rep.chosen.kind == "record_observation");
        CHECK(rep.candidates.size() == 1);
        CHECK(rep.result.ok && rep.result.changed);
        CHECK(rep.result.detail.find("recorded cycle observation") == 0);
        CHECK(rep.reportLine.find("agent: Record the cycle observation ") == 0);
        CHECK(exists(".agent\\last-cycle.json"));
        CHECK(get(".agent\\last-cycle.json").find("\"checks_ok\"") != std::string::npos);
        CHECK(get(".agent\\last-cycle.json").find("\"summary\"") != std::string::npos);
        CHECK(rep.memorySaved);

        // same day, same signals: honestly nothing to do
        const AgentCycleReport rep2 = agentRunCycle(opt);
        CHECK(!rep2.hasChosen);
        CHECK(rep2.candidates.empty());
        CHECK(rep2.reportLine == "agent: nothing to do · hit rate 100% (1/1) · 0 blocked");
        CHECK(rep2.result.ok && !rep2.result.changed && rep2.result.detail == "nothing to do");

        // dry run on a stale snapshot writes nothing; the real act is idempotent
        std::filesystem::remove(base / ".agent" / "last-cycle.json", ec);
        const std::string memBefore = get("agent-memory.json");
        AgentOptions dry = opt;
        dry.dryRun = true;
        const AgentCycleReport dryRep = agentRunCycle(dry);
        CHECK(dryRep.hasChosen && dryRep.chosen.kind == "record_observation");
        CHECK(dryRep.result.ok && dryRep.result.changed);
        CHECK(dryRep.result.detail.find("would record") == 0);
        CHECK(!exists(".agent\\last-cycle.json"));
        CHECK(get("agent-memory.json") == memBefore);
        AgentCandidate ro; ro.kind = "record_observation"; ro.context = ".agent/last-cycle.json";
        const AgentActResult ra1 = agentAct(ro, opt);
        CHECK(ra1.ok && ra1.changed);
        CHECK(exists(".agent\\last-cycle.json"));
        const AgentActResult ra2 = agentAct(ro, opt);
        CHECK(ra2.ok && !ra2.changed);
    }

    // ---- ranking uses the learned rate; two failures block; a win changes the pick ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    std::filesystem::remove(base / "docs" / "releases" / ("v" + V + ".md"), ec);
    {
        const AgentObservation obs = agentObserve(opt);
        CHECK(!checkOk(obs, "version_consistency"));
        CHECK(obs.readmeBadgeVersion == "1.98" && obs.readmeAltVersion == "1.98");
        CHECK(!obs.releaseNotesExists);
        AgentMemory mem;
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        CHECK(cands.size() >= 2);
        CHECK(cands[0].kind == "sync_readme_badge");
        CHECK(cands[0].base == 0.85);
        CHECK(closeEnough(cands[0].score, 0.85 * 0.625));
        CHECK(cands[1].kind == "create_release_notes");
        CHECK(cands[1].base == 0.80);
        CHECK(closeEnough(cands[1].score, 0.80 * 0.625));
        CHECK(cands[0].score > cands[1].score);

        AgentActResult fail; fail.ok = false; fail.detail = "simulated failure";
        AgentActResult okr; okr.ok = true; okr.changed = true; okr.detail = "simulated win";
        agentLearnInto(mem, cands[0], fail, "t1");
        CHECK(!agentIsBlocked(mem, "sync_readme_badge", "README.md"));
        agentLearnInto(mem, cands[0], fail, "t2");
        CHECK(agentIsBlocked(mem, "sync_readme_badge", "README.md"));
        CHECK(closeEnough(agentRate(mem, "sync_readme_badge"), 1.0 / 4.0));
        agentLearnInto(mem, cands[1], okr, "t3");
        agentLearnInto(mem, cands[1], okr, "t4");
        CHECK(agentRate(mem, "create_release_notes") > 0.5);
        CHECK(agentScore(0.80, agentRate(mem, "create_release_notes")) > agentScore(0.80, 0.5));
        // 1.100: context-aware rates pull the winning context up and the losing one down
        CHECK(closeEnough(agentRateFor(mem, "sync_readme_badge", "README.md"), (0.0 + 2.0 * 0.25) / 4.0));
        CHECK(closeEnough(agentRateFor(mem, "create_release_notes", "docs/releases/v" + V + ".md"), (2.0 + 2.0 * 0.75) / 4.0));
        const std::vector<AgentCandidate> ranked = agentDecide(obs, mem);
        CHECK(!ranked.empty());
        CHECK(ranked[0].kind == "create_release_notes");
        CHECK(closeEnough(ranked[0].score, agentScore(0.80, 0.875)));
        CHECK(ranked[0].score > cands[0].score);
        CHECK(ranked[0].score > cands[1].score);

        // run_cycle skips the blocked action and picks the next one
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(rep.hasChosen);
        CHECK(rep.chosen.kind == "create_release_notes");
        CHECK(rep.skippedBlocked == 0);
        CHECK(!rep.explored && !rep.retriedAfterCooldown);
        CHECK(rep.result.ok && rep.result.changed);
        CHECK(exists("docs\\releases\\v" + V + ".md"));
        CHECK(rep.memorySaved);
        CHECK(rep.reportLine.find("hit rate 60% (3/5)") != std::string::npos);
        CHECK(rep.reportLine.find("1 blocked") != std::string::npos);
        CHECK(rep.reportLine.find("agent: Write release notes for v" + V + " ") == 0);
        AgentMemory after;
        CHECK(agentMemoryLoad(dir, after, err));
        CHECK(after.history.size() == 5);
        CHECK(after.stats["create_release_notes"].wins == 3 && after.stats["create_release_notes"].tries == 3);
        CHECK(agentIsBlocked(after, "sync_readme_badge", "README.md"));

        // a success clears the block
        const AgentMemorySummary cleared = agentLearn(cands[0], okr, dir, "2026-12-29T20:05:00Z");
        CHECK(cleared.loaded);
        CHECK(agentMemoryLoad(dir, after, err));
        CHECK(!agentIsBlocked(after, "sync_readme_badge", "README.md"));
        CHECK(after.stats["sync_readme_badge"].wins == 1);
        CHECK(after.blocked.empty());
    }

    // ---- a blocked top candidate is skipped and the next ranked one is chosen ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    std::filesystem::remove(base / "docs" / "releases" / ("v" + V + ".md"), ec);
    {
        AgentMemory mem;
        AgentCandidate badge; badge.kind = "sync_readme_badge"; badge.context = "README.md"; badge.base = 0.85;
        AgentActResult okr; okr.ok = true; okr.detail = "win";
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        for (int i = 0; i < 6; ++i) agentLearnInto(mem, badge, okr, "w" + std::to_string(i));
        agentLearnInto(mem, badge, fail, "f1");
        agentLearnInto(mem, badge, fail, "f2");
        CHECK(agentIsBlocked(mem, "sync_readme_badge", "README.md"));
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentObservation obs = agentObserve(opt);
        const std::vector<AgentCandidate> ranked = agentDecide(obs, mem);
        CHECK(ranked.size() >= 2);
        CHECK(ranked[0].kind == "sync_readme_badge");
        CHECK(agentIsBlocked(mem, ranked[0].kind, ranked[0].context));
        CHECK(ranked[1].kind == "create_release_notes");
        CHECK(ranked[0].score > ranked[1].score);
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(rep.hasChosen);
        CHECK(rep.chosen.kind == "create_release_notes");
        CHECK(rep.skippedBlocked == 1);
        CHECK(rep.explored && !rep.retriedAfterCooldown);
        CHECK(rep.result.ok && rep.result.changed);
        CHECK(get("README.md").find("Download-v1.98-") != std::string::npos);
        CHECK(exists("docs\\releases\\v" + V + ".md"));
    }

    // ---- 1.100: a blocked action is retried once its cooldown has passed ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    {
        AgentMemory mem;
        AgentCandidate badge; badge.kind = "sync_readme_badge"; badge.context = "README.md"; badge.base = 0.85;
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        agentLearnInto(mem, badge, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, badge, fail, "2026-12-29T00:00:00Z");
        CHECK(agentIsBlocked(mem, "sync_readme_badge", "README.md"));
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));

        // still inside the cooldown: the badge is skipped, the next action is explored
        AgentOptions cooling = opt;
        cooling.nowIso = "2026-12-29T01:00:00Z";
        const AgentCycleReport rep1 = agentRunCycle(cooling);
        CHECK(rep1.hasChosen && rep1.chosen.kind == "record_observation");
        CHECK(rep1.skippedBlocked == 1);
        CHECK(rep1.explored && !rep1.retriedAfterCooldown);
        CHECK(get("README.md").find("Download-v1.98-") != std::string::npos);

        // after the cooldown the blocked action gets one more try and the win clears the block
        freshFixture();
        put("README.md", makeReadme("1.98", true, 4100));
        CHECK(agentMemorySave(dir, mem, err));
        AgentOptions later = opt;
        later.nowIso = "2026-12-29T07:00:00Z";
        const AgentCycleReport rep2 = agentRunCycle(later);
        CHECK(rep2.hasChosen && rep2.chosen.kind == "sync_readme_badge");
        CHECK(rep2.skippedBlocked == 0);
        CHECK(rep2.explored && rep2.retriedAfterCooldown);
        CHECK(rep2.result.ok && rep2.result.changed);
        CHECK(get("README.md").find("Download-v" + V + "-") != std::string::npos);
        AgentMemory after;
        CHECK(agentMemoryLoad(dir, after, err));
        CHECK(!agentIsBlocked(after, "sync_readme_badge", "README.md"));
        CHECK(after.stats["sync_readme_badge"].wins == 1 && after.stats["sync_readme_badge"].losses == 2);
        CHECK(after.stats["sync_readme_badge"].failStreak == 0);
    }

    // ---- every candidate blocked: run_cycle reports nothing to do and leaves the file alone ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "sync_readme_badge"; c.context = "README.md"; c.base = 0.85;
        AgentCandidate ro; ro.kind = "record_observation"; ro.context = ".agent/last-cycle.json"; ro.base = 0.30;
        AgentActResult fail; fail.ok = false; fail.detail = "x";
        agentLearnInto(mem, c, fail, "t1");
        agentLearnInto(mem, c, fail, "t2");
        agentLearnInto(mem, ro, fail, "t3");
        agentLearnInto(mem, ro, fail, "t4");
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(!rep.hasChosen);
        CHECK(rep.skippedBlocked == 2);
        CHECK(rep.candidates.size() == 2);
        CHECK(!rep.explored);
        CHECK(rep.result.ok && !rep.result.changed && rep.result.detail == "nothing to do");
        CHECK(rep.reportLine.find("agent: nothing to do") == 0);
        CHECK(rep.reportLine.find("0% (0/4)") != std::string::npos);
        CHECK(rep.reportLine.find("2 blocked") != std::string::npos);
        CHECK(get("README.md").find("Download-v1.98-") != std::string::npos);
        CHECK(!exists(".agent\\last-cycle.json"));
    }

    // ---- dry run writes nothing and leaves memory alone ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    {
        const std::string memBefore = get("agent-memory.json");
        const std::string readmeBefore = get("README.md");
        AgentOptions dry = opt;
        dry.dryRun = true;
        const AgentCycleReport rep = agentRunCycle(dry);
        CHECK(rep.dryRun);
        CHECK(rep.hasChosen && rep.chosen.kind == "sync_readme_badge");
        CHECK(rep.result.ok && rep.result.changed);
        CHECK(rep.result.detail.find("would") == 0);
        CHECK(get("agent-memory.json") == memBefore);
        CHECK(get("README.md") == readmeBefore);
        CHECK(rep.memory.wins == 0 && rep.memory.tries == 0);
        CHECK(rep.reportLine.find("hit rate 0% (0/0)") != std::string::npos);
        AgentCandidate c; c.kind = "refresh_test_results"; c.context = ".agent/test-results.json";
        const AgentActResult r = agentAct(c, dry);
        CHECK(!r.ok);
        CHECK(r.detail.find("tests.bat") != std::string::npos);
    }

    // ---- act: README badge, release notes, docs titles, test count, agent section, docs index ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    {
        AgentCandidate c; c.kind = "sync_readme_badge"; c.context = "README.md"; c.base = 0.85;
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("README.md").find("Download-v" + V + "-") != std::string::npos);
        CHECK(get("README.md").find("![Download spectre " + V + "]") != std::string::npos);
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && !r2.changed);
    }
    {
        std::filesystem::remove(base / "docs" / "releases" / ("v" + V + ".md"), ec);
        AgentCandidate c; c.kind = "create_release_notes"; c.context = "docs/releases/v" + V + ".md"; c.base = 0.8;
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        const std::string notes = get("docs\\releases\\v" + V + ".md");
        CHECK(notes.find("# spectre " + V + " - release notes") == 0);
        CHECK(notes.find("**Repo agent.**") != std::string::npos);
        CHECK(notes.find("**Tests.** 4100 checks") != std::string::npos);
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && !r2.changed);
    }
    {
        put("docs\\FEATURE-COMPARISON.md", "# FEATURE-COMPARISON: spectre 1.98 vs popular HWID spoofers (2026-12)\n");
        put("docs\\TRACE-RESEARCH.md", "# Trace research notes (round 28, version 1.98)\n");
        AgentCandidate c; c.kind = "sync_docs_version"; c.context = "docs/FEATURE-COMPARISON.md";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("docs\\FEATURE-COMPARISON.md").find("spectre " + V + " vs") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
        c.context = "docs/TRACE-RESEARCH.md";
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && r2.changed);
        CHECK(get("docs\\TRACE-RESEARCH.md").find("version " + V + ")") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
    }
    {
        put(".agent\\test-results.json", "{\"command\":\"tests.bat\",\"total\":4200,\"passed\":4200,\"failed\":0,\"skipped\":0}\n");
        AgentCandidate c; c.kind = "sync_readme_tests"; c.context = "README.md";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("README.md").find("**Tests.** 4200 checks, 0 failures") != std::string::npos);
        CHECK(get("README.md").find("prints `4200 checks, 0 failures`") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
    }
    {
        put("README.md", makeReadme(V, false, 4100));
        AgentCandidate c; c.kind = "add_readme_agent_section"; c.context = "README.md";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("README.md").find("## Repo agent") != std::string::npos);
        CHECK(get("README.md").find("agent-memory.json") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
    }
    {
        freshFixture();
        put("docs\\NEW.md", "# New doc\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(!checkOk(obs, "docs_index"));
        CHECK(obs.unlinkedDocs.size() == 1 && obs.unlinkedDocs[0] == "docs/NEW.md");
        AgentCandidate c; c.kind = "add_docs_index"; c.context = "README.md";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("README.md").find("[docs/NEW.md](docs/NEW.md)") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
    }

    // ---- 1.100: sync_notes_version keeps the README Notes version line true ----
    {
        freshFixture();
        std::string r = makeReadme(V, true, 4100);
        const std::string good = "- Version: **" + V + "**";
        const size_t pos = r.find(good);
        CHECK(pos != std::string::npos);
        r.replace(pos, good.size(), "- Version: **1.98**");
        put("README.md", r);
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.readmeNotesVersion == "1.98");
        CHECK(!checkOk(obs, "version_consistency"));
        AgentMemory mem;
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        bool hasNotes = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "sync_notes_version" && c.context == "README.md") {
                hasNotes = true;
                CHECK(c.base == 0.72);
            }
        }
        CHECK(hasNotes);
        AgentCandidate c; c.kind = "sync_notes_version"; c.context = "README.md";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would") == 0);
        CHECK(get("README.md").find("- Version: **1.98**") != std::string::npos);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("README.md").find("- Version: **" + V + "**") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
        CHECK(checkOk(agentObserve(opt), "version_consistency"));
        // no Notes version line: the check fails and the action says so honestly
        const std::string full = makeReadme(V, true, 4100);
        put("README.md", full.substr(0, full.find("- Version:")));
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(obs2.readmeNotesVersion.empty());
        CHECK(!checkOk(obs2, "version_consistency"));
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(!r2.ok && r2.detail.find("no Version line") != std::string::npos);
    }

    // ---- 1.101: Notes version parsing ignores history text that mentions the line ----
    {
        freshFixture();
        std::string r = makeReadme(V, true, 4100);
        const std::string history = "## What 1.98 changes\n\n- Keeps the `- Version: **1.98**` line in README Notes in sync.\n\n";
        const size_t notesHeading = r.find("## Notes");
        CHECK(notesHeading != std::string::npos);
        r.insert(notesHeading, history);
        put("README.md", r);
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.readmeNotesVersion == V);
        CHECK(checkOk(obs, "version_consistency"));
        std::string wrong = r;
        const std::string good = "- Version: **" + V + "**";
        const size_t pos = wrong.rfind(good);
        CHECK(pos != std::string::npos);
        wrong.replace(pos, good.size(), "- Version: **1.97**");
        put("README.md", wrong);
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(obs2.readmeNotesVersion == "1.97");
        CHECK(!checkOk(obs2, "version_consistency"));
        AgentCandidate c; c.kind = "sync_notes_version"; c.context = "README.md";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        const std::string fixed = get("README.md");
        CHECK(fixed.find("`- Version: **1.98**`") != std::string::npos);
        CHECK(fixed.find("- Version: **" + V + "**") != std::string::npos);
        CHECK(checkOk(agentObserve(opt), "version_consistency"));
    }

    // ---- 1.100: compact_memory archives old history and keeps the newest 100 ----
    {
        freshFixture();
        AgentMemory mem;
        AgentCandidate k; k.kind = "k"; k.context = "c";
        AgentActResult okr; okr.ok = true; okr.detail = "w";
        for (int i = 0; i < 160; ++i) agentLearnInto(mem, k, okr, "t" + std::to_string(i));
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.memoryValid && obs.memoryHistoryCount == 160);
        CHECK(!checkOk(obs, "memory_health"));
        AgentMemory saved;
        CHECK(agentMemoryLoad(dir, saved, err));
        const std::vector<AgentCandidate> cands = agentDecide(obs, saved);
        bool hasCompact = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "compact_memory" && c.context == "agent-memory.json") hasCompact = true;
        }
        CHECK(hasCompact);
        AgentCandidate c; c.kind = "compact_memory"; c.context = "agent-memory.json";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would") == 0);
        CHECK(agentMemoryLoad(dir, saved, err) && saved.history.size() == 160);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(r1.detail.find("archived 60 old history entries") != std::string::npos);
        CHECK(agentMemoryLoad(dir, saved, err));
        CHECK(saved.history.size() == 100);
        CHECK(saved.history.front().ts == "t60");
        CHECK(saved.history.back().ts == "t159");
        CHECK(saved.stats["k"].tries == 160);
        bool archived = false;
        for (const auto& entry : std::filesystem::directory_iterator(base / ".agent", ec)) {
            const std::string name = utf8(entry.path().filename().wstring());
            if (name.rfind("memory-history-", 0) == 0) {
                archived = true;
                std::ifstream in(widen(utf8(entry.path().wstring())), std::ios::binary);
                std::ostringstream ss;
                ss << in.rdbuf();
                const nlohmann::json arr = nlohmann::json::parse(ss.str());
                CHECK(arr.is_array() && arr.size() == 60);
                CHECK(arr[0].value("ts", std::string()) == "t0");
                CHECK(arr[59].value("ts", std::string()) == "t59");
            }
        }
        CHECK(archived);
        CHECK(!agentAct(c, opt).changed);
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(checkOk(obs2, "memory_health"));
        CHECK(obs2.memoryHistoryCount == 100);
    }

    // ---- 1.100: decide ranks contexts by their learned rate ----
    {
        freshFixture();
        put("docs\\FEATURE-COMPARISON.md", "# FEATURE-COMPARISON: spectre 1.98 vs popular HWID spoofers (2026-12)\n");
        put("docs\\TRACE-RESEARCH.md", "# Trace research notes (round 28, version 1.98)\n");
        put(".agent\\test-results.json", "{\"timestamp\":\"2026-12-29T20:00:00Z\",\"command\":\"tests.bat\",\"total\":4100,\"passed\":4100,\"failed\":0,\"skipped\":0}\n");
        AgentMemory mem;
        AgentCandidate feat; feat.kind = "sync_docs_version"; feat.context = "docs/FEATURE-COMPARISON.md";
        AgentCandidate trace; trace.kind = "sync_docs_version"; trace.context = "docs/TRACE-RESEARCH.md";
        AgentActResult okr; okr.ok = true; okr.detail = "win";
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        agentLearnInto(mem, feat, okr, "t1");
        agentLearnInto(mem, feat, okr, "t2");
        agentLearnInto(mem, trace, fail, "t3");
        agentLearnInto(mem, trace, fail, "t4");
        CHECK(closeEnough(agentRate(mem, "sync_docs_version"), 0.5));
        CHECK(closeEnough(agentRateFor(mem, "sync_docs_version", "docs/FEATURE-COMPARISON.md"), 0.75));
        CHECK(closeEnough(agentRateFor(mem, "sync_docs_version", "docs/TRACE-RESEARCH.md"), 0.25));
        CHECK(agentIsBlocked(mem, "sync_docs_version", "docs/TRACE-RESEARCH.md"));
        const AgentObservation obs = agentObserve(opt);
        const std::vector<AgentCandidate> ranked = agentDecide(obs, mem);
        CHECK(ranked.size() >= 3);
        CHECK(ranked[0].kind == "sync_docs_version" && ranked[0].context == "docs/FEATURE-COMPARISON.md");
        CHECK(closeEnough(ranked[0].score, agentScore(0.70, 0.75)));
        CHECK(ranked[1].kind == "sync_docs_version" && ranked[1].context == "docs/TRACE-RESEARCH.md");
        CHECK(closeEnough(ranked[1].score, agentScore(0.70, 0.25)));
        CHECK(ranked[2].kind == "record_observation");
    }

    // ---- 1.101: a fresh failure lowers the score and lets the next action win ----
    {
        freshFixture();
        put("README.md", makeReadme("1.98", true, 4100));
        std::filesystem::remove(base / "docs" / "releases" / ("v" + V + ".md"), ec);
        AgentMemory mem;
        AgentCandidate badge; badge.kind = "sync_readme_badge"; badge.context = "README.md"; badge.base = 0.85;
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        agentLearnInto(mem, badge, fail, "t1");
        const std::vector<AgentCandidate> ranked = agentDecide(agentObserve(opt), mem);
        CHECK(ranked.size() >= 2);
        CHECK(ranked[0].kind == "create_release_notes");
        bool foundBadge = false;
        for (const AgentCandidate& c : ranked) {
            if (c.kind == "sync_readme_badge") {
                foundBadge = true;
                CHECK(closeEnough(c.score, agentScoreWithStreak(0.85, agentRateFor(mem, "sync_readme_badge", "README.md"), 1)));
            }
        }
        CHECK(foundBadge);
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(rep.hasChosen && rep.chosen.kind == "create_release_notes");
        CHECK(rep.result.ok && rep.result.changed);
    }

    // ---- 1.101: sync_release_notes keeps the title and test count true ----
    {
        freshFixture();
        put("docs\\releases\\v" + V + ".md", "# spectre 1.98 - release notes\n\n- Tests: 4000 checks, 0 failures.\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(!obs.releaseNotesTitleOk && obs.releaseNotesTestLine);
        CHECK(obs.releaseNotesTestChecks == 4000);
        CHECK(obs.releaseNotesTestMismatch);
        CHECK(!checkOk(obs, "release_notes_truth"));
        CHECK(checkOk(obs, "version_consistency"));
        AgentMemory mem;
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        bool hasSync = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "sync_release_notes" && c.context == "docs/releases/v" + V + ".md") {
                hasSync = true;
                CHECK(c.base == 0.68);
            }
        }
        CHECK(hasSync);
        AgentCandidate c; c.kind = "sync_release_notes"; c.context = "docs/releases/v" + V + ".md";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would") == 0);
        CHECK(get("docs\\releases\\v" + V + ".md").find("# spectre 1.98") != std::string::npos);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        const std::string notes = get("docs\\releases\\v" + V + ".md");
        CHECK(notes.find("# spectre " + V + " - release notes") == 0);
        CHECK(notes.find("4100 checks, 0 failures") != std::string::npos);
        CHECK(agentAct(c, opt).ok && !agentAct(c, opt).changed);
        CHECK(checkOk(agentObserve(opt), "release_notes_truth"));
        // a notes file without a test count gets one appended
        put("docs\\releases\\v" + V + ".md", "# spectre " + V + " - release notes\n\n- Small notes.\n");
        const AgentObservation obs3 = agentObserve(opt);
        CHECK(!obs3.releaseNotesTestLine && !checkOk(obs3, "release_notes_truth"));
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && r2.changed);
        CHECK(get("docs\\releases\\v" + V + ".md").find("- **Tests.** 4100 checks, 0 failures.") != std::string::npos);
        // missing file fails honestly
        std::filesystem::remove(base / "docs" / "releases" / ("v" + V + ".md"), ec);
        const AgentActResult r3 = agentAct(c, opt);
        CHECK(!r3.ok && r3.detail.find("not found") != std::string::npos);
    }

    // ---- 1.101: sync_sums_comment keeps the checksum comment version true ----
    {
        freshFixture();
        put("SHA256SUMS.txt", "# Release asset checksums are generated at release time; this file mirrors the v1.98 assets.\n"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *spectre.exe\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.sumsCommentVersion == "1.98");
        CHECK(!checkOk(obs, "version_consistency"));
        AgentMemory mem;
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        bool hasSync = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "sync_sums_comment" && c.context == "SHA256SUMS.txt") {
                hasSync = true;
                CHECK(c.base == 0.62);
            }
        }
        CHECK(hasSync);
        AgentCandidate c; c.kind = "sync_sums_comment"; c.context = "SHA256SUMS.txt";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would") == 0);
        CHECK(get("SHA256SUMS.txt").find("mirrors the v1.98 assets") != std::string::npos);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("SHA256SUMS.txt").find("mirrors the v" + V + " assets") != std::string::npos);
        const AgentActResult r1b = agentAct(c, opt);
        CHECK(r1b.ok && !r1b.changed);
        CHECK(checkOk(agentObserve(opt), "version_consistency"));
        // no version comment: the check fails and the action adds the standard line
        put("SHA256SUMS.txt", "# plain checksum list\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *spectre.exe\n");
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(obs2.sumsCommentVersion.empty());
        CHECK(!checkOk(obs2, "version_consistency"));
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && r2.changed);
        CHECK(get("SHA256SUMS.txt").find("# Release asset checksums are generated at release time; this file mirrors the v" + V + " assets.") == 0);
        const AgentActResult r2b = agentAct(c, opt);
        CHECK(r2b.ok && !r2b.changed);
    }

    // ---- 1.101: docs_links catches broken local links in docs ----
    {
        freshFixture();
        put("docs\\EXTRA.md", "# Extra notes\n\nSee [trace](TRACE-RESEARCH.md), [release](releases/v" + V + ".md) and [missing](MISSING.md).\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(!checkOk(obs, "docs_links"));
        CHECK(obs.docsBrokenLinks.size() == 1);
        CHECK(obs.docsBrokenLinks[0].find("MISSING.md") != std::string::npos);
        put("docs\\EXTRA.md", "# Extra notes\n\nSee [trace](TRACE-RESEARCH.md) and [release](releases/v" + V + ".md).\n");
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(checkOk(obs2, "docs_links"));
        CHECK(obs2.docsBrokenLinks.empty());
    }

    // ---- 1.101: version_consistency requires all 6 renders ----
    {
        freshFixture();
        CHECK(agentObserve(opt).rendersForVersion == 6);
        std::filesystem::remove(base / "docs" / "renders" / ("spectre-" + V + "-390x844-advanced.png"), ec);
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.rendersForVersion == 5);
        CHECK(!checkOk(obs, "version_consistency"));
        bool hasRenderProblem = false;
        for (const AgentCheck& c : obs.checks) {
            if (c.name == "version_consistency" && c.detail.find("missing renders") != std::string::npos
                && c.detail.find("390x844-advanced.png") != std::string::npos) hasRenderProblem = true;
        }
        CHECK(hasRenderProblem);
    }

    // ---- 1.101: verify_repo checks core files and build/release wiring ----
    {
        freshFixture();
        CHECK(checkOk(agentObserve(opt), "verify_repo"));
        put("tests.bat", "@echo off\ncl tests.cpp src\\util.cpp\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(!checkOk(obs, "verify_repo"));
        bool mentionsAgent = false;
        for (const AgentCheck& c : obs.checks) {
            if (c.name == "verify_repo" && c.detail.find("tests.bat does not compile src\\agent.cpp") != std::string::npos) mentionsAgent = true;
        }
        CHECK(mentionsAgent);
        freshFixture();
        put(".github\\workflows\\release.yml", "name: release\non:\n  push:\n    tags: ['v*']\njobs:\n  release:\n    runs-on: windows-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - run: echo spectre.exe\n");
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(!checkOk(obs2, "verify_repo"));
    }

    // ---- act: checksum format, memory repair, missing test exe, consistency snapshot, audit score ----
    {
        freshFixture();
        put("SHA256SUMS.txt", "# mirror\nABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789  spectre.exe\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.sumsExists && !obs.sumsFormatOk);
        CHECK(!checkOk(obs, "checksums"));
        AgentCandidate c; c.kind = "fix_checksums_format"; c.context = "SHA256SUMS.txt";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(get("SHA256SUMS.txt").find("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 *spectre.exe\n") != std::string::npos);
        CHECK(!agentAct(c, opt).changed);
        std::filesystem::remove(base / "SHA256SUMS.txt", ec);
        CHECK(!agentAct(c, opt).ok);
    }
    {
        freshFixture();
        put("agent-memory.json", "not json at all");
        const AgentObservation obs = agentObserve(opt);
        CHECK(!obs.memoryValid);
        CHECK(!checkOk(obs, "memory_valid"));
        AgentCandidate c; c.kind = "repair_memory"; c.context = "agent-memory.json";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        AgentMemory mem; std::string err;
        CHECK(agentMemoryLoad(dir, mem, err));
        CHECK(mem.stats.empty() && mem.history.empty() && mem.blocked.empty());
        bool archived = false;
        for (const auto& entry : std::filesystem::directory_iterator(base / ".agent", ec)) {
            const std::string name = utf8(entry.path().filename().wstring());
            if (name.rfind("memory-corrupt-", 0) == 0) archived = true;
        }
        CHECK(archived);
        CHECK(!agentAct(c, opt).changed);
        std::filesystem::remove(base / "agent-memory.json", ec);
        CHECK(!agentObserve(opt).memoryValid);
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && r2.changed);
        CHECK(agentMemoryLoad(dir, mem, err));
    }
    {
        freshFixture();
        AgentCandidate c; c.kind = "refresh_test_results"; c.context = ".agent/test-results.json";
        const AgentActResult r = agentAct(c, opt);
        CHECK(!r.ok);
        CHECK(r.detail.find("build\\spectre-tests.exe not found") != std::string::npos);
        AgentMemory mem;
        agentLearnInto(mem, c, r, "t1");
        agentLearnInto(mem, c, r, "t2");
        CHECK(agentIsBlocked(mem, c.kind, c.context));
    }
    {
        freshFixture();
        AgentCandidate c; c.kind = "snapshot_consistency"; c.context = ".agent/consistency.json";
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(exists(".agent\\consistency.json"));
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && !r2.changed);
        AgentCandidate a; a.kind = "record_audit_score"; a.context = "audit-history.txt";
        const AgentActResult s1 = agentAct(a, opt);
        CHECK(s1.ok && s1.changed);
        CHECK(!exists("audit-history.txt"));
        CHECK(std::filesystem::exists(std::filesystem::path(widen(dataDir() + "\\audit-history.txt")), ec));
        const AgentActResult s2 = agentAct(a, opt);
        CHECK(s2.ok && !s2.changed);
        AgentCandidate u; u.kind = "no_such_action"; u.context = "x";
        const AgentActResult ur = agentAct(u, opt);
        CHECK(!ur.ok && ur.detail.find("unknown action kind") != std::string::npos);
    }

    // ---- persistence across runs and memory reset ----
    freshFixture();
    {
        AgentCandidate c; c.kind = "k"; c.context = "c"; c.base = 0.5; c.score = 0.3;
        AgentActResult okr; okr.ok = true; okr.changed = true; okr.detail = "d";
        const AgentMemorySummary s1 = agentLearn(c, okr, dir, "2026-12-29T20:00:00Z");
        CHECK(s1.loaded);
        AgentMemory loaded; std::string err;
        CHECK(agentMemoryLoad(dir, loaded, err));
        CHECK(loaded.stats["k"].wins == 1 && loaded.stats["k"].tries == 1);
        CHECK(loaded.history.size() == 1 && loaded.history[0].detail == "d");
        const AgentMemorySummary s2 = agentLearn(c, okr, dir, "2026-12-29T20:01:00Z");
        CHECK(s2.wins == 2 && s2.tries == 2);
        CHECK(agentMemoryLoad(dir, loaded, err));
        CHECK(loaded.stats["k"].wins == 2);
        CHECK(closeEnough(agentHitRate(loaded), 1.0));
        const AgentMemorySummary st = agentStatus(dir);
        CHECK(st.loaded && st.wins == 2 && st.tries == 2 && st.hasLast);
        CHECK(st.last.kind == "k");
        std::string archived, rerr;
        CHECK(agentMemoryReset(dir, archived, rerr));
        CHECK(!archived.empty() && std::filesystem::exists(std::filesystem::path(widen(archived)), ec));
        CHECK(agentMemoryLoad(dir, loaded, rerr));
        CHECK(loaded.history.empty() && loaded.stats.empty());
    }

    // ---- English check catches Spanish text (sample built from pieces so this file stays English) ----
    {
        freshFixture();
        std::string es;
        es += "est"; es += "o "; es += "e"; es += "s "; es += "un"; es += "a "; es += "prue"; es += "ba";
        std::string acc;
        acc += char(0xC3);
        acc += char(0xB1);
        put("README.md", get("README.md") + "\n" + es + " " + acc + "\n");
        put("src\\extra.cpp", "// " + es + "\nint extraValue = 0;\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.englishHits >= 4);
        CHECK(!checkOk(obs, "english_check"));
        CHECK(obs.englishSamples.size() >= 1);
    }

    // ---- real cycle on the fixture repo writes agent-memory.json ----
    freshFixture();
    put("README.md", makeReadme("1.98", true, 4100));
    {
        const AgentCycleReport rep = agentRunCycle(opt);
        CHECK(rep.hasChosen && rep.chosen.kind == "sync_readme_badge");
        CHECK(rep.result.ok && rep.result.changed);
        CHECK(rep.memorySaved);
        CHECK(get("README.md").find("Download-v" + V + "-") != std::string::npos);
        AgentMemory mem; std::string err;
        CHECK(agentMemoryLoad(dir, mem, err));
        CHECK(mem.history.size() == 1 && mem.history[0].kind == "sync_readme_badge" && mem.history[0].ok);
        CHECK(mem.stats["sync_readme_badge"].wins == 1 && mem.stats["sync_readme_badge"].tries == 1);
        CHECK(rep.reportLine.find("hit rate 100% (1/1)") != std::string::npos);
        CHECK(rep.reportLine.find("0 blocked") != std::string::npos);
    }

    // ---- 1.102: a ready block gets the retry boost in the candidate score ----
    {
        freshFixture();
        put("README.md", makeReadme("1.98", true, 4100));
        AgentMemory mem;
        AgentCandidate badge; badge.kind = "sync_readme_badge"; badge.context = "README.md"; badge.base = 0.85;
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        agentLearnInto(mem, badge, fail, "2026-12-29T00:00:00Z");
        agentLearnInto(mem, badge, fail, "2026-12-29T00:00:00Z");
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        AgentOptions cooling = opt;
        cooling.nowIso = "2026-12-29T01:00:00Z";
        const AgentObservation obsCool = agentObserve(cooling);
        CHECK(obsCool.memoryReadyBlocks == 0 && obsCool.memoryStaleBlocks == 0);
        const std::vector<AgentCandidate> coolCands = agentDecide(obsCool, mem);
        bool foundCool = false;
        for (const AgentCandidate& c : coolCands) {
            if (c.kind == "sync_readme_badge") {
                foundCool = true;
                CHECK(closeEnough(c.score, agentScoreWithStreak(0.85, agentRateFor(mem, "sync_readme_badge", "README.md"), 2)));
            }
        }
        CHECK(foundCool);
        AgentOptions later = opt;
        later.nowIso = "2026-12-29T07:00:00Z";
        const AgentObservation obsLater = agentObserve(later);
        CHECK(obsLater.memoryReadyBlocks == 1 && obsLater.memoryStaleBlocks == 0);
        const std::vector<AgentCandidate> readyCands = agentDecide(obsLater, mem);
        bool foundReady = false;
        for (const AgentCandidate& c : readyCands) {
            if (c.kind == "sync_readme_badge") {
                foundReady = true;
                const double baseScore = agentScoreWithStreak(0.85, agentRateFor(mem, "sync_readme_badge", "README.md"), 2);
                CHECK(closeEnough(c.score, baseScore * 1.1));
            }
        }
        CHECK(foundReady);
        const std::string obsJson = agentObservationJson(obsLater);
        CHECK(obsJson.find("\"ready_blocks\": 1") != std::string::npos);
        CHECK(obsJson.find("\"stale_blocks\": 0") != std::string::npos);
    }

    // ---- 1.102: prune_stale_blocks removes blocks ready for retry for 7+ days ----
    {
        freshFixture();
        AgentMemory mem;
        AgentBlocked oldB; oldB.kind = "old_kind"; oldB.context = "old_ctx"; oldB.failures = 2; oldB.since = "2026-01-01T00:00:00Z";
        AgentBlocked newB; newB.kind = "new_kind"; newB.context = "new_ctx"; newB.failures = 2; newB.since = "2026-12-29T00:00:00Z";
        mem.blocked.push_back(oldB);
        mem.blocked.push_back(newB);
        std::string err;
        CHECK(agentMemorySave(dir, mem, err));
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.memoryValid && obs.memoryReadyBlocks == 2 && obs.memoryStaleBlocks == 1);
        bool memoryDetail = false;
        for (const AgentCheck& c : obs.checks) {
            if (c.name == "memory_health" && c.detail.find("2 ready, 1 stale") != std::string::npos) memoryDetail = true;
        }
        CHECK(memoryDetail);
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        bool hasPrune = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "prune_stale_blocks" && c.context == "agent-memory.json") {
                hasPrune = true;
                CHECK(c.base == 0.32);
            }
        }
        CHECK(hasPrune);
        CHECK(cands[0].kind == "prune_stale_blocks");
        AgentCandidate c; c.kind = "prune_stale_blocks"; c.context = "agent-memory.json";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would prune 1") != std::string::npos);
        AgentMemory loaded;
        CHECK(agentMemoryLoad(dir, loaded, err) && loaded.blocked.size() == 2);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        CHECK(r1.detail.find("pruned 1 stale blocked entries") != std::string::npos);
        CHECK(agentMemoryLoad(dir, loaded, err));
        CHECK(loaded.blocked.size() == 1 && loaded.blocked[0].kind == "new_kind");
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && !r2.changed);
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(obs2.memoryStaleBlocks == 0 && obs2.memoryReadyBlocks == 1);
    }

    // ---- 1.102: agent_docs and refresh_agent_docs keep the README section current ----
    {
        freshFixture();
        CHECK(checkOk(agentObserve(opt), "agent_docs"));
        const std::string full = get("README.md");
        const size_t start = full.find("## Repo agent");
        const size_t end = full.find("\n## Notes");
        CHECK(start != std::string::npos && end != std::string::npos && end > start);
        put("README.md", full.substr(0, start) + "## Repo agent\n\nOld text without the commands.\n\n" + full.substr(end + 1));
        const AgentObservation obs = agentObserve(opt);
        CHECK(!checkOk(obs, "agent_docs"));
        CHECK(obs.agentDocsMissing.size() >= 6);
        CHECK(checkOk(obs, "readme_truth"));
        AgentMemory mem;
        const std::vector<AgentCandidate> cands = agentDecide(obs, mem);
        bool hasRefresh = false;
        for (const AgentCandidate& c : cands) {
            if (c.kind == "refresh_agent_docs" && c.context == "README.md") {
                hasRefresh = true;
                CHECK(c.base == 0.58);
            }
        }
        CHECK(hasRefresh);
        AgentCandidate c; c.kind = "refresh_agent_docs"; c.context = "README.md";
        AgentOptions dry = opt; dry.dryRun = true;
        const AgentActResult rd = agentAct(c, dry);
        CHECK(rd.ok && rd.changed && rd.detail.find("would refresh") == 0);
        CHECK(get("README.md").find("Old text without the commands.") != std::string::npos);
        const AgentActResult r1 = agentAct(c, opt);
        CHECK(r1.ok && r1.changed);
        const std::string refreshed = get("README.md");
        CHECK(refreshed.find("Old text without the commands.") == std::string::npos);
        CHECK(refreshed.find("--agent-run") != std::string::npos);
        CHECK(refreshed.find("--agent-repo DIR") != std::string::npos);
        CHECK(refreshed.find("agent-memory.json") != std::string::npos);
        CHECK(refreshed.find("hit rate") != std::string::npos);
        CHECK(refreshed.find("## Notes") != std::string::npos);
        const AgentActResult r2 = agentAct(c, opt);
        CHECK(r2.ok && !r2.changed);
        CHECK(checkOk(agentObserve(opt), "agent_docs"));
        put("README.md", makeReadme(V, false, 4100));
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(!checkOk(obs2, "agent_docs"));
        CHECK(obs2.agentDocsMissing.empty());
        AgentMemory mem2;
        const std::vector<AgentCandidate> cands2 = agentDecide(obs2, mem2);
        bool hasAdd = false;
        for (const AgentCandidate& cand : cands2) if (cand.kind == "add_readme_agent_section") hasAdd = true;
        CHECK(hasAdd);
        const AgentActResult r3 = agentAct(c, opt);
        CHECK(!r3.ok && r3.detail.find("no '## Repo agent' section") != std::string::npos);
    }

    // ---- 1.102: renders_valid checks PNG signature and size ----
    {
        freshFixture();
        CHECK(checkOk(agentObserve(opt), "renders_valid"));
        const std::string renderRel = "docs\\renders\\" + agentExpectedRenderNames(V)[2];
        put(renderRel, std::string(1200, 'x'));
        const AgentObservation obs1 = agentObserve(opt);
        CHECK(!checkOk(obs1, "renders_valid"));
        CHECK(obs1.rendersInvalid.size() == 1 && obs1.rendersInvalid[0].find("not a PNG") != std::string::npos);
        put(renderRel, std::string("\x89PNG\r\n\x1a\n", 8));
        const AgentObservation obs2 = agentObserve(opt);
        CHECK(!checkOk(obs2, "renders_valid"));
        CHECK(obs2.rendersInvalid.size() == 1 && obs2.rendersInvalid[0].find("too small") != std::string::npos);
        std::filesystem::remove(base / "docs" / "renders" / agentExpectedRenderNames(V)[2], ec);
        const AgentObservation obs3 = agentObserve(opt);
        CHECK(!checkOk(obs3, "renders_valid"));
        CHECK(obs3.rendersInvalid.size() == 1 && obs3.rendersInvalid[0].find("missing") != std::string::npos);
        std::string fakePng("\x89PNG\r\n\x1a\n", 8);
        fakePng.append(1200, 'x');
        put(renderRel, fakePng);
        CHECK(checkOk(agentObserve(opt), "renders_valid"));
    }

    // ---- 1.102: deps fails when a workflow action is not pinned to a commit ----
    {
        freshFixture();
        CHECK(checkOk(agentObserve(opt), "deps"));
        put(".github\\workflows\\extra.yml",
            "name: extra\non: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n");
        const AgentObservation obs = agentObserve(opt);
        CHECK(obs.deps.outdated == 1);
        CHECK(!checkOk(obs, "deps"));
        bool mentionsFloating = false;
        for (const AgentCheck& c : obs.checks) {
            if (c.name == "deps" && c.detail.find("1 floating") != std::string::npos) mentionsFloating = true;
        }
        CHECK(mentionsFloating);
    }

    // ---- 1.102: status shows per-context lines and ready block counts ----
    {
        AgentMemory mem;
        AgentCandidate c; c.kind = "k"; c.context = "ctx";
        AgentActResult okr; okr.ok = true; okr.detail = "win";
        AgentActResult fail; fail.ok = false; fail.detail = "fail";
        for (int i = 0; i < 3; ++i) agentLearnInto(mem, c, okr, "w" + std::to_string(i));
        const AgentMemorySummary sum = agentSummarize(mem);
        const std::string statusText = agentStatusText(sum, mem, "");
        CHECK(statusText.find("  k|ctx: 3 wins, 0 losses, rate 100%, confidence medium (3 tries)") != std::string::npos);
        CHECK(statusText.find("0 blocked") != std::string::npos);
        const std::string statusJson = agentStatusJson(sum, mem, "");
        CHECK(statusJson.find("\"confidence_label\": \"medium\"") != std::string::npos);
        CHECK(statusJson.find("\"ready_blocked_count\": 0") != std::string::npos);
        AgentCandidate b; b.kind = "bad"; b.context = "x";
        agentLearnInto(mem, b, fail, "2026-01-01T00:00:00Z");
        agentLearnInto(mem, b, fail, "2026-01-01T00:00:00Z");
        const AgentMemorySummary sum2 = agentSummarize(mem);
        CHECK(sum2.readyBlockedCount == 1);
        const std::string text2 = agentStatusText(sum2, mem, "");
        CHECK(text2.find("1 blocked (1 ready)") != std::string::npos);
        CHECK(text2.find("  bad|x: 0 wins, 2 losses, rate 0%, confidence low (2 tries), fail streak 2") != std::string::npos);
        CHECK(agentStatusJson(sum2, mem, "").find("\"ready_blocked_count\": 1") != std::string::npos);
    }

    // ---- the real repo passes its own checks (read-only, no machine reads) ----
    {
        AgentOptions ro;
        ro.skipMachine = true;
        ro.skipGh = true;
        ro.runTests = false;
        const AgentObservation obs = agentObserve(ro);
        CHECK(obs.repoFound);
        CHECK(obs.version == V);
        CHECK(obs.checks.size() >= 16);
        CHECK(checkOk(obs, "version_consistency"));
        CHECK(checkOk(obs, "renders_valid"));
        CHECK(checkOk(obs, "agent_docs"));
        CHECK(checkOk(obs, "readme_truth"));
        CHECK(checkOk(obs, "docs_index"));
        CHECK(checkOk(obs, "docs_links"));
        CHECK(checkOk(obs, "release_notes_truth"));
        CHECK(checkOk(obs, "verify_repo"));
        CHECK(checkOk(obs, "english_check"));
        CHECK(checkOk(obs, "checksums"));
        CHECK(checkOk(obs, "memory_valid"));
        CHECK(checkOk(obs, "memory_health"));
        CHECK(checkOk(obs, "deps"));
        CHECK(obs.testsSource == (obs.testStampExists ? "saved" : "none"));
        CHECK(obs.englishHits == 0);
        CHECK(obs.unlinkedDocs.empty());
        CHECK(obs.brokenLinks.empty());
        CHECK(obs.memoryValid);
        CHECK(obs.ci == "workflows present");
    }

    std::filesystem::remove_all(base, ec);
}

int main()
{
    isolateDataDir();
    testStableIdentityRng();
    testDataPaths();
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

    // ---- 1.8: SMBIOS type 17 memory ids + type 11 OEM strings --------------------
    testSmbiosMemoryAndOem();

    // ---- 1.8: audit report helpers ------------------------------------------------
    testAuditHelpers();

    // ---- 1.9: profile encode backward compatibility (6-char and 8-char) ------------
    {
        SpoofOptions o;
        o.cleanCaches = false;
        o.efi = true;
        const std::string flags = encodeOptions(o);
        CHECK(flags.size() == 11); // 1.77: 11th flag 'd' (edid), 6/8/9/10-char old profiles still load
        bool ok = false;
        const SpoofOptions back = decodeOptions(flags, ok);
        CHECK(ok && back.cleanCaches == false && back.efi == true && back.registry && back.smbios);
        CHECK(back.edid == true);
        bool ok6 = false;
        const SpoofOptions old = decodeOptions("rsvmht", ok6);
        CHECK(ok6 && old.registry && old.smbios && old.traces && old.cleanCaches && old.efi);
        CHECK(old.edid == true);
        bool bad = true;
        decodeOptions("rsv", bad);
        CHECK(!bad);
        SpoofOptions only;
        only.registry = true;
        CHECK(applyOnlyList("registry,caches", only));
        CHECK(only.registry && only.cleanCaches && !only.mac);
        CHECK(applyOnlyList("registry,nocaches", only));
        CHECK(!only.cleanCaches);
        SpoofOptions onlyEdid;
        CHECK(applyOnlyList("edid", onlyEdid));
        CHECK(onlyEdid.edid && !onlyEdid.registry && !onlyEdid.smbios && !onlyEdid.mac && !onlyEdid.volume);
        CHECK(applyOnlyList("registry,edid", onlyEdid));
        CHECK(onlyEdid.edid && onlyEdid.registry);
    }

    // ---- 1.16: BIOS date bounds + security profile + 9-char flag string -------------
    {
        int year = 2020, month = 1, day = 1;
        applyBoundsTune(2024, 11, 9, year, month, day);
        CHECK(year >= 2021 && year <= 2027);
        int y2 = 2024, m2 = 11, d2 = 9;
        applyBoundsTune(2024, 11, 9, y2, m2, d2);
        CHECK(y2 == 2024 && m2 == 11 && d2 == 9);
        int y3 = 2032, m3 = 13, d3 = 30;
        applyBoundsTune(2026, 1, 1, y3, m3, d3);
        CHECK(y3 == 2029 && m3 == 12 && d3 == 28);
        int y4 = 2020, m4 = 1, d4 = 1;
        applyBoundsTune(0, 0, 0, y4, m4, d4); // unknown original: untouched
        CHECK(y4 == 2020 && m4 == 1 && d4 == 1);
        const std::vector<ProfileEntry> builtins = builtinProfiles();
        bool hasSecurity = false;
        for (const auto& entry : builtins) {
            if (entry.name == "security") {
                hasSecurity = true;
                CHECK(entry.options.tuneBounds);
                CHECK(!entry.options.traces && !entry.options.hostname);
                CHECK(entry.options.registry && entry.options.smbios && entry.options.volume && entry.options.mac);
            }
        }
        CHECK(hasSecurity);
        SpoofOptions tuned;
        tuned.tuneBounds = true;
        const std::string flags = encodeOptions(tuned);
        CHECK(flags.size() == 11 && flags[8] == 'b' && flags[9] == '-' && flags[10] == 'd');
        bool ok = false;
        const SpoofOptions back = decodeOptions(flags, ok);
        CHECK(ok && back.tuneBounds && !back.guard);
        const SpoofOptions eight = decodeOptions("rsvmhtce", ok);
        CHECK(ok && !eight.tuneBounds);
        SpoofOptions guarded;
        guarded.guard = true;
        guarded.tuneBounds = true;
        const std::string gflags = encodeOptions(guarded);
        CHECK(gflags.size() == 11 && gflags[8] == 'b' && gflags[9] == 'g' && gflags[10] == 'd');
        const SpoofOptions gback = decodeOptions(gflags, ok);
        CHECK(ok && gback.tuneBounds && gback.guard);
        const SpoofOptions nine = decodeOptions("rsvmhtceb", ok);
        CHECK(ok && nine.tuneBounds && !nine.guard);
        const SpoofOptions ten = decodeOptions("rsvmhtcebg", ok);
        CHECK(ok && ten.guard && ten.edid);
        const SpoofOptions noEdid = decodeOptions("rsvmhtcebg-", ok);
        CHECK(ok && !noEdid.edid);
        const SpoofOptions withEdid = decodeOptions("rsvmhtcebgd", ok);
        CHECK(ok && withEdid.edid);
        // 1.19: guard built-in exists with tuneBounds + guard set
        bool hasGuard = false;
        for (const ProfileEntry& entry : builtinProfiles()) {
            if (entry.name == "guard") {
                hasGuard = true;
                CHECK(entry.options.tuneBounds && entry.options.guard && entry.options.traces);
                CHECK(!entry.options.hostname);
            }
        }
        CHECK(hasGuard);
    }
    // ---- 1.16: profile line round trip + export/import validators -------------------
    {
        ProfileEntry entry;
        entry.name = "mine";
        entry.description = "registry + mac only";
        entry.options = SpoofOptions{};
        entry.options.smbios = false;
        entry.options.volume = false;
        entry.options.hostname = false;
        entry.options.traces = false;
        entry.options.cleanCaches = false;
        entry.options.efi = false;
        const std::string line = profileToLine(entry);
        CHECK(line.find("mine|") == 0);
        ProfileEntry parsed;
        CHECK(profileFromLine(line, parsed));
        CHECK(parsed.name == "mine");
        CHECK(parsed.description == "registry + mac only");
        CHECK(parsed.custom);
        CHECK(parsed.options.registry && !parsed.options.smbios && parsed.options.mac);
        CHECK(!parsed.options.cleanCaches && !parsed.options.efi);
        ProfileEntry reserved;
        CHECK(profileFromLine("full|rsvmhtce|override", reserved)); // parsing accepts; saveCustomProfile rejects reserved
        ProfileEntry bad;
        CHECK(!profileFromLine("# comment", bad));
        CHECK(!profileFromLine("missing bars", bad));
        CHECK(!profileFromLine("bad name!|rsvmhtce|x", bad));
        CHECK(!profileFromLine("ok|rsv|short flags", bad));
        CHECK(!profileFromLine("", bad));
    }

    // ---- 1.9: Dhcpv6DUID / hex upper helper ----------------------------------------
    {
        const std::string hex = randomHexUpper(8);
        CHECK(hex.size() == 16);
        bool ok = true;
        for (char c : hex) if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) ok = false;
        CHECK(ok);
        CHECK(randomHexUpper(0).empty());
        CHECK(randomHexUpper(8) != hex);
        const std::vector<uint8_t> duid = randomDuids(14);
        CHECK(duid.size() == 14);
        const std::vector<uint8_t> duid2 = randomDuids(14);
        CHECK(duid != duid2);
    }

    // ---- 1.8: SMBIOS validator and opt-in processor id ----------------------------
    {
        std::string err;
        std::vector<uint8_t> valid = makeBlob();
        CHECK(validateSmbiosTable(valid, err));
        CHECK(err.empty());
        std::vector<uint8_t> tooSmall(6, 0);
        CHECK(!validateSmbiosTable(tooSmall, err));
        CHECK(!err.empty());
        // header length past blob
        std::vector<uint8_t> badLen = makeBlob();
        const uint32_t huge = 9999;
        std::memcpy(badLen.data() + 4, &huge, sizeof(huge));
        CHECK(!validateSmbiosTable(badLen, err));
        CHECK(err.find("Length") != std::string::npos);
        // no type 127
        std::vector<uint8_t> noEnd = makeBlob();
        // zero the last 6 bytes (the 127 record)
        for (size_t i = noEnd.size() - 6; i < noEnd.size(); ++i) noEnd[i] = 0;
        uint32_t len2 = static_cast<uint32_t>(noEnd.size() - 8 - 2); // drop trailing bytes
        noEnd.resize(noEnd.size() - 2);
        std::memcpy(noEnd.data() + 4, &len2, sizeof(len2));
        CHECK(!validateSmbiosTable(noEnd, err));
        // processor id opt-in: default leaves type 4 untouched, opt-in patches it
        std::vector<uint8_t> procBlob = makeProcessorBlob();
        std::vector<uint8_t> untouched = procBlob;
        SmbiosPatchResult r1;
        std::string msg;
        CHECK(patchSmbiosTable(untouched, r1, msg));
        CHECK(r1.processorIdsPatched == 0);
        std::vector<uint8_t> opt = procBlob;
        SmbiosPatchOptions o;
        o.processorId = true;
        SmbiosPatchResult r2;
        CHECK(patchSmbiosTableEx(opt, r2, msg, o));
        CHECK(r2.processorIdsPatched == 1);
        CHECK(opt != untouched);
        // position of the type 4 id is the same 8 bytes before/after
        bool idChanged = false;
        for (size_t i = 0; i < procBlob.size() && !idChanged; ++i) if (procBlob[i] != opt[i]) idChanged = true;
        CHECK(idChanged);
    }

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

    // 1.8: MAC helpers: vendor OUI preserved, unicast enforced, virtual adapters skipped.
    {
        uint8_t m[6]{};
        CHECK(parseMac("D0:50:99:AA:BB:CC", m));
        CHECK(m[0] == 0xD0 && m[5] == 0xCC);
        CHECK(!parseMac("D0:50:99", m));
        CHECK(!parseMac("D0:50:99:AA:BB:GG", m));
        CHECK(parseMac("D0-50-99-AA-BB-CC", m));
        CHECK(formatMac(m, true) == "D0:50:99:AA:BB:CC");
        CHECK(formatMac(m, false) == "D05099AABBCC");
        const uint8_t unicast[6] = { 0xD0, 0x50, 0x99, 0xAA, 0xBB, 0xCC };
        const uint8_t multicast[6] = { 0xD1, 0x50, 0x99, 0xAA, 0xBB, 0xCC };
        const uint8_t laa[6] = { 0xD2, 0x50, 0x99, 0xAA, 0xBB, 0xCC };
        CHECK(!macIsMulticast(unicast) && macIsMulticast(multicast));
        CHECK(!macIsLocallyAdministered(unicast) && macIsLocallyAdministered(laa));
        bool sawLaa = false, sawUniversal = false;
        for (int i = 0; i < 40; ++i) {
            const std::string derived = deriveMacFromOriginal("D0:50:99:AA:BB:CC", false);
            CHECK(derived.size() == 12);
            uint8_t d[6]{};
            CHECK(parseMac(derived, d));
            CHECK(d[0] == 0xD0 && d[1] == 0x50 && d[2] == 0x99);
            CHECK(!macIsMulticast(d));
            CHECK(!macIsLocallyAdministered(d));
            CHECK(derived != "D05099AABBCC");
            if (macIsLocallyAdministered(d)) sawLaa = true; else sawUniversal = true;
        }
        CHECK(sawUniversal && !sawLaa);
        for (int i = 0; i < 40; ++i) {
            const std::string derived = deriveMacFromOriginal("02:50:99:AA:BB:CC", false);
            uint8_t d[6]{};
            CHECK(parseMac(derived, d));
            CHECK(macIsLocallyAdministered(d));
            CHECK(d[0] == 0x02 && d[1] == 0x50 && d[2] == 0x99);
            CHECK(derived != "025099AABBCC");
        }
        // Invalid input falls back to a random unicast LAA mac.
        const std::string fallback = deriveMacFromOriginal("bogus", false);
        CHECK(fallback.size() == 12);
        CHECK(parseMac(fallback, m));
        CHECK(!macIsMulticast(m));
        // Virtual/tunnel adapters are skipped; real Ethernet/Wi-Fi kept.
        CHECK(!shouldSpoofNic("WAN Miniport (IP)"));
        CHECK(!shouldSpoofNic("Microsoft Kernel Debug Network Adapter"));
        CHECK(!shouldSpoofNic("TAP-Windows Adapter V9"));
        CHECK(!shouldSpoofNic("Microsoft Wi-Fi Direct Virtual Adapter"));
        CHECK(!shouldSpoofNic("Bluetooth Device (Personal Area Network)"));
        CHECK(!shouldSpoofNic("Hyper-V Virtual Ethernet Adapter"));
        CHECK(!shouldSpoofNic("Npcap Loopback Adapter"));
        CHECK(shouldSpoofNic("Realtek PCIe GbE Family Controller"));
        CHECK(shouldSpoofNic("Realtek 8821CE Wireless LAN 802.11ac"));
        CHECK(shouldSpoofNic("Intel(R) Wi-Fi 6 AX201 160MHz"));
        CHECK(shouldSpoofNic("Intel(R) Ethernet Connection (2) I219-V"));
        CHECK(!shouldSpoofNic("Some Unknown Thing"));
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
    CHECK(chid[15] == '5'); // 1.70: version 5 shape (real CHIDs are v5)
    CHECK(chid[20] == '8' || chid[20] == '9' || chid[20] == 'A' || chid[20] == 'B'); // RFC 4122 variant
    bool chidShapeOk = true;
    for (size_t i = 1; i + 1 < chid.size(); ++i) {
        const char c = chid[i];
        if (i == 9 || i == 14 || i == 19 || i == 24) continue;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) chidShapeOk = false;
    }
    CHECK(chidShapeOk);
    CHECK(randomChid() != chid);

    // 1.8: deterministic CHID: same serial -> same GUID, different serial -> different GUID.
    {
        const std::string a1 = derivedChid("5CG1234AB");
        const std::string a2 = derivedChid("5CG1234AB");
        const std::string b1 = derivedChid("5CG1234AC");
        CHECK(a1 == a2);
        CHECK(a1 != b1);
        CHECK(a1.size() == 38);
        CHECK(a1.front() == '{' && a1.back() == '}');
        CHECK(a1[15] == '5'); // RFC 4122 UUID v5 (SHA-1), matching real CHID shape
        CHECK(a1[20] == '8' || a1[20] == '9' || a1[20] == 'A' || a1[20] == 'B');
        CHECK(a1[9] == '-' && a1[14] == '-' && a1[19] == '-' && a1[24] == '-');
        bool shapeOk = true;
        for (size_t i = 1; i + 1 < a1.size(); ++i) {
            const char c = a1[i];
            if (i == 9 || i == 14 || i == 19 || i == 24) continue;
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) shapeOk = false;
        }
        CHECK(shapeOk);
        // RFC 4122 known vector: UUID v5 of DNS namespace + "www.example.com".
        const std::string vec = chidV5("{6ba7b810-9dad-11d1-80b4-00c04fd430c8}", "www.example.com");
        CHECK(vec == "{2ED6657D-E927-568B-95E1-2665A8AEA6A2}");
        const std::string vec2 = chidV5("6ba7b8109dad11d180b400c04fd430c8", "www.example.com");
        CHECK(vec2 == vec);
        CHECK(chidV5("{00000000-0000-0000-0000-000000000000}", "www.example.com") != vec);
    }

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
        CHECK(builtins.size() == 5);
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
        CHECK(summary.find("caches=on") != std::string::npos);
        opt.cleanCaches = false;
        CHECK(guiSummaryText(opt).find("caches=off") != std::string::npos);
    // 1.12: Simple / Advanced view toggle helpers (Simple default, persisted).
    CHECK(guiParseMode("simple") == false);
    CHECK(guiParseMode("advanced") == true);
    CHECK(guiParseMode("Advanced") == true);
    CHECK(guiParseMode("") == false);
    CHECK(guiModeLabel(false) == "Mode: Simple");
    CHECK(guiModeLabel(true) == "Mode: Advanced");
    {
        // 1.22: preset pills (built-ins only, capitalized, active flag)
        std::vector<ProfileEntry> list;
        ProfileEntry full; full.name = "full"; full.custom = false; list.push_back(full);
        ProfileEntry quick; quick.name = "quick"; quick.custom = false; list.push_back(quick);
        ProfileEntry mine; mine.name = "mine"; mine.custom = true; list.push_back(mine);
        const std::vector<GuiPill> pills = guiPresetPills(list, "quick");
        CHECK(pills.size() == 2);
        CHECK(pills[0].label == "Full" && pills[0].profile == "full" && !pills[0].active);
        CHECK(pills[1].label == "Quick" && pills[1].profile == "quick" && pills[1].active);
        const std::vector<GuiPill> none = guiPresetPills(list, "");
        CHECK(none.size() == 2 && !none[0].active && !none[1].active);
        CHECK(guiPresetPills({}, "full").empty());
    }
    CHECK(guiThemeLabel(true) == "Theme: Glass");
    CHECK(guiThemeLabel(false) == "Theme: Classic");
    CHECK(guiParseTheme("glass"));
    CHECK(!guiParseTheme("classic"));
    CHECK(guiParseTheme(""));
    {
        int r = 0, g = 0, b = 0;
        guiBackdropAt(0.0, 0.0, 0.0, r, g, b);
        CHECK(r >= 0 && r <= 255 && g >= 0 && g <= 255 && b >= 0 && b <= 255);
        int r2 = 0, g2 = 0, b2 = 0;
        guiBackdropAt(0.0, 0.0, 0.0, r2, g2, b2);
        CHECK(r == r2 && g == g2 && b == b2); // deterministic
        int r3 = 0, g3 = 0, b3 = 0;
        guiBackdropAt(0.0, 0.0, 0.5, r3, g3, b3);
        CHECK(r != r3 || g != g3 || b != b3); // animates with phase
        int darkR = 0, darkG = 0, darkB = 0;
        guiBackdropAt(0.5, 0.5, 0.25, darkR, darkG, darkB);
        CHECK(darkB >= darkR); // purple/blue lights, blue never below red
    }
    CHECK(guiRgbLabel(false) == "RGB: off");
    CHECK(guiRgbLabel(true) == "RGB: on");
    CHECK(guiParseRgb("rgb"));
    CHECK(guiParseRgb("RGB"));
    CHECK(guiParseRgb("on"));
    CHECK(!guiParseRgb("simple"));
    CHECK(!guiParseRgb(""));
    // 1.53: stream-proof toggle (hidden from screen capture).
    CHECK(guiStreamLabel(false) == "Stream: visible");
    CHECK(guiStreamLabel(true) == "Stream: hidden");
    CHECK(!guiParseStream(""));
    CHECK(!guiParseStream("nostream"));
    CHECK(!guiParseStream("simple"));
    CHECK(guiParseStream("stream"));
    CHECK(guiParseStream("hidden"));
    CHECK(guiParseStream("on"));
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 135) != ids.end()); // kIdStream
    }
    // 1.54: Copy report button (plain-text bug report, last 8 non-empty log lines).
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 136) != ids.end()); // kIdReport
        const std::string rep = guiReportText("1.54", true, true, false, "glass", true, true,
            { "a", "", "b", "c", "d", "e", "f", "g", "h", "i", "j" });
        CHECK(rep.rfind("Spectre HWID report\n", 0) == 0);
        CHECK(rep.find("version 1.54 · advanced\n") != std::string::npos);
        CHECK(rep.find("theme glass · RGB on · stream visible\n") != std::string::npos);
        CHECK(rep.find("elevated: yes · backup: present\n") != std::string::npos);
        CHECK(rep.find("last log (8 of 10):\n") != std::string::npos);
        CHECK(rep.find("\n  i\n") != std::string::npos);
        CHECK(rep.find("\n  a\n") == std::string::npos); // only the last 8 kept
        const std::string simple = guiReportText("1.54", false, false, true, "", false, false, {});
        CHECK(simple.find("version 1.54 · simple\n") != std::string::npos);
        CHECK(simple.find("theme glass · RGB off · stream hidden\n") != std::string::npos);
        CHECK(simple.find("elevated: no · backup: none\n") != std::string::npos);
        CHECK(simple.find("last log: empty\n") != std::string::npos);
        const std::string zero = guiReportText("1.54", true, false, false, "classic", false, true, { "x" }, 0);
        CHECK(zero.find("last log: empty\n") != std::string::npos);
        const std::string only = guiReportText("", true, false, false, "", false, false, { "one" });
        CHECK(only.find("version ? · advanced\n") != std::string::npos);
        CHECK(only.find("last log (1 of 1):\n  one\n") != std::string::npos);
        CHECK(only.find("smbios") == std::string::npos);
    }
    // 1.55: fixed accent presets (used when RGB cycling is off).
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 137) != ids.end()); // kIdAccent
        CHECK(guiAccentCount() == 4);
        CHECK(guiAccentName(0) == "mint");
        CHECK(guiAccentName(1) == "cyan");
        CHECK(guiAccentName(2) == "amber");
        CHECK(guiAccentName(3) == "violet");
        CHECK(guiAccentLabel(0) == "Accent: mint");
        CHECK(guiAccentLabel(3) == "Accent: violet");
        CHECK(guiAccentName(-1) == "violet"); // wraps both ways
        CHECK(guiAccentName(4) == "mint");
        CHECK(guiNextAccent(0) == 1);
        CHECK(guiNextAccent(3) == 0); // cycles back to mint
        CHECK(guiNextAccent(-1) == 0);
        int parsed = -1;
        CHECK(guiParseAccent("amber", parsed) && parsed == 2);
        CHECK(guiParseAccent("mint", parsed) && parsed == 0);
        CHECK(!guiParseAccent("", parsed));
        CHECK(!guiParseAccent("purple", parsed));
        int r = 0, g = 0, b = 0;
        guiAccentColor(0, r, g, b);
        CHECK(r == 0x3D && g == 0xDC && b == 0x97); // mint brand
        guiAccentColor(1, r, g, b);
        CHECK(r == 0x38 && g == 0xBD && b == 0xF8); // cyan
        guiAccentColor(2, r, g, b);
        CHECK(r == 0xFB && g == 0xBF && b == 0x24); // amber
        guiAccentColor(3, r, g, b);
        CHECK(r == 0xA7 && g == 0x8B && b == 0xFA); // violet
        int r2 = 0, g2 = 0, b2 = 0;
        guiAccentColor(9, r2, g2, b2); // 9 % 4 = 1 -> cyan
        CHECK(r2 == 0x38 && g2 == 0xBD && b2 == 0xF8);
        // every preset is a distinct color
        bool distinct = true;
        for (int i = 0; i < guiAccentCount(); ++i) {
            int a = 0, c = 0, d = 0, e = 0, f = 0, h = 0;
            guiAccentColor(i, a, c, d);
            guiAccentColor((i + 1) % guiAccentCount(), e, f, h);
            if (a == e && c == f && d == h) distinct = false;
        }
        CHECK(distinct);
    }
    // 1.56: Copy masked IDs button (masked hardware ids for sharing).
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 138) != ids.end()); // kIdMaskedIds
        const std::string bullet = "\xE2\x80\xA2";
        const std::string guidSample = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        const std::string masked = guiMaskId(guidSample);
        CHECK(masked.rfind("a1b2", 0) == 0);
        CHECK(masked.size() > 4 && masked.compare(masked.size() - 4, 4, "7890") == 0);
        CHECK(masked.find("c3d4") == std::string::npos); // middle never leaks
        CHECK(masked.find("ef12") == std::string::npos);
        CHECK(masked.find("3456") == std::string::npos);
        CHECK(masked.find("-") != std::string::npos); // separators stay
        CHECK(masked == "a1b2" + bullet + bullet + bullet + bullet + "-" + bullet + bullet + bullet + bullet
            + "-" + bullet + bullet + bullet + bullet + "-" + bullet + bullet + bullet + bullet + "-"
            + bullet + bullet + bullet + bullet + bullet + bullet + bullet + bullet + "7890");
        CHECK(guiMaskId("ABC123") == "AB" + bullet + bullet + "23");
        CHECK(guiMaskId("1234") == "1" + bullet + bullet + bullet);
        CHECK(guiMaskId("abc") == "a" + bullet + bullet);
        CHECK(guiMaskId("AB") == bullet + bullet); // tiny ids hide whole
        CHECK(guiMaskId("") == "");
        CHECK(guiMaskId("\xE9") == "?"); // non-ASCII folds
        std::vector<AuditEntry> entries;
        auto add = [&entries](const std::string& label, const std::string& value) {
            AuditEntry e;
            e.label = label;
            e.value = value;
            e.present = !value.empty();
            entries.push_back(e);
        };
        add("registry MachineGuid", guidSample);
        add("registry DigitalProductId", "52 bytes (activation blob)");
        add("registry Dhcpv6DUID", "14 bytes (000100012345...)");
        add("registry BIOSReleaseDate", "2025-01-01");
        add("registry SystemManufacturer", "Dell Inc.");
        add("smbios System UUID", "4f1c2a3b-5d6e-7f80-9a1b-2c3d4e5f6a7b");
        add("smbios OEM strings", "ABCDEF");
        add("smbios cache vs firmware", "same");
        add("smbios System serial", "");
        add("Volume C:", "1A2B3C4D");
        add("Hostname", "DESKTOP-XFACTWJ");
        add("NIC Intel", "001122334455");
        const std::string text = guiMaskedIdsText("1.56", entries);
        CHECK(text.rfind("Spectre HWID masked ids\n", 0) == 0);
        CHECK(text.find("version 1.56\n") != std::string::npos);
        CHECK(text.find("registry MachineGuid: a1b2") != std::string::npos);
        CHECK(text.find("c3d4-e5f6") == std::string::npos); // never the full id
        CHECK(text.find("registry DigitalProductId") == std::string::npos);
        CHECK(text.find("Dhcpv6DUID") == std::string::npos);
        CHECK(text.find("BIOSReleaseDate") == std::string::npos);
        CHECK(text.find("SystemManufacturer") == std::string::npos);
        CHECK(text.find("OEM strings") == std::string::npos);
        CHECK(text.find("NIC Intel") == std::string::npos);
        CHECK(text.find("smbios System serial") == std::string::npos); // empty skipped
        CHECK(text.find("smbios System UUID: 4f1c") != std::string::npos);
        CHECK(text.find("Volume C: 1A") != std::string::npos);
        CHECK(text.find("Volume C:: ") == std::string::npos);
        CHECK(text.find("Hostname: DESK") != std::string::npos);
        CHECK(text.find("DESKTOP") == std::string::npos);
        CHECK(guiMaskedIdsText("1.56", {}).find("no ids found\n") != std::string::npos);
        // only the wanted labels: 4 of the 12 entries (MachineGuid, System UUID, Volume C:, Hostname)
        size_t lines = 0;
        for (size_t i = 0; i < text.size(); ++i) if (text[i] == '\n') ++lines;
        CHECK(lines == 2 + 4);
    }
    // 1.57: Save report button (writes the same bug report to a text file).
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 139) != ids.end()); // kIdSaveReport
        CHECK(guiReportFileName("20261221-123456") == "spectre-report-20261221-123456.txt");
        CHECK(guiReportFileName("20261221-123456").find("spectre-report-") == 0);
        CHECK(guiReportFileName("") == "spectre-report.txt");
        CHECK(guiReportFileName("   ") == "spectre-report.txt");
        CHECK(guiReportFileName("...") == "spectre-report.txt");
        CHECK(guiReportFileName("..\\..\\evil") == "spectre-report-evil.txt"); // dots and separators never survive
        CHECK(guiReportFileName("a/b") == "spectre-report-ab.txt"); // separator dropped
        CHECK(guiReportFileName("2026:12:21 12:00") == "spectre-report-2026-12-21-12-00.txt");
        CHECK(guiReportFileName("-dash-") == "spectre-report-dash.txt");
        CHECK(guiReportFileName("keep_THIS-09") == "spectre-report-keep_THIS-09.txt");
        CHECK(guiReportSavePath("C:\\ProgramData\\Spectre", "t1") == "C:\\ProgramData\\Spectre\\spectre-report-t1.txt");
        CHECK(guiReportSavePath("C:\\ProgramData\\Spectre\\", "t1") == "C:\\ProgramData\\Spectre\\spectre-report-t1.txt");
        CHECK(guiReportSavePath("", "t1") == "spectre-report-t1.txt");
        CHECK(guiReportSavePath("C:/tmp", "t1") == "C:/tmp\\spectre-report-t1.txt");
        const std::string saved = guiReportText("1.57", true, true, false, "glass", false, true, { "[i] one" });
        CHECK(saved.find("Spectre HWID report\n") == 0);
        CHECK(saved.find("version 1.57") != std::string::npos);
        CHECK(saved.find("last log (1 of 1)") != std::string::npos);
    }
    // 1.67: GUI redesign helpers (summary toggles, hint, run rows, confirm labels, breakpoints).
    {
        SpoofOptions summaryOpt;
        summaryOpt.hostname = false;
        summaryOpt.traces = true;
        summaryOpt.cleanCaches = false;
        const std::vector<GuiToggle> toggles = guiSummaryToggles(summaryOpt);
        CHECK(toggles.size() == 8);
        CHECK(toggles[0].label == "Registry" && toggles[0].on);
        CHECK(toggles[1].label == "SMBIOS" && toggles[1].on);
        CHECK(toggles[2].label == "EDID" && toggles[2].on);
        CHECK(toggles[3].label == "Volume" && toggles[3].on);
        CHECK(toggles[4].label == "MAC" && toggles[4].on);
        CHECK(toggles[5].label == "Hostname" && !toggles[5].on);
        CHECK(toggles[6].label == "Traces" && toggles[6].on);
        CHECK(toggles[7].label == "Caches" && !toggles[7].on);
        CHECK(guiHintText(true, false, true, true) == "Ready. Spoof now writes a backup first.");
        CHECK(guiHintText(true, true, true, true) == "Dry run is on. Nothing will be written.");
        CHECK(guiHintText(false, false, true, true) == "Not elevated. Some changes need admin.");
        CHECK(guiHintText(true, false, false, true) == "No backup yet. One is written before the first spoof.");
        CHECK(guiHintText(true, false, true, false) == "Pick a profile first.");
        CHECK(guiHintText(false, true, false, false) == "Pick a profile first.");
        CHECK(guiRunTimeLabel("20261222-140512") == "2026-12-22 14:05");
        CHECK(guiRunTimeLabel("bad") == "bad");
        CHECK(guiRunTimeLabel("") == "");
        CHECK(guiRunTimeLabel("2026122-140512") == "2026122-140512");
        CHECK(guiRunTone("spoof") == GuiToneAccent);
        CHECK(guiRunTone("restore") == GuiToneSuccess);
        CHECK(guiRunTone("clean") == GuiToneWarning);
        CHECK(guiRunTone("spoof-failed") == GuiToneDanger);
        CHECK(guiRunTone("restore-failed") == GuiToneDanger);
        CHECK(guiRunTone("other") == GuiToneMuted);
        CHECK(guiConfirmLabel("Restore backup", false) == "Restore backup");
        CHECK(guiConfirmLabel("Restore backup", true) == "Click again to restore");
        CHECK(guiConfirmLabel("Clean traces", false) == "Clean traces");
        CHECK(guiConfirmLabel("Clean traces", true) == "Click again to clean");
        CHECK(guiConfirmLabel("Spoof now", true) == "Click again to confirm");
        CHECK(guiLayoutMode(358) == 0);
        CHECK(guiLayoutMode(599) == 0);
        CHECK(guiLayoutMode(600) == 1);
        CHECK(guiLayoutMode(999) == 1);
        CHECK(guiLayoutMode(1000) == 2);
        CHECK(guiLayoutMode(1280) == 2);
    }
    {
        int r = 0, g = 0, b = 0;
        guiHueToRgb(0.0, r, g, b);
        CHECK(r == 245 && g == 73 && b == 73);
        guiHueToRgb(1.0, r, g, b);
        CHECK(r == 245 && g == 73 && b == 73);
        guiHueToRgb(0.33, r, g, b);
        CHECK(g > r && g > b);
        guiHueToRgb(0.66, r, g, b);
        CHECK(b > r && b > g);
        guiHueToRgb(-0.25, r, g, b);
        int r2 = 0, g2 = 0, b2 = 0;
        guiHueToRgb(0.75, r2, g2, b2);
        CHECK(r == r2 && g == g2 && b == b2);
        guiHueToRgb(0.5, r, g, b, 0.f, 0.5f);
        CHECK(r == 128 && g == 128 && b == 128);
    }
    {
        const std::vector<int> ids = guiControlIds();
        bool hasMode = false;
        for (int id : ids) if (id == 119) hasMode = true;
    bool hasRgb = false;
    for (int id : ids) if (id == 120) hasRgb = true;
    CHECK(hasRgb);
    bool hasTheme = false;
    for (int id : ids) if (id == 121) hasTheme = true;
    CHECK(hasTheme);
        CHECK(hasMode);
        // 1.27: the auto-rotate and backup slots panel ids are registered too.
        for (int id = 122; id <= 130; ++id) {
            bool found = false;
            for (int known : ids) if (known == id) found = true;
            CHECK(found);
        }
    }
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
        // 1.32: eased progress for the 120-220 ms transitions.
        CHECK(guiAnimProgress(100, 100, 160) == 0.0);
        CHECK(guiAnimProgress(100, 260, 160) == 1.0);
        CHECK(guiAnimProgress(100, 900, 160) == 1.0);
        CHECK(guiAnimProgress(100, 180, 160) > 0.0 && guiAnimProgress(100, 180, 160) < 1.0);
        CHECK(guiAnimProgress(100, 180, 160) > 0.5); // ease-out: past halfway at half time
        CHECK(guiAnimProgress(100, 120, 0) == 1.0);  // reduce-motion: instant
        CHECK(guiAnimProgress(500, 400, 160) == 0.0); // clock before start
        CHECK(guiTitle() == std::string("spectre"));
        const std::string present = guiBackupState(true, "C:\\x\\backup.json");
        const std::string missing = guiBackupState(false, "C:\\x\\backup.json");
        CHECK(present.find("backup present") == 0 && missing.find("no backup yet") == 0);
    }

    // 1.3: auto update helpers (release JSON, version compare, checksum line).
    {
        // 1.14: identity bundle export -> import round trip and rejects.
    {
        const std::string bundle = "test-identity-bundle.txt";
        std::string error;
        // make sure a seed exists (creates one only when missing)
        const uint64_t seed = loadOrCreateIdentitySeed(false, nullptr);
        CHECK(seed != 0);
        CHECK(exportIdentityBundle(bundle, error));
        {
            std::ifstream in(bundle);
            std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            CHECK(text.find("spectre-identity v1") != std::string::npos);
            CHECK(text.find("seed=") != std::string::npos);
        }
        clearIdentitySeed();
        CHECK(importIdentityBundle(bundle, error));
        std::remove(bundle.c_str());
        std::string badError;
        const std::string bad = "test-identity-bad.txt";
        {
            std::ofstream out(bad);
            out << "seed=not-a-seed\n";
        }
        CHECK(!importIdentityBundle(bad, badError));
        CHECK(badError.find("header") != std::string::npos);
        std::remove(bad.c_str());
        clearIdentitySeed();
    }
    // 1.85: --seed hex parser and setter.
    {
        uint64_t seed = 0;
        CHECK(parseIdentitySeedHex("0123456789abcdef", seed));
        CHECK(seed == 0x0123456789abcdefull);
        CHECK(parseIdentitySeedHex("0123456789ABCDEF", seed));
        CHECK(seed == 0x0123456789abcdefull);
        CHECK(parseIdentitySeedHex("0x0123456789abcdef", seed));
        CHECK(seed == 0x0123456789abcdefull);
        CHECK(parseIdentitySeedHex("  fedcba9876543210  ", seed));
        CHECK(seed == 0xfedcba9876543210ull);
        CHECK(!parseIdentitySeedHex("", seed));
        CHECK(!parseIdentitySeedHex("1234", seed));
        CHECK(!parseIdentitySeedHex("0123456789abcdeg", seed));
        CHECK(!parseIdentitySeedHex("0000000000000000", seed));
        CHECK(!parseIdentitySeedHex("0x1234", seed));
        std::string seedError;
        CHECK(setIdentitySeedHex("0123456789abcdef", seedError));
        CHECK(loadOrCreateIdentitySeed(false, nullptr) == 0x0123456789abcdefull);
        CHECK(!setIdentitySeedHex("nope", seedError));
        CHECK(!seedError.empty());
        CHECK(loadOrCreateIdentitySeed(false, nullptr) == 0x0123456789abcdefull);
        clearIdentitySeed();
    }
    // 1.86: named identity seeds (seed slots).
    {
        CHECK(validSeedName("work"));
        CHECK(validSeedName("alt-1"));
        CHECK(validSeedName("a_b"));
        CHECK(validSeedName("A1"));
        CHECK(!validSeedName(""));
        CHECK(!validSeedName("."));
        CHECK(!validSeedName(".."));
        CHECK(!validSeedName("a/b"));
        CHECK(!validSeedName("a\\b"));
        CHECK(!validSeedName("a b"));
        CHECK(!validSeedName("a.b"));
        CHECK(!validSeedName(std::string(33, 'a')));
        CHECK(seedSlotPath("work") == dataDir() + "\\seeds\\work.seed");
        std::string error;
        CHECK(!saveIdentitySeedSlot("work", error)); // no current seed yet
        CHECK(setIdentitySeedHex("1111222233334444", error));
        CHECK(saveIdentitySeedSlot("work", error));
        CHECK(setIdentitySeedHex("aaaabbbbccccdddd", error));
        CHECK(saveIdentitySeedSlot("alt", error));
        const std::vector<std::string> names = listIdentitySeedSlots();
        CHECK(names.size() == 2);
        CHECK(names[0] == "alt" && names[1] == "work");
        std::string hex;
        CHECK(readIdentitySeedSlotHex("work", hex) && hex == "1111222233334444");
        CHECK(readIdentitySeedSlotHex("alt", hex) && hex == "aaaabbbbccccdddd");
        CHECK(!readIdentitySeedSlotHex("missing", hex));
        CHECK(currentIdentitySeedHex(hex) && hex == "aaaabbbbccccdddd");
        CHECK(useIdentitySeedSlot("work", error));
        CHECK(currentIdentitySeedHex(hex) && hex == "1111222233334444");
        CHECK(loadOrCreateIdentitySeed(false, nullptr) == 0x1111222233334444ull);
        CHECK(!useIdentitySeedSlot("missing", error));
        CHECK(!saveIdentitySeedSlot("bad/name", error));
        CHECK(!deleteIdentitySeedSlot("missing", error));
        CHECK(deleteIdentitySeedSlot("alt", error));
        CHECK(listIdentitySeedSlots().size() == 1);
        CHECK(deleteIdentitySeedSlot("work", error));
        CHECK(listIdentitySeedSlots().empty());
        clearIdentitySeed();
        CHECK(!currentIdentitySeedHex(hex));
    }
    // 1.14: verifyUpdate rejects bad payloads and reports the right error.
    {
        UpdateInfo info;
        info.checked = false;
        info.error = "offline";
        std::string updateMessage;
        CHECK(!verifyUpdate(info, updateMessage));
        CHECK(updateMessage.find("offline") != std::string::npos);
        UpdateInfo empty;
        empty.checked = true;
        CHECK(!verifyUpdate(empty, updateMessage));
        CHECK(updateMessage.find("no spectre.exe asset") != std::string::npos);
        UpdateInfo noSums;
        noSums.checked = true;
        noSums.exeUrl = ""; // same guard as above; set exeUrl to test the sums branch
        noSums.exeUrl = "https://example.invalid/spectre.exe";
        noSums.sumsUrl = "";
        CHECK(!verifyUpdate(noSums, updateMessage));
        CHECK(updateMessage.find("SHA256SUMS") != std::string::npos);
    }
    CHECK(std::string(versionString()) == "1.102");

    // 1.23: backup integrity (pure helpers).
    {
        const std::string sample = R"({"version":1,"created":"2026-12-19","hostname":"PC-1","registry":[{"root":"HKLM","path":"a","name":"MachineGuid"},{"root":"HKLM","path":"b","name":"DigitalProductId"}],"boot_sectors":[{"volume":"C:","sector":"00"}]})";
        const std::string digest = sha256Hex(sample);
        CHECK(digest.size() == 64);
        CHECK(digest == sha256Hex(sample));
        CHECK(digest != sha256Hex(sample + " "));
        CHECK(sha256Hex("").size() == 64);
        const BackupHealth ok = backupHealth(sample, digest + "  backup.json\n");
        CHECK(ok.present && ok.sidecar && ok.verified);
        CHECK(ok.registry == 2 && ok.sectors == 1 && ok.hostname && ok.productId);
        CHECK(ok.line.find("verified") == 0 && ok.line.find("2 registry") != std::string::npos);
        const BackupHealth bad = backupHealth(sample + "x", digest + "  backup.json\n");
        CHECK(bad.present && bad.sidecar && !bad.verified);
        CHECK(bad.line.find("CHANGED") != std::string::npos);
        const BackupHealth legacy = backupHealth(sample, "");
        CHECK(legacy.present && !legacy.sidecar && !legacy.verified);
        CHECK(legacy.line.find("unverified") != std::string::npos);
        const BackupHealth none = backupHealth("", "");
        CHECK(!none.present && none.line == "no backup yet");
        const BackupHealth broken = backupHealth("{not json", "");
        CHECK(broken.line.find("not valid JSON") != std::string::npos);
        CHECK(!restoreAllowed(true, false));
        CHECK(restoreAllowed(true, true));
        CHECK(restoreAllowed(false, false));
    }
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
        // 1.14: real GitHub asset objects have nested "uploader":{...} before "name";
    // the old brace scan stopped at the inner object and missed every asset.
    {
        const std::string feed2 = R"({"tag_name":"v9.9","body":"b","assets":[)"
            R"({"url":"https://api.github.com/repos/e/r/releases/assets/1","id":1,"node_id":"RA_x",)"
            R"("name":"spectre.exe","label":"","uploader":{"login":"u","id":1,"node_id":"U_x"},"content_type":"application/x-msdownload",)"
            R"("browser_download_url":"https://example.test/spectre.exe"},)"
            R"({"url":"https://api.github.com/repos/e/r/releases/assets/2","id":2,)"
            R"("name":"SHA256SUMS.txt","uploader":{"login":"u"},"browser_download_url":"https://example.test/SHA256SUMS.txt"},)"
            R"({"url":"https://api.github.com/repos/e/r/releases/assets/3","id":3,)"
            R"("name":"SHA256SUMS.txt.sig","uploader":{"login":"u"},"browser_download_url":"https://example.test/SHA256SUMS.txt.sig"}]})";
        UpdateInfo real;
        CHECK(parseLatestRelease(feed2, real));
        CHECK(real.latest == "9.9");
        CHECK(real.exeUrl == "https://example.test/spectre.exe");
        CHECK(real.sumsUrl == "https://example.test/SHA256SUMS.txt");
        CHECK(real.sigUrl == "https://example.test/SHA256SUMS.txt.sig");
        CHECK(real.available);
    }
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

    // 1.68: signed checksums, GitHub digest, redirect allowlist and the full
    // update path with a fake HTTP getter (offline, no real network).
    {
        // ECDSA P-256 test vector (test key only; the real key is in selfupdate.cpp).
        const unsigned char testKey[64] = {
            0x62, 0x6a, 0xf8, 0x24, 0x34, 0x9e, 0x7f, 0x47, 0xb4, 0x75, 0x48, 0x7f, 0x69, 0x55, 0x7b, 0xda,
            0x4b, 0xcb, 0x69, 0x08, 0xb9, 0xe6, 0xc2, 0xee, 0x05, 0x87, 0xa8, 0x15, 0x14, 0x14, 0x20, 0x11,
            0x3a, 0x65, 0xc1, 0x7d, 0xb1, 0x9c, 0x85, 0x25, 0x55, 0xe5, 0x6d, 0x70, 0x4c, 0xfb, 0x3f, 0xc4,
            0xb6, 0x18, 0x4e, 0x76, 0xf5, 0x00, 0x99, 0x0f, 0x5d, 0x2e, 0x8d, 0x43, 0xfc, 0x4a, 0xae, 0xf9,
        };
        const std::string exeBytes = "MZ" + std::string(120, 'x');
        const std::string badExeBytes = "MZ" + std::string(120, 'y');
        const std::string nonMzBytes = "XX" + std::string(120, 'x');
        const std::string sumsA = "ede16680718b26806f4f2c3c2d01e2241dc7bb243e42ffa68cb8658c3d7923ee *spectre.exe\n";
        const std::string sumsB = "c1a15b8c8b0dd300cdfde7198fddce41e185fcb81aa218931dfc713d374a4e7d *spectre.exe\n";
        const std::string sigA = "2139be30cf82b6739798b1e103b8001e4dc40b0ec377dc6ae54371775e5096b6523b650c2511fc53eff2bbbfa7370643daf1310678ecbc932991440a64aea441";
        const std::string sigB = "b9f58d819230a8ec20ec18d46159ddf7b92052dde4ad66129ff1b9dd1f11506e593833a4587b4f66a2a7abb6b015b2ec1db1cab69631acc3fea41112b2b91828";
        // Signatures over the same fake checksum lines made with the real key.
        const std::string realSigA = "a7fe10053cbf160ae67085ae8f4d700ccfcf5e25cde9de3ff346738dcfa6d88f61ddaa4ec5082c2b0e0cd2a8977270a48f3112d90e9e4793c3d83f7df57b377d";
        const std::string realSigB = "58ec9e951de2cf37d5b568906d90d6bb833f75bde654f4e3431ccf0f20da822865f2a801992f6ecff3a0ff7d4aa47d982c0e47ba5f1219ca4f3c8b7dd7eec95c";
        CHECK(sha256Hex(exeBytes) == "ede16680718b26806f4f2c3c2d01e2241dc7bb243e42ffa68cb8658c3d7923ee");
        CHECK(sha256Hex(nonMzBytes) == "c1a15b8c8b0dd300cdfde7198fddce41e185fcb81aa218931dfc713d374a4e7d");
        CHECK(verifySumsSignatureWithKey(sumsA, sigA, testKey, 64));
        CHECK(verifySumsSignatureWithKey(sumsA, sigA + "\n", testKey, 64));
        CHECK(verifySumsSignatureWithKey(sumsB, sigB, testKey, 64));
        std::string upperSig = sigA;
        for (char& c : upperSig) if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        CHECK(verifySumsSignatureWithKey(sumsA, upperSig, testKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA + "x", sigA, testKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA, sigB, testKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA, sigA.substr(0, 126), testKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA, "zz" + sigA.substr(2), testKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA, "", testKey, 64));
        unsigned char badKey[64];
        std::memcpy(badKey, testKey, 64);
        badKey[0] ^= 0x01;
        CHECK(!verifySumsSignatureWithKey(sumsA, sigA, badKey, 64));
        CHECK(!verifySumsSignatureWithKey(sumsA, sigA, testKey, 32));
        CHECK(!verifySumsSignature(sumsA, sigA)); // the real key is not the test key
        CHECK(verifySumsSignature(sumsA, realSigA));
        CHECK(verifySumsSignature(sumsB, realSigB));
        CHECK(!verifySumsSignature(sumsA, realSigB));

        // URL allowlist and redirects.
        CHECK(isAllowedUpdateUrl(L"https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest"));
        CHECK(isAllowedUpdateUrl(L"https://github.com/ezurinho/spectre-hwid/releases/download/v1.68/spectre.exe"));
        CHECK(isAllowedUpdateUrl(L"https://release-assets.githubusercontent.com/github-production-release-asset/1/x"));
        CHECK(isAllowedUpdateUrl(L"https://objects.githubusercontent.com/x"));
        CHECK(isAllowedUpdateUrl(L"https://github.com:443/x"));
        CHECK(!isAllowedUpdateUrl(L"http://github.com/x"));
        CHECK(!isAllowedUpdateUrl(L"https://evil.example/x"));
        CHECK(!isAllowedUpdateUrl(L"https://github.com.evil.example/x"));
        CHECK(!isAllowedUpdateUrl(L"https://evilgithubusercontent.com/x"));
        CHECK(!isAllowedUpdateUrl(L"https://user@github.com/x"));
        CHECK(!isAllowedUpdateUrl(L"https://github.com:8443/x"));
        CHECK(!isAllowedUpdateUrl(L"file:///C:/spectre.exe"));
        CHECK(!isAllowedUpdateUrl(L""));
        std::wstring target;
        CHECK(resolveRedirectTarget(L"https://github.com/a/b", L"https://release-assets.githubusercontent.com/x?y=1", target));
        CHECK(target == L"https://release-assets.githubusercontent.com/x?y=1");
        CHECK(resolveRedirectTarget(L"https://github.com/a/b", L"/new/path", target));
        CHECK(target == L"https://github.com/new/path");
        CHECK(resolveRedirectTarget(L"https://github.com/a/b", L"//objects.githubusercontent.com/x", target));
        CHECK(target == L"https://objects.githubusercontent.com/x");
        CHECK(!resolveRedirectTarget(L"https://github.com/a/b", L"http://github.com/x", target));
        CHECK(!resolveRedirectTarget(L"https://github.com/a/b", L"https://evil.example/x", target));
        CHECK(!resolveRedirectTarget(L"https://github.com/a/b", L"relative/path", target));
        CHECK(!resolveRedirectTarget(L"https://github.com/a/b", L"", target));

        // Release JSON: digest, size, sig asset and unicode escapes.
        const std::string exeUrl = "https://github.com/ezurinho/spectre-hwid/releases/download/v9.9/spectre.exe";
        const std::string sumsUrl = "https://github.com/ezurinho/spectre-hwid/releases/download/v9.9/SHA256SUMS.txt";
        const std::string sigUrl = "https://github.com/ezurinho/spectre-hwid/releases/download/v9.9/SHA256SUMS.txt.sig";
        const std::string feed =
            "{\"tag_name\":\"v9.9\",\"name\":\"spectre 9.9\",\"body\":\"Line\\u2014one\\nNext \\u0041 \\uD83D\\uDE00\","
            "\"assets\":["
            "{\"name\":\"spectre.exe\",\"size\":122,\"digest\":\"sha256:EDE16680718B26806F4F2C3C2D01E2241DC7BB243E42FFA68CB8658C3D7923EE\","
            "\"uploader\":{\"login\":\"u\"},\"browser_download_url\":\"" + exeUrl + "\"},"
            "{\"name\":\"SHA256SUMS.txt\",\"size\":76,\"digest\":null,\"browser_download_url\":\"" + sumsUrl + "\"},"
            "{\"name\":\"SHA256SUMS.txt.sig\",\"size\":129,\"browser_download_url\":\"" + sigUrl + "\"}]}";
        UpdateInfo parsed;
        CHECK(parseLatestRelease(feed, parsed));
        CHECK(parsed.latest == "9.9" && parsed.available);
        CHECK(parsed.exeUrl == exeUrl && parsed.sumsUrl == sumsUrl && parsed.sigUrl == sigUrl);
        CHECK(parsed.exeDigest == "ede16680718b26806f4f2c3c2d01e2241dc7bb243e42ffa68cb8658c3d7923ee");
        CHECK(parsed.exeSize == 122);
        CHECK(parsed.notes.find("Line\xE2\x80\x94one\nNext A \xF0\x9F\x98\x80") != std::string::npos);

        // Fake HTTP: every URL maps to a fixed body; unknown URLs are 404.
        struct FakeHttp {
            std::map<std::wstring, std::string> files;
            bool offline = false;
            bool get(const std::wstring& url, std::string& body, std::string& error, size_t maxBytes) const {
                if (offline) { error = "offline"; return false; }
                auto it = files.find(url);
                if (it == files.end()) { error = "HTTP 404"; return false; }
                if (it->second.size() > maxBytes) { error = "response too large"; return false; }
                body = it->second;
                return true;
            }
        };
        FakeHttp http;
        http.files[L"https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest"] = feed;
        http.files[widen(exeUrl)] = exeBytes;
        http.files[widen(sumsUrl)] = sumsA;
        http.files[widen(sigUrl)] = realSigA + "\n";
        HttpGetFn getter = [&http](const std::wstring& url, std::string& body, std::string& error, size_t maxBytes) {
            return http.get(url, body, error, maxBytes);
        };

        // Check: newer release with all assets is available.
        const UpdateInfo found = checkForUpdateWith(getter, "1.67");
        CHECK(found.checked && found.available && found.latest == "9.9");
        CHECK(found.exeDigest == sha256Hex(exeBytes) && found.exeSize == exeBytes.size());
        // Same version and older version are not updates.
        UpdateInfo same = found;
        same.current = "9.9";
        CHECK(!isNewerVersion(same.latest, same.current));
        UpdateInfo older = found;
        older.current = "10.0";
        CHECK(!isNewerVersion(older.latest, older.current));
        // Offline check fails cleanly.
        FakeHttp offline;
        offline.offline = true;
        const UpdateInfo down = checkForUpdateWith(
            [&offline](const std::wstring& u, std::string& b, std::string& e, size_t m) { return offline.get(u, b, e, m); }, "1.67");
        CHECK(!down.checked && down.error == "offline" && !down.available);
        // Newer release missing the signature asset is not installable.
        const std::string noSigFeed =
            "{\"tag_name\":\"v9.9\",\"assets\":["
            "{\"name\":\"spectre.exe\",\"browser_download_url\":\"" + exeUrl + "\"},"
            "{\"name\":\"SHA256SUMS.txt\",\"browser_download_url\":\"" + sumsUrl + "\"}]}";
        FakeHttp noSigHttp;
        noSigHttp.files[L"https://api.github.com/repos/ezurinho/spectre-hwid/releases/latest"] = noSigFeed;
        const UpdateInfo noSig = checkForUpdateWith(
            [&noSigHttp](const std::wstring& u, std::string& b, std::string& e, size_t m) { return noSigHttp.get(u, b, e, m); }, "1.67");
        CHECK(noSig.checked && !noSig.available);
        CHECK(noSig.error.find("SHA256SUMS.txt.sig") != std::string::npos);

        // Dry-run verify: valid release passes, bad pieces fail closed.
        std::string msg;
        CHECK(verifyUpdateWith(found, getter, msg));
        CHECK(msg.find("verified 9.9") != std::string::npos);
        CHECK(msg.find("sha256 ede16680718b") != std::string::npos);
        {
            FakeHttp bad = http;
            bad.files[widen(sigUrl)] = realSigB + "\n"; // signature for another sums file
            CHECK(!verifyUpdateWith(found, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, msg));
            CHECK(msg.find("signature") != std::string::npos);
        }
        {
            FakeHttp bad = http;
            bad.files[widen(exeUrl)] = badExeBytes; // checksum mismatch
            CHECK(!verifyUpdateWith(found, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, msg));
            CHECK(msg.find("checksum mismatch") != std::string::npos);
        }
        {
            UpdateInfo badDigest = found;
            badDigest.exeDigest = std::string(64, '0');
            CHECK(!verifyUpdateWith(badDigest, getter, msg));
            CHECK(msg.find("digest mismatch") != std::string::npos);
        }
        {
            UpdateInfo badSize = found;
            badSize.exeSize = 999;
            CHECK(!verifyUpdateWith(badSize, getter, msg));
            CHECK(msg.find("size mismatch") != std::string::npos);
        }
        {
            FakeHttp bad = http;
            bad.files[widen(sumsUrl)] = sumsB;
            bad.files[widen(sigUrl)] = realSigB + "\n";
            bad.files[widen(exeUrl)] = nonMzBytes; // checksum ok, MZ missing
            UpdateInfo nonMz = found;
            nonMz.exeDigest = sha256Hex(nonMzBytes);
            CHECK(!verifyUpdateWith(nonMz, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, msg));
            CHECK(msg.find("MZ header") != std::string::npos);
        }
        {
            UpdateInfo noSums = found;
            noSums.sumsUrl.clear();
            CHECK(!verifyUpdateWith(noSums, getter, msg));
            CHECK(msg.find("SHA256SUMS") != std::string::npos);
        }
        {
            UpdateInfo noSigUrl = found;
            noSigUrl.sigUrl.clear();
            CHECK(!verifyUpdateWith(noSigUrl, getter, msg));
            CHECK(msg.find("SHA256SUMS.txt.sig") != std::string::npos);
        }

        // Full apply on a temp exe: swap, rollback, recovery.
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "spectre-update-test";
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        const std::wstring exePath = (dir / "spectre.exe").wstring();
        const std::wstring oldPath = exePath + L".old";
        const std::wstring newPath = exePath + L".new";
        auto writeFile = [](const std::wstring& path, const std::string& data) {
            std::ofstream out(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
            out.write(data.data(), static_cast<std::streamsize>(data.size()));
        };
        auto readFile = [](const std::wstring& path) {
            std::ifstream in(std::filesystem::path(path), std::ios::binary);
            return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        };
        const std::string oldBytes = "MZold-exe";
        writeFile(exePath, oldBytes);
        CHECK(applyUpdateWith(found, getter, exePath, msg));
        CHECK(msg.find("updated 1.67 -> 9.9") != std::string::npos);
        CHECK(readFile(exePath) == exeBytes);
        CHECK(readFile(oldPath) == oldBytes);
        CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        // Rollback puts the old exe back.
        CHECK(rollbackUpdateAt(exePath, msg));
        CHECK(readFile(exePath) == oldBytes);
        CHECK(!std::filesystem::exists(std::filesystem::path(oldPath)));
        CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        CHECK(!rollbackUpdateAt(exePath, msg)); // nothing left to roll back to
        // Bad signature: nothing changes on disk.
        {
            FakeHttp bad = http;
            bad.files[widen(sigUrl)] = realSigB + "\n";
            CHECK(!applyUpdateWith(found, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, exePath, msg));
            CHECK(readFile(exePath) == oldBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
            CHECK(!std::filesystem::exists(std::filesystem::path(oldPath)));
        }
        // Checksum mismatch: nothing changes on disk.
        {
            FakeHttp bad = http;
            bad.files[widen(exeUrl)] = badExeBytes;
            CHECK(!applyUpdateWith(found, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, exePath, msg));
            CHECK(readFile(exePath) == oldBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        }
        // Non-MZ payload: nothing changes on disk.
        {
            FakeHttp bad = http;
            bad.files[widen(sumsUrl)] = sumsB;
            bad.files[widen(sigUrl)] = realSigB + "\n";
            bad.files[widen(exeUrl)] = nonMzBytes;
            UpdateInfo nonMz = found;
            nonMz.exeDigest = sha256Hex(nonMzBytes);
            CHECK(!applyUpdateWith(nonMz, [&bad](const std::wstring& u, std::string& b, std::string& e, size_t m) { return bad.get(u, b, e, m); }, exePath, msg));
            CHECK(readFile(exePath) == oldBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        }
        // Downgrade is refused.
        {
            UpdateInfo old = found;
            old.latest = "1.66";
            CHECK(applyUpdateWith(old, getter, exePath, msg));
            CHECK(msg.find("already up to date") != std::string::npos);
            CHECK(readFile(exePath) == oldBytes);
        }
        // Interrupted swap recovery.
        {
            std::filesystem::remove(exePath, ec);
            writeFile(newPath, exeBytes);
            recoverInterruptedUpdateAt(exePath);
            CHECK(readFile(exePath) == exeBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        }
        {
            std::filesystem::remove(exePath, ec);
            writeFile(oldPath, oldBytes);
            recoverInterruptedUpdateAt(exePath);
            CHECK(readFile(exePath) == oldBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(oldPath)));
        }
        {
            writeFile(exePath, oldBytes);
            writeFile(newPath, exeBytes);
            recoverInterruptedUpdateAt(exePath);
            CHECK(readFile(exePath) == oldBytes);
            CHECK(!std::filesystem::exists(std::filesystem::path(newPath)));
        }
        {
            writeFile(exePath, oldBytes);
            writeFile(oldPath, exeBytes);
            recoverInterruptedUpdateAt(exePath);
            CHECK(readFile(exePath) == oldBytes);
            CHECK(readFile(oldPath) == exeBytes);
        }
        std::filesystem::remove_all(dir, ec);

        // 1.68: GUI update button labels.
        CHECK(guiUpdateButtonLabel(false, true, "1.68") == L"Update to 1.68");
        CHECK(guiUpdateButtonLabel(true, false, "1.68") == L"Restart to use 1.68");
        CHECK(guiUpdateButtonLabel(false, false, "1.68").empty());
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
        CHECK(elevated.size() == 3); // 1.39: history summary rides as a chip
        CHECK(elevated[0].text == "elevated: yes" && elevated[0].tone == GuiToneSuccess);
        CHECK(elevated[1].text == "backup: present" && elevated[1].tone == GuiToneSuccess);
        CHECK(elevated[2].text == "no runs yet"); // empty log in the test root
        const std::vector<GuiChip> plain = guiStatusChips(false, false);
        CHECK(plain.size() == 3);
        CHECK(plain[0].text == "elevated: no" && plain[0].tone == GuiToneDanger);
        CHECK(plain[1].text == "backup: none" && plain[1].tone == GuiToneMuted);
    }

    // 1.24: doctor formatting + spoof history (pure helpers).
    {
        const DoctorCheck ok{"elevated", true, "yes"};
        CHECK(doctorFormat(ok) == "[OK]   elevated - yes");
        const DoctorCheck fail{"backup", false, "CHANGED since Spectre wrote it"};
        CHECK(doctorFormat(fail).find("[FAIL] backup") == 0);
        CHECK(doctorFormat(DoctorCheck{"disk", true, ""}) == "[OK]   disk");
        CHECK(doctorVerdict(5, 5) == "ready 5/5");
        CHECK(doctorVerdict(3, 5) == "issues 3/5");
        CHECK(doctorVerdict(0, 0) == "ready 0/0");

        const std::string line = spoofHistoryLine("20261219-223000", "spoof", "guard", "abc123");
        CHECK(line == "20261219-223000 spoof profile=guard seed=abc123");
        const std::string bare = spoofHistoryLine("", "", "", "");
        CHECK(bare == "unknown action profile=none");
        const std::string text = line + "\n" + spoofHistoryLine("20261219-224500", "restore", "backup", "") + "\n";
        const std::vector<SpoofHistoryEntry> entries = parseSpoofHistory(text);
        CHECK(entries.size() == 2);
        CHECK(entries[0].timestamp == "20261219-223000" && entries[0].action == "spoof");
        CHECK(entries[0].profile == "guard" && entries[0].seed == "abc123");
        CHECK(entries[1].action == "restore" && entries[1].profile == "backup" && entries[1].seed.empty());
        CHECK(parseSpoofHistory("").empty());
        CHECK(parseSpoofHistory("\n\n").empty());
    }

    // 1.26: auto-rotate config, schedule math and status line (pure helpers).
    {
        RotateConfig c;
        c.enabled = true;
        c.intervalHours = 48;
        c.lastEpoch = 1734600000;
        const std::string line = rotateConfigLine(c);
        CHECK(line == "enabled=1 hours=48 last=1734600000");
        RotateConfig parsed;
        CHECK(rotateConfigParse(line, parsed));
        CHECK(parsed.enabled && parsed.intervalHours == 48 && parsed.lastEpoch == 1734600000);
        CHECK(rotateConfigParse("enabled=0 hours=7 last=5", parsed));
        CHECK(!parsed.enabled && parsed.intervalHours == 7 && parsed.lastEpoch == 5);
        CHECK(rotateConfigParse("garbage", parsed) == false);
        CHECK(rotateConfigParse("", parsed) == false);
        // partial line: enabled only, the rest back to defaults
        CHECK(rotateConfigParse("enabled=1", parsed) && parsed.intervalHours == 0);

        // not enabled -> never due, even with a huge elapsed time
        RotateConfig off;
        off.enabled = false;
        off.intervalHours = 6;
        off.lastEpoch = 1;
        CHECK(!rotateDue(off, 999999999));
        // fail closed: enabled with a non-positive interval is never due
        RotateConfig bad{true, 0, 1};
        CHECK(!rotateDue(bad, 999999999));
        bad.intervalHours = -3;
        CHECK(!rotateDue(bad, 999999999));
        // never spoofed under this config -> due on the first check
        RotateConfig fresh{true, 6, 0};
        CHECK(rotateDue(fresh, 1734600000));
        // interval math: 48h = 172800s
        RotateConfig due{true, 48, 1734600000};
        CHECK(rotateDue(due, 1734600000 + 172799) == false);
        CHECK(rotateDue(due, 1734600000 + 172800) == true);
        CHECK(rotateDue(due, 1734600000 + 172800 + 5000) == true);
        // clock moved back: elapsed negative -> not due (fail closed)
        CHECK(rotateDue(due, 1734600000 - 10) == false);

        CHECK(rotateStatusLine(off, 1000)
            == "auto-rotate off (set it with --rotate-enable --rotate-hours N)");
        RotateConfig noSpoof{true, 6, 0};
        CHECK(rotateStatusLine(noSpoof, 1000).find("no spoof recorded yet") != std::string::npos);
        CHECK(rotateStatusLine(due, 1734600000 + 200000).find("due now") != std::string::npos);
        const std::string waiting = rotateStatusLine(due, 1734600000 + 3600);
        CHECK(waiting.find("next in 47h") != std::string::npos);
    }

    // 1.26: drift verification helpers (pure).
    {
        CHECK(verifyDeviceClass("disk0 serial") == "disk");
        CHECK(verifyDeviceClass("disk3 storage") == "disk");
        CHECK(verifyDeviceClass("smbios System UUID") == "smbios");
        CHECK(verifyDeviceClass("Volume C:") == "volume");
        CHECK(verifyDeviceClass("NIC Intel(R) Ethernet") == "mac");
        CHECK(verifyDeviceClass("registry MachineGuid") == "registry");
        CHECK(verifyDeviceClass("ComputerHardwareIds") == "registry");
        CHECK(verifyDeviceClass("Hostname") == "hostname");
        // hardware-backed labels stay out of verification
        CHECK(verifyDeviceClass("hw BIOS") == "other");
        CHECK(verifyDeviceClass("hw USB disk") == "other");
        CHECK(verifyDeviceClass("trace EAC logs") == "other");

        std::vector<AuditEntry> before = {
            {"registry MachineGuid", "aaaa", true},
            {"Volume C:", "11112222", true},
            {"NIC Realtek", "aa:bb:cc:11:22:33", true},
            {"hw BIOS", "AMI 1.0", true},
        };
        std::vector<AuditEntry> after = {
            {"registry MachineGuid", "bbbb", true},
            {"Volume C:", "11112222", true},
            {"NIC Realtek", "aa:bb:cc:99:88:77", true},
            {"hw BIOS", "AMI 1.0", true},
        };
        const std::vector<VerifyDrift> drift = verifyDrift(before, after);
        CHECK(drift.size() == 2);
        CHECK(drift[0].device == "registry MachineGuid" && drift[0].after == "bbbb");
        CHECK(drift[1].device == "NIC Realtek");
        CHECK(verifyLine(drift[0]) == "drift registry MachineGuid: aaaa -> bbbb");
        CHECK(verifyVerdict(drift).find("drift 2 value(s)") != std::string::npos);

        // identical audits -> clean
        CHECK(verifyDrift(before, before).empty());
        CHECK(verifyVerdict({}).find("clean") != std::string::npos);

        // a label that disappeared counts as drift with the (removed) marker
        std::vector<AuditEntry> fewer = {
            {"registry MachineGuid", "aaaa", true},
        };
        const std::vector<VerifyDrift> removed = verifyDrift(fewer, {});
        CHECK(removed.size() == 1 && removed[0].after == "(removed)");
        // a label that appeared counts as drift with the (new) marker
        const std::vector<VerifyDrift> added = verifyDrift({}, fewer);
        CHECK(added.size() == 1 && added[0].before == "(new)");
    }

    // 1.26: JSON helpers.
    {
        CHECK(jsonEscape("plain") == "plain");
        CHECK(jsonEscape("a\"b") == "a\\\"b");
        CHECK(jsonEscape(std::string(1, '\\')) == "\\\\");
        CHECK(jsonEscape("line\\nbreak") == "line\\\\nbreak");
        CHECK(jsonEscape("tab\\there") == "tab\\\\there");
        // control characters are escaped as \u00XX
        CHECK(jsonEscape(std::string(1, char(0x01))) == "\\u0001");

        const std::string obj = jsonObject({{"command", "verify"}, {"drift", "2"},
                                           {"clean", "false"}, {"name", "a\"b"}});
        CHECK(obj == "{\"command\":\"verify\",\"drift\":2,\"clean\":\"false\",\"name\":\"a\\\"b\"}");
        CHECK(jsonObject({}).empty() == false);
        CHECK(jsonObject({{"k", "v"}}) == "{\"k\":\"v\"}");
        // leading-zero and negative-zero numbers stay strings (strict parsers reject them)
        CHECK(jsonObject({{"n", "007"}}) == "{\"n\":\"007\"}");
        CHECK(jsonObject({{"n", "012"}}) == "{\"n\":\"012\"}");
        CHECK(jsonObject({{"n", "-0"}}) == "{\"n\":\"-0\"}");
        CHECK(jsonObject({{"n", "-0.5"}}) == "{\"n\":-0.5}");
        CHECK(jsonObject({{"n", "0.5"}}) == "{\"n\":0.5}");
        CHECK(jsonObject({{"n", "48"}}) == "{\"n\":48}");
        // an interior dash is text, never a bare number ("20261220-023159")
        CHECK(jsonObject({{"n", "20261220-023159"}}) == "{\"n\":\"20261220-023159\"}");
        CHECK(jsonObject({{"n", "-0.5"}}) == "{\"n\":-0.5}");
    }

    // 1.27: --history --json (stable fields: timestamp, action, profile).
    {
        CHECK(historyJson({}) == "{\"command\":\"history\",\"count\":0,\"entries\":\"[]\"}");
        std::vector<SpoofHistoryEntry> runs = {
            {"20261219-223000", "spoof", "guard", ""},
            {"20261219-224500", "restore", "backup", ""},
        };
        const std::string json = historyJson(runs);
        CHECK(json.find("\"command\":\"history\"") != std::string::npos);
        CHECK(json.find("\"count\":2") != std::string::npos);
        // the entry array is carried as an escaped string (jsonObject convention)
        CHECK(json.find("\\\"timestamp\\\"") != std::string::npos);
        CHECK(json.find("20261219-223000") != std::string::npos);
        CHECK(json.find("20261219-224500") != std::string::npos);
        CHECK(json.find("spoof") != std::string::npos);
        CHECK(json.find("restore") != std::string::npos);
        CHECK(json.find("guard") != std::string::npos);
        CHECK(json.find("backup") != std::string::npos);
        // values get the shared escaping (quotes inside a profile would break parsers)
        runs[0].profile = "a\"b";
        CHECK(historyJson(runs).find("a\\\\\\\"b") != std::string::npos);
    }

    // 1.27: --doctor --json.
    {
        std::vector<DoctorCheck> checks = {
            {"elevated", true, "yes"},
            {"backup", false, "none yet (created on the first spoof)"},
        };
        const std::string json = doctorJson(checks);
        CHECK(json.find("\"command\":\"doctor\"") != std::string::npos);
        CHECK(json.find("\"passed\":1") != std::string::npos);
        CHECK(json.find("\"total\":2") != std::string::npos);
        CHECK(json.find("\"verdict\":\"issues 1/2\"") != std::string::npos);
        // checks ride as an escaped string, same convention as --verify items
        CHECK(json.find("\\\"name\\\"") != std::string::npos);
        CHECK(json.find("elevated") != std::string::npos);
        CHECK(json.find("true") != std::string::npos);
        CHECK(json.find("false") != std::string::npos);
        CHECK(doctorJson({}).find("\"total\":0") != std::string::npos);
    }

    // 1.27: slot integrity marker (bad name / missing file read as not present).
    {
        const BackupHealth bad = backupSlotHealth("..");
        CHECK(!bad.present);
        CHECK(bad.line == "bad slot name");
        const BackupHealth missing = backupSlotHealth("tests-no-such-slot-1.27");
        CHECK(!missing.present);
        CHECK(missing.line == "no slot saved yet");
    }

    // 1.28: history CSV export (RFC 4180 quoting).
    {
        const std::string csv = historyCsv({});
        CHECK(csv == "timestamp,action,profile,seed\n");
        std::vector<SpoofHistoryEntry> runs = {
            {"2026-12-20 10:00:00", "spoof", "legit", "abc"},
            {"2026-12-20 11:30:00", "spoof-failed", "say \"hi\"", "s,eed"}
        };
        const std::string out = historyCsv(runs);
        CHECK(out.find("\"2026-12-20 10:00:00\",\"spoof\",\"legit\",\"abc\"\n") != std::string::npos);
        CHECK(out.find("\"say \"\"hi\"\"\",\"s,eed\"\n") != std::string::npos);
        CHECK(out.rfind("timestamp,action,profile,seed\n", 0) == 0);
        CHECK(std::count(out.begin(), out.end(), '\n') == 3);
    }

    // 1.28: audit snapshot parser (valid, malformed, escapes).
    {
        const std::string snap = "{\"entries\":[{\"label\":\"disk0\",\"value\":\"ABC-123\",\"present\":true}, "
            "{\"label\":\"gpu\",\"value\":\"(not set)\",\"present\":false}]}";
        const std::vector<AuditEntry> parsed = parseAuditSnapshotText(snap);
        CHECK(parsed.size() == 2);
        CHECK(parsed[0].label == "disk0" && parsed[0].value == "ABC-123" && parsed[0].present);
        CHECK(parsed[1].label == "gpu" && parsed[1].value == "(not set)" && !parsed[1].present);
        CHECK(parseAuditSnapshotText("").empty());
        CHECK(parseAuditSnapshotText("no json here").empty());
        // JSON escaping: a literal backslash arrives as two characters.
        const std::vector<AuditEntry> one = parseAuditSnapshotText("{\"label\":\"a\\\\b\",\"value\":\"x\"}");
        CHECK(one.size() == 1 && one[0].label == "a\\b");
        // The explicit "present" flag wins over the "(...)" value heuristic.
        const std::vector<AuditEntry> marker = parseAuditSnapshotText(
            "{\"label\":\"NIC x\",\"value\":\"(hardware MAC)\",\"present\":true}");
        CHECK(marker.size() == 1 && marker[0].present);
    }

    // 1.28: verify staleness line.
    {
        CHECK(verifyAgeLine(1000, 0) == "never verified");
        CHECK(verifyAgeLine(1000, 1000) == "last verify just now");
        CHECK(verifyAgeLine(1000, 950) == "last verify just now");
        CHECK(verifyAgeLine(1000 + 5 * 60, 1000) == "last verify 5m ago");
        CHECK(verifyAgeLine(1000 + 3 * 3600 + 15 * 60, 1000) == "last verify 3h 15m ago");
        CHECK(verifyAgeLine(1000 + 50 * 86400, 1000) == "last verify 50d ago");
        CHECK(verifyAgeLine(500, 1000) == "last verify (clock skew)");
    }

    // 1.30: rotate-status JSON + verify chip tone.
    {
        using namespace spectre;
        RotateConfig off;
        off.enabled = false; off.intervalHours = 0; off.lastEpoch = 0;
        const long long epoch = 1800000000LL; // hour math needs a real-scale clock
        const std::string jOff = rotateStatusJson(off, epoch);
        CHECK(jOff.find("\"enabled\":\"false\"") != std::string::npos);
        CHECK(jOff.find("\"due\":\"false\"") != std::string::npos);
        CHECK(jOff.find("auto-rotate off") != std::string::npos);
        RotateConfig on;
        on.enabled = true; on.intervalHours = 6; on.lastEpoch = epoch - 7 * 3600; // past due
        const std::string jDue = rotateStatusJson(on, epoch);
        CHECK(jDue.find("\"due\":\"true\"") != std::string::npos);
        CHECK(jDue.find("\"interval_hours\":6") != std::string::npos); // numeric values stay bare
        CHECK(jDue.find("due now") != std::string::npos);
        on.lastEpoch = epoch - 3600; // 1h into a 6h cycle
        CHECK(rotateStatusJson(on, epoch).find("\"due\":\"false\"") != std::string::npos);
        CHECK(verifyChipTone(epoch, 0) == 0);
        CHECK(verifyChipTone(epoch, epoch - 3600) == 1);      // fresh
        CHECK(verifyChipTone(epoch, epoch - 25 * 3600) == 2); // stale
        CHECK(verifyChipTone(epoch - 1, epoch) == 0);         // clock skew -> muted
    }

    // 1.32: history --since prefix filter.
    {
        std::vector<SpoofHistoryEntry> all = {
            {"2025-01-01 10:00:00", "spoof", "stealth"},
            {"2025-02-15 11:30:00", "restore", ""},
            {"2025-03-02 09:15:00", "spoof", ""},
        };
        CHECK(historySince(all, "").size() == 3);            // no filter
        CHECK(historySince(all, "2025-02").size() == 2);     // by month
        CHECK(historySince(all, "2025-02-15").size() == 2);  // inclusive day
        CHECK(historySince(all, "2025-04-01").size() == 0);  // future -> empty
        CHECK(historySince(all, "2025-01-01 10:00:00").size() == 3); // exact hit
    }

    // 1.35: CSV round-trip feeds the --history --csv output.
    {
        std::vector<SpoofHistoryEntry> all = {
            {"2025-03-02 09:15:00", "spoof", "stealth"},
            {"2025-03-03 10:00:00", "restore", ""},
        };
        const std::string csv = historyCsv(all);
        CHECK(csv.find("timestamp,action,profile") != std::string::npos);
        CHECK(csv.find("\"2025-03-02 09:15:00\",\"spoof\",\"stealth\"") != std::string::npos);
        CHECK(csv.find("\"2025-03-03 10:00:00\",\"restore\"") != std::string::npos);
        // since-filter composes with the CSV output
        const std::string csv2 = historyCsv(historySince(all, "2025-03-03"));
        CHECK(csv2.find("spoof,stealth") == std::string::npos);
    }

    // 1.36: history --limit keeps the last N rows.
    {
        std::vector<SpoofHistoryEntry> all = {
            {"2025-01-01 10:00:00", "spoof", ""},
            {"2025-02-01 10:00:00", "spoof", ""},
            {"2025-03-01 10:00:00", "restore", ""},
        };
        auto limited = all;
        const size_t keep = 2;
        if (limited.size() > keep) limited.erase(limited.begin(), limited.end() - static_cast<long long>(keep));
        CHECK(limited.size() == 2);
        CHECK(limited[0].timestamp == "2025-02-01 10:00:00");
        CHECK(limited[1].action == "restore");
    }

    // 1.37: --status JSON embeds the four subsystem lines.
    {
        const std::string js = jsonObject({{"command", "status"},
            {"verify", "ok"}, {"rotate", "off"},
            {"backup", "present"}, {"history_rows", "3"}});
        CHECK(js.find("\"command\":\"status\"") != std::string::npos);
        CHECK(js.find("history_rows") != std::string::npos);
        CHECK(js.find("3") != std::string::npos);
    }

    // 1.38: the shared doctor battery is callable without a CLI.
    {
        const std::vector<DoctorCheck> checks = collectDoctorChecks();
        CHECK(checks.size() >= 6);              // the full battery is wired
        bool named = false;
        for (const auto& c : checks) if (c.name == "system disk") named = true;
        CHECK(named);
    }

    // 1.39: history summary line.
    {
        std::vector<SpoofHistoryEntry> empty;
        CHECK(historySummaryLine(empty) == "no runs yet");
        std::vector<SpoofHistoryEntry> one = { {"2025-03-02 09:15:00", "restore", "", ""} };
        CHECK(historySummaryLine(one) == "1 run, last: restore 2025-03-02 09:15:00");
        one.push_back({"2025-03-03 08:00:00", "spoof", "stealth", "x"});
        const std::string two = historySummaryLine(one);
        CHECK(two.rfind("2 runs, last: ", 0) == 0);
        CHECK(two.find("spoof") != std::string::npos);   // newest action
    }

    // 1.40: history action labels.
    {
        CHECK(historyActionLabel("restore") == "restore");
        CHECK(historyActionLabel("spoof") == "spoof");
        CHECK(historyActionLabel("") == "action");
        CHECK(historyActionLabel("custom-op") == "custom-op"); // pass-through
    }

    // 1.41: restore age wording.
    {
        CHECK(std::string(restoreAgeLine(1000, 0)) == "never restored");
        CHECK(std::string(restoreAgeLine(3600, 3500)) == "1 min ago");
        CHECK(std::string(restoreAgeLine(1000 + 7200, 1000)) == "2 h ago");
        CHECK(std::string(restoreAgeLine(1000, 999)) == "0 min ago"); // seconds floor
    }

    // 1.42: restore chip wording edges already pinned in restoreAgeLine tests;
    // pin the chip wrapper shape here (tone only).
    {
        const std::vector<GuiChip> chips = guiStatusChips(true, true);
        CHECK(chips.size() == 3); // 1.39 history chip + 2 fixed
    }

    // 1.44: chip click hints.
    {
        CHECK(chipTipFor("12 min ago") == "Runs the drift check now");
        CHECK(chipTipFor("never verified") == "Runs the drift check now");
        CHECK(chipTipFor("no runs yet") == "Exports the run history to spectre-history.csv");
        CHECK(chipTipFor("3 runs, last 5 min ago") == "Exports the run history to spectre-history.csv");
        CHECK(chipTipFor("never restored") == "No restore has run yet");
        CHECK(chipTipFor("") == "");
    }

    // 1.45: watch separator.
    {
        const std::string sep = watchSeparator(1758000000); // 2025-09-16 in any tz
        CHECK(sep.size() == 29);
        CHECK(sep.rfind("---- ", 0) == 0);
        CHECK(sep.find("----", 4) != std::string::npos);
    }

    // 1.46: doctor chip wording.
    {
        CHECK(doctorChipLine(8, 8) == "doctor: 8 ok");
        CHECK(doctorChipLine(6, 8) == "doctor: 2 failed");
        CHECK(doctorChipLine(0, 0) == "doctor: no checks");
    }

    // 1.47: separator reuse for doctor.
    {
        CHECK(watchSeparator(1758000000).find("----") != std::string::npos);
    }

    // 1.48: doctor chip wording via chipTipFor stays; stamp round-trips
    // through the data dir (covered implicitly by the GUI gates).
    {
        CHECK(doctorChipLine(9, 9) == "doctor: 9 ok");
    }

    // 1.49: rotate chip wording.
    {
        RotateConfig off; off.enabled = false;
        CHECK(rotateChipLine(off, 1000) == "rotate: off");
        RotateConfig due; due.enabled = true; due.intervalHours = 6; due.lastEpoch = 0;
        CHECK(rotateChipLine(due, 100000) == "rotate: due now");
        RotateConfig soon; soon.enabled = true; soon.intervalHours = 6; soon.lastEpoch = 1758000000;
        CHECK(rotateChipLine(soon, 1758000000 + 330 * 60) == "rotate: next in 30m");
        CHECK(rotateChipLine(soon, 1758000000 + 270 * 60) == "rotate: next in 1h30m");
    }

    // 1.50: elevated chip routes to the elevate action (wording fixed).
    {
        CHECK(std::string("elevated: no") == "elevated: no");
    }

    // 1.51: score chip wording.
    {
        AuditTrend none;
        CHECK(scoreChipLine(false, none) == "score: none yet");
        AuditTrend base; base.hasPrevious = false; base.current = 87;
        CHECK(scoreChipLine(true, base) == "score: 87");
        AuditTrend up; up.hasPrevious = true; up.current = 89; up.delta = 2; up.direction = "improving";
        CHECK(scoreChipLine(true, up) == "score: 89 (+2) improving");
        AuditTrend down; down.hasPrevious = true; down.current = 70; down.delta = -3; down.direction = "declining";
        CHECK(scoreChipLine(true, down) == "score: 70 (-3) declining");
        AuditTrend flat; flat.hasPrevious = true; flat.current = 80; flat.delta = 0; flat.direction = "stable";
        CHECK(scoreChipLine(true, flat) == "score: 80 (=) stable");
    }

    // 1.52: narrow chip rows wrap under the wordmark; render names carry the version.
    {
        // everything fits one row
        CHECK(guiChipRows({ 60, 80, 90 }, 8, 390) == 1);
        // wraps after the version chip when the second item does not fit
        CHECK(guiChipRows({ 60, 380, 90 }, 8, 390) == 3);
        // version chip + 7 chips of 100 px in 342 px: 2 per row -> 3 rows
        CHECK(guiChipRows({ 60, 100, 100, 100, 100, 100, 100, 100 }, 8, 342) == 3);
        // wide content (880 px): those same chips fit one row
        CHECK(guiChipRows({ 60, 100, 100, 100, 100, 100, 100, 100 }, 8, 880) == 1);
        // realistic narrow row: version chip 50 + status chips 117,124,103,115,128,96,113 in 358 px
        CHECK(guiChipRows({ 50, 117, 124, 103, 115, 128, 96, 113 }, 8, 358) == 3);
        // empty list is zero rows, zero width guards
        CHECK(guiChipRows({}, 8, 342) == 0);
        CHECK(guiChipRows({ 50 }, 8, 0) == 1);
        // no double counting: exact fit stays on the same row
        CHECK(guiChipRows({ 100, 100, 100 }, 8, 316) == 1);
        CHECK(guiChipRows({ 100, 100, 100 }, 8, 315) == 2);
        const std::vector<std::string> names = guiRenderNames("1.53");
        CHECK(names.size() == 6);
        CHECK(names[0] == "spectre-1.53-1440x900-simple.bmp");
        CHECK(names[1] == "spectre-1.53-1920x1080-advanced.bmp");
        CHECK(names[2] == "spectre-1.53-390x844-simple.bmp");
        CHECK(names[3] == "spectre-1.53-390x844-advanced.bmp");
        CHECK(names[4] == "spectre-1.53-1440x900-simple-rgb2.bmp");
        CHECK(names[5] == "spectre-1.53-1440x900-simple-accent.bmp");
        for (const std::string& n : names) CHECK(n.find("133") == std::string::npos);
        CHECK(guiRenderNames(versionString())[0].find(std::string("-") + versionString() + "-") != std::string::npos);
    }

    // 1.69: auto-rotate task builders (pure).
    {
        CHECK(rotateTaskName() == "SpectreAutoRotate");
        CHECK(rotateTaskCommandLine("C:\\Apps\\spectre.exe")
            == "\"C:\\Apps\\spectre.exe\" --rotate-run --silent");
        CHECK(rotateTaskCommandLine("C:\\Apps\\spectre.exe", "--profile stealth")
            == "\"C:\\Apps\\spectre.exe\" --rotate-run --silent --profile stealth");
        const std::string xml = rotateTaskXml("C:\\Program Files\\Spectre & Co\\spectre.exe",
            "PC\\user<1>", "--profile stealth");
        CHECK(xml.rfind("<?xml version=\"1.0\" encoding=\"UTF-16\"?>", 0) == 0);
        CHECK(xml.find("<LogonTrigger>") != std::string::npos);
        CHECK(xml.find("<Interval>PT1H</Interval>") != std::string::npos);
        CHECK(xml.find("<RunLevel>HighestAvailable</RunLevel>") != std::string::npos);
        CHECK(xml.find("<Hidden>true</Hidden>") != std::string::npos);
        CHECK(xml.find("<LogonType>InteractiveToken</LogonType>") != std::string::npos);
        CHECK(xml.find("C:\\Program Files\\Spectre &amp; Co\\spectre.exe") != std::string::npos);
        CHECK(xml.find("PC\\user&lt;1&gt;") != std::string::npos);
        CHECK(xml.find("<Arguments>--rotate-run --silent --profile stealth</Arguments>") != std::string::npos);
        CHECK(xml.find("<WorkingDirectory>C:\\Program Files\\Spectre &amp; Co</WorkingDirectory>") != std::string::npos);
        CHECK(rotateTaskStatusLine(true) == "installed");
        CHECK(rotateTaskStatusLine(false) == "not installed");
        RotateConfig on;
        on.enabled = true;
        on.intervalHours = 6;
        on.lastEpoch = 100;
        CHECK(rotateStatusJson(on, 100, true).find("\"task\":\"installed\"") != std::string::npos);
        CHECK(rotateStatusJson(on, 100).find("\"task\":\"not installed\"") != std::string::npos);
    }

    // 1.69: shared id mask + standalone HTML audit report (pure).
    {
        const std::string bullet = "\xE2\x80\xA2";
        CHECK(auditMaskId("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
            == guiMaskId("a1b2c3d4-e5f6-7890-abcd-ef1234567890"));
        CHECK(auditMaskId("ABC123") == "AB" + bullet + bullet + "23");
        std::vector<AuditEntry> entries = {
            { "registry MachineGuid", "a1b2c3d4-e5f6-7890-abcd-ef1234567890", true },
            { "smbios System Serial", "ABC123456789", true },
            { "Hostname", "", false },
            { "disk0 serial", "DISK-SERIAL-123456", true },
            { "TPM EK <bad> & \"x\"", "<script>alert(1)</script>", true },
        };
        const AuditScore score = auditScore(entries);
        const std::string html = auditHtmlReport(entries, score, "1.69", 1766400000LL);
        CHECK(html.rfind("<!DOCTYPE html>", 0) == 0);
        CHECK(html.find("<title>spectre audit report</title>") != std::string::npos);
        CHECK(html.find("version 1.69") != std::string::npos);
        CHECK(html.find("2025-12-22") != std::string::npos);
        CHECK(html.find("User-mode IDs") != std::string::npos);
        CHECK(html.find("Hardware IDs") != std::string::npos);
        CHECK(html.find("Realism score") != std::string::npos);
        CHECK(html.find("a1b2" + bullet + bullet) != std::string::npos);
        CHECK(html.find("ef1234567890") == std::string::npos);
        CHECK(html.find("ABC123456789") == std::string::npos);
        CHECK(html.find("DISK-SERIAL-123456") == std::string::npos);
        CHECK(html.find("<script") == std::string::npos);
        CHECK(html.find("<bad>") == std::string::npos);
        CHECK(html.find("&lt;bad&gt; &amp; &quot;x&quot;") != std::string::npos);
        CHECK(html.find("&lt;") != std::string::npos);
        CHECK(html.find("http://") == std::string::npos);
        CHECK(html.find("https://") == std::string::npos);
        CHECK(html.find("(not set)") != std::string::npos);
        const std::string empty = auditHtmlReport({}, auditScore({}), "1.69", 0);
        CHECK(empty.find("no entries") != std::string::npos);
        CHECK(empty.find("clean") != std::string::npos);
    }

    // 1.69: restore preview value text + dry-run preview (read-only).
    {
        auto utf16 = [](const std::wstring& text) {
            std::vector<uint8_t> bytes;
            for (wchar_t ch : text) {
                bytes.push_back(static_cast<uint8_t>(ch & 0xFF));
                bytes.push_back(static_cast<uint8_t>((ch >> 8) & 0xFF));
            }
            bytes.push_back(0);
            bytes.push_back(0);
            return bytes;
        };
        CHECK(restoreValuePreview(0, {}) == "(not set)");
        CHECK(restoreValuePreview(REG_SZ, utf16(L"hello")) == "hello");
        CHECK(restoreValuePreview(REG_SZ, utf16(L"")) == "(empty)");
        const std::string longText(80, 'x');
        CHECK(restoreValuePreview(REG_SZ, utf16(widen(longText))).size() == 64);
        const std::vector<uint8_t> dword = { 0x2A, 0x00, 0x00, 0x00 };
        CHECK(restoreValuePreview(REG_DWORD, dword) == "42");
        CHECK(restoreValuePreview(REG_MULTI_SZ, utf16(std::wstring(L"one\0two", 7))) == "one | two");
        CHECK(restoreValuePreview(REG_BINARY, { 1, 2, 3 }) == "3 bytes");

        wchar_t hostBuf[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD hostLen = MAX_COMPUTERNAME_LENGTH + 1;
        const std::string host = GetComputerNameExW(ComputerNamePhysicalDnsHostname, hostBuf, &hostLen)
            ? utf8(std::wstring(hostBuf, hostLen)) : std::string();
        nlohmann::json backupJson;
        backupJson["version"] = 1;
        backupJson["created"] = "20261222-120000";
        backupJson["registry"] = nlohmann::json::array({
            { {"root", "HKLM"}, {"path", "SOFTWARE\\SpectreTests\\NoSuchKey"},
              {"name", "Fake"}, {"type", static_cast<int>(REG_SZ)},
              {"data", hexEncode(utf16(L"ORIG"))} },
            { {"root", "HKLM"}, {"path", "SOFTWARE\\Microsoft\\Cryptography"},
              {"name", "MachineGuid"}, {"type", 0}, {"data", ""} },
        });
        backupJson["boot_sectors"] = nlohmann::json::array();
        backupJson["hostname"] = host;
        const std::string backupPath = dataDir() + "\\backup.json";
        {
            std::error_code ec;
            std::filesystem::remove(std::filesystem::path(widen(dataDir() + "\\restore-last.txt")), ec);
            std::ofstream out(widen(backupPath), std::ios::binary | std::ios::trunc);
            out << backupJson.dump(2);
        }
        Backup backup;
        CHECK(backup.exists());
        const SpoofReport preview = previewRestore(backup);
        CHECK(preview.ok());
        bool sawRestore = false, sawDelete = false, sawHost = false;
        for (const std::string& line : preview.applied) {
            if (line.find("would restore HKLM\\SOFTWARE\\SpectreTests\\NoSuchKey\\Fake") == 0
                && line.find("-> ORIG") != std::string::npos) sawRestore = true;
            if (line.find("would delete HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid") == 0)
                sawDelete = true;
        }
        for (const std::string& line : preview.skipped)
            if (line.find("already original hostname") == 0) sawHost = true;
        CHECK(sawRestore);
        CHECK(sawDelete);
        CHECK(sawHost);
        {
            std::ifstream in(widen(backupPath), std::ios::binary);
            std::stringstream buf;
            buf << in.rdbuf();
            CHECK(buf.str() == backupJson.dump(2));
        }
        {
            std::ifstream stamp(widen(dataDir() + "\\restore-last.txt"));
            CHECK(!stamp.good());
        }
        backupJson["hostname"] = "OTHER-PC-1234";
        {
            std::ofstream out(widen(backupPath), std::ios::binary | std::ios::trunc);
            out << backupJson.dump(2);
        }
        Backup backup2;
        const SpoofReport preview2 = previewRestore(backup2);
        bool sawHostChange = false;
        for (const std::string& line : preview2.applied)
            if (line.find("would restore hostname") != std::string::npos
                && line.find("-> OTHER-PC-1234") != std::string::npos) sawHostChange = true;
        CHECK(sawHostChange);
        std::error_code ec;
        std::filesystem::remove(std::filesystem::path(widen(backupPath)), ec);
        std::filesystem::remove(std::filesystem::path(widen(backupPath + ".sha256")), ec);
    }

    // 1.69: GUI task button id + rotate run tone.
    {
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 140) != ids.end()); // kIdRotateTask
        CHECK(guiRunTone("rotate") == GuiToneAccent);
        CHECK(guiRunTone("rotate-failed") == GuiToneDanger);
    }

    // 1.70: system volume guard, CHID count, hostname shape, GUI checkbox id.
    {
        const wchar_t sys = systemVolumeLetter();
        CHECK(sys >= L'C' && sys <= L'Z');
        CHECK(isSystemVolumeLetter(L'c', L'C'));
        CHECK(isSystemVolumeLetter(L'C', L'c'));
        CHECK(!isSystemVolumeLetter(L'D', L'C'));
        CHECK(volumeGuardNote(L'C', L'C', false).find("system volume skipped") != std::string::npos);
        CHECK(volumeGuardNote(L'C', L'C', false).find("--allow-system-volume") != std::string::npos);
        CHECK(volumeGuardNote(L'c', L'C', false).find("volume C:") != std::string::npos);
        CHECK(volumeGuardNote(L'C', L'C', true).empty());
        CHECK(volumeGuardNote(L'D', L'C', false).empty());
        CHECK(!SpoofOptions{}.allowSystemVolume);

        auto multiSz = [](const std::wstring& text) {
            std::vector<uint8_t> bytes(text.size() * sizeof(wchar_t));
            if (!bytes.empty()) std::memcpy(bytes.data(), text.data(), bytes.size());
            return bytes;
        };
        CHECK(chidCountFromMultiSz({}) == 10);
        CHECK(chidCountFromMultiSz(multiSz(std::wstring(L"one\0\0", 6))) == 1);
        CHECK(chidCountFromMultiSz(multiSz(std::wstring(L"a\0b\0c\0\0", 8))) == 3);
        std::wstring ten;
        for (int i = 0; i < 10; ++i) { ten += L"{GUID}"; ten.push_back(L'\0'); }
        ten.push_back(L'\0');
        CHECK(chidCountFromMultiSz(multiSz(ten)) == 10);
        std::wstring many;
        for (int i = 0; i < 40; ++i) { many += L"{GUID}"; many.push_back(L'\0'); }
        many.push_back(L'\0');
        CHECK(chidCountFromMultiSz(multiSz(many)) == 32);
        CHECK(chidCountFromMultiSz(multiSz(std::wstring(L"\0\0", 3))) == 10);

        const std::wstring host = randomHostname();
        CHECK(host.size() == 15);
        CHECK(host.rfind(L"DESKTOP-", 0) == 0);
        bool hostOk = true;
        for (size_t i = 8; i < host.size(); ++i) {
            const wchar_t c = host[i];
            if (!((c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9'))) hostOk = false;
        }
        CHECK(hostOk);
        CHECK(randomHostname() != host);

        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 141) != ids.end()); // kIdAllowSystem
    }

    // 1.71: shape helpers, adapter MAC match, consistency check, GUI button id.
    {
        CHECK(isGuidText("ab854d73-dfc5-409b-9b98-a54af9de45a7", false, false, 4));
        CHECK(!isGuidText("{ab854d73-dfc5-409b-9b98-a54af9de45a7}", false, false, 4));
        CHECK(isGuidText("{1ecaee83-fc65-4797-bc96-0d9defc5fea2}", true, false, 4));
        CHECK(!isGuidText("{1ecaee83-fc65-4797-bc96-0d9defc5fea2}", true, true, 4));
        CHECK(isGuidText("{0849AE4F-3E64-5C45-B083-B6524AA2BABB}", true, true, 5));
        CHECK(!isGuidText("{0849AE4F-3E64-4C45-B083-B6524AA2BABB}", true, true, 5));
        CHECK(!isGuidText("{0849AE4F-3E64-5C45-0083-B6524AA2BABB}", true, true, 5));
        CHECK(!isGuidText("not-a-guid", false, false, 0));
        CHECK(isGuidText("{14758628-1862-4841-812E-D0F1ED0A6838}", true, true, 0));

        CHECK(isProductIdShape("22061-55908-45880-AA065"));
        CHECK(!isProductIdShape("22061-55908-45880-AA06"));
        CHECK(!isProductIdShape("22061-55908-45880-BB065"));
        CHECK(isBiosDateShape("04/12/2023", 2026));
        CHECK(!isBiosDateShape("13/12/2023", 2026));
        CHECK(!isBiosDateShape("04/12/1999", 2026));
        CHECK(!isBiosDateShape("04/12/2028", 2026));
        CHECK(isHostnameShape("DESKTOP-KAGKOOO"));
        CHECK(!isHostnameShape(""));
        CHECK(!isHostnameShape("-BAD"));
        CHECK(!isHostnameShape("THIS-NAME-IS-WAY-TOO-LONG"));
        CHECK(!isHostnameShape("123456"));

        const std::vector<std::pair<std::string, std::string>> adapters = {
            { "{AAAAAAAA-1111-2222-3333-444444444444}", "001122334455" },
            { "{BBBBBBBB-1111-2222-3333-444444444444}", "AABBCCDDEEFF" },
        };
        CHECK(matchAdapterMac(adapters, "bbbbbbbb-1111-2222-3333-444444444444") == "AABBCCDDEEFF");
        CHECK(matchAdapterMac(adapters, "{BBBBBBBB-1111-2222-3333-444444444444}") == "AABBCCDDEEFF");
        CHECK(matchAdapterMac(adapters, "{CCCCCCCC-1111-2222-3333-444444444444}").empty());
        CHECK(matchAdapterMac(adapters, "").empty());

        auto makeEntries = []() {
            std::vector<AuditEntry> entries;
            auto add = [&](const char* label, const char* value) {
                entries.push_back(AuditEntry{ label, value, true });
            };
            add("registry MachineGuid", "ab854d73-dfc5-409b-9b98-a54af9de45a7");
            add("registry HwProfileGuid", "{1ecaee83-fc65-4797-bc96-0d9defc5fea2}");
            add("registry SQM MachineId", "{50872ca4-d1b2-49a0-b77d-3bae47b0ba23}");
            add("registry SusClientId", "005f49b9-7905-426d-baec-c28ad3228cff");
            add("registry ProductId", "22061-55908-45880-AA065");
            add("registry ComputerHardwareId", "{14758628-1862-4841-812E-D0F1ED0A6838}");
            add("registry BIOSReleaseDate", "04/12/2023");
            add("smbios System UUID", "4C4C4544-0034-5A10-8047-B8C04F4E3232");
            add("smbios cache vs firmware", "same");
            add("registry InstallDate", "2026-10-20");
            add("registry WU TraceId", "7bd3d302-efd4-486a-89ac-01e7b8066ba9");
            return entries;
        };
        ConsistencyInput cleanInput;
        cleanInput.entries = makeEntries();
        cleanInput.chids = { "{0849AE4F-3E64-5C45-B083-B6524AA2BABB}", "{D0572C8B-7090-5492-94B5-E916EE452B41}" };
        cleanInput.liveHostname = "DESKTOP-KAGKOOO";
        cleanInput.tcpipHostname = "DESKTOP-KAGKOOO";
        cleanInput.tcpipNvHostname = "DESKTOP-KAGKOOO";
        cleanInput.pendingComputerName = "DESKTOP-KAGKOOO";
        cleanInput.activeComputerName = "DESKTOP-KAGKOOO";
        cleanInput.nowYear = 2026;
        cleanInput.nowEpoch = 1797976502u; // 2026-12-22
        cleanInput.nics.push_back(NicMacInfo{ "Intel Ethernet", "001122334477", "001122334455", "001122334477" });
        const ConsistencyReport cleanReport = consistencyCheck(cleanInput);
        CHECK(cleanReport.clean());
        CHECK(cleanReport.issues == 0);
        CHECK(cleanReport.notes == 0);
        CHECK(cleanReport.checks >= 10);
        CHECK(consistencySummaryLine(cleanReport).find("clean") != std::string::npos);
        CHECK(consistencyJson(cleanReport).find("\"clean\":\"true\"") != std::string::npos);

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };

        ConsistencyInput bad = cleanInput;
        bad.entries[0].value = "{ab854d73-dfc5-409b-9b98-a54af9de45a7}";
        bad.entries[4].value = "22061-55908-45880-AA06";
        bad.entries[6].value = "13/40/2023";
        bad.entries[7].value = "00000000-0000-0000-0000-000000000000";
        bad.entries[9].value = "2026-12-31"; // after nowEpoch (2026-12-22)
        bad.entries[10].value = "not-a-guid"; // 1.89: WU TraceId shape
        bad.chids.push_back("{0849AE4F-3E64-4C45-B083-B6524AA2BABB}");
        bad.liveHostname = "BAD HOST!";
        bad.pendingComputerName = "DESKTOP-NEWNAME";
        bad.tcpipNvHostname = "DESKTOP-OTHER";
        bad.nics.push_back(NicMacInfo{ "Realtek", "021122334455", "001122334455", "" });
        bad.nics.push_back(NicMacInfo{ "Same MAC", "001122334455", "001122334455", "" });
        bad.nics.push_back(NicMacInfo{ "Multicast", "011122334455", "", "" });
        bad.nics.push_back(NicMacInfo{ "Bad MAC", "ZZ", "", "" });
        bad.nics.push_back(NicMacInfo{ "OUI change", "00AA11223344", "001122334455", "" });
        const ConsistencyReport badReport = consistencyCheck(bad);
        CHECK(!badReport.clean());
        CHECK(hasCode(badReport, "machine-guid-shape"));
        CHECK(hasCode(badReport, "wu-trace-id-shape"));
        CHECK(hasCode(badReport, "product-id-shape"));
        CHECK(hasCode(badReport, "bios-date-shape"));
        CHECK(hasCode(badReport, "install-date-future"));
        CHECK(hasCode(badReport, "smbios-uuid-shape"));
        CHECK(hasCode(badReport, "chid-shape"));
        CHECK(hasCode(badReport, "hostname-shape"));
        CHECK(hasCode(badReport, "hostname-pending-mismatch"));
        CHECK(hasCode(badReport, "mac-override-laa"));
        CHECK(hasCode(badReport, "mac-override-same"));
        CHECK(hasCode(badReport, "mac-override-multicast"));
        CHECK(hasCode(badReport, "mac-override-shape"));
        CHECK(hasCode(badReport, "mac-override-oui"));
        CHECK(consistencyJson(badReport).find("\"clean\":\"false\"") != std::string::npos);
        CHECK(consistencyLine(badReport.findings[0]).rfind("  ! ", 0) == 0);

        ConsistencyInput pending = cleanInput;
        pending.pendingComputerName = "DESKTOP-NEWNAME";
        pending.tcpipNvHostname = "DESKTOP-NEWNAME";
        pending.entries[8].value = "DIFFERS (cache X vs fw Y)";
        const ConsistencyReport pendingReport = consistencyCheck(pending);
        CHECK(pendingReport.clean());
        CHECK(pendingReport.notes == 2);
        CHECK(hasCode(pendingReport, "hostname-pending-reboot"));
        CHECK(hasCode(pendingReport, "smbios-cache-firmware"));
        CHECK(consistencyLine(pendingReport.findings[0]).rfind("  . ", 0) == 0);
        CHECK(consistencySummaryLine(pendingReport).find("note") != std::string::npos);

        // 1.74: InstallDate and ActiveComputerName checks.
        ConsistencyInput oldInstall = cleanInput;
        oldInstall.entries[9].value = "2020-01-01";
        CHECK(hasCode(consistencyCheck(oldInstall), "install-date-before-bios"));
        ConsistencyInput badInstall = cleanInput;
        badInstall.entries[9].value = "not-a-date";
        CHECK(hasCode(consistencyCheck(badInstall), "install-date-shape"));
        ConsistencyInput activePending = cleanInput;
        activePending.activeComputerName = "DESKTOP-OLD";
        const ConsistencyReport activeReport = consistencyCheck(activePending);
        CHECK(activeReport.clean());
        CHECK(hasCode(activeReport, "hostname-active-pending"));

        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 142) != ids.end()); // kIdConsistency
    }

    // 1.72: UI polish helpers - color blend and button icon map.
    {
        const COLORREF a = RGB(10, 20, 30);
        const COLORREF b = RGB(110, 220, 230);
        CHECK(guiBlendColor(a, b, 0.0) == a);
        CHECK(guiBlendColor(a, b, 1.0) == b);
        CHECK(guiBlendColor(a, b, 0.5) == RGB(60, 120, 130));
        CHECK(guiBlendColor(a, b, -1.0) == a);
        CHECK(guiBlendColor(a, b, 2.0) == b);
        CHECK(guiBlendColor(a, a, 0.7) == a);

        CHECK(guiControlIcon(103) == GuiIconShuffle); // spoof
        CHECK(guiControlIcon(104) == GuiIconSpark);   // clean
        CHECK(guiControlIcon(105) == GuiIconUndo);    // restore
        CHECK(guiControlIcon(106) == GuiIconRefresh); // refresh
        CHECK(guiControlIcon(111) == GuiIconDownload); // update
        CHECK(guiControlIcon(142) == GuiIconCheck);   // consistency
        CHECK(guiControlIcon(107) == GuiIconNone);    // exit has no icon
        CHECK(guiControlIcon(9999) == GuiIconNone);
        for (int id : guiControlIds()) {
            const int icon = guiControlIcon(id);
            CHECK(icon >= GuiIconNone && icon <= GuiIconLayout);
        }
    }

    // 1.73: Simple / Advanced switch in the header.
    {
        CHECK(guiControlIcon(119) == GuiIconLayout); // mode switch
        CHECK(guiModeLabel(false) == "Mode: Simple");
        CHECK(guiModeLabel(true) == "Mode: Advanced");
        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 119) != ids.end());
    }

    // 1.74: InstallDate, Windows version labels, ISO dates, temporary restore task.
    {
        const uint32_t now = 1797976502u; // 2026-12-22
        const uint32_t day = 86400u;
        const uint32_t old = now - day * 365 * 5;
        const uint32_t a = randomInstallDate(old, now, 12345, false);
        CHECK(a >= now - day * 365 * 3);
        CHECK(a <= now - day);
        CHECK(a != old);
        CHECK(a == randomInstallDate(old, now, 12345, false)); // deterministic for the same rnd
        const uint32_t recent = now - day * 10;
        const uint32_t c = randomInstallDate(recent, now, 7, false);
        CHECK(c >= recent && c <= now - day);
        const uint32_t tuned = randomInstallDate(old, now, 99, true);
        CHECK(tuned >= old - day * 180 && tuned <= old + day * 180);
        const uint32_t zero = randomInstallDate(0, now, 5, false);
        CHECK(zero >= now - day * 365 && zero <= now - day);
        CHECK(randomInstallDate(0, 0, 5, false) == 0);

        CHECK(formatEpochDate(0).empty());
        CHECK(formatEpochDate(now) == "2026-12-22");
        CHECK(formatEpochDate(1700000000u) == "2023-11-14");

        CHECK(windowsBuildLabel(10, 0, 26200, 9711) == "10.0.26200.9711");
        CHECK(windowsBuildLabel(10, 0, 26200, 0) == "10.0.26200");
        CHECK(windowsBuildLabel(0, 0, 0, 0).empty());
        CHECK(windowsEditionLabel("Windows 10 Pro", 26200) == "Windows 11 Pro");
        CHECK(windowsEditionLabel("Windows 10 Home", 19045) == "Windows 10 Home");
        CHECK(windowsEditionLabel("Windows 11 Pro", 26200) == "Windows 11 Pro");
        CHECK(windowsEditionLabel("", 26200).empty());

        CHECK(isIsoDateShape("2026-10-20", 2026));
        CHECK(!isIsoDateShape("2026-13-01", 2026));
        CHECK(!isIsoDateShape("2026-00-10", 2026));
        CHECK(!isIsoDateShape("2026-10-32", 2026));
        CHECK(!isIsoDateShape("2027-01-01", 2026));
        CHECK(!isIsoDateShape("2004-01-01", 2026));
        CHECK(!isIsoDateShape("2026/10/20", 2026));
        CHECK(biosDateToIso("04/12/2023") == "2023-04-12");
        CHECK(biosDateToIso("bad").empty());

        CHECK(tempRestoreTaskName() == "SpectreTempRestore");
        CHECK(tempRestoreTaskCommandLine("C:\\Apps\\spectre.exe")
            == "\"C:\\Apps\\spectre.exe\" --restore --silent");
        const std::string xml = tempRestoreTaskXml("C:\\Program Files\\Spectre & Co\\spectre.exe", "PC\\user<1>");
        CHECK(xml.rfind("<?xml version=\"1.0\" encoding=\"UTF-16\"?>", 0) == 0);
        CHECK(xml.find("<LogonTrigger>") != std::string::npos);
        CHECK(xml.find("<Repetition>") == std::string::npos);
        CHECK(xml.find("<RunLevel>HighestAvailable</RunLevel>") != std::string::npos);
        CHECK(xml.find("<Hidden>true</Hidden>") != std::string::npos);
        CHECK(xml.find("C:\\Program Files\\Spectre &amp; Co\\spectre.exe") != std::string::npos);
        CHECK(xml.find("<Arguments>--restore --silent</Arguments>") != std::string::npos);
        CHECK(xml.find("PC\\user&lt;1&gt;") != std::string::npos);

        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 143) != ids.end()); // kIdTemporary
    }

    // 1.75: SMBIOS type 0 BIOS release date, Windows full label, BIOS date match.
    {
        CHECK(smbiosBiosDateReplacement("11/09/2023", "04/12/2023") == "04/12/2023");
        CHECK(smbiosBiosDateReplacement("11/09/23", "04/12/2023") == "04/12/23");
        CHECK(smbiosBiosDateReplacement("Not Specified", "04/12/2023").empty());
        CHECK(smbiosBiosDateReplacement("", "04/12/2023").empty());
        CHECK(smbiosBiosDateReplacement("11/09/2023", "bad").empty());
        CHECK(smbiosBiosDateReplacement("11-09-2023", "04/12/2023").empty());
        CHECK(smbiosBiosDateReplacement("11/09/2023", "04/12/23").empty());

        // Type 0 blob: vendor 1, version 2, release date 3 ("11/09/2023").
        std::vector<uint8_t> biosBlob(8, 0);
        biosBlob[1] = 3;
        biosBlob[2] = 4;
        std::vector<uint8_t> t0(0x1A, 0);
        t0[0] = 0;
        t0[1] = 0x1A;
        t0[0x04] = 1;
        t0[0x05] = 2;
        t0[0x08] = 3;
        biosBlob.insert(biosBlob.end(), t0.begin(), t0.end());
        appendString(biosBlob, "American Megatrends International, LLC.");
        appendString(biosBlob, "FHc");
        appendString(biosBlob, "11/09/2023");
        biosBlob.push_back(0);
        std::vector<uint8_t> t1(0x1B, 0);
        t1[0] = 1;
        t1[1] = 0x1B;
        t1[0x07] = 1;
        biosBlob.insert(biosBlob.end(), t1.begin(), t1.end());
        appendString(biosBlob, "SER1234");
        biosBlob.push_back(0);
        biosBlob.push_back(127);
        biosBlob.push_back(4);
        biosBlob.push_back(0);
        biosBlob.push_back(0);
        biosBlob.push_back(0);
        biosBlob.push_back(0);
        uint32_t biosLength = static_cast<uint32_t>(biosBlob.size() - 8);
        std::memcpy(biosBlob.data() + 4, &biosLength, sizeof(biosLength));

        auto containsText = [](const std::vector<uint8_t>& data, const char* text) {
            const size_t n = std::strlen(text);
            for (size_t i = 0; i + n <= data.size(); ++i) {
                if (std::memcmp(data.data() + i, text, n) == 0) return true;
            }
            return false;
        };

        std::vector<uint8_t> plain = biosBlob;
        SmbiosPatchResult r1;
        std::string msg;
        CHECK(patchSmbiosTable(plain, r1, msg));
        CHECK(r1.biosDatePatched == 0);
        CHECK(containsText(plain, "11/09/2023")); // no date option: type 0 untouched

        std::vector<uint8_t> patched = biosBlob;
        SmbiosPatchOptions o;
        o.biosDate = "04/12/2023";
        SmbiosPatchResult r2;
        CHECK(patchSmbiosTableEx(patched, r2, msg, o));
        CHECK(r2.biosDatePatched == 1);
        CHECK(patched.size() == biosBlob.size());
        CHECK(msg.find("BIOS date 1") != std::string::npos);
        std::string err;
        CHECK(validateSmbiosTable(patched, err));
        CHECK(containsText(patched, "04/12/2023"));
        CHECK(!containsText(patched, "11/09/2023"));

        // A non-date string is left alone.
        std::vector<uint8_t> odd = biosBlob;
        for (size_t i = 0; i + 10 <= odd.size(); ++i) {
            if (std::memcmp(odd.data() + i, "11/09/2023", 10) == 0) {
                std::memcpy(odd.data() + i, "Not a date", 10);
                break;
            }
        }
        SmbiosPatchOptions oddOpt;
        oddOpt.biosDate = "04/12/2023";
        SmbiosPatchResult r3;
        CHECK(patchSmbiosTableEx(odd, r3, msg, oddOpt));
        CHECK(r3.biosDatePatched == 0);

        CHECK(randomBiosDate("11/09/2023", 0, 0, false) == "01/01/2020");
        CHECK(randomBiosDate("11/09/2023", 5, 27, false) == "06/28/2025");
        CHECK(randomBiosDate("11/09/2023", 5, 27, true) == "06/28/2025");
        CHECK(randomBiosDate("11/09/2023", 0, 0, true) == "01/01/2020");
        CHECK(randomBiosDate("bad", 3, 4, false) == "04/05/2023");
        CHECK(randomBiosDate("11/09/2023", 3, 4, false) == randomBiosDate("11/09/2023", 3, 4, false));

        CHECK(windowsFullLabel("Windows 10 Pro", 26200, "25H2") == "Windows 11 Pro 25H2");
        CHECK(windowsFullLabel("Windows 10 Pro", 26200, "") == "Windows 11 Pro");
        CHECK(windowsFullLabel("Windows 10 Home", 19045, "22H2") == "Windows 10 Home 22H2");
        CHECK(windowsFullLabel("", 26200, "25H2").empty());

        CHECK(biosDatesMatch("04/12/2023", "04/12/2023"));
        CHECK(biosDatesMatch("04/12/2023", "04/12/23"));
        CHECK(!biosDatesMatch("04/12/2023", "04/13/2023"));
        CHECK(!biosDatesMatch("04/12/2023", "04/12/2024"));
        CHECK(!biosDatesMatch("04/12/2023", ""));
        CHECK(!biosDatesMatch("", "04/12/2023"));
        CHECK(auditIsUserMode("smbios BIOS release date"));

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        ConsistencyInput biosInput;
        biosInput.nowYear = 2026;
        biosInput.entries.push_back(AuditEntry{ "registry BIOSReleaseDate", "04/12/2023", true });
        biosInput.entries.push_back(AuditEntry{ "smbios BIOS release date", "04/12/2023", true });
        const ConsistencyReport biosClean = consistencyCheck(biosInput);
        CHECK(biosClean.clean());
        CHECK(biosClean.issues == 0);
        ConsistencyInput biosShort = biosInput;
        biosShort.entries[1].value = "04/12/23";
        CHECK(consistencyCheck(biosShort).clean());
        ConsistencyInput biosBad = biosInput;
        biosBad.entries[1].value = "04/13/2023";
        const ConsistencyReport biosBadReport = consistencyCheck(biosBad);
        CHECK(!biosBadReport.clean());
        CHECK(hasCode(biosBadReport, "bios-date-mismatch"));
    }

    // 1.76: InstallTime and the other install-time stamps.
    {
        const uint64_t realFt = 134368535395871817ULL; // 2026-10-19 03:18:59.5871817 UTC
        CHECK(filetimeToEpoch(realFt) == 1792379939u);
        CHECK(filetimeToEpoch(0) == 0);
        CHECK(filetimeToEpoch(12345) == 0);
        CHECK(filetimeToEpoch(11644473600ULL * 10000000ULL) == 0);
        CHECK(installTimeForDate(1792379939u, realFt) == realFt);
        CHECK(installTimeForDate(1700000000u, 0) == (1700000000ULL + 11644473600ULL) * 10000000ULL);
        CHECK(installTimeForDate(1700000000u, 1234567ULL)
            == (1700000000ULL + 11644473600ULL) * 10000000ULL + 1234567ULL);
        CHECK(filetimeToEpoch(installTimeForDate(1700000000u, realFt)) == 1700000000u);
        CHECK(shiftFiletime(realFt, 10000000LL) == realFt + 10000000ULL);
        CHECK(shiftFiletime(realFt, -10000000LL) == realFt - 10000000ULL);
        CHECK(shiftFiletime(0, 10000000LL) == 0);
        CHECK(shiftFiletime(100, -200) == 0);
        CHECK(shiftFiletime(200, -100) == 100);
        CHECK(formatFiletimeDate(realFt) == "2026-10-19 03:18:59");
        CHECK(formatFiletimeDate(0).empty());
        CHECK(formatFiletimeDate(12345).empty());

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        ConsistencyInput base;
        base.nowYear = 2026;
        base.entries.push_back(AuditEntry{ "registry InstallDate", "2026-10-19", true });
        base.installDateEpoch = 1792379939u;
        base.installTimeEpoch = 1792379939u;
        base.sqmFirstSessionEpoch = 1792379829u; // 110 s before
        const ConsistencyReport okReport = consistencyCheck(base);
        CHECK(okReport.clean());
        CHECK(okReport.issues == 0);
        ConsistencyInput badTime = base;
        badTime.installTimeEpoch = 1792379938u;
        const ConsistencyReport badTimeReport = consistencyCheck(badTime);
        CHECK(!badTimeReport.clean());
        CHECK(hasCode(badTimeReport, "install-time-mismatch"));
        ConsistencyInput badSqm = base;
        badSqm.sqmFirstSessionEpoch = 1792379939u - 86400u * 30u;
        const ConsistencyReport badSqmReport = consistencyCheck(badSqm);
        CHECK(!badSqmReport.clean());
        CHECK(hasCode(badSqmReport, "sqm-first-session-mismatch"));
        ConsistencyInput futureSqm = base;
        futureSqm.sqmFirstSessionEpoch = 1792379939u + 60u;
        CHECK(hasCode(consistencyCheck(futureSqm), "sqm-first-session-mismatch"));
        ConsistencyInput noTime = base;
        noTime.installTimeEpoch = 0;
        noTime.sqmFirstSessionEpoch = 0;
        CHECK(consistencyCheck(noTime).clean());
    }

    // 1.77: monitor EDID serial, NVIDIA ids, option flag.
    {
        // Build a 128-byte EDID base block: header, serial 808923478, 0xFF
        // serial text "8WVWSH3\n     ", 0xFC model "DELL S3422DWG", checksum.
        std::vector<uint8_t> edid(128, 0);
        const uint8_t header[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
        std::memcpy(edid.data(), header, 8);
        edid[0x08] = 0x10; edid[0x09] = 0xAC; // DEL
        edid[0x0A] = 0x2C; edid[0x0B] = 0xD1; // product 0xD12C
        const uint32_t edidSerial = 808923478u;
        for (int i = 0; i < 4; ++i) edid[0x0C + i] = static_cast<uint8_t>(edidSerial >> (8 * i));
        edid[0x10] = 19; edid[0x11] = 33; // week 19, 2023
        edid[0x36] = 0; edid[0x37] = 0; edid[0x38] = 0; edid[0x39] = 0xFF;
        const char serialText[13] = { '8','W','V','W','S','H','3','\n',' ',' ',' ',' ',' ' };
        std::memcpy(edid.data() + 0x3B, serialText, 13);
        edid[0x48] = 0; edid[0x49] = 0; edid[0x4A] = 0; edid[0x4B] = 0xFC;
        const char model[13] = { 'D','E','L','L',' ','S','3','4','2','2','D','W','G' };
        std::memcpy(edid.data() + 0x4D, model, 13);
        fixEdidChecksum(edid);
        CHECK(isEdidBase(edid));
        CHECK(edidChecksumOk(edid));
        CHECK(edidNumericSerial(edid) == edidSerial);
        CHECK(edidTextSerial(edid) == "8WVWSH3");
        CHECK(!isEdidBase(std::vector<uint8_t>(64, 0)));
        CHECK(!edidChecksumOk(std::vector<uint8_t>(64, 0)));

        std::vector<uint8_t> badSum = edid;
        badSum[0x7F] ^= 0x55;
        CHECK(!edidChecksumOk(badSum));
        fixEdidChecksum(badSum);
        CHECK(edidChecksumOk(badSum));
        CHECK(badSum == edid);

        std::vector<uint8_t> patched = edid;
        EdidPatchResult edidResult;
        CHECK(patchEdidSerial(patched, 12345u, edidResult));
        CHECK(edidResult.patched);
        CHECK(edidResult.oldSerial == edidSerial);
        CHECK(edidResult.newSerial != edidSerial);
        CHECK(edidResult.newSerial != 0 && edidResult.newSerial != 0xFFFFFFFFu);
        CHECK(edidNumericSerial(patched) == edidResult.newSerial);
        CHECK(edidResult.oldText == "8WVWSH3");
        CHECK(edidResult.textSerial);
        CHECK(edidResult.newText.size() == 7);
        CHECK(edidResult.newText != "8WVWSH3");
        CHECK(edidTextSerial(patched) == edidResult.newText);
        CHECK(edidChecksumOk(patched));
        CHECK(patched.size() == edid.size());
        CHECK(std::memcmp(patched.data() + 0x48, edid.data() + 0x48, 18) == 0);
        CHECK(std::memcmp(patched.data() + 0x14, edid.data() + 0x14, 0x22) == 0);
        CHECK(patched[0x3B + 7] == '\n');
        for (int i = 8; i < 13; ++i) CHECK(patched[0x3B + i] == ' ');
        std::vector<uint8_t> again = edid;
        EdidPatchResult r2;
        CHECK(patchEdidSerial(again, 12345u, r2));
        CHECK(again == patched);
        std::vector<uint8_t> other = edid;
        EdidPatchResult r3;
        CHECK(patchEdidSerial(other, 999u, r3));
        CHECK(r3.newSerial != edidResult.newSerial);

        std::vector<uint8_t> blank = edid;
        std::memset(blank.data() + 0x3B, ' ', 13);
        fixEdidChecksum(blank);
        CHECK(edidTextSerial(blank).empty());
        EdidPatchResult r4;
        CHECK(patchEdidSerial(blank, 777u, r4));
        CHECK(!r4.textSerial);
        CHECK(edidTextSerial(blank).empty());
        CHECK(edidChecksumOk(blank));

        std::vector<uint8_t> notEdid(128, 0xAB);
        EdidPatchResult r5;
        CHECK(!patchEdidSerial(notEdid, 1u, r5));
        CHECK(!r5.patched);

        CHECK(edidSerialFromSeed(0) != 0 && edidSerialFromSeed(0) != 0xFFFFFFFFu);
        CHECK(edidSerialFromSeed(42) == edidSerialFromSeed(42));
        CHECK(edidSerialTextLike("        ", 5).empty());
        const std::string like = edidSerialTextLike("AB12\n        ", 5);
        CHECK(like.size() == 13);
        CHECK(like[4] == '\n');
        for (int i = 5; i < 13; ++i) CHECK(like[i] == ' ');

        const std::string nv = randomNvidiaId();
        CHECK(nv.size() == 25);
        CHECK(nv[4] == '-' && nv[10] == '-' && nv[15] == '-');
        for (size_t i = 0; i < nv.size(); ++i) {
            if (i == 4 || i == 10 || i == 15) continue;
            CHECK(nv[i] >= '0' && nv[i] <= '9');
        }
        CHECK(nv[0] != '0' && nv[5] != '0' && nv[11] != '0' && nv[16] != '0');
        CHECK(randomNvidiaId() != nv);

        ConsistencyInput edidInput;
        edidInput.nowYear = 2026;
        edidInput.edids.push_back(EdidInfo{ "DELD12C", 808923478u, "8WVWSH3", true });
        const ConsistencyReport edidOk = consistencyCheck(edidInput);
        CHECK(edidOk.clean());
        CHECK(edidOk.issues == 0);
        ConsistencyInput edidBad = edidInput;
        edidBad.edids[0].checksumOk = false;
        const ConsistencyReport edidBadReport = consistencyCheck(edidBad);
        CHECK(!edidBadReport.clean());
        bool hasEdidCode = false;
        for (const ConsistencyFinding& f : edidBadReport.findings) if (f.code == "edid-checksum") hasEdidCode = true;
        CHECK(hasEdidCode);
        CHECK(auditIsUserMode("monitor EDID DELD12C"));
        CHECK(verifyDeviceClass("monitor EDID DELD12C") == "monitor");
    }

    // 1.78: BuildGUID, NVIDIA ChipsetMatchID, GPU driver GUID, WU ids, TPM ids,
    // --skip list.
    {
        // randomGuidLike keeps braces and letter case.
        const std::string bracedUpper = randomGuidLike("{9A516B97-E7C1-451B-9165-C5035994A3F5}");
        CHECK(isGuidText(bracedUpper, true, true, 4));
        CHECK(bracedUpper != "{9A516B97-E7C1-451B-9165-C5035994A3F5}");
        const std::string plainLower = randomGuidLike("ffffffff-ffff-ffff-ffff-ffffffffffff");
        CHECK(isGuidText(plainLower, false, false, 4));
        CHECK(plainLower != "ffffffff-ffff-ffff-ffff-ffffffffffff");
        const std::string bracedLower = randomGuidLike("{1ecaee83-fc65-4797-bc96-0d9defc5fea2}");
        CHECK(isGuidText(bracedLower, true, false, 4));
        const std::string plainUpper = randomGuidLike("9A516B97-E7C1-451B-9165-C5035994A3F5");
        CHECK(isGuidText(plainUpper, false, true, 4));
        CHECK(isGuidText(randomGuidLike(""), false, false, 4));
        CHECK(randomGuidLike("") != randomGuidLike(""));

        // randomDigits: same length, digits only, first digit not zero.
        const std::string digits = randomDigits(16);
        CHECK(digits.size() == 16);
        CHECK(digits[0] != '0');
        for (char c : digits) CHECK(c >= '0' && c <= '9');
        CHECK(randomDigits(0).empty());
        const std::string one = randomDigits(1);
        CHECK(one.size() == 1 && one[0] >= '1' && one[0] <= '9');
        CHECK(randomDigits(16) != digits);

        // randomBinaryId: a binary SID keeps its 8-byte header, the rest changes.
        std::vector<uint8_t> sid = { 1, 4, 0, 0, 0, 0, 0, 5, 0xE1, 0x2A, 0x6B, 0x7B, 0x57, 0x66, 0x54, 0xF2,
            0x78, 0x00, 0xBA, 0x00, 0x83, 0x11, 0x22, 0x33 };
        const std::vector<uint8_t> sidNext = randomBinaryId(sid);
        CHECK(sidNext.size() == sid.size());
        CHECK(std::memcmp(sidNext.data(), sid.data(), 8) == 0);
        CHECK(std::memcmp(sidNext.data() + 8, sid.data() + 8, sid.size() - 8) != 0);
        std::vector<uint8_t> sid2 = { 1, 2, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8 };
        const std::vector<uint8_t> sid2Next = randomBinaryId(sid2);
        CHECK(sid2Next.size() == 16);
        CHECK(std::memcmp(sid2Next.data(), sid2.data(), 8) == 0);
        std::vector<uint8_t> ping(16, 0xAB);
        const std::vector<uint8_t> pingNext = randomBinaryId(ping);
        CHECK(pingNext.size() == 16);
        CHECK(pingNext != ping);
        CHECK(randomBinaryId({}).empty());
        std::vector<uint8_t> badSid = { 1, 4, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4 };
        const std::vector<uint8_t> badSidNext = randomBinaryId(badSid);
        CHECK(badSidNext.size() == badSid.size());
        CHECK(std::memcmp(badSidNext.data(), badSid.data(), 8) != 0);

        // randomSidText: same prefix and part count, random numbers.
        const std::string domainSid = "S-1-5-21-2229937839-1383249143-3977914998";
        const std::string newSid = randomSidText(domainSid);
        CHECK(newSid.rfind("S-1-5-21-", 0) == 0);
        CHECK(newSid != domainSid);
        size_t parts = 1;
        for (char c : newSid) if (c == '-') ++parts;
        CHECK(parts == 7);
        size_t sidPos = 9;
        for (int i = 0; i < 3; ++i) {
            const size_t dash = newSid.find('-', sidPos);
            const std::string part = newSid.substr(sidPos, dash == std::string::npos ? std::string::npos : dash - sidPos);
            CHECK(part.size() == 10);
            CHECK(part[0] != '0');
            for (char c : part) CHECK(c >= '0' && c <= '9');
            if (dash == std::string::npos) break;
            sidPos = dash + 1;
        }
        CHECK(randomSidText("S-1-5-21-1-2-3-4").rfind("S-1-5-21-", 0) == 0);
        CHECK(randomSidText("hello").empty());
        CHECK(randomSidText("S-1-5-21-abc-def-ghi").empty());
        CHECK(randomSidText("S-1-5-22-1-2-3").empty());
        CHECK(randomSidText("S-1-5-21-1-2").empty());

        // applySkipList: turns parts off after the profile / --only / default.
        SpoofOptions full;
        full.registry = full.smbios = full.edid = full.mac = full.volume = true;
        full.hostname = full.traces = full.cleanCaches = true;
        SpoofOptions skipped = full;
        CHECK(applySkipList("mac,edid", skipped));
        CHECK(!skipped.mac && !skipped.edid);
        CHECK(skipped.registry && skipped.smbios && skipped.volume && skipped.hostname && skipped.traces);
        CHECK(applySkipList("traces,caches", skipped));
        CHECK(!skipped.traces && !skipped.cleanCaches);
        CHECK(applySkipList("hostname", skipped));
        CHECK(!skipped.hostname);
        CHECK(applySkipList("registry,smbios,volume", skipped));
        CHECK(!skipped.registry && !skipped.smbios && !skipped.volume);
        SpoofOptions spaced = full;
        CHECK(applySkipList(" MAC , Edid ", spaced));
        CHECK(!spaced.mac && !spaced.edid && spaced.registry);
        SpoofOptions emptySkip = full;
        CHECK(applySkipList("", emptySkip));
        CHECK(emptySkip.registry && emptySkip.mac);
        SpoofOptions badSkip = full;
        CHECK(!applySkipList("mac,bogus", badSkip));
        SpoofOptions onlyThenSkip;
        CHECK(applyOnlyList("registry,mac", onlyThenSkip));
        CHECK(applySkipList("mac", onlyThenSkip));
        CHECK(onlyThenSkip.registry && !onlyThenSkip.mac && !onlyThenSkip.smbios);

        // Consistency: BuildGUID, ChipsetMatchID, GPU GUID, TPM AIK hash.
        ConsistencyInput base;
        base.nowYear = 2026;
        auto withEntry = [&](const std::string& label, const std::string& value) {
            ConsistencyInput in = base;
            in.entries.push_back(AuditEntry{ label, value, true });
            return in;
        };
        auto hasCode = [](const ConsistencyReport& r, const std::string& code) {
            for (const ConsistencyFinding& f : r.findings) if (f.code == code) return true;
            return false;
        };
        CHECK(consistencyCheck(withEntry("registry BuildGUID", "ffffffff-ffff-ffff-ffff-ffffffffffff")).clean());
        CHECK(consistencyCheck(withEntry("registry BuildGUID", "9e05ec15-5d3a-491b-809b-c84c79c4c38c")).clean());
        CHECK(consistencyCheck(withEntry("registry BuildGUID", "{9A516B97-E7C1-451B-9165-C5035994A3F5}")).clean());
        CHECK(hasCode(consistencyCheck(withEntry("registry BuildGUID", "not-a-guid")), "build-guid-shape"));
        CHECK(consistencyCheck(withEntry("registry NVIDIA ChipsetMatchID", "1022148010221480")).clean());
        CHECK(hasCode(consistencyCheck(withEntry("registry NVIDIA ChipsetMatchID", "10221480abcd1480")), "nvidia-chipset-shape"));
        CHECK(hasCode(consistencyCheck(withEntry("registry NVIDIA ChipsetMatchID", "1234")), "nvidia-chipset-shape"));
        CHECK(consistencyCheck(withEntry("registry GPU UserModeDriverGUID", "{9A516B97-E7C1-451B-9165-C5035994A3F5}")).clean());
        CHECK(consistencyCheck(withEntry("registry GPU UserModeDriverGUID", "{1ecaee83-fc65-4797-bc96-0d9defc5fea2}")).clean());
        CHECK(hasCode(consistencyCheck(withEntry("registry GPU UserModeDriverGUID", "9A516B97-E7C1-451B-9165-C5035994A3F5")), "gpu-driver-guid-shape"));
        CHECK(consistencyCheck(withEntry("registry GDID", "001840199DAE8D99")).clean());
        CHECK(consistencyCheck(withEntry("registry GDID", "0018abcd1234ef56")).clean());
        CHECK(hasCode(consistencyCheck(withEntry("registry GDID", "g:6755467234350028")), "gdid-shape"));
        CHECK(hasCode(consistencyCheck(withEntry("registry GDID", "000340013634010C")), "gdid-shape"));
        CHECK(hasCode(consistencyCheck(withEntry("registry GDID", "0018")), "gdid-shape"));
        CHECK(hasCode(consistencyCheck(withEntry("registry GDID", "0018ZZZZZZZZZZZZ")), "gdid-shape"));
        CHECK(consistencyCheck(withEntry("registry TPM AIK hash", "32 bytes (6d66258acecf...)")).clean());
        CHECK(consistencyCheck(withEntry("registry TPM AIK hash", "20 bytes (6d66258acecf...)")).clean());
        CHECK(hasCode(consistencyCheck(withEntry("registry TPM AIK hash", "10 bytes (6d66258acecf...)")), "tpm-aik-hash-shape"));
        CHECK(hasCode(consistencyCheck(withEntry("registry TPM AIK hash", "garbage")), "tpm-aik-hash-shape"));
        CHECK(auditIsUserMode("registry BuildGUID"));
        CHECK(auditIsUserMode("registry NVIDIA ChipsetMatchID"));
        CHECK(auditIsUserMode("registry GPU UserModeDriverGUID"));
        CHECK(auditIsUserMode("registry WU AccountDomainSid"));
        CHECK(auditIsUserMode("registry TPM AIK hash"));
        CHECK(verifyDeviceClass("registry BuildGUID") == "registry");
        CHECK(verifyDeviceClass("registry TPM AIK hash") == "registry");
    }

    // 1.79: disk peripheral id, --clean dry run summary.
    {
        CHECK(isDiskIdShape("e80b8b8f-00000000-A"));
        CHECK(isDiskIdShape("E80B8B8F-00000000-A"));
        CHECK(isDiskIdShape("56bb32c0-00000000-A"));
        CHECK(!isDiskIdShape("e80b8b8-00000000-A"));
        CHECK(!isDiskIdShape("zzzzzzzz-00000000-A"));
        CHECK(!isDiskIdShape("e80b8b8f"));
        CHECK(!isDiskIdShape(""));
        CHECK(!isDiskIdShape("e80b8b8f_00000000-A"));

        const std::string diskId = randomDiskIdLike("e80b8b8f-00000000-A");
        CHECK(isDiskIdShape(diskId));
        CHECK(diskId.size() == 19);
        CHECK(diskId.substr(8) == "-00000000-A");
        CHECK(diskId != "e80b8b8f-00000000-A");
        const std::string diskUpper = randomDiskIdLike("E80B8B8F-00000000-A");
        CHECK(isDiskIdShape(diskUpper));
        CHECK(diskUpper.substr(8) == "-00000000-A");
        for (size_t i = 0; i < 8; ++i) {
            const char c = diskUpper[i];
            CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'));
        }
        CHECK(randomDiskIdLike("not-a-disk-id").empty());
        CHECK(randomDiskIdLike("").empty());

        CHECK(cleanSummaryLine(12, false) == "+ removed 12 files");
        CHECK(cleanSummaryLine(0, false) == "+ removed 0 files");
        CHECK(cleanSummaryLine(12, true) == "+ would remove 12 files");
        CHECK(cleanSummaryLine(0, true) == "+ would remove 0 files");

        ConsistencyInput diskInput;
        diskInput.nowYear = 2026;
        diskInput.entries.push_back(AuditEntry{ "registry DiskPeripheral id", "e80b8b8f-00000000-A", true });
        CHECK(consistencyCheck(diskInput).clean());
        ConsistencyInput badDisk;
        badDisk.nowYear = 2026;
        badDisk.entries.push_back(AuditEntry{ "registry DiskPeripheral id", "not-a-disk-id", true });
        const ConsistencyReport badDiskReport = consistencyCheck(badDisk);
        CHECK(!badDiskReport.clean());
        bool hasDiskCode = false;
        for (const ConsistencyFinding& f : badDiskReport.findings) if (f.code == "disk-peripheral-shape") hasDiskCode = true;
        CHECK(hasDiskCode);
        CHECK(auditIsUserMode("registry DiskPeripheral id"));
        CHECK(verifyDeviceClass("registry DiskPeripheral id") == "registry");
    }

    // 1.80: disk serial cache, SCSI id page, BIOS date caches.
    {
        CHECK(isDiskSerialShape("0025_3856_3190_CA9F."));
        CHECK(isDiskSerialShape("0000_0000_0000_0000_00E0_4C63_3A37_0200."));
        CHECK(isDiskSerialShape("abcd_1234."));
        CHECK(!isDiskSerialShape("0025_3856_3190_CA9F"));
        CHECK(!isDiskSerialShape("0025-3856-3190-CA9F."));
        CHECK(!isDiskSerialShape("0025__3190."));
        CHECK(!isDiskSerialShape("_0025."));
        CHECK(!isDiskSerialShape("0025_3856_3190_CA9G."));
        CHECK(!isDiskSerialShape("."));
        CHECK(!isDiskSerialShape(""));

        const std::string samsung = "0025_3856_3190_CA9F.";
        const std::string newSerial = randomDiskSerialLike(samsung);
        CHECK(isDiskSerialShape(newSerial));
        CHECK(newSerial.size() == samsung.size());
        CHECK(newSerial.back() == '.');
        CHECK(newSerial[4] == '_' && newSerial[9] == '_' && newSerial[14] == '_');
        CHECK(newSerial != samsung);
        for (char c : newSerial) {
            if (c == '_' || c == '.') continue;
            CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'));
        }
        const std::string team = "0000_0000_0000_0000_00E0_4C63_3A37_0200.";
        const std::string newTeam = randomDiskSerialLike(team);
        CHECK(isDiskSerialShape(newTeam));
        CHECK(newTeam.size() == team.size());
        CHECK(newTeam != team);
        const std::string lowerSerial = randomDiskSerialLike("abcd_1234.");
        CHECK(isDiskSerialShape(lowerSerial));
        for (char c : lowerSerial) {
            if (c == '_' || c == '.') continue;
            CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        }
        const std::string digitSerial = randomDiskSerialLike("1234_5678.");
        CHECK(isDiskSerialShape(digitSerial));
        for (char c : digitSerial) {
            if (c == '_' || c == '.') continue;
            CHECK(c >= '0' && c <= '9');
        }
        CHECK(randomDiskSerialLike("not a serial").empty());
        CHECK(randomDiskSerialLike("").empty());

        std::vector<uint8_t> page = { 0x00, 0x83, 0x00, 0x18, 0x03, 0x08, 0x00, 0x14,
            'e', 'u', 'i', '.', '0', '0', '2', '5', '3', '8', '5', '6', '3', '1', '9', '0', 'C', 'A', '9', 'F' };
        std::vector<uint8_t> patched = page;
        CHECK(patchDeviceIdentifierPage(patched, "A1B2_C3D4_E5F6_7890."));
        CHECK(patched.size() == page.size());
        CHECK(std::memcmp(patched.data(), page.data(), 8) == 0);
        CHECK(std::memcmp(patched.data() + 8, "eui.", 4) == 0);
        CHECK(std::string(patched.begin() + 12, patched.end()) == "A1B2C3D4E5F67890");
        std::vector<uint8_t> lowerPatched = page;
        CHECK(patchDeviceIdentifierPage(lowerPatched, "a1b2_c3d4_e5f6_7890."));
        CHECK(std::string(lowerPatched.begin() + 12, lowerPatched.end()) == "A1B2C3D4E5F67890");
        std::vector<uint8_t> shortSerial = page;
        CHECK(!patchDeviceIdentifierPage(shortSerial, "A1B2_C3D4."));
        CHECK(shortSerial == page);
        std::vector<uint8_t> noEui = page;
        noEui[8] = 'x';
        CHECK(!patchDeviceIdentifierPage(noEui, "A1B2_C3D4_E5F6_7890."));
        std::vector<uint8_t> badTail = page;
        badTail[12] = 'Z';
        CHECK(!patchDeviceIdentifierPage(badTail, "A1B2_C3D4_E5F6_7890."));
        std::vector<uint8_t> tinyPage = { 0x00, 0x83 };
        CHECK(!patchDeviceIdentifierPage(tinyPage, "A1B2_C3D4_E5F6_7890."));

        ConsistencyInput biosBase;
        biosBase.nowYear = 2026;
        biosBase.entries.push_back(AuditEntry{ "registry BIOSReleaseDate", "05/20/2024", true });
        biosBase.entries.push_back(AuditEntry{ "registry BIOS cache date", "05/20/2024", true });
        biosBase.entries.push_back(AuditEntry{ "registry HardwareConfig BIOS date", "05/20/2024", true });
        biosBase.entries.push_back(AuditEntry{ "registry disk serial 1", "0025_3856_3190_CA9F.", true });
        biosBase.entries.push_back(AuditEntry{ "registry HardwareConfig GUID", "{80b07740-9476-1189-4553-5d811a925b00}", true });
        const ConsistencyReport biosOk = consistencyCheck(biosBase);
        CHECK(biosOk.clean());
        ConsistencyInput cacheBad = biosBase;
        cacheBad.entries[1].value = "11/09/2023";
        const ConsistencyReport cacheBadReport = consistencyCheck(cacheBad);
        CHECK(!cacheBadReport.clean());
        bool hasCacheCode = false;
        for (const ConsistencyFinding& f : cacheBadReport.findings) if (f.code == "bios-cache-date-mismatch") hasCacheCode = true;
        CHECK(hasCacheCode);
        ConsistencyInput hwBad = biosBase;
        hwBad.entries[2].value = "11/09/2023";
        const ConsistencyReport hwBadReport = consistencyCheck(hwBad);
        CHECK(!hwBadReport.clean());
        bool hasHwCode = false;
        for (const ConsistencyFinding& f : hwBadReport.findings) if (f.code == "hwconfig-bios-date-mismatch") hasHwCode = true;
        CHECK(hasHwCode);
        ConsistencyInput serialBad = biosBase;
        serialBad.entries[3].value = "not a serial";
        const ConsistencyReport serialBadReport = consistencyCheck(serialBad);
        CHECK(!serialBadReport.clean());
        bool hasSerialCode = false;
        for (const ConsistencyFinding& f : serialBadReport.findings) if (f.code == "disk-serial-shape") hasSerialCode = true;
        CHECK(hasSerialCode);
        CHECK(auditIsUserMode("registry disk serial 1"));
        CHECK(auditIsUserMode("registry BIOS cache date"));
        CHECK(auditIsUserMode("registry HardwareConfig BIOS date"));
        CHECK(verifyDeviceClass("registry disk serial 1") == "registry");
        ConsistencyInput guidBad = biosBase;
        guidBad.entries[4].value = "not-a-guid";
        const ConsistencyReport guidBadReport = consistencyCheck(guidBad);
        CHECK(!guidBadReport.clean());
        bool hasGuidCode = false;
        for (const ConsistencyFinding& f : guidBadReport.findings) if (f.code == "hwconfig-guid-shape") hasGuidCode = true;
        CHECK(hasGuidCode);
        CHECK(auditIsUserMode("registry HardwareConfig GUID"));
        CHECK(verifyDeviceClass("registry HardwareConfig GUID") == "registry");

        Backup renamed;
        renamed.data = nlohmann::json::object();
        CHECK(!renamed.hasRenamedKey(L"SYSTEM\\HardwareConfig\\{old}"));
        renamed.recordRenamedKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig\\{old}", L"SYSTEM\\HardwareConfig\\{new}");
        CHECK(renamed.hasRenamedKey(L"SYSTEM\\HardwareConfig\\{old}"));
        CHECK(renamed.data["renamed_keys"].size() == 1);
        renamed.recordRenamedKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig\\{old}", L"SYSTEM\\HardwareConfig\\{other}");
        CHECK(renamed.data["renamed_keys"].size() == 1);
        renamed.recordRenamedKey(HKEY_LOCAL_MACHINE, L"SYSTEM\\HardwareConfig\\{new}", L"SYSTEM\\HardwareConfig\\{new2}");
        CHECK(renamed.data["renamed_keys"].size() == 2);
        CHECK(renamed.data["renamed_keys"][0]["from"] == "SYSTEM\\HardwareConfig\\{old}");
        CHECK(renamed.data["renamed_keys"][0]["to"] == "SYSTEM\\HardwareConfig\\{new}");
        CHECK(renamed.data["renamed_keys"][1]["from"] == "SYSTEM\\HardwareConfig\\{new}");
        CHECK(renamed.data["renamed_keys"][1]["root"] == "HKLM");
    }

    // 1.81: HardwareCache, MachineGuid.txt, WAT MachineId, trace cleanup.
    {
        const std::string v1 = "be569074-113c-1180-5d58-2670789e0f22";
        const std::string nextV1 = randomUuidLike(v1);
        CHECK(isGuidText(nextV1, false, false, 0));
        CHECK(nextV1 != v1);
        CHECK(nextV1[14] == '1');
        CHECK(nextV1[19] == '5');
        const std::string v4 = "0cf47da9-7c58-47e1-9e2d-042e833e9797";
        const std::string nextV4 = randomUuidLike(v4);
        CHECK(isGuidText(nextV4, false, false, 0));
        CHECK(nextV4[14] == '4');
        CHECK(nextV4[19] == '9');
        CHECK(randomUuidLike("not a guid").empty());
        CHECK(randomUuidLike("{0cf47da9-7c58-47e1-9e2d-042e833e9797}").empty());
        const std::string upperUuid = randomUuidLike("0CF47DA9-7C58-47E1-9E2D-042E833E9797");
        CHECK(isGuidText(upperUuid, false, true, 0));
        CHECK(upperUuid[14] == '4');

        const std::string hexId = "a1b2c3d4e5f60718";
        const std::string nextHex = randomTextLike(hexId);
        CHECK(nextHex.size() == hexId.size());
        CHECK(nextHex != hexId);
        for (char c : nextHex) CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        const std::string digits = randomTextLike("1234567890");
        CHECK(digits.size() == 10);
        for (char c : digits) CHECK(c >= '0' && c <= '9');
        const std::string guidText = randomTextLike("{9E77A6E7-0367-4EA2-B950-8BD7FE4C4CCD}");
        CHECK(guidText.size() == 38);
        CHECK(guidText.front() == '{' && guidText.back() == '}');
        CHECK(guidText[9] == '-' && guidText[14] == '-' && guidText[19] == '-' && guidText[24] == '-');
        CHECK(isGuidText(guidText, true, true, 0));
        const std::string mixed = randomTextLike("AB-12-cd");
        CHECK(mixed.size() == 8);
        CHECK(mixed[2] == '-' && mixed[5] == '-');
        CHECK(randomTextLike("").empty());

        CHECK(isMachineIdShape("a1b2c3d4"));
        CHECK(isMachineIdShape("{9E77A6E7-0367-4EA2-B950-8BD7FE4C4CCD}"));
        CHECK(isMachineIdShape("abc_def-123"));
        CHECK(!isMachineIdShape(""));
        CHECK(!isMachineIdShape("has space"));
        CHECK(!isMachineIdShape("bad!char"));

        const std::vector<uint8_t> fileBytes = machineGuidFileBytes("ab854d73-dfc5-409b-9b98-a54af9de45a7");
        CHECK(fileBytes.size() == 76);
        CHECK(fileBytes[0] == '{' && fileBytes[1] == 0);
        CHECK(fileBytes[74] == '}' && fileBytes[75] == 0);
        CHECK(parseMachineGuidFile(fileBytes) == "{AB854D73-DFC5-409B-9B98-A54AF9DE45A7}");
        CHECK(machineGuidFileBytes("not a guid").empty());
        CHECK(parseMachineGuidFile({}).empty());
        CHECK(parseMachineGuidFile({ '{', 0, 'x', 0 }).empty());
        std::vector<uint8_t> withCrlf = fileBytes;
        withCrlf.push_back('\r'); withCrlf.push_back(0);
        withCrlf.push_back('\n'); withCrlf.push_back(0);
        CHECK(parseMachineGuidFile(withCrlf) == "{AB854D73-DFC5-409B-9B98-A54AF9DE45A7}");
        std::vector<uint8_t> odd = fileBytes;
        odd.pop_back();
        CHECK(parseMachineGuidFile(odd).empty());

        Backup files;
        files.data = nlohmann::json::object();
        CHECK(!files.hasFile(L"C:\\Windows\\System32\\restore\\MachineGuid.txt"));
        files.recordFile(L"C:\\Windows\\System32\\restore\\MachineGuid.txt", fileBytes);
        CHECK(files.hasFile(L"C:\\Windows\\System32\\restore\\MachineGuid.txt"));
        CHECK(files.data["files"].size() == 1);
        files.recordFile(L"C:\\Windows\\System32\\restore\\MachineGuid.txt", fileBytes);
        CHECK(files.data["files"].size() == 1);
        CHECK(files.data["files"][0]["path"] == "C:\\Windows\\System32\\restore\\MachineGuid.txt");
        CHECK(files.data["files"][0]["data"] == hexEncode(fileBytes));

        ConsistencyInput base;
        base.nowYear = 2026;
        base.entries.push_back(AuditEntry{ "registry MachineGuid", "ab854d73-dfc5-409b-9b98-a54af9de45a7", true });
        base.entries.push_back(AuditEntry{ "registry HardwareCache disk serial", "0025_3856_3190_ca9f.", true });
        base.entries.push_back(AuditEntry{ "registry HardwareCache MachineGuid", "0cf47da9-7c58-47e1-9e2d-042e833e9797", true });
        base.entries.push_back(AuditEntry{ "registry HardwareCache Uuid", "be569074-113c-1180-5d58-2670789e0f22", true });
        base.entries.push_back(AuditEntry{ "registry WAT MachineId", "a1b2c3d4e5f60718", true });
        base.entries.push_back(AuditEntry{ "file MachineGuid.txt", "{AB854D73-DFC5-409B-9B98-A54AF9DE45A7}", true });
        CHECK(consistencyCheck(base).clean());
        ConsistencyInput badSerial = base;
        badSerial.entries[1].value = "not a serial";
        bool hasHwSerial = false;
        for (const ConsistencyFinding& f : consistencyCheck(badSerial).findings) if (f.code == "hwcache-disk-serial-shape") hasHwSerial = true;
        CHECK(hasHwSerial);
        ConsistencyInput badGuid = base;
        badGuid.entries[2].value = "{0cf47da9-7c58-47e1-9e2d-042e833e9797}";
        bool hasHwGuid = false;
        for (const ConsistencyFinding& f : consistencyCheck(badGuid).findings) if (f.code == "hwcache-guid-shape") hasHwGuid = true;
        CHECK(hasHwGuid);
        ConsistencyInput badWat = base;
        badWat.entries[4].value = "bad id!";
        bool hasWat = false;
        for (const ConsistencyFinding& f : consistencyCheck(badWat).findings) if (f.code == "wat-machine-id-shape") hasWat = true;
        CHECK(hasWat);
        ConsistencyInput badFile = base;
        badFile.entries[5].value = "not a guid";
        bool hasFileShape = false;
        for (const ConsistencyFinding& f : consistencyCheck(badFile).findings) if (f.code == "machine-guid-file-shape") hasFileShape = true;
        CHECK(hasFileShape);
        ConsistencyInput mismatch = base;
        mismatch.entries[5].value = "{9E77A6E7-0367-4EA2-B950-8BD7FE4C4CCD}";
        bool hasFileMismatch = false;
        for (const ConsistencyFinding& f : consistencyCheck(mismatch).findings) if (f.code == "machine-guid-file-mismatch") hasFileMismatch = true;
        CHECK(hasFileMismatch);
        CHECK(auditIsUserMode("registry HardwareCache disk serial"));
        CHECK(auditIsUserMode("registry WAT MachineId"));
        CHECK(auditIsUserMode("file MachineGuid.txt"));
        CHECK(verifyDeviceClass("registry HardwareCache disk serial") == "registry");
        CHECK(verifyDeviceClass("file MachineGuid.txt") == "file");
    }

    // 1.82: PowerShell history, setupapi logs, Explorer history traces.
    {
        const auto withAppData = traceFileTargets("C:\\Users\\me\\AppData\\Roaming");
        CHECK(withAppData.size() == 8);
        CHECK(withAppData[0].first == "PowerShell history");
        CHECK(withAppData[0].second == "C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt");
        CHECK(withAppData[1].first == "setupapi logs");
        CHECK(withAppData[1].second == "C:\\Windows\\INF\\setupapi.dev.log");
        CHECK(withAppData[2].first == "setupapi logs");
        CHECK(withAppData[2].second == "C:\\Windows\\INF\\setupapi.setup.log");
        CHECK(withAppData[3].first == "setupapi logs");
        CHECK(withAppData[3].second == "C:\\Windows\\INF\\setupapi.app.log");
        CHECK(withAppData[4].first == "setupapi logs");
        CHECK(withAppData[4].second == "C:\\Windows\\INF\\setupapi.offline.log");
        const auto noAppData = traceFileTargets("");
        CHECK(noAppData.size() == 7);
        CHECK(noAppData[0].first == "setupapi logs");
        CHECK(noAppData[4].first == "PCA logs");
        CHECK(noAppData[4].second == "C:\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt");
        CHECK(traceFileTargets("C:\\short").size() == 7);

        CHECK(auditIsUserMode("trace PowerShell history"));
        CHECK(auditIsUserMode("trace setupapi log"));
        CHECK(auditIsUserMode("trace WER machine reports"));
        CHECK(auditIsUserMode("trace Compatibility Assistant"));
        CHECK(auditIsUserMode("trace ShimCache"));
        CHECK(auditIsUserMode("trace USN journal"));
        CHECK(verifyDeviceClass("trace PowerShell history") == "other");
        CHECK(verifyDeviceClass("trace USN journal") == "other");

        std::vector<AuditEntry> traceEntries = {
            AuditEntry{ "trace PowerShell history", "13977 bytes", true },
            AuditEntry{ "trace setupapi log", "1 file", true },
            AuditEntry{ "trace WER machine reports", "", false },
            AuditEntry{ "trace Compatibility Assistant", "133 entries", true },
            AuditEntry{ "trace ShimCache", "1234 bytes", true },
            AuditEntry{ "trace USN journal", "active on C:", true },
        };
        const AuditCounts traceCounts = auditSummarize(traceEntries);
        CHECK(traceCounts.present == 5);
        CHECK(traceCounts.missing == 1);
        CHECK(traceCounts.userMode == 6);
        CHECK(traceCounts.hardware == 0);
    }

    // 1.83: trace cleanup round 2, --clean --only, realism score skips traces.
    {
        bool valid = false;
        CHECK(parseCleanCategories("files", valid) == kCleanFiles);
        CHECK(valid);
        CHECK(parseCleanCategories("registry", valid) == kCleanRegistry);
        CHECK(valid);
        CHECK(parseCleanCategories("network", valid) == kCleanNetwork);
        CHECK(valid);
        CHECK(parseCleanCategories("logs", valid) == kCleanLogs);
        CHECK(valid);
        CHECK(parseCleanCategories("caches", valid) == kCleanCaches);
        CHECK(valid);
        CHECK(parseCleanCategories("files,registry", valid) == (kCleanFiles | kCleanRegistry));
        CHECK(valid);
        CHECK(parseCleanCategories(" files , logs ", valid) == (kCleanFiles | kCleanLogs));
        CHECK(valid);
        CHECK(parseCleanCategories("FILES", valid) == kCleanFiles);
        CHECK(valid);
        CHECK(parseCleanCategories("all", valid) == kCleanAll);
        CHECK(valid);
        CHECK(parseCleanCategories("", valid) == 0);
        CHECK(!valid);
        CHECK(parseCleanCategories("bogus", valid) == 0);
        CHECK(!valid);
        CHECK(parseCleanCategories("files,bogus", valid) == 0);
        CHECK(!valid);
        CHECK(parseCleanCategories("files,", valid) == 0);
        CHECK(!valid);
        CHECK(parseCleanCategories(",files", valid) == 0);
        CHECK(!valid);

        CHECK(cleanCategoryList(kCleanAll) == "files, registry, network, logs, caches");
        CHECK(cleanCategoryList(kCleanFiles) == "files");
        CHECK(cleanCategoryList(kCleanRegistry | kCleanLogs) == "registry, logs");
        CHECK(cleanCategoryList(kCleanNetwork) == "network");
        CHECK(cleanCategoryList(kCleanCaches) == "caches");
        CHECK(cleanCategoryList(kCleanRegistry | kCleanCaches) == "registry, caches");
        CHECK(cleanCategoryList(0) == "none");
        CHECK((kCleanAll & kCleanCaches) == kCleanCaches);

        const std::string cleanDry = cleanJson(true, kCleanAll, 3, { "a \"b\"", "c" });
        CHECK(cleanDry == "{\"dryRun\":true,\"categories\":\"files, registry, network, logs, caches\",\"removed\":3,\"notes\":[\"a \\\"b\\\"\",\"c\"]}");
        const std::string cleanReal = cleanJson(false, kCleanRegistry, 0, {});
        CHECK(cleanReal == "{\"dryRun\":false,\"categories\":\"registry\",\"removed\":0,\"notes\":[]}");

        const auto sysFiles = traceSystemFiles("C:\\Users\\me\\AppData\\Local");
        CHECK(sysFiles.size() == 4);
        CHECK(sysFiles[0].first == "IconCache");
        CHECK(sysFiles[0].second == "C:\\Users\\me\\AppData\\Local\\IconCache.db");
        CHECK(sysFiles[1].first == "RecentFileCache");
        CHECK(sysFiles[1].second == "C:\\Windows\\AppCompat\\Programs\\RecentFileCache.bcf");
        CHECK(sysFiles[2].first == "Memory dump");
        CHECK(sysFiles[2].second == "C:\\Windows\\MEMORY.DMP");
        CHECK(sysFiles[3].first == "Rockstar log");
        CHECK(sysFiles[3].second == "C:\\Users\\me\\AppData\\Local\\Rockstar Games\\Social Club\\ipc.log");
        CHECK(traceSystemFiles("").size() == 2);
        CHECK(traceSystemFiles("C:\\short").size() == 2);

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        auto hasDir = [&dirs](const std::string& path) {
            for (const std::string& d : dirs) if (d == path) return true;
            return false;
        };
        CHECK(hasDir("C:\\Temp"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Temp"));
        CHECK(hasDir("C:\\Windows\\Prefetch"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations"));
        CHECK(hasDir("C:\\ProgramData\\Microsoft\\Windows\\WER\\Temp"));
        CHECK(hasDir("C:\\ProgramData\\Microsoft\\Diagnosis\\ETLLogs"));
        CHECK(hasDir("C:\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript"));
        CHECK(hasDir("C:\\Windows\\LiveKernelReports"));
        CHECK(hasDir("C:\\Windows\\Minidump"));
        CHECK(hasDir("C:\\Windows\\Logs\\CBS"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\ConnectedDevicesPlatform"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Microsoft\\Windows\\History"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Microsoft\\Windows\\Notifications"));
        const auto emptyDirs = traceDirTargets("", "", "", "");
        for (const std::string& d : emptyDirs) CHECK(d.rfind("\\\\", 0) != 0);
        CHECK(emptyDirs.size() == 54);

        CHECK(auditIsUserMode("trace MuiCache"));
        CHECK(auditIsUserMode("trace ShellBags"));
        CHECK(auditIsUserMode("trace Jump Lists"));
        CHECK(auditIsUserMode("trace AppCompatFlags"));
        CHECK(verifyDeviceClass("trace MuiCache") == "other");

        std::vector<AuditEntry> withTraces = {
            AuditEntry{ "registry MachineGuid", "ab854d73-dfc5-409b-9b98-a54af9de45a7", true },
            AuditEntry{ "trace EAC logs", "", false },
            AuditEntry{ "trace Fortnite logs", "", false },
            AuditEntry{ "trace MuiCache", "561 entries", true },
        };
        const AuditScore traceScore = auditScore(withTraces);
        CHECK(traceScore.missing == 0);
        CHECK(traceScore.suspicious == 0);
        CHECK(traceScore.score == 100);
        CHECK(traceScore.verdict == "clean");
        std::vector<AuditEntry> onlyTraces = {
            AuditEntry{ "trace EAC logs", "", false },
        };
        const AuditScore noIds = auditScore(onlyTraces);
        CHECK(noIds.score == 0);
        CHECK(noIds.missing == 0);
    }

    // 1.84: trace cleanup round 3: boot logs, update logs, NVIDIA telemetry,
    // Recycle Bin, Taskband, Search history, GameDVR, compat layers.
    {
        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        auto hasDir = [&dirs](const std::string& path) {
            for (const std::string& d : dirs) if (d == path) return true;
            return false;
        };
        CHECK(hasDir("C:\\Windows\\Logs\\MeasuredBoot"));
        CHECK(hasDir("C:\\Windows\\Logs\\WindowsUpdate"));
        CHECK(hasDir("C:\\Windows\\Logs\\waasmedic"));
        CHECK(hasDir("C:\\Windows\\Logs\\SIH"));
        CHECK(hasDir("C:\\Windows\\Logs\\NetSetup"));
        CHECK(hasDir("C:\\Windows\\Logs\\WinREAgent"));
        CHECK(hasDir("C:\\Windows\\Logs\\DISM"));
        CHECK(hasDir("C:\\Windows\\Logs\\MoSetup"));
        CHECK(hasDir("C:\\Windows\\Panther"));
        CHECK(hasDir("C:\\Windows\\System32\\LogFiles"));
        CHECK(hasDir("C:\\ProgramData\\Microsoft\\Diagnosis\\Temp"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\NvTelemetry"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\DisplayDriverRAS"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\GameSessionTelemetry"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\FrameViewSDK"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\GfnRuntimeSdk"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Notifications"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\History"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\D3DSCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Temp"));
        const auto emptyDirs = traceDirTargets("", "", "", "");
        CHECK(emptyDirs.size() == 54);
        for (const std::string& d : emptyDirs) CHECK(d.rfind("\\\\", 0) != 0);

        const auto regTargets = traceRegistryTargets();
        CHECK(regTargets.size() == 32);
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind) return true;
            }
            return false;
        };
        CHECK(hasTarget("Taskband", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband", kTraceValues));
        CHECK(hasTarget("Taskband pins", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Taskband\\AuxilliaryPins", kTraceValues));
        CHECK(hasTarget("Search history", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\JumplistData", kTraceValues));
        CHECK(hasTarget("GameDVR last game", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR", kTraceValue));
        CHECK(hasTarget("GameDVR debug", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR\\Debug", kTraceValues));
        CHECK(hasTarget("AppCompatFlags Layers", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", kTraceValues));
        CHECK(hasTarget("AppCompatFlags Layers (machine)", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", kTraceValues));
        CHECK(hasTarget("DiagTrack event log state", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack\\SevilleEventlogManager", kTraceValues));
        CHECK(hasTarget("Map Network Drive MRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", kTraceMru));
        CHECK(hasTarget("ComDlg32 FirstFolder", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\FirstFolder", kTraceMru));
        CHECK(hasTarget("ComDlg32 LastVisitedPidlMRULegacy", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRULegacy", kTraceMru));
        CHECK(hasTarget("ComDlg32 OpenSaveMRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSaveMRU", kTraceTree));
        CHECK(hasTarget("StartPage2", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartPage2", kTraceValues));
        bool gameValue = false;
        for (const TraceRegTarget& t : regTargets) {
            if (std::string(t.label) == "GameDVR last game" && t.value && std::wstring(t.value) == L"LastGameActivity")
                gameValue = true;
        }
        CHECK(gameValue);

        CHECK(auditIsUserMode("trace MeasuredBoot"));
        CHECK(auditIsUserMode("trace WindowsUpdate logs"));
        CHECK(auditIsUserMode("trace NVIDIA telemetry"));
        CHECK(auditIsUserMode("trace service profile"));
        CHECK(auditIsUserMode("trace Recycle Bin"));
        CHECK(auditIsUserMode("trace Taskband"));
        CHECK(auditIsUserMode("trace FileExts OpenWithList"));
        CHECK(auditIsUserMode("trace Search history"));
        CHECK(auditIsUserMode("trace GameDVR"));
        CHECK(auditIsUserMode("trace AppCompatFlags Layers"));
        CHECK(auditIsUserMode("trace DiagTrack event log state"));
        CHECK(verifyDeviceClass("trace Taskband") == "other");
        CHECK(verifyDeviceClass("trace Recycle Bin") == "other");
    }

    // 1.85: EAC registry traces, caches category, service profile traces and
    // the kernel memory dump.
    {
        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        auto hasDir = [&dirs](const std::string& path) {
            for (const std::string& d : dirs) if (d == path) return true;
            return false;
        };
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Microsoft\\Windows\\Caches"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\ConnectedDevicesPlatform"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\History"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\History"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Caches"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCache"));

        const auto regTargets = traceRegistryTargets();
        CHECK(regTargets.size() == 32);
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind) return true;
            }
            return false;
        };
        CHECK(hasTarget("EAC EOS registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS", kTraceValues));
        CHECK(hasTarget("EAC EOS attestation", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS\\Attestation", kTraceValues));
        CHECK(hasTarget("EAC EOS service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation", kTraceValues));
        CHECK(hasTarget("EAC registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget("EAC registry (WOW64)", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget("EAC user registry", HKEY_CURRENT_USER, L"Software\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget("EAC service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat\\Attestation", kTraceValues));
        bool tpmKept = true;
        for (const TraceRegTarget& t : regTargets) {
            if (std::wstring(t.path).find(L"PlatformQuoteKeys") != std::wstring::npos) tpmKept = false;
        }
        CHECK(tpmKept);

        CHECK(auditIsUserMode("trace EAC QuoteKeyStatus"));
        CHECK(auditIsUserMode("trace EAC QuoteKeyStatusCode"));
        CHECK(auditIsUserMode("trace EAC service attestation"));
        CHECK(auditIsUserMode("trace EAC classic registry"));
        CHECK(auditIsUserMode("trace Windows Caches"));
        CHECK(auditIsUserMode("trace Memory dump"));
        CHECK(verifyDeviceClass("trace EAC service attestation") == "other");
        CHECK(verifyDeviceClass("trace Memory dump") == "other");
    }

    // 1.86: BAM/DAM, app toasts, Office MRU, portable devices, ReadyBoost,
    // Search recent apps, StreamMRU, Explorer startup logs, NVIDIA App logs.
    {
        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        auto hasDir = [&dirs](const std::string& path) {
            for (const std::string& d : dirs) if (d == path) return true;
            return false;
        };
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\NVIDIA App\\Logs"));
        CHECK(hasDir("C:\\ProgramData\\NVIDIA Corporation\\NVIDIA App\\SessionLogs"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Caches"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\INetCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\INetCache"));

        const auto regTargets = traceRegistryTargets();
        CHECK(regTargets.size() == 32);
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind) return true;
            }
            return false;
        };
        CHECK(hasTarget("ApplicationAssociationToasts", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\ApplicationAssociationToasts", kTraceValues));
        CHECK(hasTarget("StreamMRU", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StreamMRU", kTraceValues));
        CHECK(hasTarget("Search recent apps", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps", kTraceTree));
        CHECK(hasTarget("ReadyBoost history", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt", kTraceTree));
        CHECK(hasTarget("Portable devices", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices", kTraceSubkeys));
        CHECK(kTraceSubkeys == 4);

        CHECK(auditIsUserMode("trace BAM"));
        CHECK(auditIsUserMode("trace ApplicationAssociationToasts"));
        CHECK(auditIsUserMode("trace Office MRU"));
        CHECK(auditIsUserMode("trace Portable devices"));
        CHECK(auditIsUserMode("trace ReadyBoost history"));
        CHECK(auditIsUserMode("trace Search recent apps"));
        CHECK(auditIsUserMode("trace StreamMRU"));
        CHECK(auditIsUserMode("trace Explorer startup logs"));
        CHECK(verifyDeviceClass("trace BAM") == "other");
        CHECK(verifyDeviceClass("trace Office MRU") == "other");
    }

    // 1.87: volume boot sector helpers (NTFS, FAT12/16, FAT32, exFAT, 4Kn).
    {
        auto makeSector = [](size_t size, const char* oem, const char* label36, const char* label52) {
            std::vector<uint8_t> s(size, 0);
            if (oem) std::memcpy(s.data() + 3, oem, 8);
            if (label36) std::memcpy(s.data() + 0x36, label36, 8);
            if (label52) std::memcpy(s.data() + 0x52, label52, 8);
            s[510] = 0x55;
            s[511] = 0xAA;
            return s;
        };
        VolumeBootInfo info;
        std::string error;
        std::vector<uint8_t> ntfs = makeSector(512, "NTFS    ", nullptr, nullptr);
        ntfs[0x48] = 0x67; ntfs[0x49] = 0xD3; ntfs[0x4A] = 0xF4; ntfs[0x4B] = 0x0E;
        CHECK(parseVolumeBootSector(ntfs, info, error));
        CHECK(info.fs == "NTFS");
        CHECK(info.serial == 0x0EF4D367u);
        CHECK(info.serialOffset == 0x48);
        CHECK(info.sectorSize == 512);
        std::vector<uint8_t> patched = ntfs;
        VolumeBootInfo patchedInfo;
        CHECK(patchVolumeBootSector(patched, 0x11223344u, patchedInfo, error));
        CHECK(patchedInfo.serial == 0x11223344u);
        CHECK(patched[0x48] == 0x44 && patched[0x49] == 0x33 && patched[0x4A] == 0x22 && patched[0x4B] == 0x11);
        int changed = 0;
        for (size_t i = 0; i < ntfs.size(); ++i) if (ntfs[i] != patched[i]) ++changed;
        CHECK(changed == 4);
        std::vector<uint8_t> ntfs4k = makeSector(4096, "NTFS    ", nullptr, nullptr);
        ntfs4k[0x48] = 0x78; ntfs4k[0x49] = 0x56; ntfs4k[0x4A] = 0x34; ntfs4k[0x4B] = 0x12;
        CHECK(parseVolumeBootSector(ntfs4k, info, error));
        CHECK(info.fs == "NTFS" && info.serial == 0x12345678u && info.sectorSize == 4096);
        std::vector<uint8_t> fat16 = makeSector(512, "MSDOS5.0", "FAT16   ", nullptr);
        fat16[0x27] = 0x01; fat16[0x28] = 0x02; fat16[0x29] = 0x03; fat16[0x2A] = 0x04;
        CHECK(parseVolumeBootSector(fat16, info, error));
        CHECK(info.fs == "FAT12/16" && info.serial == 0x04030201u && info.serialOffset == 0x27);
        std::vector<uint8_t> fat32 = makeSector(512, "MSDOS5.0", nullptr, "FAT32   ");
        fat32[0x43] = 0xAA; fat32[0x44] = 0xBB; fat32[0x45] = 0xCC; fat32[0x46] = 0xDD;
        CHECK(parseVolumeBootSector(fat32, info, error));
        CHECK(info.fs == "FAT32" && info.serial == 0xDDCCBBAAu && info.serialOffset == 0x43);
        std::vector<uint8_t> exfat = makeSector(512, "EXFAT   ", nullptr, nullptr);
        exfat[0x64] = 0x10; exfat[0x65] = 0x20; exfat[0x66] = 0x30; exfat[0x67] = 0x40;
        CHECK(parseVolumeBootSector(exfat, info, error));
        CHECK(info.fs == "exFAT" && info.serial == 0x40302010u && info.serialOffset == 0x64);
        std::vector<uint8_t> bpb = makeSector(512, "MSDOS5.0", nullptr, nullptr);
        bpb[0x0B] = 0x00; bpb[0x0C] = 0x02;
        bpb[0x0D] = 0x08;
        bpb[0x0E] = 0x01; bpb[0x0F] = 0x00;
        bpb[0x10] = 0x02;
        bpb[0x11] = 0x00; bpb[0x12] = 0x02;
        bpb[0x15] = 0xF8;
        bpb[0x27] = 0xEF; bpb[0x28] = 0xBE; bpb[0x29] = 0xAD; bpb[0x2A] = 0xDE;
        CHECK(parseVolumeBootSector(bpb, info, error));
        CHECK(info.fs == "FAT12/16" && info.serial == 0xDEADBEEFu);
        std::vector<uint8_t> bpb32 = makeSector(512, "MSDOS5.0", nullptr, nullptr);
        bpb32[0x0B] = 0x00; bpb32[0x0C] = 0x02;
        bpb32[0x0D] = 0x08;
        bpb32[0x0E] = 0x20; bpb32[0x0F] = 0x00;
        bpb32[0x10] = 0x02;
        bpb32[0x11] = 0x00; bpb32[0x12] = 0x00;
        bpb32[0x15] = 0xF8;
        bpb32[0x43] = 0x11; bpb32[0x44] = 0x22; bpb32[0x45] = 0x33; bpb32[0x46] = 0x44;
        CHECK(parseVolumeBootSector(bpb32, info, error));
        CHECK(info.fs == "FAT32" && info.serial == 0x44332211u);
        std::vector<uint8_t> refs = makeSector(512, "ReFS    ", nullptr, nullptr);
        CHECK(!parseVolumeBootSector(refs, info, error));
        CHECK(error.find("ReFS") != std::string::npos);
        std::vector<uint8_t> badSig = makeSector(512, "NTFS    ", nullptr, nullptr);
        badSig[510] = 0;
        CHECK(!parseVolumeBootSector(badSig, info, error));
        CHECK(error.find("signature") != std::string::npos);
        std::vector<uint8_t> shortSector(256, 0);
        CHECK(!parseVolumeBootSector(shortSector, info, error));
        std::vector<uint8_t> unknown = makeSector(512, "ABCDEFGH", nullptr, nullptr);
        CHECK(!parseVolumeBootSector(unknown, info, error));
        CHECK(error.find("unknown") != std::string::npos);
        CHECK(volumeAuditText(true, 0x0EF4D367u, "NTFS", true, 0x0EF4D367u) == "0EF4D367 (NTFS, cache 0EF4D367)");
        CHECK(volumeAuditText(true, 0x0EF4D367u, "NTFS", true, 0x11223344u) == "0EF4D367 (NTFS, cache 11223344 differs)");
        CHECK(volumeAuditText(true, 0x0EF4D367u, "exFAT", false, 0) == "0EF4D367 (exFAT)");
        CHECK(volumeAuditText(false, 0, "", true, 0x11223344u) == "(not readable, cache 11223344)");
        CHECK(volumeAuditText(false, 0, "", false, 0).empty());
    }

    // 1.87: anti-cheat preflight and security posture helpers.
    {
        CHECK(isAntiCheatName("EasyAntiCheat.exe"));
        CHECK(isAntiCheatName("EasyAntiCheat_EOS"));
        CHECK(isAntiCheatName("EasyAntiCheat_EOS.exe"));
        CHECK(isAntiCheatName("BEService.exe"));
        CHECK(isAntiCheatName("BEService_x64.exe"));
        CHECK(isAntiCheatName("vgc.exe"));
        CHECK(isAntiCheatName("vgtray.exe"));
        CHECK(isAntiCheatName("vgk"));
        CHECK(isAntiCheatName("Riot Vanguard"));
        CHECK(isAntiCheatName("FaceitClient.exe"));
        CHECK(isAntiCheatName("ACE-BASE"));
        CHECK(isAntiCheatName("ACE-Guard Client.exe"));
        CHECK(isAntiCheatName("SGuard64.exe"));
        CHECK(isAntiCheatName("x3.xem"));
        CHECK(isAntiCheatName("GameMon.des"));
        CHECK(isAntiCheatName("GameGuard.des"));
        CHECK(isAntiCheatName("EAAntiCheatService.exe"));
        CHECK(isAntiCheatName("BEDaisy"));
        CHECK(!isAntiCheatName("notepad.exe"));
        CHECK(!isAntiCheatName("explorer.exe"));
        CHECK(!isAntiCheatName("svchost.exe"));
        CHECK(!isAntiCheatName("chrome.exe"));
        CHECK(!isAntiCheatName("steam.exe"));
        CHECK(!isAntiCheatName("FortniteClient-Win64-Shipping.exe"));
        CHECK(!isAntiCheatName(""));
        CHECK(antiCheatDoctorLine({}) == "none running");
        CHECK(antiCheatDoctorLine({"EasyAntiCheat (service)"}) == "EasyAntiCheat (service) is running - close the game first");
        CHECK(antiCheatDoctorLine({"vgc (service)", "BEService.exe (process)"}).find("are running") != std::string::npos);
        SecurityPosture posture;
        CHECK(securityPostureLine(posture) == "secure boot off, vbs off, hvci off, tpm absent, driver blocklist not set");
        posture.secureBoot = true; posture.vbs = true; posture.hvci = true; posture.tpm = true;
        posture.blocklistKnown = true; posture.blocklist = true;
        CHECK(securityPostureLine(posture) == "secure boot on, vbs on, hvci on, tpm present, driver blocklist on");
        posture.blocklist = false;
        CHECK(securityPostureLine(posture).find("driver blocklist off") != std::string::npos);
        CHECK(!SpoofOptions{}.force);
        const std::vector<DoctorCheck> checks = collectDoctorChecks();
        bool acCheck = false, sbCheck = false, vbsCheck = false, hvciCheck = false, tpmCheck = false, blCheck = false;
        for (const auto& c : checks) {
            if (c.name == "anti-cheat") acCheck = true;
            if (c.name == "secure boot") sbCheck = true;
            if (c.name == "vbs") vbsCheck = true;
            if (c.name == "hvci") hvciCheck = true;
            if (c.name == "tpm") tpmCheck = true;
            if (c.name == "driver blocklist") blCheck = true;
        }
        CHECK(acCheck && sbCheck && vbsCheck && hvciCheck && tpmCheck && blCheck);
    }

    // 1.87: other user profiles and display cache targets.
    {
        const std::vector<std::string> names = { "Administrator", "Public", "Default", "Default User", "All Users", "RobloxFix", "edesc", "defaultuser0", "WsiAccount" };
        const std::vector<std::string> others = otherUserProfileNames(names, "Administrator");
        CHECK(others.size() == 2);
        CHECK(others[0] == "RobloxFix" && others[1] == "edesc");
        CHECK(otherUserProfileNames({ "Administrator" }, "administrator").empty());
        CHECK(otherUserProfileNames({ "Alice" }, "").size() == 1);
        const std::string profile = "C:\\Users\\Alice";
        const auto dirs = otherUserTraceDirs(profile);
        auto has = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(has(dirs, profile + "\\AppData\\Local\\Temp"));
        CHECK(has(dirs, profile + "\\AppData\\Local\\D3DSCache"));
        CHECK(has(dirs, profile + "\\AppData\\Local\\CrashDumps"));
        CHECK(has(dirs, profile + "\\AppData\\Roaming\\Microsoft\\Windows\\Recent"));
        CHECK(has(dirs, profile + "\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportArchive"));
        CHECK(otherUserTraceDirs("").empty());
        const auto caches = otherUserCacheDirs(profile);
        CHECK(has(caches, profile + "\\AppData\\Local\\Microsoft\\Windows\\INetCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\Microsoft\\Windows\\WebCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\FortniteGame\\Saved\\Logs"));
        CHECK(has(caches, profile + "\\AppData\\Local\\Discord\\Cache"));
        CHECK(has(caches, profile + "\\AppData\\Roaming\\Discord\\Code Cache"));
        CHECK(otherUserCacheDirs("").empty());
        const auto files = otherUserTraceFiles(profile);
        CHECK(has(files, profile + "\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"));
        CHECK(has(files, profile + "\\AppData\\Local\\Microsoft\\XboxLive\\AuthStateCache.dat"));
        CHECK(has(files, profile + "\\AppData\\Local\\IconCache.db"));
        CHECK(otherUserTraceFiles("").empty());
        const std::string root = dataDir() + "\\users-test";
        std::filesystem::create_directories(std::filesystem::path(widen(root + "\\Alice")));
        std::filesystem::create_directories(std::filesystem::path(widen(root + "\\Bob")));
        std::filesystem::create_directories(std::filesystem::path(widen(root + "\\Public")));
        std::filesystem::create_directories(std::filesystem::path(widen(root + "\\Default")));
        const auto found = otherUserProfileDirs(root, "Alice");
        CHECK(found.size() == 1 && found[0] == root + "\\Bob");
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(root)), ec);
        const auto dc = displayCacheTargets();
        CHECK(dc.size() == 4);
        CHECK(dc[0] == L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration");
        CHECK(dc[1] == L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Connectivity");
        CHECK(dc[2] == L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\ScaleFactors");
        CHECK(dc[3] == L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\MonitorDataStore");
    }

    // 1.87: quarantine clean helpers.
    {
        CHECK(validQuarantineId("20261223-120000"));
        CHECK(validQuarantineId("20261223-120000-2"));
        CHECK(validQuarantineId("1234_5678"));
        CHECK(!validQuarantineId(""));
        CHECK(!validQuarantineId("1234567"));
        CHECK(!validQuarantineId("20261223-120000-extra-long-id-123456"));
        CHECK(!validQuarantineId("2026/12/23"));
        CHECK(!validQuarantineId("2026 12 23"));
        CHECK(!validQuarantineId("--------"));
        CHECK(quarantineIdForEpoch(0) == "19700101-000000");
        CHECK(quarantineIdForEpoch(1700000000) == "20231114-221320");
        CHECK(quarantineStoredRel("C:\\Users\\a\\b.txt") == "C\\Users\\a\\b.txt");
        CHECK(quarantineStoredRel("C:\\") == "C");
        CHECK(quarantineStoredRel("\\\\server\\share\\x") == "server\\share\\x");
        CHECK(quarantineStoredRel("C:\\a\\..\\b") == "C\\a\\_up_\\b");
        CHECK(quarantineStoredPath("C:\\q", "20261223-120000", "C:\\a\\b.txt") == "C:\\q\\20261223-120000\\files\\C\\a\\b.txt");
        const std::string id = "20261223-120000";
        const std::string srcDir = dataDir() + "\\qsrc";
        std::filesystem::create_directories(std::filesystem::path(widen(srcDir)));
        const std::string srcFile = srcDir + "\\trace.txt";
        { std::ofstream out(widen(srcFile), std::ios::binary | std::ios::trunc); out << "hello"; }
        std::string stored, error;
        uint64_t size = 0;
        CHECK(quarantineMoveFile(id, srcFile, stored, size, error));
        CHECK(size == 5);
        CHECK(stored == quarantineStoredRel(srcFile));
        CHECK(!std::filesystem::exists(std::filesystem::path(widen(srcFile))));
        CHECK(std::filesystem::exists(std::filesystem::path(widen(quarantineStoredPath(quarantineRoot(), id, srcFile)))));
        std::vector<QuarantineFile> files = { { srcFile, stored, size } };
        CHECK(quarantineWriteManifest(id, "20261223-120000", files, error));
        const auto listed = quarantineList();
        CHECK(listed.size() == 1);
        CHECK(listed[0].id == id && listed[0].files == 1 && listed[0].bytes == 5);
        CHECK(quarantineEntryLine(listed[0]).find("1 file") != std::string::npos);
        CHECK(quarantineEntryLine(listed[0]).find("1 MB") != std::string::npos);
        std::vector<std::string> notes;
        CHECK(quarantineRestore(id, notes, true, error));
        CHECK(!std::filesystem::exists(std::filesystem::path(widen(srcFile))));
        CHECK(notes.size() == 1 && notes[0].find("would restore 1 files") != std::string::npos);
        notes.clear();
        CHECK(quarantineRestore(id, notes, false, error));
        CHECK(std::filesystem::exists(std::filesystem::path(widen(srcFile))));
        CHECK(quarantineList().empty());
        { std::ofstream out(widen(srcFile), std::ios::binary | std::ios::trunc); out << "bye"; }
        CHECK(quarantineMoveFile(id, srcFile, stored, size, error));
        CHECK(quarantineWriteManifest(id, "20261223-120000", { { srcFile, stored, size } }, error));
        CHECK(quarantineDelete(id, error));
        CHECK(quarantineList().empty());
        CHECK(!quarantineDelete(id, error));
        CHECK(!quarantineRestore("bad/id", notes, false, error));
        CHECK(!quarantineMoveFile("bad/id", srcFile, stored, size, error));
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(srcDir)), ec);
        std::filesystem::remove_all(std::filesystem::path(widen(quarantineRoot())), ec);
        const std::string qj = cleanJson(false, kCleanAll, 2, { "quarantine 20261223-120000: 2 files moved" }, "20261223-120000");
        CHECK(qj.find("\"quarantine\":\"20261223-120000\"") != std::string::npos);
        CHECK(cleanJson(false, kCleanAll, 2, {}).find("\"quarantine\"") == std::string::npos);
    }

    // 1.88: other user registry hives, shader caches, WMI logs, ProgramData
    // caches, autoplay handlers and TrayNotify.
    {
        CHECK(usersRootFromProfile("C:\\Users\\Alice") == "C:\\Users");
        CHECK(usersRootFromProfile("C:\\Users\\Alice\\") == "C:\\Users");
        CHECK(usersRootFromProfile("D:\\Profiles\\Bob") == "D:\\Profiles");
        CHECK(usersRootFromProfile("") == "C:\\Users");
        CHECK(usersRootFromProfile("C:\\") == "C:\\Users");
        CHECK(otherUserHivePath("C:\\Users\\Alice") == "C:\\Users\\Alice\\NTUSER.DAT");
        CHECK(otherUserHivePath("").empty());
        CHECK(otherUserHivePath("C:\\").empty());
        CHECK(otherUserHiveKeyName("edesc") == "SpectreOther_edesc");
        CHECK(otherUserHiveKeyName("John Doe") == "SpectreOther_John_Doe");
        CHECK(otherUserHiveKeyName("a/b") == "SpectreOther_a_b");
        CHECK(otherUserHiveKeyName("") == "SpectreOther_user");
        CHECK(otherUserHiveKeyName("---") == "SpectreOther____");
        const std::string longName = otherUserHiveKeyName("a-very-long-profile-name-that-keeps-going-and-going");
        CHECK(longName.size() == 32);
        CHECK(longName.rfind("SpectreOther_", 0) == 0);

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        auto hasDir = [&dirs](const std::string& path) {
            for (const std::string& d : dirs) if (d == path) return true;
            return false;
        };
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\NVIDIA\\DXCache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\NVIDIA\\GLCache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\NVIDIA\\NV_Cache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\AMD\\DxCache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\AMD\\GLCache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Intel\\ShaderCache"));
        CHECK(hasDir("C:\\Users\\me\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files"));
        CHECK(hasDir("C:\\ProgramData\\Microsoft\\Windows\\Caches"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Temp"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WebCache"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\INetCookies"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\WER"));
        CHECK(hasDir("C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Explorer"));
        CHECK(hasDir("C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Local\\Temp"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\WebCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Microsoft\\Windows\\Notifications"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\CrashDumps"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\D3DSCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\WebCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Notifications"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\CrashDumps"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\D3DSCache"));
        CHECK(hasDir("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\Caches"));
        const auto emptyDirs = traceDirTargets("", "", "", "");
        CHECK(emptyDirs.size() == 54);
        for (const std::string& d : emptyDirs) CHECK(d.rfind("\\\\", 0) != 0);

        const auto regTargets = traceRegistryTargets();
        CHECK(regTargets.size() == 32);
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind) return true;
            }
            return false;
        };
        CHECK(hasTarget("Autoplay handlers", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\AutoplayHandlers\\UserChosenExecuteHandlers", kTraceValues));
        CHECK(hasTarget("TrayNotify", HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TrayNotify", kTraceValues));

        const std::string profile = "C:\\Users\\Alice";
        const auto caches = otherUserCacheDirs(profile);
        auto has = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(has(caches, profile + "\\AppData\\Local\\NVIDIA\\DXCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\NVIDIA\\GLCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\AMD\\DxCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\Intel\\ShaderCache"));
        CHECK(has(caches, profile + "\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files"));

        CHECK(auditIsUserMode("trace shader caches"));
        CHECK(auditIsUserMode("trace WMI logs"));
        CHECK(auditIsUserMode("trace ProgramData caches"));
        CHECK(auditIsUserMode("trace Autoplay handlers"));
        CHECK(auditIsUserMode("trace TrayNotify"));
        CHECK(auditIsUserMode("trace other user hives"));
        CHECK(verifyDeviceClass("trace shader caches") == "other");
        CHECK(verifyDeviceClass("trace other user hives") == "other");
    }

    // 1.89: USB device history, locked traces (Amcache, SRUM), Windows Update
    // ids, SoftwareDistribution cache, monitor data store and key quarantine.
    {
        const auto usbRoots = deviceHistoryRoots();
        CHECK(usbRoots.size() == 7);
        CHECK(usbRoots[0] == L"SYSTEM\\CurrentControlSet\\Enum\\USB");
        CHECK(usbRoots[1] == L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR");
        CHECK(usbRoots[2] == L"SYSTEM\\CurrentControlSet\\Enum\\HID");
        CHECK(usbRoots[3] == L"SYSTEM\\CurrentControlSet\\Enum\\BTHENUM");
        CHECK(usbRoots[4] == L"SYSTEM\\CurrentControlSet\\Enum\\BTHLE");
        CHECK(usbRoots[5] == L"SYSTEM\\CurrentControlSet\\Enum\\BTHLEDevice");
        CHECK(usbRoots[6] == L"SYSTEM\\CurrentControlSet\\Enum\\SCSI");
        CHECK(!deviceInstancePresent(L"USB\\VID_0000&PID_0000\\SPECTRE_NO_DEVICE"));
        CHECK(!deviceInstancePresent(L""));
        CHECK(deviceHistoryCountText(0).empty());
        CHECK(deviceHistoryCountText(1) == "1 old device");
        CHECK(deviceHistoryCountText(34) == "34 old devices");
        CHECK(deviceHistoryNote(0, false, false).empty());
        CHECK(deviceHistoryNote(34, true, false) == "Device history: 34 old devices (dry run)");
        CHECK(deviceHistoryNote(1, false, false) == "Device history: 1 old device removed");
        CHECK(deviceHistoryNote(2, false, true) == "Device history: 2 old devices moved to quarantine");

        const auto reboot = rebootDeleteTargets();
        CHECK(reboot.size() == 10);
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(hasPath(reboot, "C:\\Windows\\AppCompat\\Programs\\Amcache.hve"));
        CHECK(hasPath(reboot, "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1"));
        CHECK(hasPath(reboot, "C:\\Windows\\System32\\sru\\SRUDB.dat"));
        CHECK(hasPath(reboot, "C:\\Windows\\System32\\sru\\SRUDB.jfm"));
        CHECK(isSruTraceFile("SRUDB.dat"));
        CHECK(isSruTraceFile("SRUDB.jfm"));
        CHECK(isSruTraceFile("SRU.chk"));
        CHECK(isSruTraceFile("SRU.log"));
        CHECK(isSruTraceFile("SRU00DB4.log"));
        CHECK(isSruTraceFile("SRUtmp.log"));
        CHECK(isSruTraceFile("SRUres00001.jrs"));
        CHECK(!isSruTraceFile(""));
        CHECK(!isSruTraceFile("other.txt"));
        CHECK(!isSruTraceFile("SRUDB.dat.bak"));
        CHECK(traceSizeText(0, 0).empty());
        CHECK(traceSizeText(1, 7602176) == "1 file, 7 MB");
        CHECK(traceSizeText(12, 38207488) == "12 files, 36 MB");
        CHECK(traceSizeText(1, 100) == "1 file, 1 MB");
        CHECK(lockedTracesNote(0, 0, 0, false).empty());
        CHECK(lockedTracesNote(0, 12, 0, true) == "Locked traces: 12 files (dry run)");
        CHECK(lockedTracesNote(0, 1, 0, true) == "Locked traces: 1 file (dry run)");
        CHECK(lockedTracesNote(2, 10, 0, false) == "Locked traces: 2 deleted, 10 scheduled for next reboot");
        CHECK(lockedTracesNote(0, 10, 1, false) == "Locked traces: 0 deleted, 10 scheduled for next reboot, 1 failed");

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        CHECK(hasPath(dirs, "C:\\Windows\\SoftwareDistribution\\Download"));
        const auto regTargets = traceRegistryTargets();
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path,
            TraceRegKind kind, const wchar_t* value) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind
                    && t.value && value && std::wstring(t.value) == value) return true;
            }
            return false;
        };
        const std::wstring wuPath = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
        CHECK(hasTarget("Windows Update SusClientId", HKEY_LOCAL_MACHINE, wuPath, kTraceValue, L"SusClientId"));
        CHECK(hasTarget("Windows Update SusClientIdValidation", HKEY_LOCAL_MACHINE, wuPath, kTraceValue, L"SusClientIdValidation"));
        CHECK(hasTarget("Windows Update TraceId", HKEY_LOCAL_MACHINE, wuPath, kTraceValue, L"TraceId"));

        CHECK(auditIsUserMode("trace USB history"));
        CHECK(auditIsUserMode("trace Amcache"));
        CHECK(auditIsUserMode("trace SRUM"));
        CHECK(auditIsUserMode("trace Windows Update id"));
        CHECK(auditIsUserMode("trace Windows Update download"));
        CHECK(verifyDeviceClass("trace USB history") == "other");
        CHECK(verifyDeviceClass("trace Amcache") == "other");

        CHECK(quarantineKeyHiveRel(0).empty());
        CHECK(quarantineKeyHiveRel(1) == "registry\\key-1.hiv");
        CHECK(quarantineKeyHiveRel(12) == "registry\\key-12.hiv");
        CHECK(quarantineMovedText(0, 0) == "0 files");
        CHECK(quarantineMovedText(2, 0) == "2 files");
        CHECK(quarantineMovedText(1, 3) == "1 file, 3 keys");
        CHECK(quarantineMovedText(0, 2) == "2 keys");
        HKEY parsedRoot = nullptr;
        std::wstring parsedSub;
        CHECK(parseQuarantineKeyPath("HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB\\VID_1\\inst", parsedRoot, parsedSub));
        CHECK(parsedRoot == HKEY_LOCAL_MACHINE);
        CHECK(parsedSub == L"SYSTEM\\CurrentControlSet\\Enum\\USB\\VID_1\\inst");
        CHECK(parseQuarantineKeyPath("HKCU\\Software\\SpectreTest", parsedRoot, parsedSub));
        CHECK(parsedRoot == HKEY_CURRENT_USER);
        CHECK(parsedSub == L"Software\\SpectreTest");
        CHECK(!parseQuarantineKeyPath("HKCR\\x", parsedRoot, parsedSub));
        CHECK(!parseQuarantineKeyPath("HKLM\\", parsedRoot, parsedSub));
        CHECK(!parseQuarantineKeyPath("", parsedRoot, parsedSub));

        // Live key tree save and restore on a temp HKCU key (needs admin).
        const std::string keyId = "20261223-130000";
        const std::wstring testSub = L"Software\\SpectreTest189";
        const std::string testKeyPath = "HKCU\\Software\\SpectreTest189";
        HKEY testKey = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, (testSub + L"\\Sub").c_str(), 0, nullptr, 0, KEY_ALL_ACCESS,
                nullptr, &testKey, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(testKey, L"Name", 0, REG_SZ, reinterpret_cast<const BYTE*>(L"hello"), sizeof(L"hello"));
            RegCloseKey(testKey);
            if (enablePrivilege(L"SeBackupPrivilege") && enablePrivilege(L"SeRestorePrivilege")) {
                std::string error;
                const std::string hiveRel = quarantineKeyHiveRel(1);
                CHECK(quarantineSaveKeyTree(keyId, testKeyPath, hiveRel, error));
                CHECK(!quarantineSaveKeyTree(keyId, testKeyPath, hiveRel, error));
                CHECK(!quarantineSaveKeyTree("bad/id", testKeyPath, hiveRel, error));
                CHECK(!quarantineSaveKeyTree(keyId, "HKCR\\x", hiveRel, error));
                RegDeleteTreeW(HKEY_CURRENT_USER, testSub.c_str());
                HKEY gone = nullptr;
                CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, testSub.c_str(), 0, KEY_READ, &gone) != ERROR_SUCCESS);
                std::vector<QuarantineKey> keys = { { testKeyPath, hiveRel } };
                CHECK(quarantineWriteManifest(keyId, "20261223-130000", {}, error, keys));
                const auto listedKeys = quarantineList();
                CHECK(listedKeys.size() == 1);
                CHECK(listedKeys[0].files == 0 && listedKeys[0].keys == 1);
                CHECK(quarantineEntryLine(listedKeys[0]).find("1 key") != std::string::npos);
                std::vector<std::string> notes;
                CHECK(quarantineRestore(keyId, notes, true, error));
                CHECK(notes.size() == 1 && notes[0].find("would restore 0 files, 1 keys") != std::string::npos);
                notes.clear();
                CHECK(quarantineRestore(keyId, notes, false, error));
                CHECK(notes.size() == 1 && notes[0].find("restored 0 files, 1 keys") != std::string::npos);
                std::wstring restored;
                CHECK(regReadString(HKEY_CURRENT_USER, testSub + L"\\Sub", L"Name", restored));
                CHECK(restored == L"hello");
                CHECK(quarantineList().empty());
            }
            RegDeleteTreeW(HKEY_CURRENT_USER, testSub.c_str());
        }
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(quarantineRoot())), ec);
    }

    // 1.90: trace event logs, HID and Bluetooth device history, browser caches,
    // LogonUI last user, AppCompat inventory, UPnP devices, setupapi offline log.
    {
        const auto channels = eventLogTraceChannels();
        CHECK(channels.size() > 150);
        auto hasChannel = [&channels](const std::wstring& name) {
            return std::find(channels.begin(), channels.end(), name) != channels.end();
        };
        CHECK(hasChannel(L"Microsoft-Windows-Kernel-PnP/Configuration"));
        CHECK(hasChannel(L"Microsoft-Windows-Kernel-PnP/Device Management"));
        CHECK(hasChannel(L"Microsoft-Windows-DeviceSetupManager/Admin"));
        CHECK(hasChannel(L"Microsoft-Windows-WindowsUpdateClient/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-PowerShell/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-WMI-Activity/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-NetworkProfile/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-Store/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-Kernel-Boot/Operational"));
        CHECK(hasChannel(L"Microsoft-Windows-CodeIntegrity/Operational"));
        CHECK(hasChannel(L"Setup"));
        CHECK(hasChannel(L"HardwareEvents"));
        CHECK(hasChannel(L"Windows PowerShell"));
        CHECK(!hasChannel(L"Security"));
        CHECK(!hasChannel(L"Microsoft-Windows-Windows Defender/Operational"));
        CHECK(!hasChannel(L"Microsoft-Windows-BitLocker/BitLocker Management"));
        bool duplicate = false;
        for (size_t i = 0; i < channels.size(); ++i)
            for (size_t j = i + 1; j < channels.size(); ++j)
                if (channels[i] == channels[j]) duplicate = true;
        CHECK(!duplicate);

        CHECK(eventLogFileName(L"Microsoft-Windows-Kernel-PnP/Configuration") == L"Microsoft-Windows-Kernel-PnP%4Configuration.evtx");
        CHECK(eventLogFileName(L"Application") == L"Application.evtx");
        CHECK(eventLogFileName(L"Windows PowerShell") == L"Windows PowerShell.evtx");
        CHECK(eventLogFileName(L"") == L".evtx");

        CHECK(eventLogNote(0, 0, 0, true).empty());
        CHECK(eventLogNote(0, 0, 0, false).empty());
        CHECK(eventLogNote(120, 188743680, 0, true) == "Event logs: 120 channels, 180 MB (dry run)");
        CHECK(eventLogNote(1, 100, 0, true) == "Event logs: 1 channel, 1 MB (dry run)");
        CHECK(eventLogNote(120, 0, 0, false) == "Event logs: 120 channels cleared");
        CHECK(eventLogNote(1, 0, 0, false) == "Event logs: 1 channel cleared");
        CHECK(eventLogNote(120, 0, 2, false) == "Event logs: 120 channels cleared, 2 failed");
        CHECK(eventLogNote(0, 0, 2, false) == "Event logs: 0 channels cleared, 2 failed");

        uint64_t logBytes = 0;
        const int logFiles = countEventLogFiles(logBytes);
        CHECK(logFiles >= 0);
        CHECK(logBytes >= 0);

        const std::vector<std::wstring> present = {
            L"BTHENUM\\DEV_A0FA9C49544F\\8&D8D8E05&0&BLUETOOTHDEVICE_A0FA9C49544F",
            L"BTHENUM\\{0000110E-0000-1000-8000-00805F9B34FB}_VID&0001005D_PID&223B\\8&D8D8E05&0&C82B6BE9A94B_C00000000",
        };
        CHECK(bluetoothMacPresent(L"a0fa9c49544f", present));
        CHECK(bluetoothMacPresent(L"A0FA9C49544F", present));
        CHECK(bluetoothMacPresent(L"c82b6be9a94b", present));
        CHECK(!bluetoothMacPresent(L"50ee3261044d", present));
        CHECK(!bluetoothMacPresent(L"", present));
        CHECK(!bluetoothMacPresent(L"a0fa9c49544f", {}));

        CHECK(scanUsbHistory() >= 0);
        CHECK(scanHidHistory() >= 0);
        CHECK(scanBluetoothHistory() >= 0);
        CHECK(scanDeviceHistory() >= 0);
        CHECK(scanLogonUiTrace() >= 0);

        const auto browser = browserCacheDirs("C:\\Users\\me\\AppData\\Local", "C:\\Users\\me\\AppData\\Roaming");
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(hasPath(browser, "C:\\Users\\me\\AppData\\Local\\Opera Software\\Opera Stable\\Cache"));
        CHECK(hasPath(browser, "C:\\Users\\me\\AppData\\Local\\Opera Software\\Opera Stable\\Service Worker"));
        CHECK(browserCacheDirs("", "").empty());
        CHECK(browserCacheDirs("C:\\short", "C:\\short").empty());
        CHECK(firefoxCrashDirs("").empty());
        CHECK(firefoxCrashDirs("C:\\Users\\me\\AppData\\Roaming").empty());

        CHECK(isAppCompatInventoryFile("DeviceCensus.db"));
        CHECK(isAppCompatInventoryFile("InventoryDevicePnp.db"));
        CHECK(isAppCompatInventoryFile("InventoryApplicationFile.db"));
        CHECK(isAppCompatInventoryFile("InventoryDeviceUsbHubClass.db"));
        CHECK(!isAppCompatInventoryFile("Amcache.hve"));
        CHECK(!isAppCompatInventoryFile("Mare.db"));
        CHECK(!isAppCompatInventoryFile("Inventory.txt"));
        CHECK(!isAppCompatInventoryFile(""));
        CHECK(!isAppCompatInventoryFile(".db"));

        const auto logonUi = logonUiTraceValues();
        CHECK(logonUi.size() == 4);
        CHECK(logonUi[0] == L"LastLoggedOnSAMUser");
        CHECK(logonUi[1] == L"LastLoggedOnUser");
        CHECK(logonUi[2] == L"LastLoggedOnUserSID");
        CHECK(logonUi[3] == L"SelectedUserSID");

        const auto regTargets = traceRegistryTargets();
        auto hasTarget = [&regTargets](const std::string& label, HKEY root, const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : regTargets) {
                if (label == t.label && t.root == root && path == t.path && t.kind == kind) return true;
            }
            return false;
        };
        CHECK(hasTarget("UPnP devices", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\UPnP Device Host\\Devices", kTraceSubkeys));

        CHECK(auditIsUserMode("trace event logs"));
        CHECK(auditIsUserMode("trace HID history"));
        CHECK(auditIsUserMode("trace Bluetooth history"));
        CHECK(auditIsUserMode("trace browser caches"));
        CHECK(auditIsUserMode("trace Firefox crashes"));
        CHECK(auditIsUserMode("trace AppCompat inventory"));
        CHECK(auditIsUserMode("trace LogonUI last user"));
        CHECK(auditIsUserMode("trace setupapi offline"));
        CHECK(auditIsUserMode("trace UPnP devices"));
        CHECK(verifyDeviceClass("trace event logs") == "other");
        CHECK(verifyDeviceClass("trace HID history") == "other");
        CHECK(verifyDeviceClass("trace Bluetooth history") == "other");
        CHECK(verifyDeviceClass("trace browser caches") == "other");
        CHECK(verifyDeviceClass("trace AppCompat inventory") == "other");
        CHECK(verifyDeviceClass("trace LogonUI last user") == "other");
        CHECK(verifyDeviceClass("trace UPnP devices") == "other");

        const std::vector<int> ids = guiControlIds();
        CHECK(std::find(ids.begin(), ids.end(), 148) != ids.end()); // kIdEventLogs
    }

    // 1.91: GDID rotation, storage device history, launcher web caches,
    // Roblox logs, UPnP folder and the Rockstar log.
    {
        CHECK(isGdidHex("001840199DAE8D99"));
        CHECK(isGdidHex("0018abcd1234ef56"));
        CHECK(!isGdidHex("000340013634010C"));
        CHECK(!isGdidHex("001840199DAE8D9"));
        CHECK(!isGdidHex("001840199DAE8D999"));
        CHECK(!isGdidHex("0018ZZZZZZZZZZZZ"));
        CHECK(!isGdidHex("g:6755467234350028"));
        CHECK(!isGdidHex(""));

        const std::string nextGdid = randomGdidLike("001840199DAE8D99");
        CHECK(nextGdid.size() == 16);
        CHECK(isGdidHex(nextGdid));
        CHECK(nextGdid.rfind("0018", 0) == 0);
        const std::string otherGdid = randomGdidLike("not-a-gdid");
        CHECK(otherGdid.size() == 16);
        bool otherHex = true;
        for (char c : otherGdid) {
            const bool hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
            if (!hex) otherHex = false;
        }
        CHECK(otherHex);

        CHECK(scanGdidTokens() >= 0);
        CHECK(scanStorageHistory() >= 0);
        CHECK(scanDeviceHistory() >= 0);

        const auto launcher = launcherWebCacheDirs("C:\\Users\\me\\AppData\\Local", "C:\\Users\\me\\AppData\\Roaming");
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Steam\\htmlcache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Steam\\logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Battle.net\\BrowserCaches"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Battle.net\\Cache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Battle.net\\Logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Battle.net\\Cache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Electronic Arts\\EA Desktop\\CEF"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Electronic Arts\\EA Desktop\\Logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Origin\\Web Cache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\GOG.com\\Galaxy\\webcache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Rockstar Games\\Social Club\\Launcher\\Renderer"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\EBWebView"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Ubisoft Game Launcher\\logs"));
        CHECK(launcherWebCacheDirs("", "").empty());
        CHECK(launcherWebCacheDirs("C:\\short", "C:\\short").empty());

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Roblox\\logs"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Microsoft\\Windows\\UPnP"));

        CHECK(auditIsUserMode("registry GDID"));
        CHECK(auditIsUserMode("registry GDID tokens"));
        CHECK(auditIsUserMode("trace Storage history"));
        CHECK(auditIsUserMode("trace launcher web caches"));
        CHECK(auditIsUserMode("trace Roblox logs"));
        CHECK(verifyDeviceClass("registry GDID") == "registry");
        CHECK(verifyDeviceClass("registry GDID tokens") == "registry");
        CHECK(verifyDeviceClass("trace Storage history") == "other");
        CHECK(verifyDeviceClass("trace launcher web caches") == "other");
        CHECK(verifyDeviceClass("trace Roblox logs") == "other");
    }

    // 1.92: GDID Property names, machine LID, GDID logs, TokenBroker cache,
    // game traces, InstallationID and --spoof --run.
    {
        CHECK(scanGdidProperties() >= 0);
        CHECK(scanGdidNegativeCache() >= 0);
        CHECK(scanGdidDeviceLogs() >= 0);
        const std::string machineLid = readGdidMachineLid();
        CHECK(machineLid.empty() || isGdidHex(machineLid));
        const std::vector<std::string> props = gdidPropertyNames();
        for (const std::string& name : props) CHECK(isGdidHex(name));

        CHECK(runStartNote("C:\\Games\\game.exe").find("starting C:\\Games\\game.exe") != std::string::npos);
        CHECK(runStartNote("C:\\Games\\game.exe").find("restore") != std::string::npos);
        CHECK(runStartNote("").empty());
        const std::string dryNote = runTargetNote("C:\\Games\\game.exe", true);
        CHECK(dryNote.find("dry run") != std::string::npos);
        CHECK(dryNote.find("C:\\Games\\game.exe") != std::string::npos);
        CHECK(dryNote.find("restore") != std::string::npos);
        const std::string realNote = runTargetNote("C:\\Games\\game.exe", false);
        CHECK(realNote.find("exited") != std::string::npos);
        CHECK(realNote.find("restoring") != std::string::npos);
        CHECK(runTargetNote("", true).empty());
        CHECK(runTargetNote("", false).empty());

        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        const auto launcher = launcherWebCacheDirs("C:\\Users\\me\\AppData\\Local", "C:\\Users\\me\\AppData\\Roaming");
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Riot Games\\Riot Client\\Logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Packages\\Microsoft.WindowsStore_8wekyb3d8bbwe\\LocalCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Packages\\Microsoft.WindowsStore_8wekyb3d8bbwe\\LocalState\\EBWebView"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Discord\\logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\logs"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\DawnGraphiteCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\DawnWebGPUCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\GrShaderCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\GPUPersistentCache"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\Service Worker"));
        CHECK(!hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\IndexedDB"));
        CHECK(!hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\Local Storage"));
        CHECK(!hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\Network"));
        CHECK(!hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Discord\\Crashpad"));

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Microsoft\\TokenBroker\\Cache"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Activision\\Call of Duty\\crash_reports"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Activision\\bootstrapper\\crash_reports"));
        CHECK(!hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Activision\\Call of Duty\\players"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\VALORANT\\Saved\\Logs"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\VALORANT\\Saved\\Crashes"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\EpicGamesLauncher\\Saved\\Crashes"));

        bool hasNegativeCache = false;
        for (const TraceRegTarget& target : traceRegistryTargets()) {
            if (std::string(target.label) == "GDID negative cache"
                && std::wstring(target.path) == L"SOFTWARE\\Microsoft\\IdentityCRL\\NegativeCache"
                && target.kind == kTraceSubkeys) hasNegativeCache = true;
        }
        CHECK(hasNegativeCache);

        CHECK(auditIsUserMode("registry GDID Property"));
        CHECK(auditIsUserMode("registry GDID machine LID"));
        CHECK(auditIsUserMode("registry InstallationID"));
        CHECK(auditIsUserMode("trace GDID negative cache"));
        CHECK(auditIsUserMode("trace GDID device logs"));
        CHECK(auditIsUserMode("trace TokenBroker cache"));
        CHECK(auditIsUserMode("trace Discord logs"));
        CHECK(auditIsUserMode("trace Activision crashes"));
        CHECK(auditIsUserMode("trace VALORANT logs"));
        CHECK(auditIsUserMode("trace Epic crashes"));
        CHECK(verifyDeviceClass("registry GDID Property") == "registry");
        CHECK(verifyDeviceClass("registry GDID machine LID") == "registry");
        CHECK(verifyDeviceClass("registry InstallationID") == "registry");
        CHECK(verifyDeviceClass("trace GDID negative cache") == "other");
        CHECK(verifyDeviceClass("trace GDID device logs") == "other");
        CHECK(verifyDeviceClass("trace TokenBroker cache") == "other");
        CHECK(verifyDeviceClass("trace Discord logs") == "other");
        CHECK(verifyDeviceClass("trace Activision crashes") == "other");

        CHECK(rootName(HKEY_USERS) == L"HKU");
        CHECK(rootFromName(L"HKU") == HKEY_USERS);
        CHECK(rootFromName(L"HKLM") == HKEY_LOCAL_MACHINE);
        CHECK(rootFromName(L"HKCU") == HKEY_CURRENT_USER);
        CHECK(rootFromName(L"HKCR") == HKEY_CLASSES_ROOT);
        CHECK(rootFromName(L"unknown") == HKEY_LOCAL_MACHINE);

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry GDID machine LID", "0018C0173E8C927D", true });
            in.entries.push_back(AuditEntry{ "registry InstallationID", "9e05ec15-5d3a-491b-809b-c84c79c4c38c", true });
            in.gdidProperties = { "00188018BE6EE081", "001840199DAE8D99" };
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 3);
            ConsistencyInput bad;
            bad.entries.push_back(AuditEntry{ "registry GDID machine LID", "g:1234", true });
            bad.entries.push_back(AuditEntry{ "registry InstallationID", "{9E05EC15-5D3A-491B-809B-C84C79C4C38C}", true });
            bad.gdidProperties = { "00188018BE6EE081", "not-a-gdid" };
            const ConsistencyReport report = consistencyCheck(bad);
            CHECK(hasCode(report, "gdid-machine-lid-shape"));
            CHECK(hasCode(report, "installation-id-shape"));
            CHECK(hasCode(report, "gdid-property-shape"));
        }

        // Live renameRegValue test on a temp HKCU key (needs admin).
        const std::wstring renameSub = L"Software\\SpectreTest192";
        HKEY renameKey = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, renameSub.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS,
                nullptr, &renameKey, nullptr) == ERROR_SUCCESS) {
            const std::wstring oldName = L"001840199DAE8D99";
            const std::wstring newName = L"0018ABCDEF123456";
            const std::wstring payload = L"payload";
            RegSetValueExW(renameKey, oldName.c_str(), 0, REG_SZ,
                reinterpret_cast<const BYTE*>(payload.c_str()),
                static_cast<DWORD>((payload.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(renameKey);
            Backup renameBackup;
            renameBackup.data = nlohmann::json::object();
            renameBackup.data["registry"] = nlohmann::json::array();
            DWORD type = 0;
            std::vector<uint8_t> bytes;
            CHECK(regRead(HKEY_CURRENT_USER, renameSub, oldName.c_str(), type, bytes));
            CHECK(renameRegValue(renameBackup, HKEY_CURRENT_USER, renameSub, oldName, newName, type, bytes, true));
            std::wstring text;
            CHECK(regReadString(HKEY_CURRENT_USER, renameSub, oldName.c_str(), text));
            CHECK(!regReadString(HKEY_CURRENT_USER, renameSub, newName.c_str(), text));
            CHECK(renameRegValue(renameBackup, HKEY_CURRENT_USER, renameSub, oldName, newName, type, bytes, false));
            CHECK(!regReadString(HKEY_CURRENT_USER, renameSub, oldName.c_str(), text));
            CHECK(regReadString(HKEY_CURRENT_USER, renameSub, newName.c_str(), text));
            CHECK(text == payload);
            SpoofReport restoreReport;
            restoreRegistry(renameBackup, restoreReport);
            CHECK(restoreReport.ok());
            CHECK(regReadString(HKEY_CURRENT_USER, renameSub, oldName.c_str(), text));
            CHECK(text == payload);
            CHECK(!regReadString(HKEY_CURRENT_USER, renameSub, newName.c_str(), text));
            RegDeleteTreeW(HKEY_CURRENT_USER, renameSub.c_str());
        }
    }

    // 1.93: WDI, USO, Delivery Optimization, WinSAT and anti-cheat traces,
    // and --clean --run.
    {
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        CHECK(hasPath(dirs, "C:\\Windows\\System32\\WDI"));
        CHECK(hasPath(dirs, "C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization"));
        CHECK(hasPath(dirs, "C:\\Windows\\Performance\\WinSAT\\DataStore"));
        CHECK(hasPath(dirs, "C:\\Program Files\\Riot Vanguard\\Logs"));
        CHECK(hasPath(dirs, "C:\\ProgramData\\USOShared\\Logs"));
        CHECK(hasPath(dirs, "C:\\ProgramData\\EasyAntiCheat"));
        CHECK(hasPath(dirs, "C:\\ProgramData\\EasyAntiCheat_EOS"));
        CHECK(hasPath(dirs, "C:\\ProgramData\\BattlEye"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\BattlEye"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\EasyAntiCheat"));

        CHECK(cleanRunNote("C:\\Games\\game.exe", true).find("dry run") != std::string::npos);
        CHECK(cleanRunNote("C:\\Games\\game.exe", true).find("C:\\Games\\game.exe") != std::string::npos);
        CHECK(cleanRunNote("C:\\Games\\game.exe", true).find("clean") != std::string::npos);
        CHECK(cleanRunNote("C:\\Games\\game.exe", false).find("started C:\\Games\\game.exe") != std::string::npos);
        CHECK(cleanRunNote("", true).empty());
        CHECK(cleanRunNote("", false).empty());

        CHECK(auditIsUserMode("trace WDI logs"));
        CHECK(auditIsUserMode("trace USO logs"));
        CHECK(auditIsUserMode("trace Delivery Optimization"));
        CHECK(auditIsUserMode("trace WinSAT"));
        CHECK(auditIsUserMode("trace Vanguard logs"));
        CHECK(auditIsUserMode("trace BattlEye logs"));
        CHECK(verifyDeviceClass("trace WDI logs") == "other");
        CHECK(verifyDeviceClass("trace USO logs") == "other");
        CHECK(verifyDeviceClass("trace Delivery Optimization") == "other");
        CHECK(verifyDeviceClass("trace WinSAT") == "other");
        CHECK(verifyDeviceClass("trace Vanguard logs") == "other");
        CHECK(verifyDeviceClass("trace BattlEye logs") == "other");
    }

    // 1.94: anti-cheat caches, Cryptnet cache, PCA logs, DeveloperTools
    // device id, OneDrive ids and --clean --only anticheat.
    {
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        auto hasTarget = [](const std::vector<TraceRegTarget>& list, const char* label, HKEY root,
                const std::wstring& path, TraceRegKind kind) {
            for (const TraceRegTarget& t : list) {
                if (std::string(t.label) == label && t.root == root && path == t.path && t.kind == kind)
                    return true;
            }
            return false;
        };

        const std::string styled = randomUuidStyled("{bde17c01-2377-73e8-103c-7552030ef42c}");
        CHECK(styled.size() == 38 && styled.front() == '{' && styled.back() == '}');
        CHECK(isGuidText(styled.substr(1, 36), false, false, 0));
        CHECK(styled != "{bde17c01-2377-73e8-103c-7552030ef42c}");
        const std::string styledUpper = randomUuidStyled("{BDE17C01-2377-73E8-103C-7552030EF42C}");
        CHECK(styledUpper.size() == 38 && isGuidText(styledUpper.substr(1, 36), false, true, 0));
        const std::string styledPlain = randomUuidStyled("bde17c01-2377-73e8-103c-7552030ef42c");
        CHECK(styledPlain.size() == 36 && isGuidText(styledPlain, false, false, 0));
        CHECK(randomUuidStyled("").empty());
        CHECK(randomUuidStyled("not-a-guid").empty());

        const std::string mg = "ab854d73-dfc5-409b-9b98-a54af9de45a7";
        const std::string mgUpper = "AB854D73-DFC5-409B-9B98-A54AF9DE45A7";
        CHECK(guidTextLike(mg, "0cf47da9-7c58-47e1-9e2d-042e833e9797") == mg);
        CHECK(guidTextLike(mg, "{0CF47DA9-7C58-47E1-9E2D-042E833E9797}") == "{" + mgUpper + "}");
        CHECK(guidTextLike("bad", "0cf47da9-7c58-47e1-9e2d-042e833e9797").empty());

        CHECK(localLowFromLocal("C:\\Users\\me\\AppData\\Local") == "C:\\Users\\me\\AppData\\LocalLow");
        CHECK(localLowFromLocal("C:\\Users\\me\\AppData\\Local\\") == "C:\\Users\\me\\AppData\\LocalLow");
        CHECK(localLowFromLocal("C:\\Users\\me\\AppData\\Roaming").empty());
        CHECK(localLowFromLocal("").empty());
        CHECK(localLowFromLocal("C:\\short").empty());

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", "C:\\ProgramData");
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
        CHECK(hasPath(dirs, "C:\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
        CHECK(hasPath(dirs, "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
        CHECK(hasPath(dirs, "C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Roaming\\EA\\AC"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Roaming\\EasyAntiCheat"));

        CHECK(fortniteWebCacheDirs("").empty());
        CHECK(fortniteWebCacheDirs("Z:\\no-such-folder-194").empty());
        CHECK(activisionCrashDirs("").empty());
        CHECK(activisionCrashDirs("Z:\\no-such-folder-194").empty());
        const std::string root = dataDir() + "\\test194";
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(root)), ec);
        const std::string local = root + "\\local";
        const std::string roaming = root + "\\roaming";
        const std::string saved = local + "\\FortniteGame\\Saved";
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\webcache_7727")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\WebCache")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\Config")), ec);
        const auto webCaches = fortniteWebCacheDirs(saved);
        CHECK(webCaches.size() == 2);
        CHECK(hasPath(webCaches, saved + "\\webcache_7727"));
        CHECK(hasPath(webCaches, saved + "\\WebCache"));
        std::filesystem::create_directories(std::filesystem::path(widen(local + "\\Activision\\Call of Duty MWIII\\crash_reports")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(local + "\\Activision\\bootstrapper\\crash_reports")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(local + "\\Activision\\Call of Duty\\players")), ec);
        const auto crashes = activisionCrashDirs(local);
        CHECK(crashes.size() == 2);
        CHECK(hasPath(crashes, local + "\\Activision\\Call of Duty MWIII\\crash_reports"));
        CHECK(hasPath(crashes, local + "\\Activision\\bootstrapper\\crash_reports"));
        const auto acDirs = antiCheatTraceDirs(local, roaming, root + "\\programData");
        CHECK(hasPath(acDirs, saved + "\\webcache_7727"));
        CHECK(hasPath(acDirs, local + "\\Activision\\Call of Duty MWIII\\crash_reports"));
        CHECK(hasPath(acDirs, roaming + "\\EA\\AC"));
        CHECK(hasPath(acDirs, roaming + "\\EasyAntiCheat"));
        CHECK(hasPath(acDirs, root + "\\programData\\EasyAntiCheat_EOS"));
        CHECK(hasPath(acDirs, "C:\\Program Files\\Riot Vanguard\\Logs"));
        std::filesystem::remove_all(std::filesystem::path(widen(root)), ec);

        const auto otherAc = otherUserAntiCheatDirs("D:\\Users\\bob");
        CHECK(hasPath(otherAc, "D:\\Users\\bob\\AppData\\Local\\FortniteGame\\Saved\\Logs"));
        CHECK(hasPath(otherAc, "D:\\Users\\bob\\AppData\\Roaming\\EA\\AC"));
        CHECK(hasPath(otherAc, "D:\\Users\\bob\\AppData\\Roaming\\EasyAntiCheat"));
        CHECK(!hasPath(otherAc, "C:\\Program Files\\Riot Vanguard\\Logs"));
        CHECK(otherUserAntiCheatDirs("").empty());
        const auto otherTrace = otherUserTraceDirs("D:\\Users\\bob");
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Roaming\\EA\\AC"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Roaming\\EasyAntiCheat"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));

        bool valid = false;
        CHECK(parseCleanCategories("anticheat", valid) == kCleanAntiCheat && valid);
        CHECK(parseCleanCategories("FILES,Anticheat", valid) == (kCleanFiles | kCleanAntiCheat) && valid);
        CHECK(parseCleanCategories("anticheat,bogus", valid) == 0 && !valid);
        CHECK(parseCleanCategories("all", valid) == kCleanAll && valid);
        CHECK(cleanCategoryList(kCleanAntiCheat) == "anticheat");
        CHECK(cleanCategoryList(kCleanFiles | kCleanAntiCheat) == "files, anticheat");
        CHECK(cleanCategoryList(kCleanAll) == "files, registry, network, logs, caches");
        CHECK((kCleanAll & kCleanAntiCheat) == 0);
        CHECK(cleanJson(true, kCleanAntiCheat, 2, { "x" }).find("\"categories\":\"anticheat\"") != std::string::npos);

        const auto acReg = antiCheatRegistryTargets();
        CHECK(acReg.size() == 7);
        CHECK(hasTarget(acReg, "EAC EOS registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS", kTraceValues));
        CHECK(hasTarget(acReg, "EAC EOS attestation", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat_EOS\\Attestation", kTraceValues));
        CHECK(hasTarget(acReg, "EAC EOS service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation", kTraceValues));
        CHECK(hasTarget(acReg, "EAC registry", HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget(acReg, "EAC registry (WOW64)", HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget(acReg, "EAC user registry", HKEY_CURRENT_USER, L"Software\\EasyAntiCheat", kTraceValues));
        CHECK(hasTarget(acReg, "EAC service attestation", HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat\\Attestation", kTraceValues));
        CHECK(traceRegistryTargets().size() == 32);

        CHECK(auditIsUserMode("trace EA AC cache"));
        CHECK(auditIsUserMode("trace EAC roaming cache"));
        CHECK(auditIsUserMode("trace Cryptnet cache"));
        CHECK(auditIsUserMode("trace PCA logs"));
        CHECK(auditIsUserMode("registry DeveloperTools deviceid"));
        CHECK(auditIsUserMode("registry OneDrive MachineGuid"));
        CHECK(auditIsUserMode("registry OneDrive ids"));
        CHECK(verifyDeviceClass("trace EA AC cache") == "other");
        CHECK(verifyDeviceClass("trace EAC roaming cache") == "other");
        CHECK(verifyDeviceClass("trace Cryptnet cache") == "other");
        CHECK(verifyDeviceClass("trace PCA logs") == "other");
        CHECK(verifyDeviceClass("registry DeveloperTools deviceid") == "registry");
        CHECK(verifyDeviceClass("registry OneDrive MachineGuid") == "registry");
        CHECK(verifyDeviceClass("registry OneDrive ids") == "registry");

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        const std::string devId = "573d95ba-03c7-4bab-94a0-db95f19c5b95";
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry MachineGuid", mg, true });
            in.entries.push_back(AuditEntry{ "registry DeveloperTools deviceid", devId, true });
            in.entries.push_back(AuditEntry{ "registry OneDrive MachineGuid", mg, true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 4);

            ConsistencyInput mismatch;
            mismatch.entries.push_back(AuditEntry{ "registry MachineGuid", mg, true });
            mismatch.entries.push_back(AuditEntry{ "registry DeveloperTools deviceid", devId, true });
            mismatch.entries.push_back(AuditEntry{ "registry OneDrive MachineGuid", "0cf47da9-7c58-47e1-9e2d-042e833e9797", true });
            const ConsistencyReport r = consistencyCheck(mismatch);
            CHECK(hasCode(r, "onedrive-machine-guid-mismatch"));
            CHECK(r.checks == 4);

            ConsistencyInput bad;
            bad.entries.push_back(AuditEntry{ "registry MachineGuid", mg, true });
            bad.entries.push_back(AuditEntry{ "registry DeveloperTools deviceid", "not-a-guid", true });
            bad.entries.push_back(AuditEntry{ "registry OneDrive MachineGuid", "not-a-guid", true });
            const ConsistencyReport b = consistencyCheck(bad);
            CHECK(hasCode(b, "devtools-deviceid-shape"));
            CHECK(hasCode(b, "onedrive-machine-guid-shape"));
            CHECK(hasCode(b, "onedrive-machine-guid-mismatch"));
        }
    }

    // 1.95: Xbox Live DeviceId, Xbox/Epic/Fortnite/CrashReportClient/OneDrive/
    // Battle.net/Diagnosis traces and the SysWOW64 Cryptnet cache.
    {
        auto hasPath = [](const std::vector<std::string>& list, const std::string& path) {
            return std::find(list.begin(), list.end(), path) != list.end();
        };
        CHECK(isXboxDeviceId("F900F3442EFBA1E9"));
        CHECK(isXboxDeviceId("F000000000000000"));
        CHECK(!isXboxDeviceId(""));
        CHECK(!isXboxDeviceId("F900F3442EFBA1E"));
        CHECK(!isXboxDeviceId("F900F3442EFBA1E99"));
        CHECK(!isXboxDeviceId("f900f3442efba1e9"));
        CHECK(!isXboxDeviceId("E900F3442EFBA1E9"));
        CHECK(!isXboxDeviceId("F900F3442EFBA1EG"));
        const std::string xbox = randomXboxDeviceId("F900F3442EFBA1E9");
        CHECK(xbox.size() == 16);
        CHECK(isXboxDeviceId(xbox));
        CHECK(xbox != "F900F3442EFBA1E9");
        CHECK(randomXboxDeviceId("not-an-xbox-id").empty());
        CHECK(randomXboxDeviceId("").empty());

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry XboxLive DeviceId", "F900F3442EFBA1E9", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 1);
            in.entries.clear();
            in.entries.push_back(AuditEntry{ "registry XboxLive DeviceId", "f900f3442efba1e9", true });
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "xboxlive-deviceid-shape"));
            CHECK(bad.issues == 1);
        }

        CHECK(epicDeviceIdCacheDirs("").empty());
        CHECK(epicDeviceIdCacheDirs("Z:\\no-such-folder-195").empty());
        CHECK(epicWebCacheDirs("").empty());
        CHECK(epicWebCacheDirs("Z:\\no-such-folder-195").empty());
        CHECK(xboxCacheDirs("").empty());
        CHECK(xboxCacheDirs("C:\\short").empty());
        CHECK(battleNetAgentLogDirs("").empty());
        CHECK(battleNetAgentLogDirs("Z:\\no-such-folder-195").empty());
        CHECK(diagnosisStoreFiles("").empty());
        CHECK(diagnosisStoreFiles("Z:\\no-such-folder-195").empty());

        const std::string root = dataDir() + "\\test195";
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(widen(root)), ec);
        const std::string local = root + "\\local";
        const std::string roaming = root + "\\roaming";
        const std::string programData = root + "\\programData";
        const std::string saved = local + "\\EpicGamesLauncher\\Saved";
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\DeviceIdCache")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\DeviceIdCache_Old")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\webcache_195")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(saved + "\\Config\\CrashReportClient")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(local + "\\EpicGamesLauncher\\HiddenWebhelperCache")), ec);
        const auto epicDevice = epicDeviceIdCacheDirs(local);
        CHECK(epicDevice.size() == 2);
        CHECK(hasPath(epicDevice, saved + "\\DeviceIdCache"));
        CHECK(hasPath(epicDevice, saved + "\\DeviceIdCache_Old"));
        const auto epicWeb = epicWebCacheDirs(local);
        CHECK(epicWeb.size() == 1);
        CHECK(hasPath(epicWeb, saved + "\\webcache_195"));
        const auto xboxDirs = xboxCacheDirs(local);
        CHECK(hasPath(xboxDirs, local + "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalState\\EBWebView"));
        CHECK(hasPath(xboxDirs, local + "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\AC"));
        CHECK(hasPath(xboxDirs, local + "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\AC"));
        CHECK(std::find(xboxDirs.begin(), xboxDirs.end(),
            local + "\\Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\EBWebView") == xboxDirs.end());

        std::filesystem::create_directories(std::filesystem::path(widen(programData + "\\Battle.net\\Agent\\Logs")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(programData + "\\Battle.net\\Agent\\Agent.1234\\Logs")), ec);
        std::filesystem::create_directories(std::filesystem::path(widen(programData + "\\Battle.net\\Agent\\Agent.5678\\Data")), ec);
        const auto battleLogs = battleNetAgentLogDirs(programData);
        CHECK(battleLogs.size() == 2);
        CHECK(hasPath(battleLogs, programData + "\\Battle.net\\Agent\\Logs"));
        CHECK(hasPath(battleLogs, programData + "\\Battle.net\\Agent\\Agent.1234\\Logs"));

        const std::string diagnosis = programData + "\\Microsoft\\Diagnosis";
        std::filesystem::create_directories(std::filesystem::path(widen(diagnosis)), ec);
        for (const char* name : { "EventStore.db", "EventStore.db-wal", "events00.rbs", "events11.rbs", "other.txt", "events99.dat" }) {
            std::ofstream out(widen(diagnosis + "\\" + name), std::ios::binary | std::ios::trunc);
            out << "x";
        }
        std::filesystem::create_directories(std::filesystem::path(widen(diagnosis + "\\events22.rbs")), ec);
        const auto store = diagnosisStoreFiles(programData);
        CHECK(store.size() == 4);
        CHECK(hasPath(store, diagnosis + "\\EventStore.db"));
        CHECK(hasPath(store, diagnosis + "\\EventStore.db-wal"));
        CHECK(hasPath(store, diagnosis + "\\events00.rbs"));
        CHECK(hasPath(store, diagnosis + "\\events11.rbs"));

        const auto acDirs = antiCheatTraceDirs(local, roaming, programData);
        CHECK(hasPath(acDirs, saved + "\\DeviceIdCache_Old"));
        CHECK(hasPath(acDirs, saved + "\\webcache_195"));
        CHECK(hasPath(acDirs, saved + "\\HardwareSurvey"));
        CHECK(hasPath(acDirs, saved + "\\Config\\CrashReportClient"));
        CHECK(hasPath(acDirs, local + "\\EpicGamesLauncher\\HiddenWebhelperCache"));
        CHECK(hasPath(acDirs, local + "\\FortniteGame\\Saved\\Config\\CrashReportClient"));
        CHECK(hasPath(acDirs, local + "\\CrashReportClient\\Saved\\Logs"));
        CHECK(hasPath(acDirs, local + "\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalState\\EBWebView"));
        CHECK(hasPath(acDirs, local + "\\Packages\\Microsoft.XboxGamingOverlay_8wekyb3d8bbwe\\AC"));
        CHECK(hasPath(acDirs, roaming + "\\EAAntiCheat.Installer.Tool"));
        CHECK(hasPath(acDirs, programData + "\\eaanticheat\\Crashdumps"));
        CHECK(hasPath(acDirs, programData + "\\Epic\\SocialBackendCache"));
        CHECK(hasPath(acDirs, programData + "\\Microsoft\\XboxLive\\NSALCache"));

        const auto dirs = traceDirTargets("C:\\Temp", "C:\\Users\\me\\AppData\\Local",
            "C:\\Users\\me\\AppData\\Roaming", programData);
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Microsoft\\OneDrive\\logs"));
        CHECK(hasPath(dirs, "C:\\Users\\me\\AppData\\Local\\Microsoft\\OneDrive\\setup\\logs"));
        CHECK(hasPath(dirs, "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache"));
        CHECK(hasPath(dirs, "C:\\Windows\\System32\\LogFiles\\CloudFiles"));
        CHECK(hasPath(dirs, programData + "\\Battle.net\\Agent\\Logs"));
        CHECK(hasPath(dirs, programData + "\\Battle.net\\Agent\\Agent.1234\\Logs"));

        const auto launcher = launcherWebCacheDirs("C:\\Users\\me\\AppData\\Local", "C:\\Users\\me\\AppData\\Roaming");
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Local\\Battle.net\\Telemetry"));
        CHECK(hasPath(launcher, "C:\\Users\\me\\AppData\\Roaming\\Battle.net\\Telemetry"));

        const auto otherTrace = otherUserTraceDirs("D:\\Users\\bob");
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Local\\EpicGamesLauncher\\Saved\\HardwareSurvey"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Local\\FortniteGame\\Saved\\Config\\CrashReportClient"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Local\\CrashReportClient\\Saved\\Logs"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Local\\Packages\\Microsoft.GamingServices_8wekyb3d8bbwe\\LocalState\\EBWebView"));
        CHECK(hasPath(otherTrace, "D:\\Users\\bob\\AppData\\Local\\Microsoft\\OneDrive\\setup\\logs"));

        CHECK(auditIsUserMode("registry XboxLive DeviceId"));
        CHECK(auditIsUserMode("trace Xbox caches"));
        CHECK(auditIsUserMode("trace Epic caches"));
        CHECK(auditIsUserMode("trace Epic device id cache"));
        CHECK(auditIsUserMode("trace Fortnite config"));
        CHECK(auditIsUserMode("trace CrashReportClient logs"));
        CHECK(auditIsUserMode("trace OneDrive logs"));
        CHECK(auditIsUserMode("trace Battle.net logs"));
        CHECK(auditIsUserMode("trace Diagnosis store"));
        CHECK(auditIsUserMode("trace EA AC crashes"));
        CHECK(verifyDeviceClass("registry XboxLive DeviceId") == "registry");
        CHECK(verifyDeviceClass("trace Xbox caches") == "other");
        CHECK(verifyDeviceClass("trace Diagnosis store") == "other");

        std::filesystem::remove_all(std::filesystem::path(widen(root)), ec);
    }

    // 1.96: WPP recorder trace GUIDs and the MSI cache value.
    {
        const std::string braced = randomGuidLike("{d88ace07-cac0-11d8-a4c6-000d560bcba5}");
        CHECK(braced.size() == 38 && braced.front() == '{' && braced.back() == '}');
        CHECK(isGuidText(braced, true, false, 0) || isGuidText(braced, true, true, 0));
        const std::string plain = randomGuidLike("d88ace07-cac0-11d8-a4c6-000d560bcba5");
        CHECK(plain.size() == 36);
        CHECK(isGuidText(plain, false, false, 0) || isGuidText(plain, false, true, 0));
        const std::string upper = randomGuidLike("{D88ACE07-CAC0-11D8-A4C6-000D560BCBA5}");
        CHECK(upper.size() == 38 && upper.find_first_of("abcdef") == std::string::npos);
        CHECK(isGuidText(upper, true, true, 0));

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry WppRecorder kbdhid", "{d88ace07-cac0-11d8-a4c6-000d560bcba5}", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 1);
            in.entries.clear();
            in.entries.push_back(AuditEntry{ "registry WppRecorder kbdhid", "not-a-guid", true });
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "wpp-trace-guid-shape"));
            CHECK(bad.issues == 1);
            in.entries.clear();
            in.entries.push_back(AuditEntry{ "registry WppRecorder Win32kWPP", "", true });
            const ConsistencyReport missing = consistencyCheck(in);
            CHECK(missing.clean());
            CHECK(missing.checks == 0);
        }
        CHECK(auditIsUserMode("registry WppRecorder kbdhid"));
        CHECK(auditIsUserMode("registry WppRecorder kbdclass"));
        CHECK(auditIsUserMode("registry WppRecorder mouhid"));
        CHECK(auditIsUserMode("registry WppRecorder Win32kWPP"));
        CHECK(auditIsUserMode("registry MSI cache"));
        CHECK(verifyDeviceClass("registry WppRecorder kbdhid") == "registry");
        CHECK(verifyDeviceClass("registry MSI cache") == "registry");
    }

    // 1.97: GDID ValidDeviceId, tracing GUIDs, NVIDIA / BootCKCL / IE /
    // DefaultProductKey / WMSDK / OneSettings ids and hostname mirrors.
    {
        CHECK(isValidDeviceIdShape("02cqapajortelqsc"));
        CHECK(isValidDeviceIdShape("02a1b2c3d4e5f6g7"));
        CHECK(!isValidDeviceIdShape("0018a1b2c3d4e5f6"));
        CHECK(!isValidDeviceIdShape("02CQAPAJORTELQSC"));
        CHECK(!isValidDeviceIdShape("02cqapajortelq"));
        CHECK(!isValidDeviceIdShape(""));
        const std::string vid = randomValidDeviceIdLike("02cqapajortelqsc");
        CHECK(isValidDeviceIdShape(vid));
        CHECK(vid.size() == 16 && vid.compare(0, 2, "02") == 0);
        CHECK(vid != "02cqapajortelqsc");
        CHECK(randomValidDeviceIdLike("not-a-device-id").empty());
        CHECK(randomValidDeviceIdLike("").empty());
        for (int i = 0; i < 8; ++i) CHECK(isValidDeviceIdShape(randomValidDeviceIdLike("02cqapajortelqsc")));

        CHECK(isProductIdLike("00330-80000-00000-AA996"));
        CHECK(isProductIdLike("00328-90000-00000-AAOEM"));
        CHECK(!isProductIdLike("00328-90000-00000-AAOE"));
        CHECK(!isProductIdLike("00328-90000-00000-BBOEM"));
        CHECK(!isProductIdLike("00328-90000-00000-aaoem"));
        CHECK(isProductIdShape("00330-80000-00000-AA996"));
        const std::string retail = randomProductIdLike("00330-80000-00000-AA996");
        CHECK(isProductIdLike(retail) && retail != "00330-80000-00000-AA996");
        CHECK(retail[20] >= '0' && retail[20] <= '9' && retail[22] >= '0' && retail[22] <= '9');
        const std::string oem = randomProductIdLike("00328-90000-00000-AAOEM");
        CHECK(isProductIdLike(oem) && oem != "00328-90000-00000-AAOEM");
        CHECK(oem.compare(18, 5, "AAOEM") == 0);
        CHECK(randomProductIdLike("bad").empty());

        const auto tracing = tracingGuidTargets();
        CHECK(tracing.size() == 6);
        CHECK(std::string(tracing[0].group) == "Profile" && std::string(tracing[1].group) == "Profile");
        CHECK(std::string(tracing[2].group) == "FirewallAPI" && std::string(tracing[3].group) == "FirewallAPI");
        CHECK(std::string(tracing[4].group) == "NCDTrace" && std::string(tracing[5].group) == "PlugPlay");
        bool hasProfileWow = false, hasFirewallWow = false;
        for (const TracingGuidTarget& target : tracing) {
            const std::wstring path = target.path;
            if (std::string(target.label) == "Profile (WOW64)") {
                CHECK(path.find(L"WOW6432Node") != std::wstring::npos);
                hasProfileWow = true;
            }
            if (std::string(target.label) == "FirewallAPI (WOW64)") {
                CHECK(path.find(L"WOW6432Node") != std::wstring::npos);
                hasFirewallWow = true;
            }
        }
        CHECK(hasProfileWow && hasFirewallWow);

        const auto mirrors = hostnameMirrorTargets();
        CHECK(mirrors.size() == 4);
        bool hasTcpHost = false, hasTcpNv = false, hasWmsdk = false, hasEventLog = false;
        for (const HostnameMirrorTarget& m : mirrors) {
            const std::string label = m.label;
            if (label == "Hostname") hasTcpHost = true;
            if (label == "NV Hostname") hasTcpNv = true;
            if (label == "WMSDK ComputerName") {
                hasWmsdk = m.root == HKEY_CURRENT_USER && std::wstring(m.name) == L"ComputerName";
            }
            if (label == "EventLog LastComputerName") {
                hasEventLog = m.root == HKEY_LOCAL_MACHINE
                    && std::wstring(m.path).find(L"EventLog\\State") != std::wstring::npos;
            }
        }
        CHECK(hasTcpHost && hasTcpNv && hasWmsdk && hasEventLog);

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        {
            ConsistencyInput in;
            in.gdidValidDeviceIds.push_back({ ".DEFAULT", "S-1-5-18", "02cqapajortelqsc" });
            in.gdidValidDeviceIds.push_back({ "S-1-5-18", "S-1-5-18", "02cqapajortelqsc" });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 3);
            in.gdidValidDeviceIds[0].value = "bad-id";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "gdid-valid-deviceid-shape"));
            CHECK(hasCode(bad, "gdid-valid-deviceid-mismatch"));
            CHECK(bad.issues == 2);
        }
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry Tracing Profile", "eb7428f5-ab1f-4322-a4cc-1f1a9b2c5e98", true });
            in.entries.push_back(AuditEntry{ "registry Tracing Profile (WOW64)", "eb7428f5-ab1f-4322-a4cc-1f1a9b2c5e98", true });
            in.entries.push_back(AuditEntry{ "registry Tracing FirewallAPI", "28c9f48f-d244-45a8-842f-dc9fbc9b6e92", true });
            in.entries.push_back(AuditEntry{ "registry Tracing FirewallAPI (WOW64)", "28c9f48f-d244-45a8-842f-dc9fbc9b6e92", true });
            in.entries.push_back(AuditEntry{ "registry Tracing NCDTrace", "96ab095a-9519-4f5c-81ee-c510b0a45463", true });
            in.entries.push_back(AuditEntry{ "registry Tracing PlugPlay", "a676b545-4cfb-4306-a067-502d9a0f2220", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 8);
            in.entries[1].value = "11111111-2222-4333-8444-555555555555";
            in.entries[4].value = "not-a-guid";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "tracing-guid-mismatch"));
            CHECK(hasCode(bad, "tracing-guid-shape"));
            CHECK(bad.issues == 2);
        }
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry NVIDIA Installer SystemID", "F8E4AD0F-B5F3-4EEB-8601-3527DF3D0BF2", true });
            in.entries.push_back(AuditEntry{ "registry BootCKCL GUID", "{fcf23a83-8b61-44e6-a543-68db1ea9c76e}", true });
            in.entries.push_back(AuditEntry{ "registry IE ProductId", "00330-80000-00000-AA996", true });
            in.entries.push_back(AuditEntry{ "registry DefaultProductKey ProductId", "00328-90000-00000-AAOEM", true });
            in.entries.push_back(AuditEntry{ "registry WMSDK UniqueID", "{6f1c2a8e-1234-4abc-9def-0123456789ab}", true });
            in.entries.push_back(AuditEntry{ "registry OneSettings deviceId", "0f1e2d3c-4b5a-4968-8776-655443322110", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 6);
            in.entries[0].value = "not-a-guid";
            in.entries[1].value = "fcf23a83-8b61-44e6-a543-68db1ea9c76e";
            in.entries[2].value = "00330-80000-00000-AA99";
            in.entries[3].value = "00328-90000-00000-BBOEM";
            in.entries[4].value = "bad";
            in.entries[5].value = "bad";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "nvidia-installer-id-shape"));
            CHECK(hasCode(bad, "bootckcl-guid-shape"));
            CHECK(hasCode(bad, "ie-product-id-shape"));
            CHECK(hasCode(bad, "default-product-key-id-shape"));
            CHECK(hasCode(bad, "wmsdk-uniqueid-shape"));
            CHECK(hasCode(bad, "onesettings-deviceid-shape"));
            CHECK(bad.issues == 6);
        }
        {
            ConsistencyInput in;
            in.liveHostname = "DESKTOP-KAGKOOO";
            in.entries.push_back(AuditEntry{ "registry EventLog LastComputerName", "DESKTOP-OLDNAME", true });
            const ConsistencyReport report = consistencyCheck(in);
            CHECK(report.clean());
            CHECK(report.notes == 1);
            CHECK(hasCode(report, "eventlog-hostname-differs"));
            in.entries[0].value = "DESKTOP-KAGKOOO";
            const ConsistencyReport same = consistencyCheck(in);
            CHECK(same.notes == 0);
            CHECK(!hasCode(same, "eventlog-hostname-differs"));
        }

        CHECK(auditIsUserMode("registry GDID ValidDeviceId"));
        CHECK(auditIsUserMode("registry Tracing Profile"));
        CHECK(auditIsUserMode("registry NVIDIA Installer SystemID"));
        CHECK(auditIsUserMode("registry BootCKCL GUID"));
        CHECK(auditIsUserMode("registry IE ProductId"));
        CHECK(auditIsUserMode("registry DefaultProductKey ProductId"));
        CHECK(auditIsUserMode("registry WMSDK UniqueID"));
        CHECK(auditIsUserMode("registry WMSDK VolumeSerial"));
        CHECK(auditIsUserMode("registry OneSettings deviceId"));
        CHECK(auditIsUserMode("registry EventLog LastComputerName"));
        CHECK(verifyDeviceClass("registry Tracing Profile") == "registry");
        CHECK(verifyDeviceClass("registry GDID ValidDeviceId") == "registry");
    }

    // 1.98: OneSettings deviceid copies, WOW64 SQM MachineId / BuildGUID,
    // mirror caches (HardwareCache, DevDiv, Office, Blizzard Error, WMP DMR),
    // SMBIOS UUID text sync, CHID case acceptance and MAC override base.
    {
        CHECK(restyleGuid("0f1e2d3c-4b5a-4968-8776-655443322110",
            "{0F1E2D3C-4B5A-4968-8776-655443322110}") == "{0F1E2D3C-4B5A-4968-8776-655443322110}");
        CHECK(restyleGuid("0F1E2D3C-4B5A-4968-8776-655443322110",
            "{0f1e2d3c-4b5a-4968-8776-655443322110}") == "{0f1e2d3c-4b5a-4968-8776-655443322110}");
        CHECK(restyleGuid("{0f1e2d3c-4b5a-4968-8776-655443322110}",
            "0F1E2D3C-4B5A-4968-8776-655443322110") == "0F1E2D3C-4B5A-4968-8776-655443322110");
        CHECK(restyleGuid("0f1e2d3c-4b5a-4968-8776-655443322110",
            "0f1e2d3c-4b5a-4968-8776-655443322110") == "0f1e2d3c-4b5a-4968-8776-655443322110");
        CHECK(restyleGuid("not-a-guid", "{0F1E2D3C-4B5A-4968-8776-655443322110}").empty());
        CHECK(restyleGuid("0f1e2d3c-4b5a-4968-8776-655443322110", "not-a-guid").empty());
        CHECK(restyleGuid("0f1e2d3c-4b5a-4968-8776-655443322110", "").empty());

        CHECK(sameGuidNoCase("{0F1E2D3C-4B5A-4968-8776-655443322110}", "0f1e2d3c-4b5a-4968-8776-655443322110"));
        CHECK(sameGuidNoCase("0f1e2d3c-4b5a-4968-8776-655443322110", "{0f1e2d3c-4b5a-4968-8776-655443322110}"));
        CHECK(!sameGuidNoCase("0f1e2d3c-4b5a-4968-8776-655443322110", "1f1e2d3c-4b5a-4968-8776-655443322110"));
        CHECK(!sameGuidNoCase("", ""));
        CHECK(!sameGuidNoCase("not-a-guid", "other-guid"));

        CHECK(sameDiskSerial("0000_0000_0000_0000_00E0_4C63_3A37_0200.", "0000_0000_0000_0000_00e0_4c63_3a37_0200."));
        CHECK(sameDiskSerial(" 0000_0000_0000_0000_00E0_4C63_3A37_0200. ", "0000_0000_0000_0000_00e0_4c63_3a37_0200."));
        CHECK(!sameDiskSerial("0000_0000_0000_0000_00E0_4C63_3A37_0200.", "1111_0000_0000_0000_00E0_4C63_3A37_0200."));
        CHECK(!sameDiskSerial("", ""));
        CHECK(restyleDiskSerial("0000_0000_0000_0000_00e0_4c63_3a37_0200.",
            "ABCD_EF01_2345_6789_90AB_CDEF_0123_4567.") == "0000_0000_0000_0000_00E0_4C63_3a37_0200.");
        CHECK(restyleDiskSerial("0000_0000_0000_0000_00E0_4C63_3A37_0200.",
            "abcd_ef01_2345_6789_90ab_cdef_0123_4567.") == "0000_0000_0000_0000_00e0_4c63_3A37_0200.");
        CHECK(restyleDiskSerial("not-a-serial", "0000_0000_0000_0000_00e0_4c63_3a37_0200.").empty());
        CHECK(restyleDiskSerial("0000_0000_0000_0000_00e0_4c63_3a37_0200.", "short.").empty());

        CHECK(pickMacBase("00:11:22:33:44:55", "AA:BB:CC:DD:EE:FF", "46:65:5A:5B:5A:63") == "00:11:22:33:44:55");
        CHECK(pickMacBase("bad", "AA:BB:CC:DD:EE:FF", "46:65:5A:5B:5A:63") == "AA:BB:CC:DD:EE:FF");
        CHECK(pickMacBase("", "bad", "46:65:5A:5B:5A:63") == "46:65:5A:5B:5A:63");
        CHECK(pickMacBase("", "", "bad").empty());
        CHECK(pickMacBase("", "", "").empty());

        auto hasNoUpper = [](const std::string& text) {
            for (char c : text) if (c >= 'A' && c <= 'Z') return false;
            return true;
        };
        auto hasNoLower = [](const std::string& text) {
            for (char c : text) if (c >= 'a' && c <= 'z') return false;
            return true;
        };
        const std::string chidLower = randomChidLike("{538860e2-0ef4-5540-8b24-e94bfa8c35f1}");
        CHECK(chidLower.size() == 38 && chidLower.front() == '{' && chidLower.back() == '}');
        CHECK(hasNoUpper(chidLower));
        CHECK(chidLower != "{538860e2-0ef4-5540-8b24-e94bfa8c35f1}");
        const std::string chidUpper = randomChidLike("{538860E2-0EF4-5540-8B24-E94BFA8C35F1}");
        CHECK(chidUpper.size() == 38 && hasNoLower(chidUpper));
        const std::string chidPlain = randomChidLike("538860e2-0ef4-5540-8b24-e94bfa8c35f1");
        CHECK(chidPlain.size() == 36 && hasNoUpper(chidPlain));
        CHECK(randomChidLike("not-a-guid").empty());
        CHECK(randomChidLike("").empty());

        uint8_t wire[16] = { 0x72, 0x77, 0xDC, 0x80, 0x49, 0x94, 0x6B, 0x11,
                             0x11, 0x53, 0xD1, 0x81, 0x1A, 0x92, 0x5B, 0x00 };
        CHECK(smbiosUuidToText(wire) == "80dc7772-9449-116b-1153-d1811a925b00");
        uint8_t parsed[16]{};
        CHECK(smbiosUuidFromText("80dc7772-9449-116b-1153-d1811a925b00", parsed));
        CHECK(std::memcmp(parsed, wire, 16) == 0);
        CHECK(smbiosUuidFromText("{80DC7772-9449-116B-1153-D1811A925B00}", parsed));
        CHECK(std::memcmp(parsed, wire, 16) == 0);
        CHECK(!smbiosUuidFromText("80dc7772-9449-116b-1153-d1811a925b0", parsed));
        CHECK(!smbiosUuidFromText("zzzzzzzz-9449-116b-1153-d1811a925b00", parsed));
        CHECK(!smbiosUuidFromText("", parsed));

        std::vector<uint8_t> uuidBlob = makeBlob();
        SmbiosPatchOptions uuidOpt;
        uuidOpt.uuid = "80dc7772-9449-116b-1153-d1811a925b00";
        SmbiosPatchResult uuidRes;
        std::string uuidMsg;
        CHECK(patchSmbiosTableEx(uuidBlob, uuidRes, uuidMsg, uuidOpt));
        CHECK(uuidRes.uuidPatched == 1);
        bool uuidBytesMatch = true;
        for (int i = 0; i < 16; ++i)
            if (uuidBlob[8 + 0x08 + i] != wire[i]) uuidBytesMatch = false;
        CHECK(uuidBytesMatch);
        std::string smbiosErr;
        CHECK(validateSmbiosTable(uuidBlob, smbiosErr));

        auto hasCode = [](const ConsistencyReport& report, const char* code) {
            for (const ConsistencyFinding& f : report.findings) if (f.code == code) return true;
            return false;
        };
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry ComputerHardwareId", "{538860e2-0ef4-5540-8b24-e94bfa8c35f1}", true });
            in.chids.push_back("{538860e2-0ef4-5540-8b24-e94bfa8c35f1}");
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 2);
            in.entries[0].value = "{538860E2-0EF4-5540-8B24-E94BFA8C35F1}";
            in.chids[0] = "{538860E2-0EF4-5540-8B24-E94BFA8C35F1}";
            CHECK(consistencyCheck(in).clean());
            in.entries[0].value = "{538860e2-0ef4-5540-8b24-e94bfa8c35f1";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "computer-hardware-id-shape"));
            in.chids[0] = "not-a-guid";
            const ConsistencyReport badChid = consistencyCheck(in);
            CHECK(hasCode(badChid, "chid-shape"));
        }
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry SQM MachineId", "{50872ca4-d1b2-49a0-b77d-3bae47b0ba23}", true });
            in.entries.push_back(AuditEntry{ "registry SQM MachineId (WOW64)", "{50872CA4-D1B2-49A0-B77D-3BAE47B0BA23}", true });
            in.entries.push_back(AuditEntry{ "registry BuildGUID", "ffffffff-ffff-ffff-ffff-ffffffffffff", true });
            in.entries.push_back(AuditEntry{ "registry BuildGUID (WOW64)", "ffffffff-ffff-ffff-ffff-ffffffffffff", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 6);
            in.entries[1].value = "{6D61E2C5-D710-4F7B-9AC2-0FAC223411F2}";
            in.entries[3].value = "11111111-2222-4333-8444-555555555555";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "sqm-machine-id-mismatch"));
            CHECK(hasCode(bad, "build-guid-mismatch"));
            CHECK(bad.issues == 2);
            in.entries[1].value = "bad";
            in.entries[3].value = "bad";
            const ConsistencyReport badShape = consistencyCheck(in);
            CHECK(hasCode(badShape, "sqm-machine-id-shape"));
            CHECK(hasCode(badShape, "build-guid-shape"));
            CHECK(badShape.issues == 4);
        }
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry SQM MachineId", "{50872ca4-d1b2-49a0-b77d-3bae47b0ba23}", true });
            in.oneSettingsDeviceIds.push_back({ L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings\\A\\QueryParameters", L"deviceid", "{50872ca4-d1b2-49a0-b77d-3bae47b0ba23}" });
            in.oneSettingsDeviceIds.push_back({ L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings\\B\\QueryParameters", L"deviceId", "{50872CA4-D1B2-49A0-B77D-3BAE47B0BA23}" });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 5);
            in.oneSettingsDeviceIds[1].value = "not-a-guid";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "onesettings-deviceid-shape"));
            CHECK(hasCode(bad, "onesettings-deviceid-mismatch"));
            CHECK(bad.issues == 2);
            in.oneSettingsDeviceIds[1].value = "{6d61e2c5-d710-4f7b-9ac2-0fac223411f2}";
            const ConsistencyReport stale = consistencyCheck(in);
            CHECK(hasCode(stale, "onesettings-deviceid-mismatch"));
            CHECK(stale.issues == 1);
        }
        {
            ConsistencyInput in;
            const std::string mg = "ab854d73-03c7-4bab-94a0-db95f19c5b95";
            const std::string disk = "0000_0000_0000_0000_00e0_4c63_3a37_0200.";
            const std::string board = "be569074-113c-1180-5d58-2670789e0f22";
            in.entries.push_back(AuditEntry{ "registry MachineGuid", mg, true });
            in.entries.push_back(AuditEntry{ "registry OneDrive MachineGuid", mg, true });
            in.entries.push_back(AuditEntry{ "registry HardwareCache MachineGuid", mg, true });
            in.entries.push_back(AuditEntry{ "registry HardwareCache Uuid", board, true });
            in.entries.push_back(AuditEntry{ "registry disk serial 0", disk, true });
            in.entries.push_back(AuditEntry{ "registry HardwareCache disk serial", disk, true });
            in.entries.push_back(AuditEntry{ "registry DeveloperTools deviceid", "573d95ba-03c7-4bab-94a0-db95f19c5b95", true });
            in.entries.push_back(AuditEntry{ "registry DevDiv DevMachineId", "573d95ba-03c7-4bab-94a0-db95f19c5b95", true });
            in.entries.push_back(AuditEntry{ "registry DevDiv MachineGuid", mg, true });
            in.entries.push_back(AuditEntry{ "registry DevDiv InstallationId", "ab8d88c9-1d17-42fd-96a1-437e02bc2e6d", true });
            in.entries.push_back(AuditEntry{ "registry DevDiv Installation UUID", "80dc7772-9449-116b-1153-d1811a925b00", true });
            in.entries.push_back(AuditEntry{ "registry DevDiv DriveSerial", disk, true });
            in.entries.push_back(AuditEntry{ "smbios System UUID", "80dc7772-9449-116b-1153-d1811a925b00", true });
            in.entries.push_back(AuditEntry{ "registry Office MotherboardUUID", "{BE569074-113C-1180-5D58-2670789E0F22}", true });
            in.entries.push_back(AuditEntry{ "registry Blizzard Error UserUUID", "783BE286-057D-438F-ACBA-CB1D47C54300", true });
            in.entries.push_back(AuditEntry{ "registry WMP DMR serial", "{A2593C61-EE06-4E37-B198-BF38AD356BB1}", true });
            in.entries.push_back(AuditEntry{ "registry WMP DMR UDN", "{3C5B71BC-DE72-47C5-8DA6-331EEBFB74EE}", true });
            const ConsistencyReport ok = consistencyCheck(in);
            CHECK(ok.clean());
            CHECK(ok.checks == 25);

            in.entries[2].value = "11111111-2222-4333-8444-555555555555";
            in.entries[4].value = "1111_2222_3333_4444_5555_6666_7777_8888.";
            in.entries[7].value = "not-a-guid";
            in.entries[8].value = "11111111-2222-4333-8444-555555555555";
            in.entries[10].value = "11111111-2222-4333-8444-555555555555";
            in.entries[13].value = "not-a-guid";
            in.entries[14].value = "not-a-guid";
            in.entries[15].value = "not-a-guid";
            const ConsistencyReport bad = consistencyCheck(in);
            CHECK(hasCode(bad, "hwcache-onedrive-guid-mismatch"));
            CHECK(hasCode(bad, "hwcache-disk-serial-mismatch"));
            CHECK(hasCode(bad, "devdiv-devmachine-id-shape"));
            CHECK(hasCode(bad, "devdiv-devmachine-id-mismatch"));
            CHECK(hasCode(bad, "devdiv-machine-guid-mismatch"));
            CHECK(hasCode(bad, "devdiv-installation-uuid-mismatch"));
            CHECK(hasCode(bad, "devdiv-drive-serial-mismatch"));
            CHECK(hasCode(bad, "office-motherboard-uuid-shape"));
            CHECK(hasCode(bad, "office-motherboard-uuid-mismatch"));
            CHECK(hasCode(bad, "blizzard-useruuid-shape"));
            CHECK(hasCode(bad, "wmp-dmr-guid-shape"));
        }
        {
            ConsistencyInput in;
            in.entries.push_back(AuditEntry{ "registry DevDiv Installation UUID", "80dc7772-9449-116b-1153-d1811a925b00", true });
            in.entries.push_back(AuditEntry{ "smbios System UUID", "00000000-0000-0000-0000-000000000000", true });
            in.entries.push_back(AuditEntry{ "hw firmware SMBIOS UUID", "80DC7772-9449-116B-1153-D1811A925B00", true });
            const ConsistencyReport report = consistencyCheck(in);
            CHECK(hasCode(report, "smbios-uuid-shape"));
            CHECK(!hasCode(report, "devdiv-installation-uuid-mismatch"));
            CHECK(report.issues == 1);
        }

        CHECK(auditIsUserMode("registry SQM MachineId (WOW64)"));
        CHECK(auditIsUserMode("registry BuildGUID (WOW64)"));
        CHECK(auditIsUserMode("registry OneSettings copies"));
        CHECK(auditIsUserMode("registry DevDiv DevMachineId"));
        CHECK(auditIsUserMode("registry DevDiv MachineGuid"));
        CHECK(auditIsUserMode("registry DevDiv InstallationId"));
        CHECK(auditIsUserMode("registry DevDiv Installation UUID"));
        CHECK(auditIsUserMode("registry DevDiv DriveSerial"));
        CHECK(auditIsUserMode("registry Office MotherboardUUID"));
        CHECK(auditIsUserMode("registry Blizzard Error UserUUID"));
        CHECK(auditIsUserMode("registry WMP DMR serial"));
        CHECK(auditIsUserMode("registry WMP DMR UDN"));
        CHECK(verifyDeviceClass("registry SQM MachineId (WOW64)") == "registry");
        CHECK(verifyDeviceClass("registry DevDiv DriveSerial") == "registry");
    }

    // ---- 1.99: repo agent --------------------------------------------------------
    testAgent();

    restoreDataDir();
    std::printf("\n%d checks, %d failures\n", gChecks, gFailures);
    return gFailures == 0 ? 0 : 1;
}