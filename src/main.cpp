#include "spoofer.hpp"
#include "config.hpp"
#include "consistency.hpp"
#include "gui.hpp"
#include "selfupdate.hpp"
#include "util.hpp"
#include "agent.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace spectre;

namespace {

// 1.20: audit score history (one "<epoch> <score> <verdict>" line per run).
std::string historyPath()
{
    return dataDir() + "\\audit-history.txt";
}

// 1.26: auto-rotate config lives in rotate.txt; 1.27 moved the file I/O into
// util so the GUI auto-rotate panel shares the exact same load/save path.

// 1.24: spoof/restore/clean history (one line per run, capped at 200 lines);
// 1.29: the path helper lives in util so the GUI shares it.
// 1.12: GUI-subsystem exe. Double-click (no args) opens the window with no
// terminal; CLI invocations attach to the calling terminal so --help, --audit,
// --version and friends still print. An elevated CLI relaunch allocates its own
// console when the parent console cannot be attached.
void attachConsole(bool allowAllocate)
{
    // A redirected stdout/stderr (pipe or file, e.g. script/CI capture) is
    // inherited even by a GUI-subsystem exe: keep it and print straight to it.
    const HANDLE outHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    const DWORD outType = (outHandle && outHandle != INVALID_HANDLE_VALUE)
        ? GetFileType(outHandle) : FILE_TYPE_UNKNOWN;
    if (outType == FILE_TYPE_PIPE || outType == FILE_TYPE_DISK) {
        std::setvbuf(stdout, nullptr, _IONBF, 0);
        return;
    }
    if (GetConsoleWindow() != nullptr) {
        std::setvbuf(stdout, nullptr, _IONBF, 0);
        return;
    }
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        if (outType == FILE_TYPE_CHAR) return; // inherited console handle: write as-is
        if (!allowAllocate || !AllocConsole()) return;
    }
    FILE* out = nullptr;
    FILE* err = nullptr;
    FILE* in = nullptr;
    freopen_s(&out, "CONOUT$", "w", stdout);
    freopen_s(&err, "CONOUT$", "w", stderr);
    freopen_s(&in, "CONIN$", "r", stdin);
    std::setvbuf(stdout, nullptr, _IONBF, 0);
}

void usage()
{
    std::printf(
        "spectre - HWID spoofer (user mode)\n"
        "\n"
        "  spectre --list                 show the identifiers a fingerprinter reads\n"
        "  spectre --audit                what a fingerprinter sees now: user-mode IDs vs hardware/firmware\n"
        "  spectre --audit-json           same audit as JSON (score, verdict, entries) for scripts\n"
        "  spectre --diff FILE            compare the current audit against a saved --audit-json snapshot\n"
        "  spectre --audit-compare A B    compare realism scores of two --audit-json snapshots\n"
        "  spectre --audit-score          record the current realism score and print the trend\n"
        "  spectre --audit-reset          clear the stored audit score history\n"
        "  spectre --audit-export FILE    write the score history as CSV\n"
        "  spectre --audit-stats           count, best, avg and last of the score history\n"
        "  spectre --audit-last [N]      the last N recorded runs, newest first (default 10)\n"
        "  spectre --audit-trend          score drift over the last 10 runs\n"
        "  spectre --audit-html FILE      write the audit as a standalone HTML report (values masked)\n"
        "  spectre --consistency          check that the IDs look real and agree with each other (--json supported)\n"
        "  spectre --agent-run            run one repo agent cycle: observe, decide, act, learn (--agent-dry-run supported)\n"
        "  spectre --agent-status         show the repo agent memory summary (--agent-json or --json supported)\n"
        "  spectre --agent-dry-run        observe and decide only, write nothing\n"
        "  spectre --agent-json           machine output for --agent-run and --agent-status\n"
        "  spectre --agent-reset-memory   archive agent-memory.json to .agent/ and start fresh\n"
        "  spectre --agent-repo DIR       run the repo agent against another checkout (default: this repo)\n"
        "  spectre --spoof-report FILE  write the spoof report as JSON\n"
        "  spectre --history-streak     current/longest streak and active days over the run history\n"
        "  spectre --audit-save           save the current audit as the baseline --verify compares against\n"
        "  spectre --export FILE          export the identity seed bundle (portable, v1)\n"
        "  spectre --import FILE          import an identity seed bundle written by --export\n"
        "  spectre --seed HEX             set the stable identity seed (16 hex chars) for the next spoof\n"
        "  spectre --seed-show            print the current identity seed (16 hex chars)\n"
        "  spectre --seed-save NAME       save the current seed under a name (one seed per identity)\n"
        "  spectre --seed-use NAME        switch to a saved seed (run --spoof after)\n"
        "  spectre --seed-delete NAME     remove a saved seed\n"
        "  spectre --seed-list            list saved seeds with their hex value\n"
        "  spectre --verify-update        check + download + verify the signed SHA256 of the latest exe, write nothing\n"
        "  spectre --spoof [options]      randomize IDs (backup is written first)\n"
        "      --profile <name>           full | quick | stealth | security | guard (ignored when --only is given)\n"
        "                                   full    registry, smbios, volume, mac, hostname, traces\n"
        "                                   quick   registry, mac, volume\n"
        "                                   stealth registry, smbios, volume, mac, traces (keeps hostname)\n"
        "                                   security same IDs, no traces, BIOS date kept within +-3 years\n"
        "                                   guard    security + traces, rotates the identity every run\n"
        "      --only <list>              comma list: registry,smbios,edid,mac,volume,hostname\n"
        "      --skip <list>              turn parts off after the profile / --only:\n"
        "                                   registry,smbios,edid,mac,volume,hostname,traces,caches\n"
        "      --hostname                 also rename the computer\n"
        "      --traces                   also clean local traces after spoofing\n"
        "      --dry-run                  report what would change, write nothing\n"
        "      --allow-system-volume      also write the running Windows volume (off by default)\n"
        "      --temporary                restore the original IDs at the next logon (one-shot task)\n"
        "      --cpu-id                   also randomize the SMBIOS type 4 processor ID (off by default:\n"
        "                                   a random CPUID disagrees with the live CPU)\n"
        "      --no-caches                skip the launcher cache clean (Ubisoft, Riot, Epic, Discord, Xbox)\n"
        "      --new-identity             rotate the stable identity seed (default: reuse it for consistency)\n"
        "      --tune-bounds              keep the spoofed BIOS date within +-3 years of the original\n"
        "      --guard                    guard mode: same as --new-identity plus bios date tuned\n"
        "      --force                    run even when an anti-cheat process or service is running\n"
        "      --run <exe>                after the spoof or clean, start this app (after --spoof the backup\n"
        "                                   is restored when the app exits)\n"
        "      --status                   one-shot status (verify/rotate/backup/history)\n"
        "      --watch[=SECS]             with --status or --doctor: re-run every SECS seconds (default 30)\n"
        "  spectre                        open the Windows GUI (default - no terminal)\n"
        "  spectre --gui                  open the Windows GUI\n"
        "  spectre --cli                  classic interactive terminal menu\n"
        "  spectre --version              print the version and exit\n"
        "  spectre --check-update         ask GitHub for the latest release and compare versions (read-only)\n"
        "  spectre --update               download the latest spectre.exe, verify the signed SHA256 and replace this exe\n"
        "  spectre --rollback-update      put the previous spectre.exe.old back in place\n"
        "  spectre --profiles             list built-in and saved custom profiles\n"
        "  spectre --profile-save NAME [--profile full|quick|stealth|security] [--only <list>] [--traces] [--hostname]\n"
        "                                 save the switches as a custom profile\n"
        "  spectre --profile-delete NAME  remove a custom profile\n"
        "  spectre --profile-export FILE  write custom profiles (name|flags|description lines)\n"
        "  spectre --profile-import FILE  merge custom profiles from a --profile-export file\n"
        "  spectre --restore              put back everything from the backup\n"
        "      --dry-run                  with --restore: show what would change, write nothing\n"
        "  spectre --backup-status        show backup size, checksum state and contents (--json for machine output)\n"
        "  spectre --doctor               preflight: elevation, data folder, backup, SMBIOS key, disk,\n"
        "                                 anti-cheat, secure boot, VBS, HVCI, TPM, driver blocklist (--json supported)\n"
        "  spectre --history              show the last spoof/restore/clean runs (--json for machine output)\n"
        "  spectre --verify               compare the current IDs against the last spoof snapshot\n"
        "  spectre --rotate-enable --rotate-hours N   auto-rotate every N hours (6-72)\n"
        "  spectre --rotate-disable       turn auto-rotate off\n"
        "  spectre --rotate-status        show the auto-rotate schedule\n"
        "  spectre --rotate-run           rotate now if auto-rotate is due (run by the Windows task)\n"
        "  spectre --rotate-task-install  install the Windows task: runs --rotate-run at logon and every hour\n"
        "  spectre --rotate-task-remove   remove the Windows task\n"
        "  spectre --rotate-task-status   show if the Windows task is installed (--json supported)\n"
        "  spectre --silent               no console window (for scheduled runs)\n"
        "  spectre --backup-save NAME     snapshot the current backup under a name\n"
        "  spectre --backup-list          list saved backup profiles\n"
        "  spectre --backup-restore NAME  copy a saved snapshot over backup.json and restore it\n"
        "  spectre --clean                clear temp, prefetch, D3DSCache, crash dumps/WER, DNS/ARP,\n"
        "                                 event logs, PowerShell history, setupapi logs, USN journal,\n"
        "                                 jump lists, MuiCache, ShellBags, boot logs, update logs,\n"
        "                                 NVIDIA telemetry, Recycle Bin and RDP / RunMRU / RecentDocs /\n"
        "                                 UserAssist / MountPoints2 / BAM / DiagTrack / Dfrg /\n"
        "                                 FeatureUsage / ComDlg32 / AppCompatFlags / Taskband /\n"
        "                                 Search history / GameDVR / FileExts / EAC registry traces,\n"
        "                                 launcher caches, browser and launcher web caches, shader caches,\n"
        "                                 WMI logs, ProgramData caches, autoplay handlers, TrayNotify,\n"
        "                                 UPnP devices and folder, Windows Update id, SoftwareDistribution\n"
        "                                 cache, LogonUI last user, setupapi offline log, Firefox crash\n"
        "                                 dumps, Roblox logs, Rockstar log, GDID negative cache and\n"
        "                                 device logs, TokenBroker cache, Discord logs, game crash\n"
        "                                 reports, Windows Store cache, WDI logs, USO update logs,\n"
        "                                 Delivery Optimization cache, WinSAT data, EAC, BattlEye and\n"
        "                                 Vanguard logs, EA AC cache, EAC roaming cache, Cryptnet\n"
        "                                 certificate cache, Fortnite webcache_* folders and PCA logs,\n"
        "                                 Xbox caches, Epic device id cache and web caches, Fortnite\n"
        "                                 crash config, CrashReportClient logs, OneDrive logs, Battle.net\n"
        "                                 Agent logs, EA AC crash dumps, Diagnosis store and SysWOW64\n"
        "                                 Cryptnet cache\n"
        "                                 (--only files,registry,network,logs,caches,anticheat: pick what to clear)\n"
        "                                 (--only anticheat: only anti-cheat logs, caches and EAC registry)\n"
        "                                 (--dry-run: show what would be removed, delete nothing)\n"
        "                                 (--json: machine output)\n"
        "                                 (--all-users: also clear file traces and registry hives of other user profiles)\n"
        "                                 (--quarantine: move files and keys to the quarantine folder, not delete)\n"
        "                                 (--display-cache: also clear the monitor display cache keys)\n"
        "                                 (--device-history: also clear old device history (USB, HID, Bluetooth,\n"
        "                                  storage), connected devices stay; --usb-history is the old name)\n"
        "                                 (--reboot-delete: also delete locked traces (Amcache, SRUM, AppCompat\n"
        "                                  inventory) on next reboot)\n"
        "                                 (--event-logs: also clear trace event logs (Kernel-PnP, device setup,\n"
        "                                  update, network, Store, PowerShell, WMI, ...); Security is never touched)\n"
        "  spectre --quarantine-list      list clean quarantine sessions\n"
        "  spectre --quarantine-restore ID  move the files and keys of a session back (--dry-run supported)\n"
        "  spectre --quarantine-delete ID   delete one quarantine session\n"
        "\n"
        "Registry IDs: MachineGuid, HwProfileGuid, ProductId, Setup\\Pid, SQM MachineId\n"
        "(64-bit and WOW6432Node), SusClientId(+Validation), TraceId, GDID LID (+ Token\n"
        "DeviceId, Property names, machine LID, ValidDeviceId copies), InstallationID,\n"
        "DigitalProductId (only when present), DeveloperTools deviceid, OneDrive cached ids\n"
        "(MachineGuidCollection and 7 more), XboxLive DeviceId (F + 15 uppercase hex digits).\n"
        "WppRecorder TraceGuid (kbdhid, kbdclass, mouhid, Win32kWPP), MSI cache.\n"
        "Tracing GUIDs (Profile, FirewallAPI, NCDTrace, PlugPlay), NVIDIA Installer SystemID,\n"
        "BootCKCL GUID (64-bit and WOW6432Node), IE and DefaultProductKey ProductId, WMSDK\n"
        "UniqueID and VolumeSerialNumber, OneSettings deviceid copies (same value as SQM\n"
        "MachineId). DevDiv DevMachineId, MachineGuid, InstallationId, Installation UUID and\n"
        "DriveSerialNumber, Office MotherboardUUID, Blizzard Error UserUUID, WMP DMR serial\n"
        "and UDN. Hostname mirrors: Tcpip Hostname / NV Hostname, WMSDK ComputerName,\n"
        "EventLog LastComputerName.\n"
        "SMBIOS: type 1 UUID, type 1/2/3 serials, type 4 processor ID.\n"
        "\n"
        "Needs an elevated prompt. Backup file: %%ProgramData%%\\Spectre\\backup.json\n");
}

std::string banner()
{
    return std::string("spectre ") + versionString() + "  -  HWID spoofer\n";
}

void printReport(const std::string& title, const SpoofReport& report)
{
    std::printf("\n[%s]\n", title.c_str());
    for (const std::string& line : report.applied) std::printf("  + %s\n", line.c_str());
    for (const std::string& line : report.skipped) std::printf("  . %s\n", line.c_str());
    for (const std::string& line : report.failed) std::printf("  ! %s\n", line.c_str());
}

// Re-runs the same command line from an elevated prompt when needed.
bool requireAdmin(int argc, char** argv)
{
    if (isAdmin()) return true;
    std::printf("[!] this needs an elevated prompt - asking Windows for one...\n");
    std::wstring args;
    for (int i = 1; i < argc; ++i) {
        if (i > 1) args += L" ";
        args += widen(argv[i]);
    }
    if (relaunchElevated(args)) {
        std::printf("[i] elevated copy started\n");
        return false;
    }
    std::printf("[!] elevation was refused. Right-click the exe and pick \"Run as administrator\".\n");
    return false;
}

bool applyProfile(const std::string& name, SpoofOptions& opt)
{
    if (name == "full") {
        opt.registry = opt.smbios = opt.mac = opt.volume = true;
        opt.edid = true; // 1.77
        opt.hostname = true;
        opt.traces = true;
        return true;
    }
    if (name == "quick") {
        opt.registry = opt.mac = opt.volume = true;
        opt.smbios = opt.hostname = opt.traces = false;
        opt.edid = false; // 1.77: quick skips hardware tables like SMBIOS
        return true;
    }
    if (name == "stealth") {
        opt.registry = opt.smbios = opt.mac = opt.volume = true;
        opt.edid = true; // 1.77
        opt.hostname = false;
        opt.traces = true;
        opt.tuneBounds = false;
        return true;
    }
    if (name == "security") {
        // 1.16: same coverage as stealth without trace cleaning (keeps logs for
        // troubleshooting) and with the BIOS date kept within +-3 years.
        opt.registry = opt.smbios = opt.mac = opt.volume = true;
        opt.edid = true; // 1.77
        opt.hostname = false;
        opt.traces = false;
        opt.cleanCaches = true;
        opt.efi = true;
        opt.tuneBounds = true;
        return true;
    }
    std::string error;
    std::vector<ProfileEntry> all = loadProfiles();
    for (const auto& entry : all) {
        if (entry.name == name) {
            const bool dry = opt.dryRun;
            opt = entry.options;
            opt.dryRun = dry;
            return true;
        }
    }
    return false;
}

std::string optionsSummary(const SpoofOptions& o)
{
    std::string out;
    auto add = [&](bool on, const char* name) {
        if (!on) return;
        if (!out.empty()) out += ",";
        out += name;
    };
    add(o.registry, "registry");
    add(o.smbios, "smbios");
    add(o.edid, "edid"); // 1.77
    add(o.volume, "volume");
    add(o.mac, "mac");
    add(o.hostname, "hostname");
    add(o.traces, "traces");
    add(o.tuneBounds, "biostune");
    return out.empty() ? "none" : out;
}

int doProfiles()
{
    std::vector<ProfileEntry> all = loadProfiles();
    std::printf("\nPROFILES\n");
    for (const auto& entry : all) {
        std::printf("  %-12s %-6s %s\n", entry.name.c_str(),
            entry.custom ? "custom" : "builtin", entry.description.c_str());
        std::printf("               %s\n", optionsSummary(entry.options).c_str());
    }
    const std::string path = profilesPath();
    std::printf("[i] custom profiles file: %s\n", path.c_str());
    return 0;
}

int doProfileSave(const std::string& name, const SpoofOptions& base)
{
    std::string error;
    if (!saveCustomProfile(name, optionsSummary(base), base, error)) {
        std::printf("[!] %s\n", error.c_str());
        return 1;
    }
    std::printf("[+] profile %s saved: %s\n", name.c_str(), optionsSummary(base).c_str());
    return 0;
}

int doProfileDelete(const std::string& name)
{
    std::string error;
    if (!removeCustomProfile(name, error)) {
        std::printf("[!] %s\n", error.c_str());
        return 1;
    }
    std::printf("[+] profile %s removed\n", name.c_str());
    return 0;
}

SpoofOptions parseOnly(const std::string& list, bool& valid)
{
    valid = true;
    SpoofOptions opt;
    opt.registry = opt.smbios = opt.mac = opt.volume = false;
    opt.edid = false; // 1.77
    size_t start = 0;
    while (start <= list.size()) {
        const size_t comma = list.find(',', start);
        const std::string token = list.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (token == "registry") opt.registry = true;
        else if (token == "smbios") opt.smbios = true;
        else if (token == "edid") opt.edid = true; // 1.77
        else if (token == "mac") opt.mac = true;
        else if (token == "volume") opt.volume = true;
        else if (token == "hostname") opt.hostname = true;
        else if (token == "caches") opt.cleanCaches = true;
        else if (token == "nocaches") opt.cleanCaches = false;
        else if (!token.empty()) { valid = false; return opt; }
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return opt;
}

bool doRestore(bool force, bool dryRun = false);

bool doSpoof(const SpoofOptions& opt, const std::string& label = "custom",
             const std::string& reportFile = "", const std::string& action = "spoof")
{
    Backup backup;
    backup.loadOrCreate();
    const SpoofReport report = runSpoof(opt, backup);
    printReport(opt.dryRun ? "dry run" : "spoof", report);
    if (!opt.runCommand.empty() && opt.dryRun)
        std::printf("%s\n", runTargetNote(opt.runCommand, true).c_str());
    if (!reportFile.empty()) {
        std::string items;
        auto addItem = [&](const std::string& s, const char* state) {
            if (!items.empty()) items += ",";
            items += jsonObject({{"op", s}, {"state", state}});
        };
        for (const std::string& s : report.applied) addItem(s, "applied");
        for (const std::string& s : report.skipped) addItem(s, "skipped");
        for (const std::string& s : report.failed) addItem(s, "failed");
        const std::filesystem::path reportPath = std::filesystem::absolute(widen(reportFile));
        ensureDir(reportPath.parent_path().string());
        std::ofstream out(widen(reportFile), std::ios::binary | std::ios::trunc);
        if (out) {
            out << jsonObject({{"command", "spoof"}, {"dry_run", opt.dryRun ? "true" : "false"},
                               {"label", label}, {"backup", backup.path()},
                               {"ok", report.ok() ? "true" : "false"}, {"items", "[" + items + "]"}});
            std::printf("[spoof-report] written to %s\n", reportFile.c_str());
        } else {
            std::printf("[spoof-report] cannot write %s\n", reportFile.c_str());
        }
    }
    if (!opt.dryRun) {
        appendSpoofHistory(timestamp(), report.ok() ? action : action + "-failed", label, "");
        // 1.26: snapshot the audit right after a real spoof so --verify can
        // measure drift from the moment the spoof landed.
        if (report.ok()) {
            ensureDir(dataDir());
            std::ofstream snapshot(widen(dataDir() + "\\audit-last.json"),
                std::ios::binary | std::ios::trunc);
            if (snapshot) snapshot << auditJson(collectAudit());
            // Record the last spoof epoch for the auto-rotate schedule.
            RotateConfig rc;
            loadRotateConfigFile(rc);
            rc.lastEpoch = static_cast<long long>(std::time(nullptr));
            saveRotateConfigFile(rc);
        }
    }
    if (!opt.dryRun && report.ok()) {
        std::printf("\n[i] original values saved to %s\n", backup.path().c_str());
        std::printf("[i] reboot for SMBIOS / hostname / volume serial to show everywhere.\n");
    }
    // 1.92: --run <exe>: start one app with the new IDs, then restore the
    // backup when the app exits. The spoof is not left behind.
    if (!opt.runCommand.empty() && !opt.dryRun) {
        if (!report.ok()) {
            std::printf("[run] skipped: the spoof had errors\n");
            return false;
        }
        std::printf("\n%s\n", runStartNote(opt.runCommand).c_str());
        std::wstring command = widen(opt.runCommand);
        std::vector<wchar_t> commandLine(command.begin(), command.end());
        commandLine.push_back(L'\0');
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            std::printf("[!] cannot start %s: %s\n", opt.runCommand.c_str(), winError().c_str());
            doRestore(false);
            return false;
        }
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode = 0;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        std::printf("%s (exit code %lu)\n", runTargetNote(opt.runCommand, false).c_str(),
            static_cast<unsigned long>(exitCode));
        return doRestore(false);
    }
    return report.ok();
}

bool doBackupStatus(bool jsonOut)
{
    Backup backup;
    const BackupHealth h = backup.health();
    if (jsonOut) {
        // 1.27: machine-readable twin. "integrity" is one of verified / changed /
        // unverified (no sidecar) / none (no backup file).
        std::string integrity = "none";
        if (h.present) integrity = h.sidecar ? (h.verified ? "verified" : "changed") : "unverified";
        std::printf("%s\n", jsonObject({
            {"command", "backup-status"}, {"path", backup.path()},
            {"present", h.present ? "true" : "false"}, {"integrity", integrity},
            {"registry", std::to_string(h.registry)}, {"sectors", std::to_string(h.sectors)},
            {"hostname", h.hostname ? "true" : "false"},
            {"sha256", h.present ? h.sha256 : ""}, {"created", h.created}}).c_str());
        return true;
    }
    std::printf("[backup] %s\n", backup.path().c_str());
    std::printf("  %s\n", h.line.c_str());
    if (h.present) {
        std::printf("  created: %s\n", h.created.empty() ? "?" : h.created.c_str());
        std::printf("  registry entries: %d, boot sectors: %d, hostname: %s\n",
            h.registry, h.sectors, h.hostname ? "yes" : "no");
        if (h.productId) std::printf("  note: contains DigitalProductId bytes (plaintext, admin-only folder)\n");
        std::printf("  sha256: %s\n", h.sha256.c_str());
    }
    return true;
}

bool doRestore(bool force, bool dryRun)
{
    Backup backup;
    if (!backup.exists()) {
        std::printf("[!] no backup at %s - nothing to restore\n", backup.path().c_str());
        return false;
    }
    backup.loadOrCreate();
    if (!restoreAllowed(!backup.verifyIntegrity(), force)) {
        std::printf("[!] %s changed since Spectre wrote it (checksum mismatch).\n", backup.path().c_str());
        std::printf("    Restoring a modified backup can write wrong values. Run --backup-status, or use --restore --force.\n");
        return false;
    }
    if (dryRun) {
        const SpoofReport preview = previewRestore(backup);
        printReport("restore dry run", preview);
        std::printf("\n[restore] dry run: %zu would change, %zu already original\n",
            preview.applied.size(), preview.skipped.size());
        return preview.ok();
    }
    const SpoofReport report = runRestore(backup);
    printReport("restore", report);
    appendSpoofHistory(timestamp(), report.ok() ? "restore" : "restore-failed", "backup", "");
    // 1.41: stamp the restore epoch for the GUI chip and future tooling.
    if (report.ok()) {
        std::ofstream stamp(widen(dataDir() + "\\restore-last.txt"), std::ios::binary | std::ios::trunc);
        if (stamp) stamp << std::time(nullptr);
    }
    if (report.ok()) {
        std::printf("\n[i] original values are back. Reboot to finish.\n");
        return true;
    }
    return false;
}

// 1.93: starts one app and does not wait for it (--clean --run).
bool startRunCommand(const std::string& command, std::string& error)
{
    std::wstring cmd = widen(command);
    std::vector<wchar_t> line(cmd.begin(), cmd.end());
    line.push_back(L'\0');
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        error = winError();
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool doClean(bool dryRun = false, unsigned categories = kCleanAll, bool jsonOut = false,
    bool allUsers = false, bool quarantine = false, bool displayCache = false,
    bool deviceHistory = false, bool rebootDelete = false, bool eventLogs = false,
    const std::string& runCommand = "")
{
    std::vector<std::string> notes;
    std::string quarantineId;
    const int removed = cleanTraces(notes, dryRun, categories, allUsers, quarantine, displayCache, &quarantineId,
        deviceHistory, rebootDelete, eventLogs);
    if (!dryRun) appendSpoofHistory(timestamp(), "clean", "traces", "");
    if (jsonOut) {
        if (!runCommand.empty() && dryRun) notes.push_back(cleanRunNote(runCommand, true));
        std::printf("%s\n", cleanJson(dryRun, categories, removed, notes, quarantineId).c_str());
        if (!runCommand.empty() && !dryRun) {
            std::string error;
            if (!startRunCommand(runCommand, error)) return false;
        }
        return true;
    }
    std::printf("\n[%s]\n  %s\n", dryRun ? "clean dry run" : "clean",
        cleanSummaryLine(removed, dryRun).c_str());
    if (categories != kCleanAll)
        std::printf("  . only: %s\n", cleanCategoryList(categories).c_str());
    if (allUsers) std::printf("  . all users: on\n");
    if (quarantine) std::printf("  . quarantine: %s\n", dryRun ? "would move files (dry run)" : "on (files moved, not deleted)");
    if (displayCache) std::printf("  . display cache: on\n");
    if (deviceHistory) std::printf("  . device history: on\n");
    if (rebootDelete) std::printf("  . reboot delete: on\n");
    if (eventLogs) std::printf("  . event logs: on\n");
    for (const std::string& note : notes) std::printf("  + %s\n", note.c_str());
    if (dryRun) std::printf("  . nothing was deleted (dry run)\n");
    // 1.93: --clean --run <exe>: start one app after the clean.
    if (!runCommand.empty()) {
        if (dryRun) {
            std::printf("%s\n", cleanRunNote(runCommand, true).c_str());
        } else {
            std::string error;
            if (!startRunCommand(runCommand, error)) {
                std::printf("[!] cannot start %s: %s\n", runCommand.c_str(), error.c_str());
                return false;
            }
            std::printf("%s\n", cleanRunNote(runCommand, false).c_str());
        }
    }
    return true;
}

// 1.87: quarantine commands (--quarantine-list / --quarantine-restore / --quarantine-delete).
bool doQuarantineList()
{
    const std::vector<QuarantineEntry> entries = quarantineList();
    if (entries.empty()) {
        std::printf("[quarantine] no sessions\n");
        return true;
    }
    std::printf("\n[quarantine] %zu %s\n", entries.size(), entries.size() == 1 ? "session" : "sessions");
    for (const QuarantineEntry& entry : entries)
        std::printf("  %s\n", quarantineEntryLine(entry).c_str());
    return true;
}

bool doQuarantineRestore(const std::string& id, bool dryRun)
{
    std::vector<std::string> notes;
    std::string error;
    if (!quarantineRestore(id, notes, dryRun, error)) {
        std::printf("[!] %s\n", error.c_str());
        return false;
    }
    std::printf("\n[quarantine restore%s]\n", dryRun ? " dry run" : "");
    for (const std::string& note : notes) std::printf("  + %s\n", note.c_str());
    if (dryRun) std::printf("  . nothing was moved (dry run)\n");
    return true;
}

bool doQuarantineDelete(const std::string& id)
{
    std::string error;
    if (!quarantineDelete(id, error)) {
        std::printf("[!] %s\n", error.c_str());
        return false;
    }
    std::printf("[quarantine] deleted %s\n", id.c_str());
    return true;
}

// 1.24: read-only preflight. Reports what a spoof run will be able to do
// before it starts writing, so a failed run is explained up front.
// 1.27: --json prints the machine-readable twin; without it the output is
// byte-identical to 1.24-1.26.
bool doDoctor(bool jsonOut)
{
    const std::vector<DoctorCheck> checks = collectDoctorChecks();

    int passed = 0;
    if (jsonOut) {
        std::printf("%s\n", doctorJson(checks).c_str());
        return true;
    }
    std::printf("\n[doctor] preflight\n");
    for (const DoctorCheck& check : checks) {
        if (check.ok) ++passed;
        std::printf("  %s\n", doctorFormat(check).c_str());
    }
    std::printf("  => %s\n", doctorVerdict(passed, static_cast<int>(checks.size())).c_str());
    return true;
}

// 1.24: print the last entries of the spoof history.
// 1.26: compare the current audit against the one saved at the last spoof.
// The snapshot lives next to the history log; --verify re-reads it, re-collects
// the audit and reports drift per device class. Exit code 3 means drift.
bool doVerify(bool jsonOut)
{
    const std::string snapshotPath = dataDir() + "\\audit-last.json";
    std::ifstream in(widen(snapshotPath));
    if (!in) {
        if (jsonOut)
            std::printf("%s\n", jsonObject({
                {"command", "verify"}, {"status", "no-snapshot"},
                {"message", "no saved audit snapshot - run --spoof (or --audit-save) first"},
                {"drift", "0"}, {"clean", "false"}}).c_str());
        else
            std::printf("[verify] no saved audit snapshot at %s - run --spoof (or --audit-save) first\n",
                snapshotPath.c_str());
        return true; // nothing to compare yet is not drift
    }
    std::stringstream buffer;
    buffer << in.rdbuf();
    // 1.28: the parser is shared with the GUI verify button (pure, tested).
    const std::vector<AuditEntry> before = parseAuditSnapshotText(buffer.str());
    if (before.empty()) {
        if (jsonOut)
            std::printf("%s\n", jsonObject({
                {"command", "verify"}, {"status", "bad-snapshot"},
                {"message", "snapshot has no entries (expected --audit-json output)"},
                {"drift", "0"}, {"clean", "false"}}).c_str());
        else
            std::printf("[verify] %s has no entries (expected --audit-json output)\n", snapshotPath.c_str());
        return false;
    }

    const std::vector<AuditEntry> after = collectAudit();
    const std::vector<VerifyDrift> drift = verifyDrift(before, after);
    // Refresh the saved snapshot so the next --verify measures from now, the
    // same way --audit-score chains from the previous score.
    {
        ensureDir(dataDir());
        std::ofstream out(widen(snapshotPath), std::ios::binary | std::ios::trunc);
        if (out) out << auditJson(after);
    }
    // 1.28: staleness record for --verify-status / the GUI verify panel.
    {
        ensureDir(dataDir());
        std::ofstream out(widen(dataDir() + "\\verify-last.txt"), std::ios::binary | std::ios::trunc);
        if (out) out << std::time(nullptr);
    }
    if (jsonOut) {
        std::vector<std::pair<std::string, std::string>> fields = {
            {"command", "verify"},
            {"status", drift.empty() ? "clean" : "drift"},
            {"drift", std::to_string(drift.size())},
            {"clean", drift.empty() ? "true" : "false"},
        };
        std::string items;
        for (size_t i = 0; i < drift.size(); ++i) {
            if (i) items += ",";
            items += jsonObject({{"device", drift[i].device}, {"before", drift[i].before},
                                 {"after", drift[i].after}});
        }
        fields.push_back({"items", "[" + items + "]"});
        std::printf("%s\n", jsonObject(fields).c_str());
    } else {
        std::printf("[verify] %s\n", verifyVerdict(drift).c_str());
        for (const VerifyDrift& d : drift) std::printf("  %s\n", verifyLine(d).c_str());
        if (drift.empty())
            std::printf("  (snapshot refreshed at %s)\n", snapshotPath.c_str());
    }
    return drift.empty();
}

// 1.28: dump the full spoof history as CSV (RFC 4180 quoting).
bool doExportCsv(const std::string& path)
{
    std::ifstream in(widen(spoofHistoryPath()));
    std::vector<SpoofHistoryEntry> entries;
    if (in) {
        std::stringstream buffer;
        buffer << in.rdbuf();
        entries = parseSpoofHistory(buffer.str());
    }
    std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
    if (!out) {
        std::printf("[!] cannot write %s\n", path.c_str());
        return false;
    }
    out << historyCsv(entries);
    std::printf("[export] %zu run(s) -> %s\n", entries.size(), path.c_str());
    return true;
}

// 1.28: staleness line for the verify schedule, human or JSON.
bool doVerifyStatus(bool jsonOut)
{
    const long long now = static_cast<long long>(std::time(nullptr));
    const long long last = lastVerifyEpoch();
    if (jsonOut)
        std::printf("%s\n", jsonObject({{"command", "verify-status"},
                                        {"last", std::to_string(last)},
                                        {"age", std::to_string(last > 0 ? now - last : -1)}}).c_str());
    else
        std::printf("[verify] %s\n", verifyAgeLine(now, last).c_str());
    return true;
}

// 1.37: one-shot status: verify age, rotate schedule, backup health and the
// history row count in a single human or JSON block, so a scheduled task or a
// dashboard needs one call instead of four.
bool doStatusAll(bool jsonOut)
{
    const long long now = static_cast<long long>(std::time(nullptr));

    const long long lastVerify = lastVerifyEpoch();
    const std::string verifyLine = verifyAgeLine(now, lastVerify);

    RotateConfig rc;
    loadRotateConfigFile(rc);
    const std::string rotateLine = rotateStatusLine(rc, now);

    Backup backup;
    const BackupHealth health = backup.health();
    const std::string backupLine = health.present
        ? (health.sidecar && !health.verified ? health.line + " (CHANGED)" : health.line)
        : "none yet (created on the first spoof)";

    size_t historyRows = 0;
    {
        std::ifstream in(widen(spoofHistoryPath()));
        if (in) {
            std::stringstream buf;
            buf << in.rdbuf();
            historyRows = parseSpoofHistory(buf.str()).size();
        }
    }

    const bool tempRestore = tempRestoreTaskInstalled(); // 1.74
    if (jsonOut) {
        std::printf("%s\n", jsonObject({
            {"command", "status"},
            {"verify", verifyLine},
            {"verify_last", std::to_string(lastVerify)},
            {"rotate", rotateLine},
            {"backup", backupLine},
            {"temporary", tempRestore ? "installed" : "not installed"},
            {"history_rows", std::to_string(historyRows)},
        }).c_str());
        return true;
    }
    std::printf("[status] verify: %s\n", verifyLine.c_str());
    std::printf("[status] rotate: %s\n", rotateLine.c_str());
    std::printf("[status] backup: %s\n", backupLine.c_str());
    std::printf("[status] temporary restore: %s\n", tempRestore ? "installed (runs at next logon)" : "not installed");
    std::printf("[status] history: %zu run(s)\n", historyRows);
    return true;
}

// 1.26: show the auto-rotate configuration and whether a rotation is due.
bool doRotateStatus(bool jsonOut)
{
    RotateConfig c;
    loadRotateConfigFile(c);
    const long long now = static_cast<long long>(std::time(nullptr));
    const bool task = rotateTaskInstalled();
    if (jsonOut) std::printf("%s\n", rotateStatusJson(c, now, task).c_str());
    else {
        std::printf("[rotate] %s\n", rotateStatusLine(c, now).c_str());
        if (rotateDue(c, now)) std::printf("  a rotation is due - run --rotate-run (or --spoof --new-identity)\n");
        std::printf("  windows task: %s\n", rotateTaskStatusLine(task).c_str());
    }
    return true;
}

bool doRotateEnable(bool enabled, int hours)
{
    RotateConfig c;
    loadRotateConfigFile(c);
    c.enabled = enabled;
    if (enabled) {
        if (hours < 6 || hours > 72) {
            std::printf("[!] --rotate-hours must be between 6 and 72 (got %d)\n", hours);
            return false;
        }
        c.intervalHours = hours;
    }
    if (!enabled) c.intervalHours = 0;
    saveRotateConfigFile(c);
    std::printf("[rotate] %s\n", rotateStatusLine(c, static_cast<long long>(std::time(nullptr))).c_str());
    if (enabled) std::printf("  run --rotate-task-install to run it on schedule (Windows Task Scheduler)\n");
    return true;
}

bool doRotateTaskInstall(const std::string& extraArgs)
{
    std::string error;
    if (!installRotateTask(extraArgs, error)) {
        std::printf("[rotate-task] %s\n", error.c_str());
        return false;
    }
    std::printf("[rotate-task] installed %s: runs at logon and every hour\n", rotateTaskName().c_str());
    RotateConfig c;
    loadRotateConfigFile(c);
    if (!c.enabled || c.intervalHours <= 0)
        std::printf("  note: auto-rotate is off - turn it on with --rotate-enable --rotate-hours N\n");
    return true;
}

bool doRotateTaskRemove()
{
    if (!rotateTaskInstalled()) {
        std::printf("[rotate-task] %s is not installed\n", rotateTaskName().c_str());
        return true;
    }
    std::string error;
    if (!removeRotateTask(error)) {
        std::printf("[rotate-task] %s\n", error.c_str());
        return false;
    }
    std::printf("[rotate-task] removed %s\n", rotateTaskName().c_str());
    return true;
}

// 1.26: named backup slots. Save copies the live backup.json (with its
// sidecar digest) into backups/<name>.json; restore copies it back and lets
// the normal --restore path do the writing.
bool doBackupSave(const std::string& name)
{
    std::string error;
    if (!backupProfileSave(name, error)) {
        std::printf("[backup-save] %s\n", error.c_str());
        return false;
    }
    std::string target;
    backupProfilePath(name, target);
    std::printf("[backup-save] snapshot saved to %s\n", target.c_str());
    return true;
}

bool doBackupList(bool jsonOut)
{
    const std::vector<std::string> names = backupProfileList();
    if (jsonOut) {
        std::string items;
        for (size_t i = 0; i < names.size(); ++i) {
            if (i) items += ",";
            items += '"' + jsonEscape(names[i]) + '"';
        }
        std::printf("%s\n", jsonObject({{"command", "backup-list"},
            {"count", std::to_string(names.size())}, {"names", "[" + items + "]"}}).c_str());
        return true;
    }
    if (names.empty()) {
        std::printf("[backup-list] no saved profiles (save one with --backup-save NAME)\n");
        return true;
    }
    std::printf("[backup-list] %zu saved profile(s)\n", names.size());
    for (const std::string& name : names) std::printf("  %s\n", name.c_str());
    return true;
}

bool doBackupRestore(const std::string& name)
{
    std::string error;
    if (!backupProfileRestore(name, error)) {
        std::printf("[backup-restore] %s\n", error.c_str());
        return false;
    }
    std::printf("[backup-restore] %s copied over the live backup\n", name.c_str());
    return doRestore(false);
}

// 1.27: --history --json prints stable fields (timestamp, action, profile)
// built by historyJson; the human output stays unchanged.
bool doHistory(bool jsonOut, const std::string& since, bool csvOut, size_t limit)
{
    std::ifstream in(widen(spoofHistoryPath()));
    if (!in) {
        if (jsonOut)
            std::printf("%s\n", jsonObject({{"command", "history"}, {"count", "0"},
                                            {"entries", "[]"}}).c_str());
        else
            std::printf("[history] no runs recorded yet (%s)\n", spoofHistoryPath().c_str());
        return true;
    }
    std::stringstream buffer;
    buffer << in.rdbuf();
    std::vector<SpoofHistoryEntry> entries = parseSpoofHistory(buffer.str());
    if (!since.empty()) entries = historySince(entries, since);
    if (limit > 0 && entries.size() > limit)
        entries.erase(entries.begin(), entries.end() - static_cast<long long>(limit));
    if (csvOut) {
        std::printf("%s\n", historyCsv(entries).c_str());
        return true;
    }
    if (jsonOut) {
        std::printf("%s\n", historyJson(entries).c_str());
        return true;
    }
    std::printf("[history] %s (%zu run(s))\n", spoofHistoryPath().c_str(), entries.size());
    const size_t first = entries.size() > 20 ? entries.size() - 20 : 0;
    for (size_t i = first; i < entries.size(); ++i) {
        const SpoofHistoryEntry& e = entries[i];
        std::printf("  %s  %-13s %s\n", e.timestamp.c_str(), e.action.c_str(),
            e.profile.empty() ? "-" : e.profile.c_str());
    }
    return true;
}

int interactive()
{
    for (;;) {
        std::printf("\n============================================================\n");
        std::printf(" %s", banner().c_str());
        std::printf("============================================================\n");
        printIdentifiers();
        std::printf("\n  1) Spoof all          (registry, SMBIOS, MAC, volume)\n");
        std::printf("  2) Registry + SMBIOS\n");
        std::printf("  3) Volume serial only\n");
        std::printf("  4) MAC only\n");
        std::printf("  5) Hostname + traces\n");
        std::printf("  6) Clean traces only\n");
        std::printf("  7) Restore backup\n");
        std::printf("  8) Dry run (spoof all, write nothing)\n");
        std::printf("  9) Stealth profile (all IDs + traces, keep hostname)\n");
        std::printf("  0) Exit\n");
        std::printf("choice: ");
        std::fflush(stdout);

        char line[32]{};
        if (!std::fgets(line, sizeof(line), stdin)) break;
        const int choice = std::atoi(line);

        SpoofOptions opt;
        switch (choice) {
        case 1:
            opt.traces = true;
            doSpoof(opt);
            break;
        case 2:
            opt.mac = opt.volume = false;
            doSpoof(opt);
            break;
        case 3:
            opt.registry = opt.smbios = opt.mac = false;
            doSpoof(opt);
            break;
        case 4:
            opt.registry = opt.smbios = opt.volume = false;
            doSpoof(opt);
            break;
        case 5:
            opt.registry = opt.smbios = opt.mac = opt.volume = false;
            opt.hostname = true;
            opt.traces = true;
            doSpoof(opt);
            break;
        case 6:
            doClean();
            break;
        case 7:
            doRestore(false);
            break;
        case 8:
            opt.dryRun = true;
            doSpoof(opt);
            break;
        case 9:
            opt.traces = true;
            doSpoof(opt);
            break;
        case 0:
            return 0;
        default:
            std::printf("[!] choose 0-9\n");
            break;
        }
        std::printf("\npress Enter to continue...");
        std::fflush(stdout);
        std::fgets(line, sizeof(line), stdin);
    }
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    // 1.68: heal a crashed update swap before anything else runs.
    recoverInterruptedUpdate();
    // 1.12: double-clicking the exe (no arguments) opens the GUI directly.
    if (argc <= 1) return runGui();
    bool silentRun = false;
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], "--silent") == 0) silentRun = true;
    const bool guiOnly = argc == 2 && (std::strcmp(argv[1], "--gui") == 0 || std::strcmp(argv[1], "--cli") == 0);
    attachConsole(!guiOnly && !silentRun);
    SetConsoleOutputCP(CP_UTF8);
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    std::string auditExportPath; // 1.59
    size_t auditLastN = 10; // 1.62
    std::string spoofReportFile; // 1.65
    std::string auditHtmlPath; // 1.69
    bool flagRotateTaskInstall = false; // 1.69
    bool flagRotateTaskRemove = false; // 1.69
    bool flagRotateTaskStatus = false; // 1.69

    std::string mode;
    SpoofOptions opt;
    bool hasOnly = false;
    std::string onlyList;
    bool hasSkip = false; // 1.78
    std::string skipList;
    std::string profile;
    bool flagHostname = false;
    bool flagTraces = false;
    bool flagDryRun = false;
    bool flagAllowSystemVolume = false; // 1.70
    bool flagTemporary = false; // 1.74
    bool flagCpuId = false;
    bool flagNoCaches = false;
    bool flagNewIdentity = false;
    bool flagVerifyUpdate = false;
    bool flagTuneBounds = false;
    bool flagGuard = false;
    std::string auditCompareA;
    std::string auditCompareB;
    std::string diffPath;
    std::string exportPath;
    std::string importPath;
    std::string seedHex; // 1.85
    std::string seedSaveName; // 1.86
    std::string seedUseName;
    std::string seedDeleteName;
    bool flagSeedList = false;
    bool flagSeedShow = false;
    std::string profileSave;
    std::string profileDelete;
    std::string profileExport;
    std::string profileImport;
    bool flagForce = false;
    bool flagAllUsers = false; // 1.87
    bool flagQuarantine = false; // 1.87
    bool flagDisplayCache = false; // 1.87
    bool flagUsbHistory = false; // 1.89
    bool flagRebootDelete = false; // 1.89
    bool flagEventLogs = false; // 1.90
    std::string quarantineRestoreId; // 1.87
    std::string quarantineDeleteId; // 1.87
    std::string renderDir;
    bool flagJson = false; // 1.26: machine-readable output for the main commands
    bool flagAgentDryRun = false; // 1.99: repo agent
    bool flagAgentJson = false;
    std::string agentRepoDir;
    int watchSecs = 0; // 1.45: --status --watch N re-runs every N seconds (1-3600)
    std::string flagSince; // 1.32: --since YYYY-MM-DD for history
    bool flagCsv = false; // 1.35: --history --csv prints the shared CSV
    size_t flagLimit = 0; // 1.36: --history --limit N keeps the last N rows
    bool flagRotateEnable = false;
    bool flagRotateDisable = false;
    int rotateHours = 0;
    // 1.28: continuous drift watch + history CSV export.
    bool flagWatch = false;
    int watchInterval = 300;
    std::string exportCsvPath;
    std::string backupSaveName;
    std::string backupRestoreName;
    std::string runCommand; // 1.92: --run <exe> with --spoof

    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (std::strcmp(arg, "--list") == 0) mode = "list";
        else if (std::strcmp(arg, "--audit") == 0) mode = "audit";
        else if (std::strcmp(arg, "--audit-json") == 0) mode = "audit-json";
        else if (std::strcmp(arg, "--audit-score") == 0) mode = "audit-score";
    else if (std::strcmp(arg, "--audit-reset") == 0) mode = "audit-reset";
        else if (std::strcmp(arg, "--audit-export") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --audit-export needs a file path\n"); return 1; }
            auditExportPath = argv[++i];
            mode = "audit-export"; // 1.59
        }
        else if (std::strcmp(arg, "--audit-stats") == 0) mode = "audit-stats"; // 1.61
        else if (std::strcmp(arg, "--audit-trend") == 0) mode = "audit-trend"; // 1.63
        else if (std::strcmp(arg, "--audit-html") == 0) { // 1.69
            if (i + 1 >= argc) { std::printf("[!] --audit-html needs a file path\n"); return 1; }
            auditHtmlPath = argv[++i];
            mode = "audit-html";
        }
        else if (std::strcmp(arg, "--consistency") == 0) mode = "consistency"; // 1.71
        else if (std::strcmp(arg, "--agent-run") == 0) mode = "agent-run"; // 1.99
        else if (std::strcmp(arg, "--agent-status") == 0) mode = "agent-status";
        else if (std::strcmp(arg, "--agent-dry-run") == 0) {
            flagAgentDryRun = true;
            if (mode.empty()) mode = "agent-run";
        }
        else if (std::strcmp(arg, "--agent-json") == 0) flagAgentJson = true;
        else if (std::strcmp(arg, "--agent-reset-memory") == 0) mode = "agent-reset";
        else if (std::strcmp(arg, "--agent-repo") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --agent-repo needs a folder\n"); return 1; }
            agentRepoDir = argv[++i];
        }
        else if (std::strcmp(arg, "--audit-last") == 0) {
            // 1.62: an optional count rides the flag; a following non-number
            // (or nothing) keeps the default.
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9')
                auditLastN = static_cast<size_t>(std::atoi(argv[++i]));
            mode = "audit-last"; // 1.62
        }
        else if (std::strcmp(arg, "--audit-save") == 0) mode = "audit-save";
        else if (std::strcmp(arg, "--spoof") == 0) mode = "spoof";
        else if (std::strcmp(arg, "--restore") == 0) mode = "restore";
        else if (std::strcmp(arg, "--backup-status") == 0) mode = "backup-status";
        else if (std::strcmp(arg, "--doctor") == 0) mode = "doctor";
        else if (std::strcmp(arg, "--history") == 0) mode = "history";
        else if (std::strcmp(arg, "--history-streak") == 0) mode = "history-streak"; // 1.66
        else if (std::strcmp(arg, "--status") == 0) mode = "status"; // 1.37
        else if (std::strcmp(arg, "--restore-status") == 0) mode = "restore-status"; // 1.41
        else if (std::strcmp(arg, "--force") == 0) flagForce = true;
        else if (std::strcmp(arg, "--run") == 0) { // 1.92: start one app, restore when it exits
            if (i + 1 >= argc) { std::printf("[!] --run needs an exe path\n"); return 1; }
            runCommand = argv[++i];
        }
        else if (std::strcmp(arg, "--json") == 0) flagJson = true;
        else if (std::strcmp(arg, "--spoof-report") == 0) {
            if (i + 1 >= argc) { std::printf("missing value for --spoof-report\n"); return 1; }
            spoofReportFile = argv[++i];
        } // 1.65
        else if (std::strncmp(arg, "--watch=", 8) == 0) watchSecs = std::atoi(arg + 8); // 1.45
        else if (std::strcmp(arg, "--watch") == 0) { // 1.45: status/doctor interval, or verify watch
            watchSecs = 30;
            flagWatch = true;
            if (mode.empty()) mode = "verify";
        }
        else if (std::strcmp(arg, "--since") == 0 && i + 1 < argc) flagSince = argv[++i]; // 1.32
        else if (std::strcmp(arg, "--csv") == 0) flagCsv = true; // 1.35
        else if (std::strcmp(arg, "--limit") == 0 && i + 1 < argc) flagLimit = static_cast<size_t>(std::strtoul(argv[++i], nullptr, 10)); // 1.36
        else if (std::strcmp(arg, "--verify") == 0) mode = "verify";
        else if (std::strcmp(arg, "--rotate-enable") == 0) flagRotateEnable = true;
        else if (std::strcmp(arg, "--rotate-disable") == 0) flagRotateDisable = true;
        else if (std::strcmp(arg, "--rotate-hours") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --rotate-hours needs a number (6-72)\n"); return 1; }
            rotateHours = std::atoi(argv[++i]);
        }
        else if (std::strcmp(arg, "--rotate-status") == 0) mode = "rotate-status";
        else if (std::strcmp(arg, "--rotate-run") == 0) mode = "rotate-run"; // 1.69
        else if (std::strcmp(arg, "--rotate-task-install") == 0) flagRotateTaskInstall = true; // 1.69
        else if (std::strcmp(arg, "--rotate-task-remove") == 0) flagRotateTaskRemove = true; // 1.69
        else if (std::strcmp(arg, "--rotate-task-status") == 0) flagRotateTaskStatus = true; // 1.69
        else if (std::strcmp(arg, "--silent") == 0) silentRun = true; // 1.69
        else if (std::strcmp(arg, "--watch-interval") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --watch-interval needs seconds (30-3600)\n"); return 1; }
            watchInterval = std::atoi(argv[++i]);
        }
        else if (std::strcmp(arg, "--export-csv") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --export-csv needs a path\n"); return 1; }
            exportCsvPath = argv[++i];
        }
        else if (std::strcmp(arg, "--verify-status") == 0) mode = "verify-status";
        else if (std::strcmp(arg, "--audit-diff") == 0) mode = "audit-diff"; // 1.29
        else if (std::strcmp(arg, "--backup-save") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --backup-save needs a name\n"); return 1; }
            backupSaveName = argv[++i];
        }
        else if (std::strcmp(arg, "--backup-list") == 0) mode = "backup-list";
        else if (std::strcmp(arg, "--backup-restore") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --backup-restore needs a name\n"); return 1; }
            backupRestoreName = argv[++i];
        }
        else if (std::strcmp(arg, "--clean") == 0) mode = "clean";
        else if (std::strcmp(arg, "--all-users") == 0) flagAllUsers = true; // 1.87
        else if (std::strcmp(arg, "--quarantine") == 0) flagQuarantine = true; // 1.87
        else if (std::strcmp(arg, "--display-cache") == 0) flagDisplayCache = true; // 1.87
        else if (std::strcmp(arg, "--usb-history") == 0) flagUsbHistory = true; // 1.89
        else if (std::strcmp(arg, "--device-history") == 0) flagUsbHistory = true; // 1.90
        else if (std::strcmp(arg, "--reboot-delete") == 0) flagRebootDelete = true; // 1.89
        else if (std::strcmp(arg, "--event-logs") == 0) flagEventLogs = true; // 1.90
        else if (std::strcmp(arg, "--quarantine-list") == 0) mode = "quarantine-list"; // 1.87
        else if (std::strcmp(arg, "--quarantine-restore") == 0) { // 1.87
            if (i + 1 >= argc) { std::printf("[!] --quarantine-restore needs an id\n"); return 1; }
            quarantineRestoreId = argv[++i];
            mode = "quarantine-restore";
        }
        else if (std::strcmp(arg, "--quarantine-delete") == 0) { // 1.87
            if (i + 1 >= argc) { std::printf("[!] --quarantine-delete needs an id\n"); return 1; }
            quarantineDeleteId = argv[++i];
            mode = "quarantine-delete";
        }
        else if (std::strcmp(arg, "--profiles") == 0) mode = "profiles";
        else if (std::strcmp(arg, "--gui") == 0) mode = "gui";
        else if (std::strcmp(arg, "--render-gui") == 0) {
            mode = "render-gui";
            if (i + 1 < argc) renderDir = argv[++i];
        }
        else if (std::strcmp(arg, "--cli") == 0) mode = "cli";
        else if (std::strcmp(arg, "--version") == 0) mode = "version";
        else if (std::strcmp(arg, "--check-update") == 0) mode = "check-update";
        else if (std::strcmp(arg, "--update") == 0) mode = "update";
        else if (std::strcmp(arg, "--rollback-update") == 0) mode = "rollback-update";
        else if (std::strcmp(arg, "--profile-save") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --profile-save needs a name\n"); return 1; }
            profileSave = argv[++i];
        }
        else if (std::strcmp(arg, "--profile-delete") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --profile-delete needs a name\n"); return 1; }
            profileDelete = argv[++i];
        }
        else if (std::strcmp(arg, "--profile-export") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --profile-export needs a file path\n"); return 1; }
            profileExport = argv[++i];
        }
        else if (std::strcmp(arg, "--profile-import") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --profile-import needs a file path\n"); return 1; }
            profileImport = argv[++i];
        }
        else if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0) { usage(); return 0; }
        else if (std::strcmp(arg, "--hostname") == 0) flagHostname = true;
        else if (std::strcmp(arg, "--traces") == 0) flagTraces = true;
        else if (std::strcmp(arg, "--dry-run") == 0) flagDryRun = true;
        else if (std::strcmp(arg, "--allow-system-volume") == 0) flagAllowSystemVolume = true; // 1.70
        else if (std::strcmp(arg, "--temporary") == 0) flagTemporary = true; // 1.74
        else if (std::strcmp(arg, "--cpu-id") == 0) flagCpuId = true;
        else if (std::strcmp(arg, "--no-caches") == 0) flagNoCaches = true;
        else if (std::strcmp(arg, "--new-identity") == 0) flagNewIdentity = true;
        else if (std::strcmp(arg, "--tune-bounds") == 0) flagTuneBounds = true;
        else if (std::strcmp(arg, "--guard") == 0) flagGuard = true;
        else if (std::strcmp(arg, "--audit-compare") == 0) {
            if (i + 2 >= argc) { std::printf("[!] --audit-compare needs two JSON files\n"); return 1; }
            auditCompareA = argv[++i];
            auditCompareB = argv[++i];
        }
        else if (std::strcmp(arg, "--verify-update") == 0) flagVerifyUpdate = true;
        else if (std::strcmp(arg, "--diff") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --diff needs a JSON file\n"); return 1; }
            diffPath = argv[++i];
        }
        else if (std::strcmp(arg, "--export") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --export needs a file path\n"); return 1; }
            exportPath = argv[++i];
        }
        else if (std::strcmp(arg, "--import") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --import needs a file path\n"); return 1; }
            importPath = argv[++i];
        }
        else if (std::strcmp(arg, "--seed") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --seed needs 16 hex chars\n"); return 1; }
            seedHex = argv[++i];
        }
        else if (std::strcmp(arg, "--seed-show") == 0) flagSeedShow = true;
        else if (std::strcmp(arg, "--seed-list") == 0) flagSeedList = true;
        else if (std::strcmp(arg, "--seed-save") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --seed-save needs a name\n"); return 1; }
            seedSaveName = argv[++i];
        }
        else if (std::strcmp(arg, "--seed-use") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --seed-use needs a name\n"); return 1; }
            seedUseName = argv[++i];
        }
        else if (std::strcmp(arg, "--seed-delete") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --seed-delete needs a name\n"); return 1; }
            seedDeleteName = argv[++i];
        }
        else if (std::strcmp(arg, "--profile") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --profile needs a name (full, quick, stealth, security)\n"); return 1; }
            profile = argv[++i];
        }
        else if (std::strcmp(arg, "--only") == 0) {
            if (i + 1 >= argc) { std::printf("[!] --only needs a list\n"); return 1; }
            hasOnly = true;
            onlyList = argv[++i];
        }
        else if (std::strcmp(arg, "--skip") == 0) { // 1.78
            if (i + 1 >= argc) { std::printf("[!] --skip needs a list\n"); return 1; }
            hasSkip = true;
            skipList = argv[++i];
        } else {
            std::printf("[!] unknown argument: %s\n\n", arg);
            usage();
            return 1;
        }
    }

    // 1.83: --clean --only files,registry,network,logs picks what to clear.
    unsigned cleanCategories = kCleanAll;
    if (mode == "clean" && hasOnly) {
        bool valid = false;
        cleanCategories = parseCleanCategories(onlyList, valid);
        if (!valid) {
            std::printf("[!] bad --only list for --clean: %s (use files, registry, network, logs, caches, anticheat)\n", onlyList.c_str());
            return 1;
        }
        hasOnly = false;
    }

    if (hasOnly) {
        bool valid = false;
        const SpoofOptions parsed = parseOnly(onlyList, valid);
        if (!valid) {
            std::printf("[!] bad --only list: %s\n", onlyList.c_str());
            return 1;
        }
        opt.registry = parsed.registry;
        opt.smbios = parsed.smbios;
        opt.edid = parsed.edid; // 1.77
        opt.mac = parsed.mac;
        opt.volume = parsed.volume;
        opt.hostname = flagHostname || parsed.hostname;
        opt.traces = flagTraces;
        opt.dryRun = flagDryRun;
        opt.smbiosProcessorId = flagCpuId;
        opt.cleanCaches = !flagNoCaches;
        opt.newIdentity = flagNewIdentity;
    } else if (!profile.empty()) {
        if (!applyProfile(profile, opt)) {
            std::printf("[!] unknown profile: %s (use full, quick, stealth or security)\n", profile.c_str());
            return 1;
        }
        opt.hostname = opt.hostname || flagHostname;
        opt.traces = opt.traces || flagTraces;
        opt.dryRun = flagDryRun;
        opt.smbiosProcessorId = flagCpuId;
        opt.cleanCaches = !flagNoCaches;
        opt.newIdentity = flagNewIdentity;
    } else {
        opt.hostname = flagHostname;
        opt.traces = flagTraces;
        opt.dryRun = flagDryRun;
        opt.smbiosProcessorId = flagCpuId;
        opt.cleanCaches = !flagNoCaches;
        opt.newIdentity = flagNewIdentity;
    }

    if (flagTuneBounds) opt.tuneBounds = true;
    if (flagGuard) { opt.guard = true; opt.tuneBounds = true; }
    if (flagAllowSystemVolume) opt.allowSystemVolume = true; // 1.70
    if (flagTemporary) opt.temporary = true; // 1.74
    if (flagForce) opt.force = true; // 1.87: skip the anti-cheat preflight
    if (!runCommand.empty()) { // 1.92: --run <exe> with --spoof or --clean
        if (mode != "spoof" && mode != "clean") {
            std::printf("[!] --run only works with --spoof or --clean\n");
            return 1;
        }
        if (mode == "spoof") opt.runCommand = runCommand;
    }
    if (hasSkip) { // 1.78: turn parts off after the profile / --only / default
        if (!applySkipList(skipList, opt)) {
            std::printf("[!] bad --skip list: %s\n", skipList.c_str());
            return 1;
        }
    }

    // 1.69: the same switches ride into the Windows auto-rotate task.
    std::string taskArgs;
    if (hasOnly) taskArgs += " --only " + onlyList;
    else if (!profile.empty()) taskArgs += " --profile " + profile;
    if (hasSkip) taskArgs += " --skip " + skipList; // 1.78
    if (opt.hostname) taskArgs += " --hostname";
    if (opt.traces) taskArgs += " --traces";
    if (opt.smbiosProcessorId) taskArgs += " --cpu-id";
    if (!opt.cleanCaches) taskArgs += " --no-caches";
    if (opt.tuneBounds) taskArgs += " --tune-bounds";
    if (opt.guard) taskArgs += " --guard";
    if (opt.allowSystemVolume) taskArgs += " --allow-system-volume"; // 1.70

    // 1.85: --seed HEX sets the stable identity seed before the run.
    if (!seedHex.empty()) {
        if (opt.newIdentity || opt.guard) {
            std::printf("[!] use --seed without --new-identity or --guard\n");
            return 1;
        }
        uint64_t parsed = 0;
        if (!parseIdentitySeedHex(seedHex, parsed)) {
            std::printf("[!] bad --seed: %s (use 16 hex chars, not zero)\n", seedHex.c_str());
            return 1;
        }
        char seedText[32]{};
        std::snprintf(seedText, sizeof(seedText), "%016llx", static_cast<unsigned long long>(parsed));
        if (flagDryRun) {
            std::printf("[seed] would set identity seed to %s (dry run)\n", seedText);
        } else {
            std::string error;
            if (!setIdentitySeedHex(seedHex, error)) {
                std::printf("[!] bad --seed: %s\n", error.c_str());
                return 1;
            }
            std::printf("[seed] identity seed set to %s\n", seedText);
        }
        if (mode.empty()) return 0;
    }

    // 1.86: named identity seeds (one seed per identity).
    if (flagSeedShow || flagSeedList || !seedSaveName.empty() || !seedDeleteName.empty() || !seedUseName.empty()) {
        if (!seedHex.empty()) {
            std::printf("[!] use --seed or --seed-use, not both\n");
            return 1;
        }
        if (!seedSaveName.empty() || !seedDeleteName.empty() || flagSeedList || flagSeedShow) {
            if (!mode.empty()) {
                std::printf("[!] use --seed-show, --seed-list, --seed-save or --seed-delete alone\n");
                return 1;
            }
        }
        if (flagSeedShow) {
            std::string hex;
            if (currentIdentitySeedHex(hex)) std::printf("[seed] identity seed %s\n", hex.c_str());
            else std::printf("[seed] no identity seed yet\n");
            return 0;
        }
        if (flagSeedList) {
            const std::vector<std::string> names = listIdentitySeedSlots();
            std::printf("[seed] saved seeds:\n");
            if (names.empty()) std::printf("  (none)\n");
            for (const std::string& name : names) {
                std::string hex;
                if (!readIdentitySeedSlotHex(name, hex)) hex = "(unreadable)";
                std::printf("  %s  %s\n", name.c_str(), hex.c_str());
            }
            return 0;
        }
        if (!seedSaveName.empty()) {
            if (!validSeedName(seedSaveName)) {
                std::printf("[!] bad seed name: %s (use 1-32 letters, digits, - or _)\n", seedSaveName.c_str());
                return 1;
            }
            std::string hex;
            if (!currentIdentitySeedHex(hex)) {
                std::printf("[!] no identity seed yet - run --spoof or --seed HEX first\n");
                return 1;
            }
            if (flagDryRun) {
                std::printf("[seed] would save identity seed %s as %s (dry run)\n", hex.c_str(), seedSaveName.c_str());
                return 0;
            }
            std::string error;
            if (!saveIdentitySeedSlot(seedSaveName, error)) {
                std::printf("[!] %s\n", error.c_str());
                return 1;
            }
            std::printf("[seed] saved identity seed %s as %s\n", hex.c_str(), seedSaveName.c_str());
            return 0;
        }
        if (!seedDeleteName.empty()) {
            if (!validSeedName(seedDeleteName)) {
                std::printf("[!] bad seed name: %s (use 1-32 letters, digits, - or _)\n", seedDeleteName.c_str());
                return 1;
            }
            std::string hex;
            if (!readIdentitySeedSlotHex(seedDeleteName, hex)) {
                std::printf("[!] no saved seed named %s\n", seedDeleteName.c_str());
                return 1;
            }
            if (flagDryRun) {
                std::printf("[seed] would delete saved seed %s (dry run)\n", seedDeleteName.c_str());
                return 0;
            }
            std::string error;
            if (!deleteIdentitySeedSlot(seedDeleteName, error)) {
                std::printf("[!] %s\n", error.c_str());
                return 1;
            }
            std::printf("[seed] deleted saved seed %s\n", seedDeleteName.c_str());
            return 0;
        }
        if (!seedUseName.empty()) {
            if (opt.newIdentity || opt.guard) {
                std::printf("[!] use --seed-use without --new-identity or --guard\n");
                return 1;
            }
            if (!validSeedName(seedUseName)) {
                std::printf("[!] bad seed name: %s (use 1-32 letters, digits, - or _)\n", seedUseName.c_str());
                return 1;
            }
            std::string hex;
            if (!readIdentitySeedSlotHex(seedUseName, hex)) {
                std::printf("[!] no saved seed named %s\n", seedUseName.c_str());
                return 1;
            }
            if (flagDryRun) {
                std::printf("[seed] would use saved seed %s (%s) (dry run)\n", seedUseName.c_str(), hex.c_str());
                if (mode.empty()) return 0;
            } else {
                std::string error;
                if (!useIdentitySeedSlot(seedUseName, error)) {
                    std::printf("[!] %s\n", error.c_str());
                    return 1;
                }
                std::printf("[seed] using saved seed %s (%s)\n", seedUseName.c_str(), hex.c_str());
                if (mode.empty()) return 0;
            }
        }
    }

    if (mode == "version") {
        std::printf("spectre %s\n", versionString());
        return 0;
    }
    if (mode == "list") {
        std::printf("%s", banner().c_str());
        printIdentifiers();
        return 0;
    }
    if (mode == "audit") {
        std::printf("%s", banner().c_str());
        const std::vector<AuditEntry> entries = collectAudit();
        std::printf("\n%s", auditFormat(entries).c_str());
        const std::string summary = auditSummaryLine(auditSummarize(entries));
        const AuditScore score = auditScore(entries);
        std::printf("\n%s\n%s\n", summary.c_str(), auditScoreLine(score).c_str());
        return summary.empty() ? 1 : 0;
    }
    if (mode == "audit-json") {
        const std::vector<AuditEntry> entries = collectAudit();
        std::printf("%s", auditJson(entries).c_str());
        return 0;
    }
    if (mode == "consistency") { // 1.71: read-only shape + cross-field check
        const ConsistencyReport report = consistencyCheck(collectConsistencyInput());
        if (flagJson) {
            std::printf("%s\n", consistencyJson(report).c_str());
        } else {
            std::printf("[consistency] %s\n", consistencySummaryLine(report).c_str());
            for (const ConsistencyFinding& finding : report.findings)
                std::printf("%s\n", consistencyLine(finding).c_str());
        }
        return report.clean() ? 0 : 3;
    }
    if (mode == "audit-html") { // 1.69: standalone HTML report, values masked
        const std::vector<AuditEntry> entries = collectAudit();
        const AuditScore score = auditScore(entries);
        const std::string html = auditHtmlReport(entries, score, versionString(),
            static_cast<long long>(std::time(nullptr)));
        const std::filesystem::path outPath = std::filesystem::absolute(widen(auditHtmlPath));
        ensureDir(outPath.parent_path().string());
        std::ofstream out(widen(auditHtmlPath), std::ios::binary | std::ios::trunc);
        if (!out) {
            std::printf("[audit-html] cannot write %s\n", auditHtmlPath.c_str());
            return 1;
        }
        out << html;
        out.close();
        if (!out) {
            std::printf("[audit-html] cannot write %s\n", auditHtmlPath.c_str());
            return 1;
        }
        std::printf("[audit-html] written to %s (score %d/100, %s)\n",
            auditHtmlPath.c_str(), score.score, score.verdict.c_str());
        return 0;
    }
    // 1.27: baseline without spoofing. Writes the same audit-last.json file a
    // spoof snapshots, so --verify measures drift from "now" without changing
    // a single identifier. Read-only against the machine.
    if (mode == "audit-save") {
        const std::string snapshotPath = dataDir() + "\\audit-last.json";
        ensureDir(dataDir());
        std::ofstream out(widen(snapshotPath), std::ios::binary | std::ios::trunc);
        const bool ok = static_cast<bool>(out);
        if (ok) out << auditJson(collectAudit());
        if (flagJson)
            std::printf("%s\n", jsonObject({{"command", "audit-save"},
                                            {"status", ok ? "written" : "write-failed"},
                                            {"path", snapshotPath}}).c_str());
        else if (ok)
            std::printf("[audit-save] baseline snapshot written to %s\n", snapshotPath.c_str());
        else
            std::printf("[!] could not write %s\n", snapshotPath.c_str());
        return ok ? 0 : 1;
    }
    // 1.29: read-only drift report. Unlike --verify this never refreshes the
    // snapshot, so it can be run repeatedly against the same baseline.
    if (mode == "audit-diff") {
        std::ifstream in(widen(dataDir() + "\\audit-last.json"));
        if (!in) {
            if (flagJson)
                std::printf("%s\n", jsonObject({{"command", "audit-diff"}, {"status", "no-snapshot"},
                                                {"drift", "0"}, {"clean", "false"}}).c_str());
            else
                std::printf("[audit-diff] no saved snapshot - run --audit-save or --spoof first\n");
            return 1;
        }
        std::stringstream buffer;
        buffer << in.rdbuf();
        const std::vector<AuditEntry> before = parseAuditSnapshotText(buffer.str());
        if (before.empty()) {
            if (flagJson)
                std::printf("%s\n", jsonObject({{"command", "audit-diff"}, {"status", "bad-snapshot"},
                                                {"drift", "0"}, {"clean", "false"}}).c_str());
            else
                std::printf("[audit-diff] snapshot has no entries (broken snapshot)\n");
            return 1;
        }
        const std::vector<VerifyDrift> drift = verifyDrift(before, collectAudit());
        if (flagJson) {
            std::vector<std::pair<std::string, std::string>> fields = {
                {"command", "audit-diff"},
                {"status", drift.empty() ? "clean" : "drift"},
                {"drift", std::to_string(drift.size())},
                {"clean", drift.empty() ? "true" : "false"},
            };
            std::string items;
            for (size_t i = 0; i < drift.size(); ++i) {
                if (i) items += ",";
                items += jsonObject({{"device", drift[i].device}, {"before", drift[i].before},
                                     {"after", drift[i].after}});
            }
            fields.push_back({"items", "[" + items + "]"});
            std::printf("%s\n", jsonObject(fields).c_str());
        } else {
            std::printf("[audit-diff] %s\n", verifyVerdict(drift).c_str());
            for (const VerifyDrift& d : drift) std::printf("  %s\n", verifyLine(d).c_str());
        }
        return drift.empty() ? 0 : 3;
    }
    if (mode == "audit-trend") { // 1.63: newest minus oldest over the last N scores
        std::vector<AuditHistoryEntry> history;
        {
            std::ifstream in(widen(historyPath()));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
            }
        }
        const int trend = auditHistoryTrend(history, 10);
        if (history.size() < 2) {
            std::printf("[audit-trend] need at least two recorded scores\n");
            return 0;
        }
        std::printf("[audit-trend] %s%d over the last 10 (%s)\n",
                    trend >= 0 ? "+" : "", trend,
                    trend > 0 ? "improving" : trend < 0 ? "declining" : "flat");
        return 0;
    }
    if (mode == "audit-last") { // 1.62: the last N runs, newest first
        const size_t n = auditLastN;
        std::vector<AuditHistoryEntry> history;
        {
            std::ifstream in(widen(historyPath()));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
            }
        }
        const std::vector<std::string> lines = auditHistoryTailLines(history, n);
        if (lines.empty()) {
            std::printf("[audit-last] no scores recorded yet\n");
            return 0;
        }
        std::printf("[audit-last] %zu run(s), newest first\n", lines.size());
        for (const std::string& l : lines) std::printf("%s\n", l.c_str());
        return 0;
    }
    if (mode == "audit-stats") { // 1.61: history summary without opening the CSV
        std::vector<AuditHistoryEntry> history;
        {
            std::ifstream in(widen(historyPath()));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
            }
        }
        const AuditHistoryStats st = auditHistoryStats(history);
        if (st.count == 0) {
            std::printf("[audit-stats] no scores recorded yet\n");
            return 0;
        }
        std::printf("[audit-stats] %zu scores | best %d | avg %d | last %d\n",
                    st.count, st.best, st.avg, st.last);
        return 0;
    }
    if (mode == "audit-export") { // 1.59: dump the score history as CSV
        const std::string outPath = auditExportPath;
        std::vector<AuditHistoryEntry> history;
        {
            std::ifstream in(widen(historyPath()));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
            }
        }
        std::ofstream out(widen(outPath), std::ios::binary);
        if (!out) {
            std::printf("[!] cannot write %s\n", outPath.c_str());
            return 1;
        }
        const std::string csv = auditHistoryCsv(history);
        out.write(csv.data(), static_cast<std::streamsize>(csv.size()));
        std::printf("[audit-export] %zu scores -> %s\n", history.size(), outPath.c_str());
        return 0;
    }
    if (mode == "audit-reset") {
        { std::error_code ec; std::filesystem::remove(std::filesystem::path(widen(historyPath())), ec); }
        std::printf("[audit-score] history cleared (%s)\n", historyPath().c_str());
        return 0;
    }
    if (mode == "audit-score") {
        const std::vector<AuditEntry> entries = collectAudit();
        const AuditScore scored = auditScore(entries);
        std::vector<AuditHistoryEntry> history;
        {
            std::ifstream in(widen(historyPath()));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
            }
        }
        AuditHistoryEntry entry;
        entry.epoch = static_cast<long long>(std::time(nullptr));
        entry.score = scored.score;
        entry.verdict = scored.verdict;
        history.push_back(entry);
        while (history.size() > 100) history.erase(history.begin());
        {
            ensureDir(dataDir());
            std::ofstream out(widen(historyPath()), std::ios::binary | std::ios::trunc);
            for (const AuditHistoryEntry& h : history) out << auditHistoryLine(h) << "\n";
        }
        const AuditTrend trend = auditTrend(history);
        std::printf("%s", banner().c_str());
        std::printf("\nrealism %d/100  verdict %s  runs %zu\n", trend.current, scored.verdict.c_str(), history.size());
        if (trend.hasPrevious)
            std::printf("trend %s (delta %+d)  best %d\n", trend.direction.c_str(), trend.delta, trend.best);
        else
            std::printf("trend baseline (first recorded score)\n");
        std::printf("[audit-score] saved to %s\n", historyPath().c_str());
        return 0;
    }
    if (!diffPath.empty()) {
        std::ifstream in(widen(diffPath));
        if (!in) {
            std::printf("[diff] cannot read %s\n", diffPath.c_str());
            return 1;
        }
        std::stringstream buffer;
        buffer << in.rdbuf();
        const std::string text = buffer.str();
        const std::vector<AuditEntry> before = parseAuditSnapshotText(text);
        if (before.empty()) {
            std::printf("[diff] no entries found in %s (expected --audit-json output)\n", diffPath.c_str());
            return 1;
        }
        const std::vector<AuditEntry> after = collectAudit();
        int drift = 0;
        const std::vector<AuditDiffLine> lines = auditDiff(before, after, &drift);
        std::printf("%s", banner().c_str());
        std::printf("\nDIFF  %s vs current (%zu saved entries, drift %d)\n", diffPath.c_str(), before.size(), drift);
        const std::string textDiff = auditDiffFormat(lines);
        std::printf("%s", textDiff.empty() ? "  no changes\n" : textDiff.c_str());
        return 0;
    }
    if (!exportPath.empty()) {
        std::string error;
        if (!exportIdentityBundle(exportPath, error)) {
            std::printf("[export] %s\n", error.c_str());
            return 1;
        }
        std::printf("[export] identity bundle written to %s\n", exportPath.c_str());
        return 0;
    }
    if (!importPath.empty()) {
        std::string error;
        if (!importIdentityBundle(importPath, error)) {
            std::printf("[import] %s\n", error.c_str());
            return 1;
        }
        std::printf("[import] identity bundle loaded from %s\n", importPath.c_str());
        return 0;
    }
    if (!auditCompareA.empty() && !auditCompareB.empty()) {
        auto parseSnapshot = [](const std::string& path, std::vector<AuditEntry>& entries) {
            std::ifstream in(widen(path));
            if (!in) return false;
            std::stringstream buffer;
            buffer << in.rdbuf();
            entries = parseAuditSnapshotText(buffer.str());
            return !entries.empty();
        };
        std::vector<AuditEntry> a, b;
        const bool okA = parseSnapshot(auditCompareA, a);
        const bool okB = parseSnapshot(auditCompareB, b);
        if (!okA || !okB) {
            std::printf("[audit-compare] cannot read entries from %s\n",
                !okA ? auditCompareA.c_str() : auditCompareB.c_str());
            return 1;
        }
        const AuditScore sa = auditScore(a);
        const AuditScore sb = auditScore(b);
        int delta = 0;
        const std::string line = auditCompareLine(sa, sb, &delta);
        std::printf("%s", banner().c_str());
        std::printf("\n%s: realism %d/100 (%s)\n%s: realism %d/100 (%s)\n=> %s (delta %+d)\n",
            auditCompareA.c_str(), sa.score, sa.verdict.c_str(),
            auditCompareB.c_str(), sb.score, sb.verdict.c_str(),
            line.c_str(), delta);
        return 0;
    }
    if (flagVerifyUpdate) {
        const UpdateInfo info = checkForUpdate();
        std::string message;
        const bool ok = verifyUpdate(info, message);
        std::printf("[verify-update] %s\n", message.c_str());
        return ok ? 0 : 1;
    }
    if (!profileExport.empty()) {
        std::string error;
        if (!exportProfilesToFile(profileExport, error)) {
            std::printf("[profiles] %s\n", error.c_str());
            return 1;
        }
        std::printf("[profiles] exported to %s\n", profileExport.c_str());
        return 0;
    }
    if (!profileImport.empty()) {
        int imported = 0;
        std::string error;
        if (!importProfilesFromFile(profileImport, &imported, error)) {
            std::printf("[profiles] %s\n", error.c_str());
            return 1;
        }
        std::printf("[profiles] imported %d profile(s) from %s\n", imported, profileImport.c_str());
        return 0;
    }
    (void)0;
    if (mode == "profiles") return doProfiles();
    if (!profileSave.empty()) return doProfileSave(profileSave, opt);
    if (!profileDelete.empty()) return doProfileDelete(profileDelete);

    if (mode == "rollback-update") {
        std::string message;
        const bool ok = rollbackUpdate(message);
        std::printf("[update] %s\n", message.c_str());
        return ok ? 0 : 1;
    }
    if (mode == "check-update" || mode == "update") {
        const UpdateInfo info = checkForUpdate();
        if (!info.checked) {
            std::printf("[update] check failed: %s\n", info.error.c_str());
            return 1;
        }
        std::printf("[update] current %s, latest release %s\n", info.current.c_str(),
            info.latest.empty() ? "?" : info.latest.c_str());
        if (!info.available) {
            if (!info.error.empty()) {
                std::printf("[update] %s\n", info.error.c_str());
                return 1;
            }
            std::printf("[update] already up to date\n");
            return 0;
        }
        std::printf("[update] %s is available: %s\n", info.latest.c_str(),
            info.exeUrl.empty() ? "(no spectre.exe asset)" : info.exeUrl.c_str());
        if (!info.notes.empty()) std::printf("[update] notes: %s\n", info.notes.c_str());
        if (mode == "check-update") return 0;
        std::string message;
        if (!applyUpdate(info, message)) {
            std::printf("[update] %s\n", message.c_str());
            return 1;
        }
        std::printf("[update] %s\n", message.c_str());
        return 0;
    }

    // 1.99: repo agent (observe -> decide -> act -> learn). Read-only against the machine IDs.
    if (mode == "agent-run" || mode == "agent-status" || mode == "agent-reset") {
        const bool jsonOut = flagAgentJson || flagJson;
        const std::string root = agentFindRepoRoot(agentRepoDir);
        if (mode == "agent-reset") {
            std::string archived;
            std::string error;
            if (!agentMemoryReset(root, archived, error)) {
                std::printf("[agent] reset failed: %s\n", error.c_str());
                return 1;
            }
            if (jsonOut) {
                std::printf("%s\n", jsonObject({ {"command", "agent-reset-memory"}, {"archived", archived},
                    {"memory", root.empty() ? std::string() : agentDefaultMemoryPath(root)} }).c_str());
            } else if (archived.empty()) {
                std::printf("[agent] fresh memory written to %s\n", agentDefaultMemoryPath(root).c_str());
            } else {
                std::printf("[agent] old memory archived to %s\n[agent] fresh memory written to %s\n",
                    archived.c_str(), agentDefaultMemoryPath(root).c_str());
            }
            return 0;
        }
        if (mode == "agent-status") {
            AgentMemory memory;
            std::string err;
            if (!root.empty()) agentMemoryLoad(root, memory, err);
            const AgentMemorySummary summary = agentStatus(agentRepoDir);
            if (jsonOut) std::printf("%s\n", agentStatusJson(summary, memory, root).c_str());
            else std::printf("%s", agentStatusText(summary, memory, root).c_str());
            return summary.loaded ? 0 : 1;
        }
        AgentOptions agentOpt;
        agentOpt.dryRun = flagAgentDryRun;
        agentOpt.repoRoot = agentRepoDir;
        const AgentCycleReport report = agentRunCycle(agentOpt);
        if (jsonOut) std::printf("%s\n", agentCycleJson(report).c_str());
        else std::printf("%s", agentRunText(report).c_str());
        if (!report.observation.repoFound) return 1;
        return report.memorySaved ? 0 : 1;
    }
    if (mode == "render-gui") return renderGui(renderDir.empty() ? "." : renderDir);
    if (mode == "doctor") {
        const int waitMs = watchSecs <= 0 ? 0 : (watchSecs > 3600 ? 3600 : watchSecs) * 1000;
        if (waitMs <= 0) return doDoctor(flagJson) ? 0 : 1;
        for (;;) { // 1.47: doctor watch shares the --watch flag
            if (!doDoctor(flagJson)) return 1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (!flagJson) std::printf("%s\n", watchSeparator(now).c_str());
            std::fflush(stdout);
            Sleep(static_cast<DWORD>(waitMs));
        }
    }
    if (mode == "history-streak") { // 1.66: cadence over the run history
        std::ifstream in(widen(spoofHistoryPath()));
        std::vector<SpoofHistoryEntry> entries;
        if (in) {
            std::stringstream buffer;
            buffer << in.rdbuf();
            entries = parseSpoofHistory(buffer.str());
        }
        const HistoryStreak s = historyStreak(entries);
        if (s.active_days == 0) {
            std::printf("[history-streak] no runs recorded yet\n");
            return 0;
        }
        std::printf("[history-streak] current %d day(s) | longest %d | active days %d | last run day %lld\n",
                    s.current, s.longest, s.active_days, s.last_epoch_day);
        return 0;
    }
    if (mode == "history") return doHistory(flagJson, flagSince, flagCsv, flagLimit) ? 0 : 1;
    if (!exportCsvPath.empty()) return doExportCsv(exportCsvPath) ? 0 : 1;
    if (mode == "verify-status") return doVerifyStatus(flagJson) ? 0 : 1;
    if (mode == "status") {
        const int waitMs = watchSecs <= 0 ? 0 : (watchSecs > 3600 ? 3600 : watchSecs) * 1000;
        if (waitMs <= 0) return doStatusAll(flagJson) ? 0 : 1; // 1.37
        for (;;) { // 1.45: watch mode until Ctrl+C
            if (!doStatusAll(flagJson)) return 1;
            const long long now = static_cast<long long>(std::time(nullptr));
            if (!flagJson) std::printf("%s\n", watchSeparator(now).c_str());
            std::fflush(stdout);
            Sleep(static_cast<DWORD>(waitMs));
        }
    }
    if (mode == "restore-status") { // 1.41: epoch chip data for scripts
        long long last = 0;
        std::ifstream in(widen(dataDir() + "\\restore-last.txt"));
        if (in) in >> last;
        const long long now = static_cast<long long>(std::time(nullptr));
        if (flagJson) {
            std::printf("%s\n", jsonObject({{"command", "restore-status"},
                {"last", std::to_string(last)},
                {"line", restoreAgeLine(now, last)}}).c_str());
        } else {
            std::printf("[restore] %s\n", restoreAgeLine(now, last).c_str());
        }
        return 0;
    }
    if (mode == "verify") {
        if (flagWatch) {
            // 1.28: continuous drift watch. Each cycle is a full --verify
            // (which refreshes the snapshot); drift exits 3 immediately so a
            // scheduled task can alert. Interval clamped 30-3600 s, default 300.
            if (watchInterval < 30) watchInterval = 30;
            if (watchInterval > 3600) watchInterval = 3600;
            std::printf("[watch] drift check every %ds - Ctrl+C stops\n", watchInterval);
            std::fflush(stdout);
            for (;;) {
                const bool clean = doVerify(flagJson);
                std::fflush(stdout);
                if (!clean) return 3;
                Sleep(static_cast<DWORD>(watchInterval) * 1000u);
            }
        }
        return doVerify(flagJson) ? 0 : 3;
    }
    if (mode == "rotate-status") return doRotateStatus(flagJson) ? 0 : 1;
    if (mode == "rotate-run") { // 1.69: what the Windows task runs every hour
        RotateConfig c;
        loadRotateConfigFile(c);
        const long long now = static_cast<long long>(std::time(nullptr));
        if (!c.enabled || c.intervalHours <= 0) {
            std::printf("[rotate] %s\n", rotateStatusLine(c, now).c_str());
            return 0;
        }
        if (!rotateDue(c, now)) {
            std::printf("[rotate] not due yet: %s\n", rotateStatusLine(c, now).c_str());
            return 0;
        }
        if (!requireAdmin(argc, argv)) return isAdmin() ? 1 : 0;
        opt.newIdentity = true;
        const bool ok = doSpoof(opt, !profile.empty() ? profile : (hasOnly ? "custom" : "all"),
            "", "rotate");
        if (opt.dryRun) std::printf("[rotate] dry run - nothing written\n");
        else std::printf("[rotate] %s\n", ok ? "done - identity rotated" : "failed");
        return ok ? 0 : 1;
    }
    if (flagRotateTaskStatus) {
        const bool installed = rotateTaskInstalled();
        if (flagJson)
            std::printf("%s\n", jsonObject({{"command", "rotate-task-status"},
                {"task", rotateTaskName()}, {"installed", installed ? "true" : "false"}}).c_str());
        else
            std::printf("[rotate-task] %s: %s\n", rotateTaskName().c_str(),
                rotateTaskStatusLine(installed).c_str());
        return 0;
    }
    if (flagRotateTaskInstall || flagRotateTaskRemove) {
        if (!requireAdmin(argc, argv)) return isAdmin() ? 1 : 0;
        if (flagRotateTaskInstall) return doRotateTaskInstall(taskArgs) ? 0 : 1;
        return doRotateTaskRemove() ? 0 : 1;
    }
    if (mode == "restore" && flagDryRun) return doRestore(flagForce, true) ? 0 : 1; // 1.69
    if (flagRotateEnable || flagRotateDisable) return doRotateEnable(flagRotateEnable, rotateHours) ? 0 : 1;
    if (mode == "backup-list") return doBackupList(flagJson) ? 0 : 1;
    if (mode == "quarantine-list") return doQuarantineList() ? 0 : 1; // 1.87
    if (!backupSaveName.empty()) return doBackupSave(backupSaveName) ? 0 : 1;
    if (!backupRestoreName.empty()) return doBackupRestore(backupRestoreName) ? 0 : 1;


    if (mode.empty() || mode == "gui") return runGui();
    if (mode == "cli") {
        if (!requireAdmin(argc, argv)) return isAdmin() ? 1 : 0;
        return interactive();
    }

    if (!requireAdmin(argc, argv)) return isAdmin() ? 1 : 0;

    if (mode == "spoof")
        return doSpoof(opt, !profile.empty() ? profile : (hasOnly ? "custom" : "all"),
                        spoofReportFile) ? 0 : 1;
    if (mode == "backup-status") return doBackupStatus(flagJson) ? 0 : 1;
    if (mode == "restore") return doRestore(flagForce) ? 0 : 1;
    if (mode == "clean") return doClean(flagDryRun, cleanCategories, flagJson, flagAllUsers, flagQuarantine, flagDisplayCache, flagUsbHistory, flagRebootDelete, flagEventLogs, runCommand) ? 0 : 1;
    if (mode == "quarantine-restore") return doQuarantineRestore(quarantineRestoreId, flagDryRun) ? 0 : 1; // 1.87
    if (mode == "quarantine-delete") return doQuarantineDelete(quarantineDeleteId) ? 0 : 1; // 1.87
    return 0;
}
