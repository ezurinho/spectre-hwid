#include "gui.hpp"

#include "selfupdate.hpp"

#include <commctrl.h>
#include <shellapi.h>
#include <windowsx.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <string>
#include <vector>

namespace spectre {

namespace {

constexpr int kIdProfile = 101;
constexpr int kIdDryRun = 102;
constexpr int kIdSpoof = 103;
constexpr int kIdClean = 104;
constexpr int kIdRestore = 105;
constexpr int kIdRefresh = 106;
constexpr int kIdExit = 107;
constexpr int kIdLog = 108;
constexpr int kIdSummary = 109;
constexpr int kIdAdmin = 110;
constexpr int kIdUpdate = 111;
constexpr int kIdElevate = 112;
constexpr int kIdCopyLog = 113;
constexpr int kIdSaveLog = 114;

struct GuiState {
    HWND profile = nullptr;
    HWND dryRun = nullptr;
    HWND summary = nullptr;
    HWND log = nullptr;
    HWND admin = nullptr;
    std::vector<ProfileEntry> entries;
};

std::string defaultBackupPath()
{
    wchar_t programData[MAX_PATH]{};
    const DWORD length = GetEnvironmentVariableW(L"ProgramData", programData, MAX_PATH);
    std::string base = length > 0 ? utf8(std::wstring(programData, length)) : "C:\\ProgramData";
    return base + "\\Spectre\\backup.json";
}

GuiState* stateOf(HWND hwnd)
{
    return reinterpret_cast<GuiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
}

std::wstring toWide(const std::string& text)
{
    return widen(text);
}

void appendLog(HWND log, const std::string& line)
{
    if (!log) return;
    const std::wstring wide = toWide(line + "\r\n");
    const int length = GetWindowTextLengthW(log);
    SendMessageW(log, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
    SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(wide.c_str()));
    SendMessageW(log, EM_SCROLLCARET, 0, 0);
}

void fillProfiles(GuiState& state)
{
    state.entries = loadProfiles();
    if (!state.profile) return;
    SendMessageW(state.profile, CB_RESETCONTENT, 0, 0);
    for (const ProfileEntry& entry : state.entries) {
        const std::wstring label = toWide(entry.name + (entry.custom ? " (custom)" : ""));
        SendMessageW(state.profile, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
    }
    if (!state.entries.empty()) SendMessageW(state.profile, CB_SETCURSEL, 0, 0);
    // clear the harmless count marker again; index is resolved by name through findProfile
    for (int i = 0; i < static_cast<int>(state.entries.size()); ++i) {
        SendMessageW(state.profile, CB_SETITEMDATA, static_cast<WPARAM>(i), static_cast<LPARAM>(i));
    }
}

const ProfileEntry* selectedProfile(HWND profile)
{
    const LRESULT index = SendMessageW(profile, CB_GETCURSEL, 0, 0);
    if (index == CB_ERR) return nullptr;
    wchar_t buffer[128]{};
    const LRESULT length = SendMessageW(profile, CB_GETLBTEXTLEN, static_cast<WPARAM>(index), 0);
    if (length < 0 || length >= static_cast<LRESULT>(sizeof(buffer) / sizeof(buffer[0]))) return nullptr;
    SendMessageW(profile, CB_GETLBTEXT, static_cast<WPARAM>(index), reinterpret_cast<LPARAM>(buffer));
    std::wstring label(buffer);
    const size_t cut = label.find(L" (custom)");
    if (cut != std::wstring::npos) label.resize(cut);
    return findProfile(utf8(label));
}


void updateSummaryAndControls(HWND hwnd, GuiState& state)
{
    const ProfileEntry* entry = selectedProfile(state.profile);
    const bool dry = state.dryRun && SendMessageW(state.dryRun, BM_GETCHECK, 0, 0) == BST_CHECKED;
    Backup probe;
    const bool backupExists = probe.exists();
    const std::string backupPath = defaultBackupPath();
    if (entry) {
        SpoofOptions opt = entry->options;
        opt.dryRun = dry;
        if (state.summary) {
            const std::string summary = guiSummaryText(opt) + "\r\n" + guiBackupState(backupExists, backupPath);
            SetWindowTextW(state.summary, toWide(summary).c_str());
        }
    }
    const bool admin = isAdmin();
    if (state.admin) SetWindowTextW(state.admin, admin ? L"elevated: yes" : L"elevated: no (actions run with the current token)");
    EnableWindow(GetDlgItem(hwnd, kIdSpoof), entry != nullptr ? TRUE : FALSE);
    EnableWindow(GetDlgItem(hwnd, kIdElevate), admin ? FALSE : TRUE);
    EnableWindow(GetDlgItem(hwnd, kIdRestore), backupExists ? TRUE : FALSE);
}

void runAction(HWND hwnd, GuiState& state, const std::string& kind)
{
    const ProfileEntry* entry = selectedProfile(state.profile);
    if (!entry && kind != "restore" && kind != "clean" && kind != "update-check" && kind != "update-apply") {
        appendLog(state.log, "[!] pick a profile first");
        return;
    }
    if (kind == "spoof" || kind == "dry") {
        SpoofOptions opt = entry->options;
        // 1.3: "Preview (dry run)" always previews; "Spoof now" honours the
        // Dry run checkbox (research P0: previously it was ignored).
        const bool dryChecked = state.dryRun && SendMessageW(state.dryRun, BM_GETCHECK, 0, 0) == BST_CHECKED;
        opt.dryRun = (kind == "dry") || dryChecked;
        Backup backup;
        backup.loadOrCreate();
        const SpoofReport report = runSpoof(opt, backup);
        appendLog(state.log, std::string(opt.dryRun ? "[dry run] " : "[spoof] ") + "profile " + entry->name);
        for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
        for (const std::string& line : report.skipped) appendLog(state.log, "  . " + line);
        for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
        if (!opt.dryRun && report.ok()) appendLog(state.log, "[i] original values saved to " + backup.path());
    } else if (kind == "clean") {
        std::vector<std::string> notes;
        const int removed = cleanTraces(notes);
        appendLog(state.log, "[clean] removed " + std::to_string(removed) + " files");
        for (const std::string& note : notes) appendLog(state.log, "  + " + note);
    } else if (kind == "restore") {
        Backup backup;
        if (!backup.exists()) {
            appendLog(state.log, "[!] no backup to restore");
        } else {
            const SpoofReport report = runRestore(backup);
            appendLog(state.log, "[restore]");
            for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
            for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
            if (report.ok()) appendLog(state.log, "[i] original values are back. Reboot to finish.");
        }
    } else if (kind == "update-check") {
        appendLog(state.log, "[update] checking GitHub releases...");
        const UpdateInfo info = checkForUpdate();
        if (!info.checked) {
            appendLog(state.log, "[update] check failed: " + info.error);
        } else if (!info.available) {
            appendLog(state.log, "[update] up to date (" + info.current + ", latest " + info.latest + ")");
        } else {
            appendLog(state.log, "[update] " + info.latest + " available (current " + info.current + ")");
            if (!info.notes.empty()) appendLog(state.log, "[update] notes: " + info.notes);
            appendLog(state.log, "[update] press Download and update to install it");
        }
    } else if (kind == "update-apply") {
        appendLog(state.log, "[update] downloading...");
        const UpdateInfo info = checkForUpdate();
        std::string message;
        if (!applyUpdate(info, message)) appendLog(state.log, "[update] " + message);
        else appendLog(state.log, "[update] " + message + " - restart spectre to use it");
    }
    updateSummaryAndControls(hwnd, state);
}

LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        auto* state = new GuiState();
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        HFONT font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id) {
            HWND child = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
            if (child) SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
            return child;
        };
        const std::wstring title = toWide(std::string("spectre ") + versionString() + " - HWID spoofer");
        make(L"STATIC", title.c_str(), SS_LEFT, 16, 12, 420, 24, 0);
        make(L"STATIC", L"Profile", SS_LEFT, 16, 48, 80, 20, 0);
        state->profile = make(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 100, 44, 320, 200, kIdProfile);
        state->dryRun = make(L"BUTTON", L"Dry run (preview only, write nothing)", BS_AUTOCHECKBOX, 16, 78, 300, 22, kIdDryRun);
        state->admin = make(L"STATIC", L"", SS_LEFT, 320, 80, 190, 20, kIdAdmin);
        state->summary = make(L"STATIC", L"", SS_LEFT, 16, 104, 512, 40, kIdSummary);
        make(L"BUTTON", L"Spoof now", BS_PUSHBUTTON, 16, 160, 116, 30, kIdSpoof);
        make(L"BUTTON", L"Preview (dry run)", BS_PUSHBUTTON, 140, 160, 132, 30, kIdDryRun + 100);
        make(L"BUTTON", L"Clean traces", BS_PUSHBUTTON, 280, 160, 116, 30, kIdClean);
        make(L"BUTTON", L"Restore backup", BS_PUSHBUTTON, 404, 160, 124, 30, kIdRestore);
        make(L"BUTTON", L"Refresh profiles", BS_PUSHBUTTON, 16, 198, 136, 28, kIdRefresh);
        make(L"BUTTON", L"Check for updates", BS_PUSHBUTTON, 160, 198, 150, 28, kIdUpdate);
        make(L"BUTTON", L"Download and update", BS_PUSHBUTTON, 318, 198, 142, 28, kIdUpdate + 1);
        make(L"BUTTON", L"Close", BS_PUSHBUTTON, 468, 198, 60, 28, kIdExit);
        make(L"BUTTON", L"Copy log", BS_PUSHBUTTON, 16, 232, 100, 26, kIdCopyLog);
        make(L"BUTTON", L"Save log", BS_PUSHBUTTON, 122, 232, 100, 26, kIdSaveLog);
        make(L"BUTTON", L"Run elevated", BS_PUSHBUTTON, 228, 232, 120, 26, kIdElevate);
        state->log = make(L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL, 16, 266, 512, 238, kIdLog);
        fillProfiles(*state);
        updateSummaryAndControls(hwnd, *state);
        return 0;
    }
    case WM_COMMAND: {
        GuiState* state = stateOf(hwnd);
        if (!state) break;
        const int id = LOWORD(wp);
        if (id == kIdProfile && HIWORD(wp) == CBN_SELCHANGE) {
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdDryRun && HIWORD(wp) == BN_CLICKED) {
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdSpoof) { runAction(hwnd, *state, "spoof"); return 0; }
        if (id == kIdDryRun + 100) { runAction(hwnd, *state, "dry"); return 0; }
        if (id == kIdClean) { runAction(hwnd, *state, "clean"); return 0; }
        if (id == kIdRestore) { runAction(hwnd, *state, "restore"); return 0; }
        if (id == kIdRefresh) { fillProfiles(*state); updateSummaryAndControls(hwnd, *state); return 0; }
        if (id == kIdUpdate) { runAction(hwnd, *state, "update-check"); return 0; }
        if (id == kIdUpdate + 1) { runAction(hwnd, *state, "update-apply"); return 0; }
        if (id == kIdCopyLog) {
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(length));
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
                HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (mem) {
                    void* target = GlobalLock(mem);
                    if (target) {
                        std::memcpy(target, text.c_str(), bytes);
                        GlobalUnlock(mem);
                        SetClipboardData(CF_UNICODETEXT, mem);
                    } else {
                        GlobalFree(mem);
                    }
                }
                CloseClipboard();
                appendLog(state->log, "[i] log copied to the clipboard");
            }
            return 0;
        }
        if (id == kIdSaveLog) {
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(length));
            const std::string path = dataDir() + "\\spectre-log-" + timestamp() + ".txt";
            std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
            if (out) {
                const std::string utf8Text = utf8(text);
                out << utf8Text;
                out.close();
                appendLog(state->log, "[i] log saved to " + path);
            } else {
                appendLog(state->log, "[!] could not save the log to " + path);
            }
            return 0;
        }
        if (id == kIdElevate) {
            if (isAdmin()) {
                appendLog(state->log, "[i] already elevated");
            } else if (relaunchElevated(L"--gui")) {
                appendLog(state->log, "[i] elevated spectre window started");
            } else {
                appendLog(state->log, "[!] elevation was refused");
            }
            return 0;
        }
        if (id == kIdExit) { DestroyWindow(hwnd); return 0; }
        break;
    }
    case WM_DESTROY:
        delete stateOf(hwnd);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

std::string guiTitle()
{
    return std::string("spectre ") + versionString() + " - HWID spoofer";
}

std::string guiSummaryText(const SpoofOptions& options)
{
    std::string out = "action: ";
    if (options.dryRun) out += "dry run";
    else out += "spoof";
    out += "  registry=";
    out += options.registry ? "on" : "off";
    out += "  smbios=";
    out += options.smbios ? "on" : "off";
    out += "  volume=";
    out += options.volume ? "on" : "off";
    out += "  mac=";
    out += options.mac ? "on" : "off";
    out += "  hostname=";
    out += options.hostname ? "on" : "off";
    out += "  traces=";
    out += options.traces ? "on" : "off";
    return out;
}

std::vector<std::string> guiProfileLines(const std::vector<ProfileEntry>& profiles)
{
    std::vector<std::string> lines;
    for (const ProfileEntry& entry : profiles) {
        lines.push_back(entry.name + (entry.custom ? " (custom)" : " (builtin)") + " - " + entry.description);
    }
    return lines;
}

std::string guiBackupState(bool exists, const std::string& path)
{
    return exists ? "backup present: " + path : "no backup yet: " + path;
}

int runGui()
{
    SetProcessDPIAware();
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_ARROW));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"SpectreGuiWindow";
    wc.style = CS_DBLCLKS;
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName, L"spectre - HWID spoofer",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 552, 556, nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}

} // namespace spectre
