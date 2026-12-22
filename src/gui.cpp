#include "gui.hpp"

#include "backup.hpp"
#include "selfupdate.hpp"
#include "util.hpp"

#include <commctrl.h>
#include <dwmapi.h>
#include <richedit.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <string>
#include <memory>
#include <thread>
#include <vector>

#pragma comment(lib, "dwmapi.lib")

namespace spectre {

namespace {
void unstyleCombo(HWND combo);

constexpr int kIdProfile = 101;
constexpr int kIdDryRun = 102;
constexpr int kIdSpoof = 103;
constexpr int kIdClean = 104;
constexpr int kIdRestore = 105;
// 1.60: how long a destructive button stays armed for the second click.
constexpr unsigned long long kConfirmWindowMs = 4000;
constexpr int kIdRefresh = 106;
constexpr int kIdExit = 107;
constexpr int kIdLog = 108;
constexpr int kIdSummary = 109;
constexpr int kIdAdmin = 110;
constexpr int kIdUpdate = 111;
constexpr int kIdElevate = 112;
constexpr int kIdCopyLog = 113;
constexpr int kIdSaveLog = 114;
constexpr int kIdPreview = 115;
constexpr int kIdUpdateApply = 116;
constexpr int kIdTitle = 117;
constexpr int kIdProfileLabel = 118;
constexpr int kIdMode = 119;
constexpr int kIdRgb = 120; // 1.18: RGB accent cycle toggle
constexpr int kIdTheme = 121; // 1.21: Glass / Classic theme toggle
// 1.27: auto-rotate panel + backup slots panel (Advanced view).
constexpr int kIdRotateToggle = 122;
constexpr int kIdRotateHours = 123;
constexpr int kIdRotateNow = 124;
constexpr int kIdRotateStatus = 125;
// 1.28: verify panel (Advanced view) - one-click drift check + staleness line.
constexpr int kIdVerifyNow = 131;
constexpr int kIdVerifyStatus = 132;
constexpr int kIdExportCsv = 133; // 1.29
constexpr int kIdDoctor = 134; // 1.38
constexpr int kIdStream = 135; // 1.53: hide the window from screen capture (WDA_EXCLUDEFROMCAPTURE)
constexpr int kIdReport = 136; // 1.54: copy a plain-text bug report to the clipboard
constexpr int kIdAccent = 137; // 1.55: fixed accent preset cycle (used when RGB is off)
constexpr int kIdMaskedIds = 138; // 1.56: copy masked hardware ids (first/last characters only)
constexpr int kIdSaveReport = 139; // 1.57: save the bug report as spectre-report-<stamp>.txt
constexpr int kIdSlotCombo = 126;
constexpr int kIdSlotSave = 127;
constexpr int kIdSlotRestore = 128;
constexpr int kIdSlotDelete = 129;
constexpr int kIdSlotStatus = 130;

constexpr UINT_PTR kHoverTimer = 1;
constexpr UINT kMsgUpdateChecked = WM_APP + 2; // 1.17: background update check finished (lParam = new UpdateInfo*)
constexpr DWORD kWindowStyle = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME | WS_CLIPCHILDREN;

// 1.7: dark palette matching the nightfall theme.
enum BrushId {
    BrWindow = 0,
    BrSurface,
    BrInput,
    BrHairline,
    BrText,
    BrMuted,
    BrAccent,
    BrAccentHover,
    BrSuccess,
    BrWarning,
    BrDanger,
    BrOnAccent,
    BrAccentSubtle,
    BrDangerSubtle,
    BrSurfaceHover,
    BrDisabled,
    BrAccentDisabled,
    BrMutedDisabled,
    BrBorderHover,
    BrCount
};

COLORREF gColor[BrCount] = {
    RGB(0x08, 0x0B, 0x10), // window        #080B10 obsidian
    RGB(0x11, 0x17, 0x20), // surface       #111720
    RGB(0x0A, 0x0E, 0x15), // input         #0A0E15
    RGB(0x21, 0x2C, 0x3A), // hairline      #212C3A
    RGB(0xE9, 0xEE, 0xF4), // text          #E9EEF4
    RGB(0x85, 0x93, 0xA6), // muted         #8593A6
    RGB(0x3D, 0xDC, 0x97), // accent        #3DDC97 mint
    RGB(0x6B, 0xF0, 0xB8), // accent hover  #6BF0B8
    RGB(0x4A, 0xDE, 0x80), // success       #4ADE80
    RGB(0xFB, 0xBF, 0x24), // warning       #FBBF24
    RGB(0xF8, 0x71, 0x71), // danger        #F87171
    RGB(0x04, 0x14, 0x0D), // on accent
    RGB(0x12, 0x2C, 0x25), // accent subtle
    RGB(0x2E, 0x1A, 0x1C), // danger subtle
    RGB(0x1A, 0x21, 0x30), // surface hover
    RGB(0x16, 0x1C, 0x26), // disabled fill
    RGB(0x22, 0x4A, 0x3B), // accent disabled
    RGB(0x5A, 0x66, 0x78), // muted disabled
    RGB(0x33, 0x41, 0x55), // border hover
};

HBRUSH gBrush[BrCount]{};
bool gRgbCycle = false; // 1.18: accent hue cycles through the wheel when on
bool gGlassTheme = true; // 1.21: animated glass backdrop + glossy buttons
bool gRenderFreeSize = false; // 1.52: --render-gui may capture below the minimum window width
bool gStreamProof = false; // 1.53: window hidden from screen capture
int gAccentIndex = 0; // 1.55: fixed accent preset (0 mint, 1 cyan, 2 amber, 3 violet)
// WDA_EXCLUDEFROMCAPTURE (Windows 10 2004+): the window is left out of screen captures and streams.
constexpr DWORD kWdaExcludeFromCapture = 0x00000011;

// 1.18: recompute the accent palette for the current tick and rebuild only the
// accent brushes. Returns true when the color changed (so the caller repaints).
bool applyAccentCycle(unsigned long long nowMs)
{
    // 1.29: the cycle starts on the mint brand hue (phase 0.42 = ~151 deg) and
    // drifts slowly, so the window never opens on a random purple accent.
    const double phase = 0.42 + static_cast<double>(nowMs) / 1000.0 * 0.085;
    int r = 0, g = 0, b = 0;
    guiHueToRgb(phase, r, g, b, 0.70f, 0.92f);
    int rb = 0, gb = 0, bb = 0;
    guiHueToRgb(phase + 0.03, rb, gb, bb, 0.55f, 1.f);
    const COLORREF accent = RGB(r, g, b);
    const COLORREF hover = RGB(rb, gb, bb);
    const COLORREF disabled = RGB((r + 0x4B) / 2, (g + 0x44) / 2, (b + 0x5E) / 2);
    const COLORREF subtle = RGB((r * 45 + 0x11 * 211) / 256, (g * 45 + 0x17 * 211) / 256, (b * 45 + 0x20 * 211) / 256);
    if (gColor[BrAccent] == accent && gColor[BrAccentHover] == hover
        && gColor[BrAccentDisabled] == disabled && gColor[BrAccentSubtle] == subtle)
        return false;
    const BrushId accentIds[] = { BrAccent, BrAccentHover, BrAccentDisabled, BrAccentSubtle };
    gColor[BrAccent] = accent;
    gColor[BrAccentHover] = hover;
    gColor[BrAccentDisabled] = disabled;
    gColor[BrAccentSubtle] = subtle;
    for (BrushId id : accentIds) {
        if (gBrush[id]) DeleteObject(gBrush[id]);
        gBrush[id] = CreateSolidBrush(gColor[id]);
    }
    return true;
}

// 1.55: apply a fixed accent preset (RGB off). Derived shades follow the same
// formulas as the RGB cycle so contrast stays readable.
void applyAccentPreset(int index)
{
    int r = 0, g = 0, b = 0;
    guiAccentColor(index, r, g, b);
    const COLORREF accent = RGB(r, g, b);
    const COLORREF hover = RGB((r + 255 * 64) / 224, (g + 255 * 64) / 224, (b + 255 * 64) / 224);
    const COLORREF disabled = RGB((r + 0x4B) / 2, (g + 0x44) / 2, (b + 0x5E) / 2);
    const COLORREF subtle = RGB((r * 45 + 0x11 * 211) / 256, (g * 45 + 0x17 * 211) / 256, (b * 45 + 0x20 * 211) / 256);
    if (gColor[BrAccent] == accent && gColor[BrAccentHover] == hover
        && gColor[BrAccentDisabled] == disabled && gColor[BrAccentSubtle] == subtle)
        return;
    const BrushId accentIds[] = { BrAccent, BrAccentHover, BrAccentDisabled, BrAccentSubtle };
    gColor[BrAccent] = accent;
    gColor[BrAccentHover] = hover;
    gColor[BrAccentDisabled] = disabled;
    gColor[BrAccentSubtle] = subtle;
    for (BrushId id : accentIds) {
        if (gBrush[id]) DeleteObject(gBrush[id]);
        gBrush[id] = CreateSolidBrush(gColor[id]);
    }
}

// 1.18: restore the fixed accent palette (RGB off) for the selected preset.
void resetAccentPalette()
{
    applyAccentPreset(gAccentIndex);
}

struct GuiState {
    HWND title = nullptr;
    HWND btnMode = nullptr;
    HWND profileLabel = nullptr;
    HWND profile = nullptr;
    HWND dryRun = nullptr;
    HWND summary = nullptr;
    HWND log = nullptr;
    HWND btnSpoof = nullptr;
    HWND btnPreview = nullptr;
    HWND btnClean = nullptr;
    HWND btnRestore = nullptr;
    HWND btnRefresh = nullptr;
    HWND btnUpdate = nullptr;
    HWND btnUpdateApply = nullptr;
    HWND btnCopyLog = nullptr;
    HWND btnReport = nullptr;
    HWND btnMasked = nullptr; // 1.56
    HWND btnSaveLog = nullptr;
    HWND btnSaveReport = nullptr; // 1.57
    HWND btnElevate = nullptr;
    HWND btnExit = nullptr;
    // 1.27: auto-rotate panel.
    HWND rotateToggle = nullptr;
    HWND rotateHours = nullptr;
    HWND btnRotateNow = nullptr;
    HWND rotateStatus = nullptr;
    HWND btnVerifyNow = nullptr; // 1.28
    HWND verifyStatus = nullptr; // 1.28
    HWND btnExportCsv = nullptr; // 1.29
    HWND btnDoctor = nullptr; // 1.38
    // 1.43: status chip rects for click-to-act.
    struct ChipHit { RECT rc; std::string text; };
    std::vector<ChipHit> chipRects;
    int hoverChip = -1; // 1.44: index into chipRects, -1 none
    std::string doctorChip; // 1.46: empty until the first doctor run
    // 1.58: score chip sparkline. Loaded once on the first hover of the score
    // chip, kept until the app restarts (the history file only grows).
    std::vector<int> scoreSpark;
    bool scoreSparkLoaded = false;
    // 1.60: GetTickCount64() of the first click on a destructive button; 0 not armed.
    unsigned long long restoreArmTick = 0;
    unsigned long long cleanArmTick = 0;
    // 1.27: backup slots panel.
    HWND slotCombo = nullptr;
    HWND btnSlotSave = nullptr;
    HWND btnSlotRestore = nullptr;
    HWND btnSlotDelete = nullptr;
    HWND slotStatus = nullptr;
    std::vector<ProfileEntry> entries;
    HFONT bodyFont = nullptr;
    HFONT titleFont = nullptr;
    int dpi = 96;
    bool adminFlag = false;
    bool backupExists = false;
    bool advanced = false;
    bool rgbCycle = false; // 1.18
    HWND btnRgb = nullptr; // 1.18
    HWND btnAccent = nullptr; // 1.55: fixed accent preset cycle
    int accentIndex = 0; // 1.55
    bool glassTheme = true; // 1.21
    HWND btnTheme = nullptr; // 1.21
    HWND btnStream = nullptr; // 1.53: stream-proof toggle
    bool streamProof = false; // 1.53
    HWND logEdit = nullptr; // 1.21: painted transparent in glass mode
    std::vector<RECT> pillRects; // 1.22: preset pill hit rects (client coords)
    int hoverPill = -1; // 1.22
    // 1.17: update state. The "Update to X.Y" button is only visible when a newer
    // release exists; the check runs off the UI thread so the window never freezes.
    UpdateInfo pendingUpdate;
    bool updateChecked = false;
    bool updateAvailable = false;
    bool updateBusy = false;
    bool updateManualCheck = false;
    HWND hover = nullptr;
    RECT logRect{};
    int logLineHeight = 0;
    // 1.52: narrow windows wrap the status chips under the wordmark; the Profile
    // caption is painted in WM_PAINT (no child STATIC white box in captures).
    RECT chipRowRect{};
    RECT profileLabelRect{};
    // 1.29: single-title header mark, section captions, helper hint, sliding pill bar.
    RECT titleRect{};
    RECT pillRowRect{};
    RECT logCaptionRect{};
    std::vector<std::pair<RECT, std::wstring>> captions;
    std::wstring hint;
    RECT hintRect{};
    double pillBarX = -1.0, pillBarFrom = -1.0, pillBarTo = -1.0;
    unsigned long long pillBarStart = 0;
    bool allowAnim = true;
};

int S(int dpi, int px)
{
    return MulDiv(px, dpi, 96);
}

int systemDpi()
{
    const UINT dpi = GetDpiForSystem();
    return dpi > 0 ? static_cast<int>(dpi) : 96;
}

void adjustWindowRect(RECT& rc, DWORD style, int dpi)
{
    if (!AdjustWindowRectExForDpi(&rc, style, FALSE, 0, static_cast<UINT>(dpi))) {
        AdjustWindowRectEx(&rc, style, FALSE, 0);
    }
}

void createFonts(GuiState& state)
{
    if (state.bodyFont) {
        DeleteObject(state.bodyFont);
        state.bodyFont = nullptr;
    }
    if (state.titleFont) {
        DeleteObject(state.titleFont);
        state.titleFont = nullptr;
    }
    const int bodyHeight = -MulDiv(9, state.dpi, 72);
    const int titleHeight = -MulDiv(13, state.dpi, 72);
    state.bodyFont = CreateFontW(bodyHeight, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    state.titleFont = CreateFontW(titleHeight, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
}

void applyFonts(HWND hwnd, GuiState& state)
{
    HWND controls[] = {
        state.title, state.profileLabel, state.profile, state.dryRun, state.summary, state.log,
        state.btnSpoof, state.btnPreview, state.btnClean, state.btnRestore,
        state.btnRefresh, state.btnUpdate, state.btnUpdateApply,
        state.btnCopyLog, state.btnReport, state.btnMasked, state.btnSaveLog, state.btnSaveReport, state.btnElevate, state.btnExit,
        state.rotateToggle, state.rotateHours, state.btnRotateNow, state.rotateStatus,
        state.slotCombo, state.btnSlotSave, state.btnSlotRestore, state.btnSlotDelete, state.slotStatus
    };
    for (HWND control : controls) {
        if (!control) continue;
        HFONT font = (GetDlgCtrlID(control) == kIdTitle) ? state.titleFont : state.bodyFont;
        SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
    (void)hwnd;
}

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

// 1.7: RichEdit 4.1 (Msftedit.dll) when it is available: it lets each log line
// carry its own tone colour (guiLogTone). Plain EDIT stays as the fallback.
bool loadRichEdit()
{
    static const bool loaded = []() {
        return LoadLibraryW(L"Msftedit.dll") != nullptr;
    }();
    return loaded;
}

const wchar_t* logClass()
{
    return loadRichEdit() ? MSFTEDIT_CLASS : L"EDIT";
}

// 1.7: RichEdit only pages on EM_SCROLL/SB_BOTTOM and EM_SCROLLCARET only scrolls
// when the caret is outside the visible area, so a wrapped tail can sit half
// hidden. Paging down until the first visible line stops moving aligns the end.
void scrollToBottom(HWND log)
{
    if (!log) return;
    // One line at a time (SB_LINEDOWN) rather than paging: RichEdit reliably
    // scrolls by whole lines this way and stops at the last fully visible line.
    // The window's own scrollbar is refreshed by WM_VSCROLL.
    for (int step = 0; step < 4096; ++step) {
        const LRESULT before = SendMessageW(log, EM_GETFIRSTVISIBLELINE, 0, 0);
        SendMessageW(log, WM_VSCROLL, MAKEWPARAM(SB_LINEDOWN, 0), 0);
        const LRESULT after = SendMessageW(log, EM_GETFIRSTVISIBLELINE, 0, 0);
        if (after == before) break;
    }
}

DWORD colorToBgr(COLORREF color)
{
    return static_cast<DWORD>(color);
}

void toneColor(int tone, COLORREF& fg, bool& bold)
{
    bold = false;
    switch (tone) {
    case GuiToneMuted: fg = gColor[BrMuted]; break;
    case GuiToneAccent: fg = gColor[BrAccent]; break;
    case GuiToneSuccess: fg = gColor[BrSuccess]; break;
    case GuiToneWarning: fg = gColor[BrWarning]; break;
    case GuiToneDanger: fg = gColor[BrDanger]; bold = true; break;
    default: fg = gColor[BrText]; break;
    }
}

void appendLog(HWND log, const std::string& line)
{
    if (!log) return;
    wchar_t className[32]{};
    GetClassNameW(log, className, static_cast<int>(sizeof(className) / sizeof(className[0])));
    const bool rich = std::wcscmp(className, MSFTEDIT_CLASS) == 0;
    const std::wstring wide = toWide(line + "\r\n");
    const int length = GetWindowTextLengthW(log);
    if (rich) {
        // batch UI updates: one redraw per appended line instead of one per step
        SendMessageW(log, WM_SETREDRAW, FALSE, 0);
        SendMessageW(log, EM_HIDESELECTION, TRUE, 0);
        SendMessageW(log, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
        CHARFORMAT2W cf{};
        cf.cbSize = sizeof(cf);
        COLORREF fg = gColor[BrText];
        bool bold = false;
        toneColor(guiLogTone(line), fg, bold);
        cf.dwMask = CFM_COLOR | CFM_BOLD;
        cf.crTextColor = fg;
        cf.dwEffects = bold ? 0 : CFE_BOLD;
        SendMessageW(log, EM_SETCHARFORMAT, SCF_SELECTION, reinterpret_cast<LPARAM>(&cf));
        SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(wide.c_str()));
        SendMessageW(log, EM_HIDESELECTION, FALSE, 0);
        // EM_SCROLLCARET scrolls just enough to reveal the caret; a redraw after
        // it is needed when the wrapped line around the caret fills the viewport.
        SendMessageW(log, EM_SCROLLCARET, 0, 0);
        SendMessageW(log, WM_SETREDRAW, TRUE, 0);
        RedrawWindow(log, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
    } else {
        SendMessageW(log, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
        SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(wide.c_str()));
    }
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
    // 1.7: redraw the owner-drawn selection and trigger the selection-change path
    // (CB_SETCURSEL alone does not notify) so the summary and buttons follow the list.
    if (HWND combo = state.profile) {
        InvalidateRect(combo, nullptr, TRUE);
        if (HWND parent = GetParent(combo)) {
            SendMessageW(parent, WM_COMMAND,
                MAKEWPARAM(GetDlgCtrlID(combo), CBN_SELCHANGE), reinterpret_cast<LPARAM>(combo));
        }
    }
}

// 1.7: plain EDIT/SendMessage helper used after layout/resize to keep the tail visible.
void scrollLogToEnd(HWND log)
{
    if (!log) return;
    wchar_t className[32]{};
    GetClassNameW(log, className, static_cast<int>(sizeof(className) / sizeof(className[0])));
    if (std::wcscmp(className, MSFTEDIT_CLASS) == 0) scrollToBottom(log);
}

constexpr const wchar_t* kCheckProp = L"SpectreChecked";

bool isCheckboxOn(HWND checkbox)
{
    return checkbox && GetPropW(checkbox, kCheckProp) != nullptr;
}

void setCheckboxOn(HWND checkbox, bool on)
{
    if (!checkbox) return;
    if (on) SetPropW(checkbox, kCheckProp, reinterpret_cast<HANDLE>(static_cast<INT_PTR>(1)));
    else RemovePropW(checkbox, kCheckProp);
    InvalidateRect(checkbox, nullptr, FALSE);
}

// ---- 1.27: auto-rotate panel + backup slots panel (Advanced view) ----

// Hour presets for the panel dropdown; the CLI still accepts any value in 6-72.
constexpr int kRotateHourChoices[] = { 6, 12, 24, 48, 72 };

int selectedRotateHours(HWND combo)
{
    const LRESULT index = SendMessageW(combo, CB_GETCURSEL, 0, 0);
    if (index < 0 || index >= static_cast<LRESULT>(sizeof(kRotateHourChoices) / sizeof(kRotateHourChoices[0])))
        return 0;
    return kRotateHourChoices[index];
}

void refreshRotateStatus(GuiState& state)
{
    if (!state.rotateStatus) return;
    RotateConfig c;
    loadRotateConfigFile(c);
    const std::string text = rotateStatusLine(c, static_cast<long long>(std::time(nullptr)));
    SetWindowTextW(state.rotateStatus, toWide(text).c_str());
    InvalidateRect(state.rotateStatus, nullptr, FALSE);
}

void refreshVerifyStatus(GuiState& state)
{
    if (!state.verifyStatus) return;
    // Reads the epoch file the CLI doVerify writes, so GUI and CLI share one
    // staleness clock (pure wording via verifyAgeLine, tested).
    const long long last = lastVerifyEpoch();
    const std::string text = verifyAgeLine(static_cast<long long>(std::time(nullptr)), last);
    SetWindowTextW(state.verifyStatus, toWide(text).c_str());
    InvalidateRect(state.verifyStatus, nullptr, FALSE);
}

void fillRotatePanel(GuiState& state)
{
    if (!state.rotateHours) return;
    SendMessageW(state.rotateHours, CB_RESETCONTENT, 0, 0);
    for (const int hours : kRotateHourChoices) {
        const std::wstring label = toWide(std::to_string(hours) + " hours");
        SendMessageW(state.rotateHours, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
    }
    RotateConfig c;
    loadRotateConfigFile(c);
    setCheckboxOn(state.rotateToggle, c.enabled);
    // A CLI-set interval outside the presets (e.g. 7h) shows the default 24;
    // the status line next to it stays truthful, it reads the saved config.
    int index = 2;
    for (size_t i = 0; i < sizeof(kRotateHourChoices) / sizeof(kRotateHourChoices[0]); ++i)
        if (kRotateHourChoices[i] == c.intervalHours) index = static_cast<int>(i);
    SendMessageW(state.rotateHours, CB_SETCURSEL, static_cast<WPARAM>(index), 0);
    InvalidateRect(state.rotateHours, nullptr, TRUE);
    refreshRotateStatus(state);
}

std::string selectedSlotName(HWND combo)
{
    const LRESULT index = SendMessageW(combo, CB_GETCURSEL, 0, 0);
    if (index == CB_ERR) return {};
    wchar_t buffer[128]{};
    const LRESULT length = SendMessageW(combo, CB_GETLBTEXTLEN, static_cast<WPARAM>(index), 0);
    if (length < 0 || length >= static_cast<LRESULT>(sizeof(buffer) / sizeof(buffer[0])) - 1) return {};
    SendMessageW(combo, CB_GETLBTEXT, static_cast<WPARAM>(index), reinterpret_cast<LPARAM>(buffer));
    return utf8(std::wstring(buffer));
}

void refreshSlotStatus(GuiState& state)
{
    if (!state.slotStatus) return;
    const std::string name = selectedSlotName(state.slotCombo);
    const std::string text = name.empty()
        ? "no slot selected"
        : backupSlotHealth(name).line;
    SetWindowTextW(state.slotStatus, toWide(name.empty() ? text : name + ": " + text).c_str());
    InvalidateRect(state.slotStatus, nullptr, FALSE);
}

// Re-reads the slot folder and keeps `select` (when still present) highlighted.
void fillSlots(GuiState& state, const std::string& select)
{
    if (!state.slotCombo) return;
    SendMessageW(state.slotCombo, CB_RESETCONTENT, 0, 0);
    const std::vector<std::string> names = backupProfileList();
    int selectIndex = -1;
    for (size_t i = 0; i < names.size(); ++i) {
        const std::wstring label = toWide(names[i]);
        SendMessageW(state.slotCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (!select.empty() && names[i] == select)
            selectIndex = static_cast<int>(i);
    }
    SendMessageW(state.slotCombo, CB_SETCURSEL,
        static_cast<WPARAM>(selectIndex >= 0 ? selectIndex : (names.empty() ? -1 : 0)), 0);
    InvalidateRect(state.slotCombo, nullptr, TRUE);
    refreshSlotStatus(state);
}

// First free "slotN" name for the save button when no slot is selected.
std::string firstFreeSlotName()
{
    const std::vector<std::string> names = backupProfileList();
    for (int n = 1; n <= 1000; ++n) {
        const std::string candidate = "slot" + std::to_string(n);
        bool taken = false;
        for (const std::string& name : names) {
            if (name == candidate) { taken = true; break; }
        }
        if (!taken) return candidate;
    }
    return {};
}

// 1.7: BS_OWNERDRAW buttons do not keep a button state, so the dry-run checkbox
// stores its on/off as a window property.


using SetWindowThemeFn = HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR);

void applyDarkScrollbars(HWND control)
{
    if (!control) return;
    HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll");
    if (!uxtheme) return;
    auto setTheme = reinterpret_cast<SetWindowThemeFn>(GetProcAddress(uxtheme, "SetWindowTheme"));
    if (!setTheme) return;
    const DWORD dark = 1;
    setTheme(control, L"DarkMode_Explorer", nullptr);
    SetPropW(control, L"SpectreDarkScroll", reinterpret_cast<HANDLE>(static_cast<INT_PTR>(dark)));
    SetWindowPos(control, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

constexpr UINT_PTR kScrollSubclassId = 77;

LRESULT CALLBACK scrollSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR)
{
    if (msg == WM_NCDESTROY) {
        // 1.30: never call SetWindowTheme while the control is being destroyed.
        // It re-enters this subclass with WM_THEMECHANGED and overflows the stack
        // (0xC00000FD / 0xC000041D when the window closes).
        RemoveWindowSubclass(hwnd, scrollSubclassProc, id);
        RemovePropW(hwnd, L"SpectreDarkScroll");
        return DefSubclassProc(hwnd, msg, wp, lp);
    }
    if (msg == WM_THEMECHANGED) {
        static thread_local int busy = 0;
        if (!busy) {
            const UINT_PTR dark = reinterpret_cast<UINT_PTR>(GetPropW(hwnd, L"SpectreDarkScroll"));
            if (dark) {
                if (HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll")) {
                    if (auto setTheme = reinterpret_cast<SetWindowThemeFn>(GetProcAddress(uxtheme, "SetWindowTheme"))) {
                        ++busy;
                        setTheme(hwnd, L"DarkMode_Explorer", nullptr);
                        --busy;
                    }
                }
            }
        }
    }
    const LRESULT result = DefSubclassProc(hwnd, msg, wp, lp);
    switch (msg) {
    case WM_SETTINGCHANGE:
    case WM_THEMECHANGED:
        if (HWND parent = GetParent(hwnd)) SendMessageW(parent, WM_APP + 1, 0, 0);
        break;
    default:
        break;
    }
    return result;
}

void makeScrollbarDark(HWND control);

// 1.7: re-apply the dark control theme (scrollbars) when the system theme changes
// or a control is created. Called from WM_CREATE and WM_SETTINGCHANGE.
void applyDarkThemeRecursive(HWND hwnd)
{
    makeScrollbarDark(hwnd);
    EnumChildWindows(hwnd, [](HWND child, LPARAM param) -> BOOL {
        const int id = GetDlgCtrlID(child);
        wchar_t className[32]{};
        GetClassNameW(child, className, 32);
        if ((id == kIdLog) || std::wcscmp(className, L"ComboLBox") == 0 || std::wcscmp(className, L"Edit") == 0) {
            makeScrollbarDark(child);
        }
        (void)param;
        return TRUE;
    }, 0);
}

void makeScrollbarDark(HWND control)
{
    if (!control) return;
    applyDarkScrollbars(control);
    // Only subclass once per control: repeated calls (theme broadcasts, re-created
    // combo children) must not stack subclass frames.
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(control, scrollSubclassProc, kScrollSubclassId, &existing)) return;
    SetWindowSubclass(control, scrollSubclassProc, kScrollSubclassId, 0);
}

// 1.29: the native combo arrow button ignores the dark palette on several
// Windows builds (white box in the middle of a dark card). Paint over it: a dark
// input fill, a hairline divider and an accent chevron drawn by hand.
constexpr UINT_PTR kComboArrowSubclass = 88;
void allowDarkWindow(HWND hwnd);

void paintComboArrow(HWND hwnd, HDC dc)
{
    if (!dc) return;
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int h = rc.bottom - rc.top;
    const int w = rc.right - rc.left;
    if (h <= 0 || w <= 0) return;
    int box = h;
    if (box > 22) box = 22;
    if (box > w / 2) box = w / 2;
    if (box < 8) return;
    RECT arrow{ rc.right - box, rc.top + 1, rc.right - 1, rc.bottom - 1 };
    HBRUSH fill = CreateSolidBrush(gColor[BrInput]);
    FillRect(dc, &arrow, fill);
    DeleteObject(fill);
    HPEN sep = CreatePen(PS_SOLID, 1, gColor[BrHairline]);
    HGDIOBJ oldPen = SelectObject(dc, sep);
    MoveToEx(dc, arrow.left, arrow.top + 3, nullptr);
    LineTo(dc, arrow.left, arrow.bottom - 3);
    SelectObject(dc, oldPen);
    DeleteObject(sep);
    const int cx = (arrow.left + arrow.right) / 2;
    const int cy = (arrow.top + arrow.bottom) / 2;
    const int dx = std::max(3, box / 5);
    HPEN pen = CreatePen(PS_SOLID, std::max(1, box / 11), gColor[BrAccent]);
    oldPen = SelectObject(dc, pen);
    MoveToEx(dc, cx - dx, cy - dx / 2, nullptr);
    LineTo(dc, cx, cy + dx / 2 + 1);
    LineTo(dc, cx + dx, cy - dx / 2);
    SelectObject(dc, oldPen);
    DeleteObject(pen);
}

LRESULT CALLBACK comboArrowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR)
{
    const LRESULT result = DefSubclassProc(hwnd, msg, wp, lp);
    if (msg == WM_PAINT) {
        HDC dc = GetDC(hwnd);
        if (dc) {
            paintComboArrow(hwnd, dc);
            ReleaseDC(hwnd, dc);
        }
    } else if (msg == WM_PRINTCLIENT) {
        paintComboArrow(hwnd, reinterpret_cast<HDC>(wp));
    }
    return result;
}

void unstyleCombo(HWND combo)
{
    if (!combo) return;
    RemoveWindowSubclass(combo, comboArrowProc, kComboArrowSubclass);
}

void styleCombo(HWND combo)
{
    if (!combo) return;
    allowDarkWindow(combo);
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(combo, comboArrowProc, kComboArrowSubclass, &existing)) return;
    SetWindowSubclass(combo, comboArrowProc, kComboArrowSubclass, 0);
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

// ---------------------------------------------------------------------------
// Drawing helpers

void drawRoundRect(HDC dc, const RECT& r, int radius, BrushId fill, bool border, BrushId borderId, int borderWidth)
{
    HPEN pen = nullptr;
    if (border) pen = CreatePen(PS_SOLID, borderWidth, gColor[borderId]);
    HGDIOBJ oldBrush = SelectObject(dc, gBrush[fill]);
    HGDIOBJ oldPen = SelectObject(dc, border ? pen : GetStockObject(NULL_PEN));
    RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
    SelectObject(dc, oldPen);
    SelectObject(dc, oldBrush);
    if (pen) DeleteObject(pen);
}

void drawLabel(HDC dc, HFONT font, const wchar_t* text, RECT r, COLORREF color, UINT flags)
{
    HGDIOBJ oldFont = font ? SelectObject(dc, font) : nullptr;
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextW(dc, text, -1, &r, flags | DT_NOPREFIX);
    if (oldFont) SelectObject(dc, oldFont);
}

BrushId brushForTone(int tone)
{
    switch (tone) {
    case GuiToneMuted: return BrMuted;
    case GuiToneAccent: return BrAccent;
    case GuiToneSuccess: return BrSuccess;
    case GuiToneWarning: return BrWarning;
    case GuiToneDanger: return BrDanger;
    default: return BrText;
    }
}

int chipWidth(HDC dc, HFONT font, const std::string& text, int dpi)
{
    const std::wstring wide = toWide(text);
    HGDIOBJ oldFont = font ? SelectObject(dc, font) : nullptr;
    SIZE size{};
    GetTextExtentPoint32W(dc, wide.c_str(), static_cast<int>(wide.size()), &size);
    if (oldFont) SelectObject(dc, oldFont);
    return S(dpi, 10) + S(dpi, 6) + S(dpi, 6) + size.cx + S(dpi, 10);
}

struct ChipLayout {
    std::vector<int> widths;
    int gap = 0;
    int total = 0;
};

ChipLayout measureChips(HDC dc, HFONT font, const std::vector<GuiChip>& chips, int dpi)
{
    ChipLayout out;
    out.gap = S(dpi, 8);
    for (size_t i = 0; i < chips.size(); ++i) {
        const int w = chipWidth(dc, font, chips[i].text, dpi);
        out.widths.push_back(w);
        out.total += w;
        if (i + 1 < chips.size()) out.total += out.gap;
    }
    return out;
}

void contentMetrics(int width, int dpi, int& left, int& contentWidth)
{
    const int margin = S(dpi, 16);
    int w = width - margin * 2;
    const int maxW = S(dpi, 880);
    if (w > maxW) w = maxW;
    if (w < 0) w = 0;
    contentWidth = w;
    left = (width - w) / 2;
}

// 1.30: the verify chip rides next to the two fixed chips. Reads the shared
// verify-last epoch, tone via the pure verifyChipTone bucket.
std::vector<GuiChip> verifyStatusChip()
{
    const long long epoch = static_cast<long long>(std::time(nullptr));
    const long long last = lastVerifyEpoch();
    const int tone = verifyChipTone(epoch, last);
    const std::string text = verifyAgeLine(epoch, last);
    const GuiTone toneId = tone == 1 ? GuiToneSuccess : (tone == 2 ? GuiToneWarning : GuiToneMuted);
    return { GuiChip{ text, toneId } };
}

// 1.42: restore chip mirrors the verify chip — reads restore-last.txt,
// wording via the pure restoreAgeLine, muted until a restore exists.
std::vector<GuiChip> scoreStatusChip()
{
    // 1.51: realism score chip off audit-history.txt (<= 100 lines).
    std::ifstream in(widen(dataDir() + "\\audit-history.txt"));
    std::vector<AuditHistoryEntry> history;
    if (in) {
        std::string line;
        while (std::getline(in, line) && history.size() < 100) {
            AuditHistoryEntry e;
            if (auditHistoryParse(line, &e)) history.push_back(e);
        }
    }
    const AuditTrend trend = auditTrend(history);
    return { GuiChip{ scoreChipLine(!history.empty(), trend),
        trend.direction == "declining" ? GuiToneWarning : GuiToneText } };
}

std::vector<GuiChip> rotateStatusChip()
{
    RotateConfig c;
    loadRotateConfigFile(c);
    const long long now = static_cast<long long>(std::time(nullptr));
    const std::string text = rotateChipLine(c, now);
    const bool due = text == "rotate: due now";
    return { GuiChip{ text, c.enabled ? (due ? GuiToneWarning : GuiToneSuccess) : GuiToneMuted } };
}

std::vector<GuiChip> restoreStatusChip()
{
    long long last = 0;
    std::ifstream in(widen(dataDir() + "\\restore-last.txt"));
    if (in) in >> last;
    const long long now = static_cast<long long>(std::time(nullptr));
    return { GuiChip{ restoreAgeLine(now, last), last > 0 ? GuiToneSuccess : GuiToneMuted } };
}

std::vector<GuiChip> statusChipsFor(const GuiState& state)
{
    std::vector<GuiChip> chips = guiStatusChips(state.adminFlag, state.backupExists);
    const std::vector<GuiChip> verifyChip = verifyStatusChip(); // 1.30
    chips.insert(chips.end(), verifyChip.begin(), verifyChip.end());
    const std::vector<GuiChip> restoreChip = restoreStatusChip(); // 1.42
    chips.insert(chips.end(), restoreChip.begin(), restoreChip.end());
    const std::vector<GuiChip> rotateChip = rotateStatusChip(); // 1.49
    chips.insert(chips.end(), rotateChip.begin(), rotateChip.end());
    const std::vector<GuiChip> scoreChip = scoreStatusChip(); // 1.51
    chips.insert(chips.end(), scoreChip.begin(), scoreChip.end());
    if (!state.doctorChip.empty()) chips.push_back({ state.doctorChip, GuiToneText }); // 1.46
    return chips;
}

int chipsReservedWidth(HWND hwnd, const GuiState& state)
{
    const std::vector<GuiChip> chips = statusChipsFor(state);
    HDC dc = GetDC(hwnd);
    if (!dc) return 0;
    const ChipLayout layout = measureChips(dc, state.bodyFont, chips, state.dpi);
    ReleaseDC(hwnd, dc);
    return layout.total;
}

// 1.21: animated glass backdrop. One vertical gradient fill with horizontally
// varying light; cheap enough to run every frame (8 px bands, ~80 GDI calls).
void paintGlassBackdrop(HWND hwnd, HDC dc)
{
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0 || !dc) return;
    const double phase = static_cast<double>(GetTickCount64() % 12000ULL) / 12000.0;
    const int step = 4;
    const double y = 0.5; // single light band per row is enough with x gradient
    for (int row = 0; row < h; row += 8) {
        const double yn = static_cast<double>(row) / static_cast<double>(h);
        int prevR = 0, prevG = 0, prevB = 0;
        for (int x = 0; x <= w; x += step) {
            const double xn = static_cast<double>(x) / static_cast<double>(w);
            int r = 0, g = 0, b = 0;
            guiBackdropAt(xn, yn, phase, r, g, b);
            if (x > 0) {
                const int midR = (prevR + r) / 2, midG = (prevG + g) / 2, midB = (prevB + b) / 2;
                HBRUSH brush = CreateSolidBrush(RGB(midR, midG, midB));
                RECT band{ x - step, row, x, row + 8 > h ? h : row + 8 };
                FillRect(dc, &band, brush);
                DeleteObject(brush);
            }
            prevR = r; prevG = g; prevB = b;
        }
        (void)y;
    }
}

void notePillTarget(GuiState& state, int targetX)
{
    const double target = static_cast<double>(targetX);
    const unsigned long long nowMs = GetTickCount64();
    if (state.pillBarTo < 0.0) {
        state.pillBarFrom = state.pillBarTo = state.pillBarX = target;
        state.pillBarStart = nowMs;
        return;
    }
    if (std::fabs(state.pillBarTo - target) > 0.5) {
        const double t = state.allowAnim ? guiAnimProgress(state.pillBarStart, nowMs, 160) : 1.0;
        state.pillBarFrom = state.pillBarFrom + (state.pillBarTo - state.pillBarFrom) * t;
        state.pillBarTo = target;
        state.pillBarStart = nowMs;
    }
    const double t = state.allowAnim ? guiAnimProgress(state.pillBarStart, nowMs, 160) : 1.0;
    state.pillBarX = state.pillBarFrom + (state.pillBarTo - state.pillBarFrom) * t;
}

void drawChips(HWND hwnd, GuiState& state, HDC dc)
{
    // 1.48: seed the doctor chip from the persisted stamp (silent, once).
    static bool doctorSeeded = false;
    if (!doctorSeeded) {
        doctorSeeded = true;
        int passed = 0, total = 0;
        long long epoch = 0;
        if (loadDoctorStamp(passed, total, epoch) && state.doctorChip.empty())
            state.doctorChip = doctorChipLine(passed, total);
    }
    RECT client{};
    GetClientRect(hwnd, &client);
    int left = 0, contentWidth = 0;
    contentMetrics(client.right - client.left, state.dpi, left, contentWidth);
    const std::vector<GuiChip> chips = statusChipsFor(state);
    const ChipLayout cl = measureChips(dc, state.bodyFont, chips, state.dpi);
    const int height = S(state.dpi, 24);
    // 1.52: the version is shown in one place only: a small chip beside the status.
    // Wide: right-aligned row. Narrow (< 600 px): wrapped rows under the wordmark,
    // version chip first, so nothing runs off the left edge or covers the title.
    // 1.52: wrap mode is decided by layout (chipRowRect set when the row does not
    // fit beside the wordmark); it no longer depends on a fixed width.
    const bool narrow = state.chipRowRect.bottom > state.chipRowRect.top;
    const std::wstring vtext = L"v" + toWide(versionString());
    int vw = 0;
    {
        HGDIOBJ oldFont = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
        SIZE sz{};
        GetTextExtentPoint32W(dc, vtext.c_str(), static_cast<int>(vtext.size()), &sz);
        if (oldFont) SelectObject(dc, oldFont);
        vw = sz.cx + S(state.dpi, 18);
    }
    int x = 0;
    int top = S(state.dpi, 16);
    if (narrow) {
        x = left;
        top = state.chipRowRect.bottom > state.chipRowRect.top ? state.chipRowRect.top : S(state.dpi, 52);
        const RECT vpill{ x, top, x + vw, top + height };
        drawRoundRect(dc, vpill, S(state.dpi, 12), BrAccentSubtle, true, BrHairline, 1);
        drawLabel(dc, state.bodyFont, vtext.c_str(), vpill, gColor[BrAccent], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        x += vw + cl.gap;
    } else {
        x = left + contentWidth - cl.total;
        const RECT vpill{ x - cl.gap - vw, top, x - cl.gap, top + height };
        drawRoundRect(dc, vpill, S(state.dpi, 12), BrAccentSubtle, true, BrHairline, 1);
        drawLabel(dc, state.bodyFont, vtext.c_str(), vpill, gColor[BrAccent], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    state.chipRects.clear(); // 1.43: click-to-act on chips
    for (size_t i = 0; i < chips.size(); ++i) {
        const int w = cl.widths[i];
        if (narrow && x > left && x + w > left + contentWidth) {
            x = left;
            top += height + S(state.dpi, 6);
        }
        const RECT pill{ x, top, x + w, top + height };
        state.chipRects.push_back({ pill, chips[i].text });
        drawRoundRect(dc, pill, S(state.dpi, 12), BrSurface, true, BrHairline, 1);
        const BrushId tone = brushForTone(chips[i].tone);
        const int dot = S(state.dpi, 6);
        const int dotLeft = pill.left + S(state.dpi, 10);
        const int dotTop = top + (height - dot) / 2;
        HGDIOBJ oldBrush = SelectObject(dc, gBrush[tone]);
        HGDIOBJ oldPen = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, dotLeft, dotTop, dotLeft + dot, dotTop + dot);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        const std::wstring text = toWide(chips[i].text);
        RECT tr{ dotLeft + dot + S(state.dpi, 6), pill.top, pill.right - S(state.dpi, 10), pill.bottom };
        drawLabel(dc, state.bodyFont, text.c_str(), tr, gColor[tone], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        x += w + cl.gap;
    }

    // 1.44: hover hint under the chip.
    if (state.hoverChip >= 0 && state.hoverChip < static_cast<int>(state.chipRects.size())) {
        const std::string tip = chipTipFor(state.chipRects[static_cast<size_t>(state.hoverChip)].text);
        // 1.58: the score chip rides a sparkline of the last 8 realism scores.
        const std::string& hoverText = state.chipRects[static_cast<size_t>(state.hoverChip)].text;
        const bool isScore = hoverText.rfind("score:", 0) == 0;
        if (isScore && !state.scoreSparkLoaded) {
            state.scoreSparkLoaded = true;
            std::ifstream in(widen(dataDir() + "\\audit-history.txt"));
            std::vector<AuditHistoryEntry> history;
            if (in) {
                std::string line;
                while (std::getline(in, line) && history.size() < 100) {
                    AuditHistoryEntry e;
                    if (auditHistoryParse(line, &e)) history.push_back(e);
                }
            }
            state.scoreSpark = scoreSparkBars(history);
        }
        const std::vector<int>& bars = state.scoreSpark;
        const std::string stats = isScore ? scoreSparkStats(bars) : std::string();
        if (!tip.empty() || (isScore && !bars.empty())) {
            const RECT& rc = state.chipRects[static_cast<size_t>(state.hoverChip)].rc;
            SIZE tsz{};
            HGDIOBJ oldFont = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
            const std::string tipText = !tip.empty() ? tip : "last 8 realism scores";
            GetTextExtentPoint32A(dc, tipText.c_str(), static_cast<int>(tipText.size()), &tsz);
            if (oldFont) SelectObject(dc, oldFont);
            int panelH = S(state.dpi, 20);
            int barH = 0;
            SIZE ssz{};
            if (!stats.empty() && !bars.empty()) {
                // Bars share the panel's height with the stats line below.
                barH = S(state.dpi, 26);
                panelH += barH + S(state.dpi, 4);
                if (oldFont) SelectObject(dc, state.bodyFont);
                GetTextExtentPoint32A(dc, stats.c_str(), static_cast<int>(stats.size()), &ssz);
                if (ssz.cx > tsz.cx) tsz.cx = ssz.cx;
            }
            RECT tipRc{ rc.left, rc.bottom + S(state.dpi, 4),
                        rc.left + tsz.cx + S(state.dpi, 16), rc.bottom + S(state.dpi, 4) + panelH };
            drawRoundRect(dc, tipRc, S(state.dpi, 8), BrSurface, true, BrHairline, 1);
            RECT textRc = tipRc; textRc.left += S(state.dpi, 8); textRc.right -= S(state.dpi, 8);
            textRc.bottom = textRc.top + S(state.dpi, 20);
            const std::wstring wtip(tipText.begin(), tipText.end());
            drawLabel(dc, state.bodyFont, wtip.c_str(), textRc, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            // 1.58: the bars themselves, baseline above the stats line.
            if (!bars.empty()) {
                const int count = static_cast<int>(bars.size());
                const int barW = S(state.dpi, 6);
                const int gap = S(state.dpi, 3);
                const int slot = barW + gap;
                const int totalW = count * slot - gap;
                const int barLeft = tipRc.left + ((tipRc.right - tipRc.left) - totalW) / 2;
                const int base = tipRc.bottom - S(state.dpi, 24);
                const int track = barH > 0 ? barH : S(state.dpi, 26);
                int barX = barLeft;
                for (const int v : bars) {
                    const int clamped = v < 0 ? 0 : (v > 100 ? 100 : v);
                    const int h = track * clamped / 100;
                    if (h > 0) {
                        RECT bar{ barX, base - h, barX + barW, base };
                        HBRUSH brush = CreateSolidBrush(gColor[GuiToneAccent]);
                        FillRect(dc, &bar, brush);
                        DeleteObject(brush);
                    }
                    barX += slot;
                }
            }
            if (!stats.empty()) {
                RECT statsRc = tipRc;
                statsRc.top = tipRc.bottom - S(state.dpi, 24);
                statsRc.bottom = tipRc.bottom - S(state.dpi, 4);
                const std::wstring wstats(stats.begin(), stats.end());
                drawLabel(dc, state.bodyFont, wstats.c_str(), statsRc, gColor[BrMuted], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
        }
    }

    // 1.22: preset pills under the profile row (one click selects a built-in profile).
    std::vector<GuiPill> pills;
    {
        const ProfileEntry* current = selectedProfile(state.profile);
        pills = guiPresetPills(state.entries, current ? current->name : std::string());
    }
    const int pillH = S(state.dpi, 26);
    const int pillY = state.pillRowRect.bottom > state.pillRowRect.top ? state.pillRowRect.top : S(state.dpi, 82);
    const int pillGap = S(state.dpi, 6);
    int px = left;
    state.pillRects.assign(pills.size(), RECT{ 0, 0, 0, 0 });
    int activeCenter = -1;
    for (size_t i = 0; i < pills.size(); ++i) {
        SIZE sz{};
        const std::wstring wtext = toWide(pills[i].label);
        HGDIOBJ oldFont = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
        GetTextExtentPoint32W(dc, wtext.c_str(), static_cast<int>(wtext.size()), &sz);
        if (oldFont) SelectObject(dc, oldFont);
        const int pw = sz.cx + S(state.dpi, 24);
        if (px + pw > left + contentWidth) break;
        RECT pill{ px, pillY, px + pw, pillY + pillH };
        const bool active = pills[i].active;
        const bool hover = static_cast<int>(i) == state.hoverPill;
        drawRoundRect(dc, pill, S(state.dpi, 12), active ? BrAccent : (hover ? BrSurfaceHover : BrSurface),
            true, active ? BrAccent : BrHairline, 1);
        drawLabel(dc, state.bodyFont, wtext.c_str(), pill,
            active ? gColor[BrWindow] : gColor[BrText], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        if (i < state.pillRects.size()) state.pillRects[i] = pill;
        if (active) activeCenter = (pill.left + pill.right) / 2;
        px += pw + pillGap;
    }
    if (activeCenter >= 0) notePillTarget(state, activeCenter);
}

enum ButtonRole {
    RolePrimary,
    RoleSecondary,
    RoleDanger,
    RoleGhost
};

ButtonRole roleFor(int id)
{
    switch (id) {
    case kIdSpoof:
    case kIdUpdateApply:
        return RolePrimary;
    case kIdClean:
        return RoleDanger;
    case kIdExit:
        return RoleGhost;
    default:
        return RoleSecondary;
    }
}

bool cursorOver(HWND control)
{
    POINT pt{};
    if (!GetCursorPos(&pt)) return false;
    return WindowFromPoint(pt) == control;
}

void drawButton(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT full = item->rcItem;
    FillRect(dc, &full, gBrush[BrWindow]);
    const int dpi = state.dpi;
    const ButtonRole role = roleFor(static_cast<int>(item->CtlID));
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool pressed = (item->itemState & ODS_SELECTED) != 0;
    const bool focused = (item->itemState & ODS_FOCUS) != 0;
    const bool hover = !disabled && cursorOver(item->hwndItem);

    BrushId fill = BrSurface;
    BrushId border = BrHairline;
    BrushId text = BrText;
    if (role == RolePrimary) {
        if (disabled) {
            fill = BrAccentDisabled;
            border = BrAccentDisabled;
            text = BrMutedDisabled;
        } else {
            fill = hover ? BrAccentHover : BrAccent;
            border = fill;
            text = BrOnAccent;
        }
    } else if (role == RoleSecondary) {
        if (disabled) {
            fill = BrDisabled;
            border = BrHairline;
            text = BrMutedDisabled;
        } else {
            fill = hover ? BrSurfaceHover : BrSurface;
            border = hover ? BrBorderHover : BrHairline;
            text = BrText;
        }
    } else if (role == RoleDanger) {
        if (disabled) {
            fill = BrWindow;
            border = BrHairline;
            text = BrMutedDisabled;
        } else {
            // 1.60: an armed destructive button paints filled danger until the
            // second click or the window closes.
            const bool armedRestore = roleFor(static_cast<int>(item->CtlID)) == RoleDanger &&
                                      confirmWindowOpen(state.restoreArmTick, GetTickCount64(), kConfirmWindowMs);
            const bool armedClean = roleFor(static_cast<int>(item->CtlID)) == RoleDanger &&
                                    confirmWindowOpen(state.cleanArmTick, GetTickCount64(), kConfirmWindowMs);
            const bool armed = (state.restoreArmTick != 0 || state.cleanArmTick != 0) &&
                               (armedRestore || armedClean) &&
                               (item->CtlID == kIdRestore || item->CtlID == kIdClean);
            if (armed) {
                const bool whichRestore = item->CtlID == kIdRestore;
                const unsigned long long armTick = whichRestore ? state.restoreArmTick : state.cleanArmTick;
                if (confirmWindowOpen(armTick, GetTickCount64(), kConfirmWindowMs)) {
                    fill = BrDanger;
                    border = BrDanger;
                    text = BrWindow;
                } else {
                    fill = hover ? BrDangerSubtle : BrWindow;
                    border = hover ? BrDanger : BrHairline;
                    text = BrDanger;
                }
            } else {
                fill = hover ? BrDangerSubtle : BrWindow;
                border = hover ? BrDanger : BrHairline;
                text = BrDanger;
            }
        }
    } else {
        if (disabled) {
            fill = BrWindow;
            border = BrWindow;
            text = BrMutedDisabled;
        } else {
            fill = hover ? BrSurface : BrWindow;
            border = hover ? BrHairline : BrWindow;
            text = hover ? BrText : BrMuted;
        }
    }

    RECT body = full;
    if (pressed && !disabled) {
        body.top += S(dpi, 1);
        if (body.bottom > full.bottom) body.bottom = full.bottom;
    }
    if (state.glassTheme) {
        drawRoundRect(dc, body, S(dpi, 8), fill, true, border, 1);
        if (role == RolePrimary && !disabled) {
            RECT bar = body;
            bar.left += S(dpi, 1); bar.right -= S(dpi, 1); bar.top += 1;
            bar.bottom = body.top + S(dpi, 3);
            HBRUSH hi = CreateSolidBrush(RGB(std::min(255, static_cast<int>(GetRValue(gColor[fill])) + 40),
                std::min(255, static_cast<int>(GetGValue(gColor[fill])) + 40),
                std::min(255, static_cast<int>(GetBValue(gColor[fill])) + 40)));
            FillRect(dc, &bar, hi);
            DeleteObject(hi);
        }
        wchar_t textBuffer[128]{};
        GetWindowTextW(item->hwndItem, textBuffer, static_cast<int>(sizeof(textBuffer) / sizeof(textBuffer[0])));
        RECT tr = body;
        if (pressed && !disabled) OffsetRect(&tr, 0, S(dpi, 1));
        const COLORREF labelColor = (role == RolePrimary && !disabled) ? gColor[BrOnAccent] : gColor[text];
        drawLabel(dc, state.bodyFont, textBuffer, tr, labelColor, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        if (focused && !disabled) {
            RECT ring = full;
            InflateRect(&ring, -S(dpi, 3), -S(dpi, 3));
            HPEN pen = CreatePen(PS_SOLID, std::max(1, S(dpi, 2)), gColor[BrAccent]);
            HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
            HGDIOBJ oldPen = SelectObject(dc, pen);
            RoundRect(dc, ring.left, ring.top, ring.right, ring.bottom, S(dpi, 6) * 2, S(dpi, 6) * 2);
            SelectObject(dc, oldPen); SelectObject(dc, oldBrush);
            DeleteObject(pen);
        }
        return;
    }
    drawRoundRect(dc, body, S(dpi, 6), fill, true, border, 1);

    wchar_t textBuffer[128]{};
    GetWindowTextW(item->hwndItem, textBuffer, static_cast<int>(sizeof(textBuffer) / sizeof(textBuffer[0])));
    RECT tr = body;
    if (pressed && !disabled) OffsetRect(&tr, 0, S(dpi, 1));
    drawLabel(dc, state.bodyFont, textBuffer, tr, gColor[text], DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    if (focused && !disabled) {
        RECT ring = full;
        InflateRect(&ring, -S(dpi, 3), -S(dpi, 3));
        HPEN pen = CreatePen(PS_SOLID, std::max(1, S(dpi, 2)), gColor[BrAccent]);
        HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ oldPen = SelectObject(dc, pen);
        RoundRect(dc, ring.left, ring.top, ring.right, ring.bottom, S(dpi, 4) * 2, S(dpi, 4) * 2);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
    }
}

void drawCheckbox(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT full = item->rcItem;
    FillRect(dc, &full, gBrush[BrWindow]);
    const int dpi = state.dpi;
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool focused = (item->itemState & ODS_FOCUS) != 0;
    const bool hover = !disabled && cursorOver(item->hwndItem);
    const bool checked = isCheckboxOn(item->hwndItem);

    const int boxSize = S(dpi, 18);
    const int boxTop = full.top + (full.bottom - full.top - boxSize) / 2;
    const RECT box{ full.left, boxTop, full.left + boxSize, boxTop + boxSize };

    BrushId fill = checked ? (disabled ? BrAccentDisabled : BrAccent) : BrInput;
    BrushId border = checked ? (disabled ? BrAccentDisabled : BrAccent) : (hover ? BrAccent : BrHairline);
    drawRoundRect(dc, box, S(dpi, 4), fill, true, border, 1);

    if (checked) {
        HPEN pen = CreatePen(PS_SOLID, std::max(2, S(dpi, 2)), gColor[BrOnAccent]);
        HGDIOBJ oldPen = SelectObject(dc, pen);
        POINT pts[3] = {
            { box.left + S(dpi, 4), box.top + S(dpi, 9) },
            { box.left + S(dpi, 7), box.top + S(dpi, 12) },
            { box.left + S(dpi, 13), box.top + S(dpi, 5) },
        };
        Polyline(dc, pts, 3);
        SelectObject(dc, oldPen);
        DeleteObject(pen);
    }

    if (focused && !disabled) {
        RECT ring = box;
        InflateRect(&ring, S(dpi, 2), S(dpi, 2));
        HPEN pen = CreatePen(PS_SOLID, std::max(1, S(dpi, 1)), gColor[BrAccent]);
        HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ oldPen = SelectObject(dc, pen);
        RoundRect(dc, ring.left, ring.top, ring.right, ring.bottom, S(dpi, 5) * 2, S(dpi, 5) * 2);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
    }

    wchar_t label[256]{};
    GetWindowTextW(item->hwndItem, label, static_cast<int>(sizeof(label) / sizeof(label[0])));
    RECT tr{ box.right + S(dpi, 10), full.top, full.right, full.bottom };
    drawLabel(dc, state.bodyFont, label, tr, gColor[disabled ? BrMutedDisabled : BrText],
        DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

void drawSummary(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT r = item->rcItem;
    FillRect(dc, &r, gBrush[BrWindow]);
    RECT card = r;
    InflateRect(&card, -1, -1);
    drawRoundRect(dc, card, S(state.dpi, 10), BrSurface, true, BrHairline, 1);
    // 1.29: accent stripe + two-line hierarchy (what runs in bright text, where the backup goes in muted).
    const int stripeW = S(state.dpi, 3);
    RECT stripe{ card.left + S(state.dpi, 10), card.top + S(state.dpi, 9), card.left + S(state.dpi, 10) + stripeW, card.bottom - S(state.dpi, 9) };
    drawRoundRect(dc, stripe, S(state.dpi, 2), BrAccent, false, BrHairline, 1);
    wchar_t text[1024]{};
    GetWindowTextW(item->hwndItem, text, static_cast<int>(sizeof(text) / sizeof(text[0])));
    const std::wstring all(text);
    const size_t nl = all.find(L"\r\n");
    const std::wstring first = nl == std::wstring::npos ? all : all.substr(0, nl);
    const std::wstring second = nl == std::wstring::npos ? std::wstring() : all.substr(nl + 2);
    RECT tr = card;
    tr.left += S(state.dpi, 22);
    tr.right -= S(state.dpi, 10);
    tr.top += S(state.dpi, 9);
    drawLabel(dc, state.bodyFont, first.c_str(), tr, gColor[BrText], DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
    RECT tr2 = tr;
    tr2.top += S(state.dpi, 21);
    drawLabel(dc, state.bodyFont, second.c_str(), tr2, gColor[BrMuted], DT_LEFT | DT_TOP | DT_SINGLELINE | DT_PATH_ELLIPSIS);
}

void drawComboItem(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT r = item->rcItem;
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool comboEdit = (item->itemState & ODS_COMBOBOXEDIT) != 0;
    const bool selected = (item->itemState & ODS_SELECTED) != 0;
    int index = static_cast<int>(item->itemID);
    if (comboEdit || index < 0) {
        index = static_cast<int>(SendMessageW(item->hwndItem, CB_GETCURSEL, 0, 0));
    }
    wchar_t text[256]{};
    if (index >= 0) {
        SendMessageW(item->hwndItem, CB_GETLBTEXT, static_cast<WPARAM>(index), reinterpret_cast<LPARAM>(text));
    }
    BrushId bg = BrSurface;
    BrushId fg = BrText;
    if (comboEdit) {
        bg = BrInput;
        fg = disabled ? BrMutedDisabled : BrText;
    } else if (index < 0) {
        bg = BrInput;
        fg = BrMuted;
    } else if (selected && !disabled) {
        bg = BrAccentSubtle;
        fg = BrAccent;
    } else if (disabled) {
        fg = BrMuted;
    }
    FillRect(dc, &r, gBrush[bg]);
    RECT tr = r;
    InflateRect(&tr, -S(state.dpi, 8), 0);
    drawLabel(dc, state.bodyFont, text, tr, gColor[fg], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

void layout(HWND hwnd, GuiState& state, int width, int height, int scale);

using PreferredAppModeFn = int(WINAPI*)();
using AllowDarkModeForWindowFn = BOOL(WINAPI*)(HWND, BOOL);

// 1.7: opt the process into the dark control theme so scrollbars and the combo
// dropdown follow the dark palette (undocumented uxtheme exports, best effort).
// The export is ordinal 135 in the same uxtheme module; resolve it through a
// GetModuleHandleW reference (path-independent) with a LoadLibrary fallback.
void enableProcessDarkMode()
{
    HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll");
    if (!uxtheme) uxtheme = LoadLibraryW(L"uxtheme.dll");
    if (!uxtheme) return;
    auto setMode = reinterpret_cast<PreferredAppModeFn>(GetProcAddress(uxtheme, MAKEINTRESOURCEA(135)));
    if (!setMode) return;
    // The uxtheme dark-mode export can race with shell/DWM startup; retry a few
    // times when the process has not been marked running yet (-1 / 0).
    for (int attempt = 0; attempt < 8; ++attempt) {
        const int mode = setMode();
        if (mode > 0) break;
        Sleep(15);
    }
}

void allowDarkWindow(HWND hwnd)
{
    HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll");
    if (!uxtheme) return;
    if (auto allow = reinterpret_cast<AllowDarkModeForWindowFn>(GetProcAddress(uxtheme, MAKEINTRESOURCEA(133)))) {
        allow(hwnd, TRUE);
    }
}

std::string uiModePath()
{
    return dataDir() + "\\ui.txt";
}

bool loadUiMode()
{
    std::ifstream in(widen(uiModePath()));
    if (!in) return false;
    std::string text;
    in >> text;
    return guiParseMode(text);
}

void saveUiSettings(bool advanced, bool rgb);

// 1.18: the RGB flag lives on the second token of ui.txt ("rgb"), so the
// original one-word files keep loading.
bool loadUiRgb()
{
    std::ifstream in(widen(uiModePath()));
    if (!in) return true; // RGB cycles by default; ui.txt "norgb" turns it off
    std::string text, second;
    in >> text >> second;
    if (second == "norgb") return false;
    if (second.empty()) return true; // 1.29: old one-word ui.txt keeps the new default (RGB on)
    return guiParseRgb(second);
}

// 1.21: third token is the theme ("glass" default, "classic" opts out).
bool loadUiGlass()
{
    std::ifstream in(widen(uiModePath()));
    if (!in) return true;
    std::string text, second, third;
    in >> text >> second >> third;
    return guiParseTheme(third);
}

// 1.53: fourth token of ui.txt is the stream-proof flag ("stream" hides the
// window from screen capture; the default "nostream" and old three-token files
// keep the window visible).
bool loadUiStream()
{
    std::ifstream in(widen(uiModePath()));
    if (!in) return false;
    std::string text, second, third, fourth;
    in >> text >> second >> third >> fourth;
    return guiParseStream(fourth);
}

// 1.55: fifth token of ui.txt is the fixed accent preset ("mint" default).
int loadUiAccent()
{
    std::ifstream in(widen(uiModePath()));
    int index = 0;
    if (!in) return index;
    std::string text, second, third, fourth, fifth;
    in >> text >> second >> third >> fourth >> fifth;
    if (guiParseAccent(fifth, index)) return index;
    return 0;
}

void saveUiMode(bool advanced)
{
    saveUiSettings(advanced, gRgbCycle);
}

void saveUiSettings(bool advanced, bool rgb)
{
    ensureDir(dataDir());
    std::ofstream out(widen(uiModePath()), std::ios::binary | std::ios::trunc);
    if (out) out << (advanced ? "advanced" : "simple") << "\n" << (rgb ? "rgb" : "norgb") << "\n" << (gGlassTheme ? "glass" : "classic") << "\n" << (gStreamProof ? "stream" : "nostream") << "\n" << guiAccentName(gAccentIndex) << "\n";
}

void updateSummaryAndControls(HWND hwnd, GuiState& state)
{
    const ProfileEntry* entry = selectedProfile(state.profile);
    const bool dry = isCheckboxOn(state.dryRun);
    Backup probe;
    const bool backupExists = probe.exists();
    const std::string backupPath = defaultBackupPath();
    state.backupExists = backupExists;
    state.adminFlag = isAdmin();
    if (state.summary) {
        std::string summary;
        if (entry) {
            SpoofOptions opt = entry->options;
            opt.dryRun = dry;
            summary = guiSummaryText(opt) + "\r\n" + guiBackupState(backupExists, backupPath);
        } else {
            summary = "no profile selected\r\n" + guiBackupState(backupExists, backupPath);
        }
        SetWindowTextW(state.summary, toWide(summary).c_str());
        InvalidateRect(state.summary, nullptr, FALSE);
    }
    auto enable = [&](int id, bool enabled) {
        HWND control = GetDlgItem(hwnd, id);
        if (!control) return;
        EnableWindow(control, enabled ? TRUE : FALSE);
        InvalidateRect(control, nullptr, FALSE);
    };
    enable(kIdSpoof, entry != nullptr);
    enable(kIdPreview, entry != nullptr);
    enable(kIdElevate, !state.adminFlag);
    enable(kIdRestore, backupExists);
    // 1.27: slot save needs a live backup to snapshot; rotate-now needs a profile.
    enable(kIdRotateNow, entry != nullptr);
    enable(kIdSlotSave, backupExists);
    auto show = [&](HWND control, bool visible) {
        if (control) ShowWindow(control, visible ? SW_SHOW : SW_HIDE);
    };
    const bool adv = state.advanced;
    show(state.dryRun, adv);
    show(state.btnRefresh, adv);
    show(state.btnUpdate, adv);
    // 1.17: the update button is only visible while a newer release is known to exist.
    show(state.btnUpdateApply, state.updateAvailable);
    show(state.btnCopyLog, adv);
    show(state.btnReport, adv);
    show(state.btnMasked, adv);
    show(state.btnSaveLog, adv);
    show(state.btnSaveReport, adv);
    show(state.btnElevate, adv);
    // 1.27: panels live in Advanced view; Simple stays exactly as 1.24-1.26 had it.
    show(state.rotateToggle, adv);
    show(state.rotateHours, adv);
    show(state.btnRotateNow, adv);
    show(state.rotateStatus, adv);
    show(state.btnVerifyNow, adv); // 1.28
    show(state.verifyStatus, adv); // 1.28
    show(state.btnExportCsv, adv); // 1.29
    show(state.btnDoctor, adv); // 1.38
    show(state.slotCombo, adv);
    show(state.btnSlotSave, adv);
    show(state.btnSlotRestore, adv);
    show(state.btnSlotDelete, adv);
    show(state.slotStatus, adv);
    RECT client{};
    GetClientRect(hwnd, &client);
    layout(hwnd, state, client.right - client.left, client.bottom - client.top, state.dpi);
}

// 1.17: runs checkForUpdate() on a worker thread and posts the result back to
// the window. The result heap object is deleted by the handler, or here when
// the window is already gone (PostMessage fails).
void startUpdateCheckAsync(HWND hwnd)
{
    std::thread([hwnd]() {
        auto* info = new UpdateInfo(checkForUpdate());
        if (!PostMessageW(hwnd, kMsgUpdateChecked, 0, reinterpret_cast<LPARAM>(info))) delete info;
    }).detach();
}

std::wstring firstNoteLine(const std::string& notes)
{
    size_t start = 0;
    while (start < notes.size()) {
        size_t end = notes.find_first_of("\r\n", start);
        std::string line = notes.substr(start, end == std::string::npos ? std::string::npos : end - start);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.erase(0, 1);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (!line.empty()) return toWide(line);
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return {};
}

// 1.43: shared verify-now used by the button and the chip click. Reports to
// the log and refreshes the verify chip.
void runVerifyNow(HWND hwnd, GuiState& state)
{
    (void)hwnd;
    // 1.28: same check the CLI --verify runs, reported to the log box.
    std::ifstream in(widen(dataDir() + "\\audit-last.json").c_str());
    if (!in) {
        appendLog(state.log, "[verify] no saved audit snapshot - run a spoof first");
        return;
    }
    std::stringstream buffer;
    buffer << in.rdbuf();
    const std::vector<AuditEntry> before = parseAuditSnapshotText(buffer.str());
    if (before.empty()) {
        appendLog(state.log, "[verify] snapshot has no entries (broken snapshot)");
        return;
    }
    const std::vector<AuditEntry> after = collectAudit();
    const std::vector<VerifyDrift> drift = verifyDrift(before, after);
    // Same refresh semantics as the CLI: the next verify measures from now.
    {
        std::ofstream out(widen(dataDir() + "\\audit-last.json").c_str(),
            std::ios::binary | std::ios::trunc);
        if (out) out << auditJson(after);
        std::ofstream stamp(widen(dataDir() + "\\verify-last.txt").c_str(),
            std::ios::binary | std::ios::trunc);
        if (stamp) stamp << std::time(nullptr);
    }
    if (drift.empty()) {
        appendLog(state.log, "[verify] clean - no drift since the last check");
    } else {
        appendLog(state.log, "[verify] DRIFT detected:");
        for (const VerifyDrift& d : drift) appendLog(state.log, "  " + verifyLine(d));
    }
    refreshVerifyStatus(state);
}

// 1.46: shared doctor run used by the button and the doctor chip click.
void runDoctorNow(HWND hwnd, GuiState& state)
{
    (void)hwnd;
    // 1.38: the same battery the CLI --doctor runs, reported to the log.
    const std::vector<DoctorCheck> checks = collectDoctorChecks();
    int passed = 0;
    appendLog(state.log, "[doctor]");
    for (const DoctorCheck& c : checks) {
        if (c.ok) ++passed;
        appendLog(state.log, "  " + doctorFormat(c));
    }
    appendLog(state.log, "  => " + doctorVerdict(passed, static_cast<int>(checks.size())));
    state.doctorChip = doctorChipLine(passed, static_cast<int>(checks.size())); // 1.46
    saveDoctorStamp(passed, static_cast<int>(checks.size())); // 1.48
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
        const bool dryChecked = isCheckboxOn(state.dryRun);
        opt.dryRun = (kind == "dry") || dryChecked;
        Backup backup;
        backup.loadOrCreate();
        const SpoofReport report = runSpoof(opt, backup);
        appendLog(state.log, std::string(opt.dryRun ? "[dry run] " : "[spoof] ") + "profile " + entry->name);
        for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
        for (const std::string& line : report.skipped) appendLog(state.log, "  . " + line);
        for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
        if (!opt.dryRun && report.ok()) appendLog(state.log, "[i] original values saved to " + backup.path());
        // 1.24: GUI runs land in the same history as CLI runs (--history shows both).
        if (!opt.dryRun) {
            appendSpoofHistory(timestamp(), report.ok() ? "spoof" : "spoof-failed", entry->name, "");
            if (report.ok()) {
                ensureDir(dataDir());
                std::ofstream snapshot(widen(dataDir() + "\\audit-last.json"), std::ios::binary | std::ios::trunc);
                if (snapshot) snapshot << auditJson(collectAudit());
                RotateConfig rc;
                loadRotateConfigFile(rc);
                rc.lastEpoch = static_cast<long long>(std::time(nullptr));
                saveRotateConfigFile(rc);
            }
        }
    } else if (kind == "clean") {
        std::vector<std::string> notes;
        const int removed = cleanTraces(notes);
        appendLog(state.log, "[clean] removed " + std::to_string(removed) + " files");
        appendSpoofHistory(timestamp(), "clean", "traces", "");
        for (const std::string& note : notes) appendLog(state.log, "  + " + note);
    } else if (kind == "restore") {
        Backup backup;
        if (!backup.exists()) {
            appendLog(state.log, "[!] no backup to restore");
        } else if (!backup.verifyIntegrity()) {
            appendLog(state.log, "[!] backup CHANGED since it was written (sha256 mismatch) - restore refused. Run spectre --restore --force in a terminal if you mean it.");
        } else {
            const SpoofReport report = runRestore(backup);
            appendLog(state.log, "[restore]");
            for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
            for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
            if (report.ok()) {
                appendLog(state.log, "[i] original values are back. Reboot to finish.");
                std::ofstream stamp(widen(dataDir() + "\\restore-last.txt"), std::ios::binary | std::ios::trunc);
                if (stamp) stamp << std::time(nullptr);
            }
            appendSpoofHistory(timestamp(), report.ok() ? "restore" : "restore-failed", "backup", "");
        }
    } else if (kind == "rotate") {
        // 1.27: one-click rotation - the selected profile with a fresh identity
        // seed, exactly what --spoof --new-identity does on the CLI, plus the
        // rotate.txt epoch update the CLI doSpoof already does.
        SpoofOptions opt = entry->options;
        opt.dryRun = false;
        opt.newIdentity = true;
        Backup backup;
        backup.loadOrCreate();
        const SpoofReport report = runSpoof(opt, backup);
        appendLog(state.log, "[rotate] profile " + entry->name + " (new identity)");
        for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
        for (const std::string& line : report.skipped) appendLog(state.log, "  . " + line);
        for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
        if (!report.ok()) {
            appendSpoofHistory(timestamp(), "spoof-failed", entry->name, "");
        } else {
            appendLog(state.log, "[i] original values saved to " + backup.path());
            appendSpoofHistory(timestamp(), "spoof", entry->name, "");
            ensureDir(dataDir());
            std::ofstream snapshot(widen(dataDir() + "\\audit-last.json"), std::ios::binary | std::ios::trunc);
            if (snapshot) snapshot << auditJson(collectAudit());
            RotateConfig rc;
            loadRotateConfigFile(rc);
            rc.lastEpoch = static_cast<long long>(std::time(nullptr));
            saveRotateConfigFile(rc);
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
        const UpdateInfo info = state.updateChecked ? state.pendingUpdate : checkForUpdate();
        std::string message;
        if (!applyUpdate(info, message)) appendLog(state.log, "[update] " + message);
        else appendLog(state.log, "[update] " + message + " - restart spectre to use it");
    }
    updateSummaryAndControls(hwnd, state);
}

// 1.22: select a profile by name in the combo (used by the preset pills).
bool selectProfileByName(HWND hwnd, GuiState& state, const std::string& name)
{
    if (!state.profile) return false;
    const int count = static_cast<int>(SendMessageW(state.profile, CB_GETCOUNT, 0, 0));
    for (int i = 0; i < count; ++i) {
        wchar_t buffer[128]{};
        const LRESULT length = SendMessageW(state.profile, CB_GETLBTEXTLEN, static_cast<WPARAM>(i), 0);
        if (length < 0 || length >= static_cast<LRESULT>(sizeof(buffer) / sizeof(buffer[0]))) continue;
        SendMessageW(state.profile, CB_GETLBTEXT, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(buffer));
        std::wstring label(buffer);
        const size_t cut = label.find(L" (custom)");
        if (cut != std::wstring::npos) label.resize(cut);
        if (utf8(label) == name) {
            SendMessageW(state.profile, CB_SETCURSEL, static_cast<WPARAM>(i), 0);
            if (HWND combo = state.profile) InvalidateRect(combo, nullptr, TRUE);
            updateSummaryAndControls(hwnd, state);
            return true;
        }
    }
    return false;
}

LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        auto* state = new GuiState();
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        const UINT windowDpi = GetDpiForWindow(hwnd);
        state->dpi = windowDpi > 0 ? static_cast<int>(windowDpi) : systemDpi();
        state->advanced = loadUiMode();
        createFonts(*state);

        // Dark title bar: attribute 20 on Windows 10 2004+, 19 on older builds.
        const BOOL dark = TRUE;
        if (FAILED(DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark)))) {
            DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));
        }
        allowDarkWindow(hwnd);

        auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int id) {
            HWND child = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
            if (child) {
                HFONT font = (id == kIdTitle) ? state->titleFont : state->bodyFont;
                SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
            }
            return child;
        };
        // 1.30: the wordmark is painted in WM_PAINT (no child STATIC: no white box in
        // captures or on glass, and one title only).
        state->title = nullptr;
        // 1.52: the Profile caption is painted in WM_PAINT (no child STATIC, so no
        // white box behind the label in captures and on glass). The hidden STATIC
        // stays only as the layout anchor.
        state->profileLabel = make(L"STATIC", L"Profile", SS_LEFT | SS_CENTERIMAGE, kIdProfileLabel);
        if (state->profileLabel) ShowWindow(state->profileLabel, SW_HIDE);
        state->profile = make(L"COMBOBOX", L"",
            CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP, kIdProfile);
        // 1.7: the combo's arrow button is a themed child; DarkMode_Explorer keeps it
        // dark instead of the white default glyph area.
        if (state->profile) {
            if (HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll"))
                if (auto setTheme = reinterpret_cast<SetWindowThemeFn>(GetProcAddress(uxtheme, "SetWindowTheme")))
                    setTheme(state->profile, L"DarkMode_Explorer", nullptr);
        }
        state->dryRun = make(L"BUTTON", L"Dry run (preview only, write nothing)",
            BS_OWNERDRAW | WS_TABSTOP, kIdDryRun);
        state->summary = make(L"STATIC", L"", SS_OWNERDRAW, kIdSummary);
        state->btnSpoof = make(L"BUTTON", L"Spoof now", BS_OWNERDRAW | WS_TABSTOP, kIdSpoof);
        state->btnPreview = make(L"BUTTON", L"Preview (dry run)", BS_OWNERDRAW | WS_TABSTOP, kIdPreview);
        state->btnClean = make(L"BUTTON", L"Clean traces", BS_OWNERDRAW | WS_TABSTOP, kIdClean);
        state->btnRestore = make(L"BUTTON", L"Restore backup", BS_OWNERDRAW | WS_TABSTOP, kIdRestore);
        state->btnRefresh = make(L"BUTTON", L"Refresh profiles", BS_OWNERDRAW | WS_TABSTOP, kIdRefresh);
        state->btnUpdate = make(L"BUTTON", L"Check for updates", BS_OWNERDRAW | WS_TABSTOP, kIdUpdate);
        state->btnUpdateApply = make(L"BUTTON", L"Download and update", BS_OWNERDRAW | WS_TABSTOP, kIdUpdateApply);
        state->btnCopyLog = make(L"BUTTON", L"Copy log", BS_OWNERDRAW | WS_TABSTOP, kIdCopyLog);
        state->btnReport = make(L"BUTTON", L"Copy report", BS_OWNERDRAW | WS_TABSTOP, kIdReport);
        state->btnMasked = make(L"BUTTON", L"Copy masked IDs", BS_OWNERDRAW | WS_TABSTOP, kIdMaskedIds);
        state->btnSaveLog = make(L"BUTTON", L"Save log", BS_OWNERDRAW | WS_TABSTOP, kIdSaveLog);
        state->btnSaveReport = make(L"BUTTON", L"Save report", BS_OWNERDRAW | WS_TABSTOP, kIdSaveReport);
        state->btnElevate = make(L"BUTTON", L"Run elevated", BS_OWNERDRAW | WS_TABSTOP, kIdElevate);
        state->btnExit = make(L"BUTTON", L"Close", BS_OWNERDRAW | WS_TABSTOP, kIdExit);
        state->btnMode = make(L"BUTTON", toWide(guiModeLabel(state->advanced)).c_str(),
            BS_OWNERDRAW | WS_TABSTOP, kIdMode);
        state->rgbCycle = loadUiRgb();
        gRgbCycle = state->rgbCycle;
        state->accentIndex = loadUiAccent();
        gAccentIndex = state->accentIndex;
        if (state->rgbCycle) applyAccentCycle(GetTickCount64());
        else applyAccentPreset(gAccentIndex);
        state->btnRgb = make(L"BUTTON", toWide(guiRgbLabel(state->rgbCycle)).c_str(),
            BS_OWNERDRAW | WS_TABSTOP, kIdRgb);
        state->btnAccent = make(L"BUTTON", toWide(guiAccentLabel(state->accentIndex)).c_str(),
            BS_OWNERDRAW | WS_TABSTOP, kIdAccent);
        state->glassTheme = loadUiGlass();
        gGlassTheme = state->glassTheme;
        state->btnTheme = make(L"BUTTON", toWide(guiThemeLabel(state->glassTheme)).c_str(),
            BS_OWNERDRAW | WS_TABSTOP, kIdTheme);
        // 1.53: stream-proof toggle (Advanced) - hides the window from screen capture.
        state->streamProof = loadUiStream();
        gStreamProof = state->streamProof;
        state->btnStream = make(L"BUTTON", toWide(guiStreamLabel(state->streamProof)).c_str(),
            BS_OWNERDRAW | WS_TABSTOP, kIdStream);
        if (gStreamProof) SetWindowDisplayAffinity(hwnd, kWdaExcludeFromCapture);
        // 1.27: auto-rotate panel + backup slots panel (shown in Advanced view).
        state->rotateToggle = make(L"BUTTON", L"Auto-rotate identity",
            BS_OWNERDRAW | WS_TABSTOP, kIdRotateToggle);
        state->rotateHours = make(L"COMBOBOX", L"",
            CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP, kIdRotateHours);
        state->btnRotateNow = make(L"BUTTON", L"Rotate now",
            BS_OWNERDRAW | WS_TABSTOP, kIdRotateNow);
        state->rotateStatus = make(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, kIdRotateStatus);
        // 1.28: verify panel.
        state->btnVerifyNow = make(L"BUTTON", L"Verify now",
            BS_OWNERDRAW | WS_TABSTOP, kIdVerifyNow);
        state->verifyStatus = make(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, kIdVerifyStatus);
        state->btnExportCsv = make(L"BUTTON", L"Export history CSV",
            BS_OWNERDRAW | WS_TABSTOP, kIdExportCsv); // 1.29
        state->btnDoctor = make(L"BUTTON", L"Run doctor",
            BS_OWNERDRAW | WS_TABSTOP, kIdDoctor); // 1.38
        state->slotCombo = make(L"COMBOBOX", L"",
            CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_VSCROLL | WS_TABSTOP, kIdSlotCombo);
        state->btnSlotSave = make(L"BUTTON", L"Save slot",
            BS_OWNERDRAW | WS_TABSTOP, kIdSlotSave);
        state->btnSlotRestore = make(L"BUTTON", L"Restore slot",
            BS_OWNERDRAW | WS_TABSTOP, kIdSlotRestore);
        state->btnSlotDelete = make(L"BUTTON", L"Delete slot",
            BS_OWNERDRAW | WS_TABSTOP, kIdSlotDelete);
        state->slotStatus = make(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, kIdSlotStatus);
        const bool richLog = std::wcscmp(logClass(), MSFTEDIT_CLASS) == 0;
        if (richLog) {
            // RichEdit without ES_AUTOVSCROLL: EM_SETRECT plus a normal scrollbar
            // gives the dark log box its inner padding.
            state->log = make(MSFTEDIT_CLASS, L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_TABSTOP, kIdLog);
            if (state->log) {
                SendMessageW(state->log, EM_SETBKGNDCOLOR, 0, static_cast<LPARAM>(colorToBgr(gColor[BrInput])));
                SendMessageW(state->log, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, 0);
                SendMessageW(state->log, EM_SETLANGOPTIONS, 0, 0); // plain text, no RTF URLs
                CHARFORMAT2W cf{};
                cf.cbSize = sizeof(cf);
                cf.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
                cf.crTextColor = gColor[BrText];
                cf.yHeight = MulDiv(9, state->dpi, 1) * 20 / 72;
                for (size_t i = 0; i < 9; ++i) cf.szFaceName[i] = L"Segoe UI"[i];
                SendMessageW(state->log, EM_SETCHARFORMAT, SCF_ALL, reinterpret_cast<LPARAM>(&cf));
                SendMessageW(state->log, EM_SETCHARFORMAT, SCF_DEFAULT, reinterpret_cast<LPARAM>(&cf));
                SendMessageW(state->log, EM_SETEDITSTYLE, SES_EXTENDBACKCOLOR, SES_EXTENDBACKCOLOR);
                SendMessageW(state->log, EM_SETEVENTMASK, 0, ENM_REQUESTRESIZE);
                SendMessageW(state->log, EM_SETTEXTMODE, TM_PLAINTEXT, 0);
                // probe the real line pitch so layout can pick a whole number of
                // lines for the visible height (no clipped sliver at the top)
                SendMessageW(state->log, WM_SETTEXT, 0, reinterpret_cast<LPARAM>(L"A\r\nB"));
                POINT pos{};
                SendMessageW(state->log, EM_POSFROMCHAR, reinterpret_cast<WPARAM>(&pos), 3);
                if (pos.y > 0) state->logLineHeight = static_cast<int>(pos.y);
                SendMessageW(state->log, WM_SETTEXT, 0, reinterpret_cast<LPARAM>(L""));
                SendMessageW(state->log, EM_EMPTYUNDOBUFFER, 0, 0);
            }
        } else {
            state->log = make(L"EDIT", L"",
                ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL | ES_NOHIDESEL | WS_TABSTOP, kIdLog);
        }
        if (state->profile) {
            SendMessageW(state->profile, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 26)));
            SendMessageW(state->profile, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 26)));
        }
        if (state->log && !richLog) {
            SendMessageW(state->log, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                MAKELPARAM(S(state->dpi, 8), S(state->dpi, 8)));
        }
        allowDarkWindow(state->profile);
        allowDarkWindow(state->log);
        makeScrollbarDark(state->log);
        makeScrollbarDark(state->profile);
        // 1.27: the two new combos get the same dark treatment as the profile one.
        allowDarkWindow(state->rotateHours);
        makeScrollbarDark(state->rotateHours);
        if (HWND comboEdit = ::FindWindowExW(state->rotateHours, nullptr, L"Edit", nullptr)) makeScrollbarDark(comboEdit);
        if (HWND comboList = ::FindWindowExW(state->rotateHours, nullptr, L"ComboLBox", nullptr)) makeScrollbarDark(comboList);
        allowDarkWindow(state->slotCombo);
        makeScrollbarDark(state->slotCombo);
        if (HWND comboEdit = ::FindWindowExW(state->slotCombo, nullptr, L"Edit", nullptr)) makeScrollbarDark(comboEdit);
        if (HWND comboList = ::FindWindowExW(state->slotCombo, nullptr, L"ComboLBox", nullptr)) makeScrollbarDark(comboList);
        if (HWND comboEdit = ::FindWindowExW(state->profile, nullptr, L"Edit", nullptr)) makeScrollbarDark(comboEdit);
        if (HWND comboList = ::FindWindowExW(state->profile, nullptr, L"ComboLBox", nullptr)) makeScrollbarDark(comboList);
        styleCombo(state->profile);
        styleCombo(state->rotateHours);
        styleCombo(state->slotCombo);
        { BOOL anim = TRUE; if (SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anim, 0)) state->allowAnim = anim != FALSE; } // 1.29: reduce-motion
        SetTimer(hwnd, kHoverTimer, 80, nullptr);
        fillProfiles(*state);
        fillRotatePanel(*state);
        fillSlots(*state, "");
        refreshVerifyStatus(*state); // 1.28: start with the real staleness line
        updateSummaryAndControls(hwnd, *state);
        startUpdateCheckAsync(hwnd); // 1.17: silent launch check
        return 0;
    }
    case WM_SIZE: {
        GuiState* state = stateOf(hwnd);
        if (state && wp != SIZE_MINIMIZED) {
            layout(hwnd, *state, LOWORD(lp), HIWORD(lp), state->dpi);
        }
        return 0;
    }
    case WM_GETMINMAXINFO: {
        GuiState* state = stateOf(hwnd);
        const int dpi = state ? state->dpi : systemDpi();
        RECT rc{ 0, 0, S(dpi, 560), S(dpi, 600) };
        adjustWindowRect(rc, kWindowStyle, dpi);
        MINMAXINFO* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        if (mmi) {
            // 1.52: --render-gui may capture true narrow sizes (390 px) below the
            // interactive minimum width.
            mmi->ptMinTrackSize.x = gRenderFreeSize ? 0 : rc.right - rc.left;
            mmi->ptMinTrackSize.y = gRenderFreeSize ? 0 : rc.bottom - rc.top;
        }
        return 0;
    }
    case WM_DPICHANGED: {
        GuiState* state = stateOf(hwnd);
        if (!state) break;
        const int newDpi = static_cast<int>(HIWORD(wp));
        state->dpi = newDpi > 0 ? newDpi : 96;
        createFonts(*state);
        applyFonts(hwnd, *state);
        if (state->profile) {
            SendMessageW(state->profile, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 26)));
            SendMessageW(state->profile, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 26)));
        }
        if (state->log) {
            SendMessageW(state->log, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                MAKELPARAM(S(state->dpi, 8), S(state->dpi, 8)));
        }
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        if (suggested) {
            const RECT rc = *suggested;
            SetWindowPos(hwnd, nullptr, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        RECT client{};
        GetClientRect(hwnd, &client);
        layout(hwnd, *state, client.right - client.left, client.bottom - client.top, state->dpi);
        return 0;
    }
    case WM_MOUSEMOVE: {
        // 1.44: track chip hover for the click hints.
        GuiState* state = stateOf(hwnd);
        if (state) {
            const int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            int hover = -1;
            for (size_t i = 0; i < state->chipRects.size(); ++i) {
                const RECT& r = state->chipRects[i].rc;
                if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) { hover = static_cast<int>(i); break; }
            }
            if (hover != state->hoverChip) {
                state->hoverChip = hover;
                InvalidateRect(hwnd, nullptr, TRUE);
            }
        }
        break;
    }
    case WM_LBUTTONDOWN: {
        // 1.22: click a preset pill to select that built-in profile.
        GuiState* state = stateOf(hwnd);
        if (state) {
            const int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            // 1.43: click-to-act on the status chips. Verify chip -> drift
            // check; history chip -> CSV export like the button.
            for (const GuiState::ChipHit& hit : state->chipRects) {
                if (x < hit.rc.left || x >= hit.rc.right || y < hit.rc.top || y >= hit.rc.bottom)
                    continue;
                const std::string& s = hit.text;
                const bool isVerify = s.rfind("never verified", 0) == 0
                    || s.find("min ago") != std::string::npos
                    || s.find("h ago") != std::string::npos
                    || s.find("day ago") != std::string::npos
                    || s.find("days ago") != std::string::npos;
                if (isVerify) {
                    runVerifyNow(hwnd, *state);
                    return 0;
                }
                if (s == "elevated: no") { // 1.50: the chip relaunches elevated
                    if (relaunchElevated(L"--gui")) {
                        appendLog(state->log, "[i] elevated spectre window started");
                    } else {
                        appendLog(state->log, "[!] elevation was refused");
                    }
                    return 0;
                }
                if (s.rfind("doctor:", 0) == 0) { // 1.46
                    runDoctorNow(hwnd, *state);
                    return 0;
                }
                const bool isHistory = s == "no runs yet"
                    || (!s.empty() && s[0] >= '0' && s[0] <= '9');
                if (isHistory && s != "never restored") {
                    std::ifstream hin(widen(spoofHistoryPath()));
                    std::vector<SpoofHistoryEntry> entries;
                    if (hin) {
                        std::stringstream buf;
                        buf << hin.rdbuf();
                        entries = parseSpoofHistory(buf.str());
                    }
                    std::ofstream out(widen("spectre-history.csv"), std::ios::binary | std::ios::trunc);
                    if (out) out << historyCsv(entries);
                    appendLog(state->log, "[history] exported spectre-history.csv");
                    return 0;
                }
            }
            for (size_t i = 0; i < state->pillRects.size(); ++i) {
                const RECT& r = state->pillRects[i];
                if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) {
                    const std::vector<GuiPill> pills = guiPresetPills(state->entries,
                        selectedProfile(state->profile) ? selectedProfile(state->profile)->name : std::string());
                    if (i < pills.size()) selectProfileByName(hwnd, *state, pills[i].profile);
                    InvalidateRect(hwnd, nullptr, TRUE);
                    return 0;
                }
            }
        }
        break;
    }
    case WM_TIMER: {
        if (wp == kHoverTimer) {
            GuiState* state = stateOf(hwnd);
            if (!state) return 0;
            // 1.18: advance the accent hue and repaint the window + owner-draw controls.
            if (state->rgbCycle && applyAccentCycle(GetTickCount64())) {
                RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
            // 1.21: glass backdrop animates on the same tick.
            if (state->glassTheme) {
                RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
            }
            POINT pt{};
            HWND over = GetCursorPos(&pt) ? WindowFromPoint(pt) : nullptr;
            if (over != state->hover) {
                HWND old = state->hover;
                state->hover = over;
                if (old && IsChild(hwnd, old)) InvalidateRect(old, nullptr, FALSE);
                if (over && IsChild(hwnd, over)) InvalidateRect(over, nullptr, FALSE);
            }
            // 1.22: hover highlight for the preset pills.
            if (over == hwnd && GetCursorPos(&pt)) {
                POINT cp = pt;
                ScreenToClient(hwnd, &cp);
                int hovered = -1;
                for (size_t i = 0; i < state->pillRects.size(); ++i) {
                    const RECT& r = state->pillRects[i];
                    if (cp.x >= r.left && cp.x < r.right && cp.y >= r.top && cp.y < r.bottom) { hovered = static_cast<int>(i); break; }
                }
                if (hovered != state->hoverPill) {
                    state->hoverPill = hovered;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            } else if (state->hoverPill != -1) {
                state->hoverPill = -1;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            // 1.29: repaint while the accent bar slides under the new preset pill.
            if (state->allowAnim && state->pillBarFrom >= 0.0 && guiAnimProgress(state->pillBarStart, GetTickCount64(), 160) < 1.0) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        break;
    }
    case WM_MEASUREITEM: {
        GuiState* state = stateOf(hwnd);
        MEASUREITEMSTRUCT* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (state && mis && mis->CtlType == ODT_COMBOBOX) {
            mis->itemHeight = static_cast<UINT>(S(state->dpi, 26));
            return TRUE;
        }
        break;
    }
    case WM_DRAWITEM: {
        GuiState* state = stateOf(hwnd);
        const DRAWITEMSTRUCT* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (!state || !item) break;
        if (item->CtlType == ODT_BUTTON) {
            if (item->CtlID == kIdDryRun || item->CtlID == kIdRotateToggle) drawCheckbox(item, *state);
            else drawButton(item, *state);
            return TRUE;
        }
        if (item->CtlType == ODT_COMBOBOX) {
            drawComboItem(item, *state);
            return TRUE;
        }
        if (item->CtlType == ODT_STATIC && item->CtlID == kIdSummary) {
            drawSummary(item, *state);
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        HWND control = reinterpret_cast<HWND>(lp);
        const int id = control ? GetDlgCtrlID(control) : 0;
        if (id == kIdLog) {
            SetTextColor(dc, gColor[BrText]);
            SetBkColor(dc, gColor[BrInput]);
            return reinterpret_cast<LRESULT>(gBrush[BrInput]);
        }
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == kIdTitle ? gColor[BrText] : gColor[BrMuted]);
        return reinterpret_cast<LRESULT>(GetStockObject(NULL_BRUSH));
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, gColor[BrText]);
        SetBkColor(dc, gColor[BrInput]);
        return reinterpret_cast<LRESULT>(gBrush[BrInput]);
    }
    case WM_CTLCOLORLISTBOX: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, gColor[BrText]);
        SetBkColor(dc, gColor[BrSurface]);
        return reinterpret_cast<LRESULT>(gBrush[BrSurface]);
    }
    case WM_CTLCOLORBTN: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, gColor[BrText]);
        SetBkColor(dc, gColor[BrSurface]);
        return reinterpret_cast<LRESULT>(gBrush[BrSurface]);
    }
    case kMsgUpdateChecked: {
        GuiState* state = stateOf(hwnd);
        std::unique_ptr<UpdateInfo> info(reinterpret_cast<UpdateInfo*>(lp));
        if (!state || !info) return 0;
        state->pendingUpdate = *info;
        state->updateChecked = true;
        state->updateBusy = false;
        state->updateAvailable = info->checked && info->available;
        EnableWindow(GetDlgItem(hwnd, kIdUpdate), TRUE);
        if (state->updateAvailable) {
            const std::wstring label = L"Update to " + toWide(info->latest);
            if (state->btnUpdateApply) SetWindowTextW(state->btnUpdateApply, label.c_str());
            appendLog(state->log, "[update] " + info->latest + " available (current " + info->current + ")");
            const std::wstring note = firstNoteLine(info->notes);
            if (!note.empty()) {
                const int need = WideCharToMultiByte(CP_UTF8, 0, note.c_str(), static_cast<int>(note.size()),
                    nullptr, 0, nullptr, nullptr);
                std::string utf8Note(need > 0 ? static_cast<size_t>(need) : 0, '\0');
                if (need > 0) WideCharToMultiByte(CP_UTF8, 0, note.c_str(), static_cast<int>(note.size()),
                    utf8Note.data(), need, nullptr, nullptr);
                appendLog(state->log, "[update] " + utf8Note);
            }
        } else if (state->updateManualCheck) {
            if (!info->checked) appendLog(state->log, "[update] check failed: " + info->error);
            else appendLog(state->log, "[update] up to date (" + info->current + ", latest " + info->latest + ")");
        }
        state->updateManualCheck = false;
        updateSummaryAndControls(hwnd, *state);
        return 0;
    }
    case WM_APP + 1: {
        // theme / color settings changed: re-apply the dark scrollbar theme
        applyDarkThemeRecursive(hwnd);
        return 0;
    }
    case WM_THEMECHANGED: {
        // system theme switched: re-apply the dark control theme and repaint
        applyDarkThemeRecursive(hwnd);
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
    }
    case WM_ERASEBKGND: {
        HDC dc = reinterpret_cast<HDC>(wp);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        GuiState* state = stateOf(hwnd);
        if (state && state->glassTheme) {
            paintGlassBackdrop(hwnd, dc);
            return 1;
        }
        FillRect(dc, &rc, gBrush[BrWindow]);
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(hwnd, &ps);
        GuiState* state = stateOf(hwnd);
        if (state && dc) {
            const bool glass = state->glassTheme;
            if (!glass) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                FillRect(dc, &rc, gBrush[BrWindow]);
            }
            if (state->logEdit && glass) {
                RECT lr{};
                GetWindowRect(state->logEdit, &lr);
                POINT origin{ lr.left, lr.top };
                ScreenToClient(hwnd, &origin);
                const int ew = lr.right - lr.left;
                const int eh = lr.bottom - lr.top;
                RECT rc{};
                GetClientRect(hwnd, &rc);
                const int w = rc.right - rc.left;
                const int h = rc.bottom - rc.top;
                if (w > 0 && h > 0 && ew > 0 && eh > 0) {
                    const double phase = static_cast<double>(GetTickCount64() % 12000ULL) / 12000.0;
                    const int step = 6;
                    for (int row = 0; row < eh; row += 6) {
                        const double yn = static_cast<double>(origin.y + row) / static_cast<double>(h);
                        int prevR = 0, prevG = 0, prevB = 0;
                        for (int x = 0; x <= ew; x += step) {
                            const double xn = static_cast<double>(origin.x + x) / static_cast<double>(w);
                            int r = 0, g = 0, b = 0;
                            guiBackdropAt(xn, yn, phase, r, g, b);
                            if (x > 0) {
                                const int midR = (prevR + r) / 2, midG = (prevG + g) / 2, midB = (prevB + b) / 2;
                                HBRUSH brush = CreateSolidBrush(RGB(midR, midG, midB));
                                RECT band{ origin.x + x - step, origin.y + row, origin.x + x, origin.y + row + 6 };
                                FillRect(dc, &band, brush);
                                DeleteObject(brush);
                            }
                            prevR = r; prevG = g; prevB = b;
                        }
                    }
                }
            }
            // 1.30: brand mark (one accent bar) + the single wordmark, painted directly.
            if (state->titleRect.right > state->titleRect.left) {
                const int barW = S(state->dpi, 4);
                const int barH = S(state->dpi, 22);
                const int barY = state->titleRect.top + (state->titleRect.bottom - state->titleRect.top - barH) / 2;
                RECT bar{ state->titleRect.left, barY, state->titleRect.left + barW, barY + barH };
                drawRoundRect(dc, bar, S(state->dpi, 2), BrAccent, false, BrHairline, 1);
                if (state->titleFont) {
                    RECT tr{ state->titleRect.left + S(state->dpi, 14), state->titleRect.top,
                             state->titleRect.right, state->titleRect.bottom };
                    drawLabel(dc, state->titleFont, L"SPECTRE", tr, gColor[BrText],
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }
            }
            drawChips(hwnd, *state, dc);
            // 1.29: sliding accent bar under the active preset pill (160 ms ease-out).
            if (state->pillBarX >= 0.0 && state->pillRowRect.right > state->pillRowRect.left) {
                const int half = S(state->dpi, 14);
                const int by = state->pillRowRect.bottom + S(state->dpi, 4);
                RECT bar{ static_cast<int>(state->pillBarX) - half, by, static_cast<int>(state->pillBarX) + half, by + S(state->dpi, 2) };
                drawRoundRect(dc, bar, S(state->dpi, 1), BrAccent, false, BrHairline, 1);
            }
            // 1.29: section captions (Advanced) and the Output caption.
            for (const auto& cap : state->captions) {
                RECT r = cap.first;
                drawLabel(dc, state->bodyFont, cap.second.c_str(), r, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }
            // 1.52: the Profile caption is painted directly (no child STATIC box).
            if (state->profileLabelRect.right > state->profileLabelRect.left) {
                drawLabel(dc, state->bodyFont, L"Profile", state->profileLabelRect, gColor[BrMuted],
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }
            if (state->logCaptionRect.right > state->logCaptionRect.left) {
                const int ty = state->logCaptionRect.bottom - S(state->dpi, 2);
                RECT tick{ state->logCaptionRect.left, ty, state->logCaptionRect.left + S(state->dpi, 18), ty + S(state->dpi, 2) };
                drawRoundRect(dc, tick, S(state->dpi, 1), BrAccent, false, BrHairline, 1);
            }
            // 1.29: muted helper text next to Close in Simple.
            if (!state->hint.empty() && state->hintRect.right > state->hintRect.left) {
                drawLabel(dc, state->bodyFont, state->hint.c_str(), state->hintRect, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            if (state->logRect.right > state->logRect.left) {
                RECT border = state->logRect;
                InflateRect(&border, 1, 1);
                FrameRect(dc, &border, gBrush[BrHairline]);
            }
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_COMMAND: {
        GuiState* state = stateOf(hwnd);
        if (!state) break;
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        HWND source = reinterpret_cast<HWND>(lp);
        // 1.7: WM_COMMAND without an HWND (menu, accelerator or a posted message)
        // carries no control notification; ignore it so it cannot fire an action.
        if (!source || !IsChild(hwnd, source)) break;
        if (id == kIdProfile) {
            if (code == CBN_SELCHANGE) updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (code != BN_CLICKED) break;
        if (id == kIdTheme) {
            state->glassTheme = !state->glassTheme;
            gGlassTheme = state->glassTheme;
            saveUiSettings(state->advanced, state->rgbCycle);
            if (state->btnTheme) SetWindowTextW(state->btnTheme, toWide(guiThemeLabel(state->glassTheme)).c_str());
            updateSummaryAndControls(hwnd, *state);
            RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_ERASE);
            return 0;
        }
        if (id == kIdStream) {
            state->streamProof = !state->streamProof;
            gStreamProof = state->streamProof;
            SetWindowDisplayAffinity(hwnd, gStreamProof ? kWdaExcludeFromCapture : 0);
            saveUiSettings(state->advanced, state->rgbCycle);
            if (state->btnStream) SetWindowTextW(state->btnStream, toWide(guiStreamLabel(state->streamProof)).c_str());
            appendLog(state->log, gStreamProof
                ? "[i] stream-proof on: this window is hidden from screen capture"
                : "[i] stream-proof off: this window is visible to screen capture");
            updateSummaryAndControls(hwnd, *state);
            RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            return 0;
        }
        if (id == kIdRgb) {
            state->rgbCycle = !state->rgbCycle;
            gRgbCycle = state->rgbCycle;
            if (state->rgbCycle) applyAccentCycle(GetTickCount64());
            else applyAccentPreset(gAccentIndex);
            saveUiSettings(state->advanced, state->rgbCycle);
            if (state->btnRgb) SetWindowTextW(state->btnRgb, toWide(guiRgbLabel(state->rgbCycle)).c_str());
            updateSummaryAndControls(hwnd, *state);
            RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            return 0;
        }
        if (id == kIdAccent) {
            // 1.55: pick the next fixed accent preset. RGB cycling turns off so
            // the chosen color actually shows; the choice is saved in ui.txt.
            state->accentIndex = guiNextAccent(state->accentIndex);
            gAccentIndex = state->accentIndex;
            state->rgbCycle = false;
            gRgbCycle = false;
            applyAccentPreset(gAccentIndex);
            saveUiSettings(state->advanced, state->rgbCycle);
            if (state->btnRgb) SetWindowTextW(state->btnRgb, toWide(guiRgbLabel(false)).c_str());
            if (state->btnAccent) SetWindowTextW(state->btnAccent, toWide(guiAccentLabel(state->accentIndex)).c_str());
            appendLog(state->log, "[i] accent: " + guiAccentName(state->accentIndex) + " (RGB off)");
            updateSummaryAndControls(hwnd, *state);
            RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            return 0;
        }
        if (id == kIdMode) {
            state->advanced = !state->advanced;
            if (state->btnMode)
                SetWindowTextW(state->btnMode, toWide(guiModeLabel(state->advanced)).c_str());
            saveUiMode(state->advanced);
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdDryRun) {
            // 1.7: the checkbox is owner drawn (BS_OWNERDRAW): no auto check state, so
            // carry its on/off in the window property instead of BM_GETCHECK.
            setCheckboxOn(state->dryRun, !isCheckboxOn(state->dryRun));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdSpoof) { runAction(hwnd, *state, "spoof"); return 0; }
        if (id == kIdRotateToggle) {
            // Same owner-draw checkbox convention as the dry-run one: the state
            // lives in a window property, so the config write follows it.
            setCheckboxOn(state->rotateToggle, !isCheckboxOn(state->rotateToggle));
            RotateConfig c;
            loadRotateConfigFile(c);
            c.enabled = isCheckboxOn(state->rotateToggle);
            if (c.enabled) {
                // Enabling with a stale 0 interval takes the selected preset so
                // the schedule math never runs on the fail-closed zero.
                if (c.intervalHours <= 0) c.intervalHours = selectedRotateHours(state->rotateHours);
            } else {
                c.intervalHours = 0;
            }
            saveRotateConfigFile(c);
            refreshRotateStatus(*state);
            return 0;
        }
        if (id == kIdRotateHours && code == CBN_SELCHANGE) {
            const int hours = selectedRotateHours(state->rotateHours);
            if (hours > 0) {
                RotateConfig c;
                loadRotateConfigFile(c);
                c.intervalHours = hours;
                saveRotateConfigFile(c);
                refreshRotateStatus(*state);
            }
            return 0;
        }
        if (id == kIdRotateNow) {
            runAction(hwnd, *state, "rotate");
            refreshRotateStatus(*state);
            return 0;
        }
        if (id == kIdVerifyNow) {
            runVerifyNow(hwnd, *state);
            return 0;
        }
        if (id == kIdDoctor) {
            runDoctorNow(hwnd, *state);
            return 0;
        }
        if (id == kIdExportCsv) {
            // 1.29: dump the shared run history next to the log for the user.
            const std::string path = "spectre-history.csv";
            std::ifstream in(widen(spoofHistoryPath()));
            std::vector<SpoofHistoryEntry> entries;
            if (in) {
                std::stringstream buffer;
                buffer << in.rdbuf();
                entries = parseSpoofHistory(buffer.str());
            }
            std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
            if (!out) {
                appendLog(state->log, "[!] cannot write " + path);
                return 0;
            }
            out << historyCsv(entries);
            appendLog(state->log, "[export] " + std::to_string(entries.size())
                + " run(s) -> " + path);
            return 0;
        }
        if (id == kIdSlotCombo) {
            if (code == CBN_SELCHANGE) refreshSlotStatus(*state);
            return 0;
        }
        if (id == kIdSlotSave) {
            std::string name = selectedSlotName(state->slotCombo);
            if (name.empty()) name = firstFreeSlotName();
            std::string error;
            if (backupProfileSave(name, error))
                appendLog(state->log, "[slots] saved backup to slot " + name);
            else
                appendLog(state->log, "[!] " + error);
            fillSlots(*state, name);
            return 0;
        }
        if (id == kIdSlotRestore) {
            const std::string name = selectedSlotName(state->slotCombo);
            if (name.empty()) {
                appendLog(state->log, "[!] pick a slot first");
                return 0;
            }
            std::string error;
            if (!backupProfileRestore(name, error)) {
                appendLog(state->log, "[!] " + error);
                return 0;
            }
            appendLog(state->log, "[slots] slot " + name + " copied over the live backup");
            runAction(hwnd, *state, "restore");
            return 0;
        }
        if (id == kIdSlotDelete) {
            const std::string name = selectedSlotName(state->slotCombo);
            if (name.empty()) {
                appendLog(state->log, "[!] pick a slot first");
                return 0;
            }
            std::string target;
            if (!backupProfilePath(name, target)) {
                appendLog(state->log, "[!] bad slot name");
                return 0;
            }
            DeleteFileW(widen(target).c_str());
            DeleteFileW(widen(target + ".sha256").c_str());
            appendLog(state->log, "[slots] slot " + name + " deleted");
            fillSlots(*state, "");
            return 0;
        }
        if (id == kIdPreview) { runAction(hwnd, *state, "dry"); return 0; }
        if (id == kIdClean) { // 1.60: two-click confirm on a destructive action
            const unsigned long long now = GetTickCount64();
            if (!confirmWindowOpen(state->cleanArmTick, now, kConfirmWindowMs)) {
                state->cleanArmTick = now;
                appendLog(state->log, "[i] " + confirmArmLine("clean traces", kConfirmWindowMs));
                return 0;
            }
            state->cleanArmTick = 0;
            runAction(hwnd, *state, "clean");
            return 0;
        }
        if (id == kIdRestore) { // 1.60: two-click confirm on a destructive action
            const unsigned long long now = GetTickCount64();
            if (!confirmWindowOpen(state->restoreArmTick, now, kConfirmWindowMs)) {
                state->restoreArmTick = now;
                appendLog(state->log, "[i] " + confirmArmLine("restore", kConfirmWindowMs));
                return 0;
            }
            state->restoreArmTick = 0;
            runAction(hwnd, *state, "restore");
            return 0;
        }
        if (id == kIdRefresh) { fillProfiles(*state); updateSummaryAndControls(hwnd, *state); return 0; }
        if (id == kIdUpdate) {
            if (state->updateBusy) return 0;
            state->updateBusy = true;
            state->updateManualCheck = true;
            EnableWindow(GetDlgItem(hwnd, kIdUpdate), FALSE);
            appendLog(state->log, "[update] checking GitHub releases...");
            startUpdateCheckAsync(hwnd);
            return 0;
        }
        if (id == kIdUpdateApply) { runAction(hwnd, *state, "update-apply"); return 0; }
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
        if (id == kIdReport) {
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(length));
            std::vector<std::string> lines;
            std::string cur;
            for (wchar_t ch : text) {
                if (ch == L'\r') continue;
                if (ch == L'\n') { if (!cur.empty()) lines.push_back(cur); cur.clear(); continue; }
                cur += static_cast<char>(ch < 0x80 ? ch : '?');
            }
            if (!cur.empty()) lines.push_back(cur);
            const std::string report = guiReportText(versionString(), state->advanced, state->rgbCycle,
                state->streamProof, guiThemeLabel(state->glassTheme), state->adminFlag, state->backupExists, lines);
            const std::wstring wreport = toWide(report);
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                const size_t bytes = (wreport.size() + 1) * sizeof(wchar_t);
                HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (mem) {
                    void* target = GlobalLock(mem);
                    if (target) {
                        std::memcpy(target, wreport.c_str(), bytes);
                        GlobalUnlock(mem);
                        SetClipboardData(CF_UNICODETEXT, mem);
                    } else {
                        GlobalFree(mem);
                    }
                }
                CloseClipboard();
                appendLog(state->log, "[i] report copied to the clipboard");
            }
            return 0;
        }
        if (id == kIdMaskedIds) {
            const std::string masked = guiMaskedIdsText(versionString(), collectAudit());
            const std::wstring wmasked = toWide(masked);
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                const size_t bytes = (wmasked.size() + 1) * sizeof(wchar_t);
                HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (mem) {
                    void* target = GlobalLock(mem);
                    if (target) {
                        std::memcpy(target, wmasked.c_str(), bytes);
                        GlobalUnlock(mem);
                        SetClipboardData(CF_UNICODETEXT, mem);
                    } else {
                        GlobalFree(mem);
                    }
                }
                CloseClipboard();
                appendLog(state->log, "[i] masked ids copied to the clipboard");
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
        if (id == kIdSaveReport) {
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(length));
            std::vector<std::string> lines;
            std::string cur;
            for (wchar_t ch : text) {
                if (ch == L'\r') continue;
                if (ch == L'\n') { if (!cur.empty()) lines.push_back(cur); cur.clear(); continue; }
                cur += static_cast<char>(ch < 0x80 ? ch : '?');
            }
            if (!cur.empty()) lines.push_back(cur);
            const std::string report = guiReportText(versionString(), state->advanced, state->rgbCycle,
                state->streamProof, guiThemeLabel(state->glassTheme), state->adminFlag, state->backupExists, lines);
            const std::string path = guiReportSavePath(dataDir(), timestamp());
            std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
            if (out) {
                out << report;
                out.close();
                appendLog(state->log, "[i] report saved to " + path);
            } else {
                appendLog(state->log, "[!] could not save the report to " + path);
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
    case WM_DESTROY: {
        KillTimer(hwnd, kHoverTimer);
        GuiState* state = stateOf(hwnd);
        if (state) {
            unstyleCombo(state->profile);
            unstyleCombo(state->rotateHours);
            unstyleCombo(state->slotCombo);
            if (state->bodyFont) DeleteObject(state->bodyFont);
            if (state->titleFont) DeleteObject(state->titleFont);
            delete state;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        PostQuitMessage(0);
        return 0;
    }
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void layout(HWND hwnd, GuiState& state, int width, int height, int scale)
{
    int left = 0, contentWidth = 0;
    contentMetrics(width, scale, left, contentWidth);
    const int gap = S(scale, 8);
    state.captions.clear();
    state.hint.clear();
    state.hintRect = RECT{ 0, 0, 0, 0 };
    state.logCaptionRect = RECT{ 0, 0, 0, 0 };
    state.pillRowRect = RECT{ 0, 0, 0, 0 };

    auto place = [&](HWND child, int x, int y, int w, int h) {
        if (!child) return;
        if (w < 0) w = 0;
        if (h < 0) h = 0;
        MoveWindow(child, x, y, w, h, TRUE);
    };
    auto hide = [&](HWND child) { place(child, 0, 0, 0, 0); };
    auto caption = [&](const wchar_t* text, int& y) {
        state.captions.push_back({ RECT{ left, y, left + contentWidth, y + S(scale, 16) }, std::wstring(text) });
        y += S(scale, 20);
    };
    auto row = [&](const std::vector<HWND>& items, int& y, int h) {
        if (items.empty()) return;
        const int n = static_cast<int>(items.size());
        const int w = (contentWidth - gap * (n - 1)) / n;
        for (int i = 0; i < n; ++i) {
            const int x = left + i * (w + gap);
            const int cw = (i == n - 1) ? contentWidth - i * (w + gap) : w;
            place(items[static_cast<size_t>(i)], x, y, cw, h);
        }
        y += h + gap;
    };

    // 1.52: measure the wordmark plus the version chip + status chips. When the
    // chip row does not fit beside the wordmark, it wraps into rows under it
    // (all widths), so the title is never covered and nothing runs off the left.
    const bool adv = state.advanced;
    const bool narrow = contentWidth < S(scale, 600);
    const int rowH = S(scale, 30);

    int y = S(scale, 12);
    state.chipRowRect = RECT{ 0, 0, 0, 0 };
    int titleFull = S(scale, 160);
    int versionChip = 0;
    std::vector<int> chipWidths; // version chip first, then the status chips
    int chipGap = gap;
    {
        HDC dc = GetDC(hwnd);
        if (dc) {
            HGDIOBJ oldTitle = state.titleFont ? SelectObject(dc, state.titleFont) : nullptr;
            SIZE ts{};
            GetTextExtentPoint32W(dc, L"SPECTRE", 7, &ts);
            if (oldTitle) SelectObject(dc, oldTitle);
            titleFull = ts.cx + S(scale, 14) + S(scale, 14);
            HGDIOBJ oldFont = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
            SIZE vs{};
            const std::wstring vt = L"v" + toWide(versionString());
            GetTextExtentPoint32W(dc, vt.c_str(), static_cast<int>(vt.size()), &vs);
            if (oldFont) SelectObject(dc, oldFont);
            versionChip = vs.cx + S(scale, 18);
            const ChipLayout cl = measureChips(dc, state.bodyFont, statusChipsFor(state), scale);
            chipGap = cl.gap;
            chipWidths.push_back(versionChip);
            chipWidths.insert(chipWidths.end(), cl.widths.begin(), cl.widths.end());
            ReleaseDC(hwnd, dc);
        }
    }
    int chipsTotal = 0;
    for (size_t i = 0; i < chipWidths.size(); ++i) {
        chipsTotal += chipWidths[i];
        if (i + 1 < chipWidths.size()) chipsTotal += chipGap;
    }
    const bool wrapChips = chipsTotal > contentWidth - titleFull - S(scale, 20);
    if (!wrapChips) {
        const int titleWidth = contentWidth - chipsTotal - S(scale, 14) - S(scale, 12);
        state.titleRect = RECT{ left, y, left + titleWidth + S(scale, 14), y + S(scale, 34) };
        place(state.title, left + S(scale, 14), y, titleWidth, S(scale, 34));
        y += S(scale, 40);
    } else {
        state.titleRect = RECT{ left, y, left + contentWidth, y + S(scale, 34) };
        place(state.title, left + S(scale, 14), y, contentWidth - S(scale, 14), S(scale, 34));
        y += S(scale, 40);
        const int rows = guiChipRows(chipWidths, chipGap, contentWidth);
        const int chipH = S(scale, 24);
        const int rowGap = S(scale, 6);
        const int chipsH = rows * chipH + (rows > 0 ? rows - 1 : 0) * rowGap;
        state.chipRowRect = RECT{ left, y, left + contentWidth, y + chipsH };
        y += chipsH + S(scale, 10);
    }

    // profile row + display pills (wrap on narrow widths so nothing overlaps)
    if (narrow) {
        state.profileLabelRect = RECT{ left, y, left + S(scale, 56), y + rowH };
        place(state.profileLabel, left, y + S(scale, 2), S(scale, 56), rowH);
        place(state.profile, left + S(scale, 60), y, contentWidth - S(scale, 60), S(scale, 26));
        y += S(scale, 40);
        // 1.55: four display pills in two rows of two (Accent + RGB, Theme + Mode)
        // so none of them is squeezed at 390 px.
        const int w2 = (contentWidth - gap) / 2;
        place(state.btnAccent, left, y, w2, S(scale, 28));
        place(state.btnRgb, left + w2 + gap, y, contentWidth - w2 - gap, S(scale, 28));
        y += S(scale, 28) + S(scale, 6);
        place(state.btnTheme, left, y, w2, S(scale, 28));
        place(state.btnMode, left + w2 + gap, y, contentWidth - w2 - gap, S(scale, 28));
        y += S(scale, 28) + S(scale, 8);
    } else {
        const int modeW = S(scale, 158);
        const int rgbW = S(scale, 92);
        const int themeW = S(scale, 118);
        const int accentW = S(scale, 140);
        state.profileLabelRect = RECT{ left, y, left + S(scale, 56), y + rowH };
        place(state.profileLabel, left, y + S(scale, 2), S(scale, 56), rowH);
        place(state.profile, left + S(scale, 60), y,
            contentWidth - S(scale, 60) - modeW - rgbW - themeW - accentW - gap * 4, S(scale, 26));
        place(state.btnAccent, left + contentWidth - modeW - gap - rgbW - gap - themeW - gap - accentW, y + S(scale, 1), accentW, S(scale, 28));
        place(state.btnRgb, left + contentWidth - modeW - gap - rgbW - gap - themeW, y + S(scale, 1), rgbW, S(scale, 28));
        place(state.btnTheme, left + contentWidth - modeW - gap - themeW, y + S(scale, 1), themeW, S(scale, 28));
        place(state.btnMode, left + contentWidth - modeW, y + S(scale, 1), modeW, S(scale, 28));
        y += S(scale, 40);
    }
    // preset pills row is painted in drawChips; keep 8 px below for the sliding bar
    state.pillRowRect = RECT{ left, y, left + contentWidth, y + S(scale, 26) };
    y += S(scale, 36);

    if (!adv) {
        hide(state.dryRun); hide(state.btnRefresh); hide(state.btnUpdate); hide(state.btnCopyLog); hide(state.btnReport);
        hide(state.btnMasked);
        hide(state.btnSaveLog); hide(state.btnSaveReport); hide(state.btnElevate);
        hide(state.rotateToggle); hide(state.rotateHours); hide(state.btnRotateNow); hide(state.rotateStatus);
        hide(state.btnVerifyNow); hide(state.verifyStatus); hide(state.btnExportCsv); hide(state.btnDoctor); hide(state.btnStream);
        hide(state.slotCombo); hide(state.btnSlotSave); hide(state.btnSlotRestore); hide(state.btnSlotDelete); hide(state.slotStatus);

        place(state.summary, left, y, contentWidth, S(scale, 64));
        y += S(scale, 64) + S(scale, 12);

        if (narrow) {
            place(state.btnSpoof, left, y, contentWidth, S(scale, 42));
            y += S(scale, 42) + gap;
            row({ state.btnPreview, state.btnRestore }, y, S(scale, 34));
            row({ state.btnClean, state.btnExit }, y, S(scale, 32));
            if (state.updateAvailable) {
                place(state.btnUpdateApply, left, y, contentWidth, S(scale, 32));
                y += S(scale, 32) + gap;
            } else {
                place(state.btnUpdateApply, 0, 0, 0, 0);
            }
        } else {
            const int w4 = (contentWidth - gap * 3) / 4;
            place(state.btnSpoof, left, y, w4, S(scale, 40));
            place(state.btnPreview, left + (w4 + gap), y, w4, S(scale, 40));
            place(state.btnRestore, left + (w4 + gap) * 2, y, w4, S(scale, 40));
            place(state.btnClean, left + (w4 + gap) * 3, y, contentWidth - (w4 + gap) * 3, S(scale, 40));
            y += S(scale, 40) + S(scale, 12);
            const int closeW = S(scale, 110);
            place(state.btnExit, left + contentWidth - closeW, y, closeW, S(scale, 28));
            int hintRight = left + contentWidth - closeW - gap;
            if (state.updateAvailable) {
                const int updW = S(scale, 180);
                place(state.btnUpdateApply, hintRight - updW, y, updW, S(scale, 28));
                hintRight -= updW + gap;
            } else {
                place(state.btnUpdateApply, 0, 0, 0, 0);
            }
            state.hint = L"ready - pick a profile, then Spoof now";
            state.hintRect = RECT{ left, y, hintRight, y + S(scale, 28) };
            y += S(scale, 28) + S(scale, 12);
        }
    } else {
        place(state.dryRun, left, y, contentWidth, S(scale, 26));
        y += S(scale, 30);
        place(state.summary, left, y, contentWidth, S(scale, 64));
        y += S(scale, 64) + S(scale, 10);

        caption(L"Actions", y);
        if (narrow) {
            place(state.btnSpoof, left, y, contentWidth, S(scale, 38));
            y += S(scale, 38) + gap;
            row({ state.btnPreview, state.btnRestore }, y, S(scale, 32));
            row({ state.btnClean, state.btnRefresh }, y, S(scale, 32));
            place(state.btnUpdate, left, y, contentWidth, S(scale, 32));
            y += S(scale, 32) + gap;
            if (state.updateAvailable) {
                place(state.btnUpdateApply, left, y, contentWidth, S(scale, 32));
                y += S(scale, 32) + gap;
            } else {
                place(state.btnUpdateApply, 0, 0, 0, 0);
            }
            place(state.btnElevate, left, y, contentWidth, S(scale, 32));
            y += S(scale, 32) + gap;
            // 1.57: log/copy/save buttons in rows of two, Close next to Save report.
            row({ state.btnCopyLog, state.btnReport }, y, S(scale, 30));
            row({ state.btnMasked, state.btnSaveLog }, y, S(scale, 30));
            row({ state.btnSaveReport, state.btnExit }, y, S(scale, 30));
            y += S(scale, 30) + gap;
        } else {
            const int w4 = (contentWidth - gap * 3) / 4;
            place(state.btnSpoof, left, y, w4, S(scale, 34));
            place(state.btnPreview, left + (w4 + gap), y, w4, S(scale, 34));
            place(state.btnRestore, left + (w4 + gap) * 2, y, w4, S(scale, 34));
            place(state.btnClean, left + (w4 + gap) * 3, y, contentWidth - (w4 + gap) * 3, S(scale, 34));
            y += S(scale, 34) + gap;
            if (state.updateAvailable) row({ state.btnRefresh, state.btnUpdate, state.btnUpdateApply, state.btnElevate }, y, S(scale, 30));
            else row({ state.btnRefresh, state.btnUpdate, state.btnElevate }, y, S(scale, 30));
            row({ state.btnCopyLog, state.btnReport, state.btnMasked, state.btnSaveLog, state.btnSaveReport, state.btnExit }, y, S(scale, 28));
        }
        y += S(scale, 2);

        caption(L"Auto-rotate identity", y);
        if (narrow) {
            place(state.rotateToggle, left, y, contentWidth, S(scale, 26));
            y += S(scale, 40);
            place(state.rotateHours, left, y, S(scale, 120), S(scale, 26));
            place(state.btnRotateNow, left + S(scale, 128), y, contentWidth - S(scale, 128), S(scale, 26));
            y += S(scale, 40);
        } else {
            place(state.rotateToggle, left, y, S(scale, 180), S(scale, 26));
            place(state.rotateHours, left + S(scale, 188), y, S(scale, 104), S(scale, 26));
            place(state.btnRotateNow, left + S(scale, 300), y, contentWidth - S(scale, 300), S(scale, 26));
            y += S(scale, 40);
        }
        place(state.rotateStatus, left, y, contentWidth, S(scale, 18));
        y += S(scale, 26);

        caption(L"Drift check", y);
        if (narrow) {
            place(state.btnVerifyNow, left, y, S(scale, 150), S(scale, 26));
            place(state.btnExportCsv, left + S(scale, 158), y, contentWidth - S(scale, 158), S(scale, 26));
            y += S(scale, 30);
            place(state.btnDoctor, left, y, S(scale, 150), S(scale, 26));
            y += S(scale, 30);
            place(state.btnStream, left, y, contentWidth, S(scale, 26));
            y += S(scale, 30);
            place(state.verifyStatus, left, y, contentWidth, S(scale, 22));
            y += S(scale, 28);
        } else {
            const int exportW = S(scale, 170);
            const int doctorW = S(scale, 150);
            place(state.btnVerifyNow, left, y, S(scale, 150), S(scale, 26));
            place(state.btnExportCsv, left + contentWidth - exportW, y, exportW, S(scale, 26));
            place(state.verifyStatus, left + S(scale, 158), y, contentWidth - S(scale, 158) - exportW - gap, S(scale, 26));
            y += S(scale, 32);
            place(state.btnDoctor, left, y, doctorW, S(scale, 26));
            {
                const int streamW = contentWidth - doctorW - gap;
                place(state.btnStream, left + doctorW + gap, y, streamW > S(scale, 300) ? S(scale, 300) : streamW, S(scale, 26));
            }
            y += S(scale, 30);
        }

        caption(L"Backup slots", y);
        if (narrow) {
            place(state.slotCombo, left, y, contentWidth, S(scale, 26));
            y += S(scale, 40);
            row({ state.btnSlotSave, state.btnSlotRestore, state.btnSlotDelete }, y, S(scale, 26));
            y += S(scale, 6);
        } else {
            place(state.slotCombo, left, y, S(scale, 170), S(scale, 26));
            const int slotX = left + S(scale, 178);
            const int slotW = (contentWidth - S(scale, 178) - gap * 2) / 3;
            place(state.btnSlotSave, slotX, y, slotW, S(scale, 26));
            place(state.btnSlotRestore, slotX + slotW + gap, y, slotW, S(scale, 26));
            place(state.btnSlotDelete, slotX + (slotW + gap) * 2, y, contentWidth - S(scale, 178) - (slotW + gap) * 2, S(scale, 26));
            y += S(scale, 40);
        }
        place(state.slotStatus, left, y, contentWidth, S(scale, 18));
        y += S(scale, 26);
    }

    // Output caption + log box
    state.logCaptionRect = RECT{ left, y, left + contentWidth, y + S(scale, 16) };
    state.captions.push_back({ state.logCaptionRect, L"Output" });
    y += S(scale, 22);
    const int logY = y;
    int logH = height - logY - S(scale, 14);
    if (logH < S(scale, 80)) logH = S(scale, 80);
    {
        int lineH = state.logLineHeight;
        if (lineH <= 0) {
            HDC dc = GetDC(nullptr);
            if (dc) {
                HGDIOBJ oldFont = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
                TEXTMETRICW tm{};
                if (GetTextMetricsW(dc, &tm)) lineH = static_cast<int>(tm.tmHeight + tm.tmExternalLeading);
                if (oldFont) SelectObject(dc, oldFont);
                ReleaseDC(nullptr, dc);
            }
        }
        if (lineH > 0 && logH > lineH) logH -= logH % lineH;
    }
    state.logRect = RECT{ left, logY, left + contentWidth, logY + logH };
    place(state.log, left, logY, contentWidth, logH);
    if (state.log) {
        wchar_t className[32]{};
        GetClassNameW(state.log, className, static_cast<int>(sizeof(className) / sizeof(className[0])));
        if (std::wcscmp(className, MSFTEDIT_CLASS) == 0) {
            RECT textRect{ S(scale, 8), 0, contentWidth - S(scale, 8), logH };
            if (textRect.right > textRect.left && textRect.bottom > textRect.top) {
                SendMessageW(state.log, EM_SETRECT, 0, reinterpret_cast<LPARAM>(&textRect));
            }
            scrollLogToEnd(state.log);
        }
    }
    InvalidateRect(hwnd, nullptr, FALSE);
}

} // namespace

std::string guiTitle()
{
    return std::string("spectre");
}

// 1.29: eased progress for the 120-220 ms transitions. 0 before start, 1 at
// duration, ease-out cubic between. durationMs 0 means instant (reduce-motion).
double guiAnimProgress(unsigned long long startMs, unsigned long long nowMs, unsigned int durationMs)
{
    if (durationMs == 0) return 1.0;
    if (nowMs <= startMs) return 0.0;
    const double t = static_cast<double>(nowMs - startMs) / static_cast<double>(durationMs);
    if (t >= 1.0) return 1.0;
    const double inv = 1.0 - t;
    return 1.0 - inv * inv * inv;
}

// 1.52: rows needed when items wrap left to right inside maxWidth. The version
// chip is first; items keep their order so drawChips and layout agree. Pure.
int guiChipRows(const std::vector<int>& widths, int gap, int maxWidth)
{
    if (widths.empty()) return 0;
    if (maxWidth <= 0) return 1;
    int rows = 1;
    int x = 0;
    for (size_t i = 0; i < widths.size(); ++i) {
        const int w = widths[i];
        if (x > 0 && x + w > maxWidth) {
            ++rows;
            x = 0;
        }
        x += w + gap;
    }
    return rows;
}

std::vector<std::string> guiRenderNames(const std::string& version)
{
    const std::string base = "spectre-" + version + "-";
    return {
        base + "1440x900-simple.bmp",
        base + "1920x1080-advanced.bmp",
        base + "390x844-simple.bmp",
        base + "390x844-advanced.bmp",
        base + "1440x900-simple-rgb2.bmp",
        base + "1440x900-simple-accent.bmp",
    };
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
    out += "  caches=";
    out += options.cleanCaches ? "on" : "off";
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

int guiLogTone(const std::string& line)
{
    auto starts = [&line](const char* prefix) { return line.rfind(prefix, 0) == 0; };
    if (starts("[!]") || starts("  !")) return GuiToneDanger;
    if (starts("[dry run]") || starts("[update]")) return GuiToneWarning;
    if (starts("[rotate]") || starts("[slots]")) return GuiToneAccent;
    if (starts("[i]") || starts("  .")) return GuiToneMuted;
    if (starts("  +")) return GuiToneSuccess;
    return GuiToneText;
}

std::vector<int> guiControlIds()
{
    return {
        kIdProfile, kIdDryRun, kIdSpoof, kIdClean, kIdRestore, kIdRefresh, kIdExit,
        kIdLog, kIdSummary, kIdAdmin, kIdUpdate, kIdElevate, kIdCopyLog, kIdReport, kIdMaskedIds, kIdSaveLog, kIdSaveReport,
        kIdPreview, kIdUpdateApply, kIdTitle, kIdProfileLabel, kIdMode, kIdRgb, kIdTheme,
        kIdRotateToggle, kIdRotateHours, kIdRotateNow, kIdRotateStatus,
        kIdVerifyNow, kIdVerifyStatus, kIdExportCsv, kIdDoctor, kIdStream, kIdAccent,
        kIdSlotCombo, kIdSlotSave, kIdSlotRestore, kIdSlotDelete, kIdSlotStatus
    };
}

std::vector<GuiChip> guiStatusChips(bool admin, bool backupExists)
{
    return {
        GuiChip{ admin ? "elevated: yes" : "elevated: no", admin ? GuiToneSuccess : GuiToneDanger },
        GuiChip{ backupExists ? "backup: present" : "backup: none", backupExists ? GuiToneSuccess : GuiToneMuted },
        // 1.39: live history summary rides as a fourth chip (muted until runs exist).
        GuiChip{ [] {
            std::ifstream in(widen(spoofHistoryPath()));
            std::vector<SpoofHistoryEntry> entries;
            if (in) {
                std::stringstream buf;
                buf << in.rdbuf();
                entries = parseSpoofHistory(buf.str());
            }
            return historySummaryLine(entries);
        }(), GuiToneMuted }
    };
}


std::string guiModeLabel(bool advanced)
{
    return advanced ? "Mode: Advanced" : "Mode: Simple";
}

bool guiParseMode(const std::string& text)
{
    return text == "advanced" || text == "Advanced";
}

std::string guiRgbLabel(bool on)
{
    return on ? "RGB: on" : "RGB: off";
}

bool guiParseRgb(const std::string& text)
{
    return text == "rgb" || text == "RGB" || text == "on";
}

// 1.18: HSV-ish hue wheel -> RGB 0..255 (same math as nf::hueRgb in nightfall).
// phase wraps every 1.0 (0 = red, 0.33 = green, 0.66 = blue).
void guiHueToRgb(double phase, int& r, int& g, int& b, float saturation, float value)
{
    double wrapped = phase - std::floor(phase);
    if (wrapped < 0.0) wrapped += 1.0;
    if (saturation < 0.f) saturation = 0.f;
    if (saturation > 1.f) saturation = 1.f;
    if (value < 0.f) value = 0.f;
    if (value > 1.f) value = 1.f;
    const float c = value * saturation;
    const float hp = static_cast<float>(wrapped) * 6.f;
    const float x = c * (1.f - std::fabs(std::fmod(hp, 2.f) - 1.f));
    const float m = value - c;
    float rf = 0.f, gf = 0.f, bf = 0.f;
    switch (static_cast<int>(hp) % 6) {
    case 0: rf = c; gf = x; break;
    case 1: rf = x; gf = c; break;
    case 2: gf = c; bf = x; break;
    case 3: gf = x; bf = c; break;
    case 4: rf = x; bf = c; break;
    default: rf = c; bf = x; break;
    }
    r = static_cast<int>((rf + m) * 255.f + 0.5f);
    g = static_cast<int>((gf + m) * 255.f + 0.5f);
    b = static_cast<int>((bf + m) * 255.f + 0.5f);
}

std::string guiThemeLabel(bool glass)
{
    return glass ? "Theme: Glass" : "Theme: Classic";
}

bool guiParseTheme(const std::string& text)
{
    return text != "classic"; // default glass; explicit "classic" only opts out
}

// 1.53: stream-proof window hiding. Hidden from screen capture only when the
// user turns it on; every other value (and old ui.txt files) keeps it visible.
// 1.54: plain-text bug report for the "Copy report" button. Stable lines:
// version + mode, display flags, chips state, then the last maxLines log lines.
std::string guiReportText(const std::string& version, bool advanced, bool rgb, bool stream,
    const std::string& theme, bool elevated, bool backup, const std::vector<std::string>& logLines,
    size_t maxLines)
{
    std::string out;
    out += "Spectre HWID report\n";
    out += "version " + (version.empty() ? std::string("?") : version) + " · " + (advanced ? "advanced" : "simple") + "\n";
    out += std::string("theme ") + (theme.empty() ? "glass" : theme) + " · " + (rgb ? "RGB on" : "RGB off")
        + " · " + (stream ? "stream hidden" : "stream visible") + "\n";
    out += std::string("elevated: ") + (elevated ? "yes" : "no") + " · " + (backup ? "backup: present" : "backup: none") + "\n";
    std::vector<std::string> tail;
    for (const std::string& line : logLines) {
        if (line.empty()) continue;
        tail.push_back(line);
    }
    const size_t keep = maxLines == 0 ? 0 : (tail.size() > maxLines ? maxLines : tail.size());
    if (keep > 0) {
        out += "last log (" + std::to_string(keep) + " of " + std::to_string(tail.size()) + "):\n";
        for (size_t i = tail.size() - keep; i < tail.size(); ++i) out += "  " + tail[i] + "\n";
    } else {
        out += "last log: empty\n";
    }
    return out;
}

// 1.57: file name and full path for the "Save report" button. The stamp is
// the local timestamp (YYYYMMDD-HHMMSS); anything outside letters, digits,
// dash and underscore is dropped or folded to a dash so a stamp can never
// add a path separator or "..". An empty or fully rejected stamp falls back
// to the plain name. Pure, tested.
std::string guiReportFileName(const std::string& stamp)
{
    std::string clean;
    for (char ch : stamp) {
        if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '-' || ch == '_') clean += ch;
        else if (ch == ' ' || ch == ':' || ch == '.') clean += '-';
    }
    while (!clean.empty() && (clean.front() == '-' || clean.front() == '_')) clean.erase(clean.begin());
    while (!clean.empty() && (clean.back() == '-' || clean.back() == '_')) clean.pop_back();
    if (clean.empty()) return "spectre-report.txt";
    return "spectre-report-" + clean + ".txt";
}

std::string guiReportSavePath(const std::string& dir, const std::string& stamp)
{
    const std::string name = guiReportFileName(stamp);
    if (dir.empty()) return name;
    const char last = dir.back();
    if (last == '\\' || last == '/') return dir + name;
    return dir + "\\" + name;
}

// 1.56: masked hardware ids. Only enough characters stay visible to tell two
// machines apart; the rest become a bullet so a screenshot or bug report never
// carries a full serial. Non-ASCII bytes fold to '?'.
std::string guiMaskId(const std::string& value)
{
    static const char* kMask = "\xE2\x80\xA2"; // U+2022 bullet
    std::vector<std::pair<char, bool>> chars; // kept character + is alphanumeric
    size_t n = 0;
    for (unsigned char ch : value) {
        const bool alnum = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        if (alnum) { chars.push_back({ static_cast<char>(ch), true }); ++n; }
        else if (ch >= 0x20 && ch < 0x7F) chars.push_back({ static_cast<char>(ch), false });
        else chars.push_back({ '?', false });
    }
    size_t head = 0, tail = 0;
    if (n >= 9) { head = 4; tail = 4; }
    else if (n >= 5) { head = 2; tail = 2; }
    else if (n >= 3) { head = 1; tail = 0; } // tiny ids: 1 or 2 characters hide whole
    std::string out;
    out.reserve(chars.size() * 2);
    size_t ordinal = 0;
    for (const auto& c : chars) {
        if (!c.second) { out += c.first; continue; }
        const bool visible = ordinal < head || (tail > 0 && ordinal >= n - tail);
        out += visible ? std::string(1, c.first) : std::string(kMask);
        ++ordinal;
    }
    return out;
}

namespace {
bool maskedIdWanted(const AuditEntry& entry)
{
    if (entry.value.empty()) return false;
    const std::string& label = entry.label;
    if (label == "Hostname") return true;
    if (label.rfind("Volume ", 0) == 0) return true;
    if (label == "smbios System UUID" || label == "smbios System serial"
        || label == "smbios Baseboard serial" || label == "smbios Chassis serial"
        || label == "smbios Memory serial") return true;
    return label == "registry MachineGuid" || label == "registry HwProfileGuid"
        || label == "registry ProductId" || label == "registry Setup Pid"
        || label == "registry SQM MachineId" || label == "registry SusClientId"
        || label == "registry ComputerHardwareId";
}
} // namespace

std::string guiMaskedIdsText(const std::string& version, const std::vector<AuditEntry>& entries)
{
    std::string out;
    out += "Spectre HWID masked ids\n";
    out += "version " + (version.empty() ? std::string("?") : version) + "\n";
    int kept = 0;
    for (const AuditEntry& entry : entries) {
        if (!maskedIdWanted(entry)) continue;
        if (kept >= 24) break;
        out += entry.label + (entry.label.empty() || entry.label.back() == ':' ? " " : ": ") + guiMaskId(entry.value) + "\n";
        ++kept;
    }
    if (kept == 0) out += "no ids found\n";
    return out;
}

std::string guiStreamLabel(bool on)
{
    return on ? "Stream: hidden" : "Stream: visible";
}

bool guiParseStream(const std::string& text)
{
    return text == "stream" || text == "hidden" || text == "on";
}

// 1.55: fixed accent presets. Mint is the brand accent; the others give a
// steady alternative when the RGB cycle is off.
int guiAccentCount()
{
    return 4;
}

std::string guiAccentName(int index)
{
    switch (((index % guiAccentCount()) + guiAccentCount()) % guiAccentCount()) {
    case 1: return "cyan";
    case 2: return "amber";
    case 3: return "violet";
    default: return "mint";
    }
}

std::string guiAccentLabel(int index)
{
    return "Accent: " + guiAccentName(index);
}

int guiNextAccent(int index)
{
    return (((index + 1) % guiAccentCount()) + guiAccentCount()) % guiAccentCount();
}

bool guiParseAccent(const std::string& text, int& index)
{
    for (int i = 0; i < guiAccentCount(); ++i) {
        if (text == guiAccentName(i)) { index = i; return true; }
    }
    return false;
}

void guiAccentColor(int index, int& r, int& g, int& b)
{
    switch (((index % guiAccentCount()) + guiAccentCount()) % guiAccentCount()) {
    case 1: r = 0x38; g = 0xBD; b = 0xF8; break; // cyan   #38BDF8
    case 2: r = 0xFB; g = 0xBF; b = 0x24; break; // amber  #FBBF24
    case 3: r = 0xA7; g = 0x8B; b = 0xFA; break; // violet #A78BFA
    default: r = 0x3D; g = 0xDC; b = 0x97; break; // mint   #3DDC97
    }
}

// 1.21: animated glass backdrop. Two soft purple/blue lights drift across a dark
// base; x/y/phase in 0..1. Pure and deterministic.
void guiBackdropAt(double x, double y, double phase, int& r, int& g, int& b)
{
    auto smooth = [](double v) { return v < 0.0 ? 0.0 : (v > 1.0 ? 1.0 : v * v * (3.0 - 2.0 * v)); };
    const double px = x * 2.0 - 1.0;
    const double py = y * 2.0 - 1.0;
    const double a1 = 0.5 + 0.5 * std::sin(phase * 6.283185307179586);
    const double a2 = 0.5 + 0.5 * std::cos(phase * 6.283185307179586);
    const double cx1 = -0.60 + 0.30 * a1, cy1 = -0.55 + 0.20 * a2;
    const double cx2 = 0.55 - 0.25 * a2, cy2 = 0.45 - 0.15 * a1;
    const double d1 = std::sqrt((px - cx1) * (px - cx1) + (py - cy1) * (py - cy1));
    const double d2 = std::sqrt((px - cx2) * (px - cx2) + (py - cy2) * (py - cy2));
    const double l1 = smooth(1.0 - d1 * 0.85);
    const double l2 = smooth(1.0 - d2 * 0.85);
    const double baseR = 9.0, baseG = 11.0, baseB = 16.0;
    const double light1R = 8.0, light1G = 58.0, light1B = 44.0;   // mint glow, top left
    const double light2R = 8.0, light2G = 26.0, light2B = 48.0;   // cold steel, bottom right
    r = static_cast<int>(baseR + light1R * l1 + light2R * l2);
    g = static_cast<int>(baseG + light1G * l1 + light2G * l2);
    b = static_cast<int>(baseB + light1B * l1 + light2B * l2);
    if (r > 255) r = 255; if (g > 255) g = 255; if (b > 255) b = 255;
    if (r < 0) r = 0; if (g < 0) g = 0; if (b < 0) b = 0;
}

std::vector<GuiPill> guiPresetPills(const std::vector<ProfileEntry>& profiles, const std::string& selected)
{
    std::vector<GuiPill> pills;
    for (const ProfileEntry& entry : profiles) {
        if (entry.custom) continue; // built-in presets only
        GuiPill pill;
        pill.label = entry.name;
        if (!pill.label.empty()) pill.label[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(pill.label[0])));
        pill.profile = entry.name;
        pill.active = !selected.empty() && selected == entry.name;
        pills.push_back(pill);
    }
    return pills;
}

// 1.24: headless GUI capture. The real window is created off-screen (never on
// the user's desktop), laid out at each width, and painted with PrintWindow to
// a 32-bit BMP. No input, no focus change, the window never appears on screen.
bool saveBmp32(const std::string& path, HDC dc, HBITMAP bmp, int w, int h)
{
    BITMAPFILEHEADER fh{};
    BITMAPINFOHEADER ih{};
    ih.biSize = sizeof(ih);
    ih.biWidth = w;
    ih.biHeight = -h; // top-down
    ih.biPlanes = 1;
    ih.biBitCount = 32;
    ih.biCompression = BI_RGB;
    ih.biSizeImage = static_cast<DWORD>(w * h * 4);
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(fh) + sizeof(ih);
    fh.bfSize = fh.bfOffBits + ih.biSizeImage;
    HDC mem = CreateCompatibleDC(dc);
    HGDIOBJ old = SelectObject(mem, bmp);
    BITMAPINFO bi{};
    bi.bmiHeader = ih;
    std::vector<unsigned char> pixels(static_cast<size_t>(w) * h * 4);
    GetDIBits(mem, bmp, 0, static_cast<UINT>(h), pixels.data(), &bi, DIB_RGB_COLORS);
    SelectObject(mem, old);
    DeleteDC(mem);
    std::ofstream out(widen(path), std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(&fh), sizeof(fh));
    out.write(reinterpret_cast<const char*>(&ih), sizeof(ih));
    out.write(reinterpret_cast<const char*>(pixels.data()), static_cast<std::streamsize>(pixels.size()));
    return static_cast<bool>(out);
}

int renderGui(const std::string& dir)
{
    gRenderFreeSize = true; // 1.52: true 390 px captures
    SetProcessDPIAware();
    enableProcessDarkMode();
    for (int i = 0; i < BrCount; ++i) gBrush[i] = CreateSolidBrush(gColor[i]);
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    loadRichEdit();
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_ARROW));
    wc.hbrBackground = gBrush[BrWindow];
    wc.lpszClassName = L"SpectreGuiWindow";
    wc.style = CS_DBLCLKS;
    RegisterClassExW(&wc);
    const int dpi = systemDpi();
    RECT rc{ 0, 0, S(dpi, 560), S(dpi, 600) };
    adjustWindowRect(rc, kWindowStyle, dpi);
    HWND hwnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, wc.lpszClassName, toWide(guiTitle()).c_str(),
        kWindowStyle, -32000, -32000, rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    GuiState* state = stateOf(hwnd);
    if (state) {
        // Captures prove the default: RGB accent on (starting on the mint brand hue), Simple mode, single title.
        state->rgbCycle = true;
        gRgbCycle = true;
        state->advanced = false;
        state->allowAnim = false; // still frames: instant accent bar placement
        if (state->btnMode) SetWindowTextW(state->btnMode, toWide(guiModeLabel(false)).c_str());
        if (state->btnRgb) SetWindowTextW(state->btnRgb, toWide(guiRgbLabel(true)).c_str());
        state->accentIndex = 0;
        gAccentIndex = 0;
        if (state->btnAccent) SetWindowTextW(state->btnAccent, toWide(guiAccentLabel(0)).c_str());
        if (state->btnTheme) SetWindowTextW(state->btnTheme, toWide(guiThemeLabel(true)).c_str());
        // 1.53: captures stay visible: stream-proof is off in the render pass.
        state->streamProof = false;
        gStreamProof = false;
        SetWindowDisplayAffinity(hwnd, 0);
        if (state->btnStream) SetWindowTextW(state->btnStream, toWide(guiStreamLabel(false)).c_str());
        applyAccentCycle(0);
        appendLog(state->log, "[i] spectre " + std::string(versionString()) + " ready - Windows 11 24H2");
        appendLog(state->log, "[i] backup verified 4f2a91c0e3b1.. - 34 registry, 1 boot sector");
        appendLog(state->log, "[spoof] profile full");
        for (int i = 0; i < 6; ++i) appendLog(state->log, "  + applied hardware identity " + std::to_string(i + 1));
        for (int i = 0; i < 3; ++i) appendLog(state->log, "  . skipped network adapter " + std::to_string(i + 1) + " (virtual)");
        appendLog(state->log, "[i] original values saved to C:\\ProgramData\\Spectre\\backup.json");
        updateSummaryAndControls(hwnd, *state);
    }
    // 1.52: file names carry the real version (guiRenderNames).
    const std::vector<std::string> names = guiRenderNames(versionString());
    struct Shot { int w; int h; int nameIndex; bool advanced; unsigned long long accelMs; };
    const Shot shots[] = {
        { 1440, 900, 0, false, 0 },
        { 1920, 1080, 1, true, 0 },
        { 390, 844, 2, false, 0 },
        { 390, 844, 3, true, 0 },
        // same window 6 s later: the accent hue has moved on (RGB cycling is real)
        { 1440, 900, 4, false, 6000 },
        // 1.55: fixed accent preset (RGB off): the Accent: cyan pill is selected
        { 1440, 900, 5, false, 0 },
    };
    for (const Shot& shot : shots) {
        if (state) {
            state->advanced = shot.advanced;
            // 1.55: last shot switches RGB off and applies the cyan preset.
            if (shot.nameIndex == 5) {
                state->rgbCycle = false;
                gRgbCycle = false;
                state->accentIndex = 1;
                gAccentIndex = 1;
                applyAccentPreset(1);
                if (state->btnRgb) SetWindowTextW(state->btnRgb, toWide(guiRgbLabel(false)).c_str());
                if (state->btnAccent) SetWindowTextW(state->btnAccent, toWide(guiAccentLabel(1)).c_str());
            } else if (shot.accelMs) {
                applyAccentCycle(shot.accelMs);
            }
            if (state->btnMode) SetWindowTextW(state->btnMode, toWide(guiModeLabel(shot.advanced)).c_str());
            updateSummaryAndControls(hwnd, *state);
        }
        RECT wr{ 0, 0, S(dpi, shot.w), S(dpi, shot.h) };
        adjustWindowRect(wr, kWindowStyle, dpi);
        SetWindowPos(hwnd, nullptr, -32000, -32000, wr.right - wr.left, wr.bottom - wr.top, SWP_NOZORDER | SWP_NOACTIVATE);
        MSG pump{};
        while (PeekMessageW(&pump, nullptr, 0, 0, PM_REMOVE)) { TranslateMessage(&pump); DispatchMessageW(&pump); }
        RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
        RECT client{};
        GetClientRect(hwnd, &client);
        const int cw = client.right - client.left, ch = client.bottom - client.top;
        if (cw <= 0 || ch <= 0) continue;
        HDC screen = GetDC(nullptr);
        HDC mem = CreateCompatibleDC(screen);
        HBITMAP bmp = CreateCompatibleBitmap(screen, cw, ch);
        HGDIOBJ old = SelectObject(mem, bmp);
        // 1.52: PW_RENDERFULLCONTENT draws the RichEdit log at the wrong offset and
        // its text bleeds over labels above the box. Capture the window with the
        // log control hidden, then paint the visible log tail into its rect in the
        // bitmap (clean, clipped, identical in every capture).
        const bool paintLog = state && state->log && state->logRect.right > state->logRect.left;
        if (paintLog) ShowWindow(state->log, SW_HIDE);
        // 1.55: give owner-draw pills more time to finish their WM_DRAWITEM paint
        // after a resize (two pill rows at 390 px need a few extra frames).
        for (int settle = 0; settle < 10; ++settle) {
            MSG m2{};
            while (PeekMessageW(&m2, nullptr, 0, 0, PM_REMOVE)) { TranslateMessage(&m2); DispatchMessageW(&m2); }
            Sleep(30);
        }
        PrintWindow(hwnd, mem, 2 /* PW_RENDERFULLCONTENT */);
        if (paintLog) {
            const RECT lr = state->logRect;
            const int saved = SaveDC(mem);
            IntersectClipRect(mem, lr.left, lr.top, lr.right, lr.bottom);
            FillRect(mem, &lr, gBrush[BrInput]);
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            const int got = GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(got > 0 ? got : 0));
            HGDIOBJ oldFont = state->bodyFont ? SelectObject(mem, state->bodyFont) : nullptr;
            int lineH = state->logLineHeight;
            if (lineH <= 0) {
                TEXTMETRICW tm{};
                if (GetTextMetricsW(mem, &tm)) lineH = static_cast<int>(tm.tmHeight + tm.tmExternalLeading);
            }
            if (lineH < 1) lineH = S(state->dpi, 16);
            const int padX = S(state->dpi, 8), padY = S(state->dpi, 4);
            const int availH = (lr.bottom - lr.top) - padY * 2;
            int maxLines = availH / lineH;
            if (maxLines < 1) maxLines = 1;
            // keep the last complete lines (the live log is scrolled to the end)
            std::vector<std::wstring> lines;
            size_t start = 0;
            while (start <= text.size()) {
                size_t nl = text.find(L'\n', start);
                if (nl == std::wstring::npos) nl = text.size();
                std::wstring line = text.substr(start, nl - start);
                if (!line.empty() && line.back() == L'\r') line.pop_back();
                lines.push_back(line);
                if (nl == text.size()) break;
                start = nl + 1;
            }
            while (static_cast<int>(lines.size()) > maxLines) lines.erase(lines.begin());
            SetBkMode(mem, TRANSPARENT);
            SetTextColor(mem, gColor[BrText]);
            int ty = lr.top + padY;
            for (const std::wstring& line : lines) {
                RECT tr{ lr.left + padX, ty, lr.right - padX, ty + lineH };
                DrawTextW(mem, line.c_str(), static_cast<int>(line.size()), &tr,
                    DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
                ty += lineH;
            }
            if (oldFont) SelectObject(mem, oldFont);
            RestoreDC(mem, saved);
            RECT border = lr;
            InflateRect(&border, 1, 1);
            FrameRect(mem, &border, gBrush[BrHairline]);
            // logScrollHint: nothing else to redraw
            ShowWindow(state->log, SW_SHOW);
        }
        SelectObject(mem, old);
        const std::string out = dir + "\\" + names[static_cast<size_t>(shot.nameIndex)];
        if (saveBmp32(out, screen, bmp, cw, ch)) std::printf("[gui] wrote %s (%dx%d)\n", out.c_str(), cw, ch);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
    }
    if (GuiState* st = stateOf(hwnd)) {
        unstyleCombo(st->profile);
        unstyleCombo(st->rotateHours);
        unstyleCombo(st->slotCombo);
    }
    DestroyWindow(hwnd);
    for (int i = 0; i < BrCount; ++i) { if (gBrush[i]) { DeleteObject(gBrush[i]); gBrush[i] = nullptr; } }
    return 0;
}

int runGui()
{
    spectre::recoverInterruptedUpdate(); // 1.64: heal an interrupted update swap
    SetProcessDPIAware();
    enableProcessDarkMode();
    for (int i = 0; i < BrCount; ++i) gBrush[i] = CreateSolidBrush(gColor[i]);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    // 1.7: load the RichEdit 4.1 support before the window is created, so the log
    // box can colour each line by guiLogTone. Falls back to plain EDIT otherwise.
    loadRichEdit();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_ARROW));
    wc.hbrBackground = gBrush[BrWindow];
    wc.lpszClassName = L"SpectreGuiWindow";
    wc.style = CS_DBLCLKS;
    // The window itself is custom painted (no common-controls visual style), so
    // the classic class is registered first and the job of the dark mode is done
    // by the explicit palette; RegisterClassExW with the same name would fail
    // after RegisterClassW, which is harmless here.
    RegisterClassExW(&wc);

    const int dpi = systemDpi();
    RECT rc{ 0, 0, S(dpi, 560), S(dpi, 600) };
    adjustWindowRect(rc, kWindowStyle, dpi);
    const std::wstring title = toWide(guiTitle());
    HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName, title.c_str(), kWindowStyle,
        CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        nullptr, nullptr, wc.hInstance, nullptr);
    int result = 0;
    if (!hwnd) {
        result = 1;
    } else {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    for (int i = 0; i < BrCount; ++i) {
        if (gBrush[i]) {
            DeleteObject(gBrush[i]);
            gBrush[i] = nullptr;
        }
    }
    return result;
}

} // namespace spectre
