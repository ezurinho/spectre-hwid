#include "gui.hpp"

#include "agent.hpp"
#include "backup.hpp"
#include "consistency.hpp"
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
#include <initializer_list>
#include <string>
#include <memory>
#include <thread>
#include <vector>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "msimg32.lib")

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
constexpr int kIdRotateTask = 140; // 1.69: install / remove the Windows auto-rotate task
constexpr int kIdAllowSystem = 141; // 1.70: allow raw write to the running Windows volume
constexpr int kIdConsistency = 142; // 1.71: run the identity consistency check
constexpr int kIdTemporary = 143; // 1.74: restore the original IDs at the next logon
constexpr int kIdQuarantine = 144; // 1.87: clean moves files to quarantine instead of deleting
constexpr int kIdAllUsers = 145; // 1.87: clean file traces of other user profiles
constexpr int kIdUsbHistory = 146; // 1.89: clean old device history (USB, HID, Bluetooth)
constexpr int kIdRebootDelete = 147; // 1.89: delete locked traces on next reboot
constexpr int kIdEventLogs = 148; // 1.90: clear trace event logs
constexpr int kIdAgentRun = 149; // 1.99: repo agent cycle
constexpr int kIdAgentDryRun = 150; // 1.99: repo agent dry run
constexpr int kIdAgentStatus = 151; // 1.99: repo agent one-line status
constexpr int kIdSlotCombo = 126;
constexpr int kIdSlotSave = 127;
constexpr int kIdSlotRestore = 128;
constexpr int kIdSlotDelete = 129;
constexpr int kIdSlotStatus = 130;

constexpr UINT_PTR kHoverTimer = 1;
constexpr UINT kMsgUpdateChecked = WM_APP + 2; // 1.17: background update check finished (lParam = new UpdateInfo*)
constexpr UINT kMsgUpdateApplied = WM_APP + 3; // 1.68: background update install finished (lParam = new UpdateApplyResult*)

struct UpdateApplyResult {
    bool ok = false;
    std::string message;
};
constexpr DWORD kWindowStyle = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME | WS_CLIPCHILDREN;

// 1.7: dark palette matching the nightfall theme. 1.67: deeper ink base,
// raised surfaces for cards and buttons, and a faint tone for off switches.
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
    BrSurfaceRaised,
    BrHairlineStrong,
    BrFaint,
    BrSurfaceTop,
    BrSurfaceBottom,
    BrShadow,
    BrCount
};

COLORREF gColor[BrCount] = {
    RGB(0x06, 0x09, 0x0D), // window        #06090D ink
    RGB(0x0E, 0x14, 0x1C), // surface       #0E141C card
    RGB(0x08, 0x0C, 0x12), // input         #080C12
    RGB(0x1B, 0x25, 0x32), // hairline      #1B2532
    RGB(0xF1, 0xF5, 0xFA), // text          #F1F5FA
    RGB(0x8C, 0x99, 0xAB), // muted         #8C99AB
    RGB(0x3D, 0xDC, 0x97), // accent        #3DDC97 mint
    RGB(0x6B, 0xF0, 0xB8), // accent hover  #6BF0B8
    RGB(0x4A, 0xDE, 0x80), // success       #4ADE80
    RGB(0xFB, 0xBF, 0x24), // warning       #FBBF24
    RGB(0xF8, 0x71, 0x71), // danger        #F87171
    RGB(0x04, 0x14, 0x0D), // on accent
    RGB(0x12, 0x2C, 0x25), // accent subtle
    RGB(0x2E, 0x1A, 0x1C), // danger subtle
    RGB(0x1A, 0x24, 0x31), // surface hover
    RGB(0x12, 0x19, 0x23), // disabled fill
    RGB(0x22, 0x4A, 0x3B), // accent disabled
    RGB(0x56, 0x62, 0x74), // muted disabled
    RGB(0x34, 0x46, 0x5C), // border hover
    RGB(0x15, 0x1E, 0x2A), // surface raised
    RGB(0x2C, 0x3C, 0x50), // hairline strong
    RGB(0x5B, 0x68, 0x79), // faint
    RGB(0x12, 0x1A, 0x24), // surface top (card gradient)
    RGB(0x0C, 0x12, 0x19), // surface bottom (card gradient)
    RGB(0x03, 0x05, 0x08), // shadow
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
    HWND allowSystem = nullptr; // 1.70
    HWND temporary = nullptr; // 1.74
    HWND quarantine = nullptr; // 1.87
    HWND allUsers = nullptr; // 1.87
    HWND deviceHistory = nullptr; // 1.89: USB, HID and Bluetooth device history
    HWND rebootDelete = nullptr; // 1.89
    HWND eventLogs = nullptr; // 1.90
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
    HWND btnRotateTask = nullptr; // 1.69: install / remove the Windows task
    HWND btnVerifyNow = nullptr; // 1.28
    HWND verifyStatus = nullptr; // 1.28
    HWND btnExportCsv = nullptr; // 1.29
    HWND btnDoctor = nullptr; // 1.38
    HWND btnConsistency = nullptr; // 1.71
    // 1.99: repo agent panel (Advanced view).
    HWND btnAgentRun = nullptr;
    HWND btnAgentDryRun = nullptr;
    HWND agentStatus = nullptr;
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
    HFONT strongFont = nullptr; // 1.67: card titles and primary buttons
    HFONT smallFont = nullptr;  // 1.67: chips, captions, meta
    HFONT logFont = nullptr;    // 1.67: monospace log
    HFONT wordFont = nullptr;   // 1.67: monogram in the brand mark
    HFONT monoFont = nullptr;   // 1.72: timestamps, counts, version chip
    HFONT microFont = nullptr;  // 1.72: uppercase tracked section labels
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
    bool updateApplied = false; // 1.68: new exe is in place, waiting for a restart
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
    int hintTone = GuiToneMuted;
    double pillBarX = -1.0, pillBarFrom = -1.0, pillBarTo = -1.0;
    double pillBarW = -1.0, pillBarFromW = -1.0, pillBarToW = -1.0;
    unsigned long long pillBarStart = 0;
    // 1.73: Simple / Advanced switch in the header.
    RECT modeTrackRect{};
    RECT modeSegRects[2]{};
    int hoverModeSeg = -1;
    double modeBarX = -1.0, modeBarFrom = -1.0, modeBarTo = -1.0;
    double modeBarW = -1.0, modeBarFromW = -1.0, modeBarToW = -1.0;
    unsigned long long modeBarStart = 0;
    bool allowAnim = true;

    // 1.67: card layout, header/footer bands, scrolling and summary state.
    struct CardPaint {
        RECT rc{};
        std::wstring title;
        std::wstring meta;
        int metaTone = GuiToneMuted;
    };
    std::vector<CardPaint> cards;
    std::vector<RECT> cardDividers;
    RECT versionChipRect{};
    RECT brandMarkRect{};
    RECT headerRuleRect{};
    RECT chipArea{};
    bool chipsWrapped = false;
    int hoverRecentRow = -1;
    int hoverAnimId = 0;
    unsigned long long hoverAnimStart = 0;
    int headerBottom = 0;
    int footerTop = 0;
    int bodyTop = 0;
    int bodyBottom = 0;
    int contentHeight = 0;
    int scrollY = 0;
    int maxScroll = 0;
    bool scrollDragging = false;
    int scrollDragOffset = 0;
    bool hoverScroll = false;
    RECT scrollTrack{};
    RECT scrollThumb{};
    RECT footerNoteRect{};
    RECT footerLineRect{};
    int clientHeight = 0;
    int clientWidth = 0;
    RECT logStatusRect{};
    RECT outputCardRect{};
    RECT recentEmptyRect{};
    std::vector<RECT> recentRowRects;
    SpoofOptions summaryOptions;
    bool summaryHasProfile = false;
    bool summaryDry = false;
    bool summaryBackup = false;
    std::string summaryBackupPath;
    std::vector<SpoofHistoryEntry> recentRuns;
    bool demoRuns = false;
    std::vector<SpoofHistoryEntry> demoRunEntries;
    int slotCount = 0;
    bool logEmpty = true;
    int logLineCount = 0;
    bool restoreArmedShown = false;
    bool cleanArmedShown = false;
    unsigned long long activityTick = 0;
};

int S(int dpi, int px)
{
    return MulDiv(px, dpi, 96);
}

// 1.72: blend two colors for gradients, glows and hover fades. Pure, tested.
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

int CALLBACK fontEnumProc(const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM lp)
{
    if (lp) *reinterpret_cast<bool*>(lp) = true;
    return 0;
}

bool fontFamilyExists(const wchar_t* face)
{
    bool found = false;
    HDC dc = GetDC(nullptr);
    if (!dc) return false;
    LOGFONTW lf{};
    lf.lfCharSet = DEFAULT_CHARSET;
    lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    EnumFontFamiliesExW(dc, &lf, fontEnumProc, reinterpret_cast<LPARAM>(&found), 0);
    ReleaseDC(nullptr, dc);
    return found;
}

const wchar_t* logFaceName()
{
    static const bool cascadia = fontFamilyExists(L"Cascadia Mono");
    return cascadia ? L"Cascadia Mono" : L"Consolas";
}

void createFonts(GuiState& state)
{
    auto destroy = [](HFONT& font) {
        if (font) {
            DeleteObject(font);
            font = nullptr;
        }
    };
    destroy(state.bodyFont);
    destroy(state.titleFont);
    destroy(state.strongFont);
    destroy(state.smallFont);
    destroy(state.logFont);
    destroy(state.wordFont);
    destroy(state.monoFont);
    destroy(state.microFont);
    static const bool hasVarText = fontFamilyExists(L"Segoe UI Variable Text");
    static const bool hasVarDisplay = fontFamilyExists(L"Segoe UI Variable Display");
    const wchar_t* bodyFace = hasVarText ? L"Segoe UI Variable Text" : L"Segoe UI";
    const wchar_t* displayFace = hasVarDisplay ? L"Segoe UI Variable Display" : L"Segoe UI";
    auto make = [&](int px, int weight, const wchar_t* face) {
        return CreateFontW(-MulDiv(px, state.dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, face);
    };
    state.bodyFont = make(13, FW_NORMAL, bodyFace);
    state.strongFont = make(13, FW_SEMIBOLD, bodyFace);
    state.smallFont = make(11, FW_NORMAL, bodyFace);
    state.titleFont = make(22, FW_SEMIBOLD, displayFace);
    state.wordFont = make(17, FW_BOLD, displayFace);
    state.logFont = make(12, FW_NORMAL, logFaceName());
    state.monoFont = make(11, FW_NORMAL, logFaceName());
    state.microFont = make(10, FW_SEMIBOLD, bodyFace);
}

void applyFonts(HWND hwnd, GuiState& state)
{
    HWND controls[] = {
        state.title, state.profileLabel, state.profile, state.dryRun, state.allowSystem, state.temporary,
        state.quarantine, state.allUsers, state.summary, state.log,
        state.btnSpoof, state.btnPreview, state.btnClean, state.btnRestore,
        state.btnRefresh, state.btnUpdate, state.btnUpdateApply,
        state.btnCopyLog, state.btnReport, state.btnMasked, state.btnSaveLog, state.btnSaveReport, state.btnElevate, state.btnExit,
        state.rotateToggle, state.rotateHours, state.btnRotateNow, state.btnRotateTask, state.rotateStatus,
        state.slotCombo, state.btnSlotSave, state.btnSlotRestore, state.btnSlotDelete, state.slotStatus,
        state.btnMode, state.btnRgb, state.btnTheme, state.btnAccent, state.btnStream,
        state.btnVerifyNow, state.btnExportCsv, state.btnDoctor, state.btnConsistency, state.verifyStatus
    };
    for (HWND control : controls) {
        if (!control) continue;
        const int id = GetDlgCtrlID(control);
        HFONT font = state.bodyFont;
        if (id == kIdTitle) font = state.titleFont;
        else if (id == kIdLog) font = state.logFont;
        else if (id == kIdRotateStatus || id == kIdVerifyStatus || id == kIdSlotStatus) font = state.smallFont;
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
    HWND parent = GetParent(log);
    GuiState* parentState = parent ? stateOf(parent) : nullptr;
    if (parentState) {
        ++parentState->logLineCount;
        if (parentState->logEmpty) {
            parentState->logEmpty = false;
            ShowWindow(log, SW_SHOW);
            InvalidateRect(parent, nullptr, FALSE);
        }
    }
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
    if (parentState && parentState->logStatusRect.right > parentState->logStatusRect.left) {
        InvalidateRect(parent, &parentState->logStatusRect, FALSE);
    }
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
    std::string text = rotateStatusLine(c, static_cast<long long>(std::time(nullptr)));
    if (!c.enabled || c.intervalHours <= 0) {
        text = "Auto-rotate is off.";
    } else if (!text.empty()) {
        text[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(text[0])));
    }
    SetWindowTextW(state.rotateStatus, toWide(text).c_str());
    InvalidateRect(state.rotateStatus, nullptr, FALSE);
    if (state.btnRotateTask) {
        SetWindowTextW(state.btnRotateTask, rotateTaskInstalled() ? L"Remove task" : L"Install task");
        InvalidateRect(state.btnRotateTask, nullptr, FALSE);
    }
}

// 1.99: one-line repo agent status for the Advanced panel:
// "agent: <last> · hit rate NN% (wins/tries) · N blocked".
void refreshAgentStatus(GuiState& state)
{
    if (!state.agentStatus) return;
    const std::string root = agentFindRepoRoot();
    std::string text = "agent: no repo found";
    if (!root.empty()) {
        AgentMemory memory;
        std::string err;
        if (agentMemoryLoad(root, memory, err)) text = agentStatusLine(memory);
        else text = agentStatusLine(AgentMemory{});
    }
    SetWindowTextW(state.agentStatus, toWide(text).c_str());
    InvalidateRect(state.agentStatus, nullptr, FALSE);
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
    state.slotCount = static_cast<int>(names.size());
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
    if (box > 24) box = 24;
    if (box > w / 2) box = w / 2;
    if (box < 8) return;
    RECT arrow{ rc.right - box, rc.top, rc.right, rc.bottom };
    HBRUSH fill = CreateSolidBrush(gColor[BrInput]);
    FillRect(dc, &arrow, fill);
    DeleteObject(fill);
    HPEN sep = CreatePen(PS_SOLID, 1, gColor[BrHairline]);
    HGDIOBJ oldPen = SelectObject(dc, sep);
    MoveToEx(dc, arrow.left, arrow.top + 4, nullptr);
    LineTo(dc, arrow.left, arrow.bottom - 4);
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

void paintComboFrame(HWND hwnd)
{
    HDC dc = GetWindowDC(hwnd);
    if (!dc) return;
    RECT wr{};
    GetWindowRect(hwnd, &wr);
    const int w = wr.right - wr.left;
    const int h = wr.bottom - wr.top;
    if (w > 0 && h > 0) {
        const bool focused = GetFocus() == hwnd;
        const COLORREF border = focused ? gColor[BrAccent] : gColor[BrHairline];
        HBRUSH b = CreateSolidBrush(border);
        RECT top{ 0, 0, w, 1 }, bottom{ 0, h - 1, w, h }, left{ 0, 0, 1, h }, right{ w - 1, 0, w, h };
        FillRect(dc, &top, b);
        FillRect(dc, &bottom, b);
        FillRect(dc, &left, b);
        FillRect(dc, &right, b);
        DeleteObject(b);
        // The native combo border is 2 px: cover the inner pixel with the input fill.
        HBRUSH in = CreateSolidBrush(gColor[BrInput]);
        RECT itop{ 1, 1, w - 1, 2 }, ibottom{ 1, h - 2, w - 1, h - 1 }, ileft{ 1, 1, 2, h - 1 }, iright{ w - 2, 1, w - 1, h - 1 };
        FillRect(dc, &itop, in);
        FillRect(dc, &ibottom, in);
        FillRect(dc, &ileft, in);
        FillRect(dc, &iright, in);
        DeleteObject(in);
    }
    ReleaseDC(hwnd, dc);
}

LRESULT CALLBACK comboArrowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR)
{
    if (msg == WM_NCPAINT) {
        const LRESULT result = DefSubclassProc(hwnd, msg, wp, lp);
        paintComboFrame(hwnd);
        return result;
    }
    if (msg == WM_SETFOCUS || msg == WM_KILLFOCUS) {
        const LRESULT result = DefSubclassProc(hwnd, msg, wp, lp);
        RedrawWindow(hwnd, nullptr, nullptr, RDW_FRAME | RDW_INVALIDATE | RDW_UPDATENOW);
        return result;
    }
    const LRESULT result = DefSubclassProc(hwnd, msg, wp, lp);
    if (msg == WM_PAINT) {
        HDC dc = GetDC(hwnd);
        if (dc) {
            paintComboArrow(hwnd, dc);
            ReleaseDC(hwnd, dc);
        }
        paintComboFrame(hwnd);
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

// 1.72: rounded rect filled with a vertical gradient (top -> bottom).
void fillRoundGradient(HDC dc, const RECT& r, int radius, COLORREF top, COLORREF bottom)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    HRGN rgn = CreateRoundRectRgn(r.left, r.top, r.right + 1, r.bottom + 1, radius * 2, radius * 2);
    const int saved = SaveDC(dc);
    if (rgn) {
        ExtSelectClipRgn(dc, rgn, RGN_AND);
        DeleteObject(rgn);
    }
    TRIVERTEX v[2]{};
    v[0].x = r.left;
    v[0].y = r.top;
    v[0].Red = static_cast<COLOR16>(GetRValue(top) << 8);
    v[0].Green = static_cast<COLOR16>(GetGValue(top) << 8);
    v[0].Blue = static_cast<COLOR16>(GetBValue(top) << 8);
    v[0].Alpha = 0xFF00;
    v[1].x = r.right;
    v[1].y = r.bottom;
    v[1].Red = static_cast<COLOR16>(GetRValue(bottom) << 8);
    v[1].Green = static_cast<COLOR16>(GetGValue(bottom) << 8);
    v[1].Blue = static_cast<COLOR16>(GetBValue(bottom) << 8);
    v[1].Alpha = 0xFF00;
    GRADIENT_RECT g{ 0, 1 };
    GradientFill(dc, v, 2, &g, 1, GRADIENT_FILL_RECT_V);
    RestoreDC(dc, saved);
}

// 1.72: two-step soft halo behind a control, blended into the surface behind it.
void drawHalo(HDC dc, const RECT& r, int radius, COLORREF color, COLORREF bg, int spread)
{
    for (int i = 2; i >= 1; --i) {
        const int grow = spread * i / 2;
        const COLORREF c = guiBlendColor(bg, color, i == 2 ? 0.16 : 0.32);
        RECT ring{ r.left - grow, r.top - grow, r.right + grow, r.bottom + grow };
        HBRUSH brush = CreateSolidBrush(c);
        HPEN pen = CreatePen(PS_SOLID, 1, c);
        HGDIOBJ ob = SelectObject(dc, brush);
        HGDIOBJ op = SelectObject(dc, pen);
        RoundRect(dc, ring.left, ring.top, ring.right, ring.bottom, (radius + grow) * 2, (radius + grow) * 2);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
        DeleteObject(brush);
    }
}

// 1.72: small line icons drawn in a 16x16 box with round caps.
void drawIcon(HDC dc, int icon, const RECT& box, COLORREF color, COLORREF bg, int dpi)
{
    if (icon == GuiIconNone) return;
    const int w = box.right - box.left;
    const int h = box.bottom - box.top;
    if (w <= 0 || h <= 0) return;
    const double sx = w / 16.0;
    const double sy = h / 16.0;
    auto X = [&](double v) { return box.left + static_cast<int>(v * sx + 0.5); };
    auto Y = [&](double v) { return box.top + static_cast<int>(v * sy + 0.5); };
    const int stroke = std::max(1, MulDiv(dpi, 4, 192));
    LOGBRUSH lb{};
    lb.lbStyle = BS_SOLID;
    lb.lbColor = color;
    HPEN pen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_ROUND | PS_JOIN_ROUND,
        static_cast<DWORD>(stroke), &lb, 0, nullptr);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
    auto line = [&](std::initializer_list<POINT> pts) {
        std::vector<POINT> v(pts);
        Polyline(dc, v.data(), static_cast<int>(v.size()));
    };
    auto circle = [&](double cx, double cy, double r, bool fill) {
        if (fill) {
            HBRUSH brush = CreateSolidBrush(color);
            HGDIOBJ prev = SelectObject(dc, brush);
            Ellipse(dc, X(cx - r), Y(cy - r), X(cx + r), Y(cy + r));
            SelectObject(dc, prev);
            DeleteObject(brush);
        } else {
            Ellipse(dc, X(cx - r), Y(cy - r), X(cx + r), Y(cy + r));
        }
    };
    switch (icon) {
    case GuiIconShuffle:
        line({ {X(2), Y(4)}, {X(6), Y(4)}, {X(10), Y(12)}, {X(14), Y(12)} });
        line({ {X(2), Y(12)}, {X(6), Y(12)}, {X(10), Y(4)}, {X(14), Y(4)} });
        line({ {X(12), Y(2)}, {X(14), Y(4)}, {X(12), Y(6)} });
        line({ {X(12), Y(10)}, {X(14), Y(12)}, {X(12), Y(14)} });
        break;
    case GuiIconEye: {
        POINT top[4] = { {X(1.5), Y(8)}, {X(5), Y(3)}, {X(11), Y(3)}, {X(14.5), Y(8)} };
        POINT bottom[4] = { {X(14.5), Y(8)}, {X(11), Y(13)}, {X(5), Y(13)}, {X(1.5), Y(8)} };
        PolyBezier(dc, top, 4);
        PolyBezier(dc, bottom, 4);
        circle(8, 8, 2.2, true);
        break;
    }
    case GuiIconUndo:
    case GuiIconRefresh:
    case GuiIconRotate: {
        line({ {X(13), Y(8)}, {X(12.5), Y(5.5)}, {X(10.5), Y(3.5)}, {X(8), Y(3)}, {X(5.5), Y(3.5)}, {X(3.5), Y(5.5)}, {X(3), Y(8)} });
        line({ {X(3), Y(8)}, {X(3.5), Y(10.5)}, {X(5.5), Y(12.5)}, {X(8), Y(13)}, {X(10.5), Y(12.5)}, {X(12.5), Y(10.5)}, {X(13), Y(8)} });
        line({ {X(3), Y(8)}, {X(1.5), Y(6.5)} });
        line({ {X(3), Y(8)}, {X(4.5), Y(6.5)} });
        line({ {X(13), Y(8)}, {X(11.5), Y(9.5)} });
        line({ {X(13), Y(8)}, {X(14.5), Y(9.5)} });
        break;
    }
    case GuiIconSpark:
        line({ {X(12.5), Y(3.5)}, {X(7.5), Y(8.5)} });
        line({ {X(4.5), Y(7.5)}, {X(8.5), Y(11.5)}, {X(6.5), Y(13.5)}, {X(2.5), Y(9.5)}, {X(4.5), Y(7.5)} });
        break;
    case GuiIconDownload:
        line({ {X(8), Y(2.5)}, {X(8), Y(10.5)} });
        line({ {X(5), Y(7.5)}, {X(8), Y(10.5)}, {X(11), Y(7.5)} });
        line({ {X(3), Y(11.5)}, {X(3), Y(13.5)}, {X(13), Y(13.5)}, {X(13), Y(11.5)} });
        break;
    case GuiIconUpload:
        line({ {X(8), Y(10.5)}, {X(8), Y(3.5)} });
        line({ {X(5), Y(6.5)}, {X(8), Y(3.5)}, {X(11), Y(6.5)} });
        line({ {X(3), Y(11.5)}, {X(3), Y(13.5)}, {X(13), Y(13.5)}, {X(13), Y(11.5)} });
        break;
    case GuiIconShield:
        line({ {X(8), Y(2)}, {X(13), Y(4)}, {X(13), Y(8)}, {X(11), Y(11.5)}, {X(8), Y(14)}, {X(5), Y(11.5)}, {X(3), Y(8)}, {X(3), Y(4)}, {X(8), Y(2)} });
        line({ {X(5.5), Y(8)}, {X(7.2), Y(9.8)}, {X(10.5), Y(6.2)} });
        break;
    case GuiIconPulse:
        line({ {X(1.5), Y(8)}, {X(4.5), Y(8)}, {X(6), Y(4)}, {X(8.5), Y(12)}, {X(10), Y(8)}, {X(14.5), Y(8)} });
        break;
    case GuiIconCheck:
        circle(8, 8, 5.5, false);
        line({ {X(5.5), Y(8.2)}, {X(7.2), Y(10)}, {X(10.5), Y(6.2)} });
        break;
    case GuiIconClock:
        circle(8, 8, 5.5, false);
        line({ {X(8), Y(8)}, {X(8), Y(4.8)} });
        line({ {X(8), Y(8)}, {X(10.5), Y(9.5)} });
        break;
    case GuiIconCopy:
        line({ {X(3), Y(3)}, {X(10), Y(3)}, {X(10), Y(10)}, {X(3), Y(10)}, {X(3), Y(3)} });
        line({ {X(6), Y(6)}, {X(13), Y(6)}, {X(13), Y(13)}, {X(6), Y(13)}, {X(6), Y(6)} });
        break;
    case GuiIconSave:
        line({ {X(3), Y(3)}, {X(11), Y(3)}, {X(13), Y(5)}, {X(13), Y(13)}, {X(3), Y(13)}, {X(3), Y(3)} });
        line({ {X(5), Y(3)}, {X(5), Y(6.5)}, {X(10), Y(6.5)}, {X(10), Y(3)} });
        line({ {X(5), Y(9)}, {X(11), Y(9)}, {X(11), Y(13)} });
        break;
    case GuiIconTrash:
        line({ {X(3), Y(4.5)}, {X(13), Y(4.5)} });
        line({ {X(6), Y(4.5)}, {X(6), Y(3)}, {X(10), Y(3)}, {X(10), Y(4.5)} });
        line({ {X(4.5), Y(4.5)}, {X(5.5), Y(13.5)}, {X(10.5), Y(13.5)}, {X(11.5), Y(4.5)} });
        line({ {X(7), Y(7)}, {X(7), Y(11.5)} });
        line({ {X(9), Y(7)}, {X(9), Y(11.5)} });
        break;
    case GuiIconPalette:
        circle(8, 8, 5.5, false);
        circle(5.5, 6.5, 1.1, true);
        circle(8, 5.2, 1.1, true);
        circle(10.5, 6.5, 1.1, true);
        break;
    case GuiIconMoon: {
        HBRUSH brush = CreateSolidBrush(color);
        HGDIOBJ prev = SelectObject(dc, brush);
        HGDIOBJ prevPen = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, X(2.5), Y(2.5), X(13.5), Y(13.5));
        HBRUSH cut = CreateSolidBrush(bg);
        SelectObject(dc, cut);
        Ellipse(dc, X(5.5), Y(1.5), X(15), Y(11));
        SelectObject(dc, prevPen);
        SelectObject(dc, prev);
        DeleteObject(cut);
        DeleteObject(brush);
        break;
    }
    case GuiIconLayout:
        line({ {X(3), Y(3)}, {X(13), Y(3)}, {X(13), Y(13)}, {X(3), Y(13)}, {X(3), Y(3)} });
        line({ {X(6.5), Y(3)}, {X(6.5), Y(13)} });
        line({ {X(6.5), Y(7.5)}, {X(13), Y(7.5)} });
        break;
    default:
        break;
    }
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldPen);
    DeleteObject(pen);
}

// 1.72: eight-dot spinner shown on the Update button while a download runs.
void drawSpinner(HDC dc, const RECT& box, COLORREF color, unsigned long long now, COLORREF bg)
{
    const int cx = (box.left + box.right) / 2;
    const int cy = (box.top + box.bottom) / 2;
    const int r = std::max(3, static_cast<int>(box.right - box.left) / 2 - 1);
    const int phase = static_cast<int>((now / 80) % 8);
    const int dot = std::max(2, r / 3);
    for (int i = 0; i < 8; ++i) {
        const double a = (i * 45.0 - 90.0) * 3.14159265358979 / 180.0;
        const int x = cx + static_cast<int>(std::cos(a) * r + 0.5);
        const int y = cy + static_cast<int>(std::sin(a) * r + 0.5);
        const int age = (i - phase + 8) % 8;
        const double t = 1.0 - static_cast<double>(age) / 8.0;
        HBRUSH b = CreateSolidBrush(guiBlendColor(bg, color, 0.2 + 0.8 * t));
        HGDIOBJ ob = SelectObject(dc, b);
        HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, x - dot / 2, y - dot / 2, x - dot / 2 + dot, y - dot / 2 + dot);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(b);
    }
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
    return S(dpi, 11) + S(dpi, 7) + S(dpi, 7) + size.cx + S(dpi, 11);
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
    const int margin = S(dpi, 20);
    int w = width - margin * 2;
    const int maxW = S(dpi, 1280);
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
    if (state.demoRuns && chips.size() >= 3) {
        chips[2] = GuiChip{ historySummaryLine(state.demoRunEntries), GuiToneMuted };
    }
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

// 1.21: animated glass backdrop. 1.67: computed at low resolution into a DIB
// and stretched once, so the gradient is smooth and cheap enough to animate.
void paintGlassBackdrop(HWND hwnd, HDC dc, int dpi)
{
    RECT rc{};
    GetClientRect(hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0 || !dc) return;
    const double phase = static_cast<double>(GetTickCount64() % 12000ULL) / 12000.0;
    const int cols = 240;
    int rows = static_cast<int>(240.0 * static_cast<double>(h) / static_cast<double>(w));
    if (rows < 1) rows = 1;
    if (rows > 240) rows = 240;
    static std::vector<uint32_t> pixels;
    pixels.resize(static_cast<size_t>(cols) * static_cast<size_t>(rows));
    for (int y = 0; y < rows; ++y) {
        const double yn = (static_cast<double>(y) + 0.5) / static_cast<double>(rows);
        for (int x = 0; x < cols; ++x) {
            const double xn = (static_cast<double>(x) + 0.5) / static_cast<double>(cols);
            int r = 0, g = 0, b = 0;
            guiBackdropAt(xn, yn, phase, r, g, b);
            pixels[static_cast<size_t>(y) * static_cast<size_t>(cols) + static_cast<size_t>(x)] =
                (static_cast<uint32_t>(r) << 16) | (static_cast<uint32_t>(g) << 8) | static_cast<uint32_t>(b);
        }
    }
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = cols;
    bi.bmiHeader.biHeight = -rows;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    SetStretchBltMode(dc, HALFTONE);
    SetBrushOrgEx(dc, 0, 0, nullptr);
    StretchDIBits(dc, 0, 0, w, h, 0, 0, cols, rows, pixels.data(), &bi, DIB_RGB_COLORS, SRCCOPY);
    // 1.72: faint dot grid over the backdrop, fading toward the bottom.
    const int step = S(dpi, 26);
    if (step >= 8) {
        for (int y = step; y < h; y += step) {
            const double fade = 1.0 - 0.75 * (static_cast<double>(y) / static_cast<double>(h));
            const COLORREF dot = guiBlendColor(RGB(10, 14, 20), RGB(96, 120, 146), 0.20 * fade);
            for (int x = step; x < w; x += step) SetPixelV(dc, x, y, dot);
        }
    }
}

void noteSlideTarget(double& x, double& w, double& from, double& fromW, double& to, double& toW,
                     unsigned long long& start, int targetX, int targetW, bool allowAnim)
{
    const double tx = static_cast<double>(targetX);
    const double tw = static_cast<double>(targetW);
    const unsigned long long nowMs = GetTickCount64();
    if (to < 0.0) {
        from = to = x = tx;
        fromW = toW = w = tw;
        start = nowMs;
        return;
    }
    if (std::fabs(to - tx) > 0.5 || std::fabs(toW - tw) > 0.5) {
        const double t = allowAnim ? guiAnimProgress(start, nowMs, 160) : 1.0;
        from = from + (to - from) * t;
        fromW = fromW + (toW - fromW) * t;
        to = tx;
        toW = tw;
        start = nowMs;
    }
    const double t = allowAnim ? guiAnimProgress(start, nowMs, 160) : 1.0;
    x = from + (to - from) * t;
    w = fromW + (toW - fromW) * t;
}

void notePillTarget(GuiState& state, int targetX, int targetW)
{
    noteSlideTarget(state.pillBarX, state.pillBarW, state.pillBarFrom, state.pillBarFromW,
        state.pillBarTo, state.pillBarToW, state.pillBarStart, targetX, targetW, state.allowAnim);
}

void noteModeTarget(GuiState& state, int targetX, int targetW)
{
    noteSlideTarget(state.modeBarX, state.modeBarW, state.modeBarFrom, state.modeBarFromW,
        state.modeBarTo, state.modeBarToW, state.modeBarStart, targetX, targetW, state.allowAnim);
}

void drawTrackedText(HDC dc, HFONT font, const wchar_t* text, int x, int centerY, COLORREF color, int tracking)
{
    if (!font || !text) return;
    HGDIOBJ oldFont = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    TEXTMETRICW tm{};
    GetTextMetricsW(dc, &tm);
    const int y = centerY - tm.tmHeight / 2;
    int cx = x;
    for (const wchar_t* p = text; *p; ++p) {
        wchar_t ch = *p;
        SIZE sz{};
        GetTextExtentPoint32W(dc, &ch, 1, &sz);
        TextOutW(dc, cx, y, &ch, 1);
        cx += sz.cx + tracking;
    }
    SelectObject(dc, oldFont);
}

// 1.72: color of a card surface at the vertical center of a control, so
// owner-draw controls blend into the card gradient instead of showing a box.
COLORREF cardSurfaceAt(const GuiState& state, const RECT& r)
{
    const int cy = (r.top + r.bottom) / 2;
    for (const GuiState::CardPaint& card : state.cards) {
        if (cy >= card.rc.top && cy <= card.rc.bottom) {
            const int h = std::max(1, static_cast<int>(card.rc.bottom - card.rc.top));
            const double t = static_cast<double>(cy - card.rc.top) / static_cast<double>(h);
            return guiBlendColor(gColor[BrSurfaceTop], gColor[BrSurfaceBottom], t);
        }
    }
    return gColor[BrSurface];
}

void drawBrand(HDC dc, const GuiState& state)
{
    const RECT tr = state.titleRect;
    if (tr.right <= tr.left) return;
    const int dpi = state.dpi;
    const int mark = S(dpi, 30);
    RECT box = state.brandMarkRect;
    if (box.right <= box.left) {
        const int markY = tr.top + (tr.bottom - tr.top - mark) / 2;
        box = RECT{ tr.left, markY, tr.left + mark, markY + mark };
    }
    const COLORREF accent = gColor[BrAccent];
    const COLORREF accentTop = guiBlendColor(accent, RGB(255, 255, 255), 0.22);
    const COLORREF accentBottom = guiBlendColor(accent, RGB(0, 0, 0), 0.32);
    drawHalo(dc, box, S(dpi, 8), accent, gColor[BrWindow], S(dpi, 5));
    fillRoundGradient(dc, box, S(dpi, 8), accentTop, accentBottom);
    RECT hi{ box.left + S(dpi, 5), box.top + 1, box.right - S(dpi, 5), box.top + 2 };
    HBRUSH hb = CreateSolidBrush(guiBlendColor(accent, RGB(255, 255, 255), 0.6));
    FillRect(dc, &hi, hb);
    DeleteObject(hb);
    drawLabel(dc, state.wordFont, L"S", box, gColor[BrOnAccent], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    const int wordX = box.right + S(dpi, 10);
    drawTrackedText(dc, state.titleFont, L"SPECTRE", wordX, (tr.top + tr.bottom) / 2, gColor[BrText], S(dpi, 2));
    const RECT vc = state.versionChipRect;
    if (vc.right > vc.left) {
        drawRoundRect(dc, vc, S(dpi, 11), BrAccentSubtle, true, BrHairline, 1);
        const std::wstring vt = L"v" + toWide(versionString());
        drawLabel(dc, state.monoFont ? state.monoFont : state.smallFont, vt.c_str(), vc, gColor[BrAccent], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

// 1.73: Simple / Advanced switch in the header.
void drawModeToggle(HDC dc, GuiState& state)
{
    const RECT track = state.modeTrackRect;
    if (track.right <= track.left) return;
    const int dpi = state.dpi;
    const int inset = S(dpi, 3);
    drawRoundRect(dc, track, S(dpi, 9), BrInput, true, BrHairline, 1);
    const int active = state.advanced ? 1 : 0;
    const RECT& target = state.modeSegRects[active];
    noteModeTarget(state, target.left, target.right - target.left);
    const int ax = static_cast<int>(state.modeBarX + 0.5);
    const int aw = static_cast<int>(state.modeBarW + 0.5);
    RECT thumb{ ax, track.top + inset, ax + aw, track.bottom - inset };
    const COLORREF accent = gColor[BrAccent];
    fillRoundGradient(dc, thumb, S(dpi, 7), guiBlendColor(accent, RGB(255, 255, 255), 0.18), guiBlendColor(accent, RGB(0, 0, 0), 0.18));
    RECT hi{ thumb.left + S(dpi, 6), thumb.top + 1, thumb.right - S(dpi, 6), thumb.top + 2 };
    HBRUSH hb = CreateSolidBrush(guiBlendColor(accent, RGB(255, 255, 255), 0.55));
    FillRect(dc, &hi, hb);
    DeleteObject(hb);
    const wchar_t* labels[2] = { L"Simple", L"Advanced" };
    for (int i = 0; i < 2; ++i) {
        const bool on = i == active;
        const bool hover = i == state.hoverModeSeg;
        if (hover && !on) drawRoundRect(dc, state.modeSegRects[i], S(dpi, 7), BrSurfaceHover, false, BrHairline, 1);
        drawLabel(dc, state.smallFont, labels[i], state.modeSegRects[i],
            on ? gColor[BrOnAccent] : (hover ? gColor[BrText] : gColor[BrMuted]),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

void drawCard(HDC dc, const GuiState& state, const GuiState::CardPaint& card)
{
    const int dpi = state.dpi;
    const int radius = S(dpi, 12);
    if (state.glassTheme) {
        for (int i = 2; i >= 1; --i) {
            const int off = S(dpi, 2) * i;
            RECT sh{ card.rc.left + S(dpi, 2), card.rc.top + off, card.rc.right - S(dpi, 2), card.rc.bottom + off };
            const COLORREF c = guiBlendColor(gColor[BrWindow], gColor[BrShadow], i == 2 ? 0.55 : 0.85);
            HBRUSH brush = CreateSolidBrush(c);
            HPEN pen = CreatePen(PS_SOLID, 1, c);
            HGDIOBJ ob = SelectObject(dc, brush);
            HGDIOBJ op = SelectObject(dc, pen);
            RoundRect(dc, sh.left, sh.top, sh.right, sh.bottom, radius * 2, radius * 2);
            SelectObject(dc, op);
            SelectObject(dc, ob);
            DeleteObject(pen);
            DeleteObject(brush);
        }
    }
    fillRoundGradient(dc, card.rc, radius, gColor[BrSurfaceTop], gColor[BrSurfaceBottom]);
    {
        HPEN pen = CreatePen(PS_SOLID, 1, gColor[BrHairline]);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ op = SelectObject(dc, pen);
        RoundRect(dc, card.rc.left, card.rc.top, card.rc.right, card.rc.bottom, radius * 2, radius * 2);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
    }
    if (state.glassTheme) {
        RECT hi{ card.rc.left + S(dpi, 14), card.rc.top + 1, card.rc.right - S(dpi, 14), card.rc.top + 2 };
        HBRUSH brush = CreateSolidBrush(gColor[BrHairlineStrong]);
        FillRect(dc, &hi, brush);
        DeleteObject(brush);
    }
    RECT tr{ card.rc.left + S(dpi, 16), card.rc.top + S(dpi, 11), card.rc.right - S(dpi, 16), card.rc.top + S(dpi, 29) };
    RECT bar{ tr.left, tr.top + S(dpi, 4), tr.left + S(dpi, 3), tr.bottom - S(dpi, 4) };
    HBRUSH ab = CreateSolidBrush(gColor[BrAccent]);
    FillRect(dc, &bar, ab);
    DeleteObject(ab);
    tr.left = bar.right + S(dpi, 8);
    drawLabel(dc, state.strongFont, card.title.c_str(), tr, gColor[BrText], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    if (!card.meta.empty()) {
        SIZE tsz{};
        HGDIOBJ old = state.strongFont ? SelectObject(dc, state.strongFont) : nullptr;
        GetTextExtentPoint32W(dc, card.title.c_str(), static_cast<int>(card.title.size()), &tsz);
        if (old) SelectObject(dc, old);
        RECT mr = tr;
        mr.left = tr.left + tsz.cx + S(dpi, 10);
        if (mr.left < mr.right) {
            const COLORREF color = card.metaTone == GuiToneWarning ? gColor[BrWarning]
                : (card.metaTone == GuiToneDanger ? gColor[BrDanger] : gColor[BrMuted]);
            drawLabel(dc, state.smallFont, card.meta.c_str(), mr, color, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }
}

void drawChips(HWND hwnd, GuiState& state, HDC dc)
{
    (void)hwnd;
    // 1.48: seed the doctor chip from the persisted stamp (silent, once).
    static bool doctorSeeded = false;
    if (!doctorSeeded) {
        doctorSeeded = true;
        int passed = 0, total = 0;
        long long epoch = 0;
        if (loadDoctorStamp(passed, total, epoch) && state.doctorChip.empty())
            state.doctorChip = doctorChipLine(passed, total);
    }
    const std::vector<GuiChip> chips = statusChipsFor(state);
    const ChipLayout cl = measureChips(dc, state.smallFont, chips, state.dpi);
    const int height = S(state.dpi, 26);
    const int gap = cl.gap;
    int x = state.chipArea.left;
    int top = state.chipArea.top;
    const int right = state.chipArea.right;
    state.chipRects.clear();
    for (size_t i = 0; i < chips.size(); ++i) {
        const int w = cl.widths[i];
        if (state.chipsWrapped && x > state.chipArea.left && x + w > right) {
            x = state.chipArea.left;
            top += height + S(state.dpi, 6);
        }
        const RECT pill{ x, top, x + w, top + height };
        state.chipRects.push_back({ pill, chips[i].text });
        const bool hover = state.hoverChip == static_cast<int>(i);
        drawRoundRect(dc, pill, height / 2, hover ? BrSurfaceHover : BrSurface, true, hover ? BrBorderHover : BrHairline, 1);
        const BrushId tone = brushForTone(chips[i].tone);
        const int dot = S(state.dpi, 7);
        const int dotLeft = pill.left + S(state.dpi, 11);
        const int dotTop = top + (height - dot) / 2;
        const int halo = S(state.dpi, 3);
        HBRUSH ring = CreateSolidBrush(guiBlendColor(gColor[hover ? BrSurfaceHover : BrSurface], gColor[tone], 0.28));
        HGDIOBJ oldBrush = SelectObject(dc, ring);
        HGDIOBJ oldPen = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, dotLeft - halo, dotTop - halo, dotLeft + dot + halo, dotTop + dot + halo);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(ring);
        HBRUSH core = CreateSolidBrush(gColor[tone]);
        oldBrush = SelectObject(dc, core);
        oldPen = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, dotLeft, dotTop, dotLeft + dot, dotTop + dot);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(core);
        const std::wstring text = toWide(chips[i].text);
        RECT tr{ dotLeft + dot + S(state.dpi, 7), pill.top, pill.right - S(state.dpi, 11), pill.bottom };
        const COLORREF labelColor = chips[i].tone == GuiToneMuted ? gColor[BrMuted] : gColor[BrText];
        drawLabel(dc, state.smallFont, text.c_str(), tr, labelColor, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        x += w + gap;
    }

}

void drawChipTooltip(HWND hwnd, GuiState& state, HDC dc)
{
    if (state.hoverChip < 0 || state.hoverChip >= static_cast<int>(state.chipRects.size())) return;
    const std::string tip = chipTipFor(state.chipRects[static_cast<size_t>(state.hoverChip)].text);
    // 1.58: the score chip rides a sparkline of the last 8 realism scores.
    const std::string& hoverText = state.chipRects[static_cast<size_t>(state.hoverChip)].text;
    const bool isScore = hoverText.rfind("score:", 0) == 0;
    if (isScore && !state.scoreSparkLoaded) {
        state.scoreSparkLoaded = true;
        std::ifstream in(widen(dataDir() + "\audit-history.txt"));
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
    if (tip.empty() && !(isScore && !bars.empty())) return;
    const RECT& rc = state.chipRects[static_cast<size_t>(state.hoverChip)].rc;
    SIZE tsz{};
    HGDIOBJ oldFont = state.smallFont ? SelectObject(dc, state.smallFont) : nullptr;
    const std::string tipText = !tip.empty() ? tip : "last 8 realism scores";
    GetTextExtentPoint32A(dc, tipText.c_str(), static_cast<int>(tipText.size()), &tsz);
    if (oldFont) SelectObject(dc, oldFont);
    int panelH = S(state.dpi, 22);
    int barH = 0;
    SIZE ssz{};
    if (!stats.empty() && !bars.empty()) {
        barH = S(state.dpi, 26);
        panelH += barH + S(state.dpi, 4);
        if (oldFont) SelectObject(dc, state.smallFont);
        GetTextExtentPoint32A(dc, stats.c_str(), static_cast<int>(stats.size()), &ssz);
        if (ssz.cx > tsz.cx) tsz.cx = ssz.cx;
    }
    RECT tipRc{ rc.left, rc.bottom + S(state.dpi, 6),
                rc.left + tsz.cx + S(state.dpi, 18), rc.bottom + S(state.dpi, 6) + panelH };
    RECT client{};
    GetClientRect(hwnd, &client);
    if (tipRc.right > client.right - S(state.dpi, 8)) OffsetRect(&tipRc, client.right - S(state.dpi, 8) - tipRc.right, 0);
    drawRoundRect(dc, tipRc, S(state.dpi, 8), BrSurfaceRaised, true, BrHairlineStrong, 1);
    RECT textRc = tipRc;
    textRc.left += S(state.dpi, 9);
    textRc.right -= S(state.dpi, 9);
    textRc.bottom = textRc.top + S(state.dpi, 22);
    const std::wstring wtip(tipText.begin(), tipText.end());
    drawLabel(dc, state.smallFont, wtip.c_str(), textRc, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    if (!bars.empty()) {
        const int count = static_cast<int>(bars.size());
        const int barW = S(state.dpi, 6);
        const int barGap = S(state.dpi, 3);
        const int slot = barW + barGap;
        const int totalW = count * slot - barGap;
        const int barLeft = tipRc.left + ((tipRc.right - tipRc.left) - totalW) / 2;
        const int base = tipRc.bottom - S(state.dpi, 24);
        const int track = barH > 0 ? barH : S(state.dpi, 26);
        int barX = barLeft;
        for (const int v : bars) {
            const int clamped = v < 0 ? 0 : (v > 100 ? 100 : v);
            const int h = track * clamped / 100;
            if (h > 0) {
                RECT bar{ barX, base - h, barX + barW, base };
                HBRUSH brush = CreateSolidBrush(gColor[BrAccent]);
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
        drawLabel(dc, state.smallFont, wstats.c_str(), statsRc, gColor[BrMuted], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
}

void drawPresets(HWND hwnd, GuiState& state, HDC dc)
{
    (void)hwnd;
    const RECT track = state.pillRowRect;
    if (track.right <= track.left) return;
    const ProfileEntry* current = selectedProfile(state.profile);
    const std::vector<GuiPill> pills = guiPresetPills(state.entries, current ? current->name : std::string());
    if (pills.empty()) return;
    const int dpi = state.dpi;
    drawRoundRect(dc, track, S(dpi, 9), BrInput, true, BrHairline, 1);
    const int inset = S(dpi, 3);
    const int n = static_cast<int>(pills.size());
    const int segW = (track.right - track.left - inset * 2) / n;
    state.pillRects.assign(pills.size(), RECT{ 0, 0, 0, 0 });
    int activeIndex = -1;
    for (int i = 0; i < n; ++i) {
        RECT seg{ track.left + inset + i * segW, track.top + inset, track.left + inset + (i + 1) * segW, track.bottom - inset };
        if (i == n - 1) seg.right = track.right - inset;
        state.pillRects[static_cast<size_t>(i)] = seg;
        if (pills[static_cast<size_t>(i)].active) activeIndex = i;
    }
    if (activeIndex >= 0) {
        const RECT& target = state.pillRects[static_cast<size_t>(activeIndex)];
        notePillTarget(state, target.left, target.right - target.left);
        const int ax = static_cast<int>(state.pillBarX + 0.5);
        const int aw = static_cast<int>(state.pillBarW + 0.5);
        RECT active{ ax, track.top + inset, ax + aw, track.bottom - inset };
        const COLORREF accent = gColor[BrAccent];
        fillRoundGradient(dc, active, S(dpi, 7), guiBlendColor(accent, RGB(255, 255, 255), 0.18), guiBlendColor(accent, RGB(0, 0, 0), 0.18));
        RECT hi{ active.left + S(dpi, 6), active.top + 1, active.right - S(dpi, 6), active.top + 2 };
        HBRUSH hb = CreateSolidBrush(guiBlendColor(accent, RGB(255, 255, 255), 0.55));
        FillRect(dc, &hi, hb);
        DeleteObject(hb);
    }
    for (int i = 0; i < n; ++i) {
        const bool active = pills[static_cast<size_t>(i)].active;
        const bool hover = i == state.hoverPill;
        if (hover && !active) drawRoundRect(dc, state.pillRects[static_cast<size_t>(i)], S(dpi, 7), BrSurfaceHover, false, BrHairline, 1);
        const std::wstring wtext = toWide(pills[static_cast<size_t>(i)].label);
        drawLabel(dc, state.smallFont, wtext.c_str(), state.pillRects[static_cast<size_t>(i)],
            active ? gColor[BrOnAccent] : (hover ? gColor[BrText] : gColor[BrMuted]),
            DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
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
    case kIdRestore:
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
    const int dpi = state.dpi;
    const int id = static_cast<int>(item->CtlID);
    const ButtonRole role = roleFor(id);
    const COLORREF surface = role == RoleGhost ? gColor[BrWindow] : cardSurfaceAt(state, full);
    {
        HBRUSH bg = CreateSolidBrush(surface);
        FillRect(dc, &full, bg);
        DeleteObject(bg);
    }
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool pressed = (item->itemState & ODS_SELECTED) != 0;
    const bool focused = (item->itemState & ODS_FOCUS) != 0;
    const bool hover = !disabled && cursorOver(item->hwndItem);
    const unsigned long long now = GetTickCount64();
    const bool armed = !disabled && ((id == kIdRestore && confirmWindowOpen(state.restoreArmTick, now, kConfirmWindowMs))
        || (id == kIdClean && confirmWindowOpen(state.cleanArmTick, now, kConfirmWindowMs)));
    // 1.72: hover fades in over 140 ms.
    double hoverT = 0.0;
    if (hover) hoverT = (state.hoverAnimId == id && state.allowAnim) ? guiAnimProgress(state.hoverAnimStart, now, 140) : 1.0;

    RECT body = full;
    if (pressed && !disabled) {
        body.top += S(dpi, 1);
        if (body.bottom > full.bottom) body.bottom = full.bottom;
    }
    const int radius = S(dpi, 9);
    COLORREF fillTop = surface, fillBottom = surface;
    COLORREF border = gColor[BrHairline];
    COLORREF textColor = gColor[BrText];
    bool drawBorder = true;
    if (role == RolePrimary) {
        if (disabled) {
            fillTop = fillBottom = gColor[BrAccentDisabled];
            border = gColor[BrAccentDisabled];
            textColor = gColor[BrMutedDisabled];
        } else {
            const COLORREF base = guiBlendColor(gColor[BrAccent], gColor[BrAccentHover], hoverT);
            fillTop = guiBlendColor(base, RGB(255, 255, 255), 0.16);
            fillBottom = guiBlendColor(base, RGB(0, 0, 0), 0.16);
            border = guiBlendColor(base, RGB(0, 0, 0), 0.28);
            textColor = gColor[BrOnAccent];
        }
    } else if (role == RoleSecondary) {
        if (disabled) {
            fillTop = fillBottom = gColor[BrInput];
            border = gColor[BrHairline];
            textColor = gColor[BrMutedDisabled];
        } else {
            const COLORREF base = guiBlendColor(gColor[BrSurfaceRaised], gColor[BrSurfaceHover], hoverT);
            fillTop = guiBlendColor(base, RGB(255, 255, 255), 0.05);
            fillBottom = guiBlendColor(base, RGB(0, 0, 0), 0.18);
            border = guiBlendColor(gColor[BrHairline], gColor[BrBorderHover], hoverT);
            textColor = gColor[BrText];
        }
    } else if (role == RoleDanger) {
        if (disabled) {
            fillTop = fillBottom = gColor[BrInput];
            border = gColor[BrHairline];
            textColor = gColor[BrMutedDisabled];
        } else if (armed) {
            fillTop = guiBlendColor(gColor[BrDanger], RGB(255, 255, 255), 0.14);
            fillBottom = guiBlendColor(gColor[BrDanger], RGB(0, 0, 0), 0.16);
            border = gColor[BrDanger];
            textColor = gColor[BrWindow];
        } else {
            const COLORREF base = guiBlendColor(gColor[BrSurfaceRaised], gColor[BrDangerSubtle], hoverT);
            fillTop = guiBlendColor(base, RGB(255, 255, 255), 0.05);
            fillBottom = guiBlendColor(base, RGB(0, 0, 0), 0.18);
            border = guiBlendColor(gColor[BrHairline], gColor[BrDanger], hoverT);
            textColor = gColor[BrDanger];
        }
    } else {
        if (disabled) {
            fillTop = fillBottom = surface;
            drawBorder = false;
            textColor = gColor[BrMutedDisabled];
        } else {
            fillTop = fillBottom = guiBlendColor(surface, gColor[BrSurfaceHover], hoverT);
            border = guiBlendColor(surface, gColor[BrHairline], hoverT);
            drawBorder = hoverT > 0.0;
            textColor = guiBlendColor(gColor[BrMuted], gColor[BrText], hoverT);
        }
    }
    fillRoundGradient(dc, body, radius, fillTop, fillBottom);
    if (drawBorder) {
        HPEN pen = CreatePen(PS_SOLID, 1, border);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ op = SelectObject(dc, pen);
        RoundRect(dc, body.left, body.top, body.right, body.bottom, radius * 2, radius * 2);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
    }
    if (role != RoleGhost && !disabled) {
        RECT hi{ body.left + S(dpi, 8), body.top + 1, body.right - S(dpi, 8), body.top + 2 };
        HBRUSH hb = CreateSolidBrush(guiBlendColor(fillTop, RGB(255, 255, 255), 0.35));
        FillRect(dc, &hi, hb);
        DeleteObject(hb);
    }
    wchar_t textBuffer[128]{};
    GetWindowTextW(item->hwndItem, textBuffer, static_cast<int>(sizeof(textBuffer) / sizeof(textBuffer[0])));
    RECT tr = body;
    if (pressed && !disabled) OffsetRect(&tr, 0, S(dpi, 1));
    const COLORREF labelColor = textColor;
    HFONT font = (role == RolePrimary) ? state.strongFont : state.bodyFont;
    const int icon = guiControlIcon(id);
    const bool spinner = (id == kIdUpdate && state.updateBusy);
    SIZE tsz{};
    if (icon != GuiIconNone || spinner) {
        HGDIOBJ old = font ? SelectObject(dc, font) : nullptr;
        GetTextExtentPoint32W(dc, textBuffer, static_cast<int>(std::wcslen(textBuffer)), &tsz);
        if (old) SelectObject(dc, old);
    }
    const int iconSize = S(dpi, 14);
    const int iconGap = S(dpi, 6);
    const int avail = static_cast<int>(body.right - body.left) - S(dpi, 16);
    const bool withIcon = (icon != GuiIconNone || spinner) && (iconSize + iconGap + tsz.cx <= avail);
    if (!withIcon) {
        drawLabel(dc, font, textBuffer, tr, labelColor, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    } else {
        const int total = iconSize + iconGap + tsz.cx;
        int startX = body.left + (static_cast<int>(body.right - body.left) - total) / 2;
        if (startX < body.left + S(dpi, 8)) startX = body.left + S(dpi, 8);
        const int iconTop = body.top + (static_cast<int>(body.bottom - body.top) - iconSize) / 2;
        RECT ib{ startX, iconTop, startX + iconSize, iconTop + iconSize };
        if (pressed && !disabled) OffsetRect(&ib, 0, S(dpi, 1));
        if (spinner) drawSpinner(dc, ib, labelColor, now, surface);
        else drawIcon(dc, icon, ib, labelColor, surface, dpi);
        RECT lr{ ib.right + iconGap, tr.top, body.right - S(dpi, 6), tr.bottom };
        drawLabel(dc, font, textBuffer, lr, labelColor, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }
    if (focused && !disabled) {
        RECT ring = full;
        InflateRect(&ring, -S(dpi, 2), -S(dpi, 2));
        HPEN pen = CreatePen(PS_SOLID, std::max(1, S(dpi, 2)), gColor[BrAccent]);
        HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ oldPen = SelectObject(dc, pen);
        RoundRect(dc, ring.left, ring.top, ring.right, ring.bottom, S(dpi, 7) * 2, S(dpi, 7) * 2);
        SelectObject(dc, oldPen);
        SelectObject(dc, oldBrush);
        DeleteObject(pen);
    }
}

void drawCheckbox(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT full = item->rcItem;
    const COLORREF surface = cardSurfaceAt(state, full);
    {
        HBRUSH bg = CreateSolidBrush(surface);
        FillRect(dc, &full, bg);
        DeleteObject(bg);
    }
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
    if (checked && !disabled) {
        const COLORREF accent = gColor[BrAccent];
        fillRoundGradient(dc, box, S(dpi, 5), guiBlendColor(accent, RGB(255, 255, 255), 0.18), guiBlendColor(accent, RGB(0, 0, 0), 0.18));
        HPEN pen = CreatePen(PS_SOLID, 1, guiBlendColor(accent, RGB(0, 0, 0), 0.28));
        HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
        HGDIOBJ op = SelectObject(dc, pen);
        RoundRect(dc, box.left, box.top, box.right, box.bottom, S(dpi, 5) * 2, S(dpi, 5) * 2);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(pen);
    } else {
        drawRoundRect(dc, box, S(dpi, 5), fill, true, border, 1);
    }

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
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

int summaryChipWidth(HDC dc, HFONT font, const std::wstring& text, int dpi)
{
    HGDIOBJ old = font ? SelectObject(dc, font) : nullptr;
    SIZE sz{};
    GetTextExtentPoint32W(dc, text.c_str(), static_cast<int>(text.size()), &sz);
    if (old) SelectObject(dc, old);
    return S(dpi, 7) + S(dpi, 6) + S(dpi, 5) + sz.cx + S(dpi, 7);
}

int summaryHeightFor(HDC dc, const GuiState& state, int width)
{
    const int dpi = state.dpi;
    int h = S(dpi, 22);
    if (!state.summaryHasProfile) {
        h += S(dpi, 24) + S(dpi, 8);
    } else {
        const std::vector<GuiToggle> toggles = guiSummaryToggles(state.summaryOptions);
        std::vector<int> widths;
        for (const GuiToggle& t : toggles) widths.push_back(summaryChipWidth(dc, state.smallFont, toWide(t.label), dpi));
        const int rows = guiChipRows(widths, S(dpi, 4), width);
        h += rows * S(dpi, 22) + (rows > 0 ? rows - 1 : 0) * S(dpi, 4) + S(dpi, 8);
    }
    h += S(dpi, 16);
    return h;
}

void drawSummary(const DRAWITEMSTRUCT* item, const GuiState& state)
{
    HDC dc = item->hDC;
    const RECT r = item->rcItem;
    const COLORREF surface = cardSurfaceAt(state, r);
    {
        HBRUSH bg = CreateSolidBrush(surface);
        FillRect(dc, &r, bg);
        DeleteObject(bg);
    }
    const int dpi = state.dpi;
    RECT labelRc{ r.left, r.top, r.left + S(dpi, 120), r.top + S(dpi, 18) };
    drawLabel(dc, state.microFont ? state.microFont : state.smallFont, L"THIS RUN", labelRc, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    if (state.summaryDry) {
        const std::wstring dryText = L"dry run";
        SIZE sz{};
        HGDIOBJ old = state.smallFont ? SelectObject(dc, state.smallFont) : nullptr;
        GetTextExtentPoint32W(dc, dryText.c_str(), static_cast<int>(dryText.size()), &sz);
        if (old) SelectObject(dc, old);
        const int pw = sz.cx + S(dpi, 14);
        RECT pill{ r.right - pw, r.top, r.right, r.top + S(dpi, 18) };
        drawRoundRect(dc, pill, S(dpi, 9), BrSurfaceRaised, true, BrWarning, 1);
        drawLabel(dc, state.smallFont, dryText.c_str(), pill, gColor[BrWarning], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    int y = r.top + S(dpi, 22);
    if (!state.summaryHasProfile) {
        RECT msg{ r.left, y, r.right, y + S(dpi, 24) };
        drawLabel(dc, state.bodyFont, L"Pick a profile to see what changes.", msg, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        y += S(dpi, 24);
    } else {
        const std::vector<GuiToggle> toggles = guiSummaryToggles(state.summaryOptions);
        const int chipH = S(dpi, 22);
        const int gap = S(dpi, 4);
        const int dot = S(dpi, 6);
        int x = r.left;
        for (const GuiToggle& t : toggles) {
            const std::wstring wtext = toWide(t.label);
            const int cw = summaryChipWidth(dc, state.smallFont, wtext, dpi);
            if (x > r.left && x + cw > r.right) {
                x = r.left;
                y += chipH + gap;
            }
            RECT chip{ x, y, x + cw, y + chipH };
            if (t.on) drawRoundRect(dc, chip, S(dpi, 7), BrAccentSubtle, true, BrAccent, 1);
            else drawRoundRect(dc, chip, S(dpi, 7), BrInput, true, BrHairline, 1);
            const int dx = chip.left + S(dpi, 7);
            const int dy = chip.top + (chipH - dot) / 2;
            if (t.on) {
                HGDIOBJ ob = SelectObject(dc, gBrush[BrAccent]);
                HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
                Ellipse(dc, dx, dy, dx + dot, dy + dot);
                SelectObject(dc, op);
                SelectObject(dc, ob);
            } else {
                HPEN pen = CreatePen(PS_SOLID, 1, gColor[BrFaint]);
                HGDIOBJ op = SelectObject(dc, pen);
                HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
                Ellipse(dc, dx, dy, dx + dot, dy + dot);
                SelectObject(dc, ob);
                SelectObject(dc, op);
                DeleteObject(pen);
            }
            RECT tr{ dx + dot + S(dpi, 5), chip.top, chip.right - S(dpi, 7), chip.bottom };
            drawLabel(dc, state.smallFont, wtext.c_str(), tr, gColor[t.on ? BrAccent : BrFaint], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            x += cw + gap;
        }
        y += chipH + S(dpi, 8);
    }
    const int dot = S(dpi, 6);
    const int dy = y + (S(dpi, 16) - dot) / 2;
    HGDIOBJ ob = SelectObject(dc, gBrush[state.summaryBackup ? BrSuccess : BrMuted]);
    HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
    Ellipse(dc, r.left, dy, r.left + dot, dy + dot);
    SelectObject(dc, op);
    SelectObject(dc, ob);
    const std::wstring backupText = state.summaryBackup
        ? L"Backup present  " + toWide(state.summaryBackupPath)
        : std::wstring(L"No backup yet  one is written before the first spoof");
    RECT br{ r.left + dot + S(dpi, 7), y, r.right, y + S(dpi, 16) };
    drawLabel(dc, state.smallFont, backupText.c_str(), br, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);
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
    InflateRect(&tr, -S(state.dpi, 10), 0);
    drawLabel(dc, state.bodyFont, text, tr, gColor[fg], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

void drawRecentRuns(HDC dc, const GuiState& state)
{
    const int dpi = state.dpi;
    if (state.recentEmptyRect.right > state.recentEmptyRect.left) {
        const RECT r = state.recentEmptyRect;
        const int iconBox = S(dpi, 22);
        RECT ib{ r.left, r.top + (r.bottom - r.top - iconBox) / 2, r.left + iconBox, r.top + (r.bottom - r.top - iconBox) / 2 + iconBox };
        drawRoundRect(dc, ib, S(dpi, 6), BrInput, true, BrHairline, 1);
        RECT ic = ib;
        InflateRect(&ic, -S(dpi, 4), -S(dpi, 4));
        drawIcon(dc, GuiIconClock, ic, gColor[BrMuted], gColor[BrInput], dpi);
        const int tx = ib.right + S(dpi, 10);
        RECT t1{ tx, r.top, r.right, r.top + S(dpi, 20) };
        drawLabel(dc, state.bodyFont, L"No runs yet", t1, gColor[BrText], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        RECT t2{ tx, r.top + S(dpi, 20), r.right, r.bottom };
        drawLabel(dc, state.smallFont, L"Spoof, restore and clean runs show up here.", t2, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        return;
    }
    const int count = static_cast<int>(state.recentRowRects.size());
    for (int i = 0; i < count; ++i) {
        const RECT& row = state.recentRowRects[static_cast<size_t>(i)];
        if (state.recentRuns.empty()) break;
        const size_t idx = state.recentRuns.size() - 1 - static_cast<size_t>(i);
        if (idx >= state.recentRuns.size()) break;
        const SpoofHistoryEntry& e = state.recentRuns[idx];
        const int tone = guiRunTone(e.action);
        const BrushId b = brushForTone(tone);
        if (state.hoverRecentRow == i) {
            RECT hl = row;
            InflateRect(&hl, S(dpi, 6), 0);
            drawRoundRect(dc, hl, S(dpi, 6), BrSurfaceHover, false, BrHairline, 1);
        }
        const int dot = S(dpi, 7);
        const int dy = row.top + (row.bottom - row.top - dot) / 2;
        HGDIOBJ ob = SelectObject(dc, gBrush[b]);
        HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, row.left, dy, row.left + dot, dy + dot);
        SelectObject(dc, op);
        SelectObject(dc, ob);
        const std::wstring action = toWide(historyActionLabel(e.action));
        const std::wstring profile = e.profile.empty() ? std::wstring() : L"  " + toWide(e.profile);
        const std::wstring time = toWide(guiRunTimeLabel(e.timestamp));
        HFONT timeFont = state.monoFont ? state.monoFont : state.smallFont;
        SIZE tsz{};
        HGDIOBJ old = timeFont ? SelectObject(dc, timeFont) : nullptr;
        GetTextExtentPoint32W(dc, time.c_str(), static_cast<int>(time.size()), &tsz);
        if (old) SelectObject(dc, old);
        RECT tr{ row.left + dot + S(dpi, 8), row.top, row.right - tsz.cx - S(dpi, 10), row.bottom };
        drawLabel(dc, state.bodyFont, action.c_str(), tr, gColor[BrText], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SIZE asz{};
        old = state.bodyFont ? SelectObject(dc, state.bodyFont) : nullptr;
        GetTextExtentPoint32W(dc, action.c_str(), static_cast<int>(action.size()), &asz);
        if (old) SelectObject(dc, old);
        if (!profile.empty()) {
            RECT pr{ tr.left + asz.cx + S(dpi, 8), row.top, row.right - tsz.cx - S(dpi, 10), row.bottom };
            if (pr.right > pr.left) drawLabel(dc, state.smallFont, profile.c_str(), pr, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        RECT timeRc{ row.right - tsz.cx, row.top, row.right, row.bottom };
        drawLabel(dc, timeFont, time.c_str(), timeRc, gColor[BrMuted], DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        if (i + 1 < count) {
            RECT sep{ row.left, row.bottom - 1, row.right, row.bottom };
            FillRect(dc, &sep, gBrush[BrHairline]);
        }
    }
}

void drawLogArea(HDC dc, const GuiState& state)
{
    const int dpi = state.dpi;
    if (state.logRect.right > state.logRect.left) {
        drawRoundRect(dc, state.logRect, S(dpi, 8), BrInput, true, BrHairline, 1);
        if (state.logEmpty) {
            const RECT r = state.logRect;
            const int cx = (r.left + r.right) / 2;
            const int cy = (r.top + r.bottom) / 2;
            const int gw = S(dpi, 44), gh = S(dpi, 30);
            RECT g{ cx - gw / 2, cy - S(dpi, 48), cx + gw / 2, cy - S(dpi, 48) + gh };
            RECT gShadow = g;
            OffsetRect(&gShadow, 0, S(dpi, 2));
            drawRoundRect(dc, gShadow, S(dpi, 7), BrShadow, false, BrHairline, 1);
            fillRoundGradient(dc, g, S(dpi, 7), gColor[BrSurfaceRaised], gColor[BrSurface]);
            HPEN pen = CreatePen(PS_SOLID, 1, gColor[BrHairlineStrong]);
            HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
            HGDIOBJ op = SelectObject(dc, pen);
            RoundRect(dc, g.left, g.top, g.right, g.bottom, S(dpi, 7) * 2, S(dpi, 7) * 2);
            SelectObject(dc, op);
            SelectObject(dc, ob);
            DeleteObject(pen);
            drawLabel(dc, state.monoFont ? state.monoFont : state.smallFont, L">_", g, gColor[BrAccent], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            RECT t1{ r.left + S(dpi, 12), cy - S(dpi, 10), r.right - S(dpi, 12), cy + S(dpi, 10) };
            drawLabel(dc, state.strongFont, L"No output yet", t1, gColor[BrText], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            RECT t2{ r.left + S(dpi, 12), cy + S(dpi, 10), r.right - S(dpi, 12), cy + S(dpi, 30) };
            drawLabel(dc, state.smallFont, L"Run Preview or Spoof now to see each change here.", t2, gColor[BrMuted], DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }
    if (state.logStatusRect.right > state.logStatusRect.left) {
        HFONT mono = state.monoFont ? state.monoFont : state.smallFont;
        const std::wstring left = toWide(std::to_string(state.logLineCount) + (state.logLineCount == 1 ? " line" : " lines"));
        drawLabel(dc, mono, left.c_str(), state.logStatusRect, gColor[BrMuted], DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        const std::wstring right = L"auto-scroll";
        SIZE sz{};
        HGDIOBJ old = mono ? SelectObject(dc, mono) : nullptr;
        GetTextExtentPoint32W(dc, right.c_str(), static_cast<int>(right.size()), &sz);
        if (old) SelectObject(dc, old);
        RECT rr{ state.logStatusRect.right - sz.cx, state.logStatusRect.top, state.logStatusRect.right, state.logStatusRect.bottom };
        drawLabel(dc, mono, right.c_str(), rr, gColor[BrMuted], DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        const int dot = S(dpi, 6);
        const int dx = rr.left - S(dpi, 8) - dot;
        const int dy = state.logStatusRect.top + (state.logStatusRect.bottom - state.logStatusRect.top - dot) / 2;
        HGDIOBJ ob = SelectObject(dc, gBrush[BrAccent]);
        HGDIOBJ op = SelectObject(dc, GetStockObject(NULL_PEN));
        Ellipse(dc, dx, dy, dx + dot, dy + dot);
        SelectObject(dc, op);
        SelectObject(dc, ob);
    }
}

void drawScrollbar(HDC dc, const GuiState& state)
{
    if (state.maxScroll <= 0 || state.scrollTrack.bottom <= state.scrollTrack.top) return;
    const int dpi = state.dpi;
    drawRoundRect(dc, state.scrollTrack, S(dpi, 3), BrInput, false, BrHairline, 1);
    const bool hot = state.hoverScroll || state.scrollDragging;
    drawRoundRect(dc, state.scrollThumb, S(dpi, 3), hot ? BrAccent : BrHairlineStrong, false, BrHairline, 1);
}

void drawFooter(HDC dc, const GuiState& state)
{
    if (state.footerTop <= 0) return;
    RECT band{ 0, state.footerTop, 10000, state.clientHeight > state.footerTop ? state.clientHeight : state.footerTop + 1 };
    FillRect(dc, &band, gBrush[BrWindow]);
    if (state.footerLineRect.right > state.footerLineRect.left) {
        FillRect(dc, &state.footerLineRect, gBrush[BrHairline]);
    }
    if (state.footerNoteRect.right > state.footerNoteRect.left) {
        const wchar_t* note = state.clientWidth < S(state.dpi, 520)
            ? L"Reboot to apply some changes."
            : L"Some changes take effect after a reboot.  \u00B7  user-mode, no driver";
        drawLabel(dc, state.smallFont, note, state.footerNoteRect, gColor[BrMuted],
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }
}

void drawOutputActivity(HDC dc, const GuiState& state)
{
    if (!state.activityTick || state.outputCardRect.right <= state.outputCardRect.left) return;
    const unsigned long long elapsed = GetTickCount64() - state.activityTick;
    if (elapsed >= 900) return;
    const int dpi = state.dpi;
    SIZE tsz{};
    HGDIOBJ old = state.strongFont ? SelectObject(dc, state.strongFont) : nullptr;
    GetTextExtentPoint32W(dc, L"Output", 6, &tsz);
    if (old) SelectObject(dc, old);
    const int dot = S(dpi, 7);
    const int x = state.outputCardRect.left + S(dpi, 27) + tsz.cx + S(dpi, 10);
    const int y = state.outputCardRect.top + S(dpi, 20) - dot / 2;
    const double t = static_cast<double>(elapsed) / 900.0;
    const COLORREF surface = cardSurfaceAt(state, state.outputCardRect);
    const int grow = static_cast<int>(S(dpi, 6) * t);
    HPEN pen = CreatePen(PS_SOLID, 1, guiBlendColor(surface, gColor[BrAccent], 0.55 * (1.0 - t)));
    HGDIOBJ ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    HGDIOBJ op = SelectObject(dc, pen);
    Ellipse(dc, x - grow, y - grow, x + dot + grow, y + dot + grow);
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(pen);
    HBRUSH brush = CreateSolidBrush(guiBlendColor(gColor[BrAccent], gColor[BrMuted], t));
    ob = SelectObject(dc, brush);
    op = SelectObject(dc, GetStockObject(NULL_PEN));
    Ellipse(dc, x, y, x + dot, y + dot);
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(brush);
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

void refreshRecentRuns(GuiState& state)
{
    if (state.demoRuns) {
        state.recentRuns = state.demoRunEntries;
        return;
    }
    std::ifstream in(widen(spoofHistoryPath()));
    std::vector<SpoofHistoryEntry> entries;
    if (in) {
        std::stringstream buffer;
        buffer << in.rdbuf();
        entries = parseSpoofHistory(buffer.str());
    }
    state.recentRuns = entries;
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
    state.summaryHasProfile = entry != nullptr;
    state.summaryDry = dry;
    state.summaryOptions = entry ? entry->options : SpoofOptions{};
    state.summaryOptions.dryRun = dry;
    state.summaryOptions.allowSystemVolume = isCheckboxOn(state.allowSystem);
    state.summaryBackup = backupExists;
    state.summaryBackupPath = backupPath;
    refreshRecentRuns(state);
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
    show(state.allowSystem, adv);
    show(state.temporary, adv);
    show(state.quarantine, adv);
    show(state.allUsers, adv);
    show(state.deviceHistory, adv);
    show(state.rebootDelete, adv);
    show(state.eventLogs, adv);
    show(state.btnRefresh, adv);
    show(state.btnUpdate, adv);
    // 1.17: the update button is only visible while a newer release is known to exist.
    // 1.68: it stays visible after the install as "Restart to use X.Y".
    show(state.btnUpdateApply, state.updateAvailable || state.updateApplied);
    show(state.btnCopyLog, adv);
    show(state.btnReport, adv);
    show(state.btnMasked, adv);
    show(state.btnSaveLog, adv);
    show(state.btnSaveReport, adv);
    show(state.btnElevate, adv && !state.adminFlag);
    // 1.27: panels live in Advanced view; Simple stays exactly as 1.24-1.26 had it.
    show(state.rotateToggle, adv);
    show(state.rotateHours, adv);
    show(state.btnRotateNow, adv);
    show(state.btnRotateTask, adv);
    show(state.rotateStatus, adv);
    show(state.btnVerifyNow, adv); // 1.28
    show(state.verifyStatus, adv); // 1.28
    show(state.btnExportCsv, adv); // 1.29
    show(state.btnDoctor, adv); // 1.38
    show(state.btnConsistency, adv); // 1.71
    show(state.btnAgentRun, adv); // 1.99
    show(state.btnAgentDryRun, adv);
    show(state.agentStatus, adv);
    show(state.btnStream, adv); // 1.53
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

// 1.68: download, verify and swap the new exe on a worker thread. The window
// stays responsive and gets the result through kMsgUpdateApplied.
void startUpdateApplyAsync(HWND hwnd, const UpdateInfo& info)
{
    std::thread([hwnd, info]() {
        auto* result = new UpdateApplyResult();
        result->ok = applyUpdate(info, result->message);
        if (!PostMessageW(hwnd, kMsgUpdateApplied, 0, reinterpret_cast<LPARAM>(result))) delete result;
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
    state.activityTick = GetTickCount64();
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
    state.activityTick = GetTickCount64();
}

// 1.71: same check the CLI --consistency runs, reported to the log box.
void runConsistencyNow(HWND hwnd, GuiState& state)
{
    (void)hwnd;
    const ConsistencyReport report = consistencyCheck(collectConsistencyInput());
    appendLog(state.log, "[consistency] " + consistencySummaryLine(report));
    for (const ConsistencyFinding& finding : report.findings)
        appendLog(state.log, consistencyLine(finding));
    state.activityTick = GetTickCount64();
}

// 1.99: same cycle the CLI --agent-run / --agent-dry-run runs, reported to the log.
void runAgentNow(HWND hwnd, GuiState& state, bool dryRun)
{
    (void)hwnd;
    AgentOptions opt;
    opt.dryRun = dryRun;
    opt.skipGh = true; // keep the window responsive: no network wait in the GUI
    const AgentCycleReport report = agentRunCycle(opt);
    appendLog(state.log, "[agent] " + report.reportLine);
    if (report.hasChosen) {
        appendLog(state.log, "[agent] " + report.chosen.kind + " (" + report.chosen.context + "): "
            + (report.result.ok ? "ok" : "failed") + " - " + report.result.detail);
    } else if (report.candidates.empty()) {
        appendLog(state.log, "[agent] 0 candidates - nothing to do");
    } else {
        appendLog(state.log, "[agent] " + std::to_string(report.skippedBlocked) + " blocked - nothing to do");
    }
    if (dryRun) appendLog(state.log, "[agent] dry run - nothing written, memory unchanged");
    else if (report.hasChosen && !report.memorySaved) appendLog(state.log, "[!] agent memory not saved: " + report.memoryError);
    refreshAgentStatus(state);
    state.activityTick = GetTickCount64();
}

void runAction(HWND hwnd, GuiState& state, const std::string& kind)
{
    const ProfileEntry* entry = selectedProfile(state.profile);
    if (!entry && kind != "restore" && kind != "clean") {
        appendLog(state.log, "[!] pick a profile first");
        return;
    }
    if (kind == "spoof" || kind == "dry") {
        SpoofOptions opt = entry->options;
        // 1.3: "Preview (dry run)" always previews; "Spoof now" honours the
        // Dry run checkbox (research P0: previously it was ignored).
        const bool dryChecked = isCheckboxOn(state.dryRun);
        opt.dryRun = (kind == "dry") || dryChecked;
        opt.allowSystemVolume = isCheckboxOn(state.allowSystem);
        opt.temporary = isCheckboxOn(state.temporary); // 1.74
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
        const bool quarantine = isCheckboxOn(state.quarantine);
        const bool allUsers = isCheckboxOn(state.allUsers);
        const bool deviceHistory = isCheckboxOn(state.deviceHistory);
        const bool rebootDelete = isCheckboxOn(state.rebootDelete);
        const bool eventLogs = isCheckboxOn(state.eventLogs);
        std::string quarantineId;
        const int removed = cleanTraces(notes, false, kCleanAll, allUsers, quarantine, false, &quarantineId,
            deviceHistory, rebootDelete, eventLogs);
        appendLog(state.log, std::string("[clean] ") + (quarantine ? "moved " : "removed ")
            + std::to_string(removed) + " files" + (allUsers ? " (all users)" : ""));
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
        opt.allowSystemVolume = isCheckboxOn(state.allowSystem);
        opt.temporary = isCheckboxOn(state.temporary); // 1.74
        Backup backup;
        backup.loadOrCreate();
        const SpoofReport report = runSpoof(opt, backup);
        appendLog(state.log, "[rotate] profile " + entry->name + " (new identity)");
        for (const std::string& line : report.applied) appendLog(state.log, "  + " + line);
        for (const std::string& line : report.skipped) appendLog(state.log, "  . " + line);
        for (const std::string& line : report.failed) appendLog(state.log, "  ! " + line);
        if (!report.ok()) {
            appendSpoofHistory(timestamp(), "rotate-failed", entry->name, "");
        } else {
            appendLog(state.log, "[i] original values saved to " + backup.path());
            appendSpoofHistory(timestamp(), "rotate", entry->name, "");
            ensureDir(dataDir());
            std::ofstream snapshot(widen(dataDir() + "\\audit-last.json"), std::ios::binary | std::ios::trunc);
            if (snapshot) snapshot << auditJson(collectAudit());
            RotateConfig rc;
            loadRotateConfigFile(rc);
            rc.lastEpoch = static_cast<long long>(std::time(nullptr));
            saveRotateConfigFile(rc);
        }
    }
    state.activityTick = GetTickCount64();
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

// 1.73: switch between Simple and Advanced. Saves the choice in ui.txt.
void applyMode(HWND hwnd, GuiState& state, bool advanced)
{
    if (state.advanced == advanced) return;
    state.advanced = advanced;
    state.scrollY = 0;
    if (state.btnMode) SetWindowTextW(state.btnMode, toWide(guiModeLabel(state.advanced)).c_str());
    saveUiMode(state.advanced);
    updateSummaryAndControls(hwnd, state);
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
        // 1.67: blend the title bar with the ink window and round the corners on Win11.
        const COLORREF captionColor = gColor[BrWindow];
        DwmSetWindowAttribute(hwnd, 35, &captionColor, sizeof(captionColor));
        const COLORREF captionText = gColor[BrText];
        DwmSetWindowAttribute(hwnd, 36, &captionText, sizeof(captionText));
        const DWORD cornerPref = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref));
        allowDarkWindow(hwnd);

        auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int id) {
            HWND child = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, hwnd,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
            if (child) {
                HFONT font = state->bodyFont;
                if (id == kIdTitle) font = state->titleFont;
                else if (id == kIdLog) font = state->logFont;
                else if (id == kIdRotateStatus || id == kIdVerifyStatus || id == kIdSlotStatus) font = state->smallFont;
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
        state->allowSystem = make(L"BUTTON", L"Allow system volume write (raw disk)",
            BS_OWNERDRAW | WS_TABSTOP, kIdAllowSystem);
        state->temporary = make(L"BUTTON", L"Restore on next logon (temporary)",
            BS_OWNERDRAW | WS_TABSTOP, kIdTemporary);
        state->quarantine = make(L"BUTTON", L"Quarantine clean (move files, not delete)",
            BS_OWNERDRAW | WS_TABSTOP, kIdQuarantine);
        state->allUsers = make(L"BUTTON", L"Clean other user profiles (files + registry)",
            BS_OWNERDRAW | WS_TABSTOP, kIdAllUsers);
        state->deviceHistory = make(L"BUTTON", L"Clean old device history (USB, HID, BT, disks)",
            BS_OWNERDRAW | WS_TABSTOP, kIdUsbHistory);
        state->rebootDelete = make(L"BUTTON", L"Delete locked traces on next reboot",
            BS_OWNERDRAW | WS_TABSTOP, kIdRebootDelete);
        state->eventLogs = make(L"BUTTON", L"Clear trace event logs (device, update, network)",
            BS_OWNERDRAW | WS_TABSTOP, kIdEventLogs);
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
        state->btnMasked = make(L"BUTTON", L"Masked IDs", BS_OWNERDRAW | WS_TABSTOP, kIdMaskedIds);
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
        state->btnRotateTask = make(L"BUTTON", L"Install task",
            BS_OWNERDRAW | WS_TABSTOP, kIdRotateTask);
        // 1.28: verify panel.
        state->btnVerifyNow = make(L"BUTTON", L"Verify now",
            BS_OWNERDRAW | WS_TABSTOP, kIdVerifyNow);
        state->verifyStatus = make(L"STATIC", L"", SS_RIGHT | SS_CENTERIMAGE | SS_ENDELLIPSIS, kIdVerifyStatus);
        state->btnExportCsv = make(L"BUTTON", L"Export history CSV",
            BS_OWNERDRAW | WS_TABSTOP, kIdExportCsv); // 1.29
        state->btnDoctor = make(L"BUTTON", L"Run doctor",
            BS_OWNERDRAW | WS_TABSTOP, kIdDoctor); // 1.38
        state->btnConsistency = make(L"BUTTON", L"Check consistency",
            BS_OWNERDRAW | WS_TABSTOP, kIdConsistency); // 1.71
        state->btnAgentRun = make(L"BUTTON", L"Run agent cycle",
            BS_OWNERDRAW | WS_TABSTOP, kIdAgentRun); // 1.99
        state->btnAgentDryRun = make(L"BUTTON", L"Agent dry run",
            BS_OWNERDRAW | WS_TABSTOP, kIdAgentDryRun); // 1.99
        state->agentStatus = make(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE | SS_ENDELLIPSIS, kIdAgentStatus); // 1.99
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
                lstrcpynW(cf.szFaceName, logFaceName(), LF_FACESIZE);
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
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->profile, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->rotateHours) {
            SendMessageW(state->rotateHours, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->rotateHours, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->slotCombo) {
            SendMessageW(state->slotCombo, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->slotCombo, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->log) {
            ShowWindow(state->log, SW_HIDE);
            state->logEmpty = true;
            state->logLineCount = 0;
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
        refreshAgentStatus(*state); // 1.99: repo agent one-line status from agent-memory.json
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
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->profile, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->rotateHours) {
            SendMessageW(state->rotateHours, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->rotateHours, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->slotCombo) {
            SendMessageW(state->slotCombo, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                static_cast<LPARAM>(S(state->dpi, 30)));
            SendMessageW(state->slotCombo, CB_SETITEMHEIGHT, 0, static_cast<LPARAM>(S(state->dpi, 30)));
        }
        if (state->log) {
            SendMessageW(state->log, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                MAKELPARAM(S(state->dpi, 8), S(state->dpi, 8)));
            CHARFORMAT2W cf{};
            cf.cbSize = sizeof(cf);
            cf.dwMask = CFM_FACE | CFM_SIZE;
            cf.yHeight = MulDiv(9, state->dpi, 1) * 20 / 72;
            lstrcpynW(cf.szFaceName, logFaceName(), LF_FACESIZE);
            SendMessageW(state->log, EM_SETCHARFORMAT, SCF_ALL, reinterpret_cast<LPARAM>(&cf));
            SendMessageW(state->log, EM_SETCHARFORMAT, SCF_DEFAULT, reinterpret_cast<LPARAM>(&cf));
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
        GuiState* state = stateOf(hwnd);
        if (state) {
            const int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            if (state->scrollDragging && state->maxScroll > 0) {
                const int trackH = state->scrollTrack.bottom - state->scrollTrack.top;
                const int thumbH = state->scrollThumb.bottom - state->scrollThumb.top;
                const int travel = trackH - thumbH;
                if (travel > 0) {
                    const int pos = y - state->scrollDragOffset - state->scrollTrack.top;
                    int sy = (pos * state->maxScroll) / travel;
                    if (sy < 0) sy = 0;
                    if (sy > state->maxScroll) sy = state->maxScroll;
                    if (sy != state->scrollY) {
                        state->scrollY = sy;
                        RECT client{};
                        GetClientRect(hwnd, &client);
                        layout(hwnd, *state, client.right - client.left, client.bottom - client.top, state->dpi);
                    }
                }
                return 0;
            }
            int hover = -1;
            for (size_t i = 0; i < state->chipRects.size(); ++i) {
                const RECT& r = state->chipRects[i].rc;
                if (x >= r.left && x < r.right && y >= r.top && y < r.bottom) { hover = static_cast<int>(i); break; }
            }
            if (hover != state->hoverChip) {
                state->hoverChip = hover;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }
        break;
    }
    case WM_LBUTTONUP: {
        GuiState* state = stateOf(hwnd);
        if (state && state->scrollDragging) {
            state->scrollDragging = false;
            ReleaseCapture();
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        break;
    }
    case WM_MOUSEWHEEL: {
        GuiState* state = stateOf(hwnd);
        if (state && state->maxScroll > 0) {
            const int delta = GET_WHEEL_DELTA_WPARAM(wp);
            const int step = S(state->dpi, 64);
            state->scrollY -= (delta / WHEEL_DELTA) * step;
            if (state->scrollY < 0) state->scrollY = 0;
            if (state->scrollY > state->maxScroll) state->scrollY = state->maxScroll;
            RECT client{};
            GetClientRect(hwnd, &client);
            layout(hwnd, *state, client.right - client.left, client.bottom - client.top, state->dpi);
            return 0;
        }
        break;
    }
    case WM_SETCURSOR: {
        if (LOWORD(lp) == HTCLIENT) {
            GuiState* state = stateOf(hwnd);
            if (state) {
                POINT pt{};
                if (GetCursorPos(&pt)) {
                    ScreenToClient(hwnd, &pt);
                    bool hand = PtInRect(&state->scrollThumb, pt) || PtInRect(&state->scrollTrack, pt);
                    for (const GuiState::ChipHit& hit : state->chipRects) {
                        if (PtInRect(&hit.rc, pt)) { hand = true; break; }
                    }
                    if (!hand) {
                        for (const RECT& r : state->pillRects) {
                            if (PtInRect(&r, pt)) { hand = true; break; }
                        }
                    }
                    if (hand) {
                        SetCursor(LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_HAND)));
                        return TRUE;
                    }
                }
            }
        }
        break;
    }
    case WM_LBUTTONDOWN: {
        // 1.22: click a preset pill to select that built-in profile.
        GuiState* state = stateOf(hwnd);
        if (state) {
            const int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
            POINT pt{ x, y };
            if (PtInRect(&state->scrollThumb, pt)) {
                state->scrollDragging = true;
                state->scrollDragOffset = y - state->scrollThumb.top;
                SetCapture(hwnd);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&state->scrollTrack, pt)) {
                const int dir = y < state->scrollThumb.top ? -1 : 1;
                const int page = std::max(1, (state->bodyBottom - state->bodyTop) - S(state->dpi, 80));
                state->scrollY += dir * page;
                if (state->scrollY < 0) state->scrollY = 0;
                if (state->scrollY > state->maxScroll) state->scrollY = state->maxScroll;
                RECT client{};
                GetClientRect(hwnd, &client);
                layout(hwnd, *state, client.right - client.left, client.bottom - client.top, state->dpi);
                return 0;
            }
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
            // 1.73: click the Simple / Advanced switch in the header.
            for (int i = 0; i < 2; ++i) {
                const RECT& r = state->modeSegRects[i];
                if (r.right > r.left && x >= r.left && x < r.right && y >= r.top && y < r.bottom) {
                    applyMode(hwnd, *state, i == 1);
                    InvalidateRect(hwnd, nullptr, FALSE);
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
            const unsigned long long now = GetTickCount64();
            // 1.18: advance the accent hue and repaint the window + owner-draw controls.
            // 1.67: reduce-motion (allowAnim off) keeps the accent still.
            if (state->rgbCycle && state->allowAnim && applyAccentCycle(now)) {
                RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
            // 1.21: glass backdrop animates on the same tick (1.67: 160 ms cadence,
            // parent only, so children are not repainted every frame).
            if (state->glassTheme) {
                static unsigned long long lastBackdrop = 0;
                if (now - lastBackdrop >= 160) {
                    lastBackdrop = now;
                    RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE);
                }
            }
            // 1.67: drop the armed label when the confirm window closes.
            if (state->restoreArmTick && !confirmWindowOpen(state->restoreArmTick, now, kConfirmWindowMs)) {
                state->restoreArmTick = 0;
                if (state->restoreArmedShown) {
                    state->restoreArmedShown = false;
                    if (state->btnRestore) {
                        SetWindowTextW(state->btnRestore, L"Restore backup");
                        InvalidateRect(state->btnRestore, nullptr, FALSE);
                    }
                }
            }
            if (state->cleanArmTick && !confirmWindowOpen(state->cleanArmTick, now, kConfirmWindowMs)) {
                state->cleanArmTick = 0;
                if (state->cleanArmedShown) {
                    state->cleanArmedShown = false;
                    if (state->btnClean) {
                        SetWindowTextW(state->btnClean, L"Clean traces");
                        InvalidateRect(state->btnClean, nullptr, FALSE);
                    }
                }
            }
            POINT pt{};
            HWND over = GetCursorPos(&pt) ? WindowFromPoint(pt) : nullptr;
            if (over != state->hover) {
                HWND old = state->hover;
                state->hover = over;
                if (old && IsChild(hwnd, old)) InvalidateRect(old, nullptr, FALSE);
                if (over && IsChild(hwnd, over)) {
                    state->hoverAnimId = GetDlgCtrlID(over);
                    state->hoverAnimStart = now;
                    InvalidateRect(over, nullptr, FALSE);
                }
            }
            // 1.72: keep the hover fade and the update spinner moving.
            if (state->hoverAnimId && state->allowAnim && guiAnimProgress(state->hoverAnimStart, now, 140) < 1.0) {
                HWND anim = GetDlgItem(hwnd, state->hoverAnimId);
                if (anim) InvalidateRect(anim, nullptr, FALSE);
            }
            if (state->updateBusy && state->btnUpdate) InvalidateRect(state->btnUpdate, nullptr, FALSE);
            bool overScroll = false;
            if (over == hwnd && GetCursorPos(&pt)) {
                POINT cp = pt;
                ScreenToClient(hwnd, &cp);
                overScroll = PtInRect(&state->scrollThumb, cp) || PtInRect(&state->scrollTrack, cp);
                // 1.22: hover highlight for the preset segments.
                int hovered = -1;
                for (size_t i = 0; i < state->pillRects.size(); ++i) {
                    const RECT& r = state->pillRects[i];
                    if (cp.x >= r.left && cp.x < r.right && cp.y >= r.top && cp.y < r.bottom) { hovered = static_cast<int>(i); break; }
                }
                if (hovered != state->hoverPill) {
                    state->hoverPill = hovered;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                // 1.72: hover highlight for recent run rows.
                int hoverRow = -1;
                const int pad = S(state->dpi, 6);
                for (size_t i = 0; i < state->recentRowRects.size(); ++i) {
                    const RECT& r = state->recentRowRects[i];
                    if (cp.x >= r.left - pad && cp.x < r.right + pad && cp.y >= r.top && cp.y < r.bottom) { hoverRow = static_cast<int>(i); break; }
                }
                if (hoverRow != state->hoverRecentRow) {
                    state->hoverRecentRow = hoverRow;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                // 1.73: hover highlight for the Simple / Advanced switch.
                int hoverMode = -1;
                for (int i = 0; i < 2; ++i) {
                    const RECT& r = state->modeSegRects[i];
                    if (r.right > r.left && cp.x >= r.left && cp.x < r.right && cp.y >= r.top && cp.y < r.bottom) { hoverMode = i; break; }
                }
                if (hoverMode != state->hoverModeSeg) {
                    state->hoverModeSeg = hoverMode;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            } else {
                if (state->hoverPill != -1) {
                    state->hoverPill = -1;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                if (state->hoverRecentRow != -1) {
                    state->hoverRecentRow = -1;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                if (state->hoverModeSeg != -1) {
                    state->hoverModeSeg = -1;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            if (overScroll != state->hoverScroll) {
                state->hoverScroll = overScroll;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            // 1.29: repaint while the accent segment slides to the new preset.
            if (state->allowAnim && state->pillBarFrom >= 0.0 && guiAnimProgress(state->pillBarStart, now, 160) < 1.0) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            // 1.73: repaint while the Simple / Advanced thumb slides.
            if (state->allowAnim && state->modeBarFrom >= 0.0 && guiAnimProgress(state->modeBarStart, now, 160) < 1.0) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            // 1.67: fade the activity dot next to the Output title.
            if (state->activityTick) {
                if (now - state->activityTick < 900) InvalidateRect(hwnd, nullptr, FALSE);
                else {
                    state->activityTick = 0;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        }
        break;
    }
    case WM_MEASUREITEM: {
        GuiState* state = stateOf(hwnd);
        MEASUREITEMSTRUCT* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (state && mis && mis->CtlType == ODT_COMBOBOX) {
            mis->itemHeight = static_cast<UINT>(S(state->dpi, 30));
            return TRUE;
        }
        break;
    }
    case WM_DRAWITEM: {
        GuiState* state = stateOf(hwnd);
        const DRAWITEMSTRUCT* item = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (!state || !item) break;
        if (item->CtlType == ODT_BUTTON) {
            if (item->CtlID == kIdDryRun || item->CtlID == kIdRotateToggle || item->CtlID == kIdAllowSystem || item->CtlID == kIdTemporary || item->CtlID == kIdQuarantine || item->CtlID == kIdAllUsers || item->CtlID == kIdUsbHistory || item->CtlID == kIdRebootDelete || item->CtlID == kIdEventLogs) drawCheckbox(item, *state);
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
        // 1.72: the status lines sit on cards. Paint the card color at their
        // own position so the gradient shows through and no box appears.
        if (id == kIdRotateStatus || id == kIdVerifyStatus || id == kIdSlotStatus || id == kIdAgentStatus) {
            HWND parent = GetParent(control);
            GuiState* state = parent ? stateOf(parent) : nullptr;
            COLORREF bg = gColor[BrSurface];
            if (state) {
                RECT r{};
                GetWindowRect(control, &r);
                MapWindowPoints(HWND_DESKTOP, parent, reinterpret_cast<POINT*>(&r), 2);
                bg = cardSurfaceAt(*state, r);
            }
            SetTextColor(dc, gColor[BrMuted]);
            SetBkColor(dc, bg);
            static HBRUSH statusBrush = nullptr;
            static COLORREF statusColor = 0;
            if (!statusBrush || statusColor != bg) {
                if (statusBrush) DeleteObject(statusBrush);
                statusBrush = CreateSolidBrush(bg);
                statusColor = bg;
            }
            return reinterpret_cast<LRESULT>(statusBrush);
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
            const std::wstring label = guiUpdateButtonLabel(false, true, info->latest);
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
            // 1.68: install it right away, no click needed.
            state->updateBusy = true;
            EnableWindow(GetDlgItem(hwnd, kIdUpdate), FALSE);
            if (state->btnUpdateApply) EnableWindow(state->btnUpdateApply, FALSE);
            appendLog(state->log, "[update] downloading " + info->latest + "...");
            startUpdateApplyAsync(hwnd, *info);
        } else if (state->updateManualCheck) {
            if (!info->checked) appendLog(state->log, "[update] check failed: " + info->error);
            else if (!info->error.empty()) appendLog(state->log, "[update] " + info->error);
            else appendLog(state->log, "[update] up to date (" + info->current + ", latest " + info->latest + ")");
        }
        state->updateManualCheck = false;
        updateSummaryAndControls(hwnd, *state);
        return 0;
    }
    case kMsgUpdateApplied: {
        GuiState* state = stateOf(hwnd);
        std::unique_ptr<UpdateApplyResult> result(reinterpret_cast<UpdateApplyResult*>(lp));
        if (!state || !result) return 0;
        state->updateBusy = false;
        EnableWindow(GetDlgItem(hwnd, kIdUpdate), TRUE);
        if (result->ok) {
            state->updateApplied = true;
            state->updateAvailable = false;
            const std::wstring label = guiUpdateButtonLabel(true, false, state->pendingUpdate.latest);
            if (state->btnUpdateApply) {
                SetWindowTextW(state->btnUpdateApply, label.c_str());
                EnableWindow(state->btnUpdateApply, TRUE);
            }
            appendLog(state->log, "[update] " + result->message + " - restart spectre to use it");
        } else {
            if (state->btnUpdateApply) EnableWindow(state->btnUpdateApply, TRUE);
            appendLog(state->log, "[update] " + result->message);
        }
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
            paintGlassBackdrop(hwnd, dc, state->dpi);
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
            if (state->glassTheme) {
                paintGlassBackdrop(hwnd, dc, state->dpi);
            } else {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                FillRect(dc, &rc, gBrush[BrWindow]);
            }
            drawBrand(dc, *state);
            drawModeToggle(dc, *state);
            drawChips(hwnd, *state, dc);
            if (state->headerRuleRect.right > state->headerRuleRect.left) {
                FillRect(dc, &state->headerRuleRect, gBrush[BrHairline]);
            }
            const int savedClip = SaveDC(dc);
            RECT client{};
            GetClientRect(hwnd, &client);
            IntersectClipRect(dc, 0, state->bodyTop, client.right, state->bodyBottom);
            for (const GuiState::CardPaint& card : state->cards) {
                drawCard(dc, *state, card);
            }
            for (const RECT& divider : state->cardDividers) {
                FillRect(dc, &divider, gBrush[BrHairline]);
            }
            drawPresets(hwnd, *state, dc);
            drawRecentRuns(dc, *state);
            drawLogArea(dc, *state);
            drawOutputActivity(dc, *state);
            if (!state->hint.empty() && state->hintRect.right > state->hintRect.left) {
                const COLORREF hintColor = state->hintTone == GuiToneWarning ? gColor[BrWarning] : gColor[BrMuted];
                drawLabel(dc, state->smallFont, state->hint.c_str(), state->hintRect, hintColor,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            RestoreDC(dc, savedClip);
            drawChipTooltip(hwnd, *state, dc);
            drawFooter(dc, *state);
            drawScrollbar(dc, *state);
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
            applyMode(hwnd, *state, !state->advanced);
            return 0;
        }
        if (id == kIdDryRun) {
            // 1.7: the checkbox is owner drawn (BS_OWNERDRAW): no auto check state, so
            // carry its on/off in the window property instead of BM_GETCHECK.
            setCheckboxOn(state->dryRun, !isCheckboxOn(state->dryRun));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdAllowSystem) {
            setCheckboxOn(state->allowSystem, !isCheckboxOn(state->allowSystem));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdTemporary) {
            setCheckboxOn(state->temporary, !isCheckboxOn(state->temporary));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdQuarantine) {
            setCheckboxOn(state->quarantine, !isCheckboxOn(state->quarantine));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdAllUsers) {
            setCheckboxOn(state->allUsers, !isCheckboxOn(state->allUsers));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdUsbHistory) {
            setCheckboxOn(state->deviceHistory, !isCheckboxOn(state->deviceHistory));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdRebootDelete) {
            setCheckboxOn(state->rebootDelete, !isCheckboxOn(state->rebootDelete));
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdEventLogs) {
            setCheckboxOn(state->eventLogs, !isCheckboxOn(state->eventLogs));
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
            if (c.enabled && !rotateTaskInstalled())
                appendLog(state->log, "[i] auto-rotate on - Install task runs it in the background");
            refreshRotateStatus(*state);
            return 0;
        }
        if (id == kIdRotateTask) {
            std::string error;
            if (rotateTaskInstalled()) {
                if (removeRotateTask(error))
                    appendLog(state->log, "[rotate-task] removed Windows task " + rotateTaskName());
                else
                    appendLog(state->log, "[!] " + error);
            } else if (!state->adminFlag) {
                appendLog(state->log, "[!] run as administrator to install the Windows task");
            } else if (installRotateTask("", error)) {
                appendLog(state->log, "[rotate-task] installed: runs at logon and every hour");
                RotateConfig taskConfig;
                loadRotateConfigFile(taskConfig);
                if (!taskConfig.enabled || taskConfig.intervalHours <= 0)
                    appendLog(state->log, "[i] auto-rotate is off - turn it on so the task does something");
            } else {
                appendLog(state->log, "[!] " + error);
            }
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
        if (id == kIdConsistency) {
            runConsistencyNow(hwnd, *state);
            return 0;
        }
        if (id == kIdAgentRun) {
            runAgentNow(hwnd, *state, false);
            return 0;
        }
        if (id == kIdAgentDryRun) {
            runAgentNow(hwnd, *state, true);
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
            updateSummaryAndControls(hwnd, *state);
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
            updateSummaryAndControls(hwnd, *state);
            return 0;
        }
        if (id == kIdPreview) { runAction(hwnd, *state, "dry"); return 0; }
        if (id == kIdClean) { // 1.60: two-click confirm on a destructive action
            const unsigned long long now = GetTickCount64();
            if (!confirmWindowOpen(state->cleanArmTick, now, kConfirmWindowMs)) {
                state->cleanArmTick = now;
                state->cleanArmedShown = true;
                if (state->btnClean) {
                    SetWindowTextW(state->btnClean, toWide(guiConfirmLabel("Clean traces", true)).c_str());
                    InvalidateRect(state->btnClean, nullptr, FALSE);
                }
                appendLog(state->log, "[i] " + confirmArmLine("clean traces", kConfirmWindowMs));
                return 0;
            }
            state->cleanArmTick = 0;
            state->cleanArmedShown = false;
            if (state->btnClean) {
                SetWindowTextW(state->btnClean, L"Clean traces");
                InvalidateRect(state->btnClean, nullptr, FALSE);
            }
            runAction(hwnd, *state, "clean");
            return 0;
        }
        if (id == kIdRestore) { // 1.60: two-click confirm on a destructive action
            const unsigned long long now = GetTickCount64();
            if (!confirmWindowOpen(state->restoreArmTick, now, kConfirmWindowMs)) {
                state->restoreArmTick = now;
                state->restoreArmedShown = true;
                if (state->btnRestore) {
                    SetWindowTextW(state->btnRestore, toWide(guiConfirmLabel("Restore backup", true)).c_str());
                    InvalidateRect(state->btnRestore, nullptr, FALSE);
                }
                appendLog(state->log, "[i] " + confirmArmLine("restore", kConfirmWindowMs));
                return 0;
            }
            state->restoreArmTick = 0;
            state->restoreArmedShown = false;
            if (state->btnRestore) {
                SetWindowTextW(state->btnRestore, L"Restore backup");
                InvalidateRect(state->btnRestore, nullptr, FALSE);
            }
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
        if (id == kIdUpdateApply) {
            if (state->updateApplied) {
                wchar_t module[MAX_PATH]{};
                if (GetModuleFileNameW(nullptr, module, MAX_PATH)) {
                    ShellExecuteW(nullptr, L"open", module, L"--gui", nullptr, SW_SHOWNORMAL);
                }
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                return 0;
            }
            if (state->updateBusy) return 0;
            if (state->updateChecked && state->updateAvailable) {
                state->updateBusy = true;
                if (state->btnUpdateApply) EnableWindow(state->btnUpdateApply, FALSE);
                appendLog(state->log, "[update] downloading " + state->pendingUpdate.latest + "...");
                startUpdateApplyAsync(hwnd, state->pendingUpdate);
            }
            return 0;
        }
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
            if (state->strongFont) DeleteObject(state->strongFont);
            if (state->smallFont) DeleteObject(state->smallFont);
            if (state->logFont) DeleteObject(state->logFont);
            if (state->wordFont) DeleteObject(state->wordFont);
            if (state->monoFont) DeleteObject(state->monoFont);
            if (state->microFont) DeleteObject(state->microFont);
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
    const int mode = guiLayoutMode(contentWidth);
    const bool narrow = mode == 0;
    const bool wide = mode == 2;
    const bool adv = state.advanced;
    const int gap = S(scale, 8);
    const int cardGap = S(scale, 12);
    const int innerPad = narrow ? S(scale, 14) : S(scale, 16);
    const int cardHeader = S(scale, 38);
    const int cardBottom = S(scale, 12);

    state.cards.clear();
    state.cardDividers.clear();
    state.captions.clear();
    state.hint.clear();
    state.hintRect = RECT{ 0, 0, 0, 0 };
    state.logCaptionRect = RECT{ 0, 0, 0, 0 };
    state.pillRowRect = RECT{ 0, 0, 0, 0 };
    state.footerNoteRect = RECT{ 0, 0, 0, 0 };
    state.footerLineRect = RECT{ 0, 0, 0, 0 };
    state.scrollTrack = RECT{ 0, 0, 0, 0 };
    state.scrollThumb = RECT{ 0, 0, 0, 0 };
    state.chipRects.clear();
    state.recentEmptyRect = RECT{ 0, 0, 0, 0 };
    state.recentRowRects.clear();
    state.logStatusRect = RECT{ 0, 0, 0, 0 };
    state.outputCardRect = RECT{ 0, 0, 0, 0 };
    state.versionChipRect = RECT{ 0, 0, 0, 0 };
    state.brandMarkRect = RECT{ 0, 0, 0, 0 };
    state.headerRuleRect = RECT{ 0, 0, 0, 0 };
    state.modeTrackRect = RECT{ 0, 0, 0, 0 };
    state.modeSegRects[0] = RECT{ 0, 0, 0, 0 };
    state.modeSegRects[1] = RECT{ 0, 0, 0, 0 };
    state.chipArea = RECT{ 0, 0, 0, 0 };
    state.chipsWrapped = false;

    auto placeAbs = [&](HWND child, int x, int y, int w, int h) {
        if (!child) return;
        if (w < 0) w = 0;
        if (h < 0) h = 0;
        MoveWindow(child, x, y, w, h, TRUE);
    };

    // ---- header (fixed) ----
    const int brandH = S(scale, 34);
    const int brandY = S(scale, 18);
    const int markSize = S(scale, 30);
    int wordW = 0, versionW = 0;
    {
        HDC dc = GetDC(hwnd);
        if (dc) {
            HGDIOBJ old = state.titleFont ? SelectObject(dc, state.titleFont) : nullptr;
            SIZE sz{};
            GetTextExtentPoint32W(dc, L"SPECTRE", 7, &sz);
            wordW = sz.cx + S(scale, 2) * 6;
            if (old) SelectObject(dc, old);
            old = state.monoFont ? SelectObject(dc, state.monoFont) : nullptr;
            const std::wstring vt = L"v" + toWide(versionString());
            GetTextExtentPoint32W(dc, vt.c_str(), static_cast<int>(vt.size()), &sz);
            versionW = sz.cx + S(scale, 16);
            if (old) SelectObject(dc, old);
            ReleaseDC(hwnd, dc);
        }
    }
    const int brandW = markSize + S(scale, 10) + wordW + S(scale, 10) + versionW;
    state.titleRect = RECT{ left, brandY, left + brandW, brandY + brandH };
    state.brandMarkRect = RECT{ left, brandY + (brandH - markSize) / 2, left + markSize, brandY + (brandH - markSize) / 2 + markSize };
    state.versionChipRect = RECT{ left + markSize + S(scale, 10) + wordW + S(scale, 10),
                                  brandY + (brandH - S(scale, 22)) / 2,
                                  left + brandW, brandY + (brandH - S(scale, 22)) / 2 + S(scale, 22) };
    const std::vector<GuiChip> chips = statusChipsFor(state);
    ChipLayout cl{};
    {
        HDC dc = GetDC(hwnd);
        if (dc) {
            cl = measureChips(dc, state.smallFont, chips, scale);
            ReleaseDC(hwnd, dc);
        }
    }
    const int chipH = S(scale, 26);
    // 1.73: Simple / Advanced switch sits in the header, right after the brand.
    const int modeH = S(scale, 26);
    int segW[2] = { S(scale, 64), S(scale, 78) };
    {
        HDC dc = GetDC(hwnd);
        if (dc) {
            HGDIOBJ old = state.smallFont ? SelectObject(dc, state.smallFont) : nullptr;
            const wchar_t* labels[2] = { L"Simple", L"Advanced" };
            for (int i = 0; i < 2; ++i) {
                SIZE sz{};
                GetTextExtentPoint32W(dc, labels[i], static_cast<int>(std::wcslen(labels[i])), &sz);
                segW[i] = std::max(S(scale, 64), static_cast<int>(sz.cx) + S(scale, 24));
            }
            if (old) SelectObject(dc, old);
            ReleaseDC(hwnd, dc);
        }
    }
    const int modeInset = S(scale, 3);
    const int modeW = segW[0] + segW[1] + modeInset * 2;
    const bool inlineHeader = !narrow && (brandW + S(scale, 12) + modeW + S(scale, 16) + cl.total <= contentWidth);
    int modeX = left + brandW + S(scale, 12);
    int modeY = brandY + (brandH - modeH) / 2;
    if (inlineHeader) {
        state.chipsWrapped = false;
        state.chipArea = RECT{ left + contentWidth - cl.total, brandY + (brandH - chipH) / 2,
                               left + contentWidth, brandY + (brandH - chipH) / 2 + chipH };
        state.headerBottom = brandY + brandH + S(scale, 14);
    } else {
        state.chipsWrapped = true;
        modeX = left;
        modeY = brandY + brandH + S(scale, 8);
        const int chipTop = modeY + modeH + S(scale, 8);
        const int rows = guiChipRows(cl.widths, cl.gap, contentWidth);
        const int rowGap = S(scale, 6);
        const int chipsH = rows * chipH + (rows > 0 ? rows - 1 : 0) * rowGap;
        state.chipArea = RECT{ left, chipTop, left + contentWidth, chipTop + chipsH };
        state.headerBottom = chipTop + chipsH + S(scale, 14);
    }
    state.modeTrackRect = RECT{ modeX, modeY, modeX + modeW, modeY + modeH };
    state.modeSegRects[0] = RECT{ modeX + modeInset, modeY + modeInset, modeX + modeInset + segW[0], modeY + modeH - modeInset };
    state.modeSegRects[1] = RECT{ state.modeSegRects[0].right, modeY + modeInset, modeX + modeW - modeInset, modeY + modeH - modeInset };
    state.headerRuleRect = RECT{ left, state.headerBottom - 1, left + contentWidth, state.headerBottom };

    // ---- footer (fixed) ----
    const int footerH = S(scale, 44);
    state.clientHeight = height;
    state.clientWidth = width;
    state.footerTop = height - footerH;
    if (state.footerTop < state.headerBottom + S(scale, 40)) state.footerTop = state.headerBottom + S(scale, 40);
    state.bodyTop = state.headerBottom;
    state.bodyBottom = state.footerTop;
    const int viewportH = std::max(0, state.bodyBottom - state.bodyTop);
    const int closeW = S(scale, 92);
    const int closeH = S(scale, 30);
    placeAbs(state.btnExit, left + contentWidth - closeW, state.footerTop + (footerH - closeH) / 2, closeW, closeH);
    state.footerNoteRect = RECT{ left, state.footerTop + (footerH - S(scale, 18)) / 2,
                                 left + contentWidth - closeW - S(scale, 12), state.footerTop + (footerH + S(scale, 18)) / 2 };
    state.footerLineRect = RECT{ left, state.footerTop, left + contentWidth, state.footerTop + 1 };

    // ---- body content ----
    if (state.scrollY > state.maxScroll) state.scrollY = state.maxScroll;
    if (state.scrollY < 0) state.scrollY = 0;
    const int baseY = state.bodyTop - state.scrollY;
    auto clipChild = [&](HWND child, int vy, int w, int h) {
        if (!child) return;
        const int top = baseY + vy;
        const int bottom = top + h;
        const int visTop = std::max(top, state.bodyTop);
        const int visBottom = std::min(bottom, state.bodyBottom);
        if (w <= 0 || h <= 0 || visBottom <= visTop) {
            HRGN empty = CreateRectRgn(0, 0, 0, 0);
            if (empty) SetWindowRgn(child, empty, TRUE);
        } else if (visTop > top || visBottom < bottom) {
            HRGN rgn = CreateRectRgn(0, visTop - top, w, visBottom - top);
            if (rgn) SetWindowRgn(child, rgn, TRUE);
        } else {
            SetWindowRgn(child, nullptr, TRUE);
        }
    };
    auto placeBody = [&](HWND child, int x, int vy, int w, int h) {
        if (!child) return;
        if (w < 0) w = 0;
        if (h < 0) h = 0;
        MoveWindow(child, x, baseY + vy, w, h, TRUE);
        clipChild(child, vy, w, h);
    };
    auto hide = [&](HWND child) { placeBody(child, 0, 0, 0, 0); };
    auto addCard = [&](int x, int vy, int w, int h, const wchar_t* title, const std::wstring& meta, int metaTone = GuiToneMuted) {
        state.cards.push_back({ RECT{ x, baseY + vy, x + w, baseY + vy + h }, title, meta, metaTone });
    };

    auto buildProfileCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int comboH = S(scale, 30);
        placeBody(state.profile, innerX, cy, innerW, comboH);
        cy += comboH + S(scale, 8);
        const int segH = S(scale, 32);
        state.pillRowRect = RECT{ innerX, baseY + cy, innerX + innerW, baseY + cy + segH };
        cy += segH + S(scale, 10);
        state.cardDividers.push_back(RECT{ innerX, baseY + cy, innerX + innerW, baseY + cy + 1 });
        cy += S(scale, 11);
        int summaryH = S(scale, 70);
        {
            HDC dc = GetDC(hwnd);
            if (dc) {
                summaryH = summaryHeightFor(dc, state, innerW);
                ReleaseDC(hwnd, dc);
            }
        }
        placeBody(state.summary, innerX, cy, innerW, summaryH);
        cy += summaryH + cardBottom;
        const ProfileEntry* entry = selectedProfile(state.profile);
        const std::wstring meta = entry ? toWide(entry->description) : L"no profile selected";
        addCard(x, vy, w, cy - vy, L"Profile", meta);
        return cy - vy;
    };

    auto buildActionsCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        if (adv) {
            placeBody(state.dryRun, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.allowSystem, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.temporary, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.quarantine, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.allUsers, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.deviceHistory, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.rebootDelete, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            placeBody(state.eventLogs, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
        }
        const int primaryH = S(scale, 42);
        const int secondaryH = S(scale, 34);
        if (narrow) {
            placeBody(state.btnSpoof, innerX, cy, innerW, primaryH);
            cy += primaryH + gap;
            const int half = (innerW - gap) / 2;
            placeBody(state.btnPreview, innerX, cy, half, secondaryH);
            placeBody(state.btnRestore, innerX + half + gap, cy, innerW - half - gap, secondaryH);
            cy += secondaryH + gap;
            placeBody(state.btnClean, innerX, cy, innerW, secondaryH);
            cy += secondaryH + gap;
        } else {
            const int half = (innerW - gap) / 2;
            placeBody(state.btnSpoof, innerX, cy, half, primaryH);
            placeBody(state.btnPreview, innerX + half + gap, cy, innerW - half - gap, primaryH);
            cy += primaryH + gap;
            placeBody(state.btnRestore, innerX, cy, half, secondaryH);
            placeBody(state.btnClean, innerX + half + gap, cy, innerW - half - gap, secondaryH);
            cy += secondaryH + gap;
        }
        if (adv && !narrow) {
            std::vector<HWND> extra;
            extra.push_back(state.btnRefresh);
            extra.push_back(state.btnUpdate);
            if (!state.adminFlag) extra.push_back(state.btnElevate);
            if (state.updateAvailable || state.updateApplied) extra.push_back(state.btnUpdateApply);
            const int n = static_cast<int>(extra.size());
            const int bw = (innerW - gap * (n - 1)) / n;
            for (int i = 0; i < n; ++i) {
                const int cw = (i == n - 1) ? innerW - i * (bw + gap) : bw;
                placeBody(extra[static_cast<size_t>(i)], innerX + i * (bw + gap), cy, cw, S(scale, 30));
            }
            cy += S(scale, 30) + gap;
        }
        state.hint = toWide(guiHintText(state.adminFlag, state.summaryDry, state.backupExists, state.summaryHasProfile));
        state.hintTone = (state.summaryDry || !state.adminFlag) ? GuiToneWarning : GuiToneMuted;
        const int hintH = narrow ? S(scale, 32) : S(scale, 18);
        state.hintRect = RECT{ innerX, baseY + cy, innerX + innerW, baseY + cy + hintH };
        cy += hintH + cardBottom;
        addCard(x, vy, w, cy - vy, L"Actions", L"");
        return cy - vy;
    };

    auto buildMaintenanceCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        std::vector<HWND> extra;
        extra.push_back(state.btnRefresh);
        extra.push_back(state.btnUpdate);
        if (!state.adminFlag) extra.push_back(state.btnElevate);
        if (state.updateAvailable || state.updateApplied) extra.push_back(state.btnUpdateApply);
        const int rowH = S(scale, 30);
        for (size_t i = 0; i < extra.size(); i += 2) {
            if (i + 1 < extra.size()) {
                const int half = (innerW - gap) / 2;
                placeBody(extra[i], innerX, cy, half, rowH);
                placeBody(extra[i + 1], innerX + half + gap, cy, innerW - half - gap, rowH);
            } else {
                placeBody(extra[i], innerX, cy, innerW, rowH);
            }
            cy += rowH + gap;
        }
        cy += cardBottom - gap;
        addCard(x, vy, w, cy - vy, L"Maintenance", L"");
        return cy - vy;
    };

    auto buildRecentCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int maxRows = narrow ? 3 : 4;
        const auto& runs = state.recentRuns;
        if (runs.empty()) {
            state.recentEmptyRect = RECT{ innerX, baseY + cy, innerX + innerW, baseY + cy + S(scale, 44) };
            cy += S(scale, 44) + S(scale, 10);
        } else {
            const int count = std::min<int>(maxRows, static_cast<int>(runs.size()));
            for (int i = 0; i < count; ++i) {
                state.recentRowRects.push_back(RECT{ innerX, baseY + cy, innerX + innerW, baseY + cy + S(scale, 26) });
                cy += S(scale, 26);
            }
            cy += S(scale, 8);
        }
        cy += cardBottom - S(scale, 8);
        const std::wstring meta = runs.empty() ? L"no runs yet"
            : toWide(std::to_string(runs.size()) + (runs.size() == 1 ? " run" : " runs"));
        addCard(x, vy, w, cy - vy, L"Recent runs", meta);
        return cy - vy;
    };

    auto buildRotateCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int rowH = S(scale, 30);
        const int taskW = S(scale, 120);
        if (narrow) {
            placeBody(state.rotateToggle, innerX, cy, innerW, S(scale, 26));
            cy += S(scale, 26) + gap;
            const int comboW = S(scale, 104);
            placeBody(state.rotateHours, innerX, cy, comboW, rowH);
            placeBody(state.btnRotateNow, innerX + comboW + gap, cy, innerW - comboW - gap, rowH);
            cy += rowH + gap;
            placeBody(state.btnRotateTask, innerX, cy, innerW, rowH);
            cy += rowH + S(scale, 8);
            placeBody(state.rotateStatus, innerX, cy, innerW, S(scale, 16));
            cy += S(scale, 16) + cardBottom;
        } else {
            const int comboW = S(scale, 104);
            const int btnW = S(scale, 120);
            placeBody(state.rotateToggle, innerX, cy + S(scale, 2), innerW - comboW - btnW - gap * 2, S(scale, 26));
            placeBody(state.rotateHours, innerX + innerW - btnW - gap - comboW, cy, comboW, rowH);
            placeBody(state.btnRotateNow, innerX + innerW - btnW, cy, btnW, rowH);
            cy += rowH + gap;
            placeBody(state.btnRotateTask, innerX, cy, taskW, rowH);
            placeBody(state.rotateStatus, innerX + taskW + gap, cy, innerW - taskW - gap, rowH);
            cy += rowH + cardBottom;
        }
        addCard(x, vy, w, cy - vy, L"Auto-rotate", L"");
        return cy - vy;
    };

    auto buildDriftCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int rowH = S(scale, 30);
        if (narrow) {
            const int half = (innerW - gap) / 2;
            placeBody(state.btnVerifyNow, innerX, cy, half, rowH);
            placeBody(state.btnDoctor, innerX + half + gap, cy, innerW - half - gap, rowH);
            cy += rowH + gap;
            placeBody(state.btnConsistency, innerX, cy, half, rowH);
            placeBody(state.btnExportCsv, innerX + half + gap, cy, innerW - half - gap, rowH);
            cy += rowH + gap;
            placeBody(state.btnStream, innerX, cy, innerW, S(scale, 28));
            cy += S(scale, 28) + S(scale, 10);
        } else {
            const int w1 = S(scale, 116);
            const int w2 = S(scale, 116);
            placeBody(state.btnVerifyNow, innerX, cy, w1, rowH);
            placeBody(state.btnDoctor, innerX + w1 + gap, cy, w2, rowH);
            placeBody(state.btnExportCsv, innerX + w1 + w2 + gap * 2, cy, innerW - w1 - w2 - gap * 2, rowH);
            cy += rowH + gap;
            const int half = (innerW - gap) / 2;
            placeBody(state.btnConsistency, innerX, cy, half, S(scale, 28));
            placeBody(state.btnStream, innerX + half + gap, cy, innerW - half - gap, S(scale, 28));
            cy += S(scale, 28) + S(scale, 10);
        }
        const int metaW = S(scale, 170);
        placeBody(state.verifyStatus, x + w - innerPad - metaW, vy + S(scale, 11), metaW, S(scale, 18));
        cy += cardBottom - S(scale, 10);
        addCard(x, vy, w, cy - vy, L"Drift check", L"");
        return cy - vy;
    };

    auto buildAgentCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int rowH = S(scale, 30);
        placeBody(state.agentStatus, innerX, cy, innerW, S(scale, 18));
        cy += S(scale, 18) + S(scale, 8);
        if (narrow) {
            const int half = (innerW - gap) / 2;
            placeBody(state.btnAgentRun, innerX, cy, half, rowH);
            placeBody(state.btnAgentDryRun, innerX + half + gap, cy, innerW - half - gap, rowH);
        } else {
            const int btnW = S(scale, 132);
            placeBody(state.btnAgentRun, innerX, cy, btnW, rowH);
            placeBody(state.btnAgentDryRun, innerX + btnW + gap, cy, btnW, rowH);
        }
        cy += rowH + cardBottom;
        addCard(x, vy, w, cy - vy, L"Repo agent", L"observe · decide · act · learn");
        return cy - vy;
    };

    auto buildSlotsCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        placeBody(state.slotCombo, innerX, cy, innerW, S(scale, 30));
        cy += S(scale, 30) + gap;
        const int rowH = S(scale, 30);
        const int third = (innerW - gap * 2) / 3;
        placeBody(state.btnSlotSave, innerX, cy, third, rowH);
        placeBody(state.btnSlotRestore, innerX + third + gap, cy, third, rowH);
        placeBody(state.btnSlotDelete, innerX + (third + gap) * 2, cy, innerW - (third + gap) * 2, rowH);
        cy += rowH + S(scale, 8);
        placeBody(state.slotStatus, innerX, cy, innerW, S(scale, 16));
        cy += S(scale, 16) + cardBottom;
        const std::wstring meta = state.slotCount <= 0 ? L"none saved" : toWide(std::to_string(state.slotCount) + " saved");
        addCard(x, vy, w, cy - vy, L"Backup slots", meta);
        return cy - vy;
    };

    auto buildDisplayCard = [&](int x, int vy, int w) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int cy = vy + cardHeader;
        const int rowH = S(scale, 30);
        if (innerW >= S(scale, 300)) {
            HWND btns[3] = { state.btnAccent, state.btnRgb, state.btnTheme };
            const int bw = (innerW - gap * 2) / 3;
            for (int i = 0; i < 3; ++i) {
                const int cw = (i == 2) ? innerW - i * (bw + gap) : bw;
                placeBody(btns[i], innerX + i * (bw + gap), cy, cw, rowH);
            }
            cy += rowH + cardBottom;
        } else {
            const int half = (innerW - gap) / 2;
            placeBody(state.btnAccent, innerX, cy, half, rowH);
            placeBody(state.btnRgb, innerX + half + gap, cy, innerW - half - gap, rowH);
            cy += rowH + gap;
            placeBody(state.btnTheme, innerX, cy, innerW, rowH);
            cy += rowH + cardBottom;
        }
        addCard(x, vy, w, cy - vy, L"Display", L"");
        return cy - vy;
    };

    auto buildOutputCard = [&](int x, int vy, int w, int minH) -> int {
        const int innerX = x + innerPad;
        const int innerW = w - innerPad * 2;
        int headerH = cardHeader;
        if (adv) {
            HWND tools[5] = { state.btnCopyLog, state.btnSaveLog, state.btnReport, state.btnSaveReport, state.btnMasked };
            const int n = 5;
            const int minBtnW = S(scale, 92);
            const int perRow = std::max(1, (innerW + gap) / (minBtnW + gap));
            const int cols = std::min(n, perRow);
            const int toolH = S(scale, 28);
            const int rows = (n + cols - 1) / cols;
            int ty = vy + cardHeader;
            for (int i = 0; i < n; ++i) {
                const int row = i / cols;
                const int col = i % cols;
                const int inRow = std::min(cols, n - row * cols);
                const int bw = (innerW - gap * (inRow - 1)) / inRow;
                placeBody(tools[i], innerX + col * (bw + gap), ty + row * (toolH + gap), bw, toolH);
            }
            headerH = cardHeader + rows * (toolH + gap) + S(scale, 2);
        }
        const int logMinH = S(scale, narrow ? 200 : 260);
        const int statusStripH = S(scale, 26);
        const int cardH = std::max(minH, headerH + logMinH + statusStripH + cardBottom);
        const int logY = vy + headerH;
        const int logH = cardH - headerH - statusStripH - cardBottom;
        state.logRect = RECT{ innerX, baseY + logY, innerX + innerW, baseY + logY + logH };
        state.logStatusRect = RECT{ innerX, baseY + logY + logH + S(scale, 6), innerX + innerW, baseY + logY + logH + S(scale, 6) + S(scale, 18) };
        placeBody(state.log, innerX + 1, logY + 1, innerW - 2, logH - 2);
        if (state.log) {
            const int r = S(scale, 6);
            const int lw = innerW - 2;
            const int lh = logH - 2;
            const int top = baseY + logY + 1;
            const int visTop = std::max(top, state.bodyTop) - top;
            const int visBottom = std::min(top + lh, state.bodyBottom) - top;
            HRGN rgn = nullptr;
            if (lw <= 0 || lh <= 0 || visBottom <= visTop) {
                rgn = CreateRectRgn(0, 0, 0, 0);
            } else {
                rgn = CreateRoundRectRgn(0, 0, lw + 1, lh + 1, r * 2, r * 2);
                if (rgn && (visTop > 0 || visBottom < lh)) {
                    HRGN clip = CreateRectRgn(0, visTop, lw + 1, visBottom);
                    if (clip) {
                        CombineRgn(rgn, rgn, clip, RGN_AND);
                        DeleteObject(clip);
                    }
                }
            }
            if (rgn) SetWindowRgn(state.log, rgn, TRUE);
            wchar_t className[32]{};
            GetClassNameW(state.log, className, static_cast<int>(sizeof(className) / sizeof(className[0])));
            if (std::wcscmp(className, MSFTEDIT_CLASS) == 0) {
                RECT textRect{ S(scale, 12), 0, innerW - S(scale, 12), logH };
                if (textRect.right > textRect.left && textRect.bottom > textRect.top) {
                    SendMessageW(state.log, EM_SETRECT, 0, reinterpret_cast<LPARAM>(&textRect));
                }
                scrollLogToEnd(state.log);
            }
        }
        state.outputCardRect = RECT{ x, baseY + vy, x + w, baseY + vy + cardH };
        addCard(x, vy, w, cardH, L"Output", L"");
        return cardH;
    };

    int contentH = 0;
    if (wide) {
        const int colGap = S(scale, 16);
        int leftW = contentWidth * 42 / 100;
        if (leftW < S(scale, 440)) leftW = S(scale, 440);
        if (leftW > S(scale, 540)) leftW = S(scale, 540);
        if (leftW > contentWidth - S(scale, 360)) leftW = contentWidth - S(scale, 360);
        const int rightW = contentWidth - leftW - colGap;
        const int rightX = left + leftW + colGap;
        int ly = 0;
        ly += buildProfileCard(left, ly, leftW) + cardGap;
        ly += buildActionsCard(left, ly, leftW) + cardGap;
        if (!adv) {
            ly += buildRecentCard(left, ly, leftW) + cardGap;
        } else {
            ly += buildRotateCard(left, ly, leftW) + cardGap;
            ly += buildAgentCard(left, ly, leftW) + cardGap;
            ly += buildDriftCard(left, ly, leftW) + cardGap;
            ly += buildSlotsCard(left, ly, leftW) + cardGap;
        }
        ly += buildDisplayCard(left, ly, leftW) + cardGap;
        const int leftH = ly - cardGap;
        const int rightH = buildOutputCard(rightX, 0, rightW, std::max(viewportH, leftH));
        contentH = std::max(leftH, rightH);
    } else {
        int cy = 0;
        cy += buildProfileCard(left, cy, contentWidth) + cardGap;
        cy += buildActionsCard(left, cy, contentWidth) + cardGap;
        cy += buildOutputCard(left, cy, contentWidth, 0) + cardGap;
        if (!adv) {
            cy += buildRecentCard(left, cy, contentWidth) + cardGap;
        } else {
            if (narrow) cy += buildMaintenanceCard(left, cy, contentWidth) + cardGap;
            cy += buildRotateCard(left, cy, contentWidth) + cardGap;
            cy += buildAgentCard(left, cy, contentWidth) + cardGap;
            cy += buildDriftCard(left, cy, contentWidth) + cardGap;
            cy += buildSlotsCard(left, cy, contentWidth) + cardGap;
        }
        cy += buildDisplayCard(left, cy, contentWidth) + cardGap;
        contentH = cy - cardGap;
    }

    state.contentHeight = contentH;
    const int newMaxScroll = std::max(0, contentH - viewportH);
    if (state.scrollY > newMaxScroll) {
        state.scrollY = newMaxScroll;
        state.maxScroll = newMaxScroll;
        layout(hwnd, state, width, height, scale);
        return;
    }
    state.maxScroll = newMaxScroll;
    if (state.maxScroll > 0) {
        const int sbW = S(scale, 6);
        int sbX = left + contentWidth + S(scale, 6);
        if (sbX + sbW > width - S(scale, 4)) sbX = width - S(scale, 10);
        state.scrollTrack = RECT{ sbX, state.bodyTop + S(scale, 4), sbX + sbW, state.bodyBottom - S(scale, 4) };
        const int trackH = state.scrollTrack.bottom - state.scrollTrack.top;
        int thumbH = trackH * viewportH / std::max(1, contentH);
        if (thumbH < S(scale, 28)) thumbH = S(scale, 28);
        if (thumbH > trackH) thumbH = trackH;
        const int travel = trackH - thumbH;
        const int thumbY = state.scrollTrack.top + (state.maxScroll > 0 ? travel * state.scrollY / state.maxScroll : 0);
        state.scrollThumb = RECT{ sbX, thumbY, sbX + sbW, thumbY + thumbH };
    }

    // Hide controls that do not belong to the current view.
    if (!adv) {
        hide(state.dryRun);
        hide(state.allowSystem);
        hide(state.temporary);
        hide(state.quarantine);
        hide(state.allUsers);
        hide(state.deviceHistory);
        hide(state.rebootDelete);
        hide(state.eventLogs);
        hide(state.btnRefresh);
        hide(state.btnUpdate);
        hide(state.btnElevate);
        hide(state.btnCopyLog);
        hide(state.btnReport);
        hide(state.btnMasked);
        hide(state.btnSaveLog);
        hide(state.btnSaveReport);
        hide(state.rotateToggle);
        hide(state.rotateHours);
        hide(state.btnRotateNow);
        hide(state.btnRotateTask);
        hide(state.rotateStatus);
        hide(state.btnVerifyNow);
        hide(state.verifyStatus);
        hide(state.btnExportCsv);
        hide(state.btnDoctor);
        hide(state.btnConsistency);
        hide(state.btnAgentRun);
        hide(state.btnAgentDryRun);
        hide(state.agentStatus);
        hide(state.btnStream);
        hide(state.slotCombo);
        hide(state.btnSlotSave);
        hide(state.btnSlotRestore);
        hide(state.btnSlotDelete);
        hide(state.slotStatus);
    }
    if (!state.updateAvailable && !state.updateApplied) hide(state.btnUpdateApply);
    if (state.adminFlag) hide(state.btnElevate);
    hide(state.profileLabel);
    hide(state.title);
    hide(state.btnMode); // 1.73: the Simple / Advanced switch lives in the header now

    InvalidateRect(hwnd, nullptr, FALSE);
}


} // namespace

// 1.72: blend two colors. t=0 gives a, t=1 gives b. Pure, tested.
COLORREF guiBlendColor(COLORREF a, COLORREF b, double t)
{
    if (t <= 0.0) return a;
    if (t >= 1.0) return b;
    auto mix = [t](int x, int y) {
        const double v = static_cast<double>(x) + (static_cast<double>(y) - static_cast<double>(x)) * t;
        return static_cast<int>(v + 0.5);
    };
    return RGB(mix(GetRValue(a), GetRValue(b)), mix(GetGValue(a), GetGValue(b)), mix(GetBValue(a), GetBValue(b)));
}

// 1.72: which small line icon sits before the label of a button. Pure, tested.
int guiControlIcon(int controlId)
{
    switch (controlId) {
    case kIdSpoof: return GuiIconShuffle;
    case kIdPreview: return GuiIconEye;
    case kIdRestore: return GuiIconUndo;
    case kIdClean: return GuiIconSpark;
    case kIdRefresh: return GuiIconRefresh;
    case kIdUpdate: return GuiIconDownload;
    case kIdRotateNow: return GuiIconRotate;
    case kIdRotateTask: return GuiIconClock;
    case kIdVerifyNow: return GuiIconShield;
    case kIdDoctor: return GuiIconPulse;
    case kIdConsistency: return GuiIconCheck;
    case kIdAgentRun: return GuiIconPulse;
    case kIdAgentDryRun: return GuiIconEye;
    case kIdExportCsv: return GuiIconDownload;
    case kIdStream: return GuiIconEye;
    case kIdCopyLog:
    case kIdReport:
    case kIdMaskedIds: return GuiIconCopy;
    case kIdSaveLog:
    case kIdSaveReport:
    case kIdSlotSave: return GuiIconSave;
    case kIdSlotRestore: return GuiIconUpload;
    case kIdSlotDelete: return GuiIconTrash;
    case kIdAccent: return GuiIconPalette;
    case kIdTheme: return GuiIconMoon;
    case kIdMode: return GuiIconLayout;
    default: return GuiIconNone;
    }
}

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
    out += "  edid="; // 1.77
    out += options.edid ? "on" : "off";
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
        kIdRotateToggle, kIdRotateHours, kIdRotateNow, kIdRotateStatus, kIdRotateTask,
        kIdVerifyNow, kIdVerifyStatus, kIdExportCsv, kIdDoctor, kIdConsistency, kIdStream, kIdAccent,
        kIdSlotCombo, kIdSlotSave, kIdSlotRestore, kIdSlotDelete, kIdSlotStatus, kIdAllowSystem, kIdTemporary,
        kIdQuarantine, kIdAllUsers, kIdUsbHistory, kIdRebootDelete, kIdEventLogs,
        kIdAgentRun, kIdAgentDryRun, kIdAgentStatus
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
    return auditMaskId(value);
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

std::wstring guiUpdateButtonLabel(bool applied, bool available, const std::string& version)
{
    if (applied) return L"Restart to use " + toWide(version);
    if (available) return L"Update to " + toWide(version);
    return {};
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

// 1.21: animated glass backdrop. Two soft lights drift across a dark base;
// x/y/phase in 0..1. Pure and deterministic. 1.67: deeper ink base and calmer
// glow so cards sit on top without the backdrop competing with them.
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
    const double baseR = 7.0, baseG = 10.0, baseB = 15.0;
    const double light1R = 6.0, light1G = 40.0, light1B = 31.0;   // mint glow, top left
    const double light2R = 6.0, light2G = 21.0, light2B = 42.0;   // cold steel, bottom right
    r = static_cast<int>(baseR + light1R * l1 + light2R * l2);
    g = static_cast<int>(baseG + light1G * l1 + light2G * l2);
    b = static_cast<int>(baseB + light1B * l1 + light2B * l2);
    // 1.72: gentle vignette so the center cards stay the focus.
    const double edge = std::max(std::fabs(px), std::fabs(py));
    const double vig = 1.0 - 0.24 * smooth((edge - 0.55) / 0.45);
    r = static_cast<int>(r * vig);
    g = static_cast<int>(g * vig);
    b = static_cast<int>(b * vig);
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

// 1.67: redesign helpers (pure, tested).
std::vector<GuiToggle> guiSummaryToggles(const SpoofOptions& options)
{
    return {
        { "Registry", options.registry },
        { "SMBIOS", options.smbios },
        { "EDID", options.edid }, // 1.77
        { "Volume", options.volume },
        { "MAC", options.mac },
        { "Hostname", options.hostname },
        { "Traces", options.traces },
        { "Caches", options.cleanCaches },
    };
}

std::string guiHintText(bool admin, bool dryRun, bool backupExists, bool hasProfile)
{
    if (!hasProfile) return "Pick a profile first.";
    if (dryRun) return "Dry run is on. Nothing will be written.";
    if (!admin) return "Not elevated. Some changes need admin.";
    if (!backupExists) return "No backup yet. One is written before the first spoof.";
    return "Ready. Spoof now writes a backup first.";
}

std::string guiRunTimeLabel(const std::string& timestamp)
{
    if (timestamp.size() >= 15 && timestamp[8] == '-') {
        bool digits = true;
        for (int i = 0; i < 15; ++i) {
            if (i == 8) continue;
            if (timestamp[static_cast<size_t>(i)] < '0' || timestamp[static_cast<size_t>(i)] > '9') {
                digits = false;
                break;
            }
        }
        if (digits) {
            return timestamp.substr(0, 4) + "-" + timestamp.substr(4, 2) + "-" + timestamp.substr(6, 2)
                + " " + timestamp.substr(9, 2) + ":" + timestamp.substr(11, 2);
        }
    }
    return timestamp;
}

int guiRunTone(const std::string& action)
{
    if (action.find("failed") != std::string::npos) return GuiToneDanger;
    if (action == "restore") return GuiToneSuccess;
    if (action == "spoof") return GuiToneAccent;
    if (action == "rotate") return GuiToneAccent;
    if (action == "clean") return GuiToneWarning;
    return GuiToneMuted;
}

std::string guiConfirmLabel(const std::string& label, bool armed)
{
    if (!armed) return label;
    if (label == "Restore backup") return "Click again to restore";
    if (label == "Clean traces") return "Click again to clean";
    return "Click again to confirm";
}

int guiLayoutMode(int contentWidth)
{
    if (contentWidth < 600) return 0;
    if (contentWidth >= 1000) return 2;
    return 1;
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
        // 1.67: demo history for the Recent runs card and the history chip, so
        // the captures show a populated card without touching the real data dir.
        state->demoRuns = true;
        state->demoRunEntries = {
            { "20261221-214012", "clean", "traces", "" },
            { "20261221-215844", "spoof", "guard", "" },
            { "20261221-221030", "restore", "backup", "" },
            { "20261222-140512", "spoof", "full", "" },
        };
        appendLog(state->log, "[i] spectre " + std::string(versionString()) + " ready - Windows 11 24H2");
        appendLog(state->log, "[i] backup verified 4f2a91c0e3b1.. - 34 registry, 1 boot sector");
        appendLog(state->log, "[i] preflight: no anti-cheat running");
        appendLog(state->log, "[spoof] profile full");
        appendLog(state->log, "  + registry MachineGuid");
        appendLog(state->log, "  + registry HwProfileGuid");
        appendLog(state->log, "  + registry ProductId");
        appendLog(state->log, "  + registry SQM MachineId");
        appendLog(state->log, "  + registry SusClientId");
        appendLog(state->log, "  + registry InstallDate");
        appendLog(state->log, "  + registry InstallTime");
        appendLog(state->log, "  + registry NVIDIA ClientUUID");
        appendLog(state->log, "  + registry BuildGUID");
        appendLog(state->log, "  + registry NVIDIA ChipsetMatchID");
        appendLog(state->log, "  + registry GPU UserModeDriverGUID");
        appendLog(state->log, "  + registry TPM AIK hash");
        appendLog(state->log, "  + registry DiskPeripheral id");
        appendLog(state->log, "  + registry disk serial 1");
        appendLog(state->log, "  + registry BIOS cache date");
        appendLog(state->log, "  + registry HardwareConfig GUID");
        appendLog(state->log, "  + registry HardwareCache ids");
        appendLog(state->log, "  + registry DeveloperTools deviceid");
        appendLog(state->log, "  + registry OneDrive ids");
        appendLog(state->log, "  + registry XboxLive DeviceId");
        appendLog(state->log, "  + registry WppRecorder TraceGuid");
        appendLog(state->log, "  + registry MSI cache");
        appendLog(state->log, "  + registry GDID ValidDeviceId");
        appendLog(state->log, "  + registry Tracing Profile, FirewallAPI");
        appendLog(state->log, "  + registry NVIDIA Installer SystemID");
        appendLog(state->log, "  + registry BootCKCL GUID");
        appendLog(state->log, "  + registry IE ProductId");
        appendLog(state->log, "  + registry DefaultProductKey ProductId");
        appendLog(state->log, "  + registry OneSettings deviceid");
        appendLog(state->log, "  + registry SQM MachineId (WOW64)");
        appendLog(state->log, "  + registry BuildGUID (WOW64)");
        appendLog(state->log, "  + registry DevDiv ids");
        appendLog(state->log, "  + registry Office MotherboardUUID");
        appendLog(state->log, "  + registry Blizzard Error UserUUID");
        appendLog(state->log, "  + registry WMP DMR ids");
        appendLog(state->log, "  + file MachineGuid.txt");
        appendLog(state->log, "  + smbios System UUID");
        appendLog(state->log, "  + smbios System serial");
        appendLog(state->log, "  + smbios Baseboard serial");
        appendLog(state->log, "  + smbios Chassis serial");
        appendLog(state->log, "  + smbios Memory serial");
        appendLog(state->log, "  + smbios BIOS release date");
        appendLog(state->log, "  + monitor EDID serial");
        appendLog(state->log, "  + volume C: serial 0EF4D367 -> 77CE9573 (NTFS)");
        appendLog(state->log, "  + mac adapter 1");
        appendLog(state->log, "  + hostname DESKTOP-7F3K");
        appendLog(state->log, "  . skipped network adapter 2 (virtual)");
        appendLog(state->log, "  . skipped network adapter 3 (virtual)");
        appendLog(state->log, "  . skipped network adapter 4 (virtual)");
        appendLog(state->log, "  . skipped CPUID (off by default)");
        appendLog(state->log, "  + cleaned 31 trace files, emptied Recycle Bin");
        appendLog(state->log, "  + cleared boot logs, WDI, USO, update logs, NVIDIA telemetry");
        appendLog(state->log, "  + cleared EAC registry traces, 7 launcher caches");
        appendLog(state->log, "  + cleared EA AC cache, EAC cache, Cryptnet cache, Xbox caches");
        appendLog(state->log, "  + cleared Epic caches, Fortnite config, CrashReportClient logs");
        appendLog(state->log, "  + cleared shader caches, WMI logs, ProgramData caches, Diagnosis store");
        appendLog(state->log, "  + cleared device history, GDID logs, event logs, locked traces");
        appendLog(state->log, "[i] identity seed 4f2a91c0e3b1d7a2 - stable");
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
            state->scrollY = 0;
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
        // 1.74: PrintWindow ignores window regions, so child controls that sit
        // fully outside the scroll viewport would draw over the footer. Hide
        // them for the capture and show them again right after.
        std::vector<HWND> hiddenOutside;
        if (state) {
            for (HWND child = GetWindow(hwnd, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
                if (!IsWindowVisible(child)) continue;
                RECT cr{};
                GetWindowRect(child, &cr);
                MapWindowPoints(HWND_DESKTOP, hwnd, reinterpret_cast<POINT*>(&cr), 2);
                if (cr.top >= state->bodyBottom || cr.bottom <= state->bodyTop) {
                    ShowWindow(child, SW_HIDE);
                    hiddenOutside.push_back(child);
                }
            }
        }
        PrintWindow(hwnd, mem, 3 /* PW_CLIENTONLY | PW_RENDERFULLCONTENT */);
        for (HWND child : hiddenOutside) ShowWindow(child, SW_SHOW);
        if (paintLog) {
            const RECT lr = state->logRect;
            const int saved = SaveDC(mem);
            IntersectClipRect(mem, 0, state->bodyTop, cw, state->bodyBottom);
            HRGN clip = CreateRoundRectRgn(lr.left + 1, lr.top + 1, lr.right, lr.bottom,
                S(state->dpi, 6) * 2, S(state->dpi, 6) * 2);
            if (clip) {
                ExtSelectClipRgn(mem, clip, RGN_AND);
                DeleteObject(clip);
            } else {
                IntersectClipRect(mem, lr.left, lr.top, lr.right, lr.bottom);
            }
            FillRect(mem, &lr, gBrush[BrInput]);
            const int length = GetWindowTextLengthW(state->log);
            std::wstring text(static_cast<size_t>(length) + 1, L'\0');
            const int got = GetWindowTextW(state->log, text.data(), length + 1);
            text.resize(static_cast<size_t>(got > 0 ? got : 0));
            HGDIOBJ oldFont = state->logFont ? SelectObject(mem, state->logFont) : nullptr;
            int lineH = state->logLineHeight;
            if (lineH <= 0) {
                TEXTMETRICW tm{};
                if (GetTextMetricsW(mem, &tm)) lineH = static_cast<int>(tm.tmHeight + tm.tmExternalLeading);
            }
            if (lineH < 1) lineH = S(state->dpi, 16);
            const int padX = S(state->dpi, 12), padY = S(state->dpi, 8);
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
            int ty = lr.top + padY;
            for (const std::wstring& line : lines) {
                std::string utf8Line;
                const int need = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), nullptr, 0, nullptr, nullptr);
                if (need > 0) {
                    utf8Line.resize(static_cast<size_t>(need));
                    WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), utf8Line.data(), need, nullptr, nullptr);
                }
                COLORREF fg = gColor[BrText];
                bool bold = false;
                toneColor(guiLogTone(utf8Line), fg, bold);
                SetTextColor(mem, fg);
                RECT tr{ lr.left + padX, ty, lr.right - padX, ty + lineH };
                DrawTextW(mem, line.c_str(), static_cast<int>(line.size()), &tr,
                    DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
                ty += lineH;
            }
            if (oldFont) SelectObject(mem, oldFont);
            RestoreDC(mem, saved);
            HPEN pen = CreatePen(PS_SOLID, 1, gColor[BrHairline]);
            HGDIOBJ op = SelectObject(mem, pen);
            HGDIOBJ ob = SelectObject(mem, GetStockObject(NULL_BRUSH));
            RoundRect(mem, lr.left, lr.top, lr.right, lr.bottom, S(state->dpi, 8) * 2, S(state->dpi, 8) * 2);
            SelectObject(mem, ob);
            SelectObject(mem, op);
            DeleteObject(pen);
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
    RECT rc{ 0, 0, S(dpi, 1120), S(dpi, 760) };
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
