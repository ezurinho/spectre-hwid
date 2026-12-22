#pragma once
#include "spoofer.hpp"
#include "config.hpp"
#include "util.hpp"

#include <windows.h>

#include <string>
#include <vector>

namespace spectre {

// 2.0: native Windows dialog that runs the same actions as the console menu
// (profiles, dry run preview, spoof, clean traces, restore backup) without a
// terminal. Implemented in gui.cpp with plain Win32 controls so the build stays
// dependency free and the exe stays one file.
struct GuiResult {
    bool ok = false;
    int code = 0;
};

int runGui();
int renderGui(const std::string& dir);

// 1.7: tone ids returned by guiLogTone and used by the status chips.
enum GuiTone {
    GuiToneText = 0,
    GuiToneMuted = 1,
    GuiToneAccent = 2,
    GuiToneSuccess = 3,
    GuiToneWarning = 4,
    GuiToneDanger = 5
};

struct GuiChip {
    std::string text;
    int tone = GuiToneText;
};

// Pure formatting helpers so tests.cpp can cover the GUI text without opening a window.
std::string guiTitle();
std::string guiSummaryText(const SpoofOptions& options);
std::vector<std::string> guiProfileLines(const std::vector<ProfileEntry>& profiles);
std::string guiBackupState(bool exists, const std::string& path);

// 1.7: pure helpers for the dark GUI.
int guiLogTone(const std::string& line);
std::vector<int> guiControlIds();
std::vector<GuiChip> guiStatusChips(bool admin, bool backupExists);

// 1.12: Simple / Advanced view toggle (Simple is the default and the choice is
// remembered in %ProgramData%\Spectre\ui.txt).
std::string guiModeLabel(bool advanced);
bool guiParseMode(const std::string& text);

// 1.18: RGB accent cycle helpers (toggle label, ui.txt token, hue wheel).
std::string guiRgbLabel(bool on);
bool guiParseRgb(const std::string& text);
void guiHueToRgb(double phase, int& r, int& g, int& b, float saturation = 0.70f, float value = 0.96f);

// 1.21: GUI theme ("glass" default: animated backdrop + glossy owner-draw buttons;
// "classic": flat dark). Persisted as the 3rd token of ui.txt; old files keep "glass".
std::string guiThemeLabel(bool glass);
bool guiParseTheme(const std::string& text);
// Backdrop gradient color at normalized position (0..1 left->right, 0..1 top->bottom)
// for a phase in [0,1) (animated). Pure, tested.
void guiBackdropAt(double x, double y, double phase, int& r, int& g, int& b);

// 1.22: one-click preset pills under the profile combo (built-in profiles only).
struct GuiPill {
    std::string label;
    std::string profile;
    bool active = false;
};
std::vector<GuiPill> guiPresetPills(const std::vector<ProfileEntry>& profiles, const std::string& selected);

// 1.29: eased progress (0..1) for the 120-220 ms GUI transitions. Pure, tested.
double guiAnimProgress(unsigned long long startMs, unsigned long long nowMs, unsigned int durationMs);

// 1.52: number of rows the status chips wrap into for a given width. Pure, tested.
// The first item is the version chip; items wrap left to right, top to bottom.
int guiChipRows(const std::vector<int>& widths, int gap, int maxWidth);

// 1.52: render file names carry the real version instead of a stale 1.33 tag.
std::vector<std::string> guiRenderNames(const std::string& version);

// 1.53: stream-proof window hiding (hidden from screen capture; persisted as the
// fourth token of ui.txt, default visible). Pure label/parse helpers, tested.
std::string guiStreamLabel(bool on);
bool guiParseStream(const std::string& text);

// 1.54: plain-text bug report copied by the "Copy report" button (Advanced).
// Carries version, active display flags (mode, RGB, stream, theme) and the last
// maxLines non-empty log lines; never any hardware serial. Pure, tested.
std::string guiReportText(const std::string& version, bool advanced, bool rgb, bool stream,
    const std::string& theme, bool elevated, bool backup, const std::vector<std::string>& logLines,
    size_t maxLines = 8);

// 1.55: fixed accent presets used when RGB cycling is off ("mint" default,
// "cyan", "amber", "violet"). Area light stays steady, low CPU. Pure label,
// cycle, parse and color helpers, tested.
// 1.56: masked hardware ids copied by the "Copy masked IDs" button (Advanced).
// Keeps the first and last 4 alphanumeric characters visible (2 for short
// values, 1 for tiny ones) and replaces every other alphanumeric character
// with a bullet; separators stay. guiMaskedIdsText filters the audit entries
// down to identity values (registry ids, SMBIOS UUID/serials, volume serials,
// hostname). Pure, tested.
std::string guiMaskId(const std::string& value);
std::string guiMaskedIdsText(const std::string& version, const std::vector<AuditEntry>& entries);

// 1.57: where "Save report" writes its text file. The name is
// spectre-report-<stamp>.txt with the stamp cleaned to letters, digits, dash
// and underscore (empty stamp -> spectre-report.txt). Pure, tested.
std::string guiReportFileName(const std::string& stamp);
std::string guiReportSavePath(const std::string& dir, const std::string& stamp);

int guiAccentCount();
std::string guiAccentName(int index);
std::string guiAccentLabel(int index);
int guiNextAccent(int index);
bool guiParseAccent(const std::string& text, int& index);
void guiAccentColor(int index, int& r, int& g, int& b);

// 1.67: GUI redesign helpers. Pure so tests.cpp can pin the wording and layout
// rules without opening a window.
struct GuiToggle {
    std::string label;
    bool on = false;
};
// The seven switches shown in the "This run" summary, in display order.
std::vector<GuiToggle> guiSummaryToggles(const SpoofOptions& options);
// Contextual one-line hint under the action buttons.
std::string guiHintText(bool admin, bool dryRun, bool backupExists, bool hasProfile);
// "20261222-140512" -> "2026-12-22 14:05"; anything else passes through.
std::string guiRunTimeLabel(const std::string& timestamp);
// Tone for a history action row: failed -> danger, restore -> success,
// spoof -> accent, clean -> warning, anything else -> muted.
int guiRunTone(const std::string& action);
// Label of a destructive button while it waits for the second click.
std::string guiConfirmLabel(const std::string& label, bool armed);
// Layout breakpoint from the content width: 0 narrow (<600), 1 medium
// (600..999), 2 wide (>=1000).
int guiLayoutMode(int contentWidth);

// 1.68: label for the update button. "Restart to use X.Y" after an update is
// installed, "Update to X.Y" when a newer release is ready, empty otherwise.
std::wstring guiUpdateButtonLabel(bool applied, bool available, const std::string& version);

// 1.72: UI polish helpers. Pure so tests.cpp can pin them without a window.
// Blend two colors: t = 0 returns a, t = 1 returns b, values outside clamp.
COLORREF guiBlendColor(COLORREF a, COLORREF b, double t);
// Small line icon drawn before a button label (0 = no icon).
enum GuiIcon {
    GuiIconNone = 0,
    GuiIconShuffle,
    GuiIconEye,
    GuiIconUndo,
    GuiIconSpark,
    GuiIconRefresh,
    GuiIconDownload,
    GuiIconRotate,
    GuiIconShield,
    GuiIconPulse,
    GuiIconCheck,
    GuiIconClock,
    GuiIconCopy,
    GuiIconSave,
    GuiIconTrash,
    GuiIconUpload,
    GuiIconPalette,
    GuiIconMoon,
    GuiIconLayout
};
int guiControlIcon(int controlId);

} // namespace spectre
