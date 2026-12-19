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

// Pure formatting helpers so tests.cpp can cover the GUI text without opening a window.
std::string guiTitle();
std::string guiSummaryText(const SpoofOptions& options);
std::vector<std::string> guiProfileLines(const std::vector<ProfileEntry>& profiles);
std::string guiBackupState(bool exists, const std::string& path);

} // namespace spectre
