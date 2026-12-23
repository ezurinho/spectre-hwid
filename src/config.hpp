#pragma once
#include "spoofer.hpp"

#include <string>
#include <vector>

namespace spectre {

// One named set of switches, so a user does not have to retype --only and
// --traces on every run. Built-ins live in code; custom profiles are saved in
// %ProgramData%\Spectre\profiles.txt and can be listed, added or removed.
struct ProfileEntry {
    std::string name;
    std::string description;
    SpoofOptions options;
    bool custom = false;
};

std::vector<ProfileEntry> builtinProfiles();
std::string profilesPath();
std::vector<ProfileEntry> loadProfiles();          // built-ins plus saved customs
const ProfileEntry* findProfile(const std::string& name);
bool saveCustomProfile(const std::string& name, const std::string& description,
    const SpoofOptions& options, std::string& error);
bool removeCustomProfile(const std::string& name, std::string& error);

// Splits --only "registry,mac" into options; true when every token is known.
bool applyOnlyList(const std::string& list, SpoofOptions& options);

// 1.78: --skip "mac,edid" turns parts off after the profile, --only or default
// switches are set. True when every token is known.
bool applySkipList(const std::string& list, SpoofOptions& options);

// 1.9: profile flag strings ("rsvmhtce"), exposed for tests and tools.
std::string encodeOptions(const SpoofOptions& o);
SpoofOptions decodeOptions(const std::string& text, bool& ok);

// 1.16: a profile entry as one portable line: name|flags|description. Export
// writes the custom profiles to a file, import validates each line and merges
// them (built-ins and invalid lines are skipped). Shared by CLI and GUI.
std::string profileToLine(const ProfileEntry& entry);
bool profileFromLine(const std::string& line, ProfileEntry& out);
bool exportProfilesToFile(const std::string& path, std::string& error);
bool importProfilesFromFile(const std::string& path, int* imported, std::string& error);

} // namespace spectre
