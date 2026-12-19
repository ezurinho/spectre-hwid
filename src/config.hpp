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

} // namespace spectre
