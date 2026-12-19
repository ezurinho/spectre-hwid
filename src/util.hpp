#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace spectre {

std::wstring widen(const std::string& text);
std::string utf8(const std::wstring& text);

bool isAdmin();
bool enablePrivilege(const wchar_t* name);
bool relaunchElevated(const std::wstring& args);
std::string winError(DWORD code = GetLastError());

bool randomBytes(uint8_t* out, size_t count);
std::string randomHex(size_t count);
std::string randomAlnum(size_t length);
std::string randomSerial(size_t length);
// 1.6: random serial that keeps the original character classes (digit/upper/lower)
// and punctuation, so OEM serial patterns (Dell/HP/Lenovo shapes) still look native.
std::string randomSerialLike(const std::string& original);
std::string randomGuid();                       // {xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx}
std::string randomGuidPlain();                  // xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx (MachineGuid, SusClientId)
std::string randomMac(bool colon);              // locally administered, unicast
std::string randomProductId();
std::string randomChid();                       // {XXXXXXXX-XXXX-4XXX-YXXX-XXXXXXXXXXXX} uppercase

std::string hexEncode(const std::vector<uint8_t>& data);
std::vector<uint8_t> hexDecode(const std::string& text);

// Registry helpers. root is one of HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT.
bool regRead(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD& type, std::vector<uint8_t>& data);
bool regWrite(HKEY root, const std::wstring& subkey, const std::wstring& value,
    DWORD type, const std::vector<uint8_t>& data);
bool regDelete(HKEY root, const std::wstring& subkey, const std::wstring& value);
bool regReadString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    std::wstring& out);
bool regWriteString(HKEY root, const std::wstring& subkey, const std::wstring& value,
    const std::wstring& text);
std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& subkey);
std::wstring rootName(HKEY root);
HKEY rootFromName(const std::wstring& name);

std::string exeDir();
std::string dataDir();
bool ensureDir(const std::string& path);
std::string timestamp();
bool runHidden(const std::wstring& commandLine);

} // namespace spectre
