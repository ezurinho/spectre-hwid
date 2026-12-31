#include "agent.hpp"

#include "audit.hpp"
#include "consistency.hpp"
#include "selfupdate.hpp"
#include "util.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <unordered_set>

namespace spectre {

namespace {

const char* kDot = " · ";

std::string joinPath(const std::string& a, const std::string& b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    const char last = a.back();
    if (last == '\\' || last == '/') return a + b;
    return a + "\\" + b;
}

std::string parentDir(const std::string& path)
{
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) return ".";
    return path.substr(0, pos);
}

std::string normalizeSlashes(std::string path)
{
    for (char& c : path) if (c == '/') c = '\\';
    return path;
}

bool fileExists(const std::string& path)
{
    const DWORD attrs = GetFileAttributesW(widen(path).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool dirExists(const std::string& path)
{
    const DWORD attrs = GetFileAttributesW(widen(path).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool fileTime(const std::string& path, std::filesystem::file_time_type& out)
{
    std::error_code ec;
    out = std::filesystem::last_write_time(std::filesystem::path(widen(path)), ec);
    return !ec;
}

bool readTextFile(const std::string& path, std::string& out)
{
    std::ifstream in(widen(path), std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool writeFileAtomic(const std::string& path, const std::string& data, std::string& error)
{
    const std::string dir = parentDir(path);
    if (!dir.empty() && dir != "." && !dirExists(dir)) ensureDir(dir);
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(widen(tmp), std::ios::binary | std::ios::trunc);
        if (!out) {
            error = "cannot write " + tmp;
            return false;
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out) {
            error = "write failed for " + tmp;
            out.close();
            DeleteFileW(widen(tmp).c_str());
            return false;
        }
    }
    if (!MoveFileExW(widen(tmp).c_str(), widen(path).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "cannot replace " + path + " (" + winError() + ")";
        DeleteFileW(widen(tmp).c_str());
        return false;
    }
    return true;
}

std::vector<std::string> listDir(const std::string& dir, const std::string& suffix)
{
    std::vector<std::string> out;
    std::error_code ec;
    std::filesystem::directory_iterator it(std::filesystem::path(widen(dir)), ec);
    if (ec) return out;
    for (const auto& entry : it) {
        std::error_code fec;
        if (!entry.is_regular_file(fec) || fec) continue;
        const std::string name = utf8(entry.path().filename().wstring());
        if (suffix.empty() || (name.size() >= suffix.size() && name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0))
            out.push_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}

// 1.101: newest modification time across tests.cpp and src/*.cpp / *.hpp.
bool newestSourceTime(const std::string& root, std::filesystem::file_time_type& newest)
{
    bool have = false;
    auto consider = [&](const std::string& path) {
        std::filesystem::file_time_type t{};
        if (!fileTime(path, t)) return;
        if (!have || t > newest) {
            newest = t;
            have = true;
        }
    };
    consider(joinPath(root, "tests.cpp"));
    for (const std::string& name : listDir(joinPath(root, "src"), ".cpp")) consider(joinPath(root, "src\\" + name));
    for (const std::string& name : listDir(joinPath(root, "src"), ".hpp")) consider(joinPath(root, "src\\" + name));
    return have;
}

std::vector<std::string> splitLines(const std::string& text)
{
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        out.push_back(line);
        if (nl == text.size()) break;
        start = nl + 1;
    }
    return out;
}

std::string trimText(const std::string& text)
{
    size_t a = 0, b = text.size();
    while (a < b && (text[a] == ' ' || text[a] == '\t' || text[a] == '\r' || text[a] == '\n')) ++a;
    while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t' || text[b - 1] == '\r' || text[b - 1] == '\n')) --b;
    return text.substr(a, b - a);
}

std::string lowerAscii(std::string text)
{
    for (char& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return text;
}

bool startsWith(const std::string& text, const std::string& prefix)
{
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

bool endsWith(const std::string& text, const std::string& suffix)
{
    return text.size() >= suffix.size() && text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string joinList(const std::vector<std::string>& items, const std::string& sep)
{
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out += sep;
        out += items[i];
    }
    return out;
}

bool envSet(const wchar_t* name)
{
    wchar_t buf[16]{};
    const DWORD n = GetEnvironmentVariableW(name, buf, 16);
    return n > 0;
}

long long nowEpoch()
{
    return static_cast<long long>(std::time(nullptr));
}

std::string canonicalDir(const std::string& dir)
{
    std::error_code ec;
    std::filesystem::path p = std::filesystem::weakly_canonical(std::filesystem::path(widen(dir)), ec);
    if (ec) return dir;
    return utf8(p.wstring());
}

// Version token starting at pos (optional leading 'v'/'V'), e.g. "1.99".
std::string versionAt(const std::string& text, size_t pos)
{
    while (pos < text.size() && text[pos] == ' ') ++pos;
    if (pos + 1 < text.size() && (text[pos] == 'v' || text[pos] == 'V') && text[pos + 1] >= '0' && text[pos + 1] <= '9') ++pos;
    const size_t start = pos;
    while (pos < text.size() && ((text[pos] >= '0' && text[pos] <= '9') || text[pos] == '.')) ++pos;
    std::string out = text.substr(start, pos - start);
    if (out.find_first_of("0123456789") == std::string::npos) return {};
    while (!out.empty() && out.back() == '.') out.pop_back();
    return out;
}

std::string versionAfterMarker(const std::string& text, const std::string& marker)
{
    const size_t pos = text.find(marker);
    if (pos == std::string::npos) return {};
    return versionAt(text, pos + marker.size());
}

// 1.101: the Notes version line starts with "- Version: **"; history sections
// can mention the same text inside backticks, so only a line start counts.
std::string notesVersionFromReadme(const std::string& readme)
{
    for (const std::string& line : splitLines(readme)) {
        const std::string t = trimText(line);
        if (startsWith(t, "- Version: **")) return versionAfterMarker(t, "- Version: **");
    }
    return {};
}

std::string replaceVersionAfter(const std::string& line, const std::string& marker, const std::string& version)
{
    const size_t pos = line.find(marker);
    if (pos == std::string::npos) return line;
    size_t vs = pos + marker.size();
    while (vs < line.size() && line[vs] == ' ') ++vs;
    if (vs + 1 < line.size() && (line[vs] == 'v' || line[vs] == 'V') && line[vs + 1] >= '0' && line[vs + 1] <= '9') ++vs;
    size_t ve = vs;
    while (ve < line.size() && ((line[ve] >= '0' && line[ve] <= '9') || line[ve] == '.')) ++ve;
    if (ve == vs) return line;
    return line.substr(0, vs) + version + line.substr(ve);
}

// Position of a heading at the start of a line ("## What 1.99 changes").
size_t findLineStart(const std::string& text, const std::string& heading)
{
    if (startsWith(text, heading)) return 0;
    const size_t pos = text.find("\n" + heading);
    if (pos == std::string::npos) return std::string::npos;
    return pos + 1;
}

// Finds "<N> checks, <M> failures" in text.
bool findTestCounts(const std::string& text, int& checks, int& failures)
{
    const std::string marker = " checks, ";
    size_t pos = text.find(marker);
    while (pos != std::string::npos) {
        // number before " checks"
        size_t a = pos;
        while (a > 0 && text[a - 1] >= '0' && text[a - 1] <= '9') --a;
        if (a < pos) {
            size_t b = pos + marker.size();
            size_t c = b;
            while (c < text.size() && text[c] >= '0' && text[c] <= '9') ++c;
            if (c > b && text.compare(c, 9, " failures") == 0) {
                checks = std::atoi(text.substr(a, pos - a).c_str());
                failures = std::atoi(text.substr(b, c - b).c_str());
                return true;
            }
        }
        pos = text.find(marker, pos + 1);
    }
    return false;
}

std::string replaceTestCounts(const std::string& text, int checks, int failures)
{
    const std::string marker = " checks, ";
    size_t pos = text.find(marker);
    while (pos != std::string::npos) {
        size_t a = pos;
        while (a > 0 && text[a - 1] >= '0' && text[a - 1] <= '9') --a;
        if (a < pos) {
            size_t b = pos + marker.size();
            size_t c = b;
            while (c < text.size() && text[c] >= '0' && text[c] <= '9') ++c;
            if (c > b && text.compare(c, 9, " failures") == 0) {
                std::string out = text.substr(0, a) + std::to_string(checks) + text.substr(pos, marker.size())
                    + std::to_string(failures) + text.substr(c);
                return out;
            }
        }
        pos = text.find(marker, pos + 1);
    }
    return text;
}

std::vector<std::string> extractLocalLinks(const std::string& markdown)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while ((pos = markdown.find("](", pos)) != std::string::npos) {
        const size_t start = pos + 2;
        const size_t end = markdown.find(')', start);
        if (end == std::string::npos) break;
        std::string target = markdown.substr(start, end - start);
        pos = end + 1;
        target = trimText(target);
        if (target.size() >= 2 && target.front() == '<' && target.back() == '>') target = target.substr(1, target.size() - 2);
        const size_t sp = target.find_first_of(" \t");
        if (sp != std::string::npos) target = target.substr(0, sp);
        const size_t hash = target.find('#');
        if (hash != std::string::npos) target = target.substr(0, hash);
        if (target.empty() || startsWith(target, "#")) continue;
        if (target.find("://") != std::string::npos || startsWith(target, "mailto:")) continue;
        if (target.find('*') != std::string::npos || target.find('{') != std::string::npos) continue;
        out.push_back(target);
    }
    return out;
}

bool readmeHasHeading(const std::string& readme, const std::string& heading)
{
    return findLineStart(readme, heading) != std::string::npos;
}

bool isValidSumsLine(const std::string& line)
{
    const std::string t = trimText(line);
    if (t.size() != 64 + 13) return false;
    for (size_t i = 0; i < 64; ++i) {
        const char c = t[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return t.compare(64, std::string::npos, " *spectre.exe") == 0;
}

// Normalizes one checksum line; returns the hash (lowercase) when the line names spectre.exe.
bool parseSumsSpectreLine(const std::string& line, std::string& hashOut)
{
    const std::string t = trimText(line);
    if (t.size() < 64 + 1 + 11) return false;
    std::string hash = t.substr(0, 64);
    for (char& c : hash) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    std::string rest = trimText(t.substr(64));
    if (!rest.empty() && rest[0] == '*') rest = trimText(rest.substr(1));
    if (rest != "spectre.exe") return false;
    hashOut = hash;
    return true;
}

std::string extractSumsCommentVersion(const std::string& sums)
{
    for (const std::string& line : splitLines(sums)) {
        const std::string t = trimText(line);
        if (t.empty() || t[0] != '#') continue;
        const size_t pos = t.find(" v");
        if (pos == std::string::npos) continue;
        // 1.101: skip comment lines that do not name a version token.
        const std::string v = versionAt(t, pos + 1);
        if (!v.empty()) return v;
    }
    return {};
}

std::string firstLineOf(const std::string& text)
{
    const size_t nl = text.find('\n');
    std::string line = text.substr(0, nl == std::string::npos ? text.size() : nl);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    return line;
}

std::vector<std::string> unlinkedDocs(const std::string& root, const std::string& readme)
{
    std::vector<std::string> out;
    for (const std::string& name : listDir(joinPath(root, "docs"), ".md")) {
        if (readme.find("docs/" + name) != std::string::npos) continue;
        if (readme.find(name) != std::string::npos) continue;
        out.push_back("docs/" + name);
    }
    return out;
}

// 1.101: collapses "." and ".." segments so doc links can be checked from the repo root.
std::string collapseRelPath(const std::string& path)
{
    std::vector<std::string> parts;
    std::string cur;
    auto flush = [&]() {
        if (cur.empty() || cur == ".") {
            cur.clear();
            return;
        }
        if (cur == "..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(cur);
        }
        cur.clear();
    };
    for (char c : path) {
        if (c == '/' || c == '\\') flush();
        else cur += c;
    }
    flush();
    return joinList(parts, "/");
}

// 1.101: local links in one markdown file that do not resolve from the repo root
// or from the file's own folder.
std::vector<std::string> brokenDocLinks(const std::string& root, const std::string& rel, const std::string& text)
{
    std::vector<std::string> out;
    const std::string folder = parentDir(rel);
    for (const std::string& target : extractLocalLinks(text)) {
        const std::string fromRoot = collapseRelPath(target);
        if (!fromRoot.empty() && (fileExists(joinPath(root, normalizeSlashes(fromRoot)))
            || dirExists(joinPath(root, normalizeSlashes(fromRoot))))) continue;
        bool ok = false;
        if (!folder.empty() && folder != ".") {
            const std::string fromDoc = collapseRelPath(folder + "/" + target);
            if (!fromDoc.empty() && (fileExists(joinPath(root, normalizeSlashes(fromDoc)))
                || dirExists(joinPath(root, normalizeSlashes(fromDoc))))) ok = true;
        }
        if (!ok) out.push_back(rel + ": " + target);
    }
    return out;
}

bool readJsonObject(const std::string& path, nlohmann::json& out)
{
    std::string text;
    if (!readTextFile(path, text)) return false;
    try {
        out = nlohmann::json::parse(text);
    } catch (...) {
        return false;
    }
    return out.is_object();
}

// 1.100: compact observation summary used by record_observation and its compare.
// Memory counts change every cycle and the repo path differs per machine, so
// those checks stay out of the compare.
nlohmann::json observationSummaryJson(const AgentObservation& obs)
{
    nlohmann::json j;
    j["version"] = obs.version;
    nlohmann::json tests;
    tests["total"] = obs.tests.total;
    tests["passed"] = obs.tests.passed;
    tests["failed"] = obs.tests.failed;
    tests["skipped"] = obs.tests.skipped;
    j["tests"] = tests;
    nlohmann::json checks = nlohmann::json::array();
    for (const AgentCheck& c : obs.checks) {
        if (c.name == "memory_valid" || c.name == "memory_health" || c.name == "repo_root") continue;
        nlohmann::json e;
        e["name"] = c.name;
        e["ok"] = c.ok;
        e["detail"] = c.detail;
        checks.push_back(e);
    }
    j["checks"] = checks;
    j["ci"] = obs.ci;
    j["errors"] = obs.errors;
    nlohmann::json deps;
    deps["missing"] = obs.deps.missing;
    deps["outdated"] = obs.deps.outdated;
    deps["pinned"] = obs.deps.pinned;
    j["deps"] = deps;
    return j;
}

std::string shortDuration(long long seconds)
{
    if (seconds < 0) seconds = 0;
    const long long totalMins = (seconds + 59) / 60;
    const long long hours = totalMins / 60;
    const long long mins = totalMins % 60;
    if (hours > 0) return std::to_string(hours) + "h " + std::to_string(mins) + "m";
    return std::to_string(mins) + "m";
}

// Runs a command line without any window and captures stdout + stderr.
bool runHiddenCapture(const std::wstring& commandLine, std::string& output, DWORD& exitCode, DWORD timeoutMs)
{
    output.clear();
    exitCode = 1;
    wchar_t tempDir[MAX_PATH]{};
    const DWORD n = GetTempPathW(MAX_PATH, tempDir);
    std::wstring base = n ? std::wstring(tempDir, n) : L".";
    if (!base.empty() && base.back() != L'\\' && base.back() != L'/') base += L'\\';
    const std::wstring outPath = base + L"spectre-agent-" + std::to_wstring(GetCurrentProcessId()) + L"-"
        + std::to_wstring(GetTickCount64()) + L".tmp";
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hOut = CreateFileW(outPath.c_str(), GENERIC_WRITE | GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (hOut == INVALID_HANDLE_VALUE) return false;
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hOut;
    si.hStdError = hOut;
    si.hStdInput = (hNul != INVALID_HANDLE_VALUE) ? hNul : nullptr;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = commandLine;
    // CREATE_NO_WINDOW: the child never opens a console window.
    const BOOL started = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    bool ok = false;
    if (started) {
        const DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
        if (wait == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &exitCode);
            ok = true;
        } else {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1000);
            exitCode = 1;
            ok = false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hOut);
    {
        HANDLE hRead = CreateFileW(outPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hRead != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER size{};
            if (GetFileSizeEx(hRead, &size) && size.QuadPart > 0) {
                const DWORD cap = size.QuadPart > 4 * 1024 * 1024 ? 4u * 1024 * 1024 : static_cast<DWORD>(size.QuadPart);
                output.resize(cap);
                DWORD got = 0;
                if (ReadFile(hRead, output.data(), cap, &got, nullptr)) output.resize(got);
                else output.clear();
            }
            CloseHandle(hRead);
        }
    }
    DeleteFileW(outPath.c_str());
    return ok;
}

// ---- English check (Spanish leftovers) --------------------------------------

const std::unordered_set<std::string>& mdSpanishWords()
{
    static const std::unordered_set<std::string> words = {
        "que", "quien", "quienes", "cual", "cuales", "como", "cuando", "donde", "adonde",
        "porque", "pues", "pero", "sino", "aunque", "mientras", "entonces", "luego", "despues",
        "antes", "ahora", "siempre", "nunca", "tambien", "tampoco", "ademas", "casi", "solo",
        "muy", "mucho", "mucha", "muchos", "muchas", "poco", "poca", "pocos", "pocas",
        "todo", "toda", "todos", "todas", "otro", "otra", "otros", "otras",
        "mismo", "misma", "mismos", "mismas", "cada", "algun", "alguna", "algunos", "algunas",
        "ningun", "ninguna", "ninguno", "este", "esta", "estos", "estas", "ese", "esa", "esos", "esas",
        "aquel", "aquella", "esto", "eso", "aquello", "alli", "ahi",
        "tiene", "tienen", "tenia", "tuve", "tuvo", "hace", "hacen", "hacia", "hizo", "hacer",
        "puede", "pueden", "podia", "pudo", "poder", "debe", "deben", "debia", "debio", "deber",
        "fueron", "estaba", "estuvo", "estuvieron", "para", "sobre", "entre", "hasta", "desde",
        "durante", "mediante", "bajo", "tras", "nuestro", "nuestra", "nuestros", "nuestras",
        "vuestro", "vuestra", "ellos", "ellas", "nosotros", "nosotras", "vosotros", "vosotras",
        "usted", "ustedes", "archivo", "archivos", "carpeta", "carpetas", "ventana", "ventanas",
        "usuario", "usuarios", "versiones", "cambio", "cambios", "prueba", "pruebas", "nota", "notas",
        "ejemplo", "ejemplos", "lista", "listas", "nueva", "nuevo", "nuevos", "nuevas",
        "mejor", "mejores", "peor", "peores", "menos", "todavia", "alla", "algo", "nada",
        "alguien", "nadie", "cosa", "cosas", "parte", "partes", "forma", "formas", "manera",
        "maneras", "modo", "modos", "tipo", "tipos", "sistema", "sistemas", "equipo", "equipos",
        "datos", "valor", "valores", "nombre", "nombres", "fecha", "fechas", "hora", "horas",
        "veces", "mundo", "vida", "mano", "obra", "caso", "casos", "punto", "puntos", "mitad",
        "lado", "fondo", "fuera", "dentro", "encima", "debajo", "delante", "detras", "cerca",
        "lejos", "pronto", "tarde", "temprano", "ayer", "hoy", "noche", "semana", "meses",
        "hola", "gracias", "funcion", "codigo", "numero", "pagina", "configuracion", "actualizar",
        "corregir", "anadir", "quitar", "cambiar", "ejecutar", "guardar", "abrir", "cerrar",
        "mostrar", "crear", "borrar",
        // accented forms (UTF-8)
        "qué", "cómo", "cuándo", "dónde", "porqué",
        "después", "también", "además", "sólo", "más",
        "algún", "ningún", "aquí", "allí", "ahí",
        "tenía", "hacía", "podía", "debía", "debió",
        "está", "están", "según", "versión", "versiónes",
        "día", "días", "año", "años", "español",
        "inglés", "todavía", "allá", "función", "código",
        "número", "línea", "página", "configuración", "añadir",
        "detrás", "mañana"
    };
    return words;
}

const std::unordered_set<std::string>& codeSpanishWords()
{
    static const std::unordered_set<std::string> words = {
        "archivo", "archivos", "carpeta", "carpetas", "ventana", "ventanas", "usuario", "usuarios",
        "cambios", "pruebas", "tambien", "ademas", "porque", "aunque", "mientras", "durante",
        "ejemplo", "todavia", "despues", "manana", "espanol", "ingles", "funcion", "codigo",
        "numero", "pagina", "configuracion", "actualizar", "corregir", "anadir", "quitar",
        "ejecutar", "guardar", "nuestro", "nuestra", "nuestros", "nuestras", "tiene", "tienen",
        "hacer", "puede", "pueden", "debe", "deben", "aqui", "alli", "ahora", "siempre", "nunca",
        "cuando", "donde", "sobre", "entre", "hasta", "desde", "para", "pero", "solo", "todo",
        "todos", "esta", "este", "estos", "estas", "ese", "esa", "esos", "esas", "otro", "otra",
        "otros", "otras", "mismo", "misma", "cada", "algo", "nada", "cosa", "cosas", "parte",
        "partes", "forma", "manera", "modo", "tipo", "sistema", "equipo", "datos", "valor",
        "valores", "nombre", "nombres", "fecha", "fechas", "hora", "horas", "vez", "veces",
        "esto", "eso", "una", "uno", "unos", "unas", "muy", "poco", "mucho", "tanto",
        "versión", "está", "están", "también", "además",
        "después", "todavía", "mañana", "español", "inglés",
        "función", "código", "número", "línea", "página",
        "configuración", "añadir", "día", "días", "año",
        "años", "aquí", "allí", "así", "más"
    };
    return words;
}

size_t spanishCharLen(const std::string& s, size_t i)
{
    if (i + 1 >= s.size()) return 0;
    const unsigned char a = static_cast<unsigned char>(s[i]);
    const unsigned char b = static_cast<unsigned char>(s[i + 1]);
    if (a == 0xC3) {
        switch (b) {
        case 0xA1: case 0xA9: case 0xAD: case 0xB3: case 0xBA: case 0xBC: case 0xB1:
        case 0x81: case 0x89: case 0x8D: case 0x93: case 0x9A: case 0x9C: case 0x91:
            return 2;
        default:
            return 0;
        }
    }
    if (a == 0xC2 && (b == 0xBF || b == 0xA1)) return 2;
    return 0;
}

bool asciiLetter(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

void scanLineForSpanish(const std::string& line, const std::unordered_set<std::string>& words,
    const std::string& label, int lineNo, int& hits, std::vector<std::string>& samples)
{
    for (size_t i = 0; i < line.size(); ++i) {
        const size_t sl = spanishCharLen(line, i);
        if (sl == 0) continue;
        ++hits;
        if (samples.size() < 5) samples.push_back(label + ":" + std::to_string(lineNo) + " '" + line.substr(i, sl) + "'");
        i += sl - 1;
    }
    size_t i = 0;
    while (i < line.size()) {
        if (!asciiLetter(line[i]) && spanishCharLen(line, i) == 0) {
            ++i;
            continue;
        }
        std::string token;
        while (i < line.size()) {
            if (asciiLetter(line[i])) {
                token += lowerAscii(std::string(1, line[i]));
                ++i;
            } else if (spanishCharLen(line, i) > 0) {
                token.append(line, i, 2);
                i += 2;
            } else {
                break;
            }
        }
        if (words.count(token)) {
            ++hits;
            if (samples.size() < 5) samples.push_back(label + ":" + std::to_string(lineNo) + " '" + token + "'");
        }
    }
}

std::string stripMarkdownLine(const std::string& line, bool& inFence)
{
    const size_t first = line.find_first_not_of(" \t");
    if (first != std::string::npos && line.compare(first, 3, "```") == 0) {
        inFence = !inFence;
        return {};
    }
    if (inFence) return {};
    std::string noCode;
    bool inCode = false;
    for (char c : line) {
        if (c == '`') {
            inCode = !inCode;
            continue;
        }
        if (!inCode) noCode += c;
    }
    std::string out;
    for (size_t i = 0; i < noCode.size(); ++i) {
        if (noCode[i] == ']' && i + 1 < noCode.size() && noCode[i + 1] == '(') {
            size_t end = noCode.find(')', i + 2);
            if (end == std::string::npos) break;
            out += ' ';
            i = end;
            continue;
        }
        if (noCode.compare(i, 7, "http://") == 0 || noCode.compare(i, 8, "https://") == 0) {
            if (i == 0 || !(asciiLetter(noCode[i - 1]) || (noCode[i - 1] >= '0' && noCode[i - 1] <= '9'))) {
                while (i < noCode.size() && noCode[i] != ' ' && noCode[i] != '\t' && noCode[i] != ')') ++i;
                out += ' ';
                if (i >= noCode.size()) break;
                continue;
            }
        }
        out += noCode[i];
    }
    return out;
}

bool isIdentChar(char c)
{
    return asciiLetter(c) || (c >= '0' && c <= '9') || c == '_';
}

// Keeps only the comments of a C++ file so the word list in agent.cpp (string
// literals) never counts as Spanish text.
std::string extractCodeComments(const std::string& code)
{
    std::string out;
    const size_t n = code.size();
    size_t i = 0;
    while (i < n) {
        const char c = code[i];
        if (c == 'R' && i + 1 < n && code[i + 1] == '"' && (i == 0 || !isIdentChar(code[i - 1]))) {
            const size_t open = code.find('(', i + 2);
            if (open != std::string::npos) {
                const std::string delim = code.substr(i + 2, open - (i + 2));
                if (delim.find_first_of(" \t\r\n()\\") == std::string::npos) {
                    const std::string close = ")" + delim + "\"";
                    const size_t end = code.find(close, open + 1);
                    if (end != std::string::npos) {
                        i = end + close.size();
                        continue;
                    }
                }
            }
        }
        if (c == '"') {
            ++i;
            while (i < n && code[i] != '"') {
                if (code[i] == '\\' && i + 1 < n) i += 2;
                else ++i;
            }
            if (i < n) ++i;
            continue;
        }
        if (c == '\'') {
            ++i;
            while (i < n && code[i] != '\'') {
                if (code[i] == '\\' && i + 1 < n) i += 2;
                else ++i;
            }
            if (i < n) ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && code[i + 1] == '/') {
            size_t end = code.find('\n', i);
            if (end == std::string::npos) end = n;
            out.append(code, i, end - i);
            out += '\n';
            i = end;
            continue;
        }
        if (c == '/' && i + 1 < n && code[i + 1] == '*') {
            size_t end = code.find("*/", i + 2);
            if (end == std::string::npos) end = n;
            out.append(code, i, end - i);
            out += '\n';
            i = (end < n) ? end + 2 : n;
            continue;
        }
        ++i;
    }
    return out;
}

void scanEnglishRepo(const std::string& root, int& files, int& hits, std::vector<std::string>& samples)
{
    files = 0;
    hits = 0;
    samples.clear();
    auto scanMd = [&](const std::string& rel) {
        std::string text;
        if (!readTextFile(joinPath(root, normalizeSlashes(rel)), text)) return;
        ++files;
        bool inFence = false;
        int lineNo = 0;
        for (const std::string& raw : splitLines(text)) {
            ++lineNo;
            const std::string line = stripMarkdownLine(raw, inFence);
            if (!line.empty()) scanLineForSpanish(line, mdSpanishWords(), rel, lineNo, hits, samples);
        }
    };
    auto scanCode = [&](const std::string& rel) {
        std::string text;
        if (!readTextFile(joinPath(root, normalizeSlashes(rel)), text)) return;
        ++files;
        const std::string comments = extractCodeComments(text);
        int lineNo = 0;
        for (const std::string& line : splitLines(comments)) {
            ++lineNo;
            if (!line.empty()) scanLineForSpanish(line, codeSpanishWords(), rel, lineNo, hits, samples);
        }
    };
    scanMd("README.md");
    for (const std::string& name : listDir(joinPath(root, "docs"), ".md")) scanMd("docs/" + name);
    for (const std::string& name : listDir(joinPath(root, "docs\\releases"), ".md")) scanMd("docs/releases/" + name);
    for (const std::string& name : listDir(joinPath(root, "src"), ".cpp")) scanCode("src/" + name);
    for (const std::string& name : listDir(joinPath(root, "src"), ".hpp")) scanCode("src/" + name);
    scanCode("tests.cpp");
}

// ---- deps ------------------------------------------------------------------

bool isHexSha(const std::string& text)
{
    if (text.size() != 40) return false;
    for (char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

void scanWorkflowDeps(const std::string& root, AgentDepsSummary& deps)
{
    for (const std::string& name : listDir(joinPath(root, ".github\\workflows"), "")) {
        if (!endsWith(name, ".yml") && !endsWith(name, ".yaml")) continue;
        std::string text;
        if (!readTextFile(joinPath(root, ".github\\workflows\\" + name), text)) continue;
        for (const std::string& raw : splitLines(text)) {
            std::string line = trimText(raw);
            if (startsWith(line, "- ")) line = trimText(line.substr(2));
            if (!startsWith(line, "uses:")) continue;
            std::string ref = trimText(line.substr(5));
            const size_t hash = ref.find('#');
            if (hash != std::string::npos) ref = trimText(ref.substr(0, hash));
            const size_t at = ref.find('@');
            if (at == std::string::npos) continue;
            const std::string pin = ref.substr(at + 1);
            if (isHexSha(pin)) ++deps.pinned;
            else ++deps.outdated;
        }
    }
}

// ---- actions ---------------------------------------------------------------

AgentActResult actSyncReadmeBadge(const std::string& root, const std::string& ver, bool dryRun)
{
    const std::string path = joinPath(root, "README.md");
    std::string text;
    if (!readTextFile(path, text)) return { false, false, "README.md not found" };
    std::string out = text;
    bool changed = false;
    const size_t alt = out.find("![Download spectre ");
    if (alt != std::string::npos) {
        const size_t vs = alt + std::strlen("![Download spectre ");
        size_t ve = vs;
        while (ve < out.size() && ((out[ve] >= '0' && out[ve] <= '9') || out[ve] == '.')) ++ve;
        if (ve > vs && out.compare(vs, ve - vs, ver) != 0) {
            out.replace(vs, ve - vs, ver);
            changed = true;
        }
    }
    const size_t badge = out.find("Download-v");
    if (badge != std::string::npos) {
        const size_t vs = badge + std::strlen("Download-v");
        size_t ve = vs;
        while (ve < out.size() && ((out[ve] >= '0' && out[ve] <= '9') || out[ve] == '.')) ++ve;
        if (ve > vs && out.compare(vs, ve - vs, ver) != 0) {
            out.replace(vs, ve - vs, ver);
            changed = true;
        }
    }
    if (alt == std::string::npos && badge == std::string::npos) return { false, false, "README badge not found" };
    if (!changed) return { true, false, "README badge already says v" + ver };
    if (dryRun) return { true, true, "would set the README badge to v" + ver };
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "README badge set to v" + ver };
}

AgentActResult actCreateReleaseNotes(const std::string& root, const std::string& ver, bool dryRun)
{
    const std::string rel = "docs/releases/v" + ver + ".md";
    const std::string path = joinPath(root, normalizeSlashes(rel));
    if (fileExists(path)) return { true, false, rel + " already exists" };
    std::string readme;
    if (!readTextFile(joinPath(root, "README.md"), readme)) return { false, false, "README.md not found" };
    const std::string heading = "## What " + ver + " changes";
    const size_t start = findLineStart(readme, heading);
    if (start == std::string::npos) return { false, false, "README has no '" + heading + "' section" };
    const size_t bodyStartNl = readme.find('\n', start);
    if (bodyStartNl == std::string::npos) return { false, false, "README section is empty" };
    const size_t bodyStart = bodyStartNl + 1;
    size_t next = readme.find("\n## ", bodyStart);
    if (next == std::string::npos) next = readme.size();
    std::string body = readme.substr(bodyStart, next - bodyStart);
    while (!body.empty() && (body.front() == '\n' || body.front() == '\r')) body.erase(0, 1);
    while (!body.empty() && (body.back() == '\n' || body.back() == '\r')) body.pop_back();
    if (body.empty()) return { false, false, "README section has no text" };
    const std::string notes = "# spectre " + ver + " - release notes\n\n" + body + "\n";
    if (dryRun) return { true, true, "would write " + rel };
    std::string err;
    if (!writeFileAtomic(path, notes, err)) return { false, false, err };
    return { true, true, "wrote " + rel };
}

AgentActResult actSyncDocsVersion(const std::string& root, const std::string& rel, const std::string& ver, bool dryRun)
{
    const std::string path = joinPath(root, normalizeSlashes(rel));
    std::string text;
    if (!readTextFile(path, text)) return { false, false, rel + " not found" };
    const std::string first = firstLineOf(text);
    std::string newFirst = first;
    if (rel.find("FEATURE-COMPARISON") != std::string::npos) newFirst = replaceVersionAfter(first, "spectre ", ver);
    else if (rel.find("TRACE-RESEARCH") != std::string::npos) newFirst = replaceVersionAfter(first, "version ", ver);
    if (newFirst == first) {
        if (versionAfterMarker(first, "spectre ").empty() && versionAfterMarker(first, "version ").empty())
            return { false, false, "no version in the title of " + rel };
        return { true, false, rel + " title already says " + ver };
    }
    if (dryRun) return { true, true, "would set the " + rel + " title to " + ver };
    std::string out = text;
    out.replace(0, first.size(), newFirst);
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, rel + " title set to " + ver };
}

AgentActResult actSyncReadmeTests(const std::string& root, const std::string& ver, bool dryRun)
{
    nlohmann::json stamp;
    if (!readJsonObject(joinPath(root, ".agent\\test-results.json"), stamp))
        return { false, false, "no saved test results in .agent/test-results.json" };
    int total = 0;
    int failed = 0;
    try {
        total = stamp.value("total", 0);
        failed = stamp.value("failed", 0);
    } catch (...) {
        return { false, false, "saved test results have bad fields" };
    }
    if (total <= 0) return { false, false, "saved test results have no check count" };
    const std::string path = joinPath(root, "README.md");
    std::string readme;
    if (!readTextFile(path, readme)) return { false, false, "README.md not found" };
    std::string out = readme;
    bool changed = false;
    const size_t start = findLineStart(out, "## What " + ver + " changes");
    if (start != std::string::npos) {
        size_t end = out.find("\n## ", start + 3);
        if (end == std::string::npos) end = out.size();
        const std::string section = out.substr(start, end - start);
        int c = 0, f = 0;
        if (findTestCounts(section, c, f) && (c != total || f != failed)) {
            out.replace(start, end - start, replaceTestCounts(section, total, failed));
            changed = true;
        }
    }
    const size_t notesPos = out.find("Test count:");
    if (notesPos != std::string::npos) {
        size_t eol = out.find('\n', notesPos);
        if (eol == std::string::npos) eol = out.size();
        const std::string line = out.substr(notesPos, eol - notesPos);
        int c = 0, f = 0;
        if (findTestCounts(line, c, f) && (c != total || f != failed)) {
            out.replace(notesPos, eol - notesPos, replaceTestCounts(line, total, failed));
            changed = true;
        }
    }
    if (!changed) return { true, false, "README test count already says " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures" };
    if (dryRun) return { true, true, "would set the README test count to " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures" };
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "README test count set to " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures" };
}

// 1.102: every command and name the README Repo agent section must mention.
const char* const kAgentDocsMarkers[] = {
    "--agent-run", "--agent-status", "--agent-dry-run", "--agent-json",
    "--agent-reset-memory", "--agent-repo", "agent-memory.json", "hit rate"
};

std::vector<std::string> missingAgentDocs(const std::string& readme)
{
    std::vector<std::string> missing;
    const size_t start = findLineStart(readme, "## Repo agent");
    if (start == std::string::npos) return missing;
    size_t end = readme.find("\n## ", start + 3);
    if (end == std::string::npos) end = readme.size();
    const std::string section = readme.substr(start, end - start);
    for (const char* marker : kAgentDocsMarkers) {
        if (section.find(marker) == std::string::npos) missing.push_back(marker);
    }
    return missing;
}

// 1.102: shared template for the README Repo agent section (add and refresh).
std::string agentReadmeSectionText()
{
    return
        "## Repo agent\n"
        "\n"
        "The repo has its own small agent (no LLM, rules only). It runs a loop:\n"
        "\n"
        "- OBSERVE: reads the repo signals: version places, README truth, docs, checksums, English check,\n"
        "  saved tests, memory health, dependency pins, render files, agent docs, and (on this PC) the\n"
        "  read-only `--consistency` and `--audit` reports.\n"
        "- DECIDE: ranks safe actions with rules. Each score is `base * (0.25 + 0.75 * rate)`, where\n"
        "  `rate` blends the kind Laplace rate with the last 10 outcomes and the kind + context rate\n"
        "  shrinks toward it. A fresh failure lowers the score, and a blocked action whose cooldown has\n"
        "  passed gets a 1.1 retry boost.\n"
        "- ACT: applies the best action for real (fix the README badge, write or sync release notes, sync\n"
        "  docs titles, README counts, README Notes, the SHA256SUMS.txt comment and the Repo agent\n"
        "  section, fix checksum format, repair, compact or prune memory, save test results, save a\n"
        "  consistency snapshot, record the audit score, record the cycle observation). Actions are\n"
        "  safe, idempotent and never touch the machine IDs.\n"
        "- LEARN: saves every decision and its outcome in `agent-memory.json`. An action that fails twice\n"
        "  for the same context is blocked with a 6 hour cooldown that doubles to 24 hours on more\n"
        "  failures; a success clears the block. Blocks ready for retry for 7 days are pruned. Hit rate\n"
        "  = wins / tries.\n"
        "\n"
        "Commands:\n"
        "\n"
        "- `spectre --agent-run` - one cycle: observe, decide, act, learn (prints the one-line report)\n"
        "- `spectre --agent-status` - memory summary: hit rate, per-kind and per-context stats, blocked list, last decision\n"
        "- `spectre --agent-dry-run` - observe and decide only, write nothing\n"
        "- `spectre --agent-json` - machine output for `--agent-run` and `--agent-status`\n"
        "- `spectre --agent-reset-memory` - archive `agent-memory.json` to `.agent/` and start fresh\n"
        "- `spectre --agent-repo DIR` - run against another checkout\n"
        "\n"
        "Memory file: `agent-memory.json` at the repo root (archive copies in `.agent/`). Saved test\n"
        "results: `.agent/test-results.json`. Consistency snapshot: `.agent/consistency.json`.\n"
        "\n"
        "Report line: `agent: <chosen action or \"nothing to do\"> · hit rate NN% (wins/tries) · N blocked`\n";
}

// 1.102: a render file is valid when it starts with the PNG signature and is at
// least 1 KB, so empty or corrupt placeholders fail the check.
std::string pngFileProblem(const std::string& path)
{
    std::error_code ec;
    const auto size = std::filesystem::file_size(std::filesystem::path(widen(path)), ec);
    if (ec) return "cannot read size";
    if (size < 1024) return "too small (" + std::to_string(size) + " bytes)";
    std::ifstream in(widen(path), std::ios::binary);
    if (!in) return "cannot open";
    char sig[8]{};
    in.read(sig, 8);
    static const unsigned char kPng[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
    if (in.gcount() != 8 || std::memcmp(sig, kPng, 8) != 0) return "not a PNG";
    return std::string();
}

// 1.102: a block is stale when its cooldown passed at least 7 days ago.
bool agentBlockIsStale(const AgentBlocked& b, long long nowEpoch)
{
    if (nowEpoch <= 0) return false;
    const long long since = agentEpochFromIso(b.since);
    if (since <= 0 || nowEpoch < since) return false;
    const long long elapsed = nowEpoch - since;
    if (elapsed < agentBlockCooldownSecondsFor(b.failures)) return false;
    return elapsed >= 7LL * 86400;
}

AgentActResult actAddReadmeAgentSection(const std::string& root, bool dryRun)
{
    const std::string path = joinPath(root, "README.md");
    std::string readme;
    if (!readTextFile(path, readme)) return { false, false, "README.md not found" };
    if (readmeHasHeading(readme, "## Repo agent")) return { true, false, "README already has a Repo agent section" };
    if (dryRun) return { true, true, "would add a Repo agent section to README.md" };
    std::string out = readme;
    if (!out.empty() && out.back() != '\n') out += "\n";
    out += "\n" + agentReadmeSectionText();
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "added a Repo agent section to README.md" };
}

// 1.102: rewrite the README Repo agent section from the current template when
// it is missing CLI flags or key names.
AgentActResult actRefreshAgentDocs(const std::string& root, bool dryRun)
{
    const std::string path = joinPath(root, "README.md");
    std::string readme;
    if (!readTextFile(path, readme)) return { false, false, "README.md not found" };
    const size_t start = findLineStart(readme, "## Repo agent");
    if (start == std::string::npos) return { false, false, "README has no '## Repo agent' section" };
    size_t end = readme.find("\n## ", start + 3);
    if (end == std::string::npos) end = readme.size();
    const std::string section = readme.substr(start, end - start);
    const std::string fresh = agentReadmeSectionText();
    if (section == fresh) return { true, false, "README Repo agent section is already current" };
    if (dryRun) return { true, true, "would refresh the README Repo agent section" };
    std::string out = readme;
    out.replace(start, end - start, fresh);
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "refreshed the README Repo agent section" };
}

AgentActResult actAddDocsIndex(const std::string& root, bool dryRun)
{
    const std::string path = joinPath(root, "README.md");
    std::string readme;
    if (!readTextFile(path, readme)) return { false, false, "README.md not found" };
    const std::vector<std::string> missing = unlinkedDocs(root, readme);
    if (missing.empty()) return { true, false, "README already links every docs file" };
    if (dryRun) return { true, true, "would link " + std::to_string(missing.size()) + " docs from README.md" };
    std::string out = readme;
    if (!out.empty() && out.back() != '\n') out += "\n";
    out += "\n## Docs\n\n";
    for (const std::string& rel : missing) out += "- [" + rel + "](" + rel + ")\n";
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "linked " + std::to_string(missing.size()) + " docs from README.md" };
}

AgentActResult actFixChecksumsFormat(const std::string& root, bool dryRun)
{
    const std::string path = joinPath(root, "SHA256SUMS.txt");
    std::string text;
    if (!readTextFile(path, text)) return { false, false, "SHA256SUMS.txt not found" };
    std::vector<std::string> lines = splitLines(text);
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    bool found = false;
    bool changed = false;
    for (std::string& line : lines) {
        std::string hash;
        if (!parseSumsSpectreLine(line, hash)) continue;
        found = true;
        const std::string fixed = hash + " *spectre.exe";
        if (line != fixed) {
            line = fixed;
            changed = true;
        }
        break;
    }
    if (!found) return { false, false, "no sha256 line for spectre.exe in SHA256SUMS.txt" };
    if (!changed) return { true, false, "SHA256SUMS.txt format is already valid" };
    if (dryRun) return { true, true, "would normalize the spectre.exe line in SHA256SUMS.txt" };
    std::string out;
    for (const std::string& line : lines) out += line + "\n";
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "normalized the spectre.exe line in SHA256SUMS.txt" };
}

AgentActResult actRepairMemory(const std::string& root, bool dryRun)
{
    AgentMemory memory;
    std::string err;
    if (agentMemoryLoad(root, memory, err)) return { true, false, "agent-memory.json is already valid" };
    const std::string path = agentDefaultMemoryPath(root);
    const bool existed = fileExists(path);
    std::string archived;
    if (existed) {
        std::string raw;
        if (!readTextFile(path, raw)) return { false, false, "cannot read agent-memory.json" };
        if (!dryRun) {
            ensureDir(joinPath(root, ".agent"));
            archived = joinPath(root, ".agent\\memory-corrupt-" + timestamp() + ".json");
            std::string werr;
            if (!writeFileAtomic(archived, raw, werr)) return { false, false, werr };
        }
    }
    if (dryRun) return { true, true, existed ? "would archive the broken memory and write fresh memory" : "would write a fresh agent-memory.json" };
    AgentMemory fresh;
    std::string werr;
    if (!agentMemorySave(root, fresh, werr)) return { false, false, werr };
    if (existed) return { true, true, "archived broken memory to " + archived + " and wrote fresh memory" };
    return { true, true, "wrote fresh agent-memory.json" };
}

AgentActResult actRefreshTestResults(const std::string& root, bool dryRun)
{
    const std::string exe = joinPath(root, "build\\spectre-tests.exe");
    if (!fileExists(exe)) return { false, false, "build\\spectre-tests.exe not found - run tests.bat first" };
    // 1.101: an exe built before the last source edit would report old counts.
    std::filesystem::file_time_type exeTime{};
    std::filesystem::file_time_type newest{};
    if (fileTime(exe, exeTime) && newestSourceTime(root, newest) && newest > exeTime + std::chrono::seconds(2))
        return { false, false, "build\\spectre-tests.exe is older than the sources - run tests.bat first" };
    if (dryRun) return { true, true, "would run build\\spectre-tests.exe and save .agent/test-results.json" };
    std::string out;
    DWORD code = 1;
    if (!runHiddenCapture(L"\"" + widen(exe) + L"\"", out, code, 180000))
        return { false, false, "could not run build\\spectre-tests.exe" };
    int total = 0, failed = 0;
    if (!findTestCounts(out, total, failed))
        return { false, false, "could not read the test count from the test output" };
    if (failed != 0)
        return { false, false, "tests failed: " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures" };
    nlohmann::ordered_json stamp;
    stamp["timestamp"] = agentNowIso();
    stamp["command"] = "tests.bat";
    stamp["exe"] = "build\\spectre-tests.exe";
    stamp["total"] = total;
    stamp["passed"] = total - failed;
    stamp["failed"] = failed;
    stamp["skipped"] = 0;
    std::string err;
    if (!writeFileAtomic(joinPath(root, ".agent\\test-results.json"), stamp.dump(2) + "\n", err))
        return { false, false, err };
    return { true, true, "saved test results: " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures" };
}

AgentActResult actSnapshotConsistency(const std::string& root, bool dryRun)
{
    const ConsistencyReport report = consistencyCheck(collectConsistencyInput());
    std::vector<std::string> codes;
    for (const ConsistencyFinding& f : report.findings) codes.push_back(f.code);
    const std::string path = joinPath(root, ".agent\\consistency.json");
    std::string oldText;
    if (readTextFile(path, oldText)) {
        try {
            const nlohmann::json old = nlohmann::json::parse(oldText);
            if (old.is_object() && old.value("checks", -1) == report.checks && old.value("issues", -1) == report.issues
                && old.value("notes", -1) == report.notes && old.contains("codes") && old["codes"].is_array()) {
                std::vector<std::string> oldCodes;
                for (const auto& c : old["codes"]) if (c.is_string()) oldCodes.push_back(c.get<std::string>());
                if (oldCodes == codes) return { true, false, "consistency snapshot already matches (" + consistencySummaryLine(report) + ")" };
            }
        } catch (...) {
        }
    }
    if (dryRun) return { true, true, "would save the consistency snapshot (" + consistencySummaryLine(report) + ")" };
    nlohmann::ordered_json j;
    j["timestamp"] = agentNowIso();
    j["checks"] = report.checks;
    j["issues"] = report.issues;
    j["notes"] = report.notes;
    j["clean"] = report.clean();
    nlohmann::ordered_json arr = nlohmann::ordered_json::array();
    for (const std::string& c : codes) arr.push_back(c);
    j["codes"] = arr;
    std::string err;
    if (!writeFileAtomic(path, j.dump(2) + "\n", err)) return { false, false, err };
    return { true, true, "saved consistency snapshot: " + consistencySummaryLine(report) };
}

AgentActResult actRecordAuditScore(bool dryRun)
{
    const std::string histPath = dataDir() + "\\audit-history.txt";
    std::vector<AuditHistoryEntry> history;
    {
        std::ifstream in(widen(histPath));
        std::string line;
        while (std::getline(in, line)) {
            AuditHistoryEntry parsed;
            if (auditHistoryParse(line, &parsed)) history.push_back(parsed);
        }
    }
    const long long now = nowEpoch();
    if (!history.empty() && now - history.back().epoch < 86400) {
        return { true, false, "score already recorded today (" + formatEpochDate(static_cast<uint32_t>(history.back().epoch)) + ")" };
    }
    if (dryRun) return { true, true, "would record the current realism score in audit-history.txt" };
    const std::vector<AuditEntry> entries = collectAudit();
    if (entries.empty()) return { false, false, "audit returned no entries" };
    const AuditScore score = auditScore(entries);
    AuditHistoryEntry entry;
    entry.epoch = now;
    entry.score = score.score;
    entry.verdict = score.verdict;
    history.push_back(entry);
    while (history.size() > 100) history.erase(history.begin());
    ensureDir(dataDir());
    std::ofstream out(widen(histPath), std::ios::binary | std::ios::trunc);
    if (!out) return { false, false, "cannot write " + histPath };
    for (const AuditHistoryEntry& h : history) out << auditHistoryLine(h) << "\n";
    if (!out) return { false, false, "write failed for " + histPath };
    return { true, true, "recorded realism " + std::to_string(score.score) + "/100 (" + score.verdict + ")" };
}

// 1.100: sync the "- Version: **X**" line in README Notes.
AgentActResult actSyncNotesVersion(const std::string& root, const std::string& ver, bool dryRun)
{
    const std::string path = joinPath(root, "README.md");
    std::string readme;
    if (!readTextFile(path, readme)) return { false, false, "README.md not found" };
    std::vector<std::string> lines = splitLines(readme);
    bool found = false;
    bool changed = false;
    for (std::string& line : lines) {
        // 1.101: skip history text that only mentions the Notes line inline.
        if (!startsWith(trimText(line), "- Version: **")) continue;
        found = true;
        const std::string fixed = replaceVersionAfter(line, "- Version: **", ver);
        if (fixed != line) {
            line = fixed;
            changed = true;
        }
        break;
    }
    if (!found) return { false, false, "README Notes has no Version line" };
    if (!changed) return { true, false, "README Notes already says " + ver };
    if (dryRun) return { true, true, "would set the README Notes version to " + ver };
    std::string out;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i) out += "\n";
        out += lines[i];
    }
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "README Notes version set to " + ver };
}

// 1.101: keep the release notes title and test count in sync with the exe and
// the saved test results.
AgentActResult actSyncReleaseNotes(const std::string& root, const std::string& ver, bool dryRun)
{
    const std::string rel = "docs/releases/v" + ver + ".md";
    const std::string path = joinPath(root, normalizeSlashes(rel));
    std::string text;
    if (!readTextFile(path, text)) return { false, false, rel + " not found" };
    int total = 0;
    int failed = 0;
    bool haveStamp = false;
    {
        nlohmann::json stamp;
        if (readJsonObject(joinPath(root, ".agent\\test-results.json"), stamp)) {
            try {
                total = stamp.value("total", 0);
                failed = stamp.value("failed", 0);
                haveStamp = total > 0;
            } catch (...) {
                haveStamp = false;
            }
        }
    }
    std::string out = text;
    bool changed = false;
    const std::string first = firstLineOf(out);
    if (first.find("# spectre " + ver) != 0) {
        std::string newFirst;
        if (first.find("# spectre ") == 0) newFirst = replaceVersionAfter(first, "# spectre ", ver);
        else newFirst = "# spectre " + ver + " - release notes";
        out.replace(0, first.size(), newFirst);
        changed = true;
    }
    if (haveStamp) {
        int c = 0, f = 0;
        if (findTestCounts(out, c, f)) {
            if (c != total || f != failed) {
                out = replaceTestCounts(out, total, failed);
                changed = true;
            }
        } else {
            if (!out.empty() && out.back() != '\n') out += "\n";
            out += "- **Tests.** " + std::to_string(total) + " checks, " + std::to_string(failed) + " failures.\n";
            changed = true;
        }
    }
    if (!changed) return { true, false, rel + " already matches v" + ver + " and saved tests" };
    if (dryRun) return { true, true, "would sync " + rel + " title and test count" };
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, rel + " title and test count synced to v" + ver };
}

// 1.101: keep the version in the SHA256SUMS.txt comment line in sync.
AgentActResult actSyncSumsComment(const std::string& root, const std::string& ver, bool dryRun)
{
    const std::string path = joinPath(root, "SHA256SUMS.txt");
    std::string text;
    if (!readTextFile(path, text)) return { false, false, "SHA256SUMS.txt not found" };
    std::vector<std::string> lines = splitLines(text);
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    bool found = false;
    bool changed = false;
    for (std::string& line : lines) {
        const std::string t = trimText(line);
        if (t.empty() || t[0] != '#') continue;
        const size_t pos = t.find(" v");
        if (pos == std::string::npos) continue;
        if (versionAt(t, pos + 1).empty()) continue;
        found = true;
        const std::string fixed = replaceVersionAfter(line, " v", ver);
        if (fixed != line) {
            line = fixed;
            changed = true;
        }
        break;
    }
    if (!found) {
        lines.insert(lines.begin(), "# Release asset checksums are generated at release time; this file mirrors the v" + ver + " assets.");
        changed = true;
    }
    if (!changed) return { true, false, "SHA256SUMS.txt comment already says v" + ver };
    if (dryRun) return { true, true, "would set the SHA256SUMS.txt comment to v" + ver };
    std::string out;
    for (const std::string& line : lines) out += line + "\n";
    std::string err;
    if (!writeFileAtomic(path, out, err)) return { false, false, err };
    return { true, true, "SHA256SUMS.txt comment set to v" + ver };
}

// 1.100: memory health. Archive the oldest history entries and keep the newest 100.
AgentActResult actCompactMemory(const std::string& root, bool dryRun)
{
    AgentMemory memory;
    std::string err;
    if (!agentMemoryLoad(root, memory, err)) return { false, false, err };
    const size_t limit = 150;
    const size_t keep = 100;
    if (memory.history.size() <= limit)
        return { true, false, "memory history already compact (" + std::to_string(memory.history.size()) + " entries)" };
    const size_t drop = memory.history.size() - keep;
    const std::string archiveRel = ".agent/memory-history-" + timestamp() + ".json";
    if (dryRun)
        return { true, true, "would archive " + std::to_string(drop) + " old history entries and keep " + std::to_string(keep) };
    nlohmann::ordered_json arr = nlohmann::ordered_json::array();
    for (size_t i = 0; i < drop; ++i) {
        const AgentHistoryEntry& h = memory.history[i];
        nlohmann::ordered_json e;
        e["ts"] = h.ts;
        e["kind"] = h.kind;
        e["context"] = h.context;
        e["score"] = h.score;
        e["ok"] = h.ok;
        e["detail"] = h.detail;
        arr.push_back(e);
    }
    std::string werr;
    if (!writeFileAtomic(joinPath(root, normalizeSlashes(archiveRel)), arr.dump(2) + "\n", werr))
        return { false, false, werr };
    memory.history.erase(memory.history.begin(), memory.history.begin() + static_cast<std::ptrdiff_t>(drop));
    if (!agentMemorySave(root, memory, werr)) return { false, false, werr };
    return { true, true, "archived " + std::to_string(drop) + " old history entries to " + archiveRel + ", kept " + std::to_string(keep) };
}

// 1.102: prune blocked entries that have been ready for retry for 7+ days.
AgentActResult actPruneStaleBlocks(const std::string& root, bool dryRun)
{
    AgentMemory memory;
    std::string err;
    if (!agentMemoryLoad(root, memory, err)) return { false, false, err };
    const long long now = nowEpoch();
    std::vector<AgentBlocked> kept;
    int removed = 0;
    for (const AgentBlocked& b : memory.blocked) {
        if (agentBlockIsStale(b, now)) ++removed;
        else kept.push_back(b);
    }
    if (removed == 0) return { true, false, "no stale blocked entries to prune" };
    if (dryRun) return { true, true, "would prune " + std::to_string(removed) + " stale blocked entries" };
    memory.blocked = kept;
    if (!agentMemorySave(root, memory, err)) return { false, false, err };
    return { true, true, "pruned " + std::to_string(removed) + " stale blocked entries" };
}

// 1.100: record the current observation in .agent/last-cycle.json (one per UTC day
// or when the repo signals change). Keeps the agent working when nothing is broken.
AgentActResult actRecordObservation(const std::string& root, const AgentObservation& obs, bool dryRun)
{
    const nlohmann::json summary = observationSummaryJson(obs);
    const std::string path = joinPath(root, ".agent\\last-cycle.json");
    const std::string date = obs.timestamp.size() >= 10 ? obs.timestamp.substr(0, 10) : std::string();
    nlohmann::json old;
    if (readJsonObject(path, old)) {
        try {
            if (old.contains("summary") && old["summary"] == summary && old.value("date", std::string()) == date)
                return { true, false, "cycle observation already recorded for " + date };
        } catch (...) {
        }
    }
    int okCount = 0;
    nlohmann::ordered_json failed = nlohmann::ordered_json::array();
    for (const AgentCheck& c : obs.checks) {
        if (c.ok) ++okCount;
        else failed.push_back(c.name);
    }
    if (dryRun) return { true, true, "would record the cycle observation in .agent/last-cycle.json" };
    nlohmann::ordered_json j;
    j["timestamp"] = obs.timestamp;
    j["date"] = date;
    j["version"] = obs.version;
    j["checks_ok"] = okCount;
    j["checks_total"] = static_cast<int>(obs.checks.size());
    j["failed_checks"] = failed;
    j["tests_total"] = obs.tests.total;
    j["tests_failed"] = obs.tests.failed;
    j["ci"] = obs.ci;
    j["errors"] = obs.errors;
    j["summary"] = nlohmann::ordered_json::parse(summary.dump());
    std::string err;
    if (!writeFileAtomic(path, j.dump(2) + "\n", err)) return { false, false, err };
    return { true, true, "recorded cycle observation: " + std::to_string(okCount) + "/" + std::to_string(obs.checks.size())
        + " checks ok, tests " + std::to_string(obs.tests.passed) + "/" + std::to_string(obs.tests.total) };
}

} // namespace

// ---- pure helpers ----------------------------------------------------------

std::string agentNowIso()
{
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
    gmtime_s(&tm, &t);
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

double agentRate(const AgentMemory& memory, const std::string& kind)
{
    const auto it = memory.stats.find(kind);
    if (it == memory.stats.end()) return 0.5;
    const int wins = it->second.wins;
    const int losses = it->second.losses;
    const double laplace = static_cast<double>(wins + 1) / static_cast<double>(wins + losses + 2);
    // 1.100: recency weighting. The last 10 outcomes of this kind pull the rate
    // faster after a long streak; with 10 or fewer tries it equals the Laplace rate.
    int recentWins = 0;
    int recentLosses = 0;
    for (auto h = memory.history.rbegin(); h != memory.history.rend() && recentWins + recentLosses < 10; ++h) {
        if (h->kind != kind) continue;
        if (h->ok) ++recentWins;
        else ++recentLosses;
    }
    if (recentWins + recentLosses == 0) return laplace;
    const double recent = static_cast<double>(recentWins + 1) / static_cast<double>(recentWins + recentLosses + 2);
    return 0.5 * (laplace + recent);
}

std::string agentContextKey(const std::string& kind, const std::string& context)
{
    return kind + "|" + context;
}

double agentRateFor(const AgentMemory& memory, const std::string& kind, const std::string& context)
{
    const double kindRate = agentRate(memory, kind);
    const auto it = memory.contexts.find(agentContextKey(kind, context));
    if (it == memory.contexts.end() || it->second.tries <= 0) return kindRate;
    // 1.100: shrink the context rate toward the kind rate with a prior of 2 tries.
    const double prior = 2.0;
    const double base = (static_cast<double>(it->second.wins) + prior * kindRate) / (static_cast<double>(it->second.tries) + prior);
    if (it->second.tries <= 5) return base;
    // 1.101: context recency: after 5 tries, blend with the last 5 outcomes of this context.
    int recentWins = 0;
    int recentCount = 0;
    for (auto h = memory.history.rbegin(); h != memory.history.rend() && recentCount < 5; ++h) {
        if (h->kind != kind || h->context != context) continue;
        ++recentCount;
        if (h->ok) ++recentWins;
    }
    if (recentCount == 0) return base;
    const double recent = static_cast<double>(recentWins + 1) / static_cast<double>(recentCount + 2);
    return 0.5 * (base + recent);
}

double agentStreakPenalty(int failStreak)
{
    // 1.101: only a single fresh failure (streak 1) lowers the score; from 2
    // failures on the block and cooldown rules take over.
    if (failStreak == 1) return 1.0 / 1.2;
    return 1.0;
}

double agentScoreWithStreak(double base, double rate, int failStreak)
{
    return agentScore(base, rate) * agentStreakPenalty(failStreak);
}

double agentRecentHitRate(const AgentMemory& memory, int window)
{
    if (window <= 0) return 0.0;
    int wins = 0;
    int count = 0;
    for (auto h = memory.history.rbegin(); h != memory.history.rend() && count < window; ++h) {
        ++count;
        if (h->ok) ++wins;
    }
    return count > 0 ? static_cast<double>(wins) / static_cast<double>(count) : 0.0;
}

std::vector<std::string> agentExpectedRenderNames(const std::string& version)
{
    const std::string base = "spectre-" + version + "-";
    return {
        base + "1440x900-simple.png",
        base + "1920x1080-advanced.png",
        base + "390x844-simple.png",
        base + "390x844-advanced.png",
        base + "1440x900-simple-rgb2.png",
        base + "1440x900-simple-accent.png",
    };
}

double agentConfidence(int tries)
{
    if (tries <= 0) return 0.0;
    return static_cast<double>(tries) / static_cast<double>(tries + 3);
}

std::string agentConfidenceLabel(double confidence)
{
    if (confidence < 0.2) return "none";
    if (confidence < 0.45) return "low";
    if (confidence < 0.75) return "medium";
    return "high";
}

double agentHitRate(const AgentMemory& memory)
{
    int wins = 0, tries = 0;
    for (const auto& entry : memory.stats) {
        wins += entry.second.wins;
        tries += entry.second.tries;
    }
    return tries > 0 ? static_cast<double>(wins) / static_cast<double>(tries) : 0.0;
}

double agentScore(double base, double rate)
{
    return base * (0.25 + 0.75 * rate);
}

bool agentIsBlocked(const AgentMemory& memory, const std::string& kind, const std::string& context)
{
    for (const AgentBlocked& b : memory.blocked) {
        if (b.kind == kind && b.context == context) return true;
    }
    return false;
}

long long agentEpochFromIso(const std::string& iso)
{
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (sscanf_s(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi, &s) != 6) return 0;
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 60) return 0;
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return static_cast<long long>(_mkgmtime(&tm));
}

long long agentBlockCooldownSeconds()
{
    return 6 * 3600;
}

long long agentBlockCooldownSecondsFor(int failures)
{
    // 1.101: exponential backoff: 6 hours at 2 failures, 12 at 3, 24 cap.
    const long long base = agentBlockCooldownSeconds();
    if (failures <= 2) return base;
    const long long cap = 24 * 3600;
    long long cooldown = base;
    for (int i = 2; i < failures; ++i) {
        cooldown *= 2;
        if (cooldown >= cap) return cap;
    }
    return cooldown > cap ? cap : cooldown;
}

bool agentIsBlockedAt(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch)
{
    const AgentBlocked* found = nullptr;
    for (const AgentBlocked& b : memory.blocked) {
        if (b.kind == kind && b.context == context) {
            found = &b;
            break;
        }
    }
    if (!found) return false;
    if (nowEpoch <= 0) return true;
    const long long since = agentEpochFromIso(found->since);
    if (since <= 0) return true;
    if (nowEpoch < since) return true;
    return nowEpoch - since < agentBlockCooldownSecondsFor(found->failures);
}

long long agentBlockedRemainingSeconds(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch)
{
    const AgentBlocked* found = nullptr;
    for (const AgentBlocked& b : memory.blocked) {
        if (b.kind == kind && b.context == context) {
            found = &b;
            break;
        }
    }
    if (!found) return 0;
    const long long cooldown = agentBlockCooldownSecondsFor(found->failures);
    if (nowEpoch <= 0) return cooldown;
    const long long since = agentEpochFromIso(found->since);
    if (since <= 0) return cooldown;
    const long long elapsed = nowEpoch - since;
    if (elapsed < 0) return cooldown;
    const long long remaining = cooldown - elapsed;
    return remaining > 0 ? remaining : 0;
}

double agentRetryBoost(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch)
{
    if (nowEpoch <= 0) return 1.0;
    for (const AgentBlocked& b : memory.blocked) {
        if (b.kind != kind || b.context != context) continue;
        const long long since = agentEpochFromIso(b.since);
        if (since <= 0 || nowEpoch < since) return 1.0;
        if (nowEpoch - since < agentBlockCooldownSecondsFor(b.failures)) return 1.0;
        return 1.1;
    }
    return 1.0;
}

int agentBlockedReadyCount(const AgentMemory& memory, long long nowEpoch)
{
    if (nowEpoch <= 0) return 0;
    int ready = 0;
    for (const AgentBlocked& b : memory.blocked) {
        if (!agentIsBlockedAt(memory, b.kind, b.context, nowEpoch)) ++ready;
    }
    return ready;
}

int agentStaleBlockedCount(const AgentMemory& memory, long long nowEpoch)
{
    if (nowEpoch <= 0) return 0;
    int stale = 0;
    for (const AgentBlocked& b : memory.blocked) {
        if (agentBlockIsStale(b, nowEpoch)) ++stale;
    }
    return stale;
}

bool agentShouldRunLiveTests(const AgentOptions& options, bool stampOk, bool stampStale)
{
    return agentShouldRunLiveTests(options, stampOk, stampStale, true);
}

bool agentShouldRunLiveTests(const AgentOptions& options, bool stampOk, bool stampStale, bool exeFresh)
{
    if (!options.runTests) return false;
    if (options.forceTests) return exeFresh;
    if (!exeFresh) return false;
    return !stampOk || stampStale;
}

int agentConsecutiveFailures(const AgentMemory& memory, const std::string& kind, const std::string& context)
{
    int streak = 0;
    for (auto it = memory.history.rbegin(); it != memory.history.rend(); ++it) {
        if (it->kind != kind || it->context != context) continue;
        if (it->ok) break;
        ++streak;
    }
    return streak;
}

std::string agentHitRatePercent(int wins, int tries)
{
    if (tries <= 0) return "0%";
    const int pct = (wins * 100 + tries / 2) / tries;
    return std::to_string(pct) + "%";
}

std::string agentReportLineFromSummary(const std::string& title, const AgentMemorySummary& summary)
{
    return "agent: " + title + kDot + "hit rate " + agentHitRatePercent(summary.wins, summary.tries)
        + " (" + std::to_string(summary.wins) + "/" + std::to_string(summary.tries) + ")"
        + kDot + std::to_string(summary.blockedCount) + " blocked";
}

std::string agentReportLine(const std::string& title, const AgentMemory& memory)
{
    return agentReportLineFromSummary(title, agentSummarize(memory));
}

std::string agentStatusLine(const AgentMemory& memory)
{
    std::string last = "no runs yet";
    if (!memory.history.empty()) last = memory.history.back().kind;
    return agentReportLineFromSummary(last, agentSummarize(memory));
}

std::string agentStatusLine(const AgentMemorySummary& summary, const AgentMemory& memory)
{
    (void)summary;
    return agentStatusLine(memory);
}

AgentMemorySummary agentSummarize(const AgentMemory& memory)
{
    AgentMemorySummary s;
    for (const auto& entry : memory.stats) {
        s.perKind[entry.first] = entry.second;
        s.perKindRate[entry.first] = agentRate(memory, entry.first);
        s.wins += entry.second.wins;
        s.tries += entry.second.tries;
    }
    s.hitRate = s.tries > 0 ? static_cast<double>(s.wins) / static_cast<double>(s.tries) : 0.0;
    s.contexts = memory.contexts;
    s.blocked = memory.blocked;
    s.blockedCount = static_cast<int>(memory.blocked.size());
    s.readyBlockedCount = agentBlockedReadyCount(memory, nowEpoch()); // 1.102
    // 1.101: hit rate over the last 10 outcomes, so the status shows the trend.
    for (auto h = memory.history.rbegin(); h != memory.history.rend() && s.recentCount < 10; ++h) {
        ++s.recentCount;
        if (h->ok) ++s.recentWins;
    }
    s.recentHitRate = s.recentCount > 0 ? static_cast<double>(s.recentWins) / static_cast<double>(s.recentCount) : 0.0;
    if (!memory.history.empty()) {
        s.hasLast = true;
        s.last = memory.history.back();
    }
    return s;
}

std::string agentMemoryToJson(const AgentMemory& memory)
{
    nlohmann::ordered_json j;
    j["version"] = 1;
    j["stats"] = nlohmann::ordered_json::object();
    for (const auto& entry : memory.stats) {
        nlohmann::ordered_json s;
        s["wins"] = entry.second.wins;
        s["losses"] = entry.second.losses;
        s["tries"] = entry.second.tries;
        s["fail_streak"] = entry.second.failStreak;
        s["last"] = entry.second.last;
        j["stats"][entry.first] = s;
    }
    j["contexts"] = nlohmann::ordered_json::object();
    for (const auto& entry : memory.contexts) {
        nlohmann::ordered_json s;
        s["wins"] = entry.second.wins;
        s["losses"] = entry.second.losses;
        s["tries"] = entry.second.tries;
        s["fail_streak"] = entry.second.failStreak;
        s["last"] = entry.second.last;
        j["contexts"][entry.first] = s;
    }
    j["blocked"] = nlohmann::ordered_json::array();
    for (const AgentBlocked& b : memory.blocked) {
        nlohmann::ordered_json e;
        e["kind"] = b.kind;
        e["context"] = b.context;
        e["failures"] = b.failures;
        e["since"] = b.since;
        j["blocked"].push_back(e);
    }
    j["history"] = nlohmann::ordered_json::array();
    for (const AgentHistoryEntry& h : memory.history) {
        nlohmann::ordered_json e;
        e["ts"] = h.ts;
        e["kind"] = h.kind;
        e["context"] = h.context;
        e["score"] = h.score;
        e["ok"] = h.ok;
        e["detail"] = h.detail;
        j["history"].push_back(e);
    }
    return j.dump(2) + "\n";
}

bool agentMemoryFromJson(const std::string& text, AgentMemory& out, std::string& error)
{
    out = AgentMemory{};
    error.clear();
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(text);
    } catch (const std::exception& e) {
        error = std::string("invalid JSON: ") + e.what();
        return false;
    }
    if (!j.is_object()) {
        error = "memory root is not an object";
        return false;
    }
    try {
        if (!j.contains("version") || !j["version"].is_number_integer()) {
            error = "missing version";
            return false;
        }
        const int version = j["version"].get<int>();
        if (version != 1) {
            error = "unsupported memory version " + std::to_string(version);
            return false;
        }
        if (!j.contains("stats") || !j["stats"].is_object()) {
            error = "missing stats";
            return false;
        }
        if (!j.contains("blocked") || !j["blocked"].is_array()) {
            error = "missing blocked list";
            return false;
        }
        if (!j.contains("history") || !j["history"].is_array()) {
            error = "missing history list";
            return false;
        }
        AgentMemory mem;
        mem.version = version;
        for (auto it = j["stats"].begin(); it != j["stats"].end(); ++it) {
            if (!it.value().is_object()) {
                error = "bad stats entry for " + it.key();
                return false;
            }
            AgentKindStats st;
            st.wins = it.value().value("wins", 0);
            st.losses = it.value().value("losses", 0);
            st.tries = it.value().value("tries", 0);
            st.failStreak = it.value().value("fail_streak", 0);
            st.last = it.value().value("last", std::string());
            if (st.wins < 0 || st.losses < 0 || st.tries < 0 || st.failStreak < 0) {
                error = "negative stats for " + it.key();
                return false;
            }
            mem.stats[it.key()] = st;
        }
        if (j.contains("contexts")) {
            if (!j["contexts"].is_object()) {
                error = "bad contexts object";
                return false;
            }
            for (auto it = j["contexts"].begin(); it != j["contexts"].end(); ++it) {
                if (!it.value().is_object()) {
                    error = "bad context stats entry for " + it.key();
                    return false;
                }
                AgentContextStats cs;
                cs.wins = it.value().value("wins", 0);
                cs.losses = it.value().value("losses", 0);
                cs.tries = it.value().value("tries", 0);
                cs.failStreak = it.value().value("fail_streak", 0);
                cs.last = it.value().value("last", std::string());
                if (cs.wins < 0 || cs.losses < 0 || cs.tries < 0 || cs.failStreak < 0) {
                    error = "negative context stats for " + it.key();
                    return false;
                }
                mem.contexts[it.key()] = cs;
            }
        }
        for (const auto& b : j["blocked"]) {
            if (!b.is_object()) {
                error = "bad blocked entry";
                return false;
            }
            AgentBlocked e;
            e.kind = b.value("kind", std::string());
            e.context = b.value("context", std::string());
            e.failures = b.value("failures", 0);
            e.since = b.value("since", std::string());
            if (e.kind.empty()) {
                error = "blocked entry without kind";
                return false;
            }
            mem.blocked.push_back(e);
        }
        for (const auto& h : j["history"]) {
            if (!h.is_object()) {
                error = "bad history entry";
                return false;
            }
            AgentHistoryEntry e;
            e.ts = h.value("ts", std::string());
            e.kind = h.value("kind", std::string());
            e.context = h.value("context", std::string());
            e.score = h.value("score", 0.0);
            e.ok = h.value("ok", false);
            e.detail = h.value("detail", std::string());
            if (e.kind.empty()) {
                error = "history entry without kind";
                return false;
            }
            mem.history.push_back(e);
        }
        while (mem.history.size() > 200) mem.history.erase(mem.history.begin());
        out = mem;
        return true;
    } catch (const std::exception& e) {
        error = std::string("bad memory field: ") + e.what();
        out = AgentMemory{};
        return false;
    }
}

void agentLearnInto(AgentMemory& memory, const AgentCandidate& candidate, const AgentActResult& result, const std::string& ts)
{
    AgentKindStats& st = memory.stats[candidate.kind];
    st.tries += 1;
    if (result.ok) st.wins += 1;
    else st.losses += 1;
    st.last = ts;

    AgentContextStats& cs = memory.contexts[agentContextKey(candidate.kind, candidate.context)];
    cs.tries += 1;
    if (result.ok) cs.wins += 1;
    else cs.losses += 1;
    cs.last = ts;

    AgentHistoryEntry h;
    h.ts = ts;
    h.kind = candidate.kind;
    h.context = candidate.context;
    h.score = candidate.score;
    h.ok = result.ok;
    h.detail = result.detail;
    memory.history.push_back(h);
    while (memory.history.size() > 200) memory.history.erase(memory.history.begin());

    // 1.100: failure streaks reset on success and are stored for status output.
    const int streak = result.ok ? 0 : agentConsecutiveFailures(memory, candidate.kind, candidate.context);
    cs.failStreak = streak;
    int kindStreak = 0;
    if (!result.ok) {
        for (auto it = memory.history.rbegin(); it != memory.history.rend(); ++it) {
            if (it->kind != candidate.kind) continue;
            if (it->ok) break;
            ++kindStreak;
        }
    }
    st.failStreak = kindStreak;

    if (result.ok) {
        memory.blocked.erase(std::remove_if(memory.blocked.begin(), memory.blocked.end(),
            [&](const AgentBlocked& b) { return b.kind == candidate.kind && b.context == candidate.context; }),
            memory.blocked.end());
        return;
    }
    if (streak < 2) return;
    for (AgentBlocked& b : memory.blocked) {
        if (b.kind == candidate.kind && b.context == candidate.context) {
            b.failures = streak;
            b.since = ts; // 1.100: the cooldown starts again from the latest failure
            return;
        }
    }
    AgentBlocked b;
    b.kind = candidate.kind;
    b.context = candidate.context;
    b.failures = streak;
    b.since = ts;
    memory.blocked.push_back(b);
}

// ---- memory file I/O -------------------------------------------------------

std::string agentDefaultMemoryPath(const std::string& repoRoot)
{
    return joinPath(repoRoot, "agent-memory.json");
}

bool agentMemoryLoad(const std::string& repoRoot, AgentMemory& out, std::string& error)
{
    out = AgentMemory{};
    error.clear();
    if (repoRoot.empty()) {
        error = "repo root not found";
        return false;
    }
    const std::string path = agentDefaultMemoryPath(repoRoot);
    std::string text;
    if (!readTextFile(path, text)) {
        error = "agent-memory.json not found";
        return false;
    }
    return agentMemoryFromJson(text, out, error);
}

bool agentMemorySave(const std::string& repoRoot, const AgentMemory& memory, std::string& error)
{
    error.clear();
    if (repoRoot.empty()) {
        error = "repo root not found";
        return false;
    }
    return writeFileAtomic(agentDefaultMemoryPath(repoRoot), agentMemoryToJson(memory), error);
}

bool agentMemoryReset(const std::string& repoRoot, std::string& archivedPath, std::string& error)
{
    archivedPath.clear();
    error.clear();
    if (repoRoot.empty()) {
        error = "repo root not found";
        return false;
    }
    const std::string path = agentDefaultMemoryPath(repoRoot);
    if (fileExists(path)) {
        std::string raw;
        if (!readTextFile(path, raw)) {
            error = "cannot read agent-memory.json";
            return false;
        }
        ensureDir(joinPath(repoRoot, ".agent"));
        const std::string archive = joinPath(repoRoot, ".agent\\memory.archive-" + timestamp() + ".json");
        if (!writeFileAtomic(archive, raw, error)) return false;
        archivedPath = archive;
    }
    AgentMemory fresh;
    if (!agentMemorySave(repoRoot, fresh, error)) return false;
    return true;
}

// ---- entry points ----------------------------------------------------------

std::string agentFindRepoRoot(const std::string& hint)
{
    auto looksLikeRepo = [](const std::string& dir) {
        if (dir.empty()) return false;
        return fileExists(joinPath(dir, "README.md")) && fileExists(joinPath(dir, "src\\selfupdate.cpp"));
    };
    if (!hint.empty()) return looksLikeRepo(hint) ? canonicalDir(hint) : std::string();
    std::vector<std::string> candidates;
    candidates.push_back(".");
    const std::string exe = exeDir();
    candidates.push_back(exe);
    candidates.push_back(joinPath(exe, ".."));
    for (const std::string& c : candidates) {
        if (looksLikeRepo(c)) return canonicalDir(c);
    }
    return {};
}

AgentObservation agentObserve(const AgentOptions& options)
{
    AgentObservation obs;
    obs.timestamp = options.nowIso.empty() ? agentNowIso() : options.nowIso;
    obs.version = versionString();
    obs.ci = "unknown";
    obs.tests.command = "tests.bat";
    obs.repoRoot = agentFindRepoRoot(options.repoRoot);
    obs.repoFound = !obs.repoRoot.empty()
        && fileExists(joinPath(obs.repoRoot, "README.md"))
        && fileExists(joinPath(obs.repoRoot, "src\\selfupdate.cpp"));
    if (!obs.repoFound) {
        obs.checks.push_back({ "repo_root", false, "repo root not found (need README.md and src\\selfupdate.cpp)" });
        obs.memoryValid = false;
        obs.memoryError = "repo root not found";
        obs.checks.push_back({ "memory_valid", false, obs.memoryError });
        return obs;
    }
    const std::string root = obs.repoRoot;
    const std::string ver = obs.version;
    obs.checks.push_back({ "repo_root", true, root });

    std::string readme;
    readTextFile(joinPath(root, "README.md"), readme);
    obs.readmeBadgeVersion = versionAfterMarker(readme, "Download-v");
    obs.readmeAltVersion = versionAfterMarker(readme, "![Download spectre ");
    obs.readmeNotesVersion = notesVersionFromReadme(readme); // 1.100, 1.101 line-start match
    obs.readmeHasCurrentSection = readmeHasHeading(readme, "## What " + ver + " changes");
    obs.readmeHasAgentSection = readmeHasHeading(readme, "## Repo agent");
    if (obs.readmeHasAgentSection) obs.agentDocsMissing = missingAgentDocs(readme); // 1.102

    // version places
    const std::string releaseNotesRel = "docs/releases/v" + ver + ".md";
    obs.releaseNotesExists = fileExists(joinPath(root, normalizeSlashes(releaseNotesRel)));
    if (obs.releaseNotesExists) {
        std::string notes;
        if (readTextFile(joinPath(root, normalizeSlashes(releaseNotesRel)), notes)) {
            obs.releaseNotesTitleOk = startsWith(firstLineOf(notes), "# spectre " + ver);
            obs.releaseNotesTestLine = findTestCounts(notes, obs.releaseNotesTestChecks, obs.releaseNotesTestFailures);
        }
    }
    const std::vector<std::string> expectedRenders = agentExpectedRenderNames(ver);
    obs.rendersExpected = static_cast<int>(expectedRenders.size());
    const std::vector<std::string> haveRenders = listDir(joinPath(root, "docs\\renders"), ".png");
    for (const std::string& name : expectedRenders) {
        if (std::find(haveRenders.begin(), haveRenders.end(), name) != haveRenders.end()) ++obs.rendersForVersion;
    }
    // 1.102: render files must be real PNGs of at least 1 KB.
    obs.rendersInvalid.clear();
    for (const std::string& name : expectedRenders) {
        const std::string renderPath = joinPath(root, "docs\\renders\\" + name);
        if (!fileExists(renderPath)) {
            obs.rendersInvalid.push_back(name + " (missing)");
            continue;
        }
        const std::string problem = pngFileProblem(renderPath);
        if (!problem.empty()) obs.rendersInvalid.push_back(name + " (" + problem + ")");
    }
    {
        std::string text;
        if (readTextFile(joinPath(root, "docs\\FEATURE-COMPARISON.md"), text))
            obs.featureComparisonVersion = versionAfterMarker(firstLineOf(text), "spectre ");
        if (readTextFile(joinPath(root, "docs\\TRACE-RESEARCH.md"), text))
            obs.traceResearchVersion = versionAfterMarker(firstLineOf(text), "version ");
    }
    {
        std::string sums;
        if (readTextFile(joinPath(root, "SHA256SUMS.txt"), sums)) {
            obs.sumsExists = true;
            obs.sumsCommentVersion = extractSumsCommentVersion(sums);
            for (const std::string& line : splitLines(sums)) {
                if (isValidSumsLine(line)) {
                    obs.sumsFormatOk = true;
                    break;
                }
            }
            const std::string sigPath = joinPath(root, "SHA256SUMS.txt.sig");
            if (fileExists(sigPath)) {
                obs.sumsSigPresent = true;
                std::string sig;
                if (readTextFile(sigPath, sig)) obs.sumsSigOk = verifySumsSignature(sums, trimText(sig));
                else obs.sumsSigOk = false;
            }
        }
    }
    {
        std::vector<std::string> problems;
        int places = 0;
        if (obs.readmeBadgeVersion.empty()) problems.push_back("README badge not found");
        else { ++places; if (obs.readmeBadgeVersion != ver) problems.push_back("README badge says " + obs.readmeBadgeVersion); }
        if (obs.readmeAltVersion.empty()) problems.push_back("README badge text not found");
        else { ++places; if (obs.readmeAltVersion != ver) problems.push_back("README badge text says " + obs.readmeAltVersion); }
        if (!obs.readmeHasCurrentSection) problems.push_back("README has no '## What " + ver + " changes' section");
        else ++places;
        if (!obs.releaseNotesExists) problems.push_back(releaseNotesRel + " is missing");
        else ++places;
        if (obs.rendersForVersion < obs.rendersExpected) {
            std::vector<std::string> missing;
            for (const std::string& name : expectedRenders) {
                if (std::find(haveRenders.begin(), haveRenders.end(), name) == haveRenders.end()) missing.push_back(name);
            }
            problems.push_back("missing renders: " + joinList(missing, ", "));
        } else ++places;
        if (obs.featureComparisonVersion.empty()) problems.push_back("docs/FEATURE-COMPARISON.md title has no version");
        else { ++places; if (obs.featureComparisonVersion != ver) problems.push_back("FEATURE-COMPARISON title says " + obs.featureComparisonVersion); }
        if (obs.traceResearchVersion.empty()) problems.push_back("docs/TRACE-RESEARCH.md title has no version");
        else { ++places; if (obs.traceResearchVersion != ver) problems.push_back("TRACE-RESEARCH title says " + obs.traceResearchVersion); }
        if (obs.readmeNotesVersion.empty()) problems.push_back("README Notes has no Version line");
        else { ++places; if (obs.readmeNotesVersion != ver) problems.push_back("README Notes says " + obs.readmeNotesVersion); }
        // 1.101: the SHA256SUMS.txt comment line also names the release version.
        if (obs.sumsExists) {
            if (obs.sumsCommentVersion.empty()) problems.push_back("SHA256SUMS.txt has no version comment");
            else { ++places; if (obs.sumsCommentVersion != ver) problems.push_back("SHA256SUMS.txt comment says " + obs.sumsCommentVersion); }
        }
        obs.checks.push_back({ "version_consistency", problems.empty(),
            problems.empty() ? ("all " + std::to_string(places) + " places say " + ver) : joinList(problems, "; ") });
    }
    obs.checks.push_back({ "renders_valid", obs.rendersInvalid.empty(),
        obs.rendersInvalid.empty()
            ? ("all " + std::to_string(expectedRenders.size()) + " renders are valid PNG files")
            : ("bad renders: " + joinList(obs.rendersInvalid, "; ")) });

    // docs index
    obs.unlinkedDocs = unlinkedDocs(root, readme);
    obs.checks.push_back({ "docs_index", obs.unlinkedDocs.empty(),
        obs.unlinkedDocs.empty() ? "every docs/*.md is linked from README.md" : ("not linked from README.md: " + joinList(obs.unlinkedDocs, ", ")) });

    // 1.101: local links in docs/*.md and the release notes file must resolve.
    {
        std::vector<std::string> broken;
        for (const std::string& name : listDir(joinPath(root, "docs"), ".md")) {
            std::string text;
            if (!readTextFile(joinPath(root, "docs\\" + name), text)) continue;
            for (const std::string& b : brokenDocLinks(root, "docs/" + name, text)) broken.push_back(b);
        }
        if (obs.releaseNotesExists) {
            std::string text;
            if (readTextFile(joinPath(root, normalizeSlashes(releaseNotesRel)), text)) {
                for (const std::string& b : brokenDocLinks(root, releaseNotesRel, text)) broken.push_back(b);
            }
        }
        obs.docsBrokenLinks = broken;
        obs.checks.push_back({ "docs_links", broken.empty(),
            broken.empty() ? "local links in docs resolve" : ("broken docs links: " + joinList(broken, "; ")) });
    }

    // 1.102: the Repo agent section must document every agent command and the memory file.
    {
        std::vector<std::string> problems;
        if (!obs.readmeHasAgentSection) problems.push_back("README has no '## Repo agent' section");
        else if (!obs.agentDocsMissing.empty()) problems.push_back("missing: " + joinList(obs.agentDocsMissing, ", "));
        obs.checks.push_back({ "agent_docs", problems.empty(),
            problems.empty() ? "README Repo agent section lists every agent command and the memory file"
                : joinList(problems, "; ") });
    }

    // README links + test count line
    {
        for (const std::string& target : extractLocalLinks(readme)) {
            const std::string local = normalizeSlashes(target);
            if (!fileExists(joinPath(root, local)) && !dirExists(joinPath(root, local))) obs.brokenLinks.push_back(target);
        }
        const size_t start = findLineStart(readme, "## What " + ver + " changes");
        if (start != std::string::npos) {
            size_t end = readme.find("\n## ", start + 3);
            if (end == std::string::npos) end = readme.size();
            const std::string section = readme.substr(start, end - start);
            obs.hasTestLine = findTestCounts(section, obs.readmeTestChecks, obs.readmeTestFailures);
        }
        const size_t notesPos = readme.find("Test count:");
        if (notesPos != std::string::npos) {
            size_t eol = readme.find('\n', notesPos);
            if (eol == std::string::npos) eol = readme.size();
            obs.hasNotesTestLine = findTestCounts(readme.substr(notesPos, eol - notesPos), obs.notesTestChecks, obs.notesTestFailures);
        }
    }

    // saved test results
    int stampTotal = 0, stampFailed = 0, stampSkipped = 0;
    std::string stampCommand;
    bool stampOk = false;
    {
        nlohmann::json stamp;
        if (readJsonObject(joinPath(root, ".agent\\test-results.json"), stamp)) {
            try {
                stampTotal = stamp.value("total", 0);
                stampFailed = stamp.value("failed", 0);
                stampSkipped = stamp.value("skipped", 0);
                stampCommand = stamp.value("command", std::string("tests.bat"));
                stampOk = stampTotal > 0;
            } catch (...) {
                stampOk = false;
            }
        }
        obs.testStampExists = stampOk;
        std::filesystem::file_time_type newestSource{};
        const bool haveNewestSource = newestSourceTime(root, newestSource);
        std::filesystem::file_time_type exeTime{};
        const bool haveExeTime = fileTime(joinPath(root, "build\\spectre-tests.exe"), exeTime);
        // 1.101: an exe built before the newest source edit reports old results.
        obs.testExeStale = haveNewestSource && haveExeTime && newestSource > exeTime + std::chrono::seconds(2);
        if (stampOk) {
            std::filesystem::file_time_type stampTime{};
            const bool haveStampTime = fileTime(joinPath(root, ".agent\\test-results.json"), stampTime);
            std::filesystem::file_time_type newest = newestSource;
            bool haveNewest = haveNewestSource;
            if (haveExeTime && (!haveNewest || exeTime > newest)) {
                newest = exeTime;
                haveNewest = true;
            }
            if (haveStampTime && haveNewest && newest > stampTime + std::chrono::seconds(2)) obs.testStampStale = true;
        }
    }

    // live tests (light: runs the built test exe only when the saved results are
    // missing or stale; 1.100 reuses a fresh stamp so observe stays fast; 1.101
    // skips an exe that is older than the sources)
    if (agentShouldRunLiveTests(options, stampOk, obs.testStampStale, !obs.testExeStale)) {
        const std::string testExe = joinPath(root, "build\\spectre-tests.exe");
        if (fileExists(testExe)) {
            std::string out;
            DWORD code = 1;
            if (runHiddenCapture(L"\"" + widen(testExe) + L"\"", out, code, 180000)) {
                int total = 0, failed = 0;
                if (findTestCounts(out, total, failed)) {
                    obs.testsRan = true;
                    obs.tests.total = total;
                    obs.tests.failed = failed;
                    obs.tests.passed = total - failed;
                    obs.tests.skipped = 0;
                    obs.tests.command = "tests.bat";
                }
            }
        }
    }
    if (!obs.testsRan && stampOk) {
        obs.tests.total = stampTotal;
        obs.tests.failed = stampFailed;
        obs.tests.passed = stampTotal - stampFailed;
        obs.tests.skipped = stampSkipped;
        obs.tests.command = stampCommand.empty() ? "tests.bat" : stampCommand;
    }
    obs.testsSource = obs.testsRan ? "live" : (stampOk ? "saved" : "none");
    if (stampOk && obs.testsRan && (stampTotal != obs.tests.total || stampFailed != obs.tests.failed)) obs.testStampStale = true;
    if (obs.tests.failed > 0) obs.errors.push_back("tests: " + std::to_string(obs.tests.failed) + " failures");

    // README truth
    {
        std::vector<std::string> problems;
        if (!obs.readmeHasAgentSection) problems.push_back("README has no '## Repo agent' section");
        for (const std::string& link : obs.brokenLinks) problems.push_back("broken link " + link);
        if (stampOk) {
            if (!obs.hasTestLine) problems.push_back("README has no test count in 'What " + ver + " changes'");
            else if (obs.readmeTestChecks != stampTotal || obs.readmeTestFailures != stampFailed) {
                obs.readmeTestMismatch = true;
                problems.push_back("README says " + std::to_string(obs.readmeTestChecks) + " checks, " + std::to_string(obs.readmeTestFailures)
                    + " failures; saved tests say " + std::to_string(stampTotal) + " checks, " + std::to_string(stampFailed) + " failures");
            }
            if (obs.hasNotesTestLine && (obs.notesTestChecks != stampTotal || obs.notesTestFailures != stampFailed)) {
                obs.readmeTestMismatch = true;
                problems.push_back("README Notes says " + std::to_string(obs.notesTestChecks) + " checks, " + std::to_string(obs.notesTestFailures)
                    + " failures; saved tests say " + std::to_string(stampTotal) + " checks, " + std::to_string(stampFailed) + " failures");
            }
        }
        obs.checks.push_back({ "readme_truth", problems.empty(),
            problems.empty()
                ? ("links ok, agent section present" + std::string(stampOk ? (", test count matches saved tests (" + std::to_string(stampTotal) + ")") : std::string(", no saved test count yet")))
                : joinList(problems, "; ") });
    }

    // 1.101: release notes truth: title version and test count match the repo.
    {
        std::vector<std::string> problems;
        if (!obs.releaseNotesExists) problems.push_back(releaseNotesRel + " is missing");
        else {
            if (!obs.releaseNotesTitleOk) problems.push_back("title does not start with '# spectre " + ver + "'");
            if (stampOk) {
                if (!obs.releaseNotesTestLine) problems.push_back("no test count in " + releaseNotesRel);
                else if (obs.releaseNotesTestChecks != stampTotal || obs.releaseNotesTestFailures != stampFailed) {
                    obs.releaseNotesTestMismatch = true;
                    problems.push_back("release notes say " + std::to_string(obs.releaseNotesTestChecks) + " checks, "
                        + std::to_string(obs.releaseNotesTestFailures) + " failures; saved tests say " + std::to_string(stampTotal)
                        + " checks, " + std::to_string(stampFailed) + " failures");
                }
            }
        }
        obs.checks.push_back({ "release_notes_truth", problems.empty(),
            problems.empty()
                ? ("title and test count match v" + ver + (stampOk ? " and saved tests (" + std::to_string(stampTotal) + ")" : std::string()))
                : joinList(problems, "; ") });
    }

    // English check
    scanEnglishRepo(root, obs.englishFiles, obs.englishHits, obs.englishSamples);
    obs.checks.push_back({ "english_check", obs.englishHits == 0,
        obs.englishHits == 0
            ? ("no Spanish leftovers in " + std::to_string(obs.englishFiles) + " files")
            : (std::to_string(obs.englishHits) + " Spanish hits: " + joinList(obs.englishSamples, ", ")) });

    // checksums
    {
        std::vector<std::string> problems;
        if (!obs.sumsExists) problems.push_back("SHA256SUMS.txt is missing");
        else {
            if (!obs.sumsFormatOk) problems.push_back("no lowercase '<64 hex> *spectre.exe' line");
            if (!obs.sumsSigOk) problems.push_back("SHA256SUMS.txt.sig does not verify");
        }
        obs.checks.push_back({ "checksums", problems.empty(),
            problems.empty()
                ? ("valid sha256 line for spectre.exe" + std::string(obs.sumsSigPresent ? ", signature verified" : ""))
                : joinList(problems, "; ") });
    }

    // 1.101: verify_repo: core files and the build/release wiring stay connected.
    {
        std::vector<std::string> problems;
        if (!startsWith(readme, "# spectre")) problems.push_back("README title is not '# spectre'");
        const char* core[] = {
            "tests.cpp", "build.bat", "tests.bat", "src\\agent.cpp", "src\\agent.hpp",
            "src\\selfupdate.cpp", "tools\\sign-update.mjs", ".github\\workflows\\release.yml"
        };
        for (const char* rel : core) {
            if (!fileExists(joinPath(root, rel))) problems.push_back(std::string(rel) + " is missing");
        }
        auto requireText = [&](const char* rel, const char* needle, const std::string& label) {
            std::string text;
            if (!readTextFile(joinPath(root, rel), text)) return;
            if (text.find(needle) == std::string::npos) problems.push_back(label);
        };
        requireText("build.bat", "src\\agent.cpp", "build.bat does not compile src\\agent.cpp");
        requireText("tests.bat", "src\\agent.cpp", "tests.bat does not compile src\\agent.cpp");
        requireText("tests.bat", "spectre-tests.exe", "tests.bat does not run spectre-tests.exe");
        requireText(".github\\workflows\\release.yml", "spectre.exe", "release.yml does not publish spectre.exe");
        requireText(".github\\workflows\\release.yml", "SHA256SUMS.txt.sig", "release.yml does not publish SHA256SUMS.txt.sig");
        obs.checks.push_back({ "verify_repo", problems.empty(),
            problems.empty() ? "core files and build/release wiring ok" : joinList(problems, "; ") });
    }

    // memory
    AgentMemory memory;
    std::string memErr;
    if (agentMemoryLoad(root, memory, memErr)) {
        obs.memoryValid = true;
        obs.checks.push_back({ "memory_valid", true,
            std::to_string(memory.stats.size()) + " kinds, " + std::to_string(memory.history.size()) + " history, "
                + std::to_string(memory.blocked.size()) + " blocked" });
    } else {
        obs.memoryValid = false;
        obs.memoryError = memErr;
        obs.checks.push_back({ "memory_valid", false, memErr });
        obs.errors.push_back("memory: " + memErr);
    }
    if (obs.memoryValid) {
        const AgentMemorySummary msum = agentSummarize(memory);
        obs.memoryHistoryCount = static_cast<int>(memory.history.size());
        obs.memoryBlockedCount = static_cast<int>(memory.blocked.size());
        obs.memoryHitRate = msum.hitRate;
        obs.memoryContextCount = static_cast<int>(memory.contexts.size()); // 1.101
        obs.memoryRecentHitRate = msum.recentHitRate; // 1.101
        const long long memNow = agentEpochFromIso(obs.timestamp); // 1.102
        obs.memoryReadyBlocks = agentBlockedReadyCount(memory, memNow);
        obs.memoryStaleBlocks = agentStaleBlockedCount(memory, memNow);
        obs.memoryHealthOk = obs.memoryHistoryCount <= 150 && obs.memoryBlockedCount <= 20;
        obs.checks.push_back({ "memory_health", obs.memoryHealthOk,
            std::to_string(memory.stats.size()) + " kinds, " + std::to_string(obs.memoryHistoryCount) + " history, "
                + std::to_string(obs.memoryBlockedCount) + " blocked (" + std::to_string(obs.memoryReadyBlocks)
                + " ready, " + std::to_string(obs.memoryStaleBlocks) + " stale), hit rate "
                + agentHitRatePercent(msum.wins, msum.tries) + " (" + std::to_string(msum.wins) + "/" + std::to_string(msum.tries) + ")" });
    } else {
        obs.memoryHealthOk = false;
        obs.checks.push_back({ "memory_health", false, "memory not loaded" });
    }
    if (obs.memoryValid) {
        for (auto it = memory.history.rbegin(); it != memory.history.rend() && obs.errors.size() < 10; ++it) {
            if (!it->ok) obs.errors.push_back(it->kind + ": " + it->detail);
        }
    }

    // deps
    {
        const char* required[] = {
            "third_party\\json\\nlohmann\\json.hpp",
            "tools\\sign-update.mjs",
            ".github\\workflows\\windows.yml",
            ".github\\workflows\\release.yml"
        };
        for (const char* rel : required) {
            if (!fileExists(joinPath(root, rel))) ++obs.deps.missing;
        }
        scanWorkflowDeps(root, obs.deps);
        // 1.102: a floating workflow action pin fails the check, not only a missing file.
        obs.checks.push_back({ "deps", obs.deps.missing == 0 && obs.deps.outdated == 0,
            std::to_string(obs.deps.pinned) + " pinned, " + std::to_string(obs.deps.outdated) + " floating, "
                + std::to_string(obs.deps.missing) + " missing" });
    }

    // CI
    {
        const bool hasWindows = fileExists(joinPath(root, ".github\\workflows\\windows.yml"));
        const bool hasRelease = fileExists(joinPath(root, ".github\\workflows\\release.yml"));
        if (hasWindows || hasRelease) obs.ci = "workflows present";
        if ((hasWindows || hasRelease) && !options.skipGh && !envSet(L"SPECTRE_AGENT_NO_GH")) {
            std::string out;
            DWORD code = 1;
            if (runHiddenCapture(L"gh run list --repo ezurinho/spectre-hwid --limit 1 --json workflowName,conclusion,headSha", out, code, 6000)
                && code == 0) {
                try {
                    const nlohmann::json j = nlohmann::json::parse(out);
                    if (j.is_array() && !j.empty()) {
                        const std::string wf = j[0].value("workflowName", std::string());
                        const std::string concl = j[0].value("conclusion", std::string());
                        const std::string sha = j[0].value("headSha", std::string());
                        if (!concl.empty()) {
                            obs.ci = (wf.empty() ? std::string("run") : wf) + ": " + concl
                                + (sha.size() >= 7 ? " @" + sha.substr(0, 7) : std::string());
                        }
                    }
                } catch (...) {
                }
            }
        }
    }

    // read-only consistency + audit reports (machine reads, skipped in tests/CI)
    if (!options.skipMachine) {
        const ConsistencyReport rep = consistencyCheck(collectConsistencyInput());
        obs.consistencyChecks = rep.checks;
        obs.consistencyIssues = rep.issues;
        obs.consistencyNotes = rep.notes;
        obs.consistencyClean = rep.clean();
        obs.checks.push_back({ "consistency_report", rep.clean(), consistencySummaryLine(rep) });
        {
            std::vector<std::string> codes;
            for (const ConsistencyFinding& f : rep.findings) codes.push_back(f.code);
            bool same = false;
            nlohmann::json snap;
            if (readJsonObject(joinPath(root, ".agent\\consistency.json"), snap)) {
                try {
                    if (snap.contains("checks") && snap.contains("issues") && snap.contains("notes")
                        && snap.contains("codes") && snap["codes"].is_array()
                        && snap["checks"].is_number_integer() && snap["issues"].is_number_integer()
                        && snap["notes"].is_number_integer()
                        && snap["checks"].get<int>() == rep.checks && snap["issues"].get<int>() == rep.issues
                        && snap["notes"].get<int>() == rep.notes) {
                        std::vector<std::string> oldCodes;
                        for (const auto& c : snap["codes"]) if (c.is_string()) oldCodes.push_back(c.get<std::string>());
                        same = (oldCodes == codes);
                    }
                } catch (...) {
                    same = false;
                }
            }
            obs.consistencySnapshotStale = !same;
        }

        const std::vector<AuditEntry> entries = collectAudit();
        const AuditCounts counts = auditSummarize(entries);
        const AuditScore score = auditScore(entries);
        obs.auditScore = score.score;
        obs.auditEntries = static_cast<int>(entries.size());
        obs.auditPresent = counts.present;
        obs.auditMissing = counts.missing;
        obs.auditVerdict = score.verdict;
        obs.checks.push_back({ "audit_report", !entries.empty() && score.score >= 60,
            std::to_string(entries.size()) + " entries, present " + std::to_string(counts.present) + ", missing "
                + std::to_string(counts.missing) + ", realism " + std::to_string(score.score) + "/100 (" + score.verdict + ")" });
        long long lastEpoch = 0;
        {
            std::ifstream in(widen(dataDir() + "\\audit-history.txt"));
            std::string line;
            while (std::getline(in, line)) {
                AuditHistoryEntry parsed;
                if (auditHistoryParse(line, &parsed)) lastEpoch = parsed.epoch;
            }
        }
        obs.auditHistoryStale = lastEpoch <= 0 || nowEpoch() - lastEpoch >= 86400;
        if (lastEpoch > 0) obs.auditLastDate = formatEpochDate(static_cast<uint32_t>(lastEpoch));
    } else {
        obs.checks.push_back({ "consistency_report", true, "skipped (machine reads off)" });
        obs.checks.push_back({ "audit_report", true, "skipped (machine reads off)" });
    }

    // 1.100: compare this observation with .agent/last-cycle.json.
    {
        const nlohmann::json current = observationSummaryJson(obs);
        obs.cycleSnapshotStale = true;
        obs.cycleSnapshotDate.clear();
        nlohmann::json saved;
        if (readJsonObject(joinPath(root, ".agent\\last-cycle.json"), saved)) {
            obs.cycleSnapshotDate = saved.value("date", std::string());
            if (obs.cycleSnapshotDate.empty()) {
                const std::string ts = saved.value("timestamp", std::string());
                if (ts.size() >= 10) obs.cycleSnapshotDate = ts.substr(0, 10);
            }
            try {
                if (saved.contains("summary") && saved["summary"] == current) obs.cycleSnapshotStale = false;
            } catch (...) {
                obs.cycleSnapshotStale = true;
            }
        }
    }

    return obs;
}

std::vector<AgentCandidate> agentDecide(const AgentObservation& obs, const AgentMemory& memory)
{
    std::vector<AgentCandidate> out;
    if (!obs.repoFound) return out;
    const std::string ver = obs.version;
    const long long nowEp = agentEpochFromIso(obs.timestamp); // 1.102
    auto add = [&](const std::string& kind, const std::string& context, const std::string& title,
        const std::string& reason, double base, const std::string& expected) {
        AgentCandidate c;
        c.id = kind + ":" + context;
        c.kind = kind;
        c.context = context;
        c.title = title;
        c.reason = reason;
        c.base = base;
        // 1.100: context-aware rate. 1.101: a fresh failure lowers the score.
        // 1.102: a block whose cooldown passed gets a 1.1 retry boost.
        int streak = 0;
        const auto sit = memory.stats.find(kind);
        if (sit != memory.stats.end()) streak = std::max(streak, sit->second.failStreak);
        const auto cit = memory.contexts.find(agentContextKey(kind, context));
        if (cit != memory.contexts.end()) streak = std::max(streak, cit->second.failStreak);
        c.score = agentScoreWithStreak(base, agentRateFor(memory, kind, context), streak)
            * agentRetryBoost(memory, kind, context, nowEp);
        c.expected = expected;
        out.push_back(c);
    };

    if (!obs.memoryValid) {
        add("repair_memory", "agent-memory.json", "Repair agent memory",
            "agent-memory.json is missing or invalid: " + obs.memoryError, 0.95, "valid agent-memory.json");
    }
    if (obs.readmeBadgeVersion != ver || obs.readmeAltVersion != ver) {
        std::string says = obs.readmeBadgeVersion.empty() ? std::string("nothing") : obs.readmeBadgeVersion;
        add("sync_readme_badge", "README.md", "Sync README badge to v" + ver,
            "README badge says " + says + ", the exe is " + ver, 0.85, "README badge says v" + ver);
    }
    if (!obs.releaseNotesExists) {
        add("create_release_notes", "docs/releases/v" + ver + ".md", "Write release notes for v" + ver,
            "docs/releases/v" + ver + ".md is missing", 0.80, "docs/releases/v" + ver + ".md created");
    }
    if (obs.releaseNotesExists && (!obs.releaseNotesTitleOk || obs.releaseNotesTestMismatch
        || (obs.testStampExists && !obs.releaseNotesTestLine))) {
        std::string why;
        if (!obs.releaseNotesTitleOk) why = "release notes title does not start with '# spectre " + ver + "'";
        else if (!obs.releaseNotesTestLine) why = "release notes have no test count";
        else why = "release notes test count does not match .agent/test-results.json";
        add("sync_release_notes", "docs/releases/v" + ver + ".md", "Sync release notes for v" + ver,
            why, 0.68, "release notes title and test count match");
    }
    if (!obs.featureComparisonVersion.empty() && obs.featureComparisonVersion != ver) {
        add("sync_docs_version", "docs/FEATURE-COMPARISON.md", "Sync FEATURE-COMPARISON title to " + ver,
            "title says spectre " + obs.featureComparisonVersion + ", the exe is " + ver, 0.70, "title says spectre " + ver);
    }
    if (!obs.traceResearchVersion.empty() && obs.traceResearchVersion != ver) {
        add("sync_docs_version", "docs/TRACE-RESEARCH.md", "Sync TRACE-RESEARCH title to " + ver,
            "title says version " + obs.traceResearchVersion + ", the exe is " + ver, 0.70, "title says version " + ver);
    }
    if (obs.testStampExists && obs.readmeTestMismatch) {
        add("sync_readme_tests", "README.md", "Update README test count",
            "README test count does not match .agent/test-results.json", 0.75, "README matches the saved test results");
    }
    if (!obs.readmeNotesVersion.empty() && obs.readmeNotesVersion != ver) {
        add("sync_notes_version", "README.md", "Sync README Notes version to " + ver,
            "README Notes says " + obs.readmeNotesVersion + ", the exe is " + ver, 0.72, "README Notes says " + ver);
    }
    if (!obs.readmeHasAgentSection) {
        add("add_readme_agent_section", "README.md", "Add Repo agent section to README",
            "README has no '## Repo agent' section", 0.60, "README documents the repo agent");
    }
    if (obs.readmeHasAgentSection && !obs.agentDocsMissing.empty()) {
        add("refresh_agent_docs", "README.md", "Refresh the README Repo agent section",
            "Repo agent section is missing: " + joinList(obs.agentDocsMissing, ", "), 0.58,
            "README Repo agent section lists every agent command and the memory file");
    }
    if (!obs.unlinkedDocs.empty()) {
        add("add_docs_index", "README.md", "Link docs from README",
            std::to_string(obs.unlinkedDocs.size()) + " docs are not linked from README: " + joinList(obs.unlinkedDocs, ", "),
            0.50, "README links every docs/*.md");
    }
    if (obs.sumsExists && !obs.sumsFormatOk) {
        add("fix_checksums_format", "SHA256SUMS.txt", "Fix SHA256SUMS.txt format",
            "no lowercase '<64 hex> *spectre.exe' line", 0.65, "valid checksum line");
    }
    if (obs.sumsExists && obs.sumsCommentVersion != ver) {
        add("sync_sums_comment", "SHA256SUMS.txt", "Sync SHA256SUMS.txt comment to v" + ver,
            obs.sumsCommentVersion.empty() ? "SHA256SUMS.txt has no version comment"
                : "comment says " + obs.sumsCommentVersion + ", the exe is " + ver,
            0.62, "SHA256SUMS.txt comment says v" + ver);
    }
    if (!obs.testStampExists || obs.testStampStale) {
        add("refresh_test_results", ".agent/test-results.json", "Refresh saved test results",
            obs.testStampExists ? "saved test results are older than the sources" : "no saved test results yet",
            obs.testStampExists ? 0.50 : 0.55, "saved results match the current tests");
    }
    if (obs.consistencySnapshotStale) {
        add("snapshot_consistency", ".agent/consistency.json", "Save consistency snapshot",
            "consistency report differs from the saved snapshot", 0.45, "snapshot matches the current consistency report");
    }
    if (obs.auditHistoryStale) {
        add("record_audit_score", "audit-history.txt", "Record realism score",
            "no audit score recorded in the last 24 hours", 0.40, "audit history has today's score");
    }
    if (obs.memoryValid && obs.memoryHistoryCount > 150) {
        add("compact_memory", "agent-memory.json", "Compact agent memory history",
            "agent-memory.json has " + std::to_string(obs.memoryHistoryCount) + " history entries (limit 150)",
            0.35, "history trimmed to 100, older entries archived in .agent/");
    }
    if (obs.memoryValid && obs.memoryStaleBlocks > 0) {
        add("prune_stale_blocks", "agent-memory.json", "Prune stale blocked actions",
            "agent-memory.json has " + std::to_string(obs.memoryStaleBlocks)
                + " blocked entries ready for retry for 7+ days",
            0.32, "stale blocked entries removed from agent-memory.json");
    }
    {
        const std::string today = obs.timestamp.size() >= 10 ? obs.timestamp.substr(0, 10) : std::string();
        if (obs.cycleSnapshotStale || obs.cycleSnapshotDate != today) {
            add("record_observation", ".agent/last-cycle.json", "Record the cycle observation",
                obs.cycleSnapshotStale ? "no saved observation matches this observe" : "no observation recorded today",
                0.30, ".agent/last-cycle.json matches this observation");
        }
    }

    std::sort(out.begin(), out.end(), [](const AgentCandidate& a, const AgentCandidate& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.base != b.base) return a.base > b.base;
        if (a.kind != b.kind) return a.kind < b.kind;
        return a.context < b.context;
    });
    return out;
}

std::vector<AgentCandidate> agentDecide(const AgentObservation& observation)
{
    AgentMemory memory;
    std::string err;
    if (!observation.repoRoot.empty()) agentMemoryLoad(observation.repoRoot, memory, err);
    return agentDecide(observation, memory);
}

AgentActResult agentAct(const AgentCandidate& candidate, const AgentOptions& options, const AgentObservation* observation)
{
    const std::string root = agentFindRepoRoot(options.repoRoot);
    if (root.empty()) return { false, false, "repo root not found" };
    const std::string ver = versionString();
    const bool dry = options.dryRun;
    if (candidate.kind == "repair_memory") return actRepairMemory(root, dry);
    if (candidate.kind == "sync_readme_badge") return actSyncReadmeBadge(root, ver, dry);
    if (candidate.kind == "create_release_notes") return actCreateReleaseNotes(root, ver, dry);
    if (candidate.kind == "sync_docs_version") return actSyncDocsVersion(root, candidate.context, ver, dry);
    if (candidate.kind == "sync_readme_tests") return actSyncReadmeTests(root, ver, dry);
    if (candidate.kind == "sync_notes_version") return actSyncNotesVersion(root, ver, dry);
    if (candidate.kind == "sync_release_notes") return actSyncReleaseNotes(root, ver, dry);
    if (candidate.kind == "sync_sums_comment") return actSyncSumsComment(root, ver, dry);
    if (candidate.kind == "add_readme_agent_section") return actAddReadmeAgentSection(root, dry);
    if (candidate.kind == "refresh_agent_docs") return actRefreshAgentDocs(root, dry);
    if (candidate.kind == "add_docs_index") return actAddDocsIndex(root, dry);
    if (candidate.kind == "fix_checksums_format") return actFixChecksumsFormat(root, dry);
    if (candidate.kind == "refresh_test_results") return actRefreshTestResults(root, dry);
    if (candidate.kind == "snapshot_consistency") return actSnapshotConsistency(root, dry);
    if (candidate.kind == "record_audit_score") return actRecordAuditScore(dry);
    if (candidate.kind == "compact_memory") return actCompactMemory(root, dry);
    if (candidate.kind == "prune_stale_blocks") return actPruneStaleBlocks(root, dry);
    if (candidate.kind == "record_observation") {
        AgentObservation local;
        if (!observation) {
            local = agentObserve(options);
            observation = &local;
        }
        return actRecordObservation(root, *observation, dry);
    }
    return { false, false, "unknown action kind: " + candidate.kind };
}

AgentMemorySummary agentLearn(const AgentCandidate& candidate, const AgentActResult& result,
    const std::string& repoRoot, const std::string& ts)
{
    const std::string root = repoRoot.empty() ? agentFindRepoRoot() : repoRoot;
    AgentMemory memory;
    std::string err;
    if (!root.empty()) agentMemoryLoad(root, memory, err);
    else err = "repo root not found";
    const std::string stamp = ts.empty() ? agentNowIso() : ts;
    agentLearnInto(memory, candidate, result, stamp);
    AgentMemorySummary summary = agentSummarize(memory);
    if (root.empty()) {
        summary.loaded = false;
        summary.error = err;
        return summary;
    }
    std::string saveErr;
    if (!agentMemorySave(root, memory, saveErr)) {
        summary.loaded = false;
        summary.error = saveErr;
        return summary;
    }
    summary.loaded = true;
    summary.error.clear();
    return summary;
}

AgentCycleReport agentRunCycle(const AgentOptions& options)
{
    AgentCycleReport rep;
    rep.dryRun = options.dryRun;
    rep.observation = agentObserve(options);
    const std::string root = rep.observation.repoRoot;
    rep.memoryPath = root.empty() ? std::string() : agentDefaultMemoryPath(root);
    AgentMemory memory;
    std::string loadErr;
    const bool loaded = !root.empty() && agentMemoryLoad(root, memory, loadErr);
    if (!loaded) memory = AgentMemory{};

    const std::string now = options.nowIso.empty() ? agentNowIso() : options.nowIso;
    const long long nowEp = agentEpochFromIso(now);
    rep.candidates = agentDecide(rep.observation, memory);
    for (const AgentCandidate& c : rep.candidates) {
        if (agentIsBlockedAt(memory, c.kind, c.context, nowEp)) {
            ++rep.skippedBlocked;
            continue;
        }
        rep.hasChosen = true;
        rep.chosen = c;
        if (agentIsBlocked(memory, c.kind, c.context)) rep.retriedAfterCooldown = true;
        break;
    }
    // 1.100: exploring a lower-ranked action when the top one is blocked, or
    // retrying a blocked action after its cooldown.
    rep.explored = rep.hasChosen && (rep.skippedBlocked > 0 || rep.retriedAfterCooldown);
    if (!rep.hasChosen) {
        rep.result = { true, false, "nothing to do" };
    } else if (options.dryRun) {
        AgentOptions dryOpts = options;
        dryOpts.dryRun = true;
        rep.result = agentAct(rep.chosen, dryOpts, &rep.observation);
    } else {
        rep.result = agentAct(rep.chosen, options, &rep.observation);
    }
    if (!options.dryRun && rep.hasChosen && !root.empty()) {
        rep.memory = agentLearn(rep.chosen, rep.result, root, now);
        rep.memorySaved = rep.memory.loaded;
        rep.memoryError = rep.memory.error;
    } else {
        rep.memory = agentSummarize(memory);
        rep.memory.loaded = loaded;
        rep.memory.error = loadErr;
    }
    rep.reportLine = agentReportLineFromSummary(rep.hasChosen ? rep.chosen.title : std::string("nothing to do"), rep.memory);
    return rep;
}

AgentMemorySummary agentStatus(const std::string& repoRoot)
{
    const std::string root = agentFindRepoRoot(repoRoot);
    AgentMemory memory;
    std::string err;
    if (root.empty()) {
        AgentMemorySummary s = agentSummarize(memory);
        s.loaded = false;
        s.error = "repo root not found";
        return s;
    }
    if (!agentMemoryLoad(root, memory, err)) {
        AgentMemorySummary s = agentSummarize(memory);
        s.loaded = false;
        s.error = err;
        return s;
    }
    AgentMemorySummary s = agentSummarize(memory);
    s.loaded = true;
    return s;
}

// ---- text and JSON output --------------------------------------------------

std::string agentChecksLine(const AgentObservation& obs)
{
    int ok = 0;
    std::vector<std::string> failed;
    for (const AgentCheck& c : obs.checks) {
        if (c.ok) ++ok;
        else failed.push_back(c.name);
    }
    std::string out = std::to_string(ok) + "/" + std::to_string(obs.checks.size()) + " checks ok";
    if (!failed.empty()) out += " (failed: " + joinList(failed, ", ") + ")";
    return out;
}

std::string agentObservationJson(const AgentObservation& obs)
{
    nlohmann::ordered_json j;
    j["version"] = obs.version;
    nlohmann::ordered_json tests;
    tests["total"] = obs.tests.total;
    tests["passed"] = obs.tests.passed;
    tests["failed"] = obs.tests.failed;
    tests["skipped"] = obs.tests.skipped;
    tests["command"] = obs.tests.command;
    tests["source"] = obs.testsSource;
    tests["exe_stale"] = obs.testExeStale; // 1.101
    j["tests"] = tests;
    nlohmann::ordered_json checks = nlohmann::ordered_json::array();
    for (const AgentCheck& c : obs.checks) {
        nlohmann::ordered_json e;
        e["name"] = c.name;
        e["ok"] = c.ok;
        e["detail"] = c.detail;
        checks.push_back(e);
    }
    j["checks"] = checks;
    j["ci"] = obs.ci;
    j["errors"] = obs.errors;
    nlohmann::ordered_json deps;
    deps["missing"] = obs.deps.missing;
    deps["outdated"] = obs.deps.outdated;
    deps["pinned"] = obs.deps.pinned;
    j["deps"] = deps;
    nlohmann::ordered_json mem;
    mem["valid"] = obs.memoryValid;
    mem["history"] = obs.memoryHistoryCount;
    mem["blocked"] = obs.memoryBlockedCount;
    mem["hit_rate"] = obs.memoryHitRate;
    mem["recent_hit_rate"] = obs.memoryRecentHitRate; // 1.101
    mem["contexts"] = obs.memoryContextCount; // 1.101
    mem["ready_blocks"] = obs.memoryReadyBlocks; // 1.102
    mem["stale_blocks"] = obs.memoryStaleBlocks; // 1.102
    j["memory"] = mem;
    j["timestamp"] = obs.timestamp;
    j["repo"] = obs.repoRoot;
    return j.dump(2);
}

static nlohmann::ordered_json candidateJson(const AgentCandidate& c)
{
    nlohmann::ordered_json j;
    j["id"] = c.id;
    j["kind"] = c.kind;
    j["context"] = c.context;
    j["title"] = c.title;
    j["reason"] = c.reason;
    j["base"] = c.base;
    j["score"] = c.score;
    j["expected"] = c.expected;
    return j;
}

std::string agentCandidatesJson(const std::vector<AgentCandidate>& candidates)
{
    nlohmann::ordered_json arr = nlohmann::ordered_json::array();
    for (const AgentCandidate& c : candidates) arr.push_back(candidateJson(c));
    return arr.dump(2);
}

static nlohmann::ordered_json memoryJson(const AgentMemorySummary& summary)
{
    nlohmann::ordered_json j;
    j["hit_rate"] = summary.hitRate;
    j["wins"] = summary.wins;
    j["tries"] = summary.tries;
    j["recent_hit_rate"] = summary.recentHitRate; // 1.101
    j["recent_wins"] = summary.recentWins;
    j["recent_count"] = summary.recentCount;
    j["ready_blocked_count"] = summary.readyBlockedCount; // 1.102
    nlohmann::ordered_json perKind = nlohmann::ordered_json::object();
    for (const auto& entry : summary.perKind) {
        nlohmann::ordered_json s;
        s["wins"] = entry.second.wins;
        s["losses"] = entry.second.losses;
        s["tries"] = entry.second.tries;
        const auto rateIt = summary.perKindRate.find(entry.first);
        s["rate"] = rateIt != summary.perKindRate.end() ? rateIt->second : 0.5;
        s["fail_streak"] = entry.second.failStreak;
        const double conf = agentConfidence(entry.second.tries);
        s["confidence"] = conf;
        s["confidence_label"] = agentConfidenceLabel(conf);
        s["last"] = entry.second.last;
        perKind[entry.first] = s;
    }
    j["per_kind"] = perKind;
    nlohmann::ordered_json contexts = nlohmann::ordered_json::object();
    for (const auto& entry : summary.contexts) {
        nlohmann::ordered_json c;
        c["wins"] = entry.second.wins;
        c["losses"] = entry.second.losses;
        c["tries"] = entry.second.tries;
        c["fail_streak"] = entry.second.failStreak;
        const double conf = agentConfidence(entry.second.tries); // 1.102
        c["confidence"] = conf;
        c["confidence_label"] = agentConfidenceLabel(conf);
        c["last"] = entry.second.last;
        contexts[entry.first] = c;
    }
    j["contexts"] = contexts;
    nlohmann::ordered_json blocked = nlohmann::ordered_json::array();
    for (const AgentBlocked& b : summary.blocked) {
        nlohmann::ordered_json e;
        e["kind"] = b.kind;
        e["context"] = b.context;
        e["failures"] = b.failures;
        e["since"] = b.since;
        blocked.push_back(e);
    }
    j["blocked"] = blocked;
    if (summary.hasLast) {
        nlohmann::ordered_json l;
        l["ts"] = summary.last.ts;
        l["kind"] = summary.last.kind;
        l["context"] = summary.last.context;
        l["score"] = summary.last.score;
        l["ok"] = summary.last.ok;
        l["detail"] = summary.last.detail;
        j["last"] = l;
    } else {
        j["last"] = nullptr;
    }
    return j;
}

std::string agentCycleJson(const AgentCycleReport& rep)
{
    nlohmann::ordered_json j;
    j["observation"] = nlohmann::ordered_json::parse(agentObservationJson(rep.observation));
    nlohmann::ordered_json cands = nlohmann::ordered_json::array();
    for (const AgentCandidate& c : rep.candidates) cands.push_back(candidateJson(c));
    j["candidates"] = cands;
    j["chosen"] = rep.hasChosen ? candidateJson(rep.chosen) : nlohmann::ordered_json(nullptr);
    j["skipped_blocked"] = rep.skippedBlocked;
    j["explored"] = rep.explored;
    j["retried_after_cooldown"] = rep.retriedAfterCooldown;
    nlohmann::ordered_json res;
    res["ok"] = rep.result.ok;
    res["changed"] = rep.result.changed;
    res["detail"] = rep.result.detail;
    j["result"] = res;
    j["memory"] = memoryJson(rep.memory);
    j["report_line"] = rep.reportLine;
    j["dry_run"] = rep.dryRun;
    j["memory_path"] = rep.memoryPath;
    j["memory_saved"] = rep.memorySaved;
    if (!rep.memoryError.empty()) j["memory_error"] = rep.memoryError;
    return j.dump(2);
}

std::string agentStatusJson(const AgentMemorySummary& summary, const AgentMemory& memory, const std::string& repoRoot)
{
    nlohmann::ordered_json j;
    j["hit_rate"] = summary.hitRate;
    j["hit_rate_percent"] = agentHitRatePercent(summary.wins, summary.tries);
    j["wins"] = summary.wins;
    j["tries"] = summary.tries;
    j["recent_hit_rate"] = summary.recentHitRate; // 1.101
    j["recent_hit_rate_percent"] = agentHitRatePercent(summary.recentWins, summary.recentCount);
    j["recent_wins"] = summary.recentWins;
    j["recent_count"] = summary.recentCount;
    j["blocked_count"] = summary.blockedCount;
    j["ready_blocked_count"] = summary.readyBlockedCount; // 1.102
    const nlohmann::ordered_json memJ = memoryJson(summary);
    j["per_kind"] = memJ["per_kind"];
    nlohmann::ordered_json contexts = nlohmann::ordered_json::object();
    for (const auto& entry : summary.contexts) {
        nlohmann::ordered_json c;
        c["wins"] = entry.second.wins;
        c["losses"] = entry.second.losses;
        c["tries"] = entry.second.tries;
        c["fail_streak"] = entry.second.failStreak;
        const double conf = agentConfidence(entry.second.tries); // 1.102
        c["confidence"] = conf;
        c["confidence_label"] = agentConfidenceLabel(conf);
        c["last"] = entry.second.last;
        const size_t bar = entry.first.find('|');
        if (bar != std::string::npos) {
            const std::string kind = entry.first.substr(0, bar);
            const std::string ctx = entry.first.substr(bar + 1);
            c["rate"] = agentRateFor(memory, kind, ctx);
        }
        contexts[entry.first] = c;
    }
    j["contexts"] = contexts;
    const long long now = nowEpoch();
    nlohmann::ordered_json blocked = nlohmann::ordered_json::array();
    for (const AgentBlocked& b : summary.blocked) {
        nlohmann::ordered_json e;
        e["kind"] = b.kind;
        e["context"] = b.context;
        e["failures"] = b.failures;
        e["since"] = b.since;
        const long long remaining = agentBlockedRemainingSeconds(memory, b.kind, b.context, now);
        e["ready_for_retry"] = remaining <= 0;
        e["remaining_seconds"] = remaining;
        blocked.push_back(e);
    }
    j["blocked"] = blocked;
    j["last"] = memJ["last"];
    j["report_line"] = agentStatusLine(memory);
    j["memory_path"] = repoRoot.empty() ? std::string() : agentDefaultMemoryPath(repoRoot);
    j["loaded"] = summary.loaded;
    j["error"] = summary.error;
    return j.dump(2);
}

std::string agentRunText(const AgentCycleReport& rep)
{
    const AgentObservation& obs = rep.observation;
    std::string out;
    out += "[agent] " + rep.reportLine + "\n";
    out += "[agent] observe: version " + obs.version + ", tests " + std::to_string(obs.tests.total) + "/"
        + std::to_string(obs.tests.passed) + " (" + (obs.testsSource.empty() ? std::string("none") : obs.testsSource) + "), "
        + agentChecksLine(obs) + ", ci " + obs.ci + "\n";
    if (!rep.hasChosen) {
        if (rep.candidates.empty()) out += "[agent] decide: 0 candidates - nothing to do\n";
        else out += "[agent] decide: " + std::to_string(rep.candidates.size()) + " candidates, " + std::to_string(rep.skippedBlocked)
            + " blocked - nothing to do\n";
    } else {
        std::string extra;
        if (rep.skippedBlocked > 0) extra += ", explored lower-ranked";
        if (rep.retriedAfterCooldown) extra += ", retried after cooldown";
        out += "[agent] decide: " + std::to_string(rep.candidates.size()) + " candidates, " + std::to_string(rep.skippedBlocked)
            + " blocked" + extra + ", top " + rep.chosen.kind + " (" + rep.chosen.context + ") score " + std::to_string(rep.chosen.score)
            + " (base " + std::to_string(rep.chosen.base) + ")\n";
        out += "[agent] act: " + rep.chosen.kind + " -> " + (rep.result.ok ? "ok" : "failed") + ", "
            + (rep.result.changed ? "changed" : "unchanged") + ": " + rep.result.detail + "\n";
    }
    if (rep.dryRun) out += "[agent] dry run: nothing written, memory unchanged\n";
    else if (!rep.hasChosen) out += "[agent] memory: unchanged (" + rep.memoryPath + ")\n";
    else if (rep.memorySaved) out += "[agent] memory: saved to " + rep.memoryPath + "\n";
    else out += "[agent] memory: not saved: " + rep.memoryError + "\n";
    return out;
}

std::string agentStatusText(const AgentMemorySummary& summary, const AgentMemory& memory, const std::string& repoRoot)
{
    std::string out;
    out += "[agent] " + agentStatusLine(memory) + "\n";
    out += "[agent] memory: " + (repoRoot.empty() ? std::string("(no repo)") : agentDefaultMemoryPath(repoRoot));
    if (!summary.loaded) out += " (" + (summary.error.empty() ? std::string("not loaded") : summary.error) + ")";
    out += "\n";
    out += "[agent] hit rate " + agentHitRatePercent(summary.wins, summary.tries) + " (" + std::to_string(summary.wins) + "/"
        + std::to_string(summary.tries) + "), recent " + agentHitRatePercent(summary.recentWins, summary.recentCount)
        + " (" + std::to_string(summary.recentWins) + "/" + std::to_string(summary.recentCount) + "), "
        + std::to_string(summary.perKind.size()) + " kinds, " + std::to_string(summary.blockedCount) + " blocked";
    if (summary.readyBlockedCount > 0) out += " (" + std::to_string(summary.readyBlockedCount) + " ready)"; // 1.102
    out += "\n";
    for (const auto& entry : summary.perKind) {
        const int tries = entry.second.wins + entry.second.losses;
        const double conf = agentConfidence(tries);
        std::string extra;
        if (entry.second.failStreak > 0) extra = ", fail streak " + std::to_string(entry.second.failStreak);
        out += "  " + entry.first + ": " + std::to_string(entry.second.wins) + " wins, " + std::to_string(entry.second.losses)
            + " losses, rate " + agentHitRatePercent(entry.second.wins, tries) + ", confidence " + agentConfidenceLabel(conf)
            + " (" + std::to_string(tries) + (tries == 1 ? " try)" : " tries)") + extra + "\n";
    }
    // 1.102: per-context lines so the status shows where an action wins or fails.
    for (const auto& entry : summary.contexts) {
        const int tries = entry.second.wins + entry.second.losses;
        const double conf = agentConfidence(tries);
        std::string extra;
        if (entry.second.failStreak > 0) extra = ", fail streak " + std::to_string(entry.second.failStreak);
        out += "  " + entry.first + ": " + std::to_string(entry.second.wins) + " wins, " + std::to_string(entry.second.losses)
            + " losses, rate " + agentHitRatePercent(entry.second.wins, tries) + ", confidence " + agentConfidenceLabel(conf)
            + " (" + std::to_string(tries) + (tries == 1 ? " try)" : " tries)") + extra + "\n";
    }
    if (!summary.blocked.empty()) {
        out += "[agent] blocked:\n";
        const long long now = nowEpoch();
        for (const AgentBlocked& b : summary.blocked) {
            const long long remaining = agentBlockedRemainingSeconds(memory, b.kind, b.context, now);
            const std::string wait = remaining > 0 ? ("retry in " + shortDuration(remaining)) : std::string("ready to retry");
            out += "  ! " + b.kind + " (" + b.context + "): " + std::to_string(b.failures) + " failures since " + b.since
                + ", " + wait + "\n";
        }
    }
    if (summary.hasLast) {
        out += "[agent] last: " + summary.last.ts + " " + summary.last.kind + " (" + summary.last.context + ") "
            + (summary.last.ok ? "ok" : "failed") + " - " + summary.last.detail + "\n";
    }
    return out;
}

} // namespace spectre
