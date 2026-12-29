#pragma once

#include <map>
#include <string>
#include <vector>

// 1.99: repo agent. Same contract in every ezurinho repo: observe -> decide ->
// act -> learn, with a small memory file (agent-memory.json) that records what
// worked and what failed. No LLM, no network required, rules only.
// Shared names -> C++ names in this repo:
//   observe()   -> agentObserve()
//   decide()    -> agentDecide()
//   act()       -> agentAct()
//   learn()     -> agentLearn()
//   run_cycle() -> agentRunCycle()
//   status()    -> agentStatus()
namespace spectre {

struct AgentCheck {
    std::string name;
    bool ok = false;
    std::string detail;
};

struct AgentTestSummary {
    int total = 0;
    int passed = 0;
    int failed = 0;
    int skipped = 0;
    std::string command;
};

struct AgentDepsSummary {
    int missing = 0;
    int outdated = 0;
    int pinned = 0;
};

struct AgentObservation {
    std::string version;
    AgentTestSummary tests;
    std::vector<AgentCheck> checks;
    std::string ci;
    std::vector<std::string> errors;
    AgentDepsSummary deps;
    std::string timestamp;
    std::string repoRoot;

    // Repo signals the decision rules read (filled by agentObserve).
    bool repoFound = false;
    std::string readmeBadgeVersion;
    std::string readmeAltVersion;
    bool readmeHasCurrentSection = false;
    bool readmeHasAgentSection = false;
    std::vector<std::string> brokenLinks;
    bool hasTestLine = false;
    int readmeTestChecks = 0;
    int readmeTestFailures = 0;
    bool hasNotesTestLine = false;
    int notesTestChecks = 0;
    int notesTestFailures = 0;
    bool readmeTestMismatch = false;
    bool releaseNotesExists = false;
    int rendersForVersion = 0;
    std::string featureComparisonVersion;
    std::string traceResearchVersion;
    std::string sumsCommentVersion;
    std::vector<std::string> unlinkedDocs;
    bool sumsExists = false;
    bool sumsFormatOk = false;
    bool sumsSigPresent = false;
    bool sumsSigOk = true;
    bool memoryValid = false;
    std::string memoryError;
    bool testStampExists = false;
    bool testStampStale = false;
    bool testsRan = false;
    int consistencyChecks = 0;
    int consistencyIssues = 0;
    int consistencyNotes = 0;
    bool consistencyClean = false;
    bool consistencySnapshotStale = false;
    int auditScore = -1;
    int auditEntries = 0;
    int auditPresent = 0;
    int auditMissing = 0;
    std::string auditVerdict;
    bool auditHistoryStale = false;
    std::string auditLastDate;
    int englishFiles = 0;
    int englishHits = 0;
    std::vector<std::string> englishSamples;
};

struct AgentCandidate {
    std::string id;
    std::string kind;
    std::string context;
    std::string title;
    std::string reason;
    double base = 0.0;
    double score = 0.0;
    std::string expected;
};

struct AgentActResult {
    bool ok = false;
    bool changed = false;
    std::string detail;
};

struct AgentOptions {
    bool dryRun = false;
    std::string repoRoot; // empty = find the repo from cwd or exe folder
    bool skipMachine = false; // skip live registry reads (tests, CI)
    bool skipGh = false;      // skip the gh CI lookup
    bool runTests = true;     // run build\spectre-tests.exe during observe when present
};

struct AgentKindStats {
    int wins = 0;
    int losses = 0;
    int tries = 0;
    std::string last;
};

struct AgentBlocked {
    std::string kind;
    std::string context;
    int failures = 0;
    std::string since;
};

struct AgentHistoryEntry {
    std::string ts;
    std::string kind;
    std::string context;
    double score = 0.0;
    bool ok = false;
    std::string detail;
};

struct AgentMemory {
    int version = 1;
    std::map<std::string, AgentKindStats> stats;
    std::vector<AgentBlocked> blocked;
    std::vector<AgentHistoryEntry> history;
};

struct AgentMemorySummary {
    double hitRate = 0.0;
    int wins = 0;
    int tries = 0;
    int blockedCount = 0;
    std::map<std::string, AgentKindStats> perKind;
    std::map<std::string, double> perKindRate;
    std::vector<AgentBlocked> blocked;
    bool hasLast = false;
    AgentHistoryEntry last;
    bool loaded = false;
    std::string error;
};

struct AgentCycleReport {
    AgentObservation observation;
    std::vector<AgentCandidate> candidates;
    bool hasChosen = false;
    AgentCandidate chosen;
    AgentActResult result;
    AgentMemorySummary memory;
    std::string reportLine;
    bool dryRun = false;
    int skippedBlocked = 0;
    std::string memoryPath;
    bool memorySaved = true;
    std::string memoryError;
};

// ---- pure helpers (no disk or registry, covered by tests.cpp) ----
// Learned success rate per kind: (wins + 1) / (wins + losses + 2). Starts at 0.5.
double agentRate(const AgentMemory& memory, const std::string& kind);
// Total wins / total tries (0 when no tries yet).
double agentHitRate(const AgentMemory& memory);
// Candidate score: base * (0.25 + 0.75 * rate).
double agentScore(double base, double rate);
bool agentIsBlocked(const AgentMemory& memory, const std::string& kind, const std::string& context);
int agentConsecutiveFailures(const AgentMemory& memory, const std::string& kind, const std::string& context);
// "67%" for 4/6, "0%" when tries is 0.
std::string agentHitRatePercent(int wins, int tries);
// "agent: <title> · hit rate NN% (wins/tries) · N blocked"
std::string agentReportLineFromSummary(const std::string& title, const AgentMemorySummary& summary);
std::string agentReportLine(const std::string& title, const AgentMemory& memory);
// "agent: <last kind or "no runs yet"> · hit rate NN% (wins/tries) · N blocked"
std::string agentStatusLine(const AgentMemory& memory);
std::string agentStatusLine(const AgentMemorySummary& summary, const AgentMemory& memory);
AgentMemorySummary agentSummarize(const AgentMemory& memory);
std::string agentMemoryToJson(const AgentMemory& memory);
bool agentMemoryFromJson(const std::string& text, AgentMemory& out, std::string& error);
void agentLearnInto(AgentMemory& memory, const AgentCandidate& candidate, const AgentActResult& result, const std::string& ts);
std::string agentNowIso();

// ---- memory file I/O (agent-memory.json at the repo root) ----
std::string agentDefaultMemoryPath(const std::string& repoRoot);
bool agentMemoryLoad(const std::string& repoRoot, AgentMemory& out, std::string& error);
bool agentMemorySave(const std::string& repoRoot, const AgentMemory& memory, std::string& error);
bool agentMemoryReset(const std::string& repoRoot, std::string& archivedPath, std::string& error);

// ---- entry points ----
AgentObservation agentObserve(const AgentOptions& options = {});
std::vector<AgentCandidate> agentDecide(const AgentObservation& observation, const AgentMemory& memory);
std::vector<AgentCandidate> agentDecide(const AgentObservation& observation);
AgentActResult agentAct(const AgentCandidate& candidate, const AgentOptions& options = {});
AgentMemorySummary agentLearn(const AgentCandidate& candidate, const AgentActResult& result,
    const std::string& repoRoot = "", const std::string& ts = "");
AgentCycleReport agentRunCycle(const AgentOptions& options = {});
AgentMemorySummary agentStatus(const std::string& repoRoot = "");

// ---- text and JSON output ----
std::string agentFindRepoRoot(const std::string& hint = "");
std::string agentObservationJson(const AgentObservation& observation);
std::string agentCandidatesJson(const std::vector<AgentCandidate>& candidates);
std::string agentCycleJson(const AgentCycleReport& report);
std::string agentStatusJson(const AgentMemorySummary& summary, const AgentMemory& memory, const std::string& repoRoot);
std::string agentRunText(const AgentCycleReport& report);
std::string agentStatusText(const AgentMemorySummary& summary, const AgentMemory& memory, const std::string& repoRoot);
std::string agentChecksLine(const AgentObservation& observation);

} // namespace spectre
