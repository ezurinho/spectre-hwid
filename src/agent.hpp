#pragma once

#include <map>
#include <string>
#include <vector>

// 1.99: repo agent. Same contract in every ezurinho repo: observe -> decide ->
// act -> learn, with a small memory file (agent-memory.json) that records what
// worked and what failed. No LLM, no network required, rules only.
// 1.100: better learning (context-aware rates, recency-weighted rate, failure
// streaks, cooldown before retrying a blocked action), new actions
// (sync_notes_version, compact_memory, record_observation) and faster observe.
// 1.101: sharper learning (context recency, fresh-failure score penalty,
// cooldown backoff, recent hit rate), new actions (sync_release_notes,
// sync_sums_comment), new checks (docs_links, release_notes_truth, verify_repo)
// and a stale test exe guard.
// 1.102: retry boost after a cooldown, stale block pruning, per-context status
// lines, new check agent_docs + action refresh_agent_docs, new check
// renders_valid (PNG signature and size), and deps fails on floating pins.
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
    std::string readmeNotesVersion; // 1.100: "- Version: **1.100**" in README Notes
    bool readmeHasCurrentSection = false;
    bool readmeHasAgentSection = false;
    std::vector<std::string> agentDocsMissing; // 1.102: CLI flags or names missing from the Repo agent section
    std::vector<std::string> brokenLinks;
    bool hasTestLine = false;
    int readmeTestChecks = 0;
    int readmeTestFailures = 0;
    bool hasNotesTestLine = false;
    int notesTestChecks = 0;
    int notesTestFailures = 0;
    bool readmeTestMismatch = false;
    bool releaseNotesExists = false;
    bool releaseNotesTitleOk = false; // 1.101: first line starts with "# spectre <ver>"
    bool releaseNotesTestLine = false; // 1.101: release notes have a test count
    int releaseNotesTestChecks = 0;
    int releaseNotesTestFailures = 0;
    bool releaseNotesTestMismatch = false; // 1.101: release notes count differs from saved tests
    int rendersForVersion = 0;
    int rendersExpected = 0; // 1.101: 6 renders per version (all 6 must exist)
    std::vector<std::string> rendersInvalid; // 1.102: renders that are missing, not PNG or under 1 KB
    std::string featureComparisonVersion;
    std::string traceResearchVersion;
    std::string sumsCommentVersion;
    std::vector<std::string> unlinkedDocs;
    std::vector<std::string> docsBrokenLinks; // 1.101: broken local links in docs
    bool sumsExists = false;
    bool sumsFormatOk = false;
    bool sumsSigPresent = false;
    bool sumsSigOk = true;
    bool memoryValid = false;
    std::string memoryError;
    bool memoryHealthOk = true;
    int memoryHistoryCount = 0;
    int memoryBlockedCount = 0;
    double memoryHitRate = 0.0;
    int memoryContextCount = 0; // 1.101
    double memoryRecentHitRate = 0.0; // 1.101
    int memoryReadyBlocks = 0; // 1.102: blocked entries whose cooldown has passed
    int memoryStaleBlocks = 0; // 1.102: blocked entries ready for retry for 7+ days
    bool testStampExists = false;
    bool testStampStale = false;
    bool testExeStale = false; // 1.101: build\spectre-tests.exe is older than the sources
    bool testsRan = false;
    std::string testsSource; // 1.100: "live", "saved" or "none"
    bool cycleSnapshotStale = true; // 1.100: .agent/last-cycle.json differs from this observe
    std::string cycleSnapshotDate;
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
    bool runTests = true;     // run build\spectre-tests.exe during observe when the saved stamp is stale
    bool forceTests = false;  // 1.100: run the test exe even when the saved stamp is fresh
    std::string nowIso;       // 1.100: fixed clock for tests (empty = real time)
};

struct AgentKindStats {
    int wins = 0;
    int losses = 0;
    int tries = 0;
    int failStreak = 0; // 1.100: consecutive failures, resets on a win
    std::string last;
};

struct AgentContextStats {
    int wins = 0;
    int losses = 0;
    int tries = 0;
    int failStreak = 0; // 1.100: consecutive failures for this kind + context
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
    std::map<std::string, AgentContextStats> contexts; // 1.100: keyed "kind|context"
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
    std::map<std::string, AgentContextStats> contexts;
    std::vector<AgentBlocked> blocked;
    double recentHitRate = 0.0; // 1.101: hit rate over the last 10 history entries
    int recentWins = 0;
    int recentCount = 0;
    int readyBlockedCount = 0; // 1.102: blocked entries whose cooldown has passed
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
    bool explored = false; // 1.100: skipped a blocked top candidate or retried after cooldown
    bool retriedAfterCooldown = false;
    std::string memoryPath;
    bool memorySaved = true;
    std::string memoryError;
};

// ---- pure helpers (no disk or registry, covered by tests.cpp) ----
// Learned success rate per kind: half Laplace rate (wins + 1) / (wins + losses + 2)
// and half rate over the last 10 outcomes of that kind (recency weighting). Starts at 0.5.
double agentRate(const AgentMemory& memory, const std::string& kind);
// 1.100: context-aware rate: the context wins/losses shrunk toward the kind rate (prior 2).
// 1.101: after 5 context tries the rate also blends with the last 5 outcomes of that context.
double agentRateFor(const AgentMemory& memory, const std::string& kind, const std::string& context);
std::string agentContextKey(const std::string& kind, const std::string& context);
// 1.101: a single fresh failure (streak 1) lowers the score by 1 / 1.2; blocked kinds use cooldown.
double agentStreakPenalty(int failStreak);
double agentScoreWithStreak(double base, double rate, int failStreak);
// 1.101: hit rate over the last `window` history entries (0 when empty).
double agentRecentHitRate(const AgentMemory& memory, int window = 10);
// 1.101: the 6 render PNGs each version ships in docs/renders/.
std::vector<std::string> agentExpectedRenderNames(const std::string& version);
// 1.100: confidence from tries: tries / (tries + 3). Label: none, low, medium, high.
double agentConfidence(int tries);
std::string agentConfidenceLabel(double confidence);
// Total wins / total tries (0 when no tries yet).
double agentHitRate(const AgentMemory& memory);
// Candidate score: base * (0.25 + 0.75 * rate).
double agentScore(double base, double rate);
bool agentIsBlocked(const AgentMemory& memory, const std::string& kind, const std::string& context);
// 1.100: blocked only while the cooldown (6 hours since the last failure) has not passed.
long long agentEpochFromIso(const std::string& iso);
long long agentBlockCooldownSeconds();
// 1.101: cooldown backoff: 6 hours at 2 failures, 12 hours at 3, 24 hours cap.
long long agentBlockCooldownSecondsFor(int failures);
bool agentIsBlockedAt(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch);
long long agentBlockedRemainingSeconds(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch);
// 1.102: 1.1 score boost when a blocked action's cooldown has passed, so it gets
// retried instead of being skipped forever. 1.0 for fresh or unknown blocks.
double agentRetryBoost(const AgentMemory& memory, const std::string& kind, const std::string& context, long long nowEpoch);
// 1.102: counts for blocked entries: ready = cooldown passed, stale = ready for 7+ days.
int agentBlockedReadyCount(const AgentMemory& memory, long long nowEpoch);
int agentStaleBlockedCount(const AgentMemory& memory, long long nowEpoch);
// 1.100: run the test exe only when the saved results are missing, stale or forced.
// 1.101: also skip the live run when the built test exe is older than the sources.
bool agentShouldRunLiveTests(const AgentOptions& options, bool stampOk, bool stampStale);
bool agentShouldRunLiveTests(const AgentOptions& options, bool stampOk, bool stampStale, bool exeFresh);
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
AgentActResult agentAct(const AgentCandidate& candidate, const AgentOptions& options = {},
    const AgentObservation* observation = nullptr);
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
