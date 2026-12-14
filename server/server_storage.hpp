#pragma once
#include "server_models.hpp"
#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace kry_srv {

std::string MakeExpectedGameToken(uint64_t nonce, uint32_t gamePid);
std::map<std::string, std::string> ParseKv(const std::string& line);
bool VerifyLineHmac(const std::string& line, const std::string& sessionMacKey, std::string& outPayload);
std::string MakeSignedBanTracer(const std::string& acc, const std::string& salt);
bool VerifySignedBanTracer(const std::string& tok, const std::string& salt, std::string& outOriginAcc);

std::vector<HardwareRecord> LoadDb(const std::string& dbPath, uint64_t nowEpoch, uint64_t ttlSec,
                                   uint64_t cooldownSec, int& prunedCount, int& cooledCount);
void SaveDb(const std::string& dbPath, const std::vector<HardwareRecord>& db);
void UpsertRecord(std::vector<HardwareRecord>& db, const HardwareRecord& rec);

ServerFuzzyVerdict ComputeServerFuzzy(const HardwareRecord& live, const HardwareRecord& banned);
OsResidualMatch ComputeOsInstallResidualMatch(const HardwareRecord& live, const HardwareRecord& banned);

std::string ComputeExpectedActivePhysResp(uint64_t physSeed, const std::string& dramHash, const std::string& nvmeHash);
std::vector<float> ParseCsvFloats(const std::string& s, size_t expected);
bool BuildBioPair26(const std::string& liveBioStr, double liveStab,
                    const std::string& refBioStr, double refStab,
                    std::array<float, 26>& out);

std::map<std::string, double> LoadSprtLedger(const std::string& path);
void SaveSprtLedger(const std::string& path, const std::map<std::string, double>& m);

std::string JsonEscape(const std::string& s);
std::string AppendSpoofIncidentLog(const std::string& logPath,
                                   const std::string& privacySalt,
                                   const std::string& verdictTag,
                                   const std::string& account,
                                   const std::string& serverReasons,
                                   const std::string& localReasons,
                                   int fuzzyScore,
                                   int strongMatches,
                                   const std::string& matchedTags,
                                   int legacyDrv,
                                   const HardwareRecord& rec);

std::vector<std::string> SplitCsvTokens(const std::string& csv);
std::map<std::string, DeviceLedgerEntry> LoadDeviceLedger(const std::string& path);
void SaveDeviceLedger(const std::string& path, const std::map<std::string, DeviceLedgerEntry>& ledger);
void TaintDevicesForBan(std::map<std::string, DeviceLedgerEntry>& ledger,
                        const std::string& ledgerPath,
                        const HardwareRecord& rec,
                        const std::string& originAcc);
DeviceLedgerAudit AuditDeviceLedgerOverlap(const std::map<std::string, DeviceLedgerEntry>& ledger,
                                           const std::string& devTokensCsv);

std::array<float, 64> BuildReIdPairVector(const HardwareRecord& live,
                                          const HardwareRecord& banned,
                                          int taintedCodeCap,
                                          int taintedTotal);

int CascadeBanAndResetCooldown(std::vector<HardwareRecord>& db,
                               std::map<std::string, DeviceLedgerEntry>& devLedger,
                               const std::string& dbPath,
                               const std::string& devLedgerPath,
                               HardwareRecord& liveRec,
                               const std::string& linkedOriginAcc,
                               const std::string& reason,
                               uint64_t cooldownDays);

std::string JsonEsc(const std::string& s);
void AppendPermanentMachineDossier(const std::string& dossierPath,
                                   const HardwareRecord& rec,
                                   int trustScore,
                                   double sprtLlr);

bool ParseEmb128Csv(const std::string& csv, std::array<float, 128>& out);
double CosineSim128(const std::array<float, 128>& a, const std::array<float, 128>& b);
void EmaUpdateEmb128(std::array<float, 128>& dst, const std::array<float, 128>& live, float alpha = 0.25f);
void PushUniqueStr(std::vector<std::string>& v, const std::string& s);
void SaveHumanPassports(const std::string& path, const std::vector<HumanPassportRecord>& humans);

} // namespace kry_srv
