#pragma once
#include "server_models.hpp"
#include <string>

namespace kry_srv {

bool RunTelemetryStage1(ServerContext& srv, SOCKET cli, const std::string& line, TelemetryEvalCtx& ctx);
void RunTelemetryStage2(ServerContext& srv, SOCKET cli, TelemetryEvalCtx& ctx);
void HandleTelemetryCommand(ServerContext& srv, SOCKET cli, const std::string& line);

} // namespace kry_srv
