#pragma once

#include "ida/analysis.h"

#include <QJsonObject>

namespace ida {

// JSON query surface shared by the GUI disassembly tab and the MCP worker.
// Every function returns {"ok": false, "error": "..."} on failure.
QJsonObject functionsQuery(const Analysis& analysis, const QJsonObject& args);
QJsonObject disassemblyQuery(const Analysis& analysis, const QJsonObject& args);
QJsonObject xrefsQuery(const Analysis& analysis, const QJsonObject& args);
QJsonObject importsQuery(const Analysis& analysis, const QJsonObject& args);

quint64 resolveAddressQuery(const Analysis& analysis, const QJsonObject& args,
                            QString* error);

} // namespace ida
