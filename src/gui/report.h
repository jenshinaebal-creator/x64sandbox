#pragma once

#include "gui/records.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

// Everything the exporter needs, gathered on the GUI thread from already
// finished records. No Machine access, no live guest reads.
struct ReportInput {
    QString samplePath;
    QString sha256;
    QString md5;
    QString machine;
    QString status;
    quint64 size = 0;
    double entropy = 0.0;
    quint64 imageBase = 0;
    quint64 entryPoint = 0;
    quint64 instructions = 0;
    QStringList consoleTail;
    QVector<IocRecord> iocs;
    QVector<ApiStat> apiStats;
    QVector<StringRecord> strings;
    QVector<MemoryRegionInfo> regions;
};

QString buildMarkdownReport(const ReportInput& input);
QJsonObject buildJsonReport(const ReportInput& input);
bool writeReportFile(const QString& path, const QString& text);
