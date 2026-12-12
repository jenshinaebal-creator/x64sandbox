#pragma once

#include "gui/records.h"

#include <QElapsedTimer>
#include <QHash>
#include <QObject>
#include <QRegularExpression>
#include <QString>

class QFile;
class QTimer;

// Analysis thread. Owns no guest memory and never touches the Machine; it only
// consumes copies of finished records produced by the emulator thread. Keeping
// hashing, PE parsing, indicator extraction and call aggregation here means a
// paused UI or a slow regex sweep can never stall emulation.
class UpdateWorker : public QObject {
    Q_OBJECT
public:
    explicit UpdateWorker(QObject* parent = nullptr);

public slots:
    void analyzeStrings(const QVector<StringRecord>& strings);
    void analyzeApis(const QVector<ApiRecord>& calls);
    void analyzeSample(const QString& path, quint64 imageBase, quint64 entryPoint);
    void reset();

signals:
    void iocsReady(const QVector<IocRecord>& iocs);
    void apiStatsReady(const QVector<ApiStat>& stats);
    void sampleInfoReady(const SampleInfo& info);
    void analysisStatus(const QString& text);

private:
    struct Pattern {
        QString kind;
        QRegularExpression re;
    };

    void harvest(const QString& text, quint64 addr);
    void flushIocs(bool force);
    void emitApiStats();
    static double entropyOf(const QByteArray& data);
    static void parseSections(QFile& file, SampleInfo& info, const QByteArray& header);

    QVector<Pattern> patterns_;
    QHash<QString, IocRecord> iocs_;
    QHash<QString, ApiStat> apiStats_;
    QElapsedTimer sinceFlush_;
    QElapsedTimer sinceApiEmit_;
    QTimer* statsTimer_ = nullptr;
    bool iocsDirty_ = false;
    bool sampleAnalyzed_ = false;
    int lastIocReport_ = -1;
};
