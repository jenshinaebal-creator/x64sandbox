#pragma once

#include <QByteArray>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

struct SnapshotData {
    QStringList regNames;
    QStringList regValues;
    QString flagsText;
    QStringList threadSummary;
    quint64 rip = 0;
    quint64 instructions = 0;
    quint64 tickMs = 0;
    int threadCount = 1;
    bool is64 = true;
    bool running = false;
    bool faulted = false;
    bool finished = false;
    QString error;
};

struct TraceRecord {
    quint64 seq = 0;
    quint64 rip = 0;
    QString text;
};

struct ApiRecord {
    quint64 seq = 0;
    quint64 tick = 0;
    int tid = 0;
    QString module;
    QString name;
    QString args;
    QString result;
    bool unimplemented = false;
};

struct StringRecord {
    quint64 addr = 0;
    QString text;
    bool wide = false;
};

struct FileEntry {
    QString path;
    quint64 size = 0;
    bool isDir = false;
};

struct MemoryRegionInfo {
    quint64 base = 0;
    quint64 size = 0;
    quint64 protect = 0;
    bool executable = false;
};

// One extracted indicator of compromise. Extraction and de-duplication run on
// the analysis thread; the GUI only renders the finished list.
struct IocRecord {
    QString kind;   // url, domain, ipv4, email, registry, path, mutex
    QString value;
    quint64 addr = 0;
    quint32 hits = 1;
};

// Static facts about the loaded image, computed off the GUI and emulator
// threads while the sample is already running.
struct SampleInfo {
    QString path;
    QString sha256;
    QString md5;
    quint64 size = 0;
    double entropy = 0.0;
    QString machine;
    int sections = 0;
    QStringList sectionNames;
    QStringList sectionDetails;
    quint64 imageBase = 0;
    quint64 entryPoint = 0;
};

struct ApiStat {
    QString module;
    QString name;
    quint64 count = 0;
};

Q_DECLARE_METATYPE(SnapshotData)
Q_DECLARE_METATYPE(TraceRecord)
Q_DECLARE_METATYPE(QVector<TraceRecord>)
Q_DECLARE_METATYPE(ApiRecord)
Q_DECLARE_METATYPE(QVector<ApiRecord>)
Q_DECLARE_METATYPE(StringRecord)
Q_DECLARE_METATYPE(QVector<StringRecord>)
Q_DECLARE_METATYPE(FileEntry)
Q_DECLARE_METATYPE(QVector<FileEntry>)
Q_DECLARE_METATYPE(QVector<MemoryRegionInfo>)
Q_DECLARE_METATYPE(IocRecord)
Q_DECLARE_METATYPE(QVector<IocRecord>)
Q_DECLARE_METATYPE(SampleInfo)
Q_DECLARE_METATYPE(ApiStat)
Q_DECLARE_METATYPE(QVector<ApiStat>)
