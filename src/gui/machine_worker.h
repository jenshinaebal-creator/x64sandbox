#pragma once

#include "gui/records.h"

#include <QByteArray>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QString>
#include <QTimer>
#include <QVector>

#include <atomic>
#include <memory>
#include <vector>

namespace emu {
class Machine;
struct TraceEntry;
}

namespace ida {
struct Analysis;
}

class GhidraClient;

class EmulatorWorker : public QObject {
    Q_OBJECT
public:
    explicit EmulatorWorker(QObject* parent = nullptr);
    ~EmulatorWorker() override;

public slots:
    void initialize();
    void loadFile(const QString& path);
    void setRunning(bool running);
    void stepOnce();
    void requestSnapshot();
    void requestDump(const QString& path);
    void requestStrings();
    void requestFileList();
    void requestFileContent(const QString& path);
    void writeSandboxFile(const QString& path, const QByteArray& data);
    void setNetworkResponseFile(const QString& path);
    void deleteSandboxFile(const QString& path);
    void createSandboxDir(const QString& path);
    void requestMemoryRead(quint64 addr, int len);
    void requestMemoryMap();
    void appendLog(const QString& level, const QString& text);
    void setBreakpoints(const QVector<quint64>& addresses);
    void setSpeedPercent(int percent);
    // Total guest instructions allowed for the current sample. 0 = unlimited.
    void setInstructionLimit(quint64 limit);
    void traceBatchConsumed();
    void writeAllData(const QString& path, bool includeMemory, const QJsonObject& extras);
    void setAnalysisData(const QJsonObject& analysis);
    void dumpApiCall(quint64 seq, const QString& path, int argIndex,
                     bool includeBinary);

    // Argument descriptors for one logged call, as a UTF-8 JSON array. Called
    // over a blocking connection while the context menu is being built.
    Q_INVOKABLE QString describeApiCall(quint64 seq);

    // MCP tool dispatch. Executed on the worker thread.
    Q_INVOKABLE QJsonObject mcpCall(const QString& tool, const QJsonObject& args);

signals:
    void loaded(const QString& info);
    void sampleLoaded(const QString& path, quint64 imageBase, quint64 entryPoint,
                      quint64 imageSize);
    void loadFailed(const QString& error);
    void stateChanged(bool running);
    void breakpointHit(quint64 rip);
    void snapshotReady(const SnapshotData& snap);
    void traceBatch(const QVector<TraceRecord>& records);
    void apiBatch(const QVector<ApiRecord>& records);
    void stringsReady(const QVector<StringRecord>& records);
    void faultOccurred(const QString& error);
    void processExited(const QString& info);
    void memoryDumped(const QString& path, bool ok, const QString& error);
    void fileListReady(const QVector<FileEntry>& files);
    void fileContentReady(const QString& path, const QByteArray& data);
    void sandboxWriteDone(bool ok, const QString& error);
    void memoryReadReady(quint64 addr, const QByteArray& data);
    void memoryMapReady(const QVector<MemoryRegionInfo>& regions);
    void apiDumpReady(const QString& path, bool ok, const QString& error);
    void allDataDumped(const QString& path, bool ok, const QString& message);
    void logMessage(const QString& level, const QString& text);
    // emu.ui.notify() payloads, already prefixed "[mod]". Queued to the GUI
    // thread so Console rendering never runs inside the emulation step. The
    // headless path constructs no worker and drops them at the print site.
    void modNotice(const QString& text);

private slots:
    void onTick();

private:
    void pumpMachine();
    void emitTrace(std::vector<emu::TraceEntry>& trace);
    void emitSnapshot();
    SnapshotData makeSnapshot() const;
    void log(const QString& level, const QString& text);
    void drainModNotices();
    QJsonObject machineStateJson() const;
    QJsonObject mcpTool(const QString& tool, const QJsonObject& args);
    QJsonObject dumpAllDataJson(bool includeMemory) const;
    QVector<MemoryRegionInfo> memoryRegions() const;
    void installBreakpointCheck();
    void runIgnoringBreakpoints(int count);
    std::shared_ptr<ida::Analysis> ensureStaticAnalysis();
    QJsonObject staticTool(const QString& tool, const QJsonObject& args);
    QJsonObject decompileTool(const QJsonObject& args);

    std::unique_ptr<emu::Machine> machine_;
    std::shared_ptr<ida::Analysis> staticAnalysis_;
    QString staticAnalysisPath_;
    quint64 staticAnalysisBase_ = 0;
    GhidraClient* ghidra_ = nullptr;
    QJsonObject analysisData_;
    QString lastApiDumpMessage_;
    QString lastApiDumpError_;
    QTimer* timer_ = nullptr;
    bool running_ = false;
    bool initialized_ = false;
    bool pendingStepUpdate_ = false;
    std::atomic<int> traceInFlight_{0};
    int speedPercent_ = 100;
    quint64 instructionLimit_ = 0;
    QSet<quint64> breakpoints_;
    qint64 lastSnapshotMs_ = 0;
    qint64 lastStringsMs_ = 0;
    qint64 lastApiMs_ = 0;
    qint64 lastTraceMs_ = 0;
    QString lastLoadPath_;
    QStringList consoleLines_;
    QSet<QString> unimplementedSeen_;
};
