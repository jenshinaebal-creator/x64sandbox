#pragma once

#include "gui/records.h"

#include <QMainWindow>
#include <QJsonObject>
#include <QPair>
#include <QSet>
#include <QStringList>
#include <QVector>

class QAction;
class QComboBox;
class QDragEnterEvent;
class QDropEvent;
class QLabel;
class QLineEdit;
class QMenu;
class QTabWidget;
class QThread;
class QTimer;
class QWidget;

class EmulatorWorker;
class UpdateWorker;
class CommandPalette;
class DisasmTab;
class RegistersTab;
class StringsTab;
class MemDumpTab;
class MemMapTab;
class FilesTab;
class ApiCallsTab;
class AnalysisTab;
class ConsoleTab;
class McpServer;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    void openSample(const QString& path);
    void addBreakpoint(quint64 address);
    void decompileAddress(quint64 address);
    void dumpAllDataTo(const QString& path, bool includeMemory);
    void setAutoRun(bool on) { autoRun_ = on; }
    void setNetResponsePath(const QString& p) { netResponsePath_ = p; }
    void selectTab(int index);
    QMenu* buildApiMenu(int row);

public slots:
    // Dispatched from the MCP server thread over a blocking queued connection.
    QJsonObject mcpGuiTool(const QString& name, const QJsonObject& args);

protected:
    void closeEvent(QCloseEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

private slots:
    void onLoaded(const QString& info);
    void onSampleLoaded(const QString& path, quint64 imageBase, quint64 entryPoint,
                        quint64 imageSize);
    void onLoadFailed(const QString& error);
    void onStateChanged(bool running);
    void onSnapshot(const SnapshotData& snap);
    void onTraces(const QVector<TraceRecord>& records);
    void onApis(const QVector<ApiRecord>& records);
    void onStrings(const QVector<StringRecord>& records);
    void onFault(const QString& error);
    void onProcessExited(const QString& info);
    void onLogMessage(const QString& level, const QString& text);
    void onMemoryDumped(const QString& path, bool ok, const QString& error);
    void onFileList(const QVector<FileEntry>& files);
    void onFileContent(const QString& path, const QByteArray& data);
    void onSandboxWriteDone(bool ok, const QString& error);
    void onMemoryRead(quint64 addr, const QByteArray& data);
    void onMemoryMap(const QVector<MemoryRegionInfo>& regions);
    void onBreakpointHit(quint64 rip);
    void onIocs(const QVector<IocRecord>& iocs);
    void onApiStats(const QVector<ApiStat>& stats);
    void onSampleInfo(const SampleInfo& info);
    void onAnalysisStatus(const QString& text);
    void onAllDataDumped(const QString& path, bool ok, const QString& message);
    void onRenderTick();
    void toggleBreakpointAtRip();
    void clearBreakpoints();
    void applyTheme(int modeValue);
    void exportReport(bool json);
    void exportAllData(bool includeMemory);
    void showPalette();
    void onPaletteChosen(int index);

private:
    void buildUi();
    void buildMenus();
    void connectWorker();
    void connectUpdateWorker();
    void startMcpServer();
    void chooseSample();
    void toggleRun();
    void stepOnce();
    void updateActions();
    void setStatus(const QString& text, const QString& color = QString());
    void updateChips();
    void toggleBreakpoint(quint64 address);
    void syncBreakpoints();
    void requestBreakpointsPersist();
    void loadBreakpoints(const QString& samplePath);
    void addRecentSample(const QString& path);
    void rebuildRecentMenu();
    void applyQuickFilter(const QString& text);
    void goToMemory(quint64 address);
    void flushRenderQueues();
    QJsonObject buildAnalysisJson() const;
    void pushAnalysisData();
    void buildPaletteCommands();

    EmulatorWorker* worker_ = nullptr;
    QThread* thread_ = nullptr;
    UpdateWorker* updateWorker_ = nullptr;
    QThread* updateThread_ = nullptr;
    QThread* mcpThread_ = nullptr;
    McpServer* mcp_ = nullptr;
    CommandPalette* palette_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    DisasmTab* disasm_ = nullptr;
    RegistersTab* registers_ = nullptr;
    StringsTab* strings_ = nullptr;
    MemDumpTab* memdump_ = nullptr;
    MemMapTab* memmap_ = nullptr;
    FilesTab* files_ = nullptr;
    ApiCallsTab* apicalls_ = nullptr;
    AnalysisTab* analysis_ = nullptr;
    ConsoleTab* console_ = nullptr;

    QAction* openAct_ = nullptr;
    QAction* runAct_ = nullptr;
    QAction* stepAct_ = nullptr;
    QAction* restartAct_ = nullptr;
    QAction* clearAct_ = nullptr;
    QAction* breakAct_ = nullptr;
    QAction* clearBreakAct_ = nullptr;
    QAction* paletteAct_ = nullptr;
    QAction* themeDarkAct_ = nullptr;
    QAction* themeLightAct_ = nullptr;
    QAction* reportMdAct_ = nullptr;
    QAction* reportJsonAct_ = nullptr;
    QAction* allDataAct_ = nullptr;
    QAction* allDataMemoryAct_ = nullptr;
    QMenu* recentMenu_ = nullptr;
    QLabel* stateLabel_ = nullptr;
    QLabel* statsLabel_ = nullptr;
    QLabel* fileLabel_ = nullptr;
    QLabel* statusMsg_ = nullptr;
    QLabel* hashChip_ = nullptr;
    QLabel* rateChip_ = nullptr;
    QLabel* iocChip_ = nullptr;
    QLabel* queueChip_ = nullptr;
    QComboBox* speedCombo_ = nullptr;
    QLineEdit* instrLimitEdit_ = nullptr;
    QLineEdit* quickFilter_ = nullptr;
    QTimer* fileRefresh_ = nullptr;
    QTimer* renderTimer_ = nullptr;

    QVector<TraceRecord> traceQueue_;
    QVector<ApiRecord> apiQueue_;
    QVector<QPair<QString, QString>> logQueue_;
    QVector<StringRecord> pendingStrings_;
    SnapshotData lastSnapshot_;
    SampleInfo sampleInfo_;
    QVector<IocRecord> iocs_;
    QVector<ApiStat> apiStats_;
    QVector<MemoryRegionInfo> regions_;
    QVector<StringRecord> stringsSnapshot_;
    QStringList consoleLines_;
    QSet<quint64> breakpoints_;
    QStringList paletteIds_;

    QString currentPath_;
    QString netResponsePath_;
    quint64 pendingDecompile_ = 0;
    QString statusColor_;
    bool loaded_ = false;
    bool running_ = false;
    bool faultShown_ = false;
    bool autoRun_ = false;
    bool finished_ = false;
    bool memoryInitialized_ = false;
    bool snapshotDirty_ = false;
    bool stringsDirty_ = false;
    int themeValue_ = 0;
    quint64 rateLastInstr_ = 0;
    qint64 rateLastMs_ = 0;
    qint64 lastChipsMs_ = 0;
    double instrRate_ = 0.0;
    double renderFps_ = 0.0;
    int framesThisSecond_ = 0;
    qint64 fpsWindowMs_ = 0;
};
