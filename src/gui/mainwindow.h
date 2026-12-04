#pragma once

#include "gui/records.h"

#include <QMainWindow>
#include <QString>

class QAction;
class QLabel;
class QTabWidget;
class QThread;
class QTimer;
class QWidget;

class EmulatorWorker;
class DisasmTab;
class RegistersTab;
class StringsTab;
class MemDumpTab;
class FilesTab;
class ApiCallsTab;
class ConsoleTab;
class McpServer;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    void openSample(const QString& path);
    void setAutoRun(bool on) { autoRun_ = on; }
    void setNetResponsePath(const QString& p) { netResponsePath_ = p; }
    void selectTab(int index);

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onLoaded(const QString& info);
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

private:
    void buildUi();
    void connectWorker();
    void startMcpServer();
    void chooseSample();
    void toggleRun();
    void stepOnce();
    void updateActions();
    void setStatus(const QString& text, const QString& color = QString());

    EmulatorWorker* worker_ = nullptr;
    QThread* thread_ = nullptr;
    QThread* mcpThread_ = nullptr;
    McpServer* mcp_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    DisasmTab* disasm_ = nullptr;
    RegistersTab* registers_ = nullptr;
    StringsTab* strings_ = nullptr;
    MemDumpTab* memdump_ = nullptr;
    FilesTab* files_ = nullptr;
    ApiCallsTab* apicalls_ = nullptr;
    ConsoleTab* console_ = nullptr;

    QAction* openAct_ = nullptr;
    QAction* runAct_ = nullptr;
    QAction* stepAct_ = nullptr;
    QAction* restartAct_ = nullptr;
    QAction* clearAct_ = nullptr;
    QLabel* stateLabel_ = nullptr;
    QLabel* statsLabel_ = nullptr;
    QLabel* fileLabel_ = nullptr;
    QTimer* fileRefresh_ = nullptr;

    QString currentPath_;
    bool loaded_ = false;
    bool running_ = false;
    bool faultShown_ = false;
    bool autoRun_ = false;
    QString netResponsePath_;
    bool finished_ = false;
    bool memoryInitialized_ = false;
};
