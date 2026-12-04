#include "gui/mainwindow.h"

#include "gui/apicalls_tab.h"
#include "gui/disasm_tab.h"
#include "gui/console_tab.h"
#include "gui/files_tab.h"
#include "gui/machine_worker.h"
#include "gui/memdump_tab.h"
#include "gui/registers_tab.h"
#include "gui/strings_tab.h"
#include "mcp/mcp_server.h"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QKeySequence>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenuBar>
#include <QMessageBox>
#include <QMetaObject>
#include <QStatusBar>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent)
{
    buildUi();
    connectWorker();
    startMcpServer();
    updateActions();
    setStatus("Open a 64-bit Windows .exe to begin.", "#8fbcbb");
}

MainWindow::~MainWindow()
{
    if (mcp_ && mcpThread_) {
        QMetaObject::invokeMethod(mcp_, "stop", Qt::BlockingQueuedConnection);
        mcpThread_->quit();
        mcpThread_->wait(2000);
        mcp_ = nullptr;
        mcpThread_ = nullptr;
    }
    if (thread_) {
        thread_->quit();
        thread_->wait(3000);
    }
}

void MainWindow::buildUi()
{
    setWindowTitle("x64 Sandbox — Windows malware analysis bench");
    resize(1500, 950);

    auto* tb = addToolBar("Main");
    tb->setMovable(false);
    tb->setObjectName("mainToolbar");

    openAct_ = tb->addAction("Open sample...");
    openAct_->setShortcut(QKeySequence::Open);
    restartAct_ = tb->addAction("Reload");
    restartAct_->setShortcut(QKeySequence("Ctrl+R"));
    tb->addSeparator();
    runAct_ = tb->addAction("Run");
    runAct_->setShortcut(QKeySequence(Qt::Key_F5));
    runAct_->setCheckable(true);
    stepAct_ = tb->addAction("Step");
    stepAct_->setShortcut(QKeySequence(Qt::Key_F10));
    tb->addSeparator();
    clearAct_ = tb->addAction("Clear views");

    connect(openAct_, &QAction::triggered, this, &MainWindow::chooseSample);
    connect(restartAct_, &QAction::triggered, this, [this] {
        if (!currentPath_.isEmpty()) openSample(currentPath_);
    });
    connect(runAct_, &QAction::triggered, this, &MainWindow::toggleRun);
    connect(stepAct_, &QAction::triggered, this, &MainWindow::stepOnce);
    connect(clearAct_, &QAction::triggered, this, [this] {
        disasm_->clearAll();
        apicalls_->clearAll();
        strings_->clearAll();
        console_->clearAll();
    });

    auto* fileMenu = menuBar()->addMenu("&File");
    fileMenu->addAction(openAct_);
    fileMenu->addAction(restartAct_);
    fileMenu->addSeparator();
    auto* exitAct = fileMenu->addAction("Exit");
    exitAct->setShortcut(QKeySequence::Quit);
    connect(exitAct, &QAction::triggered, this, &QWidget::close);

    auto* viewMenu = menuBar()->addMenu("&View");
    viewMenu->addAction(clearAct_);

    auto* helpMenu = menuBar()->addMenu("&Help");
    helpMenu->addAction("About", this, [this] {
        QMessageBox::information(
            this, "About x64 Sandbox",
            "x64 Sandbox\n\n"
            "A Windows x64 user-mode emulator and malware analysis bench.\n"
            "PE32+ loader, NT-ish process environment, Win32 API shims, "
            "virtual filesystem and anti-VM/anti-debug timing surface.\n\n"
            "The disassembly, strings and API call tabs update live while the "
            "sample executes. Memory dumps are written as X64SBX01 images with "
            "a JSON region index.");
    });

    tabs_ = new QTabWidget(this);
    tabs_->setDocumentMode(true);
    disasm_ = new DisasmTab(this);
    registers_ = new RegistersTab(this);
    strings_ = new StringsTab(this);
    memdump_ = new MemDumpTab(this);
    files_ = new FilesTab(this);
    apicalls_ = new ApiCallsTab(this);
    console_ = new ConsoleTab(this);
    tabs_->addTab(disasm_, "Disassembly");
    tabs_->addTab(registers_, "Registers");
    tabs_->addTab(strings_, "Strings");
    tabs_->addTab(memdump_, "Memory Dump");
    tabs_->addTab(files_, "Files");
    tabs_->addTab(apicalls_, "API Calls");
    tabs_->addTab(console_, "Console");
    setCentralWidget(tabs_);

    stateLabel_ = new QLabel("stopped", this);
    stateLabel_->setObjectName("stateLabel");
    statsLabel_ = new QLabel("", this);
    statsLabel_->setObjectName("statsLabel");
    fileLabel_ = new QLabel("no sample", this);
    fileLabel_->setObjectName("fileLabel");
    statusBar()->addWidget(fileLabel_, 1);
    statusBar()->addPermanentWidget(statsLabel_);
    statusBar()->addPermanentWidget(stateLabel_);

    qApp->setStyleSheet(R"QSS(
        QMainWindow, QWidget { background: #14171c; color: #d7dde6; }
        QMenuBar { background: #171b21; color: #d7dde6; }
        QMenuBar::item:selected { background: #262d37; }
        QMenu { background: #1b2028; border: 1px solid #2c343f; }
        QMenu::item:selected { background: #2b3440; }
        QToolBar { background: #171b21; border-bottom: 1px solid #2a313b; spacing: 6px; padding: 4px; }
        QToolButton { background: #232a33; border: 1px solid #313a46; padding: 5px 12px; border-radius: 4px; }
        QToolButton:hover { background: #2d3642; }
        QToolButton:checked { background: #2f5d7c; border-color: #4f8fb8; }
        QTabWidget::pane { border: 1px solid #262e38; background: #101318; }
        QTabBar::tab { background: #1a1f27; color: #aab4c2; padding: 7px 16px; border: 1px solid #242c36; border-bottom: none; }
        QTabBar::tab:selected { background: #101318; color: #8fd3ff; }
        QTabBar::tab:hover { background: #222933; }
        QPlainTextEdit#monoView, QTableWidget#monoTable, QLineEdit, QSpinBox {
            background: #0c0f13; color: #d7dde6; border: 1px solid #232b35;
            font-family: "DejaVu Sans Mono", "Consolas", monospace; font-size: 11px;
        }
        QHeaderView::section { background: #1a2028; color: #9fb0c4; border: none; padding: 5px; }
        QTableWidget { gridline-color: #1c232c; selection-background-color: #274156; }
        QPushButton { background: #232a33; border: 1px solid #313a46; padding: 5px 12px; border-radius: 4px; }
        QPushButton:hover { background: #2d3642; }
        QPushButton#accentButton { background: #2d5f80; border-color: #4a91bb; }
        QLabel#monoLabel, QLabel#statsLabel, QLabel#fileLabel { font-family: "DejaVu Sans Mono", monospace; color: #9fb0c4; }
        QLabel#stateLabel { font-family: "DejaVu Sans Mono", monospace; font-weight: bold; color: #8fd3ff; }
        QLabel#hintLabel { color: #6f7c8c; }
        QLabel#sectionLabel { color: #8fa3b8; font-weight: bold; }
        QStatusBar { background: #171b21; border-top: 1px solid #262e38; }
        QSplitter::handle { background: #232b35; }
    )QSS");

    fileRefresh_ = new QTimer(this);
    fileRefresh_->setInterval(2500);
    connect(fileRefresh_, &QTimer::timeout, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestFileList", Qt::QueuedConnection);
    });
    fileRefresh_->start();

    connect(strings_, &StringsTab::refreshRequested, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestStrings", Qt::QueuedConnection);
    });
    connect(files_, &FilesTab::refreshRequested, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestFileList", Qt::QueuedConnection);
    });
    connect(files_, &FilesTab::contentRequested, this, [this](const QString& p) {
        QMetaObject::invokeMethod(worker_, "requestFileContent", Qt::QueuedConnection,
                                  Q_ARG(QString, p));
    });
    connect(files_, &FilesTab::saveRequested, this,
            [this](const QString& p, const QByteArray& data) {
                QMetaObject::invokeMethod(worker_, "writeSandboxFile", Qt::QueuedConnection,
                                          Q_ARG(QString, p), Q_ARG(QByteArray, data));
            });
    connect(files_, &FilesTab::deleteRequested, this, [this](const QString& p) {
        QMetaObject::invokeMethod(worker_, "deleteSandboxFile", Qt::QueuedConnection,
                                  Q_ARG(QString, p));
    });
    connect(files_, &FilesTab::mkdirRequested, this, [this](const QString& p) {
        QMetaObject::invokeMethod(worker_, "createSandboxDir", Qt::QueuedConnection,
                                  Q_ARG(QString, p));
    });
    connect(memdump_, &MemDumpTab::dumpRequested, this, [this](const QString& p) {
        memdump_->setStatus("Dumping guest memory...");
        QMetaObject::invokeMethod(worker_, "requestDump", Qt::QueuedConnection,
                                  Q_ARG(QString, p));
    });
    connect(memdump_, &MemDumpTab::readRequested, this, [this](quint64 addr, int len) {
        QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                                  Q_ARG(quint64, addr), Q_ARG(int, len));
    });
}

void MainWindow::connectWorker()
{
    thread_ = new QThread(this);
    worker_ = new EmulatorWorker;
    worker_->moveToThread(thread_);
    connect(thread_, &QThread::started, worker_, &EmulatorWorker::initialize);
    connect(thread_, &QThread::finished, worker_, &QObject::deleteLater);

    connect(worker_, &EmulatorWorker::loaded, this, &MainWindow::onLoaded);
    connect(worker_, &EmulatorWorker::loadFailed, this, &MainWindow::onLoadFailed);
    connect(worker_, &EmulatorWorker::stateChanged, this, &MainWindow::onStateChanged);
    connect(worker_, &EmulatorWorker::snapshotReady, this, &MainWindow::onSnapshot);
    connect(worker_, &EmulatorWorker::traceBatch, this, &MainWindow::onTraces);
    connect(worker_, &EmulatorWorker::apiBatch, this, &MainWindow::onApis);
    connect(worker_, &EmulatorWorker::stringsReady, this, &MainWindow::onStrings);
    connect(worker_, &EmulatorWorker::faultOccurred, this, &MainWindow::onFault);
    connect(worker_, &EmulatorWorker::processExited, this, &MainWindow::onProcessExited);
    connect(worker_, &EmulatorWorker::memoryDumped, this, &MainWindow::onMemoryDumped);
    connect(worker_, &EmulatorWorker::fileListReady, this, &MainWindow::onFileList);
    connect(worker_, &EmulatorWorker::fileContentReady, this, &MainWindow::onFileContent);
    connect(worker_, &EmulatorWorker::sandboxWriteDone, this, &MainWindow::onSandboxWriteDone);
    connect(worker_, &EmulatorWorker::memoryReadReady, this, &MainWindow::onMemoryRead);
    connect(worker_, &EmulatorWorker::logMessage, this, &MainWindow::onLogMessage);

    thread_->start();
}

void MainWindow::startMcpServer()
{
    QString disabled = qEnvironmentVariable("X64SANDBOX_NO_MCP");
    if (disabled == "1" || disabled.compare("true", Qt::CaseInsensitive) == 0) {
        console_->append("info", "MCP daemon disabled by X64SANDBOX_NO_MCP");
        return;
    }
    bool ok = false;
    quint16 port = (quint16)qEnvironmentVariableIntValue("X64SANDBOX_MCP_PORT", &ok);
    if (!ok || port == 0) port = 8765;

    mcpThread_ = new QThread(this);
    mcp_ = new McpServer(worker_);
    mcp_->moveToThread(mcpThread_);
    connect(mcpThread_, &QThread::started, mcp_, [this, port] { mcp_->start(port); });
    connect(mcpThread_, &QThread::finished, mcp_, &QObject::deleteLater);
    connect(mcp_, &McpServer::logMessage, worker_, &EmulatorWorker::appendLog,
            Qt::QueuedConnection);
    mcpThread_->start();
}

void MainWindow::selectTab(int index)
{
    if (tabs_ && index >= 0 && index < tabs_->count()) tabs_->setCurrentIndex(index);
}

void MainWindow::onLogMessage(const QString& level, const QString& text)
{
    if (console_) console_->append(level, text);
}

void MainWindow::chooseSample()
{
    QString path = QFileDialog::getOpenFileName(
        this, "Open a Windows x64 sample", QString(),
        "Windows executables (*.exe *.dll *.scr *.bin);;All files (*)");
    if (!path.isEmpty()) openSample(path);
}

void MainWindow::openSample(const QString& path)
{
    currentPath_ = path;
    loaded_ = false;
    faultShown_ = false;
    finished_ = false;
    memoryInitialized_ = false;
    running_ = false;
    disasm_->clearAll();
    apicalls_->clearAll();
    strings_->clearAll();
    setStatus("Loading " + QFileInfo(path).fileName() + "...", "#e5c07b");
    QMetaObject::invokeMethod(worker_, "loadFile", Qt::QueuedConnection,
                              Q_ARG(QString, path));
}

void MainWindow::onLoaded(const QString& info)
{
    loaded_ = true;
    running_ = false;
    faultShown_ = false;
    finished_ = false;
    setWindowTitle("x64 Sandbox — " + QFileInfo(currentPath_).fileName());
    fileLabel_->setText(info);
    setStatus("Sample loaded. Press Run (F5) or Step (F10).", "#98c379");
    memdump_->setDefaultAddress(0x140000000);
    QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                              Q_ARG(quint64, quint64(0x140000000)), Q_ARG(int, 512));
    updateActions();
    if (!netResponsePath_.isEmpty()) {
        QMetaObject::invokeMethod(worker_, "setNetworkResponseFile", Qt::QueuedConnection,
                                  Q_ARG(QString, netResponsePath_));
    }
    if (autoRun_) {
        QMetaObject::invokeMethod(worker_, "setRunning", Qt::QueuedConnection,
                                  Q_ARG(bool, true));
    }
}

void MainWindow::onLoadFailed(const QString& error)
{
    loaded_ = false;
    updateActions();
    setStatus("Load failed: " + error, "#e06c75");
    QMessageBox::critical(this, "Failed to load sample", error);
}

void MainWindow::onStateChanged(bool running)
{
    running_ = running;
    updateActions();
    if (running) setStatus("Running", "#98c379");
    else if (loaded_) setStatus("Paused", "#e5c07b");
}

void MainWindow::onSnapshot(const SnapshotData& snap)
{
    registers_->updateSnapshot(snap);
    disasm_->setRip(snap.rip);
    if (!memoryInitialized_ && snap.rip) {
        memoryInitialized_ = true;
        quint64 page = snap.rip & ~quint64(0xFFF);
        memdump_->setDefaultAddress(page);
        QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                                  Q_ARG(quint64, page), Q_ARG(int, 512));
    }
    statsLabel_->setText(
        QString("rip 0x%1   instr %2   threads %3")
            .arg(snap.rip, 16, 16, QChar('0'))
            .arg(snap.instructions)
            .arg(snap.threadCount));
    if (!snap.error.isEmpty() && !faultShown_) {
        setStatus("Fault: " + snap.error, "#e06c75");
    }
}

void MainWindow::onTraces(const QVector<TraceRecord>& records)
{
    disasm_->addRecords(records);
}

void MainWindow::onApis(const QVector<ApiRecord>& records)
{
    apicalls_->addRecords(records);
}

void MainWindow::onStrings(const QVector<StringRecord>& records)
{
    strings_->setStrings(records);
}

void MainWindow::onFault(const QString& error)
{
    running_ = false;
    finished_ = true;
    updateActions();
    stateLabel_->setText("faulted");
    setStatus(error, "#e06c75");
    if (!faultShown_) {
        faultShown_ = true;
        QMessageBox::warning(this, "Execution stopped", error);
    }
}

void MainWindow::onProcessExited(const QString& info)
{
    running_ = false;
    finished_ = true;
    updateActions();
    stateLabel_->setText("exited");
    setStatus(info, "#98c379");
}

void MainWindow::onMemoryDumped(const QString& path, bool ok, const QString& error)
{
    memdump_->setDumpResult(path, ok, error);
    if (!ok)
        setStatus("Memory dump failed: " + error, "#e06c75");
    else
        setStatus("Memory dumped to " + path, "#98c379");
}

void MainWindow::onFileList(const QVector<FileEntry>& files)
{
    files_->setFiles(files);
}

void MainWindow::onFileContent(const QString& path, const QByteArray& data)
{
    files_->setFileContent(path, data);
}

void MainWindow::onSandboxWriteDone(bool ok, const QString& error)
{
    files_->setStatus(ok ? "Sandbox filesystem updated." : "Operation failed: " + error);
}

void MainWindow::onMemoryRead(quint64 addr, const QByteArray& data)
{
    memdump_->setMemoryRead(addr, data);
}

void MainWindow::toggleRun()
{
    if (!loaded_) return;
    bool want = !running_;
    QMetaObject::invokeMethod(worker_, "setRunning", Qt::QueuedConnection,
                              Q_ARG(bool, want));
}

void MainWindow::stepOnce()
{
    if (!loaded_ || running_) return;
    QMetaObject::invokeMethod(worker_, "stepOnce", Qt::QueuedConnection);
}

void MainWindow::updateActions()
{
    runAct_->setEnabled(loaded_ && !finished_);
    stepAct_->setEnabled(loaded_ && !running_ && !finished_);
    restartAct_->setEnabled(!currentPath_.isEmpty());
    runAct_->setChecked(running_);
    runAct_->setText(running_ ? "Pause" : "Run");
    if (!loaded_) {
        stateLabel_->setText("stopped");
    } else {
        stateLabel_->setText(running_ ? "running" : "paused");
    }
}

void MainWindow::setStatus(const QString& text, const QString& color)
{
    if (color.isEmpty()) statusBar()->showMessage(text);
    else {
        statusBar()->showMessage(text);
        stateLabel_->setStyleSheet("color: " + color + ";");
    }
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    if (mcp_ && mcpThread_) {
        QMetaObject::invokeMethod(mcp_, "stop", Qt::BlockingQueuedConnection);
        mcpThread_->quit();
        mcpThread_->wait(2000);
        mcp_ = nullptr;
        mcpThread_ = nullptr;
    }
    if (thread_) {
        thread_->quit();
        thread_->wait(3000);
    }
    QMainWindow::closeEvent(event);
}
