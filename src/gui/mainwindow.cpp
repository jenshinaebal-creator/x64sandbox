#include "gui/mainwindow.h"

#include "gui/analysis_tab.h"
#include "gui/apicalls_tab.h"
#include "gui/command_palette.h"
#include "gui/console_tab.h"
#include "gui/disasm_tab.h"
#include "gui/files_tab.h"
#include "gui/machine_worker.h"
#include "gui/memdump_tab.h"
#include "gui/memmap_tab.h"
#include "gui/registers_tab.h"
#include "gui/report.h"
#include "gui/strings_tab.h"
#include "gui/theme.h"
#include "gui/update_worker.h"
#include "mcp/mcp_server.h"

#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMetaObject>
#include <QMimeData>
#include <QRegularExpressionValidator>
#include <QSettings>
#include <QStatusBar>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QToolBar>
#include <QUrl>

#include <algorithm>

namespace {

QString humanCount(double value)
{
    if (value >= 1e9) return QString::number(value / 1e9, 'f', 2) + "G";
    if (value >= 1e6) return QString::number(value / 1e6, 'f', 2) + "M";
    if (value >= 1e3) return QString::number(value / 1e3, 'f', 1) + "k";
    return QString::number(value, 'f', 0);
}

QString hexAddr(quint64 value)
{
    return QString("0x") + QString::number(value, 16).rightJustified(16, '0').toUpper();
}

QString breakpointsKey(const QString& samplePath)
{
    const QByteArray digest = QCryptographicHash::hash(
        samplePath.toUtf8(), QCryptographicHash::Sha1);
    return "breakpoints/" + QString::fromLatin1(digest.toHex());
}

QString themeTone(const QString& color, int themeValue)
{
    if (themeValue != 1) return color;
    if (color == "#98c379") return "#2e7d32";
    if (color == "#e5c07b") return "#8a6d00";
    if (color == "#e06c75") return "#b3261e";
    if (color == "#8fd3ff" || color == "#8fbcbb") return "#155b96";
    if (color == "#9fb0c4" || color == "#6f7c8c") return "#465565";
    return color;
}

} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent)
{
    QSettings settings;
    themeValue_ = settings.value("theme", 0).toInt();

    buildUi();
    connectWorker();
    connectUpdateWorker();
    startMcpServer();

    palette_ = new CommandPalette(this);
    connect(palette_, &CommandPalette::commandChosen, this, &MainWindow::onPaletteChosen);

    applyTheme(themeValue_);
    rebuildRecentMenu();
    restoreGeometry(settings.value("geometry").toByteArray());
    updateActions();
    setStatus("Open a 64-bit Windows .exe to begin, or drop one on the window.", "#8fbcbb");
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
        thread_ = nullptr;
        worker_ = nullptr;
    }
    if (updateThread_) {
        updateThread_->quit();
        updateThread_->wait(2000);
        updateThread_ = nullptr;
        updateWorker_ = nullptr;
    }
}

void MainWindow::buildUi()
{
    setWindowTitle("x64 Sandbox — Windows malware analysis bench");
    resize(1560, 980);
    setMinimumSize(1240, 760);
    setAcceptDrops(true);

    auto* tb = addToolBar("Main");
    tb->setMovable(false);
    tb->setObjectName("mainToolbar");

    openAct_ = tb->addAction("Open sample");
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
    breakAct_ = tb->addAction("Break at RIP");
    breakAct_->setShortcut(QKeySequence("Ctrl+B"));
    clearBreakAct_ = tb->addAction("Clear breakpoints");
    clearBreakAct_->setShortcut(QKeySequence("Ctrl+Shift+B"));
    tb->addSeparator();

    auto* speedLabel = new QLabel("speed", tb);
    speedLabel->setObjectName("hintLabel");
    tb->addWidget(speedLabel);
    speedCombo_ = new QComboBox(tb);
    speedCombo_->addItem("5%", 5);
    speedCombo_->addItem("10%", 10);
    speedCombo_->addItem("25%", 25);
    speedCombo_->addItem("50%", 50);
    speedCombo_->addItem("100%", 100);
    speedCombo_->addItem("200%", 200);
    speedCombo_->addItem("400%", 400);
    speedCombo_->addItem("800%", 800);
    speedCombo_->setCurrentIndex(4);
    speedCombo_->setToolTip("Instructions per GUI tick. Lower it to watch unpacking stages.");
    tb->addWidget(speedCombo_);

    auto* limitLabel = new QLabel("max instr", tb);
    limitLabel->setObjectName("hintLabel");
    tb->addWidget(limitLabel);
    instrLimitEdit_ = new QLineEdit(tb);
    instrLimitEdit_->setPlaceholderText("0 = unlimited");
    instrLimitEdit_->setToolTip("Stop after this many guest instructions (0 = unlimited).");
    instrLimitEdit_->setClearButtonEnabled(true);
    instrLimitEdit_->setMaximumWidth(110);
    instrLimitEdit_->setValidator(new QRegularExpressionValidator(
        QRegularExpression("[0-9]{0,15}"), instrLimitEdit_));
    {
        QSettings settings;
        instrLimitEdit_->setText(settings.value("instructionLimit", "0").toString());
    }
    tb->addWidget(instrLimitEdit_);

    tb->addSeparator();
    quickFilter_ = new QLineEdit(tb);
    quickFilter_->setPlaceholderText("Quick filter: disassembly / strings / API calls...");
    quickFilter_->setClearButtonEnabled(true);
    quickFilter_->setMinimumWidth(220);
    quickFilter_->setMaximumWidth(340);
    tb->addWidget(quickFilter_);
    tb->addSeparator();
    paletteAct_ = tb->addAction("Commands");
    paletteAct_->setShortcut(QKeySequence("Ctrl+K"));
    paletteAct_->setToolTip("Command palette (Ctrl+K)");

    connect(openAct_, &QAction::triggered, this, &MainWindow::chooseSample);
    connect(restartAct_, &QAction::triggered, this, [this] {
        if (!currentPath_.isEmpty()) openSample(currentPath_);
    });
    connect(runAct_, &QAction::triggered, this, &MainWindow::toggleRun);
    connect(stepAct_, &QAction::triggered, this, &MainWindow::stepOnce);
    connect(breakAct_, &QAction::triggered, this, &MainWindow::toggleBreakpointAtRip);
    connect(clearBreakAct_, &QAction::triggered, this, &MainWindow::clearBreakpoints);
    connect(paletteAct_, &QAction::triggered, this, &MainWindow::showPalette);
    connect(quickFilter_, &QLineEdit::textChanged, this, &MainWindow::applyQuickFilter);
    connect(speedCombo_, &QComboBox::currentIndexChanged, this, [this](int) {
        if (!worker_) return;
        QMetaObject::invokeMethod(worker_, "setSpeedPercent", Qt::QueuedConnection,
                                  Q_ARG(int, speedCombo_->currentData().toInt()));
    });
    connect(instrLimitEdit_, &QLineEdit::textChanged, this, [this](const QString&) {
        if (!worker_ || !instrLimitEdit_) return;
        bool ok = false;
        const quint64 limit = instrLimitEdit_->text().toULongLong(&ok);
        QMetaObject::invokeMethod(worker_, "setInstructionLimit", Qt::QueuedConnection,
                                  Q_ARG(quint64, ok ? limit : 0));
        QSettings settings;
        settings.setValue("instructionLimit", instrLimitEdit_->text());
    });

    tabs_ = new QTabWidget(this);
    tabs_->setDocumentMode(true);
    tabs_->setMovable(true);
    disasm_ = new DisasmTab(this);
    registers_ = new RegistersTab(this);
    strings_ = new StringsTab(this);
    memdump_ = new MemDumpTab(this);
    files_ = new FilesTab(this);
    apicalls_ = new ApiCallsTab(this);
    console_ = new ConsoleTab(this);
    memmap_ = new MemMapTab(this);
    analysis_ = new AnalysisTab(this);
    tabs_->addTab(disasm_, "Disassembly");
    tabs_->addTab(registers_, "Registers");
    tabs_->addTab(strings_, "Strings");
    tabs_->addTab(memdump_, "Memory Dump");
    tabs_->addTab(files_, "Files");
    tabs_->addTab(apicalls_, "API Calls");
    tabs_->addTab(console_, "Console");
    tabs_->addTab(memmap_, "Memory Map");
    tabs_->addTab(analysis_, "Analysis");
    setCentralWidget(tabs_);

    fileLabel_ = new QLabel("no sample", this);
    fileLabel_->setObjectName("fileLabel");
    statusMsg_ = new QLabel("", this);
    statusMsg_->setObjectName("monoLabel");
    statsLabel_ = new QLabel("", this);
    statsLabel_->setObjectName("statsLabel");
    hashChip_ = new QLabel("sha256 --", this);
    hashChip_->setObjectName("hashLabel");
    rateChip_ = new QLabel("rate 0/s", this);
    rateChip_->setObjectName("chipLabel");
    iocChip_ = new QLabel("IOCs 0", this);
    iocChip_->setObjectName("chipLabel");
    queueChip_ = new QLabel("queue 0", this);
    queueChip_->setObjectName("chipLabel");
    stateLabel_ = new QLabel("stopped", this);
    stateLabel_->setObjectName("stateLabel");
    statusBar()->addWidget(fileLabel_, 1);
    statusBar()->addWidget(statusMsg_, 2);
    statusBar()->addPermanentWidget(statsLabel_);
    statusBar()->addPermanentWidget(hashChip_);
    statusBar()->addPermanentWidget(rateChip_);
    statusBar()->addPermanentWidget(iocChip_);
    statusBar()->addPermanentWidget(queueChip_);
    statusBar()->addPermanentWidget(stateLabel_);

    buildMenus();

    fileRefresh_ = new QTimer(this);
    fileRefresh_->setInterval(2500);
    connect(fileRefresh_, &QTimer::timeout, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestFileList", Qt::QueuedConnection);
    });
    fileRefresh_->start();

    renderTimer_ = new QTimer(this);
    renderTimer_->setTimerType(Qt::PreciseTimer);
    renderTimer_->setInterval(16);
    connect(renderTimer_, &QTimer::timeout, this, &MainWindow::onRenderTick);
    fpsWindowMs_ = QDateTime::currentMSecsSinceEpoch();
    lastChipsMs_ = fpsWindowMs_;
    renderTimer_->start();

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
    connect(memmap_, &MemMapTab::refreshRequested, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestMemoryMap", Qt::QueuedConnection);
    });
    connect(memmap_, &MemMapTab::gotoRequested, this, &MainWindow::goToMemory);
    connect(analysis_, &AnalysisTab::iocAddressActivated, this, &MainWindow::goToMemory);
    connect(disasm_, &DisasmTab::breakpointToggled, this, &MainWindow::toggleBreakpoint);
    connect(tabs_, &QTabWidget::currentChanged, this, [this](int) {
        if (!quickFilter_->text().isEmpty()) applyQuickFilter(quickFilter_->text());
    });

    // The context menu needs the argument list of the row before it can build
    // its submenu, so this is a blocking hop to the worker thread.
    apicalls_->setArgProvider([this](quint64 seq) {
        QVector<ApiArgView> out;
        if (!worker_) return out;
        QString json;
        bool ok = QMetaObject::invokeMethod(worker_, "describeApiCall",
                                            Qt::BlockingQueuedConnection,
                                            Q_RETURN_ARG(QString, json),
                                            Q_ARG(quint64, seq));
        if (!ok || json.isEmpty()) return out;
        QJsonParseError pe{};
        QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isArray()) return out;
        for (const QJsonValue& v : doc.array()) {
            QJsonObject o = v.toObject();
            ApiArgView a;
            a.name = o.value("name").toString();
            a.kind = o.value("kind").toString();
            a.value = o.value("value").toString().toULongLong(nullptr, 16);
            a.target = o.value("target").toString().toULongLong(nullptr, 16);
            a.size = (quint64)o.value("size").toDouble();
            a.hint = o.value("hint").toString();
            out.push_back(a);
        }
        return out;
    });
    connect(apicalls_, &ApiCallsTab::dumpRequested, this,
            [this](quint64 seq, const QString& path, int index, bool binary) {
                QMetaObject::invokeMethod(worker_, "dumpApiCall", Qt::QueuedConnection,
                                          Q_ARG(quint64, seq), Q_ARG(QString, path),
                                          Q_ARG(int, index), Q_ARG(bool, binary));
            });
}

void MainWindow::buildMenus()
{
    auto* fileMenu = menuBar()->addMenu("&File");
    fileMenu->addAction(openAct_);
    fileMenu->addAction(restartAct_);
    recentMenu_ = fileMenu->addMenu("Recent samples");
    fileMenu->addSeparator();
    reportMdAct_ = fileMenu->addAction("Export report (Markdown)...");
    reportMdAct_->setShortcut(QKeySequence("Ctrl+E"));
    reportJsonAct_ = fileMenu->addAction("Export report (JSON)...");
    connect(reportMdAct_, &QAction::triggered, this, [this] { exportReport(false); });
    connect(reportJsonAct_, &QAction::triggered, this, [this] { exportReport(true); });
    fileMenu->addSeparator();
    allDataAct_ = fileMenu->addAction("Dump all data to JSON...");
    allDataAct_->setShortcut(QKeySequence("Ctrl+Shift+J"));
    allDataAct_->setToolTip("Every gathered record: machine, PE, APIs, trace, strings, files, registry, analysis");
    allDataMemoryAct_ = fileMenu->addAction("Dump all data + guest memory to JSON...");
    connect(allDataAct_, &QAction::triggered, this, [this] { exportAllData(false); });
    connect(allDataMemoryAct_, &QAction::triggered, this, [this] { exportAllData(true); });
    fileMenu->addSeparator();
    auto* exitAct = fileMenu->addAction("Exit");
    exitAct->setShortcut(QKeySequence::Quit);
    connect(exitAct, &QAction::triggered, this, &QWidget::close);

    auto* viewMenu = menuBar()->addMenu("&View");
    clearAct_ = viewMenu->addAction("Clear views");
    clearAct_->setShortcut(QKeySequence("Ctrl+Shift+L"));
    connect(clearAct_, &QAction::triggered, this, [this] {
        disasm_->clearAll();
        apicalls_->clearAll();
        strings_->clearAll();
        console_->clearAll();
        analysis_->clearAll();
        consoleLines_.clear();
    });
    auto* themeMenu = viewMenu->addMenu("Theme");
    auto* themeGroup = new QActionGroup(this);
    themeGroup->setExclusive(true);
    themeDarkAct_ = themeMenu->addAction("Dark");
    themeDarkAct_->setCheckable(true);
    themeLightAct_ = themeMenu->addAction("Light");
    themeLightAct_->setCheckable(true);
    themeGroup->addAction(themeDarkAct_);
    themeGroup->addAction(themeLightAct_);
    connect(themeDarkAct_, &QAction::triggered, this, [this] { applyTheme(0); });
    connect(themeLightAct_, &QAction::triggered, this, [this] { applyTheme(1); });
    viewMenu->addSeparator();
    for (int i = 0; i < 9; i++) {
        auto* act = viewMenu->addAction(QString("Tab %1").arg(i + 1));
        act->setShortcut(QKeySequence(QString("Ctrl+%1").arg(i + 1)));
        connect(act, &QAction::triggered, this, [this, i] { selectTab(i); });
    }

    auto* analysisMenu = menuBar()->addMenu("&Analysis");
    analysisMenu->addAction(paletteAct_);
    analysisMenu->addSeparator();
    analysisMenu->addAction(breakAct_);
    analysisMenu->addAction(clearBreakAct_);
    auto* refreshMap = analysisMenu->addAction("Refresh memory map");
    connect(refreshMap, &QAction::triggered, this, [this] {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestMemoryMap", Qt::QueuedConnection);
    });
    auto* copyHash = analysisMenu->addAction("Copy SHA-256");
    connect(copyHash, &QAction::triggered, this, [this] {
        if (sampleInfo_.sha256.isEmpty()) return;
        QGuiApplication::clipboard()->setText(sampleInfo_.sha256);
        setStatus("SHA-256 copied.", "#98c379");
    });

    auto* helpMenu = menuBar()->addMenu("&Help");
    helpMenu->addAction("About", this, [this] {
        QMessageBox::information(
            this, "About x64 Sandbox",
            "x64 Sandbox\n\n"
            "A Windows x64 user-mode emulator and malware analysis bench.\n"
            "PE32+ loader, NT-ish process environment, Win32 API shims, "
            "virtual filesystem and anti-VM/anti-debug timing surface.\n\n"
            "Threading: emulation, analysis and the render pipeline run "
            "independently. Breakpoints are checked before every instruction.\n"
            "Reports export the sample hashes, IOCs, API frequency, interesting "
            "strings and the guest memory map.");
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
    connect(worker_, &EmulatorWorker::sampleLoaded, this, &MainWindow::onSampleLoaded);
    connect(worker_, &EmulatorWorker::loadFailed, this, &MainWindow::onLoadFailed);
    connect(worker_, &EmulatorWorker::stateChanged, this, &MainWindow::onStateChanged);
    connect(worker_, &EmulatorWorker::snapshotReady, this, &MainWindow::onSnapshot);
    connect(worker_, &EmulatorWorker::traceBatch, this, &MainWindow::onTraces);
    connect(worker_, &EmulatorWorker::apiBatch, this, &MainWindow::onApis);
    connect(worker_, &EmulatorWorker::stringsReady, this, &MainWindow::onStrings);
    connect(worker_, &EmulatorWorker::faultOccurred, this, &MainWindow::onFault);
    connect(worker_, &EmulatorWorker::breakpointHit, this, &MainWindow::onBreakpointHit);
    connect(worker_, &EmulatorWorker::processExited, this, &MainWindow::onProcessExited);
    connect(worker_, &EmulatorWorker::memoryDumped, this, &MainWindow::onMemoryDumped);
    connect(worker_, &EmulatorWorker::fileListReady, this, &MainWindow::onFileList);
    connect(worker_, &EmulatorWorker::fileContentReady, this, &MainWindow::onFileContent);
    connect(worker_, &EmulatorWorker::sandboxWriteDone, this, &MainWindow::onSandboxWriteDone);
    connect(worker_, &EmulatorWorker::memoryReadReady, this, &MainWindow::onMemoryRead);
    connect(worker_, &EmulatorWorker::memoryMapReady, this, &MainWindow::onMemoryMap);
    connect(worker_, &EmulatorWorker::logMessage, this, &MainWindow::onLogMessage);
    // Mod notifications are emitted from the emulation thread; the default
    // auto-connection queues them onto the GUI thread before Console renders.
    connect(worker_, &EmulatorWorker::modNotice, this, [this](const QString& text) {
        if (console_) console_->append("mod", text);
    });
    connect(worker_, &EmulatorWorker::allDataDumped, this, &MainWindow::onAllDataDumped);
    connect(worker_, &EmulatorWorker::apiDumpReady,
            apicalls_, &ApiCallsTab::setDumpResult);

    thread_->start();

    if (instrLimitEdit_) {
        bool ok = false;
        const quint64 limit = instrLimitEdit_->text().toULongLong(&ok);
        QMetaObject::invokeMethod(worker_, "setInstructionLimit", Qt::QueuedConnection,
                                  Q_ARG(quint64, ok ? limit : 0));
    }
}

void MainWindow::connectUpdateWorker()
{
    updateThread_ = new QThread(this);
    updateWorker_ = new UpdateWorker;
    updateWorker_->moveToThread(updateThread_);
    connect(updateThread_, &QThread::finished, updateWorker_, &QObject::deleteLater);

    connect(worker_, &EmulatorWorker::stringsReady,
            updateWorker_, &UpdateWorker::analyzeStrings, Qt::QueuedConnection);
    connect(worker_, &EmulatorWorker::apiBatch,
            updateWorker_, &UpdateWorker::analyzeApis, Qt::QueuedConnection);
    connect(worker_, &EmulatorWorker::sampleLoaded, updateWorker_,
            [this](const QString& path, quint64 base, quint64 entry, quint64) {
                QMetaObject::invokeMethod(updateWorker_, "analyzeSample",
                                          Qt::QueuedConnection,
                                          Q_ARG(QString, path),
                                          Q_ARG(quint64, base),
                                          Q_ARG(quint64, entry));
            },
            Qt::QueuedConnection);

    connect(updateWorker_, &UpdateWorker::iocsReady, this, &MainWindow::onIocs);
    connect(updateWorker_, &UpdateWorker::apiStatsReady, this, &MainWindow::onApiStats);
    connect(updateWorker_, &UpdateWorker::sampleInfoReady, this, &MainWindow::onSampleInfo);
    connect(updateWorker_, &UpdateWorker::analysisStatus, this, &MainWindow::onAnalysisStatus);

    updateThread_->start();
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
    mcp_ = new McpServer(worker_, this);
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
    logQueue_.push_back(qMakePair(level, text));
    if (logQueue_.size() > 4000) logQueue_.remove(0, 1000);
    consoleLines_ << QString("[%1] %2").arg(level.toUpper(), text);
    if (consoleLines_.size() > 2000) consoleLines_.remove(0, 500);
}

void MainWindow::chooseSample()
{
    QSettings settings;
    const QString start = settings.value("lastOpenDir", QString()).toString();
    QString path = QFileDialog::getOpenFileName(
        this, "Open a Windows x64 sample", start,
        "Windows executables (*.exe *.dll *.scr *.bin);;All files (*)");
    if (path.isEmpty()) return;
    settings.setValue("lastOpenDir", QFileInfo(path).absolutePath());
    openSample(path);
}

void MainWindow::openSample(const QString& path)
{
    currentPath_ = path;
    loaded_ = false;
    pendingDecompile_ = 0;
    faultShown_ = false;
    finished_ = false;
    memoryInitialized_ = false;
    running_ = false;
    snapshotDirty_ = false;
    stringsDirty_ = false;
    traceQueue_.clear();
    apiQueue_.clear();
    logQueue_.clear();
    pendingStrings_.clear();
    stringsSnapshot_.clear();
    lastSnapshot_ = SnapshotData();
    iocs_.clear();
    apiStats_.clear();
    regions_.clear();
    sampleInfo_ = SampleInfo{};
    pushAnalysisData();

    breakpoints_.clear();
    loadBreakpoints(path);
    disasm_->clearAll();
    disasm_->clearAnalysis();
    disasm_->setBreakpoints(breakpoints_);
    apicalls_->clearAll();
    strings_->clearAll();
    analysis_->clearAll();
    memmap_->clearAll();
    iocChip_->setText("IOCs 0");
    hashChip_->setText("sha256 --");
    hashChip_->setToolTip(QString());
    setWindowTitle("x64 Sandbox — loading " + QFileInfo(path).fileName() + "...");
    fileLabel_->setText(QFileInfo(path).fileName() + "  ·  loading…");
    fileLabel_->setToolTip(path);
    setStatus("Loading " + QFileInfo(path).fileName() + "...", "#e5c07b");

    addRecentSample(path);
    if (updateWorker_) {
        QMetaObject::invokeMethod(updateWorker_, "reset", Qt::QueuedConnection);
    }
    if (worker_) {
        QMetaObject::invokeMethod(worker_, "loadFile", Qt::QueuedConnection,
                                  Q_ARG(QString, path));
    }
    updateActions();
}

void MainWindow::onSampleLoaded(const QString& path, quint64 imageBase,
                                quint64 entryPoint, quint64 imageSize)
{
    analysis_->setAddressRange(imageBase, imageBase + std::max<quint64>(imageSize, 0x1000));
    memdump_->setDefaultAddress(imageBase);
    disasm_->setSample(path, imageBase, entryPoint, true);
    if (pendingDecompile_) {
        const quint64 address = pendingDecompile_;
        pendingDecompile_ = 0;
        disasm_->decompileAddress(address);
    }
    QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                              Q_ARG(quint64, imageBase), Q_ARG(int, 512));
    QMetaObject::invokeMethod(worker_, "requestMemoryMap", Qt::QueuedConnection);
}

void MainWindow::onLoaded(const QString& info)
{
    loaded_ = true;
    running_ = false;
    faultShown_ = false;
    finished_ = false;
    setWindowTitle("x64 Sandbox — " + QFileInfo(currentPath_).fileName());
    fileLabel_->setText(QFileInfo(currentPath_).fileName());
    fileLabel_->setToolTip(info + "\n" + currentPath_);
    setStatus("Sample loaded. Press Run (F5) or Step (F10).", "#98c379");
    syncBreakpoints();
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
    if (running_) {
        rateLastMs_ = QDateTime::currentMSecsSinceEpoch();
        rateLastInstr_ = lastSnapshot_.instructions;
    } else {
        instrRate_ = 0.0;
    }
    updateActions();
    updateChips();
    if (running) setStatus("Running.", "#98c379");
    else if (loaded_) setStatus("Paused.", "#e5c07b");
}

void MainWindow::onSnapshot(const SnapshotData& snap)
{
    lastSnapshot_ = snap;
    snapshotDirty_ = true;
    if (!memoryInitialized_ && snap.rip) {
        memoryInitialized_ = true;
        const quint64 page = snap.rip & ~quint64(0xFFF);
        memdump_->setDefaultAddress(page);
        QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                                  Q_ARG(quint64, page), Q_ARG(int, 512));
    }
    if (!snap.error.isEmpty() && !faultShown_) {
        setStatus("Fault: " + snap.error, "#e06c75");
    }
}

void MainWindow::onTraces(const QVector<TraceRecord>& records)
{
    for (const TraceRecord& record : records) traceQueue_.push_back(record);
    if (traceQueue_.size() > 60000) traceQueue_.remove(0, 30000);
    if (worker_) {
        QMetaObject::invokeMethod(worker_, "traceBatchConsumed", Qt::QueuedConnection);
    }
}

void MainWindow::onApis(const QVector<ApiRecord>& records)
{
    for (const ApiRecord& record : records) apiQueue_.push_back(record);
    if (apiQueue_.size() > 20000) apiQueue_.remove(0, 10000);
}

void MainWindow::onStrings(const QVector<StringRecord>& records)
{
    pendingStrings_ = records;
    stringsDirty_ = true;
}

void MainWindow::onFault(const QString& error)
{
    running_ = false;
    finished_ = true;
    const bool showDialog = !faultShown_;
    faultShown_ = true;
    instrRate_ = 0.0;
    updateActions();
    updateChips();
    setStatus(error, "#e06c75");
    if (showDialog) {
        QMessageBox::warning(this, "Execution stopped", error);
    }
}

void MainWindow::onProcessExited(const QString& info)
{
    running_ = false;
    finished_ = true;
    instrRate_ = 0.0;
    updateActions();
    updateChips();
    setStatus(info, "#98c379");
}

void MainWindow::onMemoryDumped(const QString& path, bool ok, const QString& error)
{
    memdump_->setDumpResult(path, ok, error);
    if (!ok) setStatus("Memory dump failed: " + error, "#e06c75");
    else setStatus("Memory dumped to " + path, "#98c379");
}

void MainWindow::onFileList(const QVector<FileEntry>& entries)
{
    files_->setFiles(entries);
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

void MainWindow::onMemoryMap(const QVector<MemoryRegionInfo>& regions)
{
    regions_ = regions;
    memmap_->setRegions(regions);
}

void MainWindow::onBreakpointHit(quint64 rip)
{
    updateActions();
    stateLabel_->setText("breakpoint");
    stateLabel_->setStyleSheet("color:" + themeTone("#e5c07b", themeValue_) + ";");
    setStatus(QString("Breakpoint hit at %1").arg(hexAddr(rip)), "#e5c07b");
}

void MainWindow::onIocs(const QVector<IocRecord>& iocs)
{
    iocs_ = iocs;
    analysis_->setIocs(iocs);
    iocChip_->setText(QString("IOCs %1").arg(iocs_.size()));
    pushAnalysisData();
}

void MainWindow::onApiStats(const QVector<ApiStat>& stats)
{
    apiStats_ = stats;
    analysis_->setApiStats(stats);
    pushAnalysisData();
}

void MainWindow::onSampleInfo(const SampleInfo& info)
{
    sampleInfo_ = info;
    analysis_->setSampleInfo(info);
    if (!info.sha256.isEmpty()) {
        hashChip_->setText("sha256 " + info.sha256.left(12) + "…");
        hashChip_->setToolTip(info.sha256);
    }
    pushAnalysisData();
}

void MainWindow::onAnalysisStatus(const QString& text)
{
    console_->append("analysis", text);
    consoleLines_ << "[ANALYSIS] " + text;
    if (consoleLines_.size() > 2000) consoleLines_.remove(0, 500);
}

void MainWindow::onRenderTick()
{
    flushRenderQueues();

    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (snapshotDirty_) {
        snapshotDirty_ = false;
        registers_->updateSnapshot(lastSnapshot_);
        disasm_->setIs64(lastSnapshot_.is64);
        disasm_->setRip(lastSnapshot_.rip);
        statsLabel_->setText(
            QString("rip %1 · %2 instr · %3 thr")
                .arg(hexAddr(lastSnapshot_.rip))
                .arg(QLocale().toString((qlonglong)lastSnapshot_.instructions))
                .arg(lastSnapshot_.threadCount));
    }

    if (stringsDirty_) {
        stringsDirty_ = false;
        stringsSnapshot_ = pendingStrings_;
        strings_->setStrings(pendingStrings_);
    }

    if (rateLastMs_ && now - rateLastMs_ >= 250) {
        const quint64 delta = lastSnapshot_.instructions >= rateLastInstr_
                                  ? lastSnapshot_.instructions - rateLastInstr_
                                  : 0;
        const double seconds = double(now - rateLastMs_) / 1000.0;
        const double instant = seconds > 0.0 ? double(delta) / seconds : 0.0;
        instrRate_ = instrRate_ * 0.7 + instant * 0.3;
        rateLastInstr_ = lastSnapshot_.instructions;
        rateLastMs_ = now;
    }

    framesThisSecond_++;
    if (now - fpsWindowMs_ >= 1000) {
        renderFps_ = double(framesThisSecond_) * 1000.0 / double(now - fpsWindowMs_);
        framesThisSecond_ = 0;
        fpsWindowMs_ = now;
    }

    if (now - lastChipsMs_ >= 500) {
        lastChipsMs_ = now;
        updateChips();
    }
}

void MainWindow::flushRenderQueues()
{
    if (!traceQueue_.isEmpty()) {
        const int take = std::min<int>(1500, traceQueue_.size());
        QVector<TraceRecord> chunk = traceQueue_.mid(0, take);
        traceQueue_.remove(0, take);
        disasm_->addRecords(chunk);
        analysis_->addTrace(chunk);
    }
    if (!apiQueue_.isEmpty()) {
        const int take = std::min<int>(400, apiQueue_.size());
        QVector<ApiRecord> chunk = apiQueue_.mid(0, take);
        apiQueue_.remove(0, take);
        apicalls_->addRecords(chunk);
    }
    if (!logQueue_.isEmpty()) {
        const int take = std::min<int>(250, logQueue_.size());
        for (int i = 0; i < take; i++)
            console_->append(logQueue_[i].first, logQueue_[i].second);
        logQueue_.remove(0, take);
    }
}

void MainWindow::updateChips()
{
    rateChip_->setText("rate " + humanCount(instrRate_) + "/s");
    queueChip_->setText(QString("queue %1").arg(
        traceQueue_.size() + apiQueue_.size() + logQueue_.size()));
    if (statsLabel_) {
        statsLabel_->setToolTip(QString("render loop %1 Hz").arg(renderFps_, 0, 'f', 0));
    }
}

void MainWindow::toggleRun()
{
    if (!loaded_ || finished_) return;
    QMetaObject::invokeMethod(worker_, "setRunning", Qt::QueuedConnection,
                              Q_ARG(bool, !running_));
}

void MainWindow::stepOnce()
{
    if (!loaded_ || running_ || finished_) return;
    QMetaObject::invokeMethod(worker_, "stepOnce", Qt::QueuedConnection);
    updateActions();
    setStatus("Single step.", "#9fb0c4");
}

void MainWindow::updateActions()
{
    if (!runAct_) return;
    runAct_->setEnabled(loaded_ && !finished_);
    stepAct_->setEnabled(loaded_ && !running_ && !finished_);
    restartAct_->setEnabled(!currentPath_.isEmpty());
    breakAct_->setEnabled(loaded_ && !finished_);
    clearBreakAct_->setEnabled(!breakpoints_.isEmpty());
    reportMdAct_->setEnabled(loaded_);
    reportJsonAct_->setEnabled(loaded_);
    if (allDataAct_) allDataAct_->setEnabled(loaded_);
    if (allDataMemoryAct_) allDataMemoryAct_->setEnabled(loaded_);
    runAct_->setChecked(running_);
    runAct_->setText(running_ ? "Pause" : "Run");

    auto setState = [this](const QString& text, const QString& color) {
        stateLabel_->setText(text);
        stateLabel_->setStyleSheet("color:" + themeTone(color, themeValue_) + ";");
    };
    if (!loaded_) setState("stopped", "#8fbcbb");
    else if (faultShown_) setState("faulted", "#e06c75");
    else if (finished_) setState("exited", "#98c379");
    else if (running_) setState("running", "#98c379");
    else setState("paused", "#e5c07b");
}

void MainWindow::setStatus(const QString& text, const QString& color)
{
    if (!statusMsg_) return;
    statusColor_ = color;
    statusMsg_->setText(text);
    if (!color.isEmpty()) {
        statusMsg_->setStyleSheet("color:" + themeTone(color, themeValue_) + ";");
    } else {
        statusMsg_->setStyleSheet(QString());
    }
}

void MainWindow::addBreakpoint(quint64 address)
{
    if (!address) return;
    breakpoints_.insert(address);
    disasm_->setBreakpoints(breakpoints_);
    syncBreakpoints();
    updateActions();
}

void MainWindow::decompileAddress(quint64 address)
{
    if (!address) return;
    selectTab(0);
    if (!loaded_ || !disasm_ || !disasm_->hasAnalysis()) {
        pendingDecompile_ = address;
        return;
    }
    disasm_->decompileAddress(address);
}

QJsonObject MainWindow::mcpGuiTool(const QString& name, const QJsonObject& args)
{
    if (!disasm_)
        return QJsonObject{{"ok", false}, {"error", "disassembly view unavailable"}};
    if (name == "static_functions") return disasm_->mcpFunctions(args);
    if (name == "static_disassembly") return disasm_->mcpDisassembly(args);
    if (name == "xrefs") return disasm_->mcpXrefs(args);
    if (name == "imports") return disasm_->mcpImports(args);
    if (name == "decompile_function") return disasm_->mcpDecompile(args);
    return QJsonObject{{"ok", false}, {"error", "unknown GUI tool: " + name}};
}

void MainWindow::toggleBreakpointAtRip()
{
    if (!loaded_ || finished_ || !lastSnapshot_.rip) return;
    toggleBreakpoint(lastSnapshot_.rip);
}

void MainWindow::toggleBreakpoint(quint64 address)
{
    if (!address) return;
    if (breakpoints_.contains(address)) {
        breakpoints_.remove(address);
        setStatus(QString("Breakpoint cleared at %1").arg(hexAddr(address)), "#9fb0c4");
    } else {
        breakpoints_.insert(address);
        setStatus(QString("Breakpoint set at %1").arg(hexAddr(address)), "#8fd3ff");
    }
    syncBreakpoints();
    requestBreakpointsPersist();
    updateActions();
}

void MainWindow::clearBreakpoints()
{
    if (breakpoints_.isEmpty()) return;
    breakpoints_.clear();
    syncBreakpoints();
    requestBreakpointsPersist();
    updateActions();
    setStatus("All breakpoints cleared.", "#9fb0c4");
}

void MainWindow::syncBreakpoints()
{
    disasm_->setBreakpoints(breakpoints_);
    if (!worker_) return;
    QVector<quint64> vector;
    vector.reserve(breakpoints_.size());
    for (quint64 address : breakpoints_) vector.push_back(address);
    QMetaObject::invokeMethod(worker_, "setBreakpoints", Qt::QueuedConnection,
                              Q_ARG(QVector<quint64>, vector));
}

void MainWindow::requestBreakpointsPersist()
{
    if (currentPath_.isEmpty()) return;
    QStringList list;
    for (quint64 address : breakpoints_)
        list << QString::number(address, 16);
    QSettings settings;
    if (list.isEmpty()) settings.remove(breakpointsKey(currentPath_));
    else settings.setValue(breakpointsKey(currentPath_), list);
}

void MainWindow::loadBreakpoints(const QString& samplePath)
{
    if (samplePath.isEmpty()) return;
    QSettings settings;
    const QStringList list = settings.value(breakpointsKey(samplePath)).toStringList();
    for (const QString& text : list) {
        bool ok = false;
        const quint64 address = text.toULongLong(&ok, 16);
        if (ok && address) breakpoints_.insert(address);
    }
}

void MainWindow::addRecentSample(const QString& path)
{
    QSettings settings;
    QStringList recent = settings.value("recentSamples").toStringList();
    recent.removeAll(path);
    recent.prepend(path);
    while (recent.size() > 8) recent.removeLast();
    settings.setValue("recentSamples", recent);
    rebuildRecentMenu();
}

void MainWindow::rebuildRecentMenu()
{
    if (!recentMenu_) return;
    recentMenu_->clear();
    QSettings settings;
    const QStringList recent = settings.value("recentSamples").toStringList();
    if (recent.isEmpty()) {
        auto* empty = recentMenu_->addAction("No recent samples");
        empty->setEnabled(false);
        return;
    }
    for (const QString& path : recent) {
        recentMenu_->addAction(QFileInfo(path).fileName() + "  —  " + path, this,
                               [this, path] { openSample(path); });
    }
    recentMenu_->addSeparator();
    recentMenu_->addAction("Clear recent list", this, [this] {
        QSettings settings;
        settings.remove("recentSamples");
        rebuildRecentMenu();
    });
}

void MainWindow::applyQuickFilter(const QString& text)
{
    switch (tabs_->currentIndex()) {
    case 0: disasm_->setFilterText(text); break;
    case 2: strings_->setFilterText(text); break;
    case 5: apicalls_->setFilterText(text); break;
    default:
        if (!text.isEmpty())
            setStatus("Quick filter applies to Disassembly, Strings and API Calls.",
                      "#e5c07b");
        break;
    }
}

void MainWindow::goToMemory(quint64 address)
{
    memdump_->setDefaultAddress(address);
    if (loaded_) {
        QMetaObject::invokeMethod(worker_, "requestMemoryRead", Qt::QueuedConnection,
                                  Q_ARG(quint64, address), Q_ARG(int, 512));
    }
    selectTab(3);
    setStatus(QString("Memory view at %1").arg(hexAddr(address)), "#8fd3ff");
}

void MainWindow::applyTheme(int modeValue)
{
    themeValue_ = modeValue == 1 ? 1 : 0;
    theme::apply(*qApp, theme::fromSettingsValue(themeValue_));
    if (console_) console_->setLightTheme(themeValue_ == 1);
    if (analysis_) analysis_->setLightTheme(themeValue_ == 1);
    if (disasm_) disasm_->applyTheme(themeValue_ == 1);
    if (themeDarkAct_) themeDarkAct_->setChecked(themeValue_ == 0);
    if (themeLightAct_) themeLightAct_->setChecked(themeValue_ == 1);
    QSettings settings;
    settings.setValue("theme", themeValue_);
    if (stateLabel_) updateActions();
    if (statusMsg_) setStatus(statusMsg_->text(), statusColor_);
}

void MainWindow::buildPaletteCommands()
{
    QVector<PaletteCommand> commands;
    paletteIds_.clear();
    auto add = [&](const QString& id, const QString& title,
                   const QString& subtitle, const QString& shortcut) {
        paletteIds_ << id;
        commands.push_back({title, subtitle, shortcut});
    };

    add("open", "Open sample", "Choose a PE32+ executable", "Ctrl+O");
    add("reload", "Reload sample", "Restart the current guest image", "Ctrl+R");
    add("run", running_ ? "Pause emulation" : "Run emulation",
        "Toggle the guest CPU", "F5");
    add("step", "Single step", "Execute one instruction", "F10");
    add("break-rip", "Toggle breakpoint at RIP",
        hexAddr(lastSnapshot_.rip), "Ctrl+B");
    add("clear-bps", "Clear all breakpoints", QString("%1 armed").arg(breakpoints_.size()),
        "Ctrl+Shift+B");
    add("refresh-map", "Refresh memory map", "Rescan guest allocations", "");
    add("go-rip", "Go to RIP in memory dump", hexAddr(lastSnapshot_.rip), "");
    add("export-md", "Export Markdown report", "Hashes, IOCs, APIs, strings, memory map",
        "Ctrl+E");
    add("export-json", "Export JSON report", "Machine-readable analysis snapshot", "");
    add("dump-all", "Dump all data to JSON",
        "Machine, PE, APIs, trace, strings, files, registry, analysis", "Ctrl+Shift+J");
    add("dump-all-mem", "Dump all data + guest memory",
        "Same dump with base64 bytes for every mapped region", "");
    add("theme", "Toggle theme", themeValue_ ? "Switch to dark" : "Switch to light", "");
    add("copy-hash", "Copy SHA-256", sampleInfo_.sha256.left(24), "");
    add("clear", "Clear views", "Disassembly, API calls, strings, console, analysis",
        "Ctrl+Shift+L");

    const QStringList tabNames = {"Disassembly", "Registers", "Strings", "Memory Dump",
                                  "Files", "API Calls", "Console", "Memory Map", "Analysis"};
    for (int i = 0; i < tabNames.size(); i++) {
        add(QString("tab-%1").arg(i), "Go to " + tabNames[i] + " tab",
            "Switch the main view", QString("Ctrl+%1").arg(i + 1));
    }

    if (palette_) palette_->setCommands(commands);
}

void MainWindow::showPalette()
{
    if (!palette_) return;
    buildPaletteCommands();
    palette_->openPalette();
}

void MainWindow::onPaletteChosen(int index)
{
    if (index < 0 || index >= paletteIds_.size()) return;
    const QString id = paletteIds_[index];
    if (id == "open") chooseSample();
    else if (id == "reload") { if (!currentPath_.isEmpty()) openSample(currentPath_); }
    else if (id == "run") toggleRun();
    else if (id == "step") stepOnce();
    else if (id == "break-rip") toggleBreakpointAtRip();
    else if (id == "clear-bps") clearBreakpoints();
    else if (id == "refresh-map") {
        if (loaded_)
            QMetaObject::invokeMethod(worker_, "requestMemoryMap", Qt::QueuedConnection);
    } else if (id == "go-rip") goToMemory(lastSnapshot_.rip);
    else if (id == "export-md") exportReport(false);
    else if (id == "export-json") exportReport(true);
    else if (id == "dump-all") exportAllData(false);
    else if (id == "dump-all-mem") exportAllData(true);
    else if (id == "theme") applyTheme(themeValue_ ? 0 : 1);
    else if (id == "copy-hash") {
        if (!sampleInfo_.sha256.isEmpty()) {
            QGuiApplication::clipboard()->setText(sampleInfo_.sha256);
            setStatus("SHA-256 copied.", "#98c379");
        }
    } else if (id == "clear") {
        disasm_->clearAll();
        apicalls_->clearAll();
        strings_->clearAll();
        console_->clearAll();
        analysis_->clearAll();
        consoleLines_.clear();
    } else if (id.startsWith("tab-")) {
        selectTab(id.mid(4).toInt());
    }
}

void MainWindow::exportReport(bool json)
{
    if (currentPath_.isEmpty()) return;
    ReportInput input;
    input.samplePath = currentPath_;
    input.sha256 = sampleInfo_.sha256;
    input.md5 = sampleInfo_.md5;
    input.machine = sampleInfo_.machine;
    input.size = sampleInfo_.size;
    input.entropy = sampleInfo_.entropy;
    input.imageBase = sampleInfo_.imageBase;
    input.entryPoint = sampleInfo_.entryPoint;
    input.instructions = lastSnapshot_.instructions;
    input.status = stateLabel_->text();
    input.consoleTail = consoleLines_.mid(std::max(0, (int)consoleLines_.size() - 150));
    input.iocs = iocs_;
    input.apiStats = apiStats_;
    input.strings = stringsSnapshot_;
    input.regions = regions_;

    const QString suffix = json ? "json" : "md";
    const QString suggested = QFileInfo(currentPath_).completeBaseName() +
                              "_report." + suffix;
    const QString filter = json ? "JSON report (*.json);;All files (*)"
                                : "Markdown report (*.md);;All files (*)";
    QString path = QFileDialog::getSaveFileName(
        this, "Export analysis report", suggested, filter);
    if (path.isEmpty()) return;
    if (!path.endsWith("." + suffix, Qt::CaseInsensitive)) path += "." + suffix;

    QString text;
    if (json) {
        const QJsonObject object = buildJsonReport(input);
        text = QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Indented));
    } else {
        text = buildMarkdownReport(input);
    }
    if (writeReportFile(path, text)) {
        setStatus("Report written to " + path, "#98c379");
    } else {
        setStatus("Failed to write report to " + path, "#e06c75");
    }
}

QJsonObject MainWindow::buildAnalysisJson() const
{
    QJsonObject analysis;
    QJsonObject sample;
    sample["path"] = sampleInfo_.path;
    sample["sha256"] = sampleInfo_.sha256;
    sample["md5"] = sampleInfo_.md5;
    sample["size"] = (double)sampleInfo_.size;
    sample["entropy"] = sampleInfo_.entropy;
    sample["machine"] = sampleInfo_.machine;
    sample["image_base"] = hexAddr(sampleInfo_.imageBase);
    sample["entry_point"] = hexAddr(sampleInfo_.entryPoint);
    sample["sections"] = (double)sampleInfo_.sections;
    sample["section_details"] = QJsonArray::fromStringList(sampleInfo_.sectionDetails);
    analysis["sample_info"] = sample;

    QJsonArray iocs;
    for (const IocRecord& ioc : iocs_) {
        QJsonObject o;
        o["kind"] = ioc.kind;
        o["value"] = ioc.value;
        o["address"] = hexAddr(ioc.addr);
        o["hits"] = (double)ioc.hits;
        iocs.append(o);
    }
    analysis["iocs"] = iocs;

    QJsonArray apiStats;
    for (const ApiStat& stat : apiStats_) {
        QJsonObject o;
        o["module"] = stat.module;
        o["name"] = stat.name;
        o["count"] = (double)stat.count;
        apiStats.append(o);
    }
    analysis["api_stats"] = apiStats;
    return analysis;
}

void MainWindow::pushAnalysisData()
{
    if (!worker_) return;
    QMetaObject::invokeMethod(worker_, "setAnalysisData", Qt::QueuedConnection,
                              Q_ARG(QJsonObject, buildAnalysisJson()));
}

void MainWindow::onAllDataDumped(const QString& path, bool ok, const QString& message)
{
    if (ok) setStatus("Full JSON dump: " + message + " -> " + path, "#98c379");
    else setStatus("Full JSON dump failed: " + message, "#e06c75");
}

void MainWindow::exportAllData(bool includeMemory)
{
    if (!loaded_ || !worker_) return;
    const QString suffix = includeMemory ? "_all_mem.json" : "_all.json";
    const QString suggested = QFileInfo(currentPath_).completeBaseName() + suffix;
    QString path = QFileDialog::getSaveFileName(
        this, "Dump all gathered data to JSON", suggested,
        "JSON dump (*.json);;All files (*)");
    if (path.isEmpty()) return;
    if (!path.endsWith(".json", Qt::CaseInsensitive)) path += ".json";
    dumpAllDataTo(path, includeMemory);
}

void MainWindow::dumpAllDataTo(const QString& path, bool includeMemory)
{
    if (!loaded_ || !worker_ || path.isEmpty()) return;

    QJsonObject extras;
    extras["analysis"] = buildAnalysisJson();

    QJsonObject ui;
    ui["theme"] = themeValue_ == 1 ? "light" : "dark";
    ui["state"] = stateLabel_->text();
    ui["current_path"] = currentPath_;
    ui["quick_filter"] = quickFilter_->text();
    QJsonArray breakpoints;
    for (quint64 address : breakpoints_) breakpoints.append(hexAddr(address));
    ui["breakpoints"] = breakpoints;
    QJsonArray console;
    for (const QString& line : consoleLines_) console.append(line);
    ui["console"] = console;
    QJsonArray recent;
    QSettings settings;
    for (const QString& path : settings.value("recentSamples").toStringList())
        recent.append(path);
    ui["recent_samples"] = recent;

    QJsonArray disasm;
    for (const TraceRecord& record : disasm_->allRecords()) {
        QJsonObject o;
        o["seq"] = (double)record.seq;
        o["rip"] = hexAddr(record.rip);
        o["text"] = record.text;
        disasm.append(o);
    }
    ui["disassembly_view"] = disasm;

    QJsonArray apiTable;
    for (const ApiRecord& record : apicalls_->allRecords()) {
        QJsonObject o;
        o["seq"] = (double)record.seq;
        o["tick"] = (double)record.tick;
        o["tid"] = record.tid;
        o["module"] = record.module;
        o["name"] = record.name;
        o["args"] = record.args;
        o["result"] = record.result;
        o["unimplemented"] = record.unimplemented;
        apiTable.append(o);
    }
    ui["api_table"] = apiTable;

    QJsonArray stringsView;
    for (const StringRecord& record : strings_->allStrings()) {
        QJsonObject o;
        o["address"] = hexAddr(record.addr);
        o["type"] = record.wide ? "utf16" : "ascii";
        o["text"] = record.text;
        stringsView.append(o);
    }
    ui["strings_view"] = stringsView;
    extras["ui"] = ui;

    setStatus("Writing full JSON dump" + QString(includeMemory ? " (with memory)" : "") +
                  " to " + path + "...", "#e5c07b");
    QMetaObject::invokeMethod(worker_, "writeAllData", Qt::QueuedConnection,
                              Q_ARG(QString, path),
                              Q_ARG(bool, includeMemory),
                              Q_ARG(QJsonObject, extras));
}

QMenu* MainWindow::buildApiMenu(int row)
{
    return apicalls_ ? apicalls_->buildContextMenu(row) : nullptr;
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event)
{
    if (!event->mimeData()->hasUrls()) return;
    const QList<QUrl> urls = event->mimeData()->urls();
    for (const QUrl& url : urls) {
        if (url.isLocalFile()) {
            event->acceptProposedAction();
            return;
        }
    }
}

void MainWindow::dropEvent(QDropEvent* event)
{
    const QList<QUrl> urls = event->mimeData()->urls();
    for (const QUrl& url : urls) {
        if (!url.isLocalFile()) continue;
        const QString path = url.toLocalFile();
        if (!path.isEmpty()) {
            openSample(path);
            event->acceptProposedAction();
            return;
        }
    }
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    QSettings settings;
    settings.setValue("geometry", saveGeometry());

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
        thread_ = nullptr;
        worker_ = nullptr;
    }
    if (updateThread_) {
        updateThread_->quit();
        updateThread_->wait(2000);
        updateThread_ = nullptr;
        updateWorker_ = nullptr;
    }
    QMainWindow::closeEvent(event);
}
