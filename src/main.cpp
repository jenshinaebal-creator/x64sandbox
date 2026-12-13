#include "gui/records.h"
#include "gui/mainwindow.h"
#include "gui/machine_worker.h"
#include "mcp/mcp_server.h"
#include "runtime/machine.h"
#include "clr/decompile.h"
#include "clr/runtime.h"
#include "pe/pe.h"

#include <QApplication>
#include <QCursor>
#include <QMenu>
#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSocketNotifier>
#include <QMetaType>
#include <QStringList>
#include <QTimer>

#include <cstdio>
#include <cstring>
#include <memory>
#include <utility>
#include <vector>

#include <unistd.h>

static int runDecompile(const QString& target, const QString& path)
{
    emu::PeImage raw;
    std::string err;
    if (!emu::PeLoader::parseFile(path.toStdString(), raw, err)) {
        std::fprintf(stderr, "decompile: %s\n", err.c_str());
        return 1;
    }
    emu::clr::Assembly assembly;
    assembly.pe = std::move(raw);
    assembly.path = path.toStdString();
    assembly.name = QFileInfo(path).fileName().toStdString();
    if (!assembly.md.parse(assembly.pe, err)) {
        std::fprintf(stderr, "decompile: %s\n", err.c_str());
        return 1;
    }
    emu::clr::Decompiler decompiler(assembly);
    auto print = [](const emu::clr::DecompiledMethod& m) {
        std::printf("// %s\n%s\n%s\n", m.name.c_str(), m.signature.c_str(),
                    m.body.c_str());
        if (!m.complete)
            std::printf("// NOTE: incomplete - %s\n",
                        m.note.empty() ? "construct not recovered" : m.note.c_str());
    };
    if (target == "all") {
        // One compilable file: namespaces, type declarations, every method
        // inside its own type.
        std::printf("%s", decompiler.compilationUnit().c_str());
        return 0;
    }
    bool ok = false;
    const quint64 token = target.toULongLong(&ok, 0);
    if (!ok || token == 0 || token > 0xFFFFFFFFull) {
        std::fprintf(stderr, "decompile: expected 0xTOKEN or all, got %s\n",
                     target.toLocal8Bit().constData());
        return 2;
    }
    emu::clr::DecompiledMethod m = decompiler.method((emu::u32)token);
    if (m.name.empty()) {
        std::fprintf(stderr, "decompile: token %s is not a MethodDef\n",
                     target.toLocal8Bit().constData());
        return 2;
    }
    print(m);
    return 0;
}

static int runHeadless(const QString& path, const QString& netResponse = {},
                       int reportMode = 0, const QString& modsDir = {},
                       const QStringList& mods = {})
{
    emu::Machine machine;
    if (!modsDir.isEmpty()) machine.setModsDir(modsDir.toStdString());
    std::string err;
    if (!machine.load(path.toStdString(), err)) {
        std::fprintf(stderr, "load failed: %s\n", err.c_str());
        return 1;
    }
    for (const QString& mod : mods) {
        std::string modErr;
        if (!machine.loadMod(mod.toStdString(), modErr))
            std::fprintf(stderr, "mod failed: %s\n", modErr.c_str());
    }
    if (!netResponse.isEmpty()) {
        QFile f(netResponse);
        if (!f.open(QIODevice::ReadOnly)) {
            std::fprintf(stderr, "cannot read network response: %s\n",
                         netResponse.toLocal8Bit().constData());
        } else {
            QByteArray data = f.readAll();
            std::vector<emu::u8> bytes((const emu::u8*)data.constData(),
                                       (const emu::u8*)data.constData() + data.size());
            machine.env().writeFile("C:\\sandbox\\net_response.bin", bytes);
        }
    }
    auto drainNotices = [&machine] {
        for (const std::string& n : machine.takeNotices())
            std::printf("event    %s\n", n.c_str());
    };
    drainNotices();
    if (reportMode == 1) {
        std::printf("%s", machine.managedReportText().c_str());
        return 0;
    }
    if (reportMode == 2) {
        std::printf("%s\n", machine.managedStateJson().c_str());
        return 0;
    }
    std::printf("image base 0x%llx entry 0x%llx peb 0x%llx\n",
                (unsigned long long)machine.imageBase(),
                (unsigned long long)machine.entryPoint(),
                (unsigned long long)machine.peb());
    if (machine.managed()) {
        std::printf("managed %s\n", machine.managedInfo().c_str());
    }
    for (int i = 0; i < 800 && !machine.faulted() && !machine.finished(); i++)
        machine.runSlice(500000);
    drainNotices();
    if (machine.managedRuntime()) {
        std::printf("managed_instructions=%llu managed_frames=%s\n",
                    (unsigned long long)machine.managedRuntime()->instructions(),
                    machine.managedRuntime()->faulted() ? "faulted" : "ok");
    }
    std::printf("finished=%d faulted=%d exit=%u instructions=%llu error=%s\n",
                (int)machine.finished(), (int)machine.faulted(),
                machine.exitCode(),
                (unsigned long long)machine.cpu().instructions(),
                machine.error().c_str());
    if (machine.faulted()) {
        auto trace = machine.takeTrace();
        size_t start = trace.size() > 32 ? trace.size() - 32 : 0;
        for (size_t i = start; i < trace.size(); i++)
            std::fprintf(stderr, "  0x%llx  %s\n",
                         (unsigned long long)trace[i].rip, trace[i].text.c_str());
        const emu::Registers& r = machine.cpu().r;
        static const char* gprNames[16] = {
            "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
            "r8","r9","r10","r11","r12","r13","r14","r15"};
        std::fprintf(stderr, "regs rip=0x%llx rflags=0x%llx\n",
                     (unsigned long long)r.rip, (unsigned long long)r.rflags);
        for (int i = 0; i < 16; i += 4)
            std::fprintf(stderr, "  %s=0x%llx %s=0x%llx %s=0x%llx %s=0x%llx\n",
                         gprNames[i], (unsigned long long)r.gpr[i],
                         gprNames[i + 1], (unsigned long long)r.gpr[i + 1],
                         gprNames[i + 2], (unsigned long long)r.gpr[i + 2],
                         gprNames[i + 3], (unsigned long long)r.gpr[i + 3]);
        std::fprintf(stderr, "faultRip=0x%llx faultBytes=%s\n",
                     (unsigned long long)machine.cpu().faultRip(),
                     machine.cpu().disasmAt(machine.cpu().faultRip()).c_str());
    }
    auto calls = machine.takeApiCalls();
    for (auto& c : calls)
        std::printf("%-8s %-28s %s -> %s\n", c.module.c_str(), c.name.c_str(),
                    c.args.c_str(), c.resultText.c_str());
    return machine.faulted() ? 1 : 0;
}


static void traceLog(const QString& level, const QString& text)
{
    std::fprintf(stderr, "[mcp:%s] %s\n", level.toUtf8().constData(),
                 text.toUtf8().constData());
}

static int runMcpStdio(QCoreApplication& app)
{
    EmulatorWorker worker;
    QObject::connect(&worker, &EmulatorWorker::logMessage, traceLog);
    worker.initialize();

    QByteArray buffer;
    QSocketNotifier notifier(STDIN_FILENO, QSocketNotifier::Read);
    QObject::connect(&notifier, &QSocketNotifier::activated, [&] {
        char tmp[65536];
        ssize_t n = ::read(STDIN_FILENO, tmp, sizeof(tmp));
        if (n <= 0) {
            QCoreApplication::quit();
            return;
        }
        buffer.append(tmp, (int)n);
        for (;;) {
            int nl = buffer.indexOf('\n');
            if (nl < 0) break;
            QByteArray line = buffer.left(nl).trimmed();
            buffer.remove(0, nl + 1);
            if (line.isEmpty()) continue;
            QJsonParseError pe{};
            QJsonDocument doc = QJsonDocument::fromJson(line, &pe);
            if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
                QJsonObject err{{"jsonrpc", "2.0"},
                                {"id", QJsonValue()},
                                {"error", QJsonObject{{"code", -32700},
                                                      {"message", "parse error"}}}};
                QByteArray out = QJsonDocument(err).toJson(QJsonDocument::Compact) + "\n";
                ::write(STDOUT_FILENO, out.constData(), (size_t)out.size());
                continue;
            }
            QJsonObject response;
            auto call = [&worker](const QString& name, const QJsonObject& args) {
                return worker.mcpCall(name, args);
            };
            if (mcpHandleRpc(doc.object(), call, response)) {
                QByteArray out = QJsonDocument(response).toJson(QJsonDocument::Compact) + "\n";
                ::write(STDOUT_FILENO, out.constData(), (size_t)out.size());
            }
        }
    });
    return app.exec();
}

int main(int argc, char** argv)
{
    // `--decompile <all|0xTOKEN> <assembly>` runs the managed decompiler and
    // exits without touching the guest. The GUI form `--decompile 0xADDR`
    // (one argument, sample given separately) is untouched: the two-argument
    // form is only taken when the second value names a readable file.
    for (int i = 1; i + 2 < argc; i++) {
        if (std::strcmp(argv[i], "--decompile") != 0) continue;
        const std::string target = argv[i + 1];
        const std::string path = argv[i + 2];
        const bool looksAll = target == "all";
        const bool looksToken = target.size() > 2 && target[0] == '0' &&
                                (target[1] == 'x' || target[1] == 'X');
        QFile probe(QString::fromLocal8Bit(path.c_str()));
        if ((looksAll || looksToken) && probe.exists()) {
            return runDecompile(QString::fromStdString(target),
                                QString::fromStdString(path));
        }
    }

    bool stdioMode = false;
    for (int i = 1; i < argc; i++)
        if (std::strcmp(argv[i], "--mcp-stdio") == 0) stdioMode = true;

    // --headless is accepted in any position: the sample is the first bare
    // argument, so `x64sandbox sample.exe --headless` works as documented.
    int headlessAt = -1;
    for (int i = 1; i < argc; i++)
        if (std::strcmp(argv[i], "--headless") == 0) headlessAt = i;

    if (headlessAt > 0) {
        QString sample;
        QString netResponse;
        QString modsDir;
        QStringList mods;
        int reportMode = 0;
        for (int i = 1; i < argc; i++) {
            if (i == headlessAt) continue;
            if (std::strcmp(argv[i], "--net-response") == 0 && i + 1 < argc)
                netResponse = QString::fromLocal8Bit(argv[++i]);
            else if (std::strcmp(argv[i], "--mod") == 0 && i + 1 < argc)
                mods << QString::fromLocal8Bit(argv[++i]);
            else if (std::strcmp(argv[i], "--mods-dir") == 0 && i + 1 < argc)
                modsDir = QString::fromLocal8Bit(argv[++i]);
            else if (std::strcmp(argv[i], "--managed-report") == 0)
                reportMode = 1;
            else if (std::strcmp(argv[i], "--managed-json") == 0)
                reportMode = 2;
            else if (argv[i][0] != '-' && sample.isEmpty())
                sample = QString::fromLocal8Bit(argv[i]);
        }
        if (sample.isEmpty()) {
            std::fprintf(stderr, "usage: %s --headless <sample.exe> [--net-response <file>]"
                                 " [--mod <path>] [--mods-dir <dir>]"
                                 " [--managed-report|--managed-json]\n", argv[0]);
            return 2;
        }
        return runHeadless(sample, netResponse, reportMode, modsDir, mods);
    }

    if (stdioMode) {
        QCoreApplication app(argc, argv);
        QCoreApplication::setApplicationName("x64 Sandbox MCP");
        qRegisterMetaType<QJsonObject>("QJsonObject");
        return runMcpStdio(app);
    }

    QApplication app(argc, argv);
    QApplication::setApplicationName("x64 Sandbox");
    QApplication::setOrganizationName("x64sandbox");
    QApplication::setStyle("Fusion");

    qRegisterMetaType<QJsonObject>("QJsonObject");
    qRegisterMetaType<SnapshotData>("SnapshotData");
    qRegisterMetaType<TraceRecord>("TraceRecord");
    qRegisterMetaType<QVector<TraceRecord>>("QVector<TraceRecord>");
    qRegisterMetaType<ApiRecord>("ApiRecord");
    qRegisterMetaType<QVector<ApiRecord>>("QVector<ApiRecord>");
    qRegisterMetaType<StringRecord>("StringRecord");
    qRegisterMetaType<QVector<StringRecord>>("QVector<StringRecord>");
    qRegisterMetaType<FileEntry>("FileEntry");
    qRegisterMetaType<QVector<FileEntry>>("QVector<FileEntry>");
    qRegisterMetaType<MemoryRegionInfo>("MemoryRegionInfo");
    qRegisterMetaType<QVector<MemoryRegionInfo>>("QVector<MemoryRegionInfo>");
    qRegisterMetaType<IocRecord>("IocRecord");
    qRegisterMetaType<QVector<IocRecord>>("QVector<IocRecord>");
    qRegisterMetaType<SampleInfo>("SampleInfo");
    qRegisterMetaType<ApiStat>("ApiStat");
    qRegisterMetaType<QVector<ApiStat>>("QVector<ApiStat>");
    qRegisterMetaType<QVector<quint64>>("QVector<quint64>");

    QString sample;
    QString screenshot;
    int screenshotDelay = 3500;
    QString netResponse;
    QString breakAddress;
    QString decompileTarget;
    QString dumpAllPath;
    bool dumpAllMemory = false;
    int tabIndex = -1;
    int apiMenuRow = -1;
    bool autoRun = false;
    for (int i = 1; i < argc; i++) {
        QString a = QString::fromLocal8Bit(argv[i]);
        if (a == "--run") autoRun = true;
        else if (a == "--no-mcp") qputenv("X64SANDBOX_NO_MCP", "1");
        else if (a == "--mcp-port" && i + 1 < argc)
            qputenv("X64SANDBOX_MCP_PORT", argv[++i]);
        else if (a == "--screenshot" && i + 1 < argc) screenshot = QString::fromLocal8Bit(argv[++i]);
        else if (a == "--screenshot-delay" && i + 1 < argc) screenshotDelay = QString::fromLocal8Bit(argv[++i]).toInt();
        else if (a == "--net-response" && i + 1 < argc) netResponse = QString::fromLocal8Bit(argv[++i]);
        else if (a == "--break" && i + 1 < argc) breakAddress = QString::fromLocal8Bit(argv[++i]);
        else if (a == "--decompile" && i + 1 < argc) decompileTarget = QString::fromLocal8Bit(argv[++i]);
        else if (a == "--dump-all" && i + 1 < argc) dumpAllPath = QString::fromLocal8Bit(argv[++i]);
        else if (a == "--dump-all-memory") dumpAllMemory = true;
        else if (a == "--tab" && i + 1 < argc) tabIndex = QString::fromLocal8Bit(argv[++i]).toInt();
        else if (a == "--api-menu-row" && i + 1 < argc)
            apiMenuRow = QString::fromLocal8Bit(argv[++i]).toInt();
        else if (a == "--mods-dir" && i + 1 < argc)
            qputenv("X64SANDBOX_MODS_DIR", argv[++i]);
        else if (a == "--mod" && i + 1 < argc) {
            // The worker loads the sample before main() sees it again, so the
            // list rides the environment into Machine::setupModHost().
            QByteArray list = qgetenv("X64SANDBOX_MODS");
            if (!list.isEmpty()) list.append(';');
            list.append(argv[++i]);
            qputenv("X64SANDBOX_MODS", list);
        }
        else if (!a.startsWith('-') && sample.isEmpty()) sample = a;
    }

    MainWindow window;
    window.setAutoRun(autoRun);
    window.setNetResponsePath(netResponse);
    window.show();
    if (tabIndex >= 0) window.selectTab(tabIndex);
    if (!sample.isEmpty()) {
        QTimer::singleShot(0, &window, [&window, sample, breakAddress, decompileTarget] {
            window.openSample(sample);
            if (!breakAddress.isEmpty()) {
                bool ok = false;
                const quint64 address = breakAddress.toULongLong(&ok, 0);
                if (ok) window.addBreakpoint(address);
            }
            if (!decompileTarget.isEmpty()) {
                bool ok = false;
                const quint64 address = decompileTarget.toULongLong(&ok, 0);
                if (ok) window.decompileAddress(address);
            }
        });
    }
    if (apiMenuRow >= 0 && !screenshot.isEmpty()) {
        // QA helper: pop the API-call context menu and capture it, since a
        // child popup is not part of the main window's grab.
        QTimer::singleShot(screenshotDelay, &window, [&window, screenshot, apiMenuRow] {
            QMenu* menu = window.buildApiMenu(apiMenuRow);
            if (!menu) { QApplication::quit(); return; }
            menu->popup(QCursor::pos());
            QMenu* sub = menu->findChild<QMenu*>();
            if (sub) sub->popup(menu->mapToGlobal(QPoint(menu->width() - 8, 24)));
            QTimer::singleShot(400, menu, [menu, sub, screenshot] {
                menu->grab().save(screenshot);
                if (sub) {
                    QString subPath = screenshot;
                    int dot = subPath.lastIndexOf('.');
                    subPath.insert(dot < 0 ? subPath.size() : dot, "_submenu");
                    sub->grab().save(subPath);
                    sub->close();
                }
                menu->close();
                menu->deleteLater();
                QApplication::quit();
            });
        });
    } else if (!screenshot.isEmpty()) {
        QTimer::singleShot(screenshotDelay, &window, [&window, screenshot] {
            window.grab().save(screenshot);
            QApplication::quit();
        });
    }
    if (!dumpAllPath.isEmpty()) {
        QTimer::singleShot(4000, &window, [&window, dumpAllPath, dumpAllMemory] {
            window.dumpAllDataTo(dumpAllPath, dumpAllMemory);
        });
        QTimer::singleShot(7000, qApp, &QCoreApplication::quit);
    }
    return app.exec();
}
