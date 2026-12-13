#include "gui/machine_worker.h"

#include "ida/analysis.h"
#include "ida/ghidra_client.h"
#include "ida/query.h"
#include "mods/mod_host.h"
#include "runtime/machine.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMetaObject>
#include <QTime>

#include <algorithm>
#include <cstring>
#include <functional>
#include <utility>

using namespace emu;

EmulatorWorker::EmulatorWorker(QObject* parent) : QObject(parent) {}

EmulatorWorker::~EmulatorWorker() = default;

void EmulatorWorker::log(const QString& level, const QString& text)
{
    QString stamp = QTime::currentTime().toString("HH:mm:ss.zzz");
    QString line = QString("[%1] [%2] %3").arg(stamp, level.toUpper(), text);
    consoleLines_ << line;
    while (consoleLines_.size() > 4000) consoleLines_.removeFirst();
    emit logMessage(level, text);
}

void EmulatorWorker::appendLog(const QString& level, const QString& text)
{
    log(level, text);
}

// Console-side pump for mod output. ui.notify payloads travel on their own
// queued signal; everything else keeps the historical "net" channel so the
// log ordering and colouring do not shift for existing notice producers.
void EmulatorWorker::drainModNotices()
{
    if (!machine_) return;
    static const std::string kUiNotify = "[mod] ui.notify";
    for (const std::string& n : machine_->takeNotices()) {
        QString text = QString::fromStdString(n);
        if (n.rfind(kUiNotify, 0) == 0) emit modNotice(text);
        else log("net", text);
    }
}

void EmulatorWorker::initialize()
{
    if (initialized_) return;
    initialized_ = true;
    timer_ = new QTimer(this);
    timer_->setTimerType(Qt::PreciseTimer);
    timer_->setInterval(15);
    connect(timer_, &QTimer::timeout, this, &EmulatorWorker::onTick);
    timer_->start();
}

void EmulatorWorker::loadFile(const QString& path)
{
    running_ = false;
    lastLoadPath_ = path;
    unimplementedSeen_.clear();
    log("info", "loading sample: " + path);
    machine_ = std::make_unique<Machine>();
    std::string err;
    if (!machine_->load(path.toStdString(), err)) {
        log("error", "load failed: " + QString::fromStdString(err));
        machine_.reset();
        emit loadFailed(QString::fromStdString(err));
        emit stateChanged(false);
        return;
    }
    log("ok", QString("image mapped: base 0x%1  entry 0x%2  size 0x%3  imports %4  TLS callbacks %5")
                 .arg(machine_->imageBase(), 0, 16)
                 .arg(machine_->entryPoint(), 0, 16)
                 .arg(machine_->image().sizeOfImage, 0, 16)
                 .arg(machine_->image().imports.size())
                 .arg(machine_->image().tlsCallbacks.size()));
    if (machine_->managed()) {
        log("info", QString("managed CLR image: %1")
                        .arg(QString::fromStdString(machine_->managedInfo())));
    }
    installBreakpointCheck();
    emit sampleLoaded(path, machine_->imageBase(), machine_->entryPoint(),
                      machine_->image().sizeOfImage);
    emit loaded(QString("%1  |  base 0x%2  |  entry 0x%3")
                    .arg(path)
                    .arg(machine_->imageBase(), 0, 16)
                    .arg(machine_->entryPoint(), 0, 16));
    emit stateChanged(false);
    emitSnapshot();
    requestFileList();
    requestStrings();
    lastStringsMs_ = QDateTime::currentMSecsSinceEpoch();
    lastApiMs_ = lastTraceMs_ = lastSnapshotMs_ = 0;
}

void EmulatorWorker::setRunning(bool running)
{
    if (!machine_ || machine_->faulted() || machine_->finished()) {
        running_ = false;
        emit stateChanged(false);
        return;
    }
    bool was = running_;
    running_ = running;
    if (running_ && machine_->breakHit()) {
        // Resume from a breakpoint by executing the parked instruction with the
        // predicate lifted, so continuation never re-traps on the same address.
        runIgnoringBreakpoints(1);
    }
    machine_->clearBreakHit();
    if (was != running_) log("info", running_ ? "execution resumed" : "execution paused");
    emit stateChanged(running_);
}

void EmulatorWorker::setBreakpoints(const QVector<quint64>& addresses)
{
    breakpoints_.clear();
    for (quint64 address : addresses)
        if (address) breakpoints_.insert(address);
    installBreakpointCheck();
    log("info", QString("breakpoints armed: %1").arg(breakpoints_.size()));
}

void EmulatorWorker::setSpeedPercent(int percent)
{
    speedPercent_ = std::clamp(percent, 5, 800);
    log("info", QString("emulation speed: %1%").arg(speedPercent_));
}

void EmulatorWorker::setInstructionLimit(quint64 limit)
{
    if (instructionLimit_ == limit) return;
    instructionLimit_ = limit;
    log("info", limit ? QString("instruction limit: %1").arg(limit)
                        : QString("instruction limit: unlimited"));
}

void EmulatorWorker::setAnalysisData(const QJsonObject& analysis)
{
    analysisData_ = analysis;
}

void EmulatorWorker::installBreakpointCheck()
{
    if (!machine_) return;
    if (breakpoints_.isEmpty()) {
        machine_->setBreakpointCheck(nullptr);
        return;
    }
    machine_->setBreakpointCheck([this](quint64 rip) {
        return breakpoints_.contains(rip);
    });
}

void EmulatorWorker::runIgnoringBreakpoints(int count)
{
    if (!machine_) return;
    if (instructionLimit_) {
        const quint64 done = machine_->cpu().instructions();
        if (done >= instructionLimit_) return;
        count = (int)std::min<quint64>((quint64)std::max(1, count), instructionLimit_ - done);
    }
    machine_->clearBreakHit();
    machine_->setBreakpointCheck(nullptr);
    machine_->runSlice(std::max(1, count));
    installBreakpointCheck();
}

void EmulatorWorker::stepOnce()
{
    if (!machine_ || running_) return;
    if (machine_->faulted() || machine_->finished()) return;
    runIgnoringBreakpoints(1);
    pumpMachine();
}

void EmulatorWorker::requestSnapshot()
{
    emitSnapshot();
}


namespace {

// How far to chase pointers inside a dumped argument. Two levels covers the
// common shape: a struct that holds pointers to its own buffers.
constexpr int kApiDumpDepth = 2;
constexpr quint64 kApiDumpChunk = 0x10000; // bytes resolved per pointer
constexpr int kApiDumpPreview = 256;       // bytes shown inline in the report

QString hexq(quint64 v)
{
    return QString("0x%1").arg(v, 16, 16, QChar('0'));
}

quint64 readableRun(emu::Machine& m, quint64 addr)
{
    quint64 n = 0;
    while (n < kApiDumpChunk && (m.memory().perm_at(addr + n) & emu::PERM_READ)) n++;
    return n;
}

QByteArray readGuest(emu::Machine& m, quint64 addr, quint64 len)
{
    QByteArray out;
    if (!len) return out;
    out.resize((int)len);
    if (!m.memory().read(addr, out.data(), (size_t)len)) out.clear();
    return out;
}

void appendHexDump(QByteArray& text, quint64 base, const QByteArray& data, int limit)
{
    int n = std::min<int>(limit, data.size());
    for (int off = 0; off < n; off += 16) {
        text += QString("    %1  ").arg(hexq(base + (quint64)off)).toUtf8();
        QString hex, ascii;
        for (int i = 0; i < 16; i++) {
            if (off + i < n) {
                unsigned char c = (unsigned char)data[off + i];
                hex += QString("%1 ").arg(c, 2, 16, QChar('0')).toUpper();
                ascii += (c >= 0x20 && c < 0x7F) ? QChar(c) : QChar('.');
            } else {
                hex += "   ";
                ascii += ' ';
            }
        }
        text += hex.toUtf8();
        text += " |";
        text += ascii.toUtf8();
        text += "|\n";
    }
    if (data.size() > n) text += QString("    ... %1 more bytes\n").arg(data.size() - n).toUtf8();
}

QString printableHint(const QByteArray& data)
{
    QString text;
    bool ok = true;
    for (char ch : data) {
        unsigned char c = (unsigned char)ch;
        if (c == 0) break;
        if (c < 0x20 || c >= 0x7F) { ok = false; break; }
        text += QChar(c);
    }
    if (ok && text.size() >= 3) return "\"" + text + "\"";
    return {};
}

} // namespace

QString EmulatorWorker::describeApiCall(quint64 seq)
{
    QJsonArray arr;
    if (!machine_) return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));

    std::vector<emu::ApiArgInfo> args;
    if (!machine_->apiCallArgs(seq, args))
        return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));

    for (const emu::ApiArgInfo& a : args) {
        QJsonObject o;
        o["name"] = QString::fromLatin1(a.name ? a.name : "");
        o["kind"] = QString::fromLatin1(emu::arg_kind_name(a.kind));
        o["value"] = hexq(a.value);
        o["target"] = a.target ? hexq(a.target) : QString();
        o["size"] = (double)a.size;
        if (a.target && a.size) {
            QString hint = printableHint(
                readGuest(*machine_, a.target, std::min<quint64>((quint64)a.size, 64)));
            if (!hint.isEmpty()) o["hint"] = hint;
        }
        arr.append(o);
    }
    return QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact));
}

void EmulatorWorker::dumpApiCall(quint64 seq, const QString& path, int argIndex,
                                 bool includeBinary)
{
    auto fail = [&](const QString& why) {
        lastApiDumpMessage_.clear();
        lastApiDumpError_ = why;
        emit apiDumpReady(path, false, why);
    };
    if (!machine_) return fail("no sample loaded");
    emu::ApiCallRecord rec;
    if (!machine_->apiCallBySeq(seq, rec)) return fail("call is no longer in the log");
    std::vector<emu::ApiArgInfo> args;
    if (!machine_->apiCallArgs(seq, args)) return fail("no captured arguments for this call");

    QFileInfo info(path);
    QDir dir = info.absoluteDir();
    const QString stem = info.completeBaseName();

    QByteArray report;
    report += "; x64sandbox API call dump\n";
    report += QString("; sample     : %1\n").arg(QString::fromStdString(machine_->samplePath())).toUtf8();
    report += QString("; seq        : %1   tick %2   tid %3\n")
                  .arg(rec.seq).arg(rec.tick).arg(rec.threadId).toUtf8();
    report += QString("; call       : %1!%2\n")
                  .arg(QString::fromStdString(rec.module),
                       QString::fromStdString(rec.name)).toUtf8();
    report += QString("; args       : %1\n").arg(QString::fromStdString(rec.args)).toUtf8();
    report += QString("; return     : %1\n\n").arg(QString::fromStdString(rec.resultText)).toUtf8();

    int written = 0;
    int failures = 0;

    // Writes one resolved pointer to a .bin and appends an inline preview.
    // std::function so the node can recurse into itself.
    std::function<void(const emu::ApiArgInfo&, quint64, quint64, int, int, int)> dumpNode;
    dumpNode = [&](const emu::ApiArgInfo& a, quint64 addr, quint64 size,
                   int index, int depth, int ordinal) -> void {
        quint64 run = readableRun(*machine_, addr);
        // An argument with no declared length still gets a bounded peek, so a
        // stack pointer cannot drag the whole stack into a .bin.
        quint64 len = size ? std::min<quint64>(size, run ? run : size)
                           : std::min<quint64>(run, 0x1000);
        len = std::min<quint64>(len, kApiDumpChunk);
        QByteArray data = readGuest(*machine_, addr, len);
        if (data.isEmpty()) { failures++; return; }

        if (includeBinary) {
            QString file = depth == 0
                ? QString("%1_arg%2.bin").arg(stem).arg(index)
                : QString("%1_arg%2_%3.bin").arg(stem).arg(index).arg(ordinal);
            QFile out(dir.filePath(file));
            if (!out.open(QIODevice::WriteOnly)) {
                report += QString("    ! cannot write %1: %2\n").arg(file, out.errorString()).toUtf8();
                failures++;
                return;
            }
            out.write(data);
            out.close();
            written++;
            report += QString("    -> %1 (%2 bytes)\n")
                          .arg(dir.filePath(file)).arg(data.size()).toUtf8();
        }
        appendHexDump(report, addr, data, kApiDumpPreview);

        if (depth + 1 >= kApiDumpDepth || data.size() < 8) return;
        // Follow pointer-looking words inside the object. Alignment and a
        // canonical-address window keep stray ASCII and length fields out.
        int followed = 0;
        int words = std::min<int>(data.size() / 8, 64);
        for (int w = 0; w < words && followed < 4; w++) {
            quint64 v = 0;
            std::memcpy(&v, data.constData() + w * 8, 8);
            if (v < 0x10000 || v >= 0x7FFF00000000ull) continue;
            if (v & 7) continue;
            if (readableRun(*machine_, v) < 32) continue;
            report += QString("    [%1+0x%2] -> %3\n")
                          .arg(a.name ? a.name : "arg")
                          .arg(w * 8, 0, 16).arg(hexq(v)).toUtf8();
            dumpNode(a, v, 0x1000, index, depth + 1, ++followed);
        }
    };

    for (int i = 0; i < (int)args.size(); i++) {
        if (argIndex >= 0 && i != argIndex) continue;
        const emu::ApiArgInfo& a = args[i];
        report += QString("[arg%1] %2  kind=%3  value=%4")
                      .arg(i)
                      .arg(QString::fromLatin1(a.name ? a.name : ""),
                           QString::fromLatin1(emu::arg_kind_name(a.kind)),
                           hexq(a.value)).toUtf8();
        if (a.target) {
            QString shown = a.size > kApiDumpChunk
                                ? QString("0x%1 (clamped to 0x%2)").arg(a.size, 0, 16).arg(kApiDumpChunk, 0, 16)
                                : QString::number(a.size);
            report += QString("  target=%1  size=%2").arg(hexq(a.target), shown).toUtf8();
        }
        report += "\n";
        if (!a.target) {
            report += "    (not a pointer)\n\n";
            continue;
        }
        QByteArray head = readGuest(*machine_, a.target,
                                    std::min<quint64>((quint64)a.size, 96));
        QString hint = printableHint(head);
        if (!hint.isEmpty()) report += "    " + hint.toUtf8() + "\n";
        dumpNode(a, a.target, a.size, i, 0, 0);
        report += "\n";
    }

    QFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        lastApiDumpMessage_.clear();
        lastApiDumpError_ = f.errorString();
        emit apiDumpReady(path, false, f.errorString());
        return;
    }
    f.write(report);
    f.close();

    QString msg = QString("dumped %1 argument(s), %2 binary file(s)").arg(args.size()).arg(written);
    if (failures) msg += QString(", %1 unreadable").arg(failures);
    log("ok", msg + " -> " + path);
    lastApiDumpMessage_ = msg;
    lastApiDumpError_.clear();
    emit apiDumpReady(path, true, msg);
}

void EmulatorWorker::requestDump(const QString& path)
{
    if (!machine_) {
        emit memoryDumped(path, false, "no sample loaded");
        return;
    }
    std::string err;
    bool ok = machine_->dumpMemory(path.toStdString(), err);
    if (ok) log("ok", "memory dumped to " + path);
    else log("error", "memory dump failed: " + QString::fromStdString(err));
    emit memoryDumped(path, ok, QString::fromStdString(err));
}

void EmulatorWorker::requestStrings()
{
    if (!machine_) return;
    auto strings = machine_->scanStrings(30000);
    QVector<StringRecord> out;
    out.reserve((int)strings.size());
    for (auto& s : strings) {
        StringRecord r;
        r.addr = s.addr;
        r.text = QString::fromStdString(s.text);
        r.wide = s.wide;
        out.push_back(std::move(r));
    }
    lastStringsMs_ = QDateTime::currentMSecsSinceEpoch();
    emit stringsReady(out);
}

void EmulatorWorker::requestFileList()
{
    if (!machine_) return;
    auto files = machine_->env().listFiles();
    QVector<FileEntry> out;
    out.reserve((int)files.size());
    for (auto& f : files) {
        FileEntry e;
        e.path = QString::fromStdString(f.path);
        e.size = f.size;
        e.isDir = f.isDir;
        out.push_back(std::move(e));
    }
    emit fileListReady(out);
}

void EmulatorWorker::requestFileContent(const QString& path)
{
    if (!machine_) return;
    auto data = machine_->env().readFile(path.toStdString());
    if (!data) {
        emit fileContentReady(path, QByteArray());
        return;
    }
    emit fileContentReady(
        path, QByteArray((const char*)data->data(), (int)data->size()));
}

void EmulatorWorker::writeSandboxFile(const QString& path, const QByteArray& data)
{
    if (!machine_) return;
    std::string p = machine_->env().normalizePath(path.toStdString());
    std::vector<u8> bytes((const u8*)data.constData(),
                          (const u8*)data.constData() + data.size());
    bool ok = machine_->env().writeFile(p, bytes);
    log(ok ? "ok" : "error",
        ok ? "sandbox file written: " + QString::fromStdString(p)
           : "sandbox write failed: " + QString::fromStdString(p));
    emit sandboxWriteDone(ok, ok ? QString() : "write failed");
    requestFileList();
}

void EmulatorWorker::setNetworkResponseFile(const QString& path)
{
    if (!machine_ || path.isEmpty()) return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        emit logMessage("error", "cannot read network response " + path);
        return;
    }
    QByteArray data = f.readAll();
    std::vector<emu::u8> bytes((const emu::u8*)data.constData(),
                               (const emu::u8*)data.constData() + data.size());
    if (!machine_->env().writeFile("C:\\sandbox\\net_response.bin", bytes)) {
        emit logMessage("error", "failed to install network response");
        return;
    }
    emit logMessage("net", QString("network response armed: %1 (%2 bytes)")
                               .arg(QFileInfo(path).fileName())
                               .arg(data.size()));
}

void EmulatorWorker::deleteSandboxFile(const QString& path)
{
    if (!machine_) return;
    bool ok = machine_->env().deleteFile(path.toStdString());
    if (!ok) ok = machine_->env().removeDirectory(path.toStdString());
    log(ok ? "ok" : "error",
        ok ? "sandbox entry deleted: " + path : "sandbox delete failed: " + path);
    emit sandboxWriteDone(ok, ok ? QString() : "delete failed");
    requestFileList();
}

void EmulatorWorker::createSandboxDir(const QString& path)
{
    if (!machine_) return;
    bool ok = machine_->env().createDirectory(path.toStdString());
    log(ok ? "ok" : "error",
        ok ? "sandbox directory created: " + path : "sandbox mkdir failed: " + path);
    emit sandboxWriteDone(ok, ok ? QString() : "mkdir failed");
    requestFileList();
}

void EmulatorWorker::requestMemoryRead(quint64 addr, int len)
{
    if (!machine_) return;
    len = std::clamp(len, 1, 65536);
    QByteArray data(len, '\0');
    size_t got = 0;
    for (; got < (size_t)len; got++)
        if (!machine_->memory().read(addr + got, data.data() + got, 1)) break;
    data.resize((int)got);
    emit memoryReadReady(addr, data);
}

QVector<MemoryRegionInfo> EmulatorWorker::memoryRegions() const
{
    QVector<MemoryRegionInfo> out;
    if (!machine_) return out;

    auto pages = machine_->memory().pages();
    std::sort(pages.begin(), pages.end(),
              [](const std::pair<emu::u64, emu::u8>& a,
                 const std::pair<emu::u64, emu::u8>& b) {
                  return a.first < b.first;
              });

    auto winProtect = [](emu::u8 perm) -> quint64 {
        const bool r = (perm & emu::PERM_READ) != 0;
        const bool w = (perm & emu::PERM_WRITE) != 0;
        const bool x = (perm & emu::PERM_EXEC) != 0;
        if (x && w) return 0x40; // PAGE_EXECUTE_READWRITE
        if (x && r) return 0x20; // PAGE_EXECUTE_READ
        if (x) return 0x10;      // PAGE_EXECUTE
        if (w) return 0x04;      // PAGE_READWRITE
        if (r) return 0x02;      // PAGE_READONLY
        return 0x01;             // PAGE_NOACCESS
    };

    bool open = false;
    quint64 start = 0;
    quint64 size = 0;
    emu::u8 perm = 0;
    for (const auto& page : pages) {
        // Memory::pages() keys are page-aligned byte addresses already.
        const quint64 addr = page.first;
        if (open && page.second == perm && addr == start + size) {
            size += emu::PAGE_SIZE;
            continue;
        }
        if (open) {
            MemoryRegionInfo region;
            region.base = start;
            region.size = size;
            region.protect = winProtect(perm);
            region.executable = (perm & emu::PERM_EXEC) != 0;
            out.push_back(region);
        }
        open = true;
        start = addr;
        size = emu::PAGE_SIZE;
        perm = page.second;
    }
    if (open) {
        MemoryRegionInfo region;
        region.base = start;
        region.size = size;
        region.protect = winProtect(perm);
        region.executable = (perm & emu::PERM_EXEC) != 0;
        out.push_back(region);
    }
    return out;
}

void EmulatorWorker::requestMemoryMap()
{
    emit memoryMapReady(memoryRegions());
}


static QJsonObject mcpErr(const QString& e)
{
    return QJsonObject{{"ok", false}, {"error", e}};
}

static QJsonObject mcpOk(QJsonObject o = QJsonObject())
{
    o["ok"] = true;
    return o;
}

static QString mcpHex(quint64 v)
{
    return "0x" + QString::number(v, 16).rightJustified(16, '0');
}

static QString mcpStr(const QJsonObject& o, const char* key, const QString& def = {})
{
    QJsonValue v = o.value(key);
    return v.isString() ? v.toString() : def;
}

// Lua mods live beside the sample, under luas/. The mod host may have been
// pointed elsewhere by --mods-dir; the MCP tools follow the sample directory
// because that is what the tool descriptions promise.
static QString modsRootDir(const emu::Machine& m)
{
    return QFileInfo(QString::fromStdString(m.samplePath())).absolutePath() + "/luas";
}

// Rejects absolute paths, ".." components and anything that cleans to a path
// outside the luas root. Every component is checked, so a name like "a..b.lua"
// still passes while "../escape.lua" does not.
static bool safeModPath(const QString& root, const QString& rel, QString& out,
                        QString& err)
{
    if (rel.isEmpty()) {
        err = "path is required";
        return false;
    }
    if (QDir::isAbsolutePath(rel)) {
        err = "absolute paths are not allowed";
        return false;
    }
    for (const QString& part : rel.split('/')) {
        if (part == "..") {
            err = "path escapes the luas directory";
            return false;
        }
    }
    const QString canonRoot = QDir::cleanPath(QDir(root).absolutePath());
    const QString canon = QDir::cleanPath(QDir(root).absoluteFilePath(rel));
    if (canon != canonRoot && !canon.startsWith(canonRoot + '/')) {
        err = "path escapes the luas directory";
        return false;
    }
    out = canon;
    return true;
}

static QJsonArray modNamesJson(const emu::mods::ModHost& host)
{
    QJsonArray names;
    for (const std::string& n : host.names())
        names.append(QString::fromStdString(n));
    return names;
}

static qint64 mcpInt(const QJsonObject& o, const char* key, qint64 def = 0)
{
    QJsonValue v = o.value(key);
    if (v.isDouble()) return (qint64)v.toDouble();
    if (v.isString()) {
        bool ok = false;
        qint64 n = v.toString().toLongLong(&ok, 0);
        if (ok) return n;
    }
    return def;
}

static quint64 mcpAddr(const QJsonObject& o, const char* key, quint64 def = 0)
{
    QJsonValue v = o.value(key);
    if (v.isDouble()) return (quint64)v.toDouble();
    if (v.isString()) {
        bool ok = false;
        quint64 n = v.toString().toULongLong(&ok, 0);
        if (ok) return n;
    }
    return def;
}

static bool mcpBool(const QJsonObject& o, const char* key, bool def = false)
{
    QJsonValue v = o.value(key);
    if (v.isBool()) return v.toBool();
    if (v.isDouble()) return v.toDouble() != 0;
    if (v.isString()) return v.toString() == "true" || v.toString() == "1";
    return def;
}

static QString bytesToHex(const QByteArray& b)
{
    return QString::fromLatin1(b.toHex());
}

static QByteArray hexToBytes(const QString& h)
{
    QString s = h;
    s.remove(' ');
    s.remove('\n');
    s.remove('\r');
    if (s.startsWith("0x", Qt::CaseInsensitive)) s = s.mid(2);
    return QByteArray::fromHex(s.toLatin1());
}

static QString printableAscii(const QByteArray& data)
{
    QString out;
    for (unsigned char c : data) {
        if (c == 0) break;
        if ((c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t')
            out += QChar(c);
        else
            return {};
    }
    if (out.size() < 3) return {};
    return out;
}

static const char* handleTypeName(emu::HandleInfo::Type type)
{
    switch (type) {
    case emu::HandleInfo::File: return "file";
    case emu::HandleInfo::Find: return "find";
    case emu::HandleInfo::Process: return "process";
    case emu::HandleInfo::Thread: return "thread";
    case emu::HandleInfo::Event: return "event";
    case emu::HandleInfo::Mutex: return "mutex";
    case emu::HandleInfo::RegistryKey: return "registry_key";
    case emu::HandleInfo::Socket: return "socket";
    case emu::HandleInfo::Internet: return "internet";
    case emu::HandleInfo::Token: return "token";
    case emu::HandleInfo::Heap: return "heap";
    case emu::HandleInfo::Section: return "section";
    default: return "other";
    }
}

static QJsonObject registersJson(const emu::Registers& regs)
{
    static const char* names[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                    "r8","r9","r10","r11","r12","r13","r14","r15"};
    QJsonObject o;
    QJsonObject gpr;
    for (int i = 0; i < 16; i++) gpr[names[i]] = mcpHex(regs.gpr[i]);
    o["gpr"] = gpr;
    o["rip"] = mcpHex(regs.rip);
    o["rflags"] = mcpHex(regs.rflags);
    o["fs_base"] = mcpHex(regs.fsbase);
    o["gs_base"] = mcpHex(regs.gsbase);
    o["mxcsr"] = mcpHex(regs.mxcsr);
    o["x87_top"] = regs.x87Top;
    o["x87_control"] = mcpHex(regs.fpuControl);
    QJsonArray x87;
    for (int i = 0; i < 8; i++) x87.append(mcpHex(regs.x87[i].u));
    o["x87"] = x87;
    QJsonArray xmm;
    for (int i = 0; i < 16; i++) {
        QJsonObject x;
        x["lo"] = mcpHex(regs.xmm[i].lo);
        x["hi"] = mcpHex(regs.xmm[i].hi);
        x["upper_lo"] = mcpHex(regs.xmm[i].upperLo);
        x["upper_hi"] = mcpHex(regs.xmm[i].upperHi);
        xmm.append(x);
    }
    o["xmm"] = xmm;
    return o;
}

static QJsonObject flagsJson(quint64 flags)
{
    return QJsonObject{
        {"cf", (flags & 1) != 0}, {"pf", (flags & 4) != 0},
        {"af", (flags & 16) != 0}, {"zf", (flags & 64) != 0},
        {"sf", (flags & 128) != 0}, {"tf", (flags & 256) != 0},
        {"if", (flags & 512) != 0}, {"df", (flags & 1024) != 0},
        {"of", (flags & 2048) != 0},
    };
}

QJsonObject EmulatorWorker::dumpAllDataJson(bool includeMemory) const
{
    QJsonObject root;
    root["schema"] = "x64sandbox.dump.v1";
    root["generated"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    root["loaded"] = machine_ != nullptr;
    if (!machine_) return root;

    const emu::MachineSnapshot snap = machine_->snapshot();
    const emu::PeImage& image = machine_->image();
    root["arch"] = machine_->is64() ? "x64" : "x86";

    QJsonObject sample;
    sample["host_path"] = QString::fromStdString(machine_->samplePath());
    sample["windows_path"] = QString::fromStdString(machine_->sampleWindowsPath());
    sample["command_line"] = QString::fromStdString(machine_->commandLine());
    sample["image_base"] = mcpHex(machine_->imageBase());
    sample["entry_point"] = mcpHex(machine_->entryPoint());
    sample["peb"] = mcpHex(machine_->peb());
    sample["pid"] = (int)machine_->processId();
    sample["size"] = (double)image.data.size();
    sample["sha256"] = QString::fromLatin1(
        QCryptographicHash::hash(QByteArray((const char*)image.data.data(), (int)image.data.size()),
                                 QCryptographicHash::Sha256).toHex());
    sample["md5"] = QString::fromLatin1(
        QCryptographicHash::hash(QByteArray((const char*)image.data.data(), (int)image.data.size()),
                                 QCryptographicHash::Md5).toHex());
    sample["file_base64"] = QString::fromLatin1(
        QByteArray((const char*)image.data.data(), (int)image.data.size()).toBase64());
    sample["command_line_source"] = "host loader";
    sample["managed"] = machine_->managed();
    if (machine_->managed()) {
        sample["clr_entry_token"] = mcpHex(image.clrEntryToken);
        sample["clr_flags"] = mcpHex(image.clrFlags);
        sample["metadata_rva"] = mcpHex(image.metadataRva);
        sample["metadata_size"] = (double)image.metadataSize;
        sample["clr_version"] = QString::fromStdString(image.clrVersion);
    }
    root["sample"] = sample;
    if (machine_->managedRuntime()) {
        QJsonParseError perr{};
        QJsonDocument doc = QJsonDocument::fromJson(
            QByteArray::fromStdString(machine_->managedStateJson()), &perr);
        root["managed"] = perr.error == QJsonParseError::NoError ? doc.object()
                                                                 : QJsonObject{};
        root["managed_report"] = QString::fromStdString(machine_->managedReportText());
    }

    QJsonObject machine;
    machine["running"] = running_;
    machine["faulted"] = snap.faulted;
    machine["finished"] = snap.finished;
    machine["error"] = QString::fromStdString(snap.error);
    machine["exit_code"] = (int)machine_->exitCode();
    machine["instructions"] = (double)snap.instructions;
    machine["tick_ms"] = (double)snap.tickMs;
    machine["tsc"] = mcpHex(snap.tsc);
    machine["active_thread_id"] = (int)snap.activeThreadId;
    machine["thread_count"] = (int)snap.threadCount;
    machine["process_id"] = (int)snap.processId;
    machine["registers"] = registersJson(machine_->cpu().r);
    machine["flags"] = flagsJson(machine_->cpu().r.rflags);
    QJsonArray threadSummary;
    for (const std::string& line : snap.threadSummary)
        threadSummary.append(QString::fromStdString(line));
    machine["thread_summary"] = threadSummary;
    root["machine"] = machine;

    QJsonArray threads;
    for (const emu::GuestThread& t : machine_->threadsSnapshot()) {
        QJsonObject o;
        o["id"] = (int)t.id;
        o["handle"] = mcpHex(t.handle);
        o["teb"] = mcpHex(t.teb);
        o["stack_base"] = mcpHex(t.stackBase);
        o["stack_size"] = (double)t.stackSize;
        o["start_routine"] = mcpHex(t.startRoutine);
        o["start_parameter"] = mcpHex(t.startParam);
        o["alive"] = t.alive;
        o["sleeping"] = t.sleeping;
        o["main"] = t.main;
        o["wake_tick"] = (double)t.wakeTick;
        o["wait_handle"] = mcpHex(t.waitHandle);
        o["exit_code"] = (int)t.exitCode;
        o["name"] = QString::fromStdString(t.name);
        o["registers"] = registersJson(t.regs);
        threads.append(o);
    }
    root["threads"] = threads;

    QJsonArray modules;
    for (const emu::Machine::ModuleInfo& m : machine_->modulesSnapshot()) {
        QJsonObject o;
        o["name"] = QString::fromStdString(m.name);
        o["path"] = QString::fromStdString(m.path);
        o["base"] = mcpHex(m.base);
        o["size"] = (double)m.size;
        o["entry_point"] = mcpHex(m.entryPoint);
        o["exports"] = (double)m.exports;
        modules.append(o);
    }
    root["modules"] = modules;

    QJsonArray regions;
    quint64 mappedBytes = 0;
    QJsonArray allocations;
    for (const auto& kv : machine_->allocationsSnapshot()) {
        QJsonObject o;
        o["base"] = mcpHex(kv.first);
        o["size"] = (double)kv.second;
        allocations.append(o);
    }
    root["allocations"] = allocations;
    for (const MemoryRegionInfo& r : memoryRegions()) {
        mappedBytes += r.size;
        QJsonObject o;
        o["base"] = mcpHex(r.base);
        o["size"] = (double)r.size;
        o["protect"] = mcpHex(r.protect);
        o["executable"] = r.executable;
        if (includeMemory && r.size <= (quint64)64 * 1024 * 1024) {
            QByteArray bytes((int)r.size, '\0');
            if (machine_->memory().read(r.base, bytes.data(), (size_t)r.size))
                o["bytes_base64"] = QString::fromLatin1(bytes.toBase64());
            else
                o["bytes_error"] = "read failed";
        }
        regions.append(o);
    }
    root["memory"] = QJsonObject{
        {"regions", regions},
        {"mapped_bytes", (double)mappedBytes},
        {"include_bytes", includeMemory},
    };

    QJsonArray strings;
    for (const emu::MemoryString& s : machine_->scanStrings(100000)) {
        QJsonObject o;
        o["address"] = mcpHex(s.addr);
        o["type"] = s.wide ? "utf16" : "ascii";
        o["text"] = QString::fromStdString(s.text);
        strings.append(o);
    }
    root["strings"] = strings;

    QJsonArray apiCalls;
    for (const emu::ApiCallRecord& call : machine_->allApiCalls()) {
        QJsonObject o;
        o["seq"] = (double)call.seq;
        o["tick"] = (double)call.tick;
        o["thread_id"] = (int)call.threadId;
        o["rip"] = mcpHex(call.rip);
        o["module"] = QString::fromStdString(call.module);
        o["name"] = QString::fromStdString(call.name);
        o["args"] = QString::fromStdString(call.args);
        o["return_text"] = QString::fromStdString(call.resultText);
        o["return_value"] = mcpHex(call.result);
        o["unimplemented"] = call.unimplemented;
        QJsonArray raw;
        for (u64 value : call.rawArgs) raw.append(mcpHex(value));
        o["raw_args"] = raw;
        apiCalls.append(o);
    }
    root["api_calls"] = apiCalls;
    root["api_call_count"] = apiCalls.size();

    QJsonArray trace;
    for (const emu::TraceEntry& t : machine_->traceSnapshot()) {
        QJsonObject o;
        o["seq"] = (double)t.seq;
        o["rip"] = mcpHex(t.rip);
        o["text"] = QString::fromStdString(t.text);
        o["bytes"] = QString::fromLatin1(
            QByteArray((const char*)t.bytes, std::clamp(t.len, 0, 16)).toHex());
        trace.append(o);
    }
    root["trace"] = trace;

    QJsonObject pe;
    pe["is64"] = image.is64;
    pe["machine"] = (int)image.machine;
    pe["timestamp"] = (double)image.timestamp;
    pe["preferred_base"] = mcpHex(image.preferredBase);
    pe["image_base"] = mcpHex(image.imageBase);
    pe["entry_rva"] = mcpHex(image.entryPointRva);
    pe["size_of_image"] = (double)image.sizeOfImage;
    pe["size_of_headers"] = (double)image.sizeOfHeaders;
    pe["subsystem"] = (int)image.subsystem;
    pe["dll_characteristics"] = mcpHex(image.dllCharacteristics);
    pe["checksum"] = mcpHex(image.checksum);
    pe["is_dll"] = image.isDll;
    pe["has_relocations"] = image.hasRelocations;
    pe["reloc_rva"] = mcpHex(image.relocRva);
    pe["reloc_size"] = (double)image.relocSize;
    pe["stack_reserve"] = (double)image.stackReserve;
    pe["stack_commit"] = (double)image.stackCommit;
    pe["tls_directory_rva"] = mcpHex(image.tlsDirectoryRva);
    QJsonArray sections;
    for (const emu::PeSection& s : image.sections) {
        QJsonObject o;
        o["name"] = QString::fromStdString(s.name);
        o["rva"] = mcpHex(s.rva);
        o["virtual_size"] = (double)s.virtualSize;
        o["raw_size"] = (double)s.rawSize;
        o["raw_pointer"] = mcpHex(s.rawPtr);
        o["characteristics"] = mcpHex(s.characteristics);
        sections.append(o);
    }
    pe["sections"] = sections;
    QJsonArray imports;
    const int ptrSize = image.is64 ? 8 : 4;
    for (const emu::PeImport& imp : image.imports) {
        QJsonObject o;
        o["module"] = QString::fromStdString(imp.module);
        o["name"] = QString::fromStdString(imp.name);
        o["ordinal"] = (int)imp.ordinal;
        o["iat_rva"] = mcpHex(imp.iatRva);
        u64 iatValue = 0;
        machine_->memory().read(image.imageBase + imp.iatRva, &iatValue, (size_t)ptrSize);
        o["iat_value"] = mcpHex(iatValue);
        imports.append(o);
    }
    pe["imports"] = imports;
    QJsonArray exports;
    for (const emu::PeExport& ex : image.exports) {
        QJsonObject o;
        o["name"] = QString::fromStdString(ex.name);
        o["ordinal"] = (int)ex.ordinal;
        o["rva"] = mcpHex(ex.rva);
        o["forwarded"] = ex.forwarded;
        o["forward"] = QString::fromStdString(ex.forward);
        exports.append(o);
    }
    pe["exports"] = exports;
    QJsonArray tls;
    for (u64 cb : image.tlsCallbacks) tls.append(mcpHex(cb));
    pe["tls_callbacks"] = tls;
    root["pe"] = pe;

    QJsonObject env;
    env["current_dir"] = QString::fromStdString(machine_->env().currentDir());
    env["last_error"] = (int)machine_->env().lastError();
    QJsonArray files;
    for (const emu::VFileInfo& f : machine_->env().listFiles()) {
        QJsonObject o;
        o["path"] = QString::fromStdString(f.path);
        o["size"] = (double)f.size;
        o["is_dir"] = f.isDir;
        o["attributes"] = mcpHex(f.attributes);
        o["timestamp"] = (double)f.timestamp;
        if (!f.isDir) {
            auto data = machine_->env().readFile(f.path);
            if (data) {
                QByteArray bytes((const char*)data->data(), (int)data->size());
                o["base64"] = QString::fromLatin1(bytes.toBase64());
                QString text = printableAscii(bytes);
                if (!text.isEmpty()) o["text"] = text;
            }
        }
        files.append(o);
    }
    env["files"] = files;

    QJsonObject registry;
    for (const auto& kv : machine_->env().registrySnapshot()) {
        QJsonArray values;
        for (const auto& v : kv.second) {
            QJsonObject o;
            o["name"] = QString::fromStdString(v.first);
            o["type"] = (int)v.second.type;
            QByteArray bytes((const char*)v.second.data.data(), (int)v.second.data.size());
            o["data"] = QString::fromStdString(v.second.data);
            o["base64"] = QString::fromLatin1(bytes.toBase64());
            values.append(o);
        }
        registry[QString::fromStdString(kv.first)] = values;
    }
    env["registry"] = registry;

    QJsonArray handles;
    for (const auto& kv : machine_->env().handlesSnapshot()) {
        const emu::HandleInfo& h = kv.second;
        QJsonObject o;
        o["handle"] = mcpHex(kv.first);
        o["type"] = handleTypeName(h.type);
        o["description"] = QString::fromStdString(h.desc);
        o["path"] = QString::fromStdString(h.path);
        o["sub_key"] = QString::fromStdString(h.subKey);
        o["position"] = (double)h.pos;
        o["value"] = mcpHex(h.value);
        o["pid"] = (double)h.pid;
        o["tid"] = (double)h.tid;
        o["access"] = mcpHex(h.access);
        o["signalled"] = h.signalled;
        o["last_error"] = (int)h.lastError;
        QJsonArray findList;
        for (const std::string& s : h.findList) findList.append(QString::fromStdString(s));
        o["find_list"] = findList;
        o["find_index"] = (double)h.findIndex;
        handles.append(o);
    }
    env["handles"] = handles;
    root["environment"] = env;

    QJsonArray breakpoints;
    for (u64 address : breakpoints_) breakpoints.append(mcpHex(address));
    root["breakpoints"] = breakpoints;

    QJsonArray logs;
    for (const QString& line : consoleLines_) logs.append(line);
    root["console"] = logs;

    root["counts"] = QJsonObject{
        {"threads", (double)threads.size()},
        {"modules", (double)modules.size()},
        {"memory_regions", (double)regions.size()},
        {"strings", (double)strings.size()},
        {"api_calls", (double)apiCalls.size()},
        {"trace_entries", (double)trace.size()},
        {"files", (double)files.size()},
        {"handles", (double)handles.size()},
    };
    if (!analysisData_.isEmpty()) root["analysis"] = analysisData_;
    return root;
}

void EmulatorWorker::writeAllData(const QString& path, bool includeMemory,
                                  const QJsonObject& extras)
{
    QJsonObject root = dumpAllDataJson(includeMemory);
    for (auto it = extras.begin(); it != extras.end(); ++it)
        root[it.key()] = it.value();

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        const QString error = file.errorString();
        log("error", "full JSON dump failed: " + error);
        emit allDataDumped(path, false, error);
        return;
    }
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    const bool ok = file.write(bytes) == bytes.size();
    file.close();
    const QString message = ok
        ? QString("wrote %1 bytes (%2 API calls, %3 strings, %4 files)")
              .arg(bytes.size())
              .arg(root.value("counts").toObject().value("api_calls").toInt())
              .arg(root.value("counts").toObject().value("strings").toInt())
              .arg(root.value("counts").toObject().value("files").toInt())
        : QString("short write");
    log(ok ? "ok" : "error", "full JSON dump: " + message + " -> " + path);
    emit allDataDumped(path, ok, message);
}

QJsonObject EmulatorWorker::machineStateJson() const
{
    QJsonObject o;
    if (!machine_) {
        o["loaded"] = false;
        return o;
    }
    emu::MachineSnapshot s = machine_->snapshot();
    o["loaded"] = true;
    o["arch"] = machine_->is64() ? "x64" : "x86";
    o["sample"] = QString::fromStdString(machine_->sampleWindowsPath());
    o["host_path"] = QString::fromStdString(machine_->samplePath());
    o["image_base"] = mcpHex(machine_->imageBase());
    o["entry_point"] = mcpHex(machine_->entryPoint());
    o["peb"] = mcpHex(machine_->peb());
    o["pid"] = (int)s.processId;
    o["managed"] = machine_->managed();
    if (machine_->managed()) {
        o["managed_info"] = QString::fromStdString(machine_->managedInfo());
        QJsonParseError perr{};
        QJsonDocument doc = QJsonDocument::fromJson(
            QByteArray::fromStdString(machine_->managedStateJson()), &perr);
        o["managed_state"] = perr.error == QJsonParseError::NoError ? doc.object()
                                                                   : QJsonObject{};
    }
    o["active_thread"] = (int)s.activeThreadId;
    o["instructions"] = (double)s.instructions;
    o["tick_ms"] = (double)s.tickMs;
    o["tsc"] = mcpHex(s.tsc);
    o["running"] = running_;
    o["faulted"] = s.faulted;
    o["finished"] = s.finished;
    o["error"] = QString::fromStdString(s.error);
    o["exit_code"] = (int)machine_->exitCode();
    o["rip"] = mcpHex(s.rip);
    o["rflags"] = mcpHex(s.rflags);
    o["gs_base"] = mcpHex(s.gsbase);
    o["fs_base"] = mcpHex(s.fsbase);
    o["mxcsr"] = mcpHex(s.mxcsr);

    QJsonObject regs;
    static const char* names[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                    "r8","r9","r10","r11","r12","r13","r14","r15"};
    for (int i = 0; i < 16; i++) regs[names[i]] = mcpHex(s.gpr[i]);
    regs["rip"] = mcpHex(s.rip);
    regs["rflags"] = mcpHex(s.rflags);
    regs["gs_base"] = mcpHex(s.gsbase);
    regs["fs_base"] = mcpHex(s.fsbase);
    o["registers"] = regs;

    QJsonObject flags;
    flags["cf"] = (s.rflags & 1) != 0;
    flags["pf"] = (s.rflags & 4) != 0;
    flags["af"] = (s.rflags & 16) != 0;
    flags["zf"] = (s.rflags & 64) != 0;
    flags["sf"] = (s.rflags & 128) != 0;
    flags["tf"] = (s.rflags & 256) != 0;
    flags["if"] = (s.rflags & 512) != 0;
    flags["df"] = (s.rflags & 1024) != 0;
    flags["of"] = (s.rflags & 2048) != 0;
    o["flags"] = flags;

    QJsonArray threads;
    for (auto& line : s.threadSummary)
        threads.append(QString::fromStdString(line));
    o["threads"] = threads;
    return o;
}

std::shared_ptr<ida::Analysis> EmulatorWorker::ensureStaticAnalysis()
{
    if (!machine_) return {};
    QString path = QString::fromStdString(machine_->samplePath());
    if (path.isEmpty()) return {};
    path = QFileInfo(path).absoluteFilePath();
    const quint64 base = machine_->imageBase();
    if (!staticAnalysis_ || staticAnalysisPath_ != path || staticAnalysisBase_ != base) {
        staticAnalysis_ = ida::analyzeFile(path, base);
        staticAnalysisPath_ = path;
        staticAnalysisBase_ = base;
        if (staticAnalysis_ && !staticAnalysis_->valid)
            log("warn", "static analysis produced no decodable instructions");
    }
    return staticAnalysis_;
}

QJsonObject EmulatorWorker::staticTool(const QString& tool, const QJsonObject& args)
{
    const auto analysis = ensureStaticAnalysis();
    if (!analysis) return mcpErr("static analysis unavailable for the current sample");
    if (tool == "static_functions") return ida::functionsQuery(*analysis, args);
    if (tool == "static_disassembly") return ida::disassemblyQuery(*analysis, args);
    if (tool == "xrefs") return ida::xrefsQuery(*analysis, args);
    if (tool == "imports") return ida::importsQuery(*analysis, args);
    return mcpErr("unknown static tool: " + tool);
}

QJsonObject EmulatorWorker::decompileTool(const QJsonObject& args)
{
    const auto analysis = ensureStaticAnalysis();
    if (!analysis) return mcpErr("static analysis unavailable for the current sample");
    const int timeout = std::clamp(args.value("timeout_ms").toInt(120000), 5000, 180000);

    auto ensureGhidra = [this]() -> QString {
        // The worker only reaches this path in --mcp-stdio mode. The GUI MCP
        // server routes decompile_function to the disassembly tab's session.
        if (!ghidra_) {
            ghidra_ = new GhidraClient(this);
            connect(ghidra_, &GhidraClient::symbolsReady, this,
                    [this](const QHash<quint64, QString>& names,
                           const QHash<quint64, QString>& signatures) {
                        if (staticAnalysis_)
                            ida::applyGhidraSymbols(*staticAnalysis_, names, signatures);
                    });
        }
        const QString path =
            QFileInfo(QString::fromStdString(machine_->samplePath())).absoluteFilePath();
        ghidra_->openSample(path, machine_->imageBase());
        if (!ghidra_->available())
            return ghidra_->statusText() +
                   (ghidra_->detailText().isEmpty() ? QString()
                                                    : ": " + ghidra_->detailText());
        return {};
    };

    QString error;
    quint64 query = ida::resolveAddressQuery(*analysis, args, &error);
    const bool nameQuery = !args.contains("address") &&
                           (!args.value("function").toString().isEmpty() ||
                            !args.value("name").toString().isEmpty());
    if (!query && nameQuery) {
        if (const QString ghidraError = ensureGhidra(); !ghidraError.isEmpty())
            return mcpErr(ghidraError);
        QString waitError;
        if (!ghidra_->waitUntilReady(timeout, &waitError)) return mcpErr(waitError);
        query = ida::resolveAddressQuery(*analysis, args, &error);
    }
    if (!query) return mcpErr(error);
    const ida::Function* fn = analysis->functionContaining(query);
    if (!fn) return mcpErr(mcpHex(query) + " is not inside a function");
    const quint64 start = fn->start;

    if (const QString ghidraError = ensureGhidra(); !ghidraError.isEmpty())
        return mcpErr(ghidraError);
    const QString code = ghidra_->decompileBlocking(start, timeout, &error);
    if (code.isEmpty()) return mcpErr(error);

    QJsonObject out;
    out["ok"] = true;
    out["address"] = mcpHex(start);
    out["name"] = fn->name;
    out["signature"] = fn->signature;
    out["code"] = code;
    return out;
}

QJsonObject EmulatorWorker::mcpTool(const QString& tool, const QJsonObject& args)
{
    if (tool == "load_sample") {
        QString path = mcpStr(args, "path");
        if (path.isEmpty()) return mcpErr("path is required");
        loadFile(path);
        if (!machine_) return mcpErr("failed to load " + path);
        QJsonObject r = machineStateJson();
        r["message"] = "sample loaded";
        return mcpOk(r);
    }

    if (!machine_) return mcpErr("no sample loaded");

    if (tool == "state" || tool == "registers") {
        return mcpOk(machineStateJson());
    }

    if (tool == "run") {
        if (machine_->faulted() || machine_->finished())
            return mcpErr("machine is stopped; load or reload a sample");
        if (machine_->breakHit()) runIgnoringBreakpoints(1);
        machine_->clearBreakHit();
        running_ = true;
        emit stateChanged(true);
        log("info", "MCP: execution resumed");
        return mcpOk(machineStateJson());
    }

    if (tool == "pause") {
        running_ = false;
        emit stateChanged(false);
        log("info", "MCP: execution paused");
        return mcpOk(machineStateJson());
    }

    if (tool == "step") {
        if (running_) return mcpErr("pause the machine before stepping");
        qint64 count = std::clamp<qint64>(mcpInt(args, "count", 1), 1, 2000000);
        runIgnoringBreakpoints((int)count);
        pumpMachine();
        return mcpOk(machineStateJson());
    }

    if (tool == "run_until") {
        if (running_) return mcpErr("pause the machine before run_until");
        quint64 target = mcpAddr(args, "address");
        qint64 budget = std::clamp<qint64>(mcpInt(args, "max_instructions", 5000000), 1, 200000000);
        const quint64 start = machine_->cpu().instructions();
        if (instructionLimit_) {
            if (start >= instructionLimit_) {
                log("info", QString("instruction limit reached (%1)").arg(instructionLimit_));
                return mcpOk(machineStateJson());
            }
            budget = (qint64)std::min<quint64>((quint64)budget, instructionLimit_ - start);
        }
        bool hit = false;
        qint64 done = 0;
        machine_->clearBreakHit();
        machine_->setBreakpointCheck([target](quint64 rip) { return rip == target; });
        while (done < budget) {
            if (machine_->cpu().r.rip == target) { hit = true; break; }
            if (machine_->faulted() || machine_->finished()) break;
            int chunk = (int)std::min<qint64>(100000, budget - done);
            machine_->runSlice(chunk);
            done = (qint64)(machine_->cpu().instructions() - start);
            if (machine_->breakHit()) { hit = true; break; }
        }
        machine_->clearBreakHit();
        installBreakpointCheck();
        pumpMachine();
        QJsonObject r = machineStateJson();
        r["hit"] = hit;
        r["target"] = mcpHex(target);
        r["budget_used"] = (double)done;
        return mcpOk(r);
    }

    if (tool == "read_memory") {
        quint64 addr = mcpAddr(args, "address");
        qint64 size = std::clamp<qint64>(mcpInt(args, "size", 64), 1, 1024 * 1024);
        QByteArray data((int)size, '\0');
        size_t got = 0;
        for (; got < (size_t)size; got++)
            if (!machine_->memory().read(addr + got, data.data() + got, 1)) break;
        data.resize((int)got);
        QJsonObject r;
        r["address"] = mcpHex(addr);
        r["read"] = (int)got;
        r["hex"] = bytesToHex(data);
        r["ascii"] = printableAscii(data);
        return mcpOk(r);
    }

    if (tool == "write_memory") {
        quint64 addr = mcpAddr(args, "address");
        QByteArray data = hexToBytes(mcpStr(args, "hex"));
        if (data.isEmpty()) return mcpErr("hex payload is empty or invalid");
        bool ok = machine_->memory().write(addr, data.constData(), (size_t)data.size());
        if (!ok) return mcpErr("guest memory write failed");
        return mcpOk(QJsonObject{{"written", data.size()}, {"address", mcpHex(addr)}});
    }

    if (tool == "memory_map") {
        QJsonArray arr;
        for (const MemoryRegionInfo& region : memoryRegions()) {
            QJsonObject r;
            r["base"] = mcpHex(region.base);
            r["size"] = (double)region.size;
            r["protect"] = mcpHex(region.protect);
            r["executable"] = region.executable;
            arr.append(r);
        }
        return mcpOk(QJsonObject{{"regions", arr}});
    }

    if (tool == "modules") {
        QJsonArray arr;
        for (auto& m : machine_->modulesSnapshot()) {
            QJsonObject r;
            r["name"] = QString::fromStdString(m.name);
            r["path"] = QString::fromStdString(m.path);
            r["base"] = mcpHex(m.base);
            r["size"] = (double)m.size;
            r["entry"] = mcpHex(m.entryPoint);
            r["exports"] = (double)m.exports;
            arr.append(r);
        }
        return mcpOk(QJsonObject{{"modules", arr}});
    }

    if (tool == "strings") {
        int limit = (int)std::clamp<qint64>(mcpInt(args, "limit", 2000), 1, 50000);
        QString filter = mcpStr(args, "filter");
        QJsonArray arr;
        for (auto& s : machine_->scanStrings((size_t)limit)) {
            QString text = QString::fromStdString(s.text);
            if (!filter.isEmpty() && !text.contains(filter, Qt::CaseInsensitive)) continue;
            QJsonObject r;
            r["address"] = mcpHex(s.addr);
            r["type"] = s.wide ? "utf16" : "ascii";
            r["string"] = text;
            arr.append(r);
            if (arr.size() >= limit) break;
        }
        return mcpOk(QJsonObject{{"strings", arr}});
    }

    if (tool == "api_calls") {
        int limit = (int)std::clamp<qint64>(mcpInt(args, "limit", 200), 1, 5000);
        QString filter = mcpStr(args, "filter");
        QJsonArray arr;
        auto calls = machine_->recentApiCalls((size_t)limit);
        for (auto& c : calls) {
            QString module = QString::fromStdString(c.module);
            QString name = QString::fromStdString(c.name);
            QString a = QString::fromStdString(c.args);
            QString res = QString::fromStdString(c.resultText);
            QString blob = module + " " + name + " " + a + " " + res;
            if (!filter.isEmpty() && !blob.contains(filter, Qt::CaseInsensitive)) continue;
            QJsonObject r;
            r["seq"] = (double)c.seq;
            r["module"] = module;
            r["name"] = name;
            r["args"] = a;
            r["return"] = res;
            r["unimplemented"] = c.unimplemented;
            arr.append(r);
        }
        return mcpOk(QJsonObject{{"calls", arr}});
    }

    if (tool == "api_call_args") {
        quint64 seq = (quint64)mcpInt(args, "seq", 0);
        QJsonObject o;
        o["args"] = QJsonDocument::fromJson(describeApiCall(seq).toUtf8()).array();
        return mcpOk(o);
    }

    if (tool == "dump_api_call") {
        quint64 seq = (quint64)mcpInt(args, "seq", 0);
        QString path = mcpStr(args, "path");
        if (path.isEmpty()) return mcpErr("path is required");
        int argIndex = (int)mcpInt(args, "arg_index", -1);
        bool binary = args.contains("include_binary")
                          ? args.value("include_binary").toBool()
                          : true;
        dumpApiCall(seq, path, argIndex, binary);
        if (!lastApiDumpError_.isEmpty()) return mcpErr(lastApiDumpError_);
        return mcpOk(QJsonObject{{"path", path}, {"summary", lastApiDumpMessage_}});
    }

    if (tool == "disassembly") {
        int limit = (int)std::clamp<qint64>(mcpInt(args, "limit", 200), 1, 5000);
        QJsonArray arr;
        for (auto& t : machine_->recentTrace((size_t)limit)) {
            QJsonObject r;
            r["rip"] = mcpHex(t.rip);
            r["text"] = QString::fromStdString(t.text);
            arr.append(r);
        }
        return mcpOk(QJsonObject{{"instructions", arr}});
    }

    if (tool == "list_files") {
        QJsonArray arr;
        for (auto& f : machine_->env().listFiles()) {
            QJsonObject r;
            r["path"] = QString::fromStdString(f.path);
            r["size"] = (double)f.size;
            r["dir"] = f.isDir;
            arr.append(r);
        }
        return mcpOk(QJsonObject{{"files", arr}});
    }

    if (tool == "read_file") {
        QString path = mcpStr(args, "path");
        auto data = machine_->env().readFile(path.toStdString());
        if (!data) return mcpErr("file not found: " + path);
        QByteArray bytes((const char*)data->data(), (int)data->size());
        QJsonObject r;
        r["path"] = path;
        r["size"] = bytes.size();
        r["base64"] = QString::fromLatin1(bytes.toBase64());
        r["text"] = printableAscii(bytes);
        return mcpOk(r);
    }

    if (tool == "write_file") {
        QString path = mcpStr(args, "path");
        if (path.isEmpty()) return mcpErr("path is required");
        QByteArray data;
        if (args.contains("base64"))
            data = QByteArray::fromBase64(mcpStr(args, "base64").toLatin1());
        else
            data = mcpStr(args, "text").toUtf8();
        std::vector<emu::u8> bytes((const emu::u8*)data.constData(),
                                   (const emu::u8*)data.constData() + data.size());
        bool ok = machine_->env().writeFile(path.toStdString(), bytes);
        if (!ok) return mcpErr("sandbox write failed");
        return mcpOk(QJsonObject{{"path", path}, {"written", data.size()}});
    }

    if (tool == "delete_file") {
        QString path = mcpStr(args, "path");
        bool ok = machine_->env().deleteFile(path.toStdString());
        if (!ok) ok = machine_->env().removeDirectory(path.toStdString());
        if (!ok) return mcpErr("delete failed: " + path);
        return mcpOk(QJsonObject{{"path", path}});
    }

    if (tool == "dump_memory") {
        QString path = mcpStr(args, "path");
        if (path.isEmpty()) return mcpErr("path is required");
        std::string err;
        bool ok = machine_->dumpMemory(path.toStdString(), err);
        if (!ok) return mcpErr(QString::fromStdString(err));
        return mcpOk(QJsonObject{{"path", path}});
    }

    if (tool == "dump_all_json") {
        QString path = mcpStr(args, "path");
        if (path.isEmpty()) return mcpErr("path is required");
        const bool includeMemory = mcpBool(args, "include_memory", false);
        const QJsonObject dump = dumpAllDataJson(includeMemory);
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly))
            return mcpErr("cannot write " + path + ": " + file.errorString());
        const QByteArray bytes = QJsonDocument(dump).toJson(QJsonDocument::Indented);
        const qint64 written = file.write(bytes);
        file.close();
        if (written != bytes.size()) return mcpErr("short write to " + path);
        QJsonObject result;
        result["path"] = path;
        result["bytes"] = (double)bytes.size();
        result["include_memory"] = includeMemory;
        result["counts"] = dump.value("counts");
        return mcpOk(result);
    }

    if (tool == "set_register") {
        QString name = mcpStr(args, "name").toLower();
        quint64 value = mcpAddr(args, "value");
        static const char* names[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                        "r8","r9","r10","r11","r12","r13","r14","r15"};
        if (name == "rip") machine_->cpu().r.rip = value;
        else if (name == "rflags") machine_->cpu().r.rflags = value;
        else if (name == "gs_base") machine_->cpu().r.gsbase = value;
        else if (name == "fs_base") machine_->cpu().r.fsbase = value;
        else {
            int found = -1;
            for (int i = 0; i < 16; i++)
                if (name == names[i]) { found = i; break; }
            if (found < 0) return mcpErr("unknown register: " + name);
            machine_->cpu().set_reg(found, 8, value);
        }
        return mcpOk(machineStateJson());
    }

    if (tool == "allocate_memory") {
        qint64 size = std::clamp<qint64>(mcpInt(args, "size", 4096), 1, 64 * 1024 * 1024);
        bool exec = mcpBool(args, "executable", false);
        quint64 addr = machine_->allocGuest((emu::u64)size, exec);
        if (!addr) return mcpErr("allocation failed");
        return mcpOk(QJsonObject{{"address", mcpHex(addr)}, {"size", (double)size}});
    }

    if (tool == "protect_memory") {
        quint64 addr = mcpAddr(args, "address");
        qint64 size = std::clamp<qint64>(mcpInt(args, "size", 4096), 1, 256 * 1024 * 1024);
        QString p = mcpStr(args, "protect", "rwx").toLower();
        quint32 protect = 0x40;
        if (p == "r" || p == "read") protect = 0x02;
        else if (p == "rw") protect = 0x04;
        else if (p == "rx" || p == "execute") protect = 0x20;
        else if (p == "rwx") protect = 0x40;
        else if (p == "none" || p == "noaccess") protect = 0x01;
        else if (args.value("protect").isDouble()) protect = (quint32)mcpInt(args, "protect");
        bool ok = machine_->protectGuest(addr, (emu::u64)size, protect);
        return ok ? mcpOk(QJsonObject{{"address", mcpHex(addr)}, {"size", (double)size}})
                  : mcpErr("protect failed");
    }

    if (tool == "create_thread") {
        quint64 start = mcpAddr(args, "start");
        quint64 param = mcpAddr(args, "parameter");
        qint64 stack = std::clamp<qint64>(mcpInt(args, "stack_size", 0x100000), 0x10000, 0x1000000);
        if (!start) return mcpErr("start address is required");
        emu::u32 tid = 0;
        quint64 handle = machine_->createGuestThread(start, param, (emu::u64)stack, tid, false);
        if (!handle) return mcpErr("thread creation failed");
        return mcpOk(QJsonObject{{"handle", mcpHex(handle)}, {"tid", (int)tid}});
    }

    if (tool == "breakpoints") {
        QJsonArray arr;
        for (quint64 address : breakpoints_)
            arr.append(mcpHex(address));
        return mcpOk(QJsonObject{{"breakpoints", arr}});
    }

    if (tool == "set_breakpoints") {
        QVector<quint64> armed;
        const QJsonArray arr = args.value("addresses").toArray();
        for (const QJsonValue& value : arr) {
            if (value.isString()) {
                bool ok = false;
                const quint64 address = value.toString().toULongLong(&ok, 0);
                if (ok && address) armed.push_back(address);
            } else if (value.isDouble()) {
                const quint64 address = (quint64)value.toDouble();
                if (address) armed.push_back(address);
            }
        }
        setBreakpoints(armed);
        return mcpOk(QJsonObject{{"armed", armed.size()}});
    }

    if (tool == "console_log") {
        int limit = (int)std::clamp<qint64>(mcpInt(args, "limit", 200), 1, 4000);
        QString filter = mcpStr(args, "filter");
        QJsonArray arr;
        int start = std::max(0, (int)consoleLines_.size() - limit);
        for (int i = start; i < consoleLines_.size(); i++) {
            if (!filter.isEmpty() && !consoleLines_[i].contains(filter, Qt::CaseInsensitive))
                continue;
            arr.append(consoleLines_[i]);
        }
        return mcpOk(QJsonObject{{"lines", arr}});
    }

    if (tool == "static_functions" || tool == "static_disassembly" ||
        tool == "xrefs" || tool == "imports")
        return staticTool(tool, args);

    if (tool == "decompile_function") return decompileTool(args);

    // ---- Lua mod tools ----------------------------------------------------
    if (tool == "write_lua") {
        const QString name = mcpStr(args, "name");
        if (name.isEmpty()) return mcpErr("name is required");
        QString source = mcpStr(args, "source");
        if (source.isEmpty()) return mcpErr("source is required");
        // Bound the write: a mod is a chunk, not a payload drop.
        constexpr int kMaxSource = 1024 * 1024;
        if (source.size() > kMaxSource) return mcpErr("source exceeds 1 MiB");
        const QString root = modsRootDir(*machine_);
        QString rel = mcpStr(args, "path");
        if (rel.isEmpty()) rel = name + ".lua";
        QString abs;
        QString pathErr;
        if (!safeModPath(root, rel, abs, pathErr)) return mcpErr(pathErr);
        QDir().mkpath(QFileInfo(abs).absolutePath());
        QFile file(abs);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
            return mcpErr("cannot write " + abs);
        file.write(source.toUtf8());
        file.close();
        if (!mcpBool(args, "reload", true)) {
            return mcpOk(QJsonObject{{"path", abs},
                                     {"mods", modNamesJson(machine_->mods())}});
        }
        std::string err;
        if (!machine_->loadMod(abs.toStdString(), err))
            return mcpErr(QString::fromStdString(err));
        return mcpOk(QJsonObject{{"path", abs},
                                 {"mods", modNamesJson(machine_->mods())}});
    }

    if (tool == "load_lua") {
        const QString name = mcpStr(args, "name");
        if (name.isEmpty()) return mcpErr("name is required");
        const QString source = mcpStr(args, "source");
        std::string err;
        if (!source.isEmpty()) {
            if (source.size() > 1024 * 1024)
                return mcpErr("source exceeds 1 MiB");
            if (!machine_->mods().loadSource(name.toStdString(),
                                             source.toStdString(), err))
                return mcpErr(QString::fromStdString(err));
        } else {
            const QString root = modsRootDir(*machine_);
            const QString rel = name.endsWith(".lua") ? name : name + ".lua";
            QString abs;
            QString pathErr;
            if (!safeModPath(root, rel, abs, pathErr)) return mcpErr(pathErr);
            if (!QFileInfo::exists(abs)) return mcpErr("no such mod: " + rel);
            if (!machine_->loadMod(abs.toStdString(), err))
                return mcpErr(QString::fromStdString(err));
        }
        return mcpOk(QJsonObject{{"mods", modNamesJson(machine_->mods())}});
    }

    if (tool == "list_mods") {
        return mcpOk(QJsonObject{{"luas_dir", modsRootDir(*machine_)},
                                 {"mods", modNamesJson(machine_->mods())}});
    }

    if (tool == "mod_status") {
        // state() is non-const; the worker owns a mutable Machine, so take the
        // host by non-const reference instead of adding a const overload.
        emu::mods::ModHost& host = machine_->mods();
        return mcpOk(QJsonObject{
            {"luas_dir", modsRootDir(*machine_)},
            {"initialized", host.state() != nullptr},
            {"mods", modNamesJson(host)},
            {"instruction_hooks", host.hasAnyInsnHook()}});
    }

    if (tool == "reload_mod") {
        const QString name = mcpStr(args, "name");
        if (name.isEmpty()) return mcpErr("name is required");
        std::string err;
        if (!machine_->mods().reload(name.toStdString(), err))
            return mcpErr(QString::fromStdString(err));
        return mcpOk(QJsonObject{{"mods", modNamesJson(machine_->mods())}});
    }

    return mcpErr("unknown tool: " + tool);
}

QJsonObject EmulatorWorker::mcpCall(const QString& tool, const QJsonObject& args)
{
    log("mcp", "tool call: " + tool);
    QJsonObject result = mcpTool(tool, args);
    if (!result.value("ok").toBool())
        log("error", "MCP tool " + tool + " failed: " + result.value("error").toString());
    return result;
}

void EmulatorWorker::emitTrace(std::vector<emu::TraceEntry>& trace)
{
    if (trace.empty()) return;
    // Never queue more than one trace batch in the GUI event loop. At high
    // instruction rates the renderer is slower than the emulator; unbounded
    // queued batches used to grow to multiple GB and drop the disassembly.
    constexpr size_t kMaxBatch = 20000;
    const size_t begin = trace.size() > kMaxBatch ? trace.size() - kMaxBatch : 0;
    if (traceInFlight_.fetch_add(1) != 0) {
        traceInFlight_--;
        return; // GUI is behind: sample, do not accumulate
    }
    QVector<TraceRecord> out;
    out.reserve((int)(trace.size() - begin));
    for (size_t i = begin; i < trace.size(); i++) {
        TraceRecord r;
        r.seq = trace[i].seq;
        r.rip = trace[i].rip;
        r.text = QString::fromStdString(trace[i].text);
        out.push_back(std::move(r));
    }
    emit traceBatch(out);
}

void EmulatorWorker::traceBatchConsumed()
{
    int pending = traceInFlight_.load();
    if (pending > 0) traceInFlight_--;
}

void EmulatorWorker::onTick()
{
    if (!machine_) return;
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (running_) {
        int budget = std::clamp(120000 * speedPercent_ / 100, 500, 2000000);
        const quint64 executed = machine_->cpu().instructions();
        if (instructionLimit_ && executed >= instructionLimit_) {
            budget = 0;
        } else if (instructionLimit_) {
            const quint64 remaining = instructionLimit_ - executed;
            budget = (int)std::min<quint64>((quint64)budget, remaining);
        }
        if (budget > 0) machine_->runSlice(budget);
        // Drain network notices before the exit line so the console reads in
        // the order things actually happened.
        drainModNotices();
        if (machine_->faulted()) {
            running_ = false;
            log("error", "execution fault: " + QString::fromStdString(machine_->error()));
            emit stateChanged(false);
            emit faultOccurred(QString::fromStdString(machine_->error()));
        } else if (machine_->finished()) {
            running_ = false;
            log("ok", QString("process exited (code %1)").arg(machine_->exitCode()));
            emit stateChanged(false);
            emit processExited(QString("process exited (code %1)")
                                   .arg(machine_->exitCode()));
        } else if (instructionLimit_ && machine_->cpu().instructions() >= instructionLimit_) {
            running_ = false;
            log("info", QString("instruction limit reached (%1)")
                            .arg(instructionLimit_));
            emit stateChanged(false);
            pumpMachine();
        } else if (machine_->breakHit()) {
            running_ = false;
            log("info", QString("breakpoint hit at 0x%1")
                            .arg(machine_->breakRip(), 16, 16, QChar('0')));
            emit stateChanged(false);
            emit breakpointHit(machine_->breakRip());
            pumpMachine();
        }
    }

    // Drain the execution trace and API log on a cadence that keeps the UI
    // responsive without flooding the event loop.
    if (now - lastTraceMs_ >= 60) {
        lastTraceMs_ = now;
        auto trace = machine_->takeTrace();
        emitTrace(trace);
        drainModNotices();
        auto calls = machine_->takeApiCalls();
        if (!calls.empty()) {
            QVector<ApiRecord> out;
            out.reserve((int)calls.size());
            for (auto& c : calls) {
                ApiRecord r;
                r.seq = c.seq;
                r.tick = c.tick;
                r.tid = (int)c.threadId;
                r.module = QString::fromStdString(c.module);
                r.name = QString::fromStdString(c.name);
                r.args = QString::fromStdString(c.args);
                r.result = QString::fromStdString(c.resultText);
                r.unimplemented = c.unimplemented;
                if (c.unimplemented) {
                    QString key = QString::fromStdString(c.module + "!" + c.name);
                    if (!unimplementedSeen_.contains(key)) {
                        unimplementedSeen_.insert(key);
                        log("warn", "unimplemented API: " + key);
                    }
                }
                out.push_back(std::move(r));
            }
            emit apiBatch(out);
        }
    }

    if (now - lastSnapshotMs_ >= 100) {
        lastSnapshotMs_ = now;
        emitSnapshot();
    }

    if (now - lastStringsMs_ >= 4000) {
        requestStrings();
    }
}

void EmulatorWorker::pumpMachine()
{
    qint64 now = QDateTime::currentMSecsSinceEpoch();
    auto trace = machine_->takeTrace();
    emitTrace(trace);
    auto calls = machine_->takeApiCalls();
    if (!calls.empty()) {
        QVector<ApiRecord> out;
        out.reserve((int)calls.size());
        for (auto& c : calls) {
            ApiRecord r;
            r.seq = c.seq;
            r.tick = c.tick;
            r.tid = (int)c.threadId;
            r.module = QString::fromStdString(c.module);
            r.name = QString::fromStdString(c.name);
            r.args = QString::fromStdString(c.args);
            r.result = QString::fromStdString(c.resultText);
            r.unimplemented = c.unimplemented;
            if (c.unimplemented) {
                QString key = QString::fromStdString(c.module + "!" + c.name);
                if (!unimplementedSeen_.contains(key)) {
                    unimplementedSeen_.insert(key);
                    log("warn", "unimplemented API: " + key);
                }
            }
            out.push_back(std::move(r));
        }
        emit apiBatch(out);
    }
    emitSnapshot();
    if (machine_->faulted()) {
        running_ = false;
        log("error", "execution fault: " + QString::fromStdString(machine_->error()));
        emit stateChanged(false);
        emit faultOccurred(QString::fromStdString(machine_->error()));
    } else if (machine_->finished()) {
        running_ = false;
        log("ok", QString("process exited (code %1)").arg(machine_->exitCode()));
        emit stateChanged(false);
        emit processExited(QString("process exited (code %1)").arg(machine_->exitCode()));
    }
    lastSnapshotMs_ = now;
}

void EmulatorWorker::emitSnapshot()
{
    if (!machine_) return;
    emit snapshotReady(makeSnapshot());
}

SnapshotData EmulatorWorker::makeSnapshot() const
{
    SnapshotData s;
    if (!machine_) return s;
    MachineSnapshot snap = machine_->snapshot();
    static const char* names[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                    "r8","r9","r10","r11","r12","r13","r14","r15"};
    static const char* names32[8] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi"};
    auto hv = [](quint64 v, int width) {
        return QString("0x") + QString::number(v, 16).rightJustified(width, '0').toUpper();
    };
    const bool is64 = machine_->is64();
    const int abiWidth = is64 ? 16 : 8;
    const int gprCount = is64 ? 16 : 8;
    for (int i = 0; i < gprCount; i++) {
        s.regNames << (is64 ? names[i] : names32[i]);
        s.regValues << hv(snap.gpr[i], abiWidth);
    }
    s.regNames << (is64 ? "rip" : "eip") << "rflags"
               << (is64 ? "gs.base (TEB)" : "fs.base (TEB)")
               << (is64 ? "fs.base" : "gs.base") << "mxcsr";
    s.regValues << hv(snap.rip, abiWidth) << hv(snap.rflags, abiWidth)
                << hv(is64 ? snap.gsbase : snap.fsbase, abiWidth)
                << hv(is64 ? snap.fsbase : snap.gsbase, abiWidth)
                << hv(snap.mxcsr, 8);
    const int xmmCount = is64 ? 16 : 8;
    for (int i = 0; i < xmmCount; i++) {
        s.regNames << QString("xmm%1").arg(i);
        s.regValues << hv(snap.xmmLo[i], 16);
    }
    auto flag = [&](u64 bit, const char* n, int idx) {
        s.flagsText += QString("%1=%2  ").arg(n).arg((snap.rflags >> idx) & 1 ? "1" : "0");
        (void)bit;
    };
    flag(1, "CF", 0);
    flag(1, "PF", 2);
    flag(1, "AF", 4);
    flag(1, "ZF", 6);
    flag(1, "SF", 7);
    flag(1, "TF", 8);
    flag(1, "IF", 9);
    flag(1, "DF", 10);
    flag(1, "OF", 11);
    s.rip = snap.rip;
    s.instructions = snap.instructions;
    s.tickMs = snap.tickMs;
    s.threadCount = snap.threadCount;
    s.is64 = machine_->is64();
    s.running = snap.running;
    s.faulted = snap.faulted;
    s.finished = snap.finished;
    s.error = QString::fromStdString(snap.error);
    for (auto& t : snap.threadSummary)
        s.threadSummary << QString::fromStdString(t);
    return s;
}
