#include "gui/machine_worker.h"

#include "runtime/machine.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMetaObject>
#include <QTime>

#include <algorithm>
#include <cstring>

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
    if (was != running_) log("info", running_ ? "execution resumed" : "execution paused");
    emit stateChanged(running_);
}

void EmulatorWorker::stepOnce()
{
    if (!machine_ || running_) return;
    if (machine_->faulted() || machine_->finished()) return;
    machine_->runSlice(1);
    pumpMachine();
}

void EmulatorWorker::requestSnapshot()
{
    emitSnapshot();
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

void EmulatorWorker::requestMemoryMap()
{
    if (!machine_) return;
    QVector<MemoryRegionInfo> out;
    for (auto& kv : machine_->allocationsSnapshot()) {
        MemoryRegionInfo r;
        r.base = kv.first;
        r.size = kv.second;
        out.push_back(r);
    }
    std::sort(out.begin(), out.end(), [](const MemoryRegionInfo& a, const MemoryRegionInfo& b) {
        return a.base < b.base;
    });
    emit memoryMapReady(out);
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

QJsonObject EmulatorWorker::machineStateJson() const
{
    QJsonObject o;
    if (!machine_) {
        o["loaded"] = false;
        return o;
    }
    emu::MachineSnapshot s = machine_->snapshot();
    o["loaded"] = true;
    o["sample"] = QString::fromStdString(machine_->sampleWindowsPath());
    o["host_path"] = QString::fromStdString(machine_->samplePath());
    o["image_base"] = mcpHex(machine_->imageBase());
    o["entry_point"] = mcpHex(machine_->entryPoint());
    o["peb"] = mcpHex(machine_->peb());
    o["pid"] = (int)s.processId;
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
        machine_->runSlice((int)count);
        pumpMachine();
        return mcpOk(machineStateJson());
    }

    if (tool == "run_until") {
        if (running_) return mcpErr("pause the machine before run_until");
        quint64 target = mcpAddr(args, "address");
        qint64 budget = std::clamp<qint64>(mcpInt(args, "max_instructions", 5000000), 1, 200000000);
        bool hit = false;
        qint64 done = 0;
        while (done < budget) {
            if (machine_->cpu().r.rip == target) { hit = true; break; }
            if (machine_->faulted() || machine_->finished()) break;
            int chunk = (int)std::min<qint64>(100000, budget - done);
            machine_->runSlice(chunk);
            done += chunk;
        }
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
        auto allocs = machine_->allocationsSnapshot();
        QJsonArray arr;
        for (auto& kv : allocs) {
            QJsonObject r;
            r["base"] = mcpHex(kv.first);
            r["size"] = (double)kv.second;
            r["protect"] = mcpHex(machine_->protectOfGuest(kv.first));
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

void EmulatorWorker::onTick()
{
    if (!machine_) return;
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    if (running_) {
        machine_->runSlice(120000);
        // Drain network notices before the exit line so the console reads in
        // the order things actually happened.
        for (const std::string& n : machine_->takeNotices())
            log("net", QString::fromStdString(n));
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
        }
    }

    // Drain the execution trace and API log on a cadence that keeps the UI
    // responsive without flooding the event loop.
    if (now - lastTraceMs_ >= 60) {
        lastTraceMs_ = now;
        auto trace = machine_->takeTrace();
        if (!trace.empty()) {
            QVector<TraceRecord> out;
            out.reserve((int)trace.size());
            for (auto& t : trace) {
                TraceRecord r;
                r.seq = t.seq;
                r.rip = t.rip;
                r.text = QString::fromStdString(t.text);
                out.push_back(std::move(r));
            }
            emit traceBatch(out);
        }
        for (const std::string& n : machine_->takeNotices())
            log("net", QString::fromStdString(n));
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
    if (!trace.empty()) {
        QVector<TraceRecord> out;
        out.reserve((int)trace.size());
        for (auto& t : trace) {
            TraceRecord r;
            r.seq = t.seq;
            r.rip = t.rip;
            r.text = QString::fromStdString(t.text);
            out.push_back(std::move(r));
        }
        emit traceBatch(out);
    }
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
    auto hv = [](quint64 v, int width) {
        return QString("0x") + QString::number(v, 16).rightJustified(width, '0').toUpper();
    };
    for (int i = 0; i < 16; i++) {
        s.regNames << names[i];
        s.regValues << hv(snap.gpr[i], 16);
    }
    s.regNames << "rip" << "rflags" << "gs.base (TEB)" << "fs.base" << "mxcsr";
    s.regValues << hv(snap.rip, 16) << hv(snap.rflags, 16)
                << hv(snap.gsbase, 16) << hv(snap.fsbase, 16)
                << hv(snap.mxcsr, 8);
    for (int i = 0; i < 16; i++) {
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
    s.running = snap.running;
    s.faulted = snap.faulted;
    s.finished = snap.finished;
    s.error = QString::fromStdString(snap.error);
    for (auto& t : snap.threadSummary)
        s.threadSummary << QString::fromStdString(t);
    return s;
}
