#include "ida/ghidra_client.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTimer>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QSet>
#include <QStandardPaths>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace {

constexpr const char* kMarker = "@@EV@@";

quint64 parseAddress(const QString& text)
{
    QString value = text.trimmed();
    if (value.startsWith("0x", Qt::CaseInsensitive)) value = value.mid(2);
    bool ok = false;
    const quint64 out = value.toULongLong(&ok, 16);
    return ok ? out : 0;
}

QString hexAddress(quint64 value)
{
    return "0x" + QString::number(value, 16).toUpper();
}

QString siblingVenvPython(const QString& path)
{
    const QFileInfo info(path);
    return info.absoluteDir().absoluteFilePath("ghidra-venv/bin/python3");
}

} // namespace

GhidraClient::GhidraClient(QObject* parent) : QObject(parent)
{
    const Paths paths = locate();
    if (!paths.ok()) {
        status_ = "Ghidra unavailable";
        detail_ = paths.error;
    } else {
        status_ = "Ghidra idle";
        detail_ = paths.ghidraDir;
    }
}

GhidraClient::~GhidraClient()
{
    closeSample();
}

GhidraClient::Paths GhidraClient::locate()
{
    Paths out;
    const QString appDir = QCoreApplication::applicationDirPath();

    QStringList ghidraDirs;
    const auto addGhidra = [&ghidraDirs](const QString& dir) {
        if (dir.isEmpty()) return;
        const QFileInfo info(dir);
        if (!info.isDir()) return;
        const QDir absolute(info.absoluteFilePath());
        if (!absolute.exists("support/analyzeHeadless") &&
            !absolute.exists("support/pyghidraRun"))
            return;
        const QString clean = QDir::cleanPath(absolute.absolutePath());
        if (!ghidraDirs.contains(clean)) ghidraDirs.append(clean);
    };

    const QString envInstall = qEnvironmentVariable("GHIDRA_INSTALL_DIR");
    if (!envInstall.isEmpty()) addGhidra(envInstall);
    const QString envSandbox = qEnvironmentVariable("X64SANDBOX_GHIDRA_DIR");
    if (!envSandbox.isEmpty()) addGhidra(envSandbox);

    QStringList roots;
#ifdef X64SANDBOX_SOURCE_DIR
    roots << QStringLiteral(X64SANDBOX_SOURCE_DIR) + "/third_party";
#endif
    roots << QDir::cleanPath(appDir + "/../third_party");
    roots << QDir::cleanPath(appDir + "/third_party");
    roots << "/opt";
    roots << QDir::homePath();

    QStringList discovered;
    for (const QString& root : roots) {
        QDir dir(root);
        if (!dir.exists()) continue;
        const QStringList entries =
            dir.entryList({"ghidra_*", "ghidra-*"}, QDir::Dirs | QDir::NoDotAndDotDot);
        for (const QString& entry : entries)
            discovered << dir.absoluteFilePath(entry);
    }
    std::sort(discovered.begin(), discovered.end(), std::greater<QString>());
    for (const QString& dir : discovered) addGhidra(dir);

    if (ghidraDirs.isEmpty()) {
        out.error = "Ghidra not found. Run tools/ghidra/setup_ghidra.sh "
                    "or set GHIDRA_INSTALL_DIR.";
        return out;
    }
    out.ghidraDir = ghidraDirs.first();

    QStringList pythonCandidates;
    const QString envPython = qEnvironmentVariable("X64SANDBOX_GHIDRA_PYTHON");
    if (!envPython.isEmpty()) pythonCandidates << envPython;
    pythonCandidates << siblingVenvPython(out.ghidraDir);
    pythonCandidates << QFileInfo(out.ghidraDir).absoluteDir().absoluteFilePath(
        "ghidra-venv/bin/python");
#ifdef X64SANDBOX_SOURCE_DIR
    pythonCandidates << QStringLiteral(X64SANDBOX_SOURCE_DIR) +
                            "/third_party/ghidra-venv/bin/python3";
#endif
    pythonCandidates << QDir::cleanPath(appDir + "/../third_party/ghidra-venv/bin/python3");
    const QString systemPython = QStandardPaths::findExecutable("python3");
    if (!systemPython.isEmpty()) pythonCandidates << systemPython;

    for (const QString& candidate : pythonCandidates) {
        if (candidate.isEmpty()) continue;
        if (candidate.contains('/')) {
            if (QFileInfo(candidate).isFile() && QFileInfo(candidate).isExecutable()) {
                out.python = candidate;
                break;
            }
        } else {
            out.python = candidate;
            break;
        }
    }
    if (out.python.isEmpty()) out.error = "No Python interpreter available for PyGhidra.";

    QStringList scripts;
    const QString envScript = qEnvironmentVariable("X64SANDBOX_GHIDRA_BRIDGE");
    if (!envScript.isEmpty()) scripts << envScript;
#ifdef X64SANDBOX_SOURCE_DIR
    scripts << QStringLiteral(X64SANDBOX_SOURCE_DIR) + "/tools/ghidra/ghidra_bridge.py";
#endif
    scripts << QDir::cleanPath(appDir + "/../tools/ghidra/ghidra_bridge.py");
    scripts << QDir::cleanPath(appDir + "/tools/ghidra/ghidra_bridge.py");
    scripts << QDir::current().absoluteFilePath("tools/ghidra/ghidra_bridge.py");
    for (const QString& candidate : scripts) {
        if (QFileInfo(candidate).isFile()) {
            out.script = QFileInfo(candidate).absoluteFilePath();
            break;
        }
    }
    if (out.script.isEmpty()) out.error = "Ghidra bridge script not found (tools/ghidra).";
    return out;
}

bool GhidraClient::available() const
{
    return process_ && process_->state() == QProcess::Running;
}

void GhidraClient::setStatus(const QString& status, const QString& detail)
{
    if (status_ == status && detail_ == detail) return;
    status_ = status;
    detail_ = detail;
    std::fprintf(stderr, "ghidra: %s%s%s\n", status.toUtf8().constData(),
                 detail.isEmpty() ? "" : " - ", detail.toUtf8().constData());
    emit statusChanged(status_, detail_);
}

void GhidraClient::openSample(const QString& path, quint64 loadedBase)
{
    const QString absolute = QFileInfo(path).absoluteFilePath();
    if (samplePath_ == absolute && process_ && process_->state() == QProcess::Running) {
        loadedBase_ = loadedBase;
        return;
    }
    closeSample();
    samplePath_ = absolute;
    loadedBase_ = loadedBase;
    ghidraBase_ = 0;
    ready_ = false;
    opening_ = false;
    nextId_ = 1;
    openId_ = -1;
    pendingDecompiles_.clear();
    inFlight_.clear();
    decompileById_.clear();
    buffer_.clear();
    stderrTail_.clear();

    const Paths paths = locate();
    if (!paths.ok()) {
        setStatus("Ghidra unavailable", paths.error);
        return;
    }
    startProcess(paths);
}

void GhidraClient::startProcess(const Paths& paths)
{
    process_ = new QProcess(this);
    process_->setProcessChannelMode(QProcess::SeparateChannels);
    process_->setWorkingDirectory(QFileInfo(paths.script).absolutePath());
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert("GHIDRA_INSTALL_DIR", paths.ghidraDir);
    env.insert("PYTHONUNBUFFERED", "1");
    env.insert("PYTHONWARNINGS", "ignore");
    process_->setProcessEnvironment(env);
    process_->setProgram(paths.python);
    process_->setArguments({paths.script});

    connect(process_, &QProcess::started, this, [this] {
        setStatus("Ghidra analyzing", "Decompiler starting");
        openId_ = nextId_++;
        opening_ = true;
        QJsonObject request;
        request["id"] = openId_;
        request["cmd"] = "open";
        request["path"] = samplePath_;
        sendCommand(QString::fromUtf8(QJsonDocument(request).toJson(QJsonDocument::Compact)));
    });
    connect(process_, &QProcess::readyReadStandardOutput, this, [this] {
        buffer_.append(process_->readAllStandardOutput());
        for (;;) {
            const int nl = buffer_.indexOf('\n');
            if (nl < 0) break;
            const QByteArray line = buffer_.left(nl).trimmed();
            buffer_.remove(0, nl + 1);
            if (!line.isEmpty()) handleLine(line);
        }
        // A pathological bridge that never emits a newline must not grow the
        // GUI's heap without bound.
        if (buffer_.size() > 8 * 1024 * 1024) buffer_.clear();
    });
    connect(process_, &QProcess::readyReadStandardError, this, [this] {
        stderrTail_.append(process_->readAllStandardError());
        if (stderrTail_.size() > 8000)
            stderrTail_ = stderrTail_.right(4000);
    });
    connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            ready_ = false;
            opening_ = false;
            setStatus("Ghidra unavailable",
                      "Failed to start " + (process_ ? process_->program() : QString()) +
                          ". Check the PyGhidra venv.");
        }
    });
    connect(process_, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this](int code, QProcess::ExitStatus) {
                ready_ = false;
                opening_ = false;
                QString detail = "Ghidra bridge exited with code " + QString::number(code) + ".";
                const QString stderrText = QString::fromLocal8Bit(stderrTail_).trimmed();
                if (!stderrText.isEmpty()) {
                    const QStringList lines = stderrText.split('\n', Qt::SkipEmptyParts);
                    if (!lines.isEmpty()) detail += " " + lines.last().trimmed();
                }
                for (auto it = decompileById_.constBegin(); it != decompileById_.constEnd(); ++it)
                    emit decompileFailed(it.value(), "Ghidra bridge stopped");
                decompileById_.clear();
                inFlight_.clear();
                setStatus("Ghidra stopped", detail);
            });

    process_->start();
    if (!process_->waitForStarted(5000)) {
        setStatus("Ghidra unavailable",
                  "Failed to start " + paths.python + ". Check tools/ghidra/setup_ghidra.sh.");
    }
}

void GhidraClient::closeSample()
{
    pendingDecompiles_.clear();
    inFlight_.clear();
    decompileById_.clear();
    ready_ = false;
    opening_ = false;
    if (!process_) return;
    QProcess* process = process_;
    // Detach first: waiting for the process pumps its readyRead signals, and
    // those handlers must not touch a client that is already tearing down.
    QObject::disconnect(process, nullptr, this, nullptr);
    if (process->state() == QProcess::Running) {
        QJsonObject request;
        request["id"] = nextId_++;
        request["cmd"] = "close";
        process->write(QJsonDocument(request).toJson(QJsonDocument::Compact) + "\n");
        process->closeWriteChannel();
        if (!process->waitForFinished(1500)) {
            process->kill();
            process->waitForFinished(500);
        }
    }
    process_ = nullptr;
    process->deleteLater();
}

void GhidraClient::sendCommand(const QString& command)
{
    if (!process_ || process_->state() != QProcess::Running) return;
    process_->write(command.toUtf8());
    process_->write("\n");
}

void GhidraClient::requestDecompile(quint64 addr)
{
    if (!addr || !available()) return;
    if (!ready_) {
        if (opening_ && !pendingDecompiles_.contains(addr))
            pendingDecompiles_.enqueue(addr);
        return;
    }
    if (inFlight_.contains(addr)) return;
    sendDecompile(addr);
}

void GhidraClient::sendDecompile(quint64 addr)
{
    const qint64 id = nextId_++;
    decompileById_.insert(id, addr);
    inFlight_.insert(addr);
    QJsonObject request;
    request["id"] = id;
    request["cmd"] = "decompile";
    request["addr"] = hexAddress(toGhidraAddress(addr));
    sendCommand(QString::fromUtf8(QJsonDocument(request).toJson(QJsonDocument::Compact)));
}

quint64 GhidraClient::toLoadedAddress(quint64 ghidraAddr) const
{
    if (!ghidraBase_) return ghidraAddr;
    return loadedBase_ + (ghidraAddr - ghidraBase_);
}

quint64 GhidraClient::toGhidraAddress(quint64 loadedAddr) const
{
    if (!ghidraBase_) return loadedAddr;
    return ghidraBase_ + (loadedAddr - loadedBase_);
}

void GhidraClient::handleLine(const QByteArray& line)
{
    if (!line.startsWith(kMarker)) return;
    const QByteArray payload = line.mid((int)std::strlen(kMarker));
    QJsonParseError parseError{};
    const QJsonDocument doc = QJsonDocument::fromJson(payload, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) return;
    const QJsonObject object = doc.object();

    const QString event = object.value("event").toString();
    const qint64 id = (qint64)object.value("id").toDouble(-1);
    const bool ok = object.value("ok").toBool(false);

    if (event == "fatal") {
        ready_ = false;
        opening_ = false;
        setStatus("Ghidra failed", object.value("error").toString());
        return;
    }
    if (event == "boot") {
        setStatus("Ghidra analyzing", "Ghidra started; opening sample");
        return;
    }
    if (event == "opened") {
        ghidraBase_ = parseAddress(object.value("image_base").toString());
        ready_ = true;
        opening_ = false;
        QHash<quint64, QString> names;
        QHash<quint64, QString> signatures;
        const QJsonArray functions = object.value("functions").toArray();
        for (const QJsonValue& value : functions) {
            const QJsonObject fn = value.toObject();
            const quint64 addr = toLoadedAddress(parseAddress(fn.value("addr").toString()));
            if (!addr) continue;
            const QString name = fn.value("name").toString();
            if (!name.isEmpty() && !name.startsWith('.')) names.insert(addr, name);
            const QString signature = fn.value("signature").toString();
            if (!signature.isEmpty()) signatures.insert(addr, signature);
        }
        setStatus("Ghidra ready",
                  QString("Ghidra · %1 functions · base %2")
                      .arg(names.size())
                      .arg(hexAddress(loadedBase_)));
        emit symbolsReady(names, signatures);
        const QQueue<quint64> pending = pendingDecompiles_;
        pendingDecompiles_.clear();
        for (quint64 addr : pending) sendDecompile(addr);
        return;
    }
    if (event == "decompiled") {
        const quint64 loadedAddr = decompileById_.take(id);
        if (!loadedAddr) return;
        inFlight_.remove(loadedAddr);
        const QString name = object.value("name").toString();
        const QString signature = object.value("signature").toString();
        emit decompiled(loadedAddr, name, signature, object.value("code").toString());
        if (status_ != "Ghidra ready") setStatus("Ghidra ready", detail_);
        return;
    }

    if (!ok) {
        const QString error = object.value("error").toString("Ghidra request failed");
        if (id == openId_) {
            ready_ = false;
            opening_ = false;
            setStatus("Ghidra failed", error);
            return;
        }
        const quint64 loadedAddr = decompileById_.take(id);
        if (loadedAddr) {
            inFlight_.remove(loadedAddr);
            emit decompileFailed(loadedAddr, error);
        }
    }
}

bool GhidraClient::waitUntilReady(int timeoutMs, QString* error)
{
    if (!available()) {
        *error = status_ + (detail_.isEmpty() ? QString() : ": " + detail_);
        return false;
    }
    QElapsedTimer timer;
    timer.start();
    while (!ready_) {
        if (status_.contains("failed", Qt::CaseInsensitive) ||
            status_.contains("stopped", Qt::CaseInsensitive) ||
            status_.contains("unavailable", Qt::CaseInsensitive)) {
            *error = status_;
            if (!detail_.isEmpty()) *error += ": " + detail_;
            return false;
        }
        const qint64 remaining = timeoutMs - timer.elapsed();
        if (remaining <= 0) {
            *error = "timed out waiting for Ghidra analysis";
            return false;
        }
        QEventLoop loop;
        QTimer poll;
        poll.setSingleShot(true);
        QObject::connect(&poll, &QTimer::timeout, &loop, &QEventLoop::quit);
        poll.start((int)std::clamp<qint64>(remaining, 50, 150));
        loop.exec();
    }
    return true;
}

QString GhidraClient::decompileBlocking(quint64 loadedAddr, int timeoutMs, QString* error)
{
    if (!waitUntilReady(timeoutMs, error)) return {};

    QEventLoop wait;
    bool done = false;
    QString code;
    QString failure;
    const auto decompiledConnection = connect(
        this, &GhidraClient::decompiled, &wait,
        [&](quint64 addr, const QString&, const QString&, const QString& c) {
            if (addr != loadedAddr) return;
            done = true;
            code = c;
            wait.quit();
        });
    const auto failedConnection = connect(
        this, &GhidraClient::decompileFailed, &wait,
        [&](quint64 addr, const QString& message) {
            if (addr != loadedAddr) return;
            done = true;
            failure = message;
            wait.quit();
        });

    requestDecompile(loadedAddr);
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &wait, &QEventLoop::quit);
    deadline.start(timeoutMs);
    if (!done) wait.exec();
    QObject::disconnect(decompiledConnection);
    QObject::disconnect(failedConnection);

    if (!code.isEmpty()) return code;
    if (!failure.isEmpty()) {
        *error = failure;
        return {};
    }
    *error = "Ghidra decompile timed out";
    return {};
}
