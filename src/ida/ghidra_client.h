#pragma once

#include <QByteArray>
#include <QHash>
#include <QObject>
#include <QProcess>
#include <QQueue>
#include <QSet>
#include <QString>

// Drives tools/ghidra/ghidra_bridge.py over a marker-framed JSON line
// protocol. Ghidra analysis runs once per sample in a background process;
// decompilation requests are served from that live session.
class GhidraClient : public QObject {
    Q_OBJECT
public:
    explicit GhidraClient(QObject* parent = nullptr);
    ~GhidraClient() override;

    void openSample(const QString& path, quint64 loadedBase);
    void closeSample();
    void requestDecompile(quint64 addr);
    bool waitUntilReady(int timeoutMs, QString* error);
    QString decompileBlocking(quint64 loadedAddr, int timeoutMs, QString* error);

    bool ready() const { return ready_; }
    bool available() const;
    QString statusText() const { return status_; }
    QString detailText() const { return detail_; }

signals:
    void statusChanged(const QString& status, const QString& detail);
    void symbolsReady(const QHash<quint64, QString>& names,
                      const QHash<quint64, QString>& signatures);
    void decompiled(quint64 addr, const QString& name, const QString& signature,
                    const QString& code);
    void decompileFailed(quint64 addr, const QString& error);

private:
    struct Paths {
        QString ghidraDir;
        QString python;
        QString script;
        QString error;
        bool ok() const { return !ghidraDir.isEmpty() && !python.isEmpty() && !script.isEmpty(); }
    };

    static Paths locate();
    void startProcess(const Paths& paths);
    void sendCommand(const QString& command);
    void sendDecompile(quint64 addr);
    void setStatus(const QString& status, const QString& detail = QString());
    void handleLine(const QByteArray& line);
    void handleOpened(const QByteArray& json);
    void handleDecompiled(const QByteArray& json, qint64 id);
    void stopProcess();
    quint64 toLoadedAddress(quint64 ghidraAddr) const;
    quint64 toGhidraAddress(quint64 loadedAddr) const;

    QProcess* process_ = nullptr;
    QString samplePath_;
    quint64 loadedBase_ = 0;
    quint64 ghidraBase_ = 0;
    bool ready_ = false;
    bool opening_ = false;
    qint64 nextId_ = 1;
    qint64 openId_ = -1;
    QQueue<quint64> pendingDecompiles_;
    QSet<quint64> inFlight_;
    QHash<qint64, quint64> decompileById_;
    QByteArray buffer_;
    QByteArray stderrTail_;
    QString status_ = "Ghidra unavailable";
    QString detail_;
};
