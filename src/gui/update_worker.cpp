#include "gui/update_worker.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QTimer>
#include <QtEndian>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace {

constexpr int kMaxTextLength = 4096;
constexpr int kMaxStringsPerSweep = 12000;
constexpr int kMaxIocs = 6000;
constexpr int kMaxApiKeys = 8192;
constexpr int kMaxSectionBytes = 4 * 1024 * 1024;

double entropyFromHistogram(const quint64* hist, quint64 total)
{
    if (!total) return 0.0;
    double e = 0.0;
    const double n = (double)total;
    for (int i = 0; i < 256; i++) {
        if (!hist[i]) continue;
        const double p = (double)hist[i] / n;
        e -= p * std::log2(p);
    }
    return e;
}

bool printableValue(const QString& value)
{
    if (value.size() < 4 || value.size() > 1024) return false;
    for (QChar c : value) {
        const ushort u = c.unicode();
        if (u < 0x20 && u != '\t') return false;
        if (u == 0x7F) return false;
    }
    return true;
}

QString machineName(quint16 machine)
{
    switch (machine) {
    case 0x8664: return "AMD64";
    case 0x014c: return "x86";
    case 0xaa64: return "ARM64";
    case 0x01c0:
    case 0x01c4: return "ARM";
    case 0x0200: return "IA64";
    default: break;
    }
    return QString("0x%1").arg(machine, 4, 16, QChar('0'));
}

} // namespace

UpdateWorker::UpdateWorker(QObject* parent) : QObject(parent)
{
    sinceFlush_.start();
    sinceApiEmit_.start();

    patterns_.push_back({"url", QRegularExpression(
        R"re((?i)\b(?:https?|ftp)://[^\s"'<>\\]{3,512})re")});
    patterns_.push_back({"email", QRegularExpression(
        R"re((?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,24}\b)re")});
    patterns_.push_back({"registry", QRegularExpression(
        R"re((?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)(?:\\[^\s"'<>|]{1,255})+)re")});
    patterns_.push_back({"path", QRegularExpression(
        R"re(\b[A-Za-z]:\\(?:[^\s\\/:*?"<>|]+\\){0,16}[^\s\\/:*?"<>|]{1,255})re")});
    patterns_.push_back({"path", QRegularExpression(
        R"re(%[A-Za-z_][A-Za-z0-9_]*%\\(?:[^\s\\/:*?"<>|]+\\){0,16}[^\s\\/:*?"<>|]{1,255})re")});
    patterns_.push_back({"path", QRegularExpression(
        R"re(\\\\[A-Za-z0-9_.\-]+\\[^\s\\/:*?"<>|]{1,255})re")});
    patterns_.push_back({"mutex", QRegularExpression(
        R"re((?i)\b(?:Global|Local)\\[^\s"'<>|]{1,255})re")});
    patterns_.push_back({"ipv4", QRegularExpression(
        R"re(\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b)re")});
    patterns_.push_back({"ipv6", QRegularExpression(
        R"re((?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4})re")});
    patterns_.push_back({"domain", QRegularExpression(
        R"re((?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|ru|su|cn|io|info|biz|xyz|top|onion|de|uk|co|me|app|dev|cloud|online|site|club|live|shop|win|pro|edu|gov|mil|int|br|jp|fr|nl|pl|se|no|fi|dk|cz|sk|hu|ro|bg|gr|tr|ua|by|kz|in|id|kr|tw|hk|sg|au|nz|za|mx|ar|cl|es|it|ch|at|be|ir|iq|il|sa|ae|eg|ma|ng|ke)\b)re")});
}

void UpdateWorker::reset()
{
    iocs_.clear();
    apiStats_.clear();
    iocsDirty_ = false;
    sampleAnalyzed_ = false;
    lastIocReport_ = -1;
    if (statsTimer_) statsTimer_->stop();
    sinceApiEmit_.restart();
    emit iocsReady({});
    emit apiStatsReady({});
}

void UpdateWorker::emitApiStats()
{
    if (apiStats_.isEmpty()) return;
    sinceApiEmit_.restart();
    QVector<ApiStat> stats;
    stats.reserve(apiStats_.size());
    for (const ApiStat& stat : apiStats_) stats.push_back(stat);
    std::sort(stats.begin(), stats.end(), [](const ApiStat& a, const ApiStat& b) {
        if (a.count != b.count) return a.count > b.count;
        if (a.name != b.name) return a.name < b.name;
        return a.module < b.module;
    });
    if (stats.size() > 400) stats.resize(400);
    emit apiStatsReady(stats);
}

void UpdateWorker::harvest(const QString& text, quint64 addr)
{
    if (text.size() < 4) return;
    const QString sample = text.size() > kMaxTextLength ? text.left(kMaxTextLength) : text;

    // API argument formatters escape backslashes for display. Harvesting both
    // the literal text and a de-escaped variant catches real paths, registry
    // keys and mutexes without changing what the guest originally produced.
    QStringList variants{sample};
    QString normalized = sample;
    normalized.replace("\\\\", "\\");
    if (normalized != sample) variants << normalized;

    for (const QString& variant : variants) {
        for (const Pattern& pattern : patterns_) {
            int found = 0;
            auto it = pattern.re.globalMatch(variant);
            while (it.hasNext() && found < 256) {
                QRegularExpressionMatch m = it.next();
                QString value = m.captured(0).trimmed();
                while (!value.isEmpty() && QString(",.;:)]}>'\"").contains(value.back()))
                    value.chop(1);
                if (!printableValue(value)) continue;
                found++;

                const QString key = pattern.kind + QChar(0x1f) + value;
                auto existing = iocs_.find(key);
                if (existing != iocs_.end()) {
                    if (existing->hits < 0xFFFFFFFFu) existing->hits++;
                    iocsDirty_ = true;
                    continue;
                }
                if (iocs_.size() >= kMaxIocs) return;
                IocRecord rec;
                rec.kind = pattern.kind;
                rec.value = value;
                rec.addr = addr;
                rec.hits = 1;
                iocs_.insert(key, rec);
                iocsDirty_ = true;
            }
            if (iocs_.size() >= kMaxIocs) return;
        }
    }
}

void UpdateWorker::flushIocs(bool force)
{
    if (!iocsDirty_ && !force) return;
    if (!force && sinceFlush_.elapsed() < 1000) return;
    sinceFlush_.restart();
    iocsDirty_ = false;

    QVector<IocRecord> out;
    out.reserve(iocs_.size());
    for (const IocRecord& rec : iocs_) out.push_back(rec);
    std::sort(out.begin(), out.end(), [](const IocRecord& a, const IocRecord& b) {
        if (a.kind != b.kind) return a.kind < b.kind;
        return a.value < b.value;
    });
    emit iocsReady(out);
}

void UpdateWorker::analyzeStrings(const QVector<StringRecord>& strings)
{
    const int limit = std::min<int>((int)strings.size(), kMaxStringsPerSweep);
    for (int i = 0; i < limit; i++) {
        const StringRecord& s = strings[i];
        if (s.text.size() < 4) continue;
        harvest(s.text, s.addr);
        if (iocs_.size() >= kMaxIocs) break;
    }
    // A fresh string map is worth publishing immediately; there may be no
    // further API traffic to trigger the throttled flush.
    flushIocs(true);
    if (iocs_.size() != lastIocReport_) {
        lastIocReport_ = iocs_.size();
        emit analysisStatus(QString("strings: scanned %1, tracking %2 indicators")
                                .arg(limit)
                                .arg(iocs_.size()));
    }
}

void UpdateWorker::analyzeApis(const QVector<ApiRecord>& calls)
{
    bool newKeys = false;
    for (const ApiRecord& call : calls) {
        const QString key = call.module + QChar(0x1f) + call.name;
        auto it = apiStats_.find(key);
        if (it != apiStats_.end()) {
            it->count++;
        } else if (apiStats_.size() < kMaxApiKeys) {
            ApiStat stat;
            stat.module = call.module;
            stat.name = call.name;
            stat.count = 1;
            apiStats_.insert(key, stat);
            newKeys = true;
        }
        if (!call.args.isEmpty()) harvest(call.args, 0);
        if (!call.result.isEmpty()) harvest(call.result, 0);
        if (iocs_.size() >= kMaxIocs) break;
    }

    if (newKeys || !calls.isEmpty()) {
        if (!statsTimer_) {
            statsTimer_ = new QTimer(this);
            statsTimer_->setSingleShot(true);
            statsTimer_->setInterval(600);
            connect(statsTimer_, &QTimer::timeout, this, &UpdateWorker::emitApiStats);
        }
        if (sinceApiEmit_.elapsed() >= 500) {
            emitApiStats();
        } else {
            statsTimer_->start();
        }
    }
    flushIocs(false);
}

double UpdateWorker::entropyOf(const QByteArray& data)
{
    quint64 hist[256] = {};
    for (char ch : data) hist[(unsigned char)ch]++;
    return entropyFromHistogram(hist, (quint64)data.size());
}

void UpdateWorker::parseSections(QFile& file, SampleInfo& info, const QByteArray& header)
{
    const auto u16 = [&header](qint64 off) -> quint16 {
        if (off < 0 || off + 2 > header.size()) return 0;
        return qFromLittleEndian<quint16>(
            reinterpret_cast<const uchar*>(header.constData() + off));
    };
    const auto u32 = [&header](qint64 off) -> quint32 {
        if (off < 0 || off + 4 > header.size()) return 0;
        return qFromLittleEndian<quint32>(
            reinterpret_cast<const uchar*>(header.constData() + off));
    };

    if (u16(0) != 0x5A4D) return;
    const qint64 pe = (qint64)u32(0x3C);
    if (pe < 0 || pe + 24 > header.size()) return;
    if (std::memcmp(header.constData() + pe, "PE\0\0", 4) != 0) return;

    const quint16 machine = u16(pe + 4);
    const quint16 sectionCount = u16(pe + 6);
    const quint16 optionalSize = u16(pe + 20);
    const qint64 tableOff = pe + 24 + optionalSize;

    const qint64 opt = pe + 24;
    if (opt + 32 <= header.size()) {
        const quint16 magic = u16(opt);
        if (info.imageBase == 0) {
            if (magic == 0x20B)
                info.imageBase = (quint64)qFromLittleEndian<quint64>(
                    reinterpret_cast<const uchar*>(header.constData() + opt + 24));
            else
                info.imageBase = (quint64)u32(opt + 28);
        }
        if (info.entryPoint == 0) info.entryPoint = info.imageBase + u32(opt + 16);
    }

    info.sections = sectionCount;
    info.machine = machineName(machine);

    const int parsed = std::min<int>(sectionCount, 96);
    if (parsed <= 0) return;
    if (!file.seek(tableOff)) return;
    QByteArray table = file.read(parsed * 40);
    if (table.size() < parsed * 40) return;

    for (int i = 0; i < parsed; i++) {
        const char* row = table.constData() + i * 40;
        char rawName[9] = {};
        std::memcpy(rawName, row, 8);
        QString name = QString::fromLatin1(rawName).trimmed();
        if (name.isEmpty()) name = QString("<unnamed %1>").arg(i);

        const quint32 rawSize = qFromLittleEndian<quint32>(
            reinterpret_cast<const uchar*>(row + 16));
        const quint32 rawPtr = qFromLittleEndian<quint32>(
            reinterpret_cast<const uchar*>(row + 20));

        double entropy = 0.0;
        int readBytes = 0;
        if (rawSize && rawPtr && (qint64)rawPtr < file.size()) {
            const qint64 want = std::min<qint64>(
                rawSize, std::min<qint64>(kMaxSectionBytes, file.size() - (qint64)rawPtr));
            if (want > 0 && file.seek((qint64)rawPtr)) {
                QByteArray bytes = file.read(want);
                readBytes = bytes.size();
                entropy = entropyOf(bytes);
            }
        }

        info.sectionNames << name;
        info.sectionDetails << QString("%1  raw 0x%2  entropy %3")
                                   .arg(name)
                                   .arg(rawSize, 0, 16)
                                   .arg(entropy, 0, 'f', 2);
        (void)readBytes;
    }
}

void UpdateWorker::analyzeSample(const QString& path, quint64 imageBase, quint64 entryPoint)
{
    SampleInfo info;
    info.path = path;
    info.imageBase = imageBase;
    info.entryPoint = entryPoint;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        emit sampleInfoReady(info);
        return;
    }
    info.size = (quint64)file.size();

    QCryptographicHash sha(QCryptographicHash::Sha256);
    QCryptographicHash md5(QCryptographicHash::Md5);
    quint64 hist[256] = {};
    quint64 total = 0;
    QByteArray header;
    QByteArray chunk;
    while (!(chunk = file.read(1 << 20)).isEmpty()) {
        if (header.size() < 0x1000) header += chunk.left(0x1000 - header.size());
        sha.addData(chunk);
        md5.addData(chunk);
        for (char ch : chunk) hist[(unsigned char)ch]++;
        total += (quint64)chunk.size();
    }

    info.sha256 = QString::fromLatin1(sha.result().toHex());
    info.md5 = QString::fromLatin1(md5.result().toHex());
    info.entropy = entropyFromHistogram(hist, total);

    if (header.size() >= 0x40) parseSections(file, info, header);

    sampleAnalyzed_ = true;
    emit sampleInfoReady(info);
    emit analysisStatus(QString("sample: %1 section(s) · sha256 %2… · entropy %3")
                            .arg(info.sections)
                            .arg(info.sha256.left(16), QString::number(info.entropy, 'f', 2)));
}
