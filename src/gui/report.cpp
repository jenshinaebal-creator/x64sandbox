#include "gui/report.h"

#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>

#include <algorithm>

namespace {

QString humanBytes(quint64 n)
{
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = (double)n;
    int unit = 0;
    while (v >= 1024.0 && unit < 4) {
        v /= 1024.0;
        unit++;
    }
    if (unit == 0) return QString::number(n) + " B";
    return QString::number(v, 'f', 1) + " " + units[unit];
}

QString protectName(quint64 protect)
{
    switch (protect & 0xFF) {
    case 0x01: return "NOACCESS";
    case 0x02: return "R";
    case 0x04: return "RW";
    case 0x08: return "WC";
    case 0x10: return "X";
    case 0x20: return "RX";
    case 0x40: return "RWX";
    case 0x80: return "XR";
    default: break;
    }
    return QString("0x%1").arg(protect, 0, 16);
}

QString mdCell(QString text)
{
    text.replace('|', "\\|");
    text.replace('\n', ' ');
    text.replace('\r', ' ');
    if (text.size() > 160) text = text.left(157) + "...";
    return text;
}

bool interestingString(const QString& text)
{
    static const QStringList needles = {
        "http", "https", "ftp", "cmd", "powershell", "wscript", "cscript",
        "rundll32", "regsvr32", "mshta", "schtasks", "CreateProcess", "ShellExecute",
        "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "LoadLibrary",
        "GetProcAddress", "socket", "connect", "recv", "send", "InternetOpen",
        "WinHttp", "WinInet", "\\\\", "HKEY_", "HKLM", "HKCU", "AppData", "Temp",
        "Startup", "CurrentVersion\\Run", ".dll", ".exe", ".bat", ".ps1", ".vbs",
        "password", "token", "wallet", "bitcoin", "encrypt", "decrypt", "key",
        "Global\\", "Local\\", "mutex", "Mozilla", "Chrome", "Telegram"
    };
    for (const QString& needle : needles) {
        if (text.contains(needle, Qt::CaseInsensitive)) return true;
    }
    return false;
}

QStringList pickStrings(const QVector<StringRecord>& strings, int limit)
{
    QStringList out;
    QSet<QString> seen;
    for (const StringRecord& s : strings) {
        if (out.size() >= limit) break;
        if (s.text.size() < 6) continue;
        if (!interestingString(s.text)) continue;
        if (seen.contains(s.text)) continue;
        seen.insert(s.text);
        out << QString("0x%1  %2").arg(s.addr, 16, 16, QChar('0')).arg(s.text.left(300));
    }
    return out;
}

QJsonArray iocsJson(const QVector<IocRecord>& iocs)
{
    QJsonArray arr;
    for (const IocRecord& ioc : iocs) {
        arr.append(QJsonObject{
            {"kind", ioc.kind},
            {"value", ioc.value},
            {"address", (double)ioc.addr},
            {"hits", (double)ioc.hits},
        });
    }
    return arr;
}

QJsonArray stringsJson(const QStringList& strings)
{
    QJsonArray arr;
    for (const QString& s : strings) arr.append(s);
    return arr;
}

} // namespace

QString buildMarkdownReport(const ReportInput& in)
{
    QString md;
    md += "# x64 Sandbox analysis report\n\n";
    md += QString("_Generated %1_\n\n")
              .arg(QDateTime::currentDateTime().toString(Qt::ISODate));
    md += "## Sample\n\n";
    md += QString("- **Path:** `%1`\n").arg(in.samplePath);
    md += QString("- **Size:** %1 (%2 bytes)\n").arg(humanBytes(in.size)).arg(in.size);
    md += QString("- **SHA-256:** `%1`\n").arg(in.sha256);
    md += QString("- **MD5:** `%1`\n").arg(in.md5);
    md += QString("- **Machine:** %1\n").arg(in.machine);
    md += QString("- **File entropy:** %1 bits/byte\n").arg(in.entropy, 0, 'f', 2);
    md += QString("- **Image base:** 0x%1\n").arg(in.imageBase, 0, 16);
    md += QString("- **Entry point:** 0x%1\n").arg(in.entryPoint, 0, 16);
    md += QString("- **Instructions executed:** %1\n").arg(in.instructions);
    md += QString("- **Final state:** %1\n\n").arg(in.status);

    md += QString("## Indicators of compromise (%1)\n\n").arg(in.iocs.size());
    if (in.iocs.isEmpty()) {
        md += "_None extracted._\n\n";
    } else {
        md += "| Kind | Value | Address | Hits |\n|---|---|---|---:|\n";
        int shown = 0;
        for (const IocRecord& ioc : in.iocs) {
            if (shown++ >= 500) break;
            md += QString("| %1 | `%2` | 0x%3 | %4 |\n")
                      .arg(mdCell(ioc.kind), mdCell(ioc.value))
                      .arg(ioc.addr, 16, 16, QChar('0'))
                      .arg(ioc.hits);
        }
        if (in.iocs.size() > 500) md += "\n_Truncated to the first 500 indicators._\n";
        md += "\n";
    }

    md += "## API call frequency\n\n";
    if (in.apiStats.isEmpty()) {
        md += "_No API calls logged._\n\n";
    } else {
        md += "| API | Module | Calls |\n|---|---|---:|\n";
        int shown = 0;
        for (const ApiStat& stat : in.apiStats) {
            if (shown++ >= 100) break;
            md += QString("| %1 | %2 | %3 |\n")
                      .arg(mdCell(stat.name), mdCell(stat.module))
                      .arg(stat.count);
        }
        md += "\n";
    }

    const QStringList strings = pickStrings(in.strings, 200);
    md += QString("## Interesting strings (%1 shown)\n\n").arg(strings.size());
    if (strings.isEmpty()) {
        md += "_None matched the interest heuristics._\n\n";
    } else {
        md += "```text\n";
        for (const QString& s : strings) md += s + "\n";
        md += "```\n\n";
    }

    md += QString("## Memory map (%1 regions)\n\n").arg(in.regions.size());
    if (in.regions.isEmpty()) {
        md += "_No regions reported._\n\n";
    } else {
        md += "| Base | Size | Protect |\n|---|---:|---|\n";
        int shown = 0;
        for (const MemoryRegionInfo& r : in.regions) {
            if (shown++ >= 200) break;
            md += QString("| 0x%1 | %2 | %3 |\n")
                      .arg(r.base, 16, 16, QChar('0'))
                      .arg(humanBytes(r.size), protectName(r.protect));
        }
        md += "\n";
    }

    md += "## Console tail\n\n```text\n";
    for (const QString& line : in.consoleTail) md += line + "\n";
    md += "```\n";
    return md;
}

QJsonObject buildJsonReport(const ReportInput& in)
{
    QJsonObject root;
    root["generated"] = QDateTime::currentDateTime().toString(Qt::ISODate);
    root["sample"] = QJsonObject{
        {"path", in.samplePath},
        {"size", (double)in.size},
        {"sha256", in.sha256},
        {"md5", in.md5},
        {"machine", in.machine},
        {"entropy", in.entropy},
        {"image_base", QString("0x%1").arg(in.imageBase, 16, 16, QChar('0'))},
        {"entry_point", QString("0x%1").arg(in.entryPoint, 16, 16, QChar('0'))},
        {"instructions", (double)in.instructions},
        {"state", in.status},
    };

    QJsonArray apis;
    for (const ApiStat& stat : in.apiStats) {
        apis.append(QJsonObject{
            {"api", stat.name},
            {"module", stat.module},
            {"count", (double)stat.count},
        });
    }
    root["api_calls"] = apis;
    root["iocs"] = iocsJson(in.iocs);
    root["interesting_strings"] = stringsJson(pickStrings(in.strings, 500));

    QJsonArray regions;
    for (const MemoryRegionInfo& r : in.regions) {
        regions.append(QJsonObject{
            {"base", QString("0x%1").arg(r.base, 16, 16, QChar('0'))},
            {"size", (double)r.size},
            {"protect", protectName(r.protect)},
            {"executable", r.executable},
        });
    }
    root["memory_map"] = regions;

    QJsonArray console;
    for (const QString& line : in.consoleTail) console.append(line);
    root["console"] = console;
    return root;
}

bool writeReportFile(const QString& path, const QString& text)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) return false;
    const bool ok = file.write(text.toUtf8()) >= 0;
    file.close();
    return ok;
}
