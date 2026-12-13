#include "ida/query.h"

#include <QJsonArray>
#include <QJsonValue>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>

namespace ida {
namespace {

QJsonObject jsonError(const QString& message)
{
    return QJsonObject{{"ok", false}, {"error", message}};
}

quint64 parseAddress(const QString& text, bool* ok)
{
    QString value = text.trimmed();
    const bool hex = value.startsWith("0x", Qt::CaseInsensitive) ||
                     value.contains(QRegularExpression("[a-fA-F]"));
    if (value.startsWith("0x", Qt::CaseInsensitive)) value = value.mid(2);
    quint64 out = value.toULongLong(ok, hex ? 16 : 10);
    if (!*ok) out = value.toULongLong(ok, 16);
    return *ok ? out : 0;
}

QString hexCompact(quint64 value)
{
    return "0x" + QString::number(value, 16).toUpper();
}

QString kindName(FunctionKind kind)
{
    switch (kind) {
    case FunctionKind::Entry: return "entry";
    case FunctionKind::Export: return "export";
    case FunctionKind::ImportThunk: return "thunk";
    case FunctionKind::TlsCallback: return "tls";
    case FunctionKind::Local: break;
    }
    return "local";
}

QString instructionBytes(const Instruction& insn)
{
    QString out;
    for (quint32 i = 0; i < insn.size && i < 15; i++) {
        if (i) out += ' ';
        out += QString("%1").arg(insn.bytes[i], 2, 16, QChar('0')).toUpper();
    }
    return out;
}

QString instructionText(const Instruction& insn)
{
    return insn.operands.isEmpty() ? insn.mnemonic
                                   : insn.mnemonic + " " + insn.operands;
}

QJsonObject functionToJson(const Analysis& analysis, const Function& fn)
{
    QJsonArray callers;
    QJsonArray callerNames;
    for (quint64 caller : fn.callers) {
        callers.append(hexCompact(caller));
        const Function* source = analysis.functionAt(caller);
        callerNames.append(source ? source->name : hexCompact(caller));
    }
    QJsonObject out;
    out["name"] = fn.name;
    out["address"] = hexCompact(fn.start);
    out["end"] = hexCompact(fn.end);
    out["size"] = (double)(fn.end > fn.start ? fn.end - fn.start : 0);
    out["instructions"] = fn.instructions;
    out["kind"] = kindName(fn.kind);
    out["signature"] = fn.signature;
    out["callers"] = callers;
    out["caller_names"] = callerNames;
    if (fn.kind == FunctionKind::ImportThunk) {
        out["module"] = fn.module;
        out["import"] = fn.importName;
    }
    return out;
}

QJsonObject instructionToJson(const Instruction& insn)
{
    QJsonObject out;
    out["address"] = hexCompact(insn.addr);
    out["bytes"] = instructionBytes(insn);
    out["text"] = instructionText(insn);
    out["comment"] = insn.comment;
    if (insn.target) out["target"] = hexCompact(insn.target);
    if (insn.call) out["call"] = true;
    if (insn.jump) out["jump"] = true;
    if (insn.ret) out["ret"] = true;
    return out;
}

} // namespace

quint64 resolveAddressQuery(const Analysis& analysis, const QJsonObject& args,
                            QString* error)
{
    const QJsonValue addressValue = args.value("address");
    if (!addressValue.isUndefined() && !addressValue.isNull()) {
        QString text;
        if (addressValue.isString()) {
            text = addressValue.toString();
        } else if (addressValue.isDouble()) {
            text = "0x" + QString::number((quint64)addressValue.toDouble(), 16);
        }
        bool ok = false;
        const quint64 address = parseAddress(text, &ok);
        if (!ok || !address) {
            *error = "invalid address: " + text;
            return 0;
        }
        return address;
    }

    QString query = args.value("function").toString();
    if (query.isEmpty()) query = args.value("name").toString();
    if (!query.isEmpty()) {
        for (auto it = analysis.functions.constBegin();
             it != analysis.functions.constEnd(); ++it) {
            if (it->name.compare(query, Qt::CaseInsensitive) == 0) return it.key();
        }
        for (auto it = analysis.functions.constBegin();
             it != analysis.functions.constEnd(); ++it) {
            if (it->name.contains(query, Qt::CaseInsensitive)) return it.key();
        }
        *error = "no function matches " + query;
        return 0;
    }
    if (!analysis.entry) {
        *error = "image has no entry point; pass an address or function";
        return 0;
    }
    return analysis.entry;
}

QJsonObject functionsQuery(const Analysis& analysis, const QJsonObject& args)
{
    const QString filter = args.value("filter").toString();
    const int limit = std::clamp(args.value("limit").toInt(500), 1, 20000);
    const int offset = std::max(0, args.value("offset").toInt(0));

    QJsonArray functions;
    int matched = 0;
    for (auto it = analysis.functions.constBegin();
         it != analysis.functions.constEnd(); ++it) {
        const Function& fn = it.value();
        if (!filter.isEmpty()) {
            const QString blob =
                fn.name + " " + hexCompact(fn.start) + " " + fn.signature;
            if (!blob.contains(filter, Qt::CaseInsensitive)) continue;
        }
        if (matched++ < offset) continue;
        if (functions.size() >= limit) continue;
        functions.append(functionToJson(analysis, fn));
    }

    QJsonObject out;
    out["ok"] = true;
    out["image_base"] = hexCompact(analysis.imageBase);
    out["entry"] = hexCompact(analysis.entry);
    out["total"] = matched;
    out["offset"] = offset;
    out["limit"] = limit;
    out["functions"] = functions;
    return out;
}

QJsonObject disassemblyQuery(const Analysis& analysis, const QJsonObject& args)
{
    QString error;
    quint64 start = resolveAddressQuery(analysis, args, &error);
    if (!start) return jsonError(error);

    const Function* fn = analysis.functionContaining(start);
    if (analysis.indexOf(start) < 0) {
        if (!fn) return jsonError(hexCompact(start) + " is outside the image's code");
        start = fn->start;
    }
    int index = analysis.indexOf(start);
    if (index < 0) return jsonError("no decoded instruction at " + hexCompact(start));

    const int offset = std::max(0, args.value("offset").toInt(0));
    const int limit = std::clamp(args.value("limit").toInt(200), 1, 5000);
    index += offset;
    if (index >= analysis.code.size())
        return jsonError("offset runs past the end of the listing");

    fn = analysis.functionContaining(analysis.code[index].addr);
    const quint64 end = fn ? fn->end : 0;
    QJsonArray instructions;
    for (int i = index; i < analysis.code.size() && instructions.size() < limit; i++) {
        const Instruction& insn = analysis.code[i];
        if (end && insn.addr >= end) break;
        instructions.append(instructionToJson(insn));
    }

    QJsonObject out;
    out["ok"] = true;
    out["address"] = hexCompact(analysis.code[index].addr);
    out["count"] = instructions.size();
    out["instructions"] = instructions;
    if (fn) out["function"] = functionToJson(analysis, *fn);
    return out;
}

QJsonObject xrefsQuery(const Analysis& analysis, const QJsonObject& args)
{
    QString error;
    const quint64 query = resolveAddressQuery(analysis, args, &error);
    if (!query) return jsonError(error);
    const Function* fn = analysis.functionContaining(query);
    if (!fn) return jsonError(hexCompact(query) + " is not inside a function");

    QJsonArray callers;
    for (quint64 caller : fn->callers) {
        const Function* source = analysis.functionAt(caller);
        callers.append(QJsonObject{{"address", hexCompact(caller)},
                                   {"name", source ? source->name : hexCompact(caller)}});
    }

    QSet<quint64> calleeSet;
    QSet<QString> importSet;
    QJsonArray imports;
    const int index = analysis.indexOf(fn->start);
    if (index >= 0) {
        for (int i = index; i < analysis.code.size() && analysis.code[i].addr < fn->end; i++) {
            const Instruction& insn = analysis.code[i];
            if (insn.target && (insn.call || insn.jump) &&
                analysis.functions.contains(insn.target))
                calleeSet.insert(insn.target);
            if (insn.memTarget) {
                const QString imp = analysis.importNameAt(insn.memTarget);
                if (!imp.isEmpty() && !importSet.contains(imp)) {
                    importSet.insert(imp);
                    imports.append(QJsonObject{{"name", imp},
                                               {"address", hexCompact(insn.memTarget)}});
                }
            }
        }
    }

    QJsonArray callees;
    for (quint64 target : calleeSet) {
        const Function* callee = analysis.functionAt(target);
        callees.append(QJsonObject{{"address", hexCompact(target)},
                                   {"name", callee ? callee->name : hexCompact(target)}});
    }

    QJsonObject out;
    out["ok"] = true;
    out["function"] = functionToJson(analysis, *fn);
    out["callers"] = callers;
    out["callees"] = callees;
    out["imports"] = imports;
    return out;
}

QJsonObject importsQuery(const Analysis& analysis, const QJsonObject& args)
{
    const QString filter = args.value("filter").toString();
    const int limit = std::clamp(args.value("limit").toInt(500), 1, 5000);

    QHash<quint64, QJsonArray> thunksByIat;
    for (const Instruction& insn : analysis.code) {
        if (insn.mnemonic != "jmp" || !insn.memTarget) continue;
        if (!analysis.imports.contains(insn.memTarget)) continue;
        thunksByIat[insn.memTarget].append(hexCompact(insn.addr));
    }

    QList<quint64> keys = analysis.imports.keys();
    std::sort(keys.begin(), keys.end());
    QJsonArray imports;
    int matched = 0;
    for (quint64 iat : keys) {
        const ImportSlot& slot = analysis.imports[iat];
        if (!filter.isEmpty()) {
            const QString blob = slot.module + " " + slot.name;
            if (!blob.contains(filter, Qt::CaseInsensitive)) continue;
        }
        matched++;
        if (imports.size() >= limit) continue;
        QJsonObject entry;
        entry["module"] = slot.module;
        entry["name"] = slot.name;
        entry["display"] = analysis.importNameAt(iat);
        entry["iat"] = hexCompact(iat);
        entry["thunks"] = thunksByIat.value(iat);
        imports.append(entry);
    }

    QJsonObject out;
    out["ok"] = true;
    out["total"] = matched;
    out["imports"] = imports;
    return out;
}

} // namespace ida
