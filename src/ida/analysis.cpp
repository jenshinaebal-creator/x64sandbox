#include "ida/analysis.h"

#include "pe/pe.h"

#include <capstone/capstone.h>

#include <QFileInfo>
#include <QSet>
#include <QStringList>

#include <algorithm>
#include <cstring>
#include <vector>

namespace ida {
namespace {

constexpr int kMaxInstructions = 4000000;
constexpr int kMaxStringBytes = 160;

QString sanitizeSymbol(const QString& name)
{
    QString out;
    out.reserve(name.size());
    for (const QChar ch : name) {
        if (ch.isLetterOrNumber() || ch == '_' || ch == '@' || ch == '?')
            out.append(ch);
        else
            out.append('_');
    }
    return out;
}

QString symbolSuffix(quint64 addr, bool is64)
{
    Q_UNUSED(is64);
    return QString::number(addr, 16).toUpper();
}

QString importDisplayName(const QString& module, const QString& name, quint16 ordinal)
{
    return prettyModuleName(module) + "!" +
           (name.isEmpty() ? QStringLiteral("ord_%1").arg(ordinal) : name);
}

bool printableAscii(QChar ch)
{
    const ushort u = ch.unicode();
    return u == '\t' || (u >= 0x20 && u < 0x7f);
}

// Reads a NUL-terminated ASCII or UTF-16 string out of the mapped image. The
// scanner only trusts runs of four or more printable characters so a random
// pointer-sized integer never turns into a bogus comment.
QString stringAt(const emu::PeImage& img, quint64 loadedBase, quint64 va)
{
    if (va < loadedBase) return {};
    const quint64 rva64 = va - loadedBase;
    if (rva64 > 0xffffffffull) return {};
    emu::u32 off = 0;
    if (!img.rvaToOffset((emu::u32)rva64, off) || off >= img.data.size())
        return {};
    const size_t avail = std::min<size_t>(kMaxStringBytes, img.data.size() - off);
    if (avail < 8) return {};
    const emu::u8* p = img.data.data() + off;

    // UTF-16LE: every high byte is zero and printable low bytes fill the run.
    int wideLen = 0;
    int widePrintable = 0;
    for (size_t i = 0; i + 1 < avail && wideLen < 96; i += 2, wideLen++) {
        if (p[i] == 0 && p[i + 1] == 0) break;
        if (p[i + 1] != 0) { wideLen = -1; break; }
        if (p[i] >= 0x20 && p[i] < 0x7f) widePrintable++;
    }
    if (wideLen >= 4 && widePrintable * 10 >= wideLen * 9) {
        QVector<ushort> units;
        units.reserve(wideLen);
        for (int i = 0; i < wideLen; i++) units.append(p[i * 2]);
        QString text = QString::fromUtf16(
            reinterpret_cast<const char16_t*>(units.constData()), units.size());
        if (!text.trimmed().isEmpty()) return text;
    }

    int len = 0;
    int printable = 0;
    for (size_t i = 0; i < avail && len < 128; i++, len++) {
        if (p[i] == 0) break;
        if ((p[i] >= 0x20 && p[i] < 0x7f) || p[i] == '\t') printable++;
    }
    if (len < 4 || printable * 10 < len * 9) return {};
    QString text = QString::fromLatin1(reinterpret_cast<const char*>(p), len);
    if (text.trimmed().isEmpty()) return {};

    QString clean;
    clean.reserve(text.size());
    for (QChar ch : text) clean.append(printableAscii(ch) ? ch : QChar(' '));
    return clean;
}

QString quoteString(QString text)
{
    text.replace('"', "\\\"");
    if (text.size() > 72)
        text = text.left(69) + "...";
    return QString("; \"%1\"").arg(text);
}

QString flowComment(const Analysis& analysis, quint64 target, bool withLabel)
{
    if (!target) return {};
    const auto thunk = analysis.thunks.constFind(target);
    if (thunk != analysis.thunks.constEnd()) return "; " + thunk.value();
    const auto fn = analysis.functions.constFind(target);
    if (fn != analysis.functions.constEnd()) return "; " + fn->name;
    if (withLabel) {
        const auto label = analysis.labels.constFind(target);
        if (label != analysis.labels.constEnd()) return "; " + label.value();
    }
    return {};
}

bool isJumpInstruction(csh handle, const cs_insn* insn)
{
    return cs_insn_group(handle, insn, CS_GRP_JUMP) != 0;
}

bool isCallInstruction(csh handle, const cs_insn* insn)
{
    return cs_insn_group(handle, insn, CS_GRP_CALL) != 0;
}

struct ExecSection {
    SectionInfo info;
    QByteArray bytes;
};

bool vaInSection(const SectionInfo& s, quint64 va)
{
    return va >= s.va && va - s.va < std::max<quint64>(s.size, 1);
}

bool vaExecutable(const QVector<SectionInfo>& sections, quint64 va)
{
    for (const SectionInfo& s : sections)
        if (s.executable && vaInSection(s, va)) return true;
    return false;
}

bool vaInDataSection(const QVector<SectionInfo>& sections, quint64 va)
{
    for (const SectionInfo& s : sections)
        if (!s.executable && vaInSection(s, va)) return true;
    return false;
}

void decodeSection(csh handle, const ExecSection& section, Analysis& analysis)
{
    if (section.bytes.isEmpty()) return;
    const uint8_t* code = reinterpret_cast<const uint8_t*>(section.bytes.constData());
    size_t remaining = (size_t)section.bytes.size();
    uint64_t address = section.info.va;
    cs_insn* insn = cs_malloc(handle);
    if (!insn) return;

    while (remaining > 0 && analysis.code.size() < kMaxInstructions) {
        const uint8_t* before = code;
        const uint64_t insnAddr = address;
        if (!cs_disasm_iter(handle, &code, &remaining, &address, insn)) {
            // Undecodable byte: expose it as a db so the listing keeps its
            // address alignment instead of silently dropping the gap.
            Instruction bad;
            bad.addr = insnAddr;
            bad.size = 1;
            bad.bytes[0] = *before;
            bad.mnemonic = QStringLiteral("db");
            bad.operands = QString("0x%1").arg(bad.bytes[0], 2, 16, QChar('0'));
            bad.invalid = true;
            analysis.indexByAddr.insert(bad.addr, analysis.code.size());
            analysis.code.push_back(bad);
            code = before + 1;
            remaining--;
            address = insnAddr + 1;
            continue;
        }

        Instruction out;
        out.addr = insnAddr;
        out.size = insn->size;
        const int copy = std::min<int>(insn->size, 15);
        std::memcpy(out.bytes, insn->bytes, (size_t)copy);
        out.mnemonic = QString::fromLatin1(insn->mnemonic);
        out.operands = QString::fromLatin1(insn->op_str);
        out.call = isCallInstruction(handle, insn);
        out.jump = isJumpInstruction(handle, insn);
        out.conditional = out.jump && insn->id != X86_INS_JMP && insn->id != X86_INS_LJMP;
        out.ret = cs_insn_group(handle, insn, CS_GRP_RET) != 0 ||
                  cs_insn_group(handle, insn, CS_GRP_IRET) != 0;

        if (insn->detail) {
            for (uint8_t i = 0; i < insn->detail->x86.op_count; i++) {
                const cs_x86_op& op = insn->detail->x86.operands[i];
                if (op.type == X86_OP_MEM) {
                    if (op.mem.base == X86_REG_RIP) {
                        out.memTarget = insnAddr + insn->size + (quint64)op.mem.disp;
                    } else if (op.mem.base == X86_REG_INVALID &&
                               op.mem.index == X86_REG_INVALID) {
                        out.memTarget = (quint64)op.mem.disp;
                    }
                } else if (op.type == X86_OP_IMM && (out.call || out.jump)) {
                    out.target = (quint64)op.imm;
                } else if (op.type == X86_OP_IMM && !out.immediate) {
                    out.immediate = (quint64)op.imm;
                }
            }
        }

        analysis.indexByAddr.insert(out.addr, analysis.code.size());
        analysis.code.push_back(out);
    }
    cs_free(insn, 1);
}

void recomputeCallers(Analysis& analysis)
{
    for (Function& fn : analysis.functions) fn.callers.clear();
    for (const Instruction& insn : analysis.code) {
        if (!insn.target || !(insn.call || insn.jump)) continue;
        const Function* source = analysis.functionContaining(insn.addr);
        if (!source || source->start == insn.target) continue;
        auto target = analysis.functions.find(insn.target);
        if (target == analysis.functions.end()) continue;
        if (!target->callers.contains(source->start))
            target->callers.append(source->start);
    }
}

void addSeed(QSet<quint64>& seeds, const QVector<SectionInfo>& sections, quint64 va)
{
    if (va && vaExecutable(sections, va)) seeds.insert(va);
}

} // namespace

QString hexAddress(quint64 value, int digits)
{
    return QString("0x") +
           QString::number(value, 16).rightJustified(digits, '0').toUpper();
}

QString prettyModuleName(const QString& module)
{
    QString name = module;
    const int slash = std::max(name.lastIndexOf('\\'), name.lastIndexOf('/'));
    if (slash >= 0) name = name.mid(slash + 1);
    if (name.endsWith(".dll", Qt::CaseInsensitive)) name.chop(4);
    if (name.isEmpty()) return name;

    // Common modules keep their conventional mixed case; everything else gets
    // a capital first letter so KERNEL32! reads as Kernel32!.
    static const QHash<QString, QString> kNames = {
        {"kernel32", "Kernel32"},       {"kernelbase", "KernelBase"},
        {"user32", "User32"},           {"gdi32", "Gdi32"},
        {"advapi32", "Advapi32"},       {"shell32", "Shell32"},
        {"ntdll", "ntdll"},             {"ws2_32", "ws2_32"},
        {"wininet", "Wininet"},         {"winhttp", "Winhttp"},
        {"ole32", "Ole32"},             {"oleaut32", "OleAut32"},
        {"msvcrt", "msvcrt"},           {"shlwapi", "Shlwapi"},
        {"crypt32", "Crypt32"},         {"bcrypt", "bcrypt"},
        {"psapi", "Psapi"},             {"iphlpapi", "Iphlpapi"},
        {"version", "Version"},         {"comdlg32", "Comdlg32"},
    };
    const QString key = name.toLower();
    const auto it = kNames.constFind(key);
    if (it != kNames.constEnd()) return it.value();
    return name.left(1).toUpper() + name.mid(1);
}

int Analysis::indexOf(quint64 addr) const
{
    return indexByAddr.value(addr, -1);
}

const Function* Analysis::functionAt(quint64 addr) const
{
    auto it = functions.constFind(addr);
    return it == functions.constEnd() ? nullptr : &it.value();
}

const Function* Analysis::functionContaining(quint64 addr) const
{
    auto it = functions.upperBound(addr);
    if (it == functions.begin()) return nullptr;
    --it;
    if (addr < it->end) return &it.value();
    return nullptr;
}

QString Analysis::nameFor(quint64 addr) const
{
    if (const Function* fn = functionAt(addr)) return fn->name;
    const auto thunk = thunks.constFind(addr);
    if (thunk != thunks.constEnd()) return thunk.value();
    const auto import = imports.constFind(addr);
    if (import != imports.constEnd())
        return importDisplayName(import->module, import->name, 0);
    const auto label = labels.constFind(addr);
    if (label != labels.constEnd()) return label.value();
    return {};
}

QString Analysis::importNameAt(quint64 iat) const
{
    const auto it = imports.constFind(iat);
    if (it == imports.constEnd()) return {};
    return importDisplayName(it->module, it->name, 0);
}

std::shared_ptr<Analysis> analyzeFile(const QString& path, quint64 loadedBase)
{
    auto result = std::make_shared<Analysis>();
    result->path = path;
    result->sample = QFileInfo(path).fileName();

    emu::PeImage img;
    std::string err;
    if (!emu::PeLoader::parseFile(path.toStdString(), img, err)) {
        result->warnings << QString::fromStdString(err);
        return result;
    }
    result->is64 = img.is64;
    result->imageBase = loadedBase ? loadedBase : img.preferredBase;
    const quint64 base = result->imageBase;
    result->entry = base + img.entryPointRva;

    QVector<ExecSection> execSections;
    for (const emu::PeSection& s : img.sections) {
        SectionInfo info;
        info.name = QString::fromStdString(s.name);
        info.va = base + s.rva;
        info.size = std::max<emu::u32>(s.virtualSize, s.rawSize);
        info.rawSize = s.rawSize;
        info.characteristics = s.characteristics;
        info.executable = (s.characteristics & 0x20000000u) != 0;
        result->sections.push_back(info);
        if (!info.executable || !s.rawSize) continue;

        ExecSection es;
        es.info = info;
        const size_t available = s.rawPtr < img.data.size() ? img.data.size() - s.rawPtr : 0;
        const size_t copy = std::min<size_t>(s.rawSize, available);
        es.bytes = QByteArray(reinterpret_cast<const char*>(img.data.data() + s.rawPtr),
                              (int)copy);
        execSections.push_back(std::move(es));
    }

    csh handle = 0;
    const cs_mode mode = img.is64 ? CS_MODE_64 : CS_MODE_32;
    if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK) {
        result->warnings << "capstone: x86 backend unavailable";
        return result;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    for (const ExecSection& section : execSections)
        decodeSection(handle, section, *result);

    for (const emu::PeImport& imp : img.imports) {
        ImportSlot slot;
        slot.iat = base + imp.iatRva;
        slot.module = prettyModuleName(QString::fromStdString(imp.module));
        slot.name = imp.name.empty()
                        ? QStringLiteral("ord_%1").arg(imp.ordinal)
                        : QString::fromStdString(imp.name);
        result->imports.insert(slot.iat, slot);
    }

    // --- Function discovery -------------------------------------------------
    QSet<quint64> seeds;
    addSeed(seeds, result->sections, result->entry);

    for (const emu::PeExport& exp : img.exports) {
        if (exp.forwarded || !exp.rva) continue;
        addSeed(seeds, result->sections, base + exp.rva);
    }

    // TLS callbacks live in a pointer array referenced by the TLS directory.
    QSet<quint64> tlsSeeds;
    if (img.tlsDirectoryRva) {
        const quint32 cbDirOffset = img.is64 ? 24 : 12;
        emu::u32 off = 0;
        if (img.rvaToOffset(img.tlsDirectoryRva + cbDirOffset, off) &&
            off + (img.is64 ? 8u : 4u) <= img.data.size()) {
            quint64 callbacksVa = 0;
            if (img.is64) {
                std::memcpy(&callbacksVa, img.data.data() + off, 8);
            } else {
                emu::u32 cb = 0;
                std::memcpy(&cb, img.data.data() + off, 4);
                callbacksVa = cb;
            }
            if (callbacksVa >= img.preferredBase) {
                emu::u32 cbOff = 0;
                const quint64 cbRva = callbacksVa - img.preferredBase;
                if (cbRva <= 0xffffffffull &&
                    img.rvaToOffset((emu::u32)cbRva, cbOff) && cbOff < img.data.size()) {
                    for (int i = 0; i < 64; i++) {
                        const size_t at = cbOff + (size_t)i * (img.is64 ? 8 : 4);
                        if (at + (img.is64 ? 8u : 4u) > img.data.size()) break;
                        quint64 cbVa = 0;
                        if (img.is64) {
                            std::memcpy(&cbVa, img.data.data() + at, 8);
                        } else {
                            emu::u32 cb = 0;
                            std::memcpy(&cb, img.data.data() + at, 4);
                            cbVa = cb;
                        }
                        if (!cbVa) break;
                        tlsSeeds.insert(cbVa);
                        addSeed(seeds, result->sections, cbVa);
                    }
                }
            }
        }
    }

    // Import jumps are one-instruction functions in every meaningful sense
    // (IDA and Ghidra both name them j_Module_Function), so detect them before
    // the call-target pass.
    QHash<quint64, quint64> thunkIat;
    for (const Instruction& insn : result->code) {
        if (insn.mnemonic != "jmp" || !insn.memTarget) continue;
        const auto slot = result->imports.constFind(insn.memTarget);
        if (slot == result->imports.constEnd()) continue;
        result->thunks.insert(
            insn.addr, importDisplayName(slot->module, slot->name, 0));
        thunkIat.insert(insn.addr, insn.memTarget);
        seeds.insert(insn.addr);
    }

    for (const Instruction& insn : result->code) {
        if (insn.call && insn.target)
            addSeed(seeds, result->sections, insn.target);
    }

    // Prologue scan: only after a terminator, which keeps switch tables and
    // mid-function stack adjustments from splitting a function in half.
    for (int i = 0; i < result->code.size(); i++) {
        const Instruction& insn = result->code[i];
        if (!seeds.contains(insn.addr) && vaExecutable(result->sections, insn.addr)) {
            bool afterTerminator = false;
            if (i > 0) {
                const Instruction& prev = result->code[i - 1];
                afterTerminator = prev.ret || prev.mnemonic == "int3" ||
                                  prev.mnemonic == "nop" || prev.invalid;
            }
            if (afterTerminator) {
                const bool pushFrame = insn.mnemonic == "push" &&
                                       (insn.operands == "rbp" || insn.operands == "ebp");
                const bool stackFrame = insn.mnemonic == "sub" &&
                                        (insn.operands.startsWith("rsp,") ||
                                         insn.operands.startsWith("esp,"));
                const bool homeSlot = insn.mnemonic == "mov" &&
                                      (insn.operands.startsWith("qword ptr [rsp") ||
                                       insn.operands.startsWith("dword ptr [esp"));
                if (pushFrame || stackFrame || homeSlot ||
                    insn.mnemonic == "endbr64")
                    seeds.insert(insn.addr);
            }
        }
    }

    // Seed ranges. A seed inside another function is still a call target, so
    // ranges are cut at the next seed rather than merged.
    QList<quint64> sortedSeeds = seeds.values();
    std::sort(sortedSeeds.begin(), sortedSeeds.end());
    sortedSeeds.erase(std::unique(sortedSeeds.begin(), sortedSeeds.end()),
                      sortedSeeds.end());

    for (int i = 0; i < sortedSeeds.size(); i++) {
        const quint64 start = sortedSeeds[i];
        if (!vaExecutable(result->sections, start)) continue;
        quint64 end = 0;
        if (i + 1 < sortedSeeds.size()) {
            end = sortedSeeds[i + 1];
        } else {
            for (const SectionInfo& s : result->sections) {
                if (s.executable && vaInSection(s, start)) {
                    end = s.va + s.size;
                    break;
                }
            }
        }
        if (!end || end <= start) continue;
        Function fn;
        fn.start = start;
        fn.end = end;
        fn.name = QStringLiteral("sub_") + symbolSuffix(start, img.is64);
        const int idx = result->indexOf(start);
        if (idx >= 0) {
            for (int j = idx; j < result->code.size() && result->code[j].addr < end; j++)
                fn.instructions++;
        }
        result->functions.insert(start, fn);
    }

    // Names: entry, exports, TLS callbacks, then thunks override any generic
    // name at the same address.
    QHash<quint64, QString> exportNames;
    for (const emu::PeExport& exp : img.exports) {
        if (exp.forwarded || !exp.rva || exp.name.empty()) continue;
        const quint64 va = base + exp.rva;
        if (!exportNames.contains(va))
            exportNames.insert(va, QString::fromStdString(exp.name));
    }
    for (auto it = result->functions.begin(); it != result->functions.end(); ++it) {
        const quint64 start = it.key();
        Function& fn = it.value();
        if (start == result->entry) {
            fn.name = "entry";
            fn.kind = FunctionKind::Entry;
        }
        const auto exp = exportNames.constFind(start);
        if (exp != exportNames.constEnd() && fn.kind == FunctionKind::Local) {
            fn.name = exp.value();
            fn.kind = FunctionKind::Export;
        }
        if (fn.kind == FunctionKind::Local && tlsSeeds.contains(start)) {
            fn.name = QStringLiteral("tls_cb_") + symbolSuffix(start, img.is64);
            fn.kind = FunctionKind::TlsCallback;
        }
    }
    for (auto it = thunkIat.constBegin(); it != thunkIat.constEnd(); ++it) {
        auto fn = result->functions.find(it.key());
        if (fn == result->functions.end()) continue;
        const auto slot = result->imports.constFind(it.value());
        if (slot == result->imports.constEnd()) continue;
        fn->name = QString("j_%1_%2").arg(sanitizeSymbol(slot->module),
                                          sanitizeSymbol(slot->name));
        fn->kind = FunctionKind::ImportThunk;
        fn->module = slot->module;
        fn->importName = slot->name;
    }

    // Branch labels.
    for (const Instruction& insn : result->code) {
        if (!insn.target || !(insn.call || insn.jump)) continue;
        if (result->functions.contains(insn.target)) continue;
        if (!vaExecutable(result->sections, insn.target)) continue;
        if (!result->labels.contains(insn.target))
            result->labels.insert(insn.target,
                                  QStringLiteral("loc_") + symbolSuffix(insn.target, img.is64));
    }

    recomputeCallers(*result);

    // Comments: flow first, then import slots, then string/data references.
    for (Instruction& insn : result->code) {
        if (insn.target && (insn.call || insn.jump)) {
            insn.comment = flowComment(*result, insn.target,
                                       insn.call || !insn.conditional);
            if (!insn.comment.isEmpty()) continue;
        }
        if (insn.memTarget) {
            const QString imp = result->importNameAt(insn.memTarget);
            if (!imp.isEmpty()) {
                insn.comment = "; " + imp;
                continue;
            }
            if (vaInDataSection(result->sections, insn.memTarget)) {
                const QString text = stringAt(img, base, insn.memTarget);
                if (!text.isEmpty()) {
                    insn.comment = quoteString(text);
                    continue;
                }
            }
        }
        // 32-bit compilers materialise string pointers as immediates.
        if ((insn.mnemonic == "push" || insn.mnemonic == "mov" ||
             insn.mnemonic == "lea") &&
            insn.immediate && vaInDataSection(result->sections, insn.immediate)) {
            const QString text = stringAt(img, base, insn.immediate);
            if (!text.isEmpty()) insn.comment = quoteString(text);
        }
    }

    cs_close(&handle);
    result->valid = !result->code.isEmpty();
    return result;
}

void applyGhidraSymbols(Analysis& analysis,
                        const QHash<quint64, QString>& names,
                        const QHash<quint64, QString>& signatures)
{
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        const quint64 addr = it.key();
        const QString name = it.value().trimmed();
        if (name.isEmpty()) continue;

        auto fn = analysis.functions.find(addr);
        if (fn == analysis.functions.end()) {
            if (analysis.indexOf(addr) < 0) continue;
            Function added;
            added.start = addr;
            auto next = analysis.functions.upperBound(addr);
            quint64 end = 0;
            if (next != analysis.functions.end()) {
                end = next.key();
            } else {
                for (const SectionInfo& s : analysis.sections) {
                    if (s.executable && vaInSection(s, addr)) {
                        end = s.va + s.size;
                        break;
                    }
                }
            }
            // A function Ghidra found inside one of our ranges splits it; the
            // previous range must stop at the new entry or the listing prints
            // the same instructions twice.
            if (next != analysis.functions.begin()) {
                auto previous = next;
                --previous;
                if (addr < previous->end) {
                    end = previous->end;
                    previous->end = addr;
                }
            }
            if (end <= addr) continue;
            added.end = end;
            const int idx = analysis.indexOf(addr);
            for (int i = idx; i >= 0 && i < analysis.code.size() &&
                                  analysis.code[i].addr < added.end; i++)
                added.instructions++;
            fn = analysis.functions.insert(addr, added);
        }

        // Ghidra's default FUN_/thunk_FUN_ names carry no information the
        // local sub_ naming does not already have.
        const bool generic = name.startsWith("FUN_") || name.startsWith("thunk_FUN_");
        if (!generic) fn->name = name;
    }

    for (auto it = signatures.constBegin(); it != signatures.constEnd(); ++it) {
        auto fn = analysis.functions.find(it.key());
        if (fn != analysis.functions.end()) fn->signature = it.value();
    }

    recomputeCallers(analysis);

    for (Instruction& insn : analysis.code) {
        if ((insn.call || insn.jump) && insn.target)
            insn.comment = flowComment(analysis, insn.target,
                                       insn.call || !insn.conditional);
    }
}

} // namespace ida
