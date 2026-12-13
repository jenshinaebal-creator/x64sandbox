#pragma once

#include <QHash>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

#include <memory>

namespace ida {

// One decoded instruction from a linear sweep over the image's executable
// sections. Addresses are guest virtual addresses for the loaded image base.
struct Instruction {
    quint64 addr = 0;
    quint32 size = 0;
    quint8 bytes[15] = {};
    QString mnemonic;
    QString operands;
    QString comment;
    quint64 target = 0;    // direct branch target, 0 when not a direct branch
    quint64 memTarget = 0; // RIP-relative or absolute memory operand address
    quint64 immediate = 0; // first immediate operand (string pointers on x86)
    bool call = false;
    bool jump = false;
    bool conditional = false;
    bool ret = false;
    bool invalid = false;
};

enum class FunctionKind : quint8 {
    Local,
    Entry,
    Export,
    ImportThunk,
    TlsCallback,
};

struct Function {
    quint64 start = 0;
    quint64 end = 0;
    QString name;
    QString signature; // Ghidra prototype when available
    QString module;    // ImportThunk: owning module
    QString importName;
    FunctionKind kind = FunctionKind::Local;
    QVector<quint64> callers;
    int instructions = 0;
};

struct ImportSlot {
    quint64 iat = 0;
    QString module;
    QString name;
};

struct SectionInfo {
    QString name;
    quint64 va = 0;
    quint64 size = 0;
    quint64 rawSize = 0;
    quint32 characteristics = 0;
    bool executable = false;
};

struct Analysis {
    QString path;
    QString sample;
    quint64 imageBase = 0;
    quint64 entry = 0;
    bool is64 = true;
    bool valid = false;

    QVector<Instruction> code;
    QHash<quint64, int> indexByAddr;
    QMap<quint64, Function> functions;
    QHash<quint64, ImportSlot> imports; // key: IAT slot address
    QHash<quint64, QString> thunks;     // key: thunk address, value: Module!Name
    QHash<quint64, QString> labels;
    QVector<SectionInfo> sections;
    QStringList warnings;

    int indexOf(quint64 addr) const;
    const Function* functionAt(quint64 addr) const;
    const Function* functionContaining(quint64 addr) const;
    QString nameFor(quint64 addr) const;
    QString importNameAt(quint64 iat) const;
};

// Parses the PE and linearly disassembles every executable section. The image
// is laid out at loadedBase (falling back to the preferred base when zero) so
// addresses match what the emulator hands the GUI.
std::shared_ptr<Analysis> analyzeFile(const QString& path, quint64 loadedBase);

// Merges Ghidra's symbol names and prototypes keyed by loaded virtual address.
// Flow comments and function banners are regenerated from the merged names.
void applyGhidraSymbols(Analysis& analysis,
                        const QHash<quint64, QString>& names,
                        const QHash<quint64, QString>& signatures);

QString hexAddress(quint64 value, int digits);
QString prettyModuleName(const QString& module);

} // namespace ida
