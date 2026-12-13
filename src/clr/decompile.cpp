#include "clr/decompile.h"

#include "clr/disasm.h"
#include "clr/runtime.h"
#include "clr/signature.h"
#include "clr/text.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace emu::clr {
namespace {

// C# operator precedence (higher binds tighter). Used only for parenthesising.
constexpr int PREC_ASSIGN = 1;
constexpr int PREC_COND = 2;
constexpr int PREC_OR = 4;
constexpr int PREC_AND = 5;
constexpr int PREC_BOR = 6;
constexpr int PREC_BXOR = 7;
constexpr int PREC_BAND = 8;
constexpr int PREC_EQ = 9;
constexpr int PREC_REL = 10;
constexpr int PREC_SHIFT = 11;
constexpr int PREC_ADD = 12;
constexpr int PREC_MUL = 13;
constexpr int PREC_UNARY = 14;
constexpr int PREC_POSTFIX = 15;
constexpr int PREC_PRIMARY = 16;

// MethodDef / TypeDef flag bits used for the signature line (ECMA-335
// II.23.1.10, II.23.1.15).
constexpr u16 MD_ACCESS_MASK = 0x0007;
constexpr u16 MD_NEW_SLOT = 0x0100;
constexpr u16 MD_VIRTUAL_FLAG = 0x0040;
constexpr u16 MD_FINAL_FLAG = 0x0020;
constexpr u16 MD_ABSTRACT_FLAG = 0x0400;
constexpr u16 MD_STATIC_FLAG = 0x0010;
constexpr u16 MD_PINVOKE_FLAG = 0x2000;

// C# keyword for the BCL primitive type names that appear as TypeRef/TypeDef.
const char* primitiveKeyword(const std::string& full)
{
    struct Entry {
        const char* name;
        const char* keyword;
    };
    static const Entry entries[] = {
        {"System.Boolean", "bool"}, {"System.Char", "char"}, {"System.SByte", "sbyte"},
        {"System.Byte", "byte"},    {"System.Int16", "short"}, {"System.UInt16", "ushort"},
        {"System.Int32", "int"},    {"System.UInt32", "uint"}, {"System.Int64", "long"},
        {"System.UInt64", "ulong"}, {"System.Single", "float"}, {"System.Double", "double"},
        {"System.String", "string"}, {"System.Object", "object"}, {"System.Void", "void"},
        {"System.IntPtr", "nint"},  {"System.UIntPtr", "nuint"},
    };
    for (const Entry& e : entries) {
        if (full == e.name) return e.keyword;
    }
    return nullptr;
}

std::string lastSegment(const std::string& s)
{
    const size_t p = s.rfind('.');
    return p == std::string::npos ? s : s.substr(p + 1);
}

// Compiler-generated metadata names (`<>c`, `<Main>b__0`) and explicit
// interface implementations need a valid C# spelling; every identifier we emit
// goes through this so declarations and references agree.
std::string mangleIdent(const std::string& s)
{
    std::string out;
    out.reserve(s.size() + 1);
    for (unsigned char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c >= 0x80;
        out += ok ? (char)c : '_';
    }
    if (out.empty()) out = "_";
    if (out[0] >= '0' && out[0] <= '9') out = "_" + out;
    return out;
}

// Dotted metadata names (explicit interface implementations) keep their dots.
std::string csharpName(const std::string& n)
{
    // `IEnumerator<int>.get_Current` is a legal explicit implementation name;
    // mangle it only where a character is illegal.
    const size_t gt = n.rfind('>');
    const size_t dot = n.rfind('.');
    if (n.find('<') != std::string::npos && gt != std::string::npos &&
        dot != std::string::npos && gt < dot) {
        std::string out;
        for (char c : n) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '<' ||
                            c == '>' || c == ',' || c == ' ' || (unsigned char)c >= 0x80;
            out += ok ? c : (c == '+' ? '.' : '_');
        }
        return out;
    }
    std::string out;
    size_t pos = 0;
    for (;;) {
        const size_t dot = n.find('.', pos);
        out += mangleIdent(n.substr(pos, dot == std::string::npos ? std::string::npos : dot - pos));
        if (dot == std::string::npos) break;
        out += '.';
        pos = dot + 1;
    }
    return out;
}

// Metadata names carry a ``N arity suffix ("List`1"); C# written with type
// arguments does not.
// Generic arity encoded in a metadata name ("List`1" -> 1).
u32 arityOf(const std::string& s)
{
    const size_t p = s.rfind('`');
    if (p == std::string::npos) return 0;
    u32 v = 0;
    for (size_t i = p + 1; i < s.size(); i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (u32)(s[i] - '0');
    }
    return v;
}

std::string stripArity(const std::string& s)
{
    const size_t p = s.rfind('`');
    if (p == std::string::npos) return s;
    for (size_t i = p + 1; i < s.size(); i++) {
        if (s[i] < '0' || s[i] > '9') return s;
    }
    return s.substr(0, p);
}

const char* csharpPrimitive(Elem e)
{
    switch (e) {
    case Elem::Void: return "void";
    case Elem::Bool: return "bool";
    case Elem::Char: return "char";
    case Elem::I1: return "sbyte";
    case Elem::U1: return "byte";
    case Elem::I2: return "short";
    case Elem::U2: return "ushort";
    case Elem::I4: return "int";
    case Elem::U4: return "uint";
    case Elem::I8: return "long";
    case Elem::U8: return "ulong";
    case Elem::R4: return "float";
    case Elem::R8: return "double";
    case Elem::String: return "string";
    case Elem::Object: return "object";
    case Elem::I: return "nint";
    case Elem::U: return "nuint";
    case Elem::TypedByRef: return "System.TypedReference";
    default: return nullptr;
    }
}

std::string escapeString(const std::string& utf8)
{
    std::string out = "\"";
    for (unsigned char c : utf8) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        case '\0': out += "\\0"; break;
        default:
            if (c < 0x20 || c == 0x7F) {
                static const char* digits = "0123456789abcdef";
                out += "\\u00";
                out += digits[(c >> 4) & 0xF];
                out += digits[c & 0xF];
            } else {
                out += (char)c;
            }
            break;
        }
    }
    out += '"';
    return out;
}

// Literal that round-trips through the C# parser.
std::string floatLiteral(double v, bool single)
{
    if (v != v) return single ? "float.NaN" : "double.NaN";
    if (v > 1.7976931348623157e308)
        return single ? "float.PositiveInfinity" : "double.PositiveInfinity";
    if (v < -1.7976931348623157e308)
        return single ? "float.NegativeInfinity" : "double.NegativeInfinity";
    char buf[64];
    std::snprintf(buf, sizeof(buf), single ? "%.9g" : "%.17g", v);
    std::string s = buf;
    if (s.find_first_of(".eE") == std::string::npos) s += ".0";
    if (single) s += "f";
    return s;
}

struct Expr;
using ExprPtr = std::shared_ptr<Expr>;

struct Expr {
    enum Kind {
        Const,
        Local,
        Arg,
        This,
        Path,      // prebuilt lvalue text (address of a local/field/element)
        Field,
        SField,
        Call,
        New,
        NewArray,
        Bin,
        Un,
        Cast,
        TypeAs,
        Index,
        Str,
        Null,
        CatchValue,
        MethodGroup,
        ArrayLength,
        Deref,
        SizeOf,
        TypeOf,
        Assign,
        DataHandle,
    };
    Kind kind = Const;
    std::string text;   // literal text, member name, operator, or path
    std::string type;   // rendered C# type of the value
    std::string suffix; // array rank suffix for `new` expressions
    u32 token = 0;      // metadata token carried by data handles
    Elem elem = Elem::I4;
    bool address = false; // value is a managed pointer
    bool pure = false;    // printing twice cannot duplicate a side effect
    bool baseCall = false;
    bool checkedCast = false;
    bool uncheckedCast = false;
    int prec = PREC_PRIMARY;
    ExprPtr a;
    ExprPtr b;
    std::vector<ExprPtr> args;
};

ExprPtr mk(Expr::Kind k)
{
    ExprPtr e = std::make_shared<Expr>();
    e->kind = k;
    return e;
}

std::string render(const ExprPtr& e, int parentPrec);

std::string renderList(const std::vector<ExprPtr>& args)
{
    std::string s;
    for (size_t i = 0; i < args.size(); i++) {
        if (i) s += ", ";
        s += render(args[i], 0);
    }
    return s;
}

std::string render(const ExprPtr& e, int parentPrec)
{
    if (!e) return "?";
    std::string s;
    switch (e->kind) {
    case Expr::Bin:
        s = render(e->a, e->prec) + " " + e->text + " " + render(e->b, e->prec + 1);
        break;
    case Expr::Un:
        s = e->text + render(e->a, e->prec);
        break;
    case Expr::Cast:
        if (e->uncheckedCast)
            s = "unchecked((" + e->text + ")" + render(e->a, e->prec) + ")";
        else if (e->checkedCast)
            s = "checked((" + e->text + ")" + render(e->a, e->prec) + ")";
        else
            s = "(" + e->text + ")" + render(e->a, e->prec);
        break;
    case Expr::TypeAs:
        s = e->type == "bool" ? render(e->a, 0) + " is " + e->text
                              : render(e->a, e->prec) + " as " + e->text;
        break;
    case Expr::Call: {
        const std::string args = renderList(e->args);
        if (e->a && !e->suffix.empty()) {
            // Explicit interface implementation: C# requires the cast form.
            s = "((" + e->suffix + ")" + render(e->a, PREC_UNARY) + ")." + e->text + "(" +
                args + ")";
        } else if (e->a) {
            const std::string recv = e->baseCall ? std::string("base")
                                                 : render(e->a, e->prec);
            s = recv + "." + e->text + "(" + args + ")";
        } else {
            s = e->text + "(" + args + ")";
        }
        break;
    }
    case Expr::New:
        s = "new " + e->text + "(" + renderList(e->args) + ")";
        break;
    case Expr::NewArray:
        s = "new " + e->text + "[" + render(e->a, 0) + "]" + e->suffix;
        break;
    case Expr::Index:
        s = render(e->a, e->prec) + "[" + render(e->b, 0) + "]";
        break;
    case Expr::Field:
        s = render(e->a, e->prec) + "." + e->text;
        break;
    case Expr::ArrayLength:
        s = render(e->a, e->prec) + ".Length";
        break;
    case Expr::Deref:
        s = "*" + render(e->a, e->prec);
        break;
    case Expr::SizeOf:
        s = "sizeof(" + e->text + ")";
        break;
    case Expr::Assign:
        s = render(e->a, e->prec) + " = " + render(e->b, e->prec);
        break;
    default:
        s = e->text;
        break;
    }
    if (e->uncheckedCast && e->kind == Expr::Bin) s = "unchecked(" + s + ")";
    else if (e->checkedCast && e->kind == Expr::Bin) s = "checked(" + s + ")";
    if (e->prec < parentPrec) s = "(" + s + ")";
    return s;
}

struct Stmt {
    std::string text;
    std::string local; // assigned local name, for counted-loop recovery
};

struct Line {
    int indent = 0;
    std::string label;
    std::string text;
};

struct Ins {
    u32 off = 0;
    u32 len = 0;
    u8 code = 0;
    u8 prefix = 0;
    std::string name;
    Operand operand = Operand::None;
    u64 raw = 0;
    s64 simm = 0;
    u32 target = 0;
    u32 token = 0;
    std::vector<u32> targets;
};

enum class TailKind {
    Fall,
    Br,
    Cond,
    SwitchTail,
    Ret,
    Throw,
    Leave,
    EndFinally,
    EndFilter,
    Rethrow,
    Bad,
};

struct Tail {
    TailKind kind = TailKind::Fall;
    u32 target = 0;
    std::vector<u32> targets;
};

struct Block {
    u32 start = 0;
    u32 end = 0;
    std::vector<Ins> ins;
    Tail tail;
    std::vector<Stmt> stmts;
    std::string condFall;  // condition under which the next block runs
    std::string condTaken; // condition under which the branch is taken
    std::string switchExpr;
    std::string switchType;
    bool ok = true;
    std::string fail;
};

struct EhGroup {
    EhKind kind = EhKind::Catch;
    u32 handlerOffset = 0;
    u32 handlerLength = 0;
    u32 filterOffset = 0;
    u32 catchToken = 0;
};

struct TryRegion {
    u32 tryStart = 0;
    u32 tryEnd = 0;
    std::vector<EhGroup> handlers;
    u32 end = 0;
};

struct LoopInfo {
    u32 header = 0;
    u32 end = 0;
    u32 exit = 0;
    u32 continueAt = 0;
    u32 latchStart = 0;
    bool hasExit = false;
    bool condBottom = false;
    bool condFirst = false;
};

struct Callee {
    bool ok = false;
    bool isMethod = false;
    bool isStatic = false;
    bool ownerIsValueType = false;
    bool ownerSealed = false;
    bool isCtor = false;
    bool isCctor = false;
    bool isVirtual = false;
    bool ownerIsInterface = false;
    std::string genericSuffix;
    std::string retText;
    std::vector<std::string> paramTexts;
    std::string name;
    std::string ownerShort;
    std::string ownerFull;
    MethodSig sig;
};

struct FieldInfo {
    bool ok = false;
    bool isStatic = false;
    std::string name;
    std::string ownerShort;
    SigType type;
};

struct Engine {
    Assembly& assembly;
    Metadata& md;
    Decompiler& dec;
    const std::vector<u32>& methodOwner;
    const std::vector<u32>& fieldOwner;
    const std::vector<u32>& paramStart;
    const std::vector<std::string>& typeNames;

    u32 methodRow = 0;
    u32 ownerRow = 0;
    MethodDefRow mrow;
    MethodSig sig;
    bool isStatic = false;
    bool ownerIsValueType = false;
    bool ownerSealed = false;
    bool isCtor = false;
    bool isCctor = false;
    std::string ownerFull;
    std::string ownerShort;
    std::string ownerShortQualified;
    std::string methodName;
    MethodBodyInfo body;
    std::vector<SigType> locals;

    std::vector<Block> blocks;
    std::vector<u32> blockStarts;
    std::map<u32, size_t> blockByStart;
    std::vector<TryRegion> tries;
    std::map<u32, std::string> filterCond;
    std::map<u32, std::string> filterCondType;
    std::map<u32, std::string> handlerVar;
    std::map<u32, std::string> catchName;
    std::map<u32, int> skipPrefix;
    std::map<u32, std::vector<std::string>> mergeDest;
    std::map<u32, int> mergeMode;                          // 1 absorb, 2 temp
    std::map<u32, std::vector<std::string>> mergeTemps;
    std::map<u32, std::vector<ExprPtr>> entrySeed;
    std::set<std::string> tempDeclared;
    std::map<std::string, std::string> tempTypes;
    std::map<std::string, ExprPtr> tempInit;
    std::map<std::string, std::string> localTypeOf;
    std::set<u32> simulated;

    // Naming state.
    std::vector<std::string> localNames;
    std::vector<std::string> localTypes;
    std::vector<Elem> localElems;
    std::vector<int> localRefs;
    std::set<u32> catchLocals;
    std::vector<char> localUsed;
    std::vector<char> localDeclared;
    std::vector<std::string> argNames;
    std::vector<std::string> argTypes;
    std::set<std::string> takenNames;
    mutable std::map<std::pair<u32, u32>, std::string> genericNames;

    // Emission state.
    std::vector<Line> lines;
    std::set<std::string> usedLabels;
    std::vector<std::pair<std::string, int>> gotoSites;
    std::set<u32> branchTargets;
    std::vector<LoopInfo> loopStack;
    std::map<u32, LoopInfo> loops;
    std::set<u32> activeLoops;
    std::set<size_t> activeTries;
    std::vector<u32> regionJoins;
    std::vector<u32> ehEnds;
    std::vector<u32> breakTargets;
    std::map<u32, int> seedKind; // block start -> 1 catch, 2 filter
    std::set<u32> seeded;
    bool argsNamed = false;
    bool localsNamed = false;
    std::string note;
    bool complete = true;
    bool debug = false;
    bool flat = false;
    u32 currentSimStart_ = 0;

    Engine(Assembly& a, Decompiler& d, const std::vector<u32>& mo,
           const std::vector<u32>& fo, const std::vector<u32>& ps,
           const std::vector<std::string>& tn)
        : assembly(a), md(a.md), dec(d), methodOwner(mo), fieldOwner(fo), paramStart(ps),
          typeNames(tn)
    {
        const char* trace = std::getenv("X64SBX_DECOMPILE_TRACE");
        debug = trace && *trace;
    }

    std::string typeName(const SigType& t, int depth = 0) const;
    std::string typeTokenName(u32 token, const std::vector<SigType>& args,
                              int depth) const;
    std::string genericParam(u32 ownerToken, u32 index) const;
    std::string allocName(const std::string& type);
    std::string allocNameFrom(const std::string& base);
    bool peekStoreDest(const Ins& in, std::string& dest) const;
    bool materializeMerge(u32 succ, const std::vector<ExprPtr>& values,
                          std::vector<Stmt>& out);
    void prepareArgNames();
    void prepareLocalNames();

    Callee resolveCallee(u32 token) const;
    FieldInfo resolveFieldToken(u32 token) const;
    bool typeFromToken(u32 token, SigType& out) const;
    bool tokenIsLocal(u32 token) const;
    std::vector<std::string> typeArgsOf(const std::string& type) const;
    std::string typeTextSubst(const SigType& t, const std::vector<std::string>& args,
                              int depth) const;
    std::string typeNameSubst(const SigType& t, const std::vector<SigType>& inst,
                              int depth) const;

    bool decodeAll();
    void buildTries();
    std::vector<u32> succs(size_t index) const;
    void simulateAll();
    bool simulateBlock(size_t index);
    void computeLoops();

    size_t indexOf(u32 off) const;
    const Block* blockAt(u32 off) const;
    Block* blockMut(u32 off);
    u32 prevBlockStart(u32 off) const;

    std::string signatureLine() const;
    std::string emitBody();
    void emitRange(u32 lo, u32 hi, int indent);
    void emitBlock(const Block& b, int indent);
    void emitTry(const TryRegion& tr, int indent);
    void emitLoop(const LoopInfo& loop, int indent);
    void emitSwitch(const Block& b, u32 join, u32 defStart,
                    const std::vector<u32>& bounds, bool structured, int indent);
    bool hasExternalEntry(u32 lo, u32 hi, u32 exemptA, u32 exemptB) const;
    bool switchJoin(const Block& b, u32 hi, u32& join, u32& defStart,
                    std::vector<u32>& bounds) const;
    void line(int indent, const std::string& text);
    void labelLine(int indent, u32 off);
    void markFailure(const std::string& why);
    bool isBranchTarget(u32 off) const { return branchTargets.count(off) != 0; }
    const LoopInfo* currentLoop() const
    {
        return loopStack.empty() ? nullptr : &loopStack.back();
    }
    bool inLoop() const { return !loopStack.empty(); }
    void ilFallbackLines(const Block& b, int indent);
    void ilRegionFallback(u32 lo, u32 hi, int indent, const std::string& why);
    void emitGoto(int indent, u32 target);
    static std::string labelFor(u32 off) { return "IL_" + hex_pad(off, 4); }
    static std::string trimSemi(const std::string& s)
    {
        return (!s.empty() && s.back() == ';') ? s.substr(0, s.size() - 1) : s;
    }
};

// --- names -----------------------------------------------------------------

std::string Engine::genericParam(u32 ownerToken, u32 index) const
{
    const auto key = std::make_pair(ownerToken, index);
    auto it = genericNames.find(key);
    if (it != genericNames.end()) return it->second;
    std::string name;
    const u32 rows = md.rowCount(Table::GenericParam);
    for (u32 row = 1; row <= rows; row++) {
        const GenericParamRow gp = md.genericParam(row);
        const CodedRef owner = md.decode(Coded::TypeOrMethodDef, gp.owner);
        if (!owner.valid || owner.token != ownerToken) continue;
        if (gp.number != index) continue;
        name = mangleIdent(gp.name);
        break;
    }
    // A Var with no GenericParam row would name a type that does not exist in
    // the emitted scope; `object` keeps the code compilable.
    if (name.empty()) name = "object";
    genericNames[key] = name;
    return name;
}

std::string Engine::typeTokenName(u32 token, const std::vector<SigType>& args, int depth) const
{
    if (depth > 16) return "?";
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    auto argList = [&]() {
        std::string out;
        for (size_t i = 0; i < args.size(); i++) {
            if (i) out += ", ";
            out += typeName(args[i], depth + 1);
        }
        return out;
    };
    if (t == Table::TypeDef) {
        const std::string base =
            row < typeNames.size() && !typeNames[row].empty()
                ? typeNames[row]
                : stripArity(lastSegment(md.typeDef(row).name));
        return args.empty() ? base : base + "<" + argList() + ">";
    }
    if (t == Table::TypeRef) {
        const TypeRefRow r = md.typeRef(row);
        if (r.resolutionScope.valid && r.resolutionScope.table == Table::TypeRef) {
            // Nested external type (List<int>.Enumerator): the type arguments
            // belong to whichever level declares that arity.
            const u32 outerArity = arityOf(md.typeRef(r.resolutionScope.row).name);
            const u32 innerArity = arityOf(r.name);
            const std::string inner = stripArity(r.name);
            if (outerArity != 0 && outerArity == args.size()) {
                return typeTokenName(r.resolutionScope.token, args, depth + 1) + "." + inner;
            }
            if (innerArity != 0 && innerArity == args.size()) {
                return typeTokenName(r.resolutionScope.token, {}, depth + 1) + "." + inner +
                       "<" + argList() + ">";
            }
            return typeTokenName(r.resolutionScope.token, {}, depth + 1) + "." + inner;
        }
        const std::string full =
            r.ns.empty() ? stripArity(r.name) : r.ns + "." + stripArity(r.name);
        if (const char* kw = primitiveKeyword(full)) return kw;
        return args.empty() ? full : full + "<" + argList() + ">";
    }
    if (t == Table::TypeSpec) {
        SigType st;
        std::string err;
        if (parseTypeSig(md, md.typeSpec(row).signature, st, err)) return typeName(st, depth + 1);
    }
    return "<type " + hex(token) + ">";
}

std::string Engine::typeName(const SigType& t, int depth) const
{
    if (depth > 16) return "?";
    if (const char* prim = csharpPrimitive(t.elem)) return prim;
    switch (t.elem) {
    case Elem::Ptr:
        return (t.args.empty() ? std::string("void") : typeName(t.args[0], depth + 1)) + "*";
    case Elem::ByRef:
        return "ref " + (t.args.empty() ? std::string("?") : typeName(t.args[0], depth + 1));
    case Elem::SzArray:
        return (t.args.empty() ? std::string("?") : typeName(t.args[0], depth + 1)) + "[]";
    case Elem::Array: {
        std::string commas;
        for (u32 i = 1; i < t.rank; i++) commas += ",";
        return (t.args.empty() ? std::string("?") : typeName(t.args[0], depth + 1)) +
               "[" + commas + "]";
    }
    case Elem::GenericInst:
        return typeTokenName(t.token, t.args, depth);
    case Elem::Var:
        return genericParam(token_of(Table::TypeDef, ownerRow), t.genericParam);
    case Elem::MVar:
        return genericParam(token_of(Table::MethodDef, methodRow), t.genericParam);
    case Elem::FnPtr:
        return "method pointer";
    default:
        return typeTokenName(t.token, {}, depth);
    }
}

std::string Engine::allocName(const std::string& type)
{
    std::string base;
    if (type == "string") base = "text";
    else if (type == "bool") base = "flag";
    else if (type.size() > 2 && type.compare(type.size() - 2, 2, "[]") == 0) base = "array";
    else if (type == "int" || type == "long" || type == "short" || type == "sbyte" ||
             type == "uint" || type == "ulong" || type == "ushort" || type == "byte" ||
             type == "float" || type == "double" || type == "nint" || type == "nuint" ||
             type == "char")
        base = "num";
    else
        base = "obj";
    return allocNameFrom(base);
}

std::string Engine::allocNameFrom(const std::string& base)
{
    for (int i = 1; i < 512; i++) {
        const std::string cand = i == 1 ? base : base + std::to_string(i);
        if (takenNames.insert(cand).second) return cand;
    }
    return base;
}

// Destination of a store instruction that can absorb a merged stack value.
bool Engine::peekStoreDest(const Ins& in, std::string& dest) const
{
    const u8 op = in.code;
    if (in.prefix == 0 && op == 0x26) {
        // `pop` right after a merge discards the value; keep the emptiness as
        // the marker for "no assignment".
        dest.clear();
        return true;
    }
    u32 idx = 0xFFFFFFFFu;
    if (in.prefix == 0xFE) {
        if (op == 0x0E) idx = (u32)in.raw;
        else if (op == 0x0B) {
            idx = (u32)in.raw;
            if (idx < argNames.size() && !argNames[idx].empty()) {
                dest = argNames[idx];
                return true;
            }
            return false;
        }
        if (idx == 0xFFFFFFFFu) return false;
    } else {
        if (op >= 0x0A && op <= 0x0D) idx = op - 0x0A;
        else if (op == 0x13) idx = (u32)in.raw;
        else if (op == 0x10) {
            idx = (u32)in.raw;
            if (idx < argNames.size() && !argNames[idx].empty()) {
                dest = argNames[idx];
                return true;
            }
            return false;
        } else {
            return false;
        }
    }
    if (idx >= localNames.size() || localNames[idx].empty()) return false;
    dest = localNames[idx];
    return true;
}

// Stores a block's leftover values into the destinations the join consumes.
bool Engine::materializeMerge(u32 succ, const std::vector<ExprPtr>& values,
                              std::vector<Stmt>& out)
{
    if (seeded.count(succ)) return false;
    if (simulated.count(succ)) return false;
    if (succ <= currentSimStart_) return false;
    const Block* sb = blockAt(succ);
    if (!sb) return false;
    if (!sb->ins.empty()) {
        const Ins& first = sb->ins.front();
        // rethrow/leave/endfinally/endfilter reset the evaluation stack, so a
        // value carried into them is dead.
        const bool clearsStack =
            (first.prefix == 0xFE && first.code == 0x1A) ||
            (first.prefix == 0 && (first.code == 0xDD || first.code == 0xDE ||
                                    first.code == 0xDC));
        if (clearsStack) return true;
    }
    auto it = mergeMode.find(succ);
    if (it == mergeMode.end()) {
        bool absorb = values.size() <= sb->ins.size();
        std::vector<std::string> dests(values.size());
        if (absorb) {
            for (size_t k = 0; k < values.size(); k++) {
                if (!peekStoreDest(sb->ins[k], dests[k])) {
                    absorb = false;
                    break;
                }
            }
        }
        if (absorb) {
            mergeMode[succ] = 1;
            mergeDest[succ] = dests;
            skipPrefix[succ] = (int)values.size();
        } else {
            mergeMode[succ] = 2;
            std::vector<std::string> names;
            std::vector<ExprPtr> seed;
            for (const ExprPtr& v : values) {
                const std::string type = v && !v->type.empty() ? v->type : std::string("object");
                const std::string name = allocName(type);
                names.push_back(name);
                ExprPtr e = mk(Expr::Local);
                e->text = name;
                e->type = type;
                e->pure = true;
                seed.push_back(e);
            }
            mergeTemps[succ] = names;
            entrySeed[succ] = seed;
        }
        it = mergeMode.find(succ);
    }
    if (it->second == 1) {
        const std::vector<std::string>& dests = mergeDest[succ];
        if (dests.size() != values.size()) return false;
        for (size_t k = 0; k < values.size(); k++) {
            if (dests[k].empty()) continue;
            ExprPtr value = values[k];
            const auto destType = localTypeOf.find(dests[k]);
            if (value && destType != localTypeOf.end()) {
                // IL stores bool and int32 interchangeably; the destination
                // decides which spelling the C# has to use.
                const std::string& want = destType->second;
                if (want == "bool" && value->kind == Expr::Const &&
                    (value->text == "0" || value->text == "1")) {
                    ExprPtr b = mk(Expr::Const);
                    b->text = value->text == "1" ? "true" : "false";
                    b->type = "bool";
                    b->elem = Elem::Bool;
                    b->pure = true;
                    value = b;
                } else if (want == "bool" && value->type != "bool") {
                    ExprPtr n = mk(Expr::Bin);
                    n->text = "!=";
                    n->prec = PREC_EQ;
                    n->a = value;
                    ExprPtr zero = mk(Expr::Const);
                    zero->text = "0";
                    zero->type = value->type;
                    zero->pure = true;
                    n->b = zero;
                    n->type = "bool";
                    n->elem = Elem::Bool;
                    value = n;
                } else if (want != "bool" && value->type == "bool") {
                    ExprPtr p = mk(Expr::Path);
                    p->text = "(" + render(value, 0) + " ? 1 : 0)";
                    p->type = want;
                    p->elem = Elem::I4;
                    p->prec = PREC_PRIMARY;
                    value = p;
                }
            }
            Stmt st;
            st.text = dests[k] + " = " + render(value, PREC_ASSIGN) + ";";
            st.local = dests[k];
            out.push_back(std::move(st));
        }
        return true;
    }
    const std::vector<std::string>& names = mergeTemps[succ];
    if (names.size() != values.size()) return false;
    for (size_t k = 0; k < values.size(); k++) {
        std::string type =
            values[k] && !values[k]->type.empty() ? values[k]->type : std::string("object");
        const auto declared = tempTypes.find(names[k]);
        if (declared == tempTypes.end()) tempTypes[names[k]] = type;
        else type = declared->second; // the declaration was written once already
        ExprPtr value = values[k];
        // IL treats bool as int32; the declaration picks one spelling.
        if (value) {
            if (type == "bool" && value->kind == Expr::Const &&
                (value->text == "0" || value->text == "1")) {
                ExprPtr b = mk(Expr::Const);
                b->text = value->text == "1" ? "true" : "false";
                b->type = "bool";
                b->elem = Elem::Bool;
                b->pure = true;
                value = b;
            } else if (type == "bool" && value->type != "bool") {
                ExprPtr n = mk(Expr::Bin);
                n->text = "!=";
                n->prec = PREC_EQ;
                n->a = value;
                ExprPtr zero = mk(Expr::Const);
                zero->text = "0";
                zero->type = value->type;
                zero->pure = true;
                n->b = zero;
                n->type = "bool";
                n->elem = Elem::Bool;
                value = n;
            } else if (type != "bool" && value->type == "bool") {
                // `(cond ? 1 : 0)` is the exact int spelling of a bool.
                ExprPtr p = mk(Expr::Path);
                p->text = "(" + render(value, 0) + " ? 1 : 0)";
                p->type = type;
                p->elem = Elem::I4;
                p->prec = PREC_PRIMARY;
                value = p;
            }
        }
        Stmt st;
        st.text = names[k] + " = " + render(value, PREC_ASSIGN) + ";";
        st.local = names[k];
        out.push_back(std::move(st));
    }
    return true;
}

void Engine::prepareArgNames()
{
    if (argsNamed) return;
    argsNamed = true;
    // Arguments: params carry names via Param rows; sequence 0 is the return.
    const u32 paramRows = md.rowCount(Table::Param);
    const u32 start = methodRow < paramStart.size() ? paramStart[methodRow] : 0;
    const u32 stop = (methodRow + 1 < paramStart.size()) ? paramStart[methodRow + 1]
                                                         : paramRows + 1;
    std::map<u32, std::string> paramNames;
    for (u32 row = start; row < stop && row <= paramRows; row++) {
        const ParamRow p = md.param(row);
        if (p.sequence == 0 || p.name.empty()) continue;
        paramNames[p.sequence] = p.name;
    }
    const u32 argCount = (isStatic ? 0u : 1u) + (u32)sig.params.size();
    argNames.assign(argCount, std::string());
    argTypes.assign(argCount, std::string());
    u32 slot = 0;
    if (!isStatic) {
        argNames[0] = "this";
        argTypes[0] = ownerShort;
        takenNames.insert("this");
        slot = 1;
    }
    for (u32 i = 0; i < sig.params.size(); i++, slot++) {
        const std::string type = typeName(sig.params[i]);
        argTypes[slot] = type;
        std::string name;
        auto it = paramNames.find(i + 1);
        if (it != paramNames.end()) name = mangleIdent(it->second);
        if (name.empty() || takenNames.count(name)) name = allocName(type);
        else takenNames.insert(name);
        argNames[slot] = name;
    }
}

void Engine::prepareLocalNames()
{
    if (localsNamed) return;
    localsNamed = true;
    // Locals that the body actually touches; unused IL locals are not declared.
    localUsed.assign(locals.size(), 0);
    for (const Block& b : blocks) {
        for (const Ins& in : b.ins) {
            u32 idx = 0xFFFFFFFFu;
            const u8 op = in.code;
            const bool pref = in.prefix == 0xFE;
            if (!pref) {
                if (op >= 0x06 && op <= 0x09) idx = op - 0x06;
                else if (op >= 0x0A && op <= 0x0D) idx = op - 0x0A;
                else if (op == 0x11 || op == 0x12 || op == 0x13) idx = (u32)in.raw;
            } else {
                if (op >= 0x0C && op <= 0x0E) idx = (u32)in.raw;
            }
            if (idx < localUsed.size()) localUsed[idx] = 1;
        }
    }
    localNames.assign(locals.size(), std::string());
    localTypes.assign(locals.size(), std::string());
    localElems.assign(locals.size(), Elem::Void);
    localRefs.assign(locals.size(), 0);
    localDeclared.assign(locals.size(), 0);
    for (size_t i = 0; i < locals.size(); i++) {
        if (!localUsed[i]) continue;
        localTypes[i] = typeName(locals[i]);
        localElems[i] = locals[i].elem;
        localNames[i] = allocName(localTypes[i]);
        localTypeOf[localNames[i]] = localTypes[i];
    }
}

// --- metadata resolution ----------------------------------------------------

bool Engine::typeFromToken(u32 token, SigType& out) const
{
    out = SigType{};
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::TypeDef || t == Table::TypeRef) {
        out.elem = Elem::Class;
        out.token = token;
        return true;
    }
    if (t == Table::TypeSpec) {
        std::string err;
        return parseTypeSig(md, md.typeSpec(row).signature, out, err);
    }
    return false;
}

// Top-level generic arguments of a rendered type name ("IEnumerator<int>").
std::vector<std::string> Engine::typeArgsOf(const std::string& type) const
{
    std::vector<std::string> out;
    const size_t open = type.find('<');
    if (open == std::string::npos) return out;
    size_t close = std::string::npos;
    int depth = 0;
    for (size_t i = open; i < type.size(); i++) {
        if (type[i] == '<') depth++;
        else if (type[i] == '>') {
            depth--;
            if (depth == 0) {
                close = i;
                break;
            }
        }
    }
    if (close == std::string::npos) return out;
    const std::string body = type.substr(open + 1, close - open - 1);
    std::string cur;
    depth = 0;
    for (char c : body) {
        if (c == '<') depth++;
        else if (c == '>') depth--;
        if (c == ',' && depth == 0) {
            out.push_back(cur);
            cur.clear();
            continue;
        }
        cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    for (std::string& a : out) {
        size_t i = 0;
        while (i < a.size() && a[i] == ' ') i++;
        a = a.substr(i);
    }
    return out;
}

// `!0`/`!!0` inside a member signature is one of the receiver's type arguments.
std::string Engine::typeTextSubst(const SigType& t, const std::vector<std::string>& args,
                                  int depth) const
{
    if (depth > 8) return "?";
    switch (t.elem) {
    case Elem::Var:
    case Elem::MVar:
        if (t.genericParam < args.size()) return args[t.genericParam];
        return typeName(t, depth);
    case Elem::GenericInst: {
        std::string out = typeTokenName(t.token, {}, depth) + "<";
        for (size_t i = 0; i < t.args.size(); i++) {
            if (i) out += ", ";
            out += typeTextSubst(t.args[i], args, depth + 1);
        }
        return out + ">";
    }
    case Elem::SzArray:
        return (t.args.empty() ? std::string("?")
                               : typeTextSubst(t.args[0], args, depth + 1)) + "[]";
    case Elem::ByRef:
        return "ref " + (t.args.empty() ? std::string("?")
                                        : typeTextSubst(t.args[0], args, depth + 1));
    default:
        return typeName(t, depth);
    }
}

// Return types of generic methods carry MVar placeholders; a MethodSpec call
// knows the actual arguments, so substitute them before declaring a temp.
std::string Engine::typeNameSubst(const SigType& t, const std::vector<SigType>& inst,
                                  int depth) const
{
    if (depth > 16) return "?";
    switch (t.elem) {
    case Elem::MVar:
        return t.genericParam < inst.size() ? typeName(inst[t.genericParam], depth + 1)
                                            : typeName(t, depth);
    case Elem::GenericInst: {
        std::string out = typeTokenName(t.token, {}, depth) + "<";
        for (size_t i = 0; i < t.args.size(); i++) {
            if (i) out += ", ";
            out += typeNameSubst(t.args[i], inst, depth + 1);
        }
        return out + ">";
    }
    case Elem::SzArray:
        return (t.args.empty() ? std::string("?")
                               : typeNameSubst(t.args[0], inst, depth + 1)) + "[]";
    case Elem::ByRef:
        return "ref " + (t.args.empty() ? std::string("?")
                                        : typeNameSubst(t.args[0], inst, depth + 1));
    default:
        return typeName(t, depth);
    }
}

// True when the token names a member of this assembly (so the emitted type is
// the one we declare, not a BCL type whose properties must stay properties).
bool Engine::tokenIsLocal(u32 token) const
{
    const Table t = table_of_token(token);
    if (t == Table::MethodDef || t == Table::Field) return true;
    if (t == Table::MemberRef) {
        const MemberRefRow mr = md.memberRef(row_of_token(token));
        if (!mr.parent.valid) return false;
        const Table pt = table_of_token(mr.parent.token);
        if (pt == Table::TypeDef) return true;
        if (pt == Table::TypeSpec) {
            SigType st;
            std::string err;
            if (parseTypeSig(md, md.typeSpec(row_of_token(mr.parent.token)).signature, st,
                             err))
                return table_of_token(st.token) == Table::TypeDef;
        }
    }
    return false;
}

Callee Engine::resolveCallee(u32 token) const
{
    Callee c;
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::MethodDef) {
        if (row == 0 || row > md.rowCount(Table::MethodDef)) return c;
        const MethodDefRow m = md.methodDef(row);
        std::string err;
        if (!parseMethodSig(md, m.signature, c.sig, err)) return c;
        c.ok = true;
        c.isMethod = true;
        c.name = m.name;
        c.isStatic = (m.flags & MD_STATIC_FLAG) != 0;
        c.isCtor = m.name == ".ctor";
        c.isCctor = m.name == ".cctor";
        c.isVirtual = (m.flags & MD_VIRTUAL_FLAG) != 0;
        const u32 owner = row < methodOwner.size() ? methodOwner[row] : 0;
        if (owner) {
            const TypeDefRow td = md.typeDef(owner);
            c.ownerIsInterface = (td.flags & TD_INTERFACE) != 0;
            c.ownerShort = owner < typeNames.size() && !typeNames[owner].empty()
                               ? typeNames[owner]
                               : (td.ns.empty() ? mangleIdent(td.name)
                                                : td.ns + "." + mangleIdent(td.name));
            c.ownerFull = td.fullName();
        }
        return c;
    }
    if (t == Table::MemberRef) {
        if (row == 0 || row > md.rowCount(Table::MemberRef)) return c;
        const MemberRefRow m = md.memberRef(row);
        const BlobView blob = md.blobAt(m.signature);
        if (!blob.data || blob.size == 0) return c;
        if ((blob.data[0] & 0x0F) == 0x06) return c; // field ref, not a method
        std::string err;
        if (!parseMethodSig(md, m.signature, c.sig, err)) return c;
        c.ok = true;
        c.isMethod = true;
        c.name = m.name;
        c.isStatic = !c.sig.hasThis();
        c.isCtor = m.name == ".ctor";
        c.isCctor = m.name == ".cctor";
        if (m.parent.valid) {
            if (table_of_token(m.parent.token) == Table::TypeSpec) {
                // A generic instance: print the constructed C# name.
                SigType owner;
                if (typeFromToken(m.parent.token, owner)) c.ownerShort = typeName(owner);
            } else {
                c.ownerFull = md.typeFullNameFromToken(m.parent.token);
                c.ownerShort = c.ownerFull;
                if (table_of_token(m.parent.token) == Table::TypeDef) {
                    const u32 prow = row_of_token(m.parent.token);
                    if (prow < typeNames.size() && !typeNames[prow].empty())
                        c.ownerShort = typeNames[prow];
                }
            }
        }
        return c;
    }
    if (t == Table::MethodSpec) {
        const MethodSpecRow ms = md.methodSpec(row);
        if (!ms.method.valid) return c;
        c = resolveCallee(ms.method.token);
        if (!c.ok) return c;
        std::vector<SigType> inst;
        std::string err;
        if (parseMethodSpecSig(md, ms.instantiation, inst, err) && !inst.empty()) {
            c.genericSuffix = "<";
            for (size_t i = 0; i < inst.size(); i++) {
                if (i) c.genericSuffix += ", ";
                c.genericSuffix += typeName(inst[i]);
            }
            c.genericSuffix += ">";
            c.retText = typeNameSubst(c.sig.ret, inst, 0);
            for (const SigType& p : c.sig.params)
                c.paramTexts.push_back(typeNameSubst(p, inst, 0));
        }
        return c;
    }
    return c;
}

FieldInfo Engine::resolveFieldToken(u32 token) const
{
    FieldInfo f;
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    if (t == Table::Field) {
        if (row == 0 || row > md.rowCount(Table::Field)) return f;
        const FieldRow fr = md.field(row);
        std::string err;
        FieldSig fsig;
        if (!parseFieldSig(md, fr.signature, fsig, err)) return f;
        f.type = fsig.type;
        f.ok = true;
        f.name = fr.name;
        f.isStatic = (fr.flags & 0x0010) != 0;
        const u32 owner = row < fieldOwner.size() ? fieldOwner[row] : 0;
        if (owner) {
            f.ownerShort = owner < typeNames.size() && !typeNames[owner].empty()
                               ? typeNames[owner]
                               : md.typeDef(owner).fullName();
        }
        return f;
    }
    if (t == Table::MemberRef) {
        if (row == 0 || row > md.rowCount(Table::MemberRef)) return f;
        const MemberRefRow mr = md.memberRef(row);
        const BlobView blob = md.blobAt(mr.signature);
        if (!blob.data || blob.size == 0 || (blob.data[0] & 0x0F) != 0x06) return f;
        std::string err;
        FieldSig fsig;
        if (!parseFieldSig(md, mr.signature, fsig, err)) return f;
        f.type = fsig.type;
        f.ok = true;
        f.name = mr.name;
        if (mr.parent.valid) {
            if (table_of_token(mr.parent.token) == Table::TypeSpec) {
                SigType owner;
                if (typeFromToken(mr.parent.token, owner)) f.ownerShort = typeName(owner);
            } else {
                f.ownerShort = md.typeFullNameFromToken(mr.parent.token);
                if (table_of_token(mr.parent.token) == Table::TypeDef) {
                    const u32 prow = row_of_token(mr.parent.token);
                    if (prow < typeNames.size() && !typeNames[prow].empty())
                        f.ownerShort = typeNames[prow];
                }
            }
        }
        return f;
    }
    return f;
}

// --- decode and CFG ---------------------------------------------------------

bool Engine::decodeAll()
{
    const u8* il = body.il;
    const u32 size = body.ilSize;
    if (!il || size == 0) return false;
    std::vector<Ins> ins;
    u32 ip = 0;
    while (ip < size) {
        Ins in;
        in.off = ip;
        u32 len = 0;
        const OpInfo* info = nullptr;
        if (!decode_instruction(il, size, ip, len, info)) {
            // disasm.cpp has no entry for rethrow (0xFE 0x1A); recover it so a
            // handler body is never mistaken for garbage.
            if (il[ip] == 0xE0) {
                // conv.u: present in interp.cpp but absent from disasm.cpp.
                in.code = 0xE0;
                in.name = "conv.u";
                in.len = 1;
                ins.push_back(in);
                ip += 1;
                continue;
            }
            if (il[ip] >= 0xB3 && il[ip] <= 0xBA) {
                static const char* names[] = {"conv.ovf.i1", "conv.ovf.u1", "conv.ovf.i2",
                                              "conv.ovf.u2", "conv.ovf.i4", "conv.ovf.u4",
                                              "conv.ovf.i8", "conv.ovf.u8"};
                in.code = il[ip];
                in.name = names[il[ip] - 0xB3];
                in.len = 1;
                ins.push_back(in);
                ip += 1;
                continue;
            }
            if (ip + 1 < size && il[ip] == 0xFE && il[ip + 1] == 0x1A) {
                in.prefix = 0xFE;
                in.code = 0x1A;
                in.name = "rethrow";
                in.len = 2;
                ins.push_back(in);
                ip += 2;
                continue;
            }
            return false;
        }
        in.len = len;
        in.code = info->code;
        in.prefix = info->prefix;
        in.name = info->name;
        in.operand = info->operand;
        const u8* p = il + ip + (info->prefix == 0xFE ? 2 : 1);
        auto rd16 = [](const u8* q) { return (u32)q[0] | ((u32)q[1] << 8); };
        auto rd32 = [](const u8* q) {
            return (u32)q[0] | ((u32)q[1] << 8) | ((u32)q[2] << 16) | ((u32)q[3] << 24);
        };
        switch (in.operand) {
        case Operand::I1: in.simm = (s8)p[0]; break;
        case Operand::U1:
        case Operand::Var1: in.raw = p[0]; break;
        case Operand::I2: in.simm = (s16)rd16(p); break;
        case Operand::U2:
        case Operand::Var2: in.raw = rd16(p); break;
        case Operand::I4: in.simm = (s32)rd32(p); break;
        case Operand::R4: {
            float f = 0;
            std::memcpy(&f, p, 4);
            in.raw = 0;
            std::memcpy(&in.raw, &f, 4);
            break;
        }
        case Operand::R8: {
            double d = 0;
            std::memcpy(&in.raw, &d, 8);
            std::memcpy(&in.raw, p, 8);
            break;
        }
        case Operand::I8: {
            u64 v = 0;
            std::memcpy(&v, p, 8);
            in.raw = v;
            break;
        }
        case Operand::Branch1: {
            const s32 delta = (s8)p[0];
            in.target = (u32)((s64)ip + (s64)len + delta);
            break;
        }
        case Operand::Branch4: {
            const s32 delta = (s32)rd32(p);
            in.target = (u32)((s64)ip + (s64)len + delta);
            break;
        }
        case Operand::Token: in.token = rd32(p); break;
        case Operand::Switch: {
            const u32 n = rd32(p);
            if (n > 0x10000) return false;
            const u32 bytesLeft = size - (u32)((p + 4) - il);
            if (n > bytesLeft / 4) return false;
            for (u32 i = 0; i < n; i++) {
                s32 d = 0;
                std::memcpy(&d, p + 4 + i * 4, 4);
                in.targets.push_back((u32)((s64)ip + (s64)len + (s64)d));
            }
            break;
        }
        case Operand::None: break;
        }
        ins.push_back(in);
        ip += len;
    }
    if (ins.empty()) return false;

    // Leaders: entry, branch targets, the byte after every terminator, and all
    // EH boundaries. A tail therefore always ends a block.
    std::vector<u32> leaders;
    leaders.push_back(0);
    for (const Ins& in : ins) {
        auto add = [&](u32 off) {
            if (off <= size) leaders.push_back(off);
        };
        const u8 op = in.code;
        const bool pref = in.prefix == 0xFE;
        bool terminator = false;
        if (!pref) {
            if (op >= 0x2B && op <= 0x37) { add(in.target); terminator = true; }
            else if (op >= 0x38 && op <= 0x44) { add(in.target); terminator = true; }
            else if (op == 0x45) {
                for (u32 t : in.targets) add(t);
                terminator = true;
            } else if (op == 0x27 || op == 0x2A || op == 0x7A || op == 0xDC ||
                       op == 0xDD || op == 0xDE) {
                terminator = true;
                if (op == 0xDD || op == 0xDE) add(in.target);
            }
        } else if (op == 0x11 || op == 0x1A) {
            terminator = true;
        }
        if (terminator) add(in.off + in.len);
    }
    for (const EhClause& c : body.clauses) {
        auto add = [&](u32 off) {
            if (off <= size) leaders.push_back(off);
        };
        add(c.tryOffset);
        add(c.tryOffset + c.tryLength);
        add(c.handlerOffset);
        add(c.handlerOffset + c.handlerLength);
        if (c.kind == EhKind::Filter) add(c.filterOffset);
    }
    std::sort(leaders.begin(), leaders.end());
    leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());

    blockStarts.clear();
    blocks.clear();
    for (size_t i = 0; i < leaders.size(); i++) {
        const u32 start = leaders[i];
        const u32 stop = (i + 1 < leaders.size()) ? leaders[i + 1] : size;
        if (start >= stop) continue;
        Block b;
        b.start = start;
        b.end = stop;
        blockStarts.push_back(start);
        blocks.push_back(std::move(b));
    }
    size_t bi = 0;
    for (const Ins& in : ins) {
        while (bi < blocks.size() && blocks[bi].end <= in.off) bi++;
        if (bi >= blocks.size()) return false;
        if (in.off < blocks[bi].start || in.off >= blocks[bi].end) return false;
        blocks[bi].ins.push_back(in);
    }
    blockByStart.clear();
    for (size_t i = 0; i < blocks.size(); i++) blockByStart[blocks[i].start] = i;

    for (Block& b : blocks) {
        if (b.ins.empty()) {
            b.tail.kind = TailKind::Bad;
            b.ok = false;
            b.fail = "empty basic block";
            continue;
        }
        const Ins& last = b.ins.back();
        const u8 op = last.code;
        const bool pref = last.prefix == 0xFE;
        if (pref) {
            if (op == 0x11) b.tail.kind = TailKind::EndFilter;
            else if (op == 0x1A) b.tail.kind = TailKind::Rethrow;
            else b.tail.kind = TailKind::Fall;
            continue;
        }
        if (op >= 0x2B && op <= 0x37) {
            b.tail.kind = TailKind::Cond;
            b.tail.target = last.target;
        } else if (op == 0x38) {
            b.tail.kind = TailKind::Br;
            b.tail.target = last.target;
        } else if (op >= 0x39 && op <= 0x44) {
            b.tail.kind = TailKind::Cond;
            b.tail.target = last.target;
        } else if (op == 0x45) {
            b.tail.kind = TailKind::SwitchTail;
            b.tail.targets = last.targets;
        } else if (op == 0x2A) {
            b.tail.kind = TailKind::Ret;
        } else if (op == 0x7A) {
            b.tail.kind = TailKind::Throw;
        } else if (op == 0xDD || op == 0xDE) {
            b.tail.kind = TailKind::Leave;
            b.tail.target = last.target;
        } else if (op == 0xDC) {
            b.tail.kind = TailKind::EndFinally;
        } else {
            b.tail.kind = TailKind::Fall;
        }
    }

    branchTargets.clear();
    for (const Block& b : blocks) {
        if (b.tail.kind == TailKind::Br || b.tail.kind == TailKind::Cond ||
            b.tail.kind == TailKind::Leave) {
            branchTargets.insert(b.tail.target);
        } else if (b.tail.kind == TailKind::SwitchTail) {
            for (u32 t : b.tail.targets) branchTargets.insert(t);
        }
    }
    return true;
}

void Engine::buildTries()
{
    tries.clear();
    // Group clauses that share one protected region; metadata order is the
    // clause order C# needs for catch dispatch.
    for (const EhClause& c : body.clauses) {
        TryRegion* found = nullptr;
        for (TryRegion& tr : tries) {
            if (tr.tryStart == c.tryOffset && tr.tryEnd == c.tryOffset + c.tryLength) {
                found = &tr;
                break;
            }
        }
        if (!found) {
            TryRegion tr;
            tr.tryStart = c.tryOffset;
            tr.tryEnd = c.tryOffset + c.tryLength;
            tries.push_back(tr);
            found = &tries.back();
        }
        EhGroup g;
        g.kind = c.kind;
        g.handlerOffset = c.handlerOffset;
        g.handlerLength = c.handlerLength;
        g.filterOffset = c.kind == EhKind::Filter ? c.filterOffset : 0;
        g.catchToken = c.catchToken;
        found->handlers.push_back(g);
        const u32 handlerEnd = c.handlerOffset + c.handlerLength;
        if (handlerEnd > found->end) found->end = handlerEnd;
        if (c.kind == EhKind::Filter && c.filterOffset > found->end) found->end = c.filterOffset;
    }
    for (TryRegion& tr : tries) {
        if (tr.end < tr.tryEnd) tr.end = tr.tryEnd;
    }
    std::sort(tries.begin(), tries.end(), [](const TryRegion& a, const TryRegion& b) {
        if (a.tryStart != b.tryStart) return a.tryStart < b.tryStart;
        return a.end < b.end;
    });
}

size_t Engine::indexOf(u32 off) const
{
    const auto it = blockByStart.find(off);
    if (it == blockByStart.end()) return blocks.size();
    return it->second;
}

const Block* Engine::blockAt(u32 off) const
{
    const size_t i = indexOf(off);
    return i < blocks.size() ? &blocks[i] : nullptr;
}

Block* Engine::blockMut(u32 off)
{
    const size_t i = indexOf(off);
    return i < blocks.size() ? &blocks[i] : nullptr;
}

u32 Engine::prevBlockStart(u32 off) const
{
    // Offset of the block whose end is `off`, or 0 when none.
    for (const Block& b : blocks) {
        if (b.end == off) return b.start;
    }
    return 0;
}

std::vector<u32> Engine::succs(size_t index) const
{
    std::vector<u32> out;
    if (index >= blocks.size()) return out;
    const Block& b = blocks[index];
    auto add = [&](u32 off) {
        if (blockByStart.count(off)) out.push_back(off);
    };
    switch (b.tail.kind) {
    case TailKind::Fall: add(b.end); break;
    case TailKind::Br:
    case TailKind::Leave: add(b.tail.target); break;
    case TailKind::Cond:
        add(b.end);
        add(b.tail.target);
        break;
    case TailKind::SwitchTail:
        add(b.end);
        for (u32 t : b.tail.targets) add(t);
        break;
    default:
        break;
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// --- symbolic evaluation ----------------------------------------------------

void Engine::simulateAll()
{
    seedKind.clear();
    seeded.clear();
    catchName.clear();
    for (const TryRegion& tr : tries) {
        for (const EhGroup& g : tr.handlers) {
            if (g.kind != EhKind::Catch && g.kind != EhKind::Filter) continue;
            seeded.insert(g.handlerOffset);
            seedKind[g.handlerOffset] = g.kind == EhKind::Filter ? 2 : 1;
            // A handler that opens with `pop` never uses the exception object.
            const Block* hb = blockAt(g.handlerOffset);
            bool discarded = false;
            if (hb && !hb->ins.empty()) {
                const Ins& first = hb->ins.front();
                discarded = first.prefix == 0 && first.code == 0x26;
            }
            if (!discarded) catchName[g.handlerOffset] = allocNameFrom("ex");
            if (g.kind == EhKind::Filter) {
                seeded.insert(g.filterOffset);
                seedKind[g.filterOffset] = 2;
                // The handler usually pops the exception, so the filter needs a
                // name of its own for its `when` parameter.
                catchName[g.filterOffset] = allocNameFrom("ex");
            }
        }
    }
    for (size_t i = 0; i < blocks.size(); i++) simulateBlock(i);
}

bool Engine::simulateBlock(size_t index)
{
    Block& b = blocks[index];
    if (!b.ok) return false;
    std::vector<ExprPtr> stack;
    std::vector<Stmt> stmts;

    auto fail = [&](const std::string& why) {
        b.ok = false;
        if (b.fail.empty()) b.fail = why;
        return false;
    };
    auto push = [&](ExprPtr e) { stack.push_back(std::move(e)); };
    auto pop = [&]() -> ExprPtr {
        if (stack.empty()) return ExprPtr();
        ExprPtr e = stack.back();
        stack.pop_back();
        return e;
    };
    bool firstIns = false;
    auto addStmt = [&](std::string text, std::string local) {
        // Anything still on the stack was evaluated before this statement, so a
        // value with a side effect has to be materialised first; otherwise the
        // C# would run the side effect after the statement that follows it.
        for (ExprPtr& pending : stack) {
            if (!pending || pending->pure) continue;
            const std::string type = pending->type.empty() ? std::string("object")
                                                           : pending->type;
            const std::string name = allocName(type);
            Stmt t;
            t.text = type + " " + name + " = " + render(pending, 0) + ";";
            t.local = name;
            stmts.push_back(std::move(t));
            ExprPtr loc = mk(Expr::Local);
            loc->text = name;
            loc->type = type;
            loc->elem = pending->elem;
            loc->pure = true;
            pending = loc;
        }
        Stmt s;
        s.text = std::move(text);
        s.local = std::move(local);
        stmts.push_back(std::move(s));
    };
    auto mkConst = [&](const std::string& text, const char* type, Elem elem) -> ExprPtr {
        ExprPtr e = mk(Expr::Const);
        e->text = text;
        e->type = type;
        e->elem = elem;
        e->pure = true;
        return e;
    };
    auto numType = [](const ExprPtr& x, const ExprPtr& y) -> const char* {
        if (x && x->type == "double") return "double";
        if (y && y->type == "double") return "double";
        if (x && x->type == "float") return "float";
        if (y && y->type == "float") return "float";
        if ((x && x->type == "long") || (y && y->type == "long")) return "long";
        if ((x && x->type == "ulong") || (y && y->type == "ulong")) return "ulong";
        if ((x && x->type == "uint") || (y && y->type == "uint")) return "uint";
        return "int";
    };
    auto mkBin = [&](const char* op, int prec, ExprPtr x, ExprPtr y) -> ExprPtr {
        if (!x || !y) return ExprPtr();
        ExprPtr e = mk(Expr::Bin);
        e->text = op;
        e->prec = prec;
        const bool bitwiseOp = std::strcmp(op, "&") == 0 || std::strcmp(op, "|") == 0 ||
                               std::strcmp(op, "^") == 0;
        auto asBoolConst = [](const ExprPtr& e) {
            if (!e || e->kind != Expr::Const) return false;
            return e->text == "0" || e->text == "1";
        };
        if (bitwiseOp && x->type == "bool" && asBoolConst(y)) {
            ExprPtr b = mk(Expr::Const);
            b->text = y->text == "1" ? "true" : "false";
            b->type = "bool";
            b->elem = Elem::Bool;
            b->pure = true;
            y = b;
        } else if (bitwiseOp && y->type == "bool" && asBoolConst(x)) {
            ExprPtr b = mk(Expr::Const);
            b->text = x->text == "1" ? "true" : "false";
            b->type = "bool";
            b->elem = Elem::Bool;
            b->pure = true;
            x = b;
        }
        const bool boolOperands = x->type == "bool" && y->type == "bool";
        e->a = std::move(x);
        e->b = std::move(y);
        // `and`/`or`/`xor` on booleans stay boolean in C#.
        e->type = boolOperands && bitwiseOp ? "bool" : numType(e->a, e->b);
        e->elem = boolOperands && bitwiseOp ? Elem::Bool : Elem::I4;
        return e;
    };
    auto mkUn = [&](const char* op, ExprPtr x) -> ExprPtr {
        if (!x) return ExprPtr();
        ExprPtr e = mk(Expr::Un);
        e->text = op;
        e->prec = PREC_UNARY;
        e->a = std::move(x);
        e->type = e->a->type;
        e->elem = e->a->elem;
        return e;
    };
    auto invert = [&](const ExprPtr& e) -> ExprPtr {
        if (!e) return ExprPtr();
        if (e->kind == Expr::Bin) {
            const char* inv = nullptr;
            if (e->text == "==") inv = "!=";
            else if (e->text == "!=") inv = "==";
            else if (e->text == "<") inv = ">=";
            else if (e->text == ">=") inv = "<";
            else if (e->text == ">") inv = "<=";
            else if (e->text == "<=") inv = ">";
            if (inv) {
                ExprPtr n = mk(Expr::Bin);
                n->text = inv;
                n->prec = e->prec;
                n->a = e->a;
                n->b = e->b;
                n->type = "bool";
                n->elem = Elem::Bool;
                return n;
            }
        }
        ExprPtr n = mk(Expr::Un);
        n->text = "!";
        n->prec = PREC_UNARY;
        n->a = e;
        n->type = "bool";
        n->elem = Elem::Bool;
        return n;
    };
    auto isNumericTypeName = [](const std::string& t) {
        return t == "int" || t == "uint" || t == "long" || t == "ulong" || t == "short" ||
               t == "ushort" || t == "byte" || t == "sbyte" || t == "char" ||
               t == "nint" || t == "nuint" || t == "float" || t == "double";
    };
    auto coerceBool = [&](ExprPtr v, Elem target) -> ExprPtr {
        if (!v || target != Elem::Bool || v->kind != Expr::Const) return v;
        if (v->text != "0" && v->text != "1" && v->text != "true" && v->text != "false")
            return v;
        ExprPtr e = mk(Expr::Const);
        e->text = (v->text == "1" || v->text == "true") ? "true" : "false";
        e->type = "bool";
        e->elem = Elem::Bool;
        e->pure = true;
        return e;
    };
    // Convert a value to the spelling its destination needs. IL stores bool as
    // int32 and constants as their narrowest form; C# does not.
    auto coerceTo = [&](ExprPtr v, Elem elem, const std::string& typeText) -> ExprPtr {
        if (!v) return v;
        if (elem == Elem::Bool) {
            if (v->type == "bool") return v;
            if (v->kind == Expr::Const) return coerceBool(v, Elem::Bool);
            ExprPtr n = mk(Expr::Bin);
            n->text = "!=";
            n->prec = PREC_EQ;
            n->a = v;
            ExprPtr zero = mk(Expr::Const);
            zero->text = "0";
            zero->type = v->type.empty() ? std::string("int") : v->type;
            zero->pure = true;
            n->b = zero;
            n->type = "bool";
            n->elem = Elem::Bool;
            return n;
        }
        if (elem == Elem::Char && v->type != "char") {
            ExprPtr c = mk(Expr::Cast);
            c->text = "char";
            c->type = "char";
            c->elem = Elem::Char;
            c->prec = PREC_UNARY;
            c->uncheckedCast = v->kind == Expr::Const;
            c->a = v;
            return c;
        }
        if (elem == Elem::ValueType && v->kind == Expr::Const) {
            ExprPtr c = mk(Expr::Cast);
            c->text = typeText;
            c->type = typeText;
            c->elem = Elem::ValueType;
            c->prec = PREC_UNARY;
            c->uncheckedCast = true;
            c->a = v;
            return c;
        }
        return v;
    };
    auto setCond = [&](const ExprPtr& value, bool takenWhenTrue) {
        if (!value) return;
        if (value->kind == Expr::Const) {
            const bool truth = !(value->text == "0" || value->text == "null" ||
                                 value->text == "false");
            const std::string t = truth ? "true" : "false";
            const std::string f = truth ? "false" : "true";
            b.condTaken = takenWhenTrue ? t : f;
            b.condFall = takenWhenTrue ? f : t;
            return;
        }
        if (value->kind == Expr::TypeAs) {
            // `isinst` yields the object, but a branch on it is an `is` test.
            // `as` is not even legal C# for a value type, so stay with `is`.
            const std::string positive = render(value->a, 0) + " is " + value->text;
            const std::string negated = "!(" + positive + ")";
            if (takenWhenTrue) {
                b.condTaken = positive;
                b.condFall = negated;
            } else {
                b.condTaken = negated;
                b.condFall = positive;
            }
            return;
        }
        if (value->type != "bool" && value->kind != Expr::Bin && value->kind != Expr::Un) {
            // IL treats any value as a truth test; C# needs the explicit
            // comparison, so make the null/zero test visible.
            ExprPtr other = mk(Expr::Const);
            other->text = isNumericTypeName(value->type) ? "0" : "null";
            other->type = other->text == "0" ? value->type : std::string("object");
            other->pure = true;
            ExprPtr eq = mk(Expr::Bin);
            eq->text = "==";
            eq->prec = PREC_EQ;
            eq->a = value;
            eq->b = other;
            eq->type = "bool";
            eq->elem = Elem::Bool;
            if (takenWhenTrue) {
                b.condTaken = render(invert(eq), 0);
                b.condFall = render(eq, 0);
            } else {
                b.condTaken = render(eq, 0);
                b.condFall = render(invert(eq), 0);
            }
            return;
        }
        if (takenWhenTrue) {
            b.condTaken = render(value, 0);
            b.condFall = render(invert(value), 0);
        } else {
            b.condTaken = render(invert(value), 0);
            b.condFall = render(value, 0);
        }
    };
    auto compare = [&](const char* op, int prec, ExprPtr x, ExprPtr y) -> ExprPtr {
        if (!x || !y) return ExprPtr();
        // An int literal next to a wider/unsigned value is that type in IL; C#
        // would otherwise promote both to long and change the answer.
        auto coerceConst = [&](ExprPtr& a, const ExprPtr& b) {
            if (!a || !b || a->kind != Expr::Const) return;
            if (a->type != "int" || b->type.empty()) return;
            // Only a primitive peer reinterprets the literal; anything else
            // (object, a class) must keep the int as it is.
            static const char* peers[] = {"uint",  "ulong", "long", "ushort", "short",
                                          "byte",  "sbyte", "float", "double", "char",
                                          "nint",  "nuint"};
            bool peer = false;
            for (const char* p : peers) {
                if (b->type == p) {
                    peer = true;
                    break;
                }
            }
            // An enum operand needs the cast too; a class operand does not.
            if (!peer && b->elem == Elem::ValueType) peer = true;
            if (!peer) return;
            ExprPtr cast = mk(Expr::Cast);
            cast->text = b->type;
            cast->type = b->type;
            cast->elem = b->elem;
            cast->prec = PREC_UNARY;
            cast->uncheckedCast = true;
            cast->a = a;
            a = cast;
        };
        coerceConst(x, y);
        coerceConst(y, x);
        // ceq/cgt against a zero literal on a bool is a logical negation.
        auto isZeroOrOne = [](const ExprPtr& e) {
            return e && e->kind == Expr::Const && (e->text == "0" || e->text == "1");
        };
        if ((std::strcmp(op, "==") == 0 || std::strcmp(op, "!=") == 0)) {
            ExprPtr other;
            if (isZeroOrOne(y) && x->type == "bool") other = x;
            else if (isZeroOrOne(x) && y->type == "bool") other = y;
            if (other) {
                const bool zero = (isZeroOrOne(y) ? y->text : x->text) == "0";
                const bool negate = (std::strcmp(op, "==") == 0) == zero;
                if (!negate) return other;
                ExprPtr n = mk(Expr::Un);
                n->text = "!";
                n->prec = PREC_UNARY;
                n->a = other;
                n->type = "bool";
                n->elem = Elem::Bool;
                return n;
            }
        }
        if ((x->kind == Expr::Null || y->kind == Expr::Null) &&
            (std::strcmp(op, "==") == 0 || std::strcmp(op, "!=") == 0 ||
             std::strcmp(op, ">") == 0 || std::strcmp(op, "<") == 0)) {
            const ExprPtr& other = x->kind == Expr::Null ? y : x;
            if (other && other->kind == Expr::TypeAs) {
                // `isinst` + null comparison is exactly `is` / `is not`.
                bool positive = std::strcmp(op, "!=") == 0 || std::strcmp(op, ">") == 0;
                ExprPtr test = mk(Expr::TypeAs);
                test->a = other->a;
                test->text = other->text;
                test->type = "bool";
                test->elem = Elem::Bool;
                test->prec = PREC_REL;
                return positive ? test : invert(test);
            }
        }
        if ((x->kind == Expr::Null || y->kind == Expr::Null) &&
            (std::strcmp(op, "==") == 0 || std::strcmp(op, "!=") == 0)) {
            ExprPtr nul = mk(Expr::Null);
            nul->text = "null";
            nul->type = "object";
            nul->pure = true;
            ExprPtr e = mk(Expr::Bin);
            e->text = op;
            e->prec = PREC_EQ;
            e->a = x->kind == Expr::Null ? y : x;
            e->b = nul;
            e->type = "bool";
            e->elem = Elem::Bool;
            return e;
        }
        ExprPtr e = mk(Expr::Bin);
        e->text = op;
        e->prec = prec;
        e->a = std::move(x);
        e->b = std::move(y);
        e->type = "bool";
        e->elem = Elem::Bool;
        return e;
    };
    // cgt.un/blt.un and friends compare the raw bits; the print keeps that by
    // casting to the matching unsigned width instead of reinterpreting as signed.
    auto toUnsigned = [&](ExprPtr v) -> ExprPtr {
        if (!v || v->kind == Expr::Null) return v;
        if (v->elem == Elem::U4 || v->elem == Elem::U8 || v->elem == Elem::U1 ||
            v->elem == Elem::U2 || v->elem == Elem::U) {
            return v;
        }
        // `.un` on floats only marks the unordered case; the ordinary C#
        // comparison already has the right NaN behaviour, and reinterpreting a
        // double as uint would change the value.
        if (v->elem == Elem::R4 || v->elem == Elem::R8) return v;
        if (!v->type.empty() && v->type.back() == '*') return v;
        // `isinst` yields a reference even when the target is a value type: the
        // comparison is a null test, never a numeric widening.
        if (v->kind == Expr::TypeAs) return v;
        // Only numbers are reinterpreted; a reference compared unsigned is a
        // null test, not a widening.
        const bool numeric = v->type == "int" || v->type == "uint" || v->type == "long" ||
                             v->type == "ulong" || v->type == "short" || v->type == "ushort" ||
                             v->type == "byte" || v->type == "sbyte" || v->type == "char" ||
                             v->type == "nint" || v->type == "nuint" ||
                             v->type == "float" || v->type == "double";
        if (!numeric) return v;
        const char* t = "uint";
        Elem el = Elem::U4;
        if (v->type == "long" || v->type == "ulong") { t = "ulong"; el = Elem::U8; }
        else if (v->type == "nint" || v->type == "nuint") { t = "nuint"; el = Elem::U; }
        ExprPtr c = mk(Expr::Cast);
        c->text = t;
        c->a = std::move(v);
        c->prec = PREC_UNARY;
        c->type = t;
        c->elem = el;
        return c;
    };
    auto localExpr = [&](u32 idx) -> ExprPtr {
        if (idx >= localNames.size()) return ExprPtr();
        if (idx < localRefs.size()) localRefs[idx]++;
        ExprPtr e = mk(Expr::Local);
        e->text = localNames[idx];
        e->type = localTypes[idx];
        e->pure = true;
        // A `ref T` local already holds a managed pointer.
        if (starts_with(e->type, "ref ")) {
            e->address = true;
            e->type = e->type.substr(4);
        }
        return e;
    };
    auto argExpr = [&](u32 idx) -> ExprPtr {
        if (idx >= argNames.size()) return ExprPtr();
        ExprPtr e = mk(idx == 0 && !isStatic ? Expr::This : Expr::Arg);
        e->text = argNames[idx];
        e->type = argTypes[idx];
        e->pure = true;
        // In a value type's instance method `this` is a managed pointer.
        if (idx == 0 && !isStatic && ownerIsValueType) e->address = true;
        if (starts_with(e->type, "ref ")) {
            e->address = true;
            e->type = e->type.substr(4);
        }
        return e;
    };
    // Text of a location to store through. Only a value we already spelled as a
    // path (or a byref slot named by its own text) is used verbatim; a pointer
    // expression has to be dereferenced, not printed as an operator.
    auto pathText = [](const ExprPtr& e) -> std::string {
        if (!e) return std::string("?");
        // A prebuilt path (local/field/element address) and a named byref slot
        // are locations already.
        if (!e->text.empty() && (e->kind == Expr::Path || e->address)) return e->text;
        if (e->address) return render(e, 0);
        // Anything else the IL stores through is a raw pointer expression.
        if (!e->type.empty() && e->type.back() == '*') return "*(" + render(e, 0) + ")";
        return render(e, 0);
    };
    auto pathExpr = [&](const std::string& text, const std::string& type) -> ExprPtr {
        ExprPtr e = mk(Expr::Path);
        e->text = text;
        e->type = type;
        e->address = true;
        return e;
    };
    auto storeLocal = [&](u32 idx, ExprPtr v) {
        if (idx >= localNames.size() || !v) return fail("bad local store");
        if (v->kind == Expr::CatchValue) {
            // The exception object is only the catch variable itself when the
            // store is the handler's first instruction; otherwise the value has
            // already been used under its own name.
            if (seedKind[b.start] == 1 && firstIns) {
                handlerVar[b.start] = localNames[idx];
                catchName[b.start] = localNames[idx];
                catchLocals.insert(idx);
                return true;
            }
            const auto cn = catchName.find(b.start);
            const std::string from = cn == catchName.end() || cn->second.empty()
                                         ? std::string("Exception")
                                         : cn->second;
            addStmt(localNames[idx] + " = " + from + ";", localNames[idx]);
            return true;
        }
        // A bool local is declared as bool; a 0/1 literal would not compile.
        if (localTypes[idx] == "bool" && v->kind == Expr::Const &&
            (v->text == "0" || v->text == "1")) {
            ExprPtr bv = mk(Expr::Const);
            bv->text = v->text == "1" ? "true" : "false";
            bv->type = "bool";
            bv->elem = Elem::Bool;
            bv->pure = true;
            addStmt(localNames[idx] + " = " + render(bv, PREC_ASSIGN) + ";",
                    localNames[idx]);
            return true;
        }
        ExprPtr value = v;
        const std::string& target = localTypes[idx];
        // A store into a differently-typed primitive is a conversion in IL; C#
        // needs it spelled out (and unchecked for constant operands).
        if (idx < localElems.size() && v->kind != Expr::CatchValue) {
            const Elem want = localElems[idx];
            const Elem have = v->elem;
            const bool wantInt = want == Elem::I1 || want == Elem::U1 || want == Elem::I2 ||
                                 want == Elem::U2 || want == Elem::I4 || want == Elem::U4 ||
                                 want == Elem::I8 || want == Elem::U8 || want == Elem::Char;
            const bool haveInt = have == Elem::I1 || have == Elem::U1 || have == Elem::I2 ||
                                 have == Elem::U2 || have == Elem::I4 || have == Elem::U4 ||
                                 have == Elem::I8 || have == Elem::U8;
            if (wantInt && haveInt && want != have && want != Elem::Bool) {
                ExprPtr cast = mk(Expr::Cast);
                cast->text = target;
                cast->type = target;
                cast->elem = want;
                cast->prec = PREC_UNARY;
                cast->uncheckedCast = true;
                cast->a = v;
                value = cast;
            }
        }
        const bool numericTarget = isNumericTypeName(target);
        if (v->kind == Expr::Const && isNumericTypeName(v->type) && !numericTarget &&
            target != "string" && target != "object" &&
            !(target.size() > 2 && target.compare(target.size() - 2, 2, "[]") == 0)) {
            // An enum or struct local stored from a raw integer constant needs
            // the explicit conversion the IL performs implicitly.
            ExprPtr cast = mk(Expr::Cast);
            cast->text = target;
            cast->type = target;
            cast->elem = Elem::ValueType;
            cast->prec = PREC_UNARY;
            cast->a = v;
            value = cast;
        }
        if (idx < localRefs.size()) localRefs[idx]++;
        addStmt(localNames[idx] + " = " + render(value, PREC_ASSIGN) + ";", localNames[idx]);
        return true;
    };
    auto storeArg = [&](u32 idx, ExprPtr v) {
        if (idx >= argNames.size() || !v) return fail("bad argument store");
        addStmt(argNames[idx] + " = " + render(v, PREC_ASSIGN) + ";", argNames[idx]);
        return true;
    };
    auto valueStmt = [&](const ExprPtr& v) {
        if (!v || v->pure) return;
        if (v->kind == Expr::Call || v->kind == Expr::New) {
            addStmt(render(v, 0) + ";", std::string());
            return;
        }
        // `(int)obj;` is not a legal statement; a discard keeps the effect.
        addStmt("_ = " + render(v, PREC_ASSIGN) + ";", std::string());
    };
    // True for literal-only expressions: a cast of one is checked by the C#
    // compiler and has to be wrapped in `unchecked`.
    std::function<bool(const ExprPtr&)> isConstExpr = [&](const ExprPtr& e) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Const) return true;
        if (e->kind == Expr::Un) return isConstExpr(e->a);
        if (e->kind == Expr::Cast) return isConstExpr(e->a);
        if (e->kind == Expr::Bin) return isConstExpr(e->a) && isConstExpr(e->b);
        return false;
    };
    auto isIntegral = [](Elem e) {
        return e == Elem::I1 || e == Elem::U1 || e == Elem::I2 || e == Elem::U2 ||
               e == Elem::I4 || e == Elem::U4 || e == Elem::I8 || e == Elem::U8 ||
               e == Elem::I || e == Elem::U || e == Elem::Char || e == Elem::Bool;
    };
    auto conv = [&](const char* type, Elem elem, bool ovf) {
        ExprPtr v = pop();
        if (!v) return fail("stack underflow in conversion");
        if (!ovf && v->elem == elem) {
            push(std::move(v));
            return true;
        }
        ExprPtr e = mk(Expr::Cast);
        e->text = type;
        e->type = type;
        e->elem = elem;
        e->prec = PREC_UNARY;
        e->checkedCast = ovf;
        if (!ovf && isIntegral(elem) && isIntegral(v->elem) && elem != v->elem &&
            isConstExpr(v)) {
            e->uncheckedCast = true;
        }
        e->a = std::move(v);
        push(std::move(e));
        return true;
    };
    currentSimStart_ = b.start;
    simulated.insert(b.start);
    const auto es = entrySeed.find(b.start);
    if (es != entrySeed.end()) {
        for (const ExprPtr& v : es->second) push(v);
    }
    if (seeded.count(b.start)) {
        ExprPtr cv = mk(Expr::CatchValue);
        const auto cn = catchName.find(b.start);
        cv->text = cn == catchName.end() ? std::string() : cn->second;
        cv->type = "Exception";
        cv->pure = true;
        push(cv);
    }

    // `newarr; dup; ldtoken <blob>; InitializeArray` is how the C# compiler
    // emits an array literal. The blob is readable from the field RVA, so the
    // literal can be printed as `new T[] { ... }` when the length is provable.
    auto arrayInit = [&](ExprPtr arr, u32 fieldToken) -> bool {
        if (!arr || arr->kind != Expr::Local) return false;
        ExprPtr newExpr;
        const auto ti = tempInit.find(arr->text);
        if (ti != tempInit.end()) newExpr = ti->second;
        if (!newExpr || newExpr->kind != Expr::NewArray || newExpr->suffix != "" ||
            !newExpr->a || newExpr->a->kind != Expr::Const) {
            return false;
        }
        char* end = nullptr;
        const long declared = std::strtol(newExpr->a->text.c_str(), &end, 10);
        if (!end || *end || declared <= 0 || declared > 0x100000) return false;
        const std::string elemType = newExpr->text;
        u32 elemSize = 0;
        if (elemType == "byte" || elemType == "sbyte" || elemType == "bool") elemSize = 1;
        else if (elemType == "short" || elemType == "ushort" || elemType == "char") elemSize = 2;
        else if (elemType == "int" || elemType == "uint" || elemType == "float") elemSize = 4;
        else if (elemType == "long" || elemType == "ulong" || elemType == "double") elemSize = 8;
        else return false;

        const u32 frow = row_of_token(fieldToken);
        const FieldInfo fi = resolveFieldToken(fieldToken);
        if (!fi.ok) return false;
        u32 rva = 0;
        for (u32 row = 1; row <= md.rowCount(Table::FieldRVA); row++) {
            if (md.fieldRVA(row).field == frow) {
                rva = md.fieldRVA(row).rva;
                break;
            }
        }
        if (!rva) return false;
        u32 size = 0;
        if (table_of_token(fi.type.token) == Table::TypeDef) {
            const u32 trow = row_of_token(fi.type.token);
            for (u32 row = 1; row <= md.rowCount(Table::ClassLayout); row++) {
                if (md.classLayout(row).parent == trow) {
                    size = md.classLayout(row).classSize;
                    break;
                }
            }
        }
        if (!size || size > 0x100000 || (size % elemSize) != 0) return false;
        if ((long)(size / elemSize) != declared) return false;
        const u8* data = nullptr;
        if (!md.rvaPointer(rva, size, data) || !data) return false;

        std::string lit;
        const u32 elems = size / elemSize;
        for (u32 i = 0; i < elems; i++) {
            if (i) lit += ", ";
            const u8* p = data + (size_t)i * elemSize;
            if (elemSize == 1) {
                if (elemType == "bool") lit += (*p != 0) ? "true" : "false";
                else lit += std::to_string(elemType == "sbyte" ? (int)(s8)*p : (int)*p);
            } else if (elemSize == 2) {
                u16 v = 0;
                std::memcpy(&v, p, 2);
                if (elemType == "char") lit += "(char)" + std::to_string(v);
                else if (elemType == "short") lit += std::to_string((s16)v);
                else lit += std::to_string(v);
            } else if (elemSize == 4) {
                u32 v = 0;
                std::memcpy(&v, p, 4);
                if (elemType == "float") {
                    float f = 0;
                    std::memcpy(&f, p, 4);
                    lit += floatLiteral((double)f, true);
                } else if (elemType == "uint") lit += std::to_string(v) + "u";
                else lit += std::to_string((s32)v);
            } else {
                u64 v = 0;
                std::memcpy(&v, p, 8);
                if (elemType == "double") {
                    double d = 0;
                    std::memcpy(&d, p, 8);
                    lit += floatLiteral(d, false);
                } else if (elemType == "ulong") lit += std::to_string(v) + "UL";
                else lit += std::to_string((s64)v) + "L";
            }
        }
        addStmt(arr->text + " = new " + elemType + "[] { " + lit + " };", arr->text);
        return true;
    };

    // Calls need the callee shape before the generic expression is built.
    auto emitCall = [&](u32 token, bool virt) -> bool {
        const Callee c = resolveCallee(token);
        if (!c.ok) return fail("unresolved method token " + hex(token));
        std::vector<ExprPtr> args(c.sig.params.size());
        for (size_t i = args.size(); i-- > 0;) {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in call arguments");
            args[i] = v;
        }
        for (size_t i = 0; i < args.size() && i < c.sig.params.size(); i++) {
            const SigType& p = c.sig.params[i];
            if (!args[i]) continue;
            // A value-type parameter cannot take an int literal in C#, whatever
            // assembly declares it (enums are the only value types stored as int).
            const bool valueTypeParam = p.elem == Elem::ValueType;
            if (p.elem != Elem::Bool && p.elem != Elem::Char && !valueTypeParam) continue;
            if (valueTypeParam && args[i]->kind != Expr::Const) continue;
            const std::string text = i < c.paramTexts.size() ? c.paramTexts[i] : typeName(p);
            args[i] = coerceTo(args[i], p.elem, text);
        }
        // A byref parameter is spelled `ref`/`out` at the call site in C#.
        for (size_t i = 0; i < args.size() && i < c.sig.params.size(); i++) {
            if (c.sig.params[i].elem != Elem::ByRef) continue;
            if (!args[i]) continue;
            ExprPtr wrap = mk(Expr::Un);
            const char* mod = "ref ";
            if (table_of_token(token) == Table::MethodDef) {
                const u32 mrow = row_of_token(token);
                const u32 start = mrow < paramStart.size() ? paramStart[mrow] : 0;
                const u32 stop = (mrow + 1 < paramStart.size()) ? paramStart[mrow + 1]
                                                               : md.rowCount(Table::Param) + 1;
                for (u32 r = start; r < stop && r <= md.rowCount(Table::Param); r++) {
                    const ParamRow p = md.param(r);
                    if (p.sequence != (u16)(i + 1)) continue;
                    if ((p.flags & 0x0002) != 0) mod = "out ";
                    break;
                }
            }
            wrap->text = mod;
            wrap->prec = PREC_UNARY;
            wrap->type = args[i]->type;
            wrap->a = args[i];
            args[i] = wrap;
        }
        for (size_t i = 0; i < args.size() && i < c.sig.params.size(); i++) {
            const SigType& p = c.sig.params[i];
            if (!args[i]) continue;
            if (p.elem == Elem::Var || p.elem == Elem::MVar || p.elem == Elem::ByRef) continue;
            const std::string want = i < c.paramTexts.size() ? c.paramTexts[i] : typeName(p);
            if (want.empty() || want == "object" || want == args[i]->type) continue;
            if (args[i]->type != "object" &&
                args[i]->type.find("object") == std::string::npos) {
                continue;
            }
            using K = Expr::Kind;
            if (args[i]->kind == K::MethodGroup || args[i]->kind == K::Const) continue;
            ExprPtr cast = mk(Expr::Cast);
            cast->text = want;
            cast->type = want;
            cast->elem = p.elem;
            cast->prec = PREC_UNARY;
            cast->a = args[i];
            args[i] = cast;
        }
        ExprPtr recv;
        if (c.sig.hasThis()) {
            recv = pop();
            if (!recv) return fail("missing receiver in call");
        }
        std::string retType = c.retText.empty() ? typeName(c.sig.ret) : c.retText;
        if (c.retText.empty() && recv) {
            // A member of a generic *type* (`IEnumerator<int>.Current`) returns
            // `!0`; the receiver names the argument.
            const std::vector<std::string> recvArgs = typeArgsOf(recv->type);
            if (!recvArgs.empty() && !c.sig.params.empty()) {
                // Nothing to do: prefer the concrete declaration below.
            }
            if (!recvArgs.empty() &&
                (c.sig.ret.elem == Elem::MVar || c.sig.ret.elem == Elem::Var)) {
                retType = typeTextSubst(c.sig.ret, recvArgs, 0);
            } else if (!recvArgs.empty() && !c.sig.ret.args.empty()) {
                bool hasParam = false;
                for (const SigType& a : c.sig.ret.args) {
                    if (a.elem == Elem::MVar || a.elem == Elem::Var) hasParam = true;
                }
                if (hasParam) retType = typeTextSubst(c.sig.ret, recvArgs, 0);
            }
        }
        const bool returnsValue = c.sig.ret.elem != Elem::Void;

        // Type.GetTypeFromHandle(typeof(T)) is just typeof(T).
        if (!recv && c.name == "GetTypeFromHandle" && args.size() == 1 && args[0] &&
            args[0]->kind == Expr::TypeOf) {
            ExprPtr t = args[0];
            t->type = "System.Type";
            push(t);
            return true;
        }
        if (!recv && c.name == "InitializeArray" && args.size() == 2 && args[1] &&
            args[1]->kind == Expr::DataHandle) {
            if (!arrayInit(args[0], args[1]->token))
                return fail("array initialiser could not be recovered");
            return true;
        }
        // Constructor invocation: base/this chain or a struct initialiser.
        if (c.isCtor && recv) {
            // `newobj int32[0...,0...]::.ctor(n, m)` is `new int[n, m]`.
            std::string arrayNew;
            if (!c.ownerShort.empty() && c.ownerShort.back() == ']') {
                const size_t bracket = c.ownerShort.rfind('[');
                const std::string suffix =
                    bracket == std::string::npos ? std::string() : c.ownerShort.substr(bracket);
                if (bracket != std::string::npos && suffix.size() > 2) {
                    arrayNew = "new " + c.ownerShort.substr(0, bracket) + "[";
                    for (size_t i = 0; i < args.size(); i++) {
                        if (i) arrayNew += ", ";
                        arrayNew += render(args[i], 0);
                    }
                    arrayNew += "]";
                }
            }
            if (!arrayNew.empty()) {
                if (recv->kind == Expr::Path)
                    addStmt(render(recv, 0) + " = " + arrayNew + ";", std::string());
                else {
                    ExprPtr e = mk(Expr::Path);
                    e->text = arrayNew;
                    e->type = c.ownerShort;
                    push(e);
                }
                return true;
            }
            if (recv->kind == Expr::Path) {
                // `ldloca v; call T::.ctor` initialises the local's value.
                addStmt(render(recv, 0) + " = new " + c.ownerShort + "(" +
                            renderList(args) + ");",
                        std::string());
                return true;
            }
            std::string target;
            if (recv->kind == Expr::This)
                target = (!c.ownerFull.empty() && c.ownerFull != ownerFull) ? "base" : "this";
            else
                target = render(recv, PREC_POSTFIX);
            addStmt(target + "..ctor(" + renderList(args) + ");", std::string());
            return true;
        }
        const bool multiDim =
            !c.ownerShort.empty() && c.ownerShort.back() == ']' &&
            c.ownerShort.find(',') != std::string::npos;
        if (multiDim && recv) {
            if (c.name == "Set" && args.size() >= 2) {
                std::string target = render(recv, PREC_POSTFIX) + "[";
                for (size_t i = 0; i + 1 < args.size(); i++) {
                    if (i) target += ", ";
                    target += render(args[i], 0);
                }
                target += "]";
                addStmt(target + " = " + render(args.back(), PREC_ASSIGN) + ";",
                        std::string());
                return true;
            }
            if ((c.name == "Get" || c.name == "Address") && args.size() >= 2) {
                std::string path = render(recv, PREC_POSTFIX) + "[";
                for (size_t i = 0; i < args.size(); i++) {
                    if (i) path += ", ";
                    path += render(args[i], 0);
                }
                path += "]";
                ExprPtr e = mk(Expr::Path);
                e->text = path;
                e->type = retType;
                e->elem = c.sig.ret.elem;
                if (c.name == "Address") e->address = true;
                push(e);
                return true;
            }
        }
        const bool fold = !tokenIsLocal(token);
        if (recv && fold) {
            if (c.name.size() > 4 && c.name.compare(0, 4, "get_") == 0 &&
                !c.sig.params.empty() && args.size() >= 1) {
                ExprPtr e = mk(Expr::Index);
                e->a = recv;
                e->b = args[0];
                e->type = retType;
                e->elem = c.sig.ret.elem;
                e->prec = PREC_POSTFIX;
                if (c.sig.ret.elem == Elem::ByRef) e->address = true;
                push(e);
                return true;
            }
            if (c.name.size() > 4 && c.name.compare(0, 4, "get_") == 0 && args.empty() &&
                returnsValue) {
                ExprPtr f = mk(Expr::Field);
                f->a = recv;
                f->text = csharpName(c.name.substr(4));
                f->type = retType;
                f->elem = c.sig.ret.elem;
                f->prec = PREC_POSTFIX;
                push(f);
                return true;
            }
            if (c.name.size() > 4 && c.name.compare(0, 4, "set_") == 0 && args.size() == 2) {
                ExprPtr e = mk(Expr::Index);
                e->a = recv;
                e->b = args[0];
                e->prec = PREC_POSTFIX;
                addStmt(render(e, 0) + " = " + render(args[1], PREC_ASSIGN) + ";",
                        std::string());
                return true;
            }
            if (c.name.size() > 4 && c.name.compare(0, 4, "set_") == 0 && args.size() == 1) {
                ExprPtr f = mk(Expr::Field);
                f->a = recv;
                f->text = csharpName(c.name.substr(4));
                f->prec = PREC_POSTFIX;
                addStmt(render(f, 0) + " = " + render(args[0], PREC_ASSIGN) + ";",
                        std::string());
                return true;
            }
        }
        if (!recv && !args.empty()) {
            struct OpMap {
                const char* name;
                const char* op;
                int prec;
            };
            static const OpMap ops[] = {
                {"op_Addition", "+", PREC_ADD}, {"op_Subtraction", "-", PREC_ADD},
                {"op_Multiply", "*", PREC_MUL}, {"op_Division", "/", PREC_MUL},
                {"op_Modulus", "%", PREC_MUL}, {"op_BitwiseAnd", "&", PREC_BAND},
                {"op_BitwiseOr", "|", PREC_BOR}, {"op_ExclusiveOr", "^", PREC_BXOR},
                {"op_LeftShift", "<<", PREC_SHIFT}, {"op_RightShift", ">>", PREC_SHIFT},
                {"op_Equality", "==", PREC_EQ}, {"op_Inequality", "!=", PREC_EQ},
                {"op_LessThan", "<", PREC_REL}, {"op_GreaterThan", ">", PREC_REL},
                {"op_LessThanOrEqual", "<=", PREC_REL},
                {"op_GreaterThanOrEqual", ">=", PREC_REL},
            };
            for (const OpMap& m : ops) {
                if (c.name != m.name) continue;
                if (args.size() != 2) break;
                ExprPtr e = mk(Expr::Bin);
                e->text = m.op;
                e->prec = m.prec;
                e->a = args[0];
                e->b = args[1];
                e->type = retType;
                e->elem = c.sig.ret.elem;
                push(e);
                return true;
            }
            if ((c.name == "op_Implicit" || c.name == "op_Explicit") && args.size() == 1) {
                ExprPtr e = mk(Expr::Cast);
                e->text = retType;
                e->type = retType;
                e->elem = c.sig.ret.elem;
                e->prec = PREC_UNARY;
                e->a = args[0];
                if (c.name == "op_Explicit") e->checkedCast = false;
                push(e);
                return true;
            }
        }

        if (!recv && !c.ownerShort.empty() && c.name.compare(0, 4, "get_") == 0 &&
            c.name.size() > 4 && args.empty() && returnsValue &&
            !tokenIsLocal(token)) {
            ExprPtr e = mk(Expr::SField);
            e->text = c.ownerShort + "." + csharpName(c.name.substr(4));
            e->type = retType;
            e->elem = c.sig.ret.elem;
            push(e);
            return true;
        }
        if (!recv && !c.ownerShort.empty() && c.name.compare(0, 4, "set_") == 0 &&
            c.name.size() > 4 && args.size() == 1 && !tokenIsLocal(token)) {
            addStmt(c.ownerShort + "." + csharpName(c.name.substr(4)) + " = " +
                        render(args[0], PREC_ASSIGN) + ";",
                    std::string());
            return true;
        }
        ExprPtr e = mk(Expr::Call);
        e->text = csharpName(c.name) + c.genericSuffix;
        e->type = retType;
        e->elem = c.sig.ret.elem;
        // A byref return is a managed pointer: ldobj/stobj/initobj and field
        // access through it need to see an address.
        if (c.sig.ret.elem == Elem::ByRef) e->address = true;
        e->prec = PREC_POSTFIX;
        e->args = args;
        if (recv) {
            e->a = recv;
            if (c.ownerIsInterface && !c.ownerShort.empty() &&
                recv->type != c.ownerShort) {
                // An interface slot is called through the interface in C#.
                e->suffix = c.ownerShort;
                e->text = csharpName(c.name) + c.genericSuffix;
                if (!returnsValue) valueStmt(e);
                else push(e);
                return true;
            }
            const size_t lastDot = c.name.rfind('.');
            if (lastDot != std::string::npos) {
                // A dotted name is an explicit interface implementation.
                e->suffix = c.name.substr(0, lastDot);
                e->text = csharpName(c.name.substr(lastDot + 1)) + c.genericSuffix;
            } else if (!virt && recv->kind == Expr::This && !c.ownerFull.empty() &&
                       c.ownerFull != ownerFull) {
                e->baseCall = true;
            }
        } else {
            e->text = (c.ownerShort.empty() ? std::string() : c.ownerShort + ".") +
                     csharpName(c.name) + c.genericSuffix;
        }
        if (!returnsValue) valueStmt(e);
        else push(e);
        return true;
    };

    auto emitField = [&](u32 token, bool stat, bool takeAddress) -> bool {
        const FieldInfo f = resolveFieldToken(token);
        if (!f.ok) return fail("unresolved field token " + hex(token));
        const std::string type = typeName(f.type);
        if (stat) {
            const std::string fieldName = csharpName(f.name);
            std::string name = fieldName;
            if (!f.ownerShort.empty() && f.ownerShort != ownerShortQualified)
                name = f.ownerShort + "." + fieldName;
            ExprPtr e = mk(Expr::SField);
            e->text = name;
            e->type = type;
            e->elem = f.type.elem;
            if (takeAddress) {
                e->address = true;
                e->text = name;
            }
            push(e);
            return true;
        }
        ExprPtr obj = pop();
        if (!obj) return fail("missing field receiver");
        ExprPtr e = mk(Expr::Field);
        e->a = obj;
        e->text = csharpName(f.name);
        e->type = type;
        e->elem = f.type.elem;
        e->prec = PREC_POSTFIX;
        if (takeAddress) {
            // Addresses are carried as a Path so a later ldobj/stfld/initobj
            // has one spelling of the location.
            push(pathExpr(render(e, 0), type));
            return true;
        }
        push(e);
        return true;
    };

    auto doCondBranch = [&](u8 op, u32 target) -> bool {
        b.tail.kind = TailKind::Cond;
        b.tail.target = target;
        int code = -1;
        if (op == 0x2C || op == 0x39) {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in branch");
            setCond(v, false);
            return true;
        }
        if (op == 0x2D || op == 0x3A) {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in branch");
            setCond(v, true);
            return true;
        }
        if (op >= 0x2E && op <= 0x37) code = op - 0x2E;
        else if (op >= 0x3B && op <= 0x44) code = op - 0x3B;
        else return fail("bad conditional branch");
        ExprPtr y = pop();
        ExprPtr x = pop();
        if (!x || !y) return fail("stack underflow in comparison");
        // Equality is sign-agnostic; only the ordering forms need the raw bits.
        const bool uns = code >= 6;
        if (uns) { x = toUnsigned(x); y = toUnsigned(y); }
        const char* opText = "==";
        switch (code) {
        case 0: opText = "=="; break;
        case 1: opText = ">="; break;
        case 2: opText = ">"; break;
        case 3: opText = "<="; break;
        case 4: opText = "<"; break;
        case 5: opText = "!="; break;
        case 6: opText = ">="; break;
        case 7: opText = ">"; break;
        case 8: opText = "<="; break;
        case 9: opText = "<"; break;
        default: break;
        }
        const int prec = (code == 0 || code == 5) ? PREC_EQ : PREC_REL;
        ExprPtr value = compare(opText, prec, x, y);
        if (!value) return fail("bad comparison");
        setCond(value, true);
        return true;
    };

    const int skip = skipPrefix.count(b.start) ? skipPrefix[b.start] : 0;
    for (size_t ii = (size_t)skip; ii < b.ins.size(); ii++) {
        const Ins& in = b.ins[ii];
        firstIns = ii == (size_t)skip;
        bool terminated = false;
        const u8 op = in.code;
        if (in.prefix == 0xFE) {
            switch (op) {
            case 0x00: return fail("arglist is not supported");
            case 0x01: {
                ExprPtr y = pop();
                ExprPtr x = pop();
                if (!x || !y) return fail("stack underflow in ceq");
                push(compare("==", PREC_EQ, x, y));
                break;
            }
            case 0x02:
            case 0x03:
            case 0x04:
            case 0x05: {
                ExprPtr y = pop();
                ExprPtr x = pop();
                if (!x || !y) return fail("stack underflow in comparison");
                // `bool > 0` / `!bool < 1`: the IL's way of keeping a bool.
                auto constZeroOne = [](const ExprPtr& e, bool& one) {
                    if (!e || e->kind != Expr::Const) return false;
                    if (e->text != "0" && e->text != "1") return false;
                    one = e->text == "1";
                    return true;
                };
                bool one = false;
                const bool greater = op == 0x02 || op == 0x03;
                if (constZeroOne(y, one) && x->type == "bool" && !one) {
                    push(greater ? x : invert(x));
                    break;
                }
                if (constZeroOne(x, one) && y->type == "bool" && !one) {
                    push(greater ? invert(y) : y);
                    break;
                }
                const bool uns = op == 0x03 || op == 0x05;
                if (uns) { x = toUnsigned(x); y = toUnsigned(y); }
                push(compare(greater ? ">" : "<", PREC_REL, x, y));
                break;
            }
            case 0x06:
            case 0x07: {
                const Callee c = resolveCallee(in.token);
                if (!c.ok) return fail("unresolved method group");
                ExprPtr e = mk(Expr::MethodGroup);
                const std::string shortName = csharpName(c.name);
                e->text = (c.ownerShort.empty() ? std::string() : c.ownerShort + ".") +
                          shortName;
                e->type = "method";
                push(e);
                break;
            }
            case 0x09: push(argExpr((u32)in.raw)); break;
            case 0x0A: {
                if ((u32)in.raw >= argNames.size()) return fail("bad ldarga");
                push(pathExpr(argNames[(u32)in.raw], argTypes[(u32)in.raw]));
                break;
            }
            case 0x0B: {
                ExprPtr v = pop();
                if (!v) return fail("stack underflow in starg");
                if (!storeArg((u32)in.raw, v)) return false;
                break;
            }
            case 0x0C: push(localExpr((u32)in.raw)); break;
            case 0x0D: {
                if ((u32)in.raw >= localNames.size()) return fail("bad ldloca");
                push(pathExpr(localNames[(u32)in.raw], localTypes[(u32)in.raw]));
                break;
            }
            case 0x0E: {
                ExprPtr v = pop();
                if (!v) return fail("stack underflow in stloc");
                if (!storeLocal((u32)in.raw, v)) return false;
                break;
            }
            case 0x11: { // endfilter
                ExprPtr v = pop();
                if (!v) return fail("stack underflow in endfilter");
                filterCond[b.start] = render(v, 0);
                filterCondType[b.start] = v->type;
                terminated = true;
                break;
            }
            case 0x12: // unaligned.
            case 0x13: // volatile.
            case 0x14: // tail.
            case 0x16: // constrained.
            case 0x19: // no.
            case 0x1E: // readonly.
                break;
            case 0x15: { // initobj
                ExprPtr addr = pop();
                if (!addr || !addr->address) return fail("initobj without address");
                SigType st;
                if (!typeFromToken(in.token, st)) return fail("initobj type");
                addStmt(pathText(addr) + " = default(" + typeName(st) + ");",
                        std::string());
                break;
            }
            case 0x17: return fail("cpblk is not supported");
            case 0x18: return fail("initblk is not supported");
            case 0x1A:
                addStmt("throw;", std::string());
                terminated = true;
                break;
            case 0x1C: { // sizeof
                SigType st;
                if (!typeFromToken(in.token, st)) return fail("sizeof type");
                ExprPtr e = mk(Expr::SizeOf);
                e->text = typeName(st);
                e->type = "uint";
                e->elem = Elem::U4;
                push(e);
                break;
            }
            case 0x1D: return fail("refanytype is not supported");
            default:
                return fail("unsupported opcode " + in.name);
            }
            if (terminated) break;
            continue;
        }
        switch (op) {
        case 0x00:
        case 0x01:
            break;
        case 0x02:
        case 0x03:
        case 0x04:
        case 0x05:
            push(argExpr(op - 0x02));
            break;
        case 0x06:
        case 0x07:
        case 0x08:
        case 0x09:
            push(localExpr(op - 0x06));
            break;
        case 0x0A:
        case 0x0B:
        case 0x0C:
        case 0x0D: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in stloc");
            if (!storeLocal(op - 0x0A, v)) return false;
            break;
        }
        case 0x0E: push(argExpr((u32)in.raw)); break;
        case 0x0F: {
            if ((u32)in.raw >= argNames.size()) return fail("bad ldarga.s");
            push(pathExpr(argNames[(u32)in.raw], argTypes[(u32)in.raw]));
            break;
        }
        case 0x10: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in starg.s");
            if (!storeArg((u32)in.raw, v)) return false;
            break;
        }
        case 0x11: push(localExpr((u32)in.raw)); break;
        case 0x12: {
            if ((u32)in.raw >= localNames.size()) return fail("bad ldloca.s");
            push(pathExpr(localNames[(u32)in.raw], localTypes[(u32)in.raw]));
            break;
        }
        case 0x13: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in stloc.s");
            if (!storeLocal((u32)in.raw, v)) return false;
            break;
        }
        case 0x14: {
            ExprPtr e = mk(Expr::Null);
            e->text = "null";
            e->type = "object";
            e->pure = true;
            push(e);
            break;
        }
        case 0x15: push(mkConst("-1", "int", Elem::I4)); break;
        case 0x16:
        case 0x17:
        case 0x18:
        case 0x19:
        case 0x1A:
        case 0x1B:
        case 0x1C:
        case 0x1D:
        case 0x1E:
            push(mkConst(std::to_string((int)(op - 0x16)), "int", Elem::I4));
            break;
        case 0x1F:
        case 0x20:
            push(mkConst(std::to_string(in.simm), "int", Elem::I4));
            break;
        case 0x21: {
            s64 v = 0;
            std::memcpy(&v, &in.raw, 8);
            push(mkConst(std::to_string(v) + "L", "long", Elem::I8));
            break;
        }
        case 0x22: {
            u32 bits = (u32)in.raw;
            float f = 0;
            std::memcpy(&f, &bits, 4);
            push(mkConst(floatLiteral((double)f, true), "float", Elem::R4));
            break;
        }
        case 0x23: {
            double d = 0;
            std::memcpy(&d, &in.raw, 8);
            push(mkConst(floatLiteral(d, false), "double", Elem::R8));
            break;
        }
        case 0x25: {
            if (stack.empty()) return fail("dup on empty stack");
            ExprPtr top = stack.back();
            // Only immutable values may be shared by a dup: a local or a field
            // read is a snapshot in IL, and either can change before the second
            // use, so everything else is materialised once.
            const bool immutable = top->kind == Expr::Const || top->kind == Expr::Str ||
                                   top->kind == Expr::Null || top->kind == Expr::CatchValue ||
                                   top->kind == Expr::This || top->kind == Expr::MethodGroup ||
                                   top->kind == Expr::TypeOf;
            if (immutable) {
                push(top);
                break;
            }
            // Materialise at the dup position so the value is still evaluated
            // exactly once and in IL order.
            const std::string type = top->type.empty() ? std::string("object") : top->type;
            const std::string name = allocName(type);
            // The value moves into the temp, so it must leave the stack before
            // the statement runs (addStmt materialises whatever is still there).
            stack.pop_back();
            addStmt(type + " " + name + " = " + render(top, 0) + ";", std::string());
            ExprPtr loc = mk(Expr::Local);
            loc->text = name;
            loc->type = type;
            loc->elem = top->elem;
            loc->pure = true;
            tempInit[name] = top;
            push(loc);
            push(loc);
            break;
        }
        case 0x26: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in pop");
            valueStmt(v);
            break;
        }
        case 0x27: return fail("jmp is not supported");
        case 0x28:
        case 0x6F: {
            if (!emitCall(in.token, op == 0x6F)) return false;
            break;
        }
        case 0x29: return fail("calli is not supported");
        case 0x2A: {
            if (sig.ret.elem != Elem::Void) {
                ExprPtr v = pop();
                if (!v) return fail("stack underflow in ret");
                v = coerceTo(std::move(v), sig.ret.elem, typeName(sig.ret));
                if (v && v->type == "bool" && sig.ret.elem != Elem::Bool &&
                    sig.ret.elem != Elem::Object && sig.ret.elem != Elem::Class &&
                    sig.ret.elem != Elem::ValueType) {
                    // IL returns a bool as int32; the C# return type is numeric.
                    ExprPtr p = mk(Expr::Path);
                    p->text = "(" + render(v, 0) + " ? 1 : 0)";
                    p->type = typeName(sig.ret);
                    p->elem = sig.ret.elem;
                    p->prec = PREC_PRIMARY;
                    v = p;
                }
                addStmt("return " + render(v, 0) + ";", std::string());
            } else {
                addStmt("return;", std::string());
            }
            terminated = true;
            break;
        }
        case 0x2B:
        case 0x2C:
        case 0x2D:
        case 0x2E:
        case 0x2F:
        case 0x30:
        case 0x31:
        case 0x32:
        case 0x33:
        case 0x34:
        case 0x35:
        case 0x36:
        case 0x37:
        case 0x38:
        case 0x39:
        case 0x3A:
        case 0x3B:
        case 0x3C:
        case 0x3D:
        case 0x3E:
        case 0x3F:
        case 0x40:
        case 0x41:
        case 0x42:
        case 0x43:
        case 0x44: {
            if (op == 0x38 || op == 0x2B) {
                b.tail.kind = TailKind::Br;
                b.tail.target = in.target;
                terminated = true;
                break;
            }
            if (!doCondBranch(op, in.target)) return false;
            terminated = true;
            break;
        }
        case 0x45: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in switch");
            b.tail.kind = TailKind::SwitchTail;
            b.tail.targets = in.targets;
            b.switchExpr = render(v, 0);
            b.switchType = v->type;
            terminated = true;
            break;
        }
        case 0x46:
        case 0x47:
        case 0x48:
        case 0x49:
        case 0x4A:
        case 0x4B:
        case 0x4C:
        case 0x4D:
        case 0x4E:
        case 0x4F:
        case 0x50: {
            ExprPtr addr = pop();
            if (!addr) return fail("stack underflow in ldind");
            const char* type = "int";
            Elem elem = Elem::I4;
            switch (op) {
            case 0x46: type = "sbyte"; elem = Elem::I1; break;
            case 0x47: type = "byte"; elem = Elem::U1; break;
            case 0x48: type = "short"; elem = Elem::I2; break;
            case 0x49: type = "ushort"; elem = Elem::U2; break;
            case 0x4A: type = "int"; elem = Elem::I4; break;
            case 0x4B: type = "uint"; elem = Elem::U4; break;
            case 0x4C: type = "long"; elem = Elem::I8; break;
            case 0x4D: type = "nint"; elem = Elem::I; break;
            case 0x4E: type = "float"; elem = Elem::R4; break;
            case 0x4F: type = "double"; elem = Elem::R8; break;
            default: type = "object"; elem = Elem::Object; break;
            }
            ExprPtr e = pathExpr(pathText(addr), type);
            e->elem = elem;
            push(e);
            break;
        }
        case 0x51:
        case 0x52:
        case 0x53:
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57:
        case 0xDF: {
            ExprPtr val = pop();
            ExprPtr addr = pop();
            if (!val || !addr) return fail("stack underflow in stind");
            addStmt(pathText(addr) + " = " + render(val, PREC_ASSIGN) + ";", std::string());
            break;
        }
        case 0x58:
        case 0x59:
        case 0x5A:
        case 0x5B:
        case 0x5C:
        case 0x5D:
        case 0x5E:
        case 0x5F:
        case 0x60:
        case 0x61:
        case 0x62:
        case 0x63:
        case 0x64: {
            ExprPtr y = pop();
            ExprPtr x = pop();
            if (!x || !y) return fail("stack underflow in arithmetic");
            const char* opText = "+";
            int prec = PREC_ADD;
            bool unsignedOp = false;
            switch (op) {
            case 0x58: opText = "+"; prec = PREC_ADD; break;
            case 0x59: opText = "-"; prec = PREC_ADD; break;
            case 0x5A: opText = "*"; prec = PREC_MUL; break;
            case 0x5B: opText = "/"; prec = PREC_MUL; break;
            case 0x5C: opText = "/"; prec = PREC_MUL; unsignedOp = true; break;
            case 0x5D: opText = "%"; prec = PREC_MUL; break;
            case 0x5E: opText = "%"; prec = PREC_MUL; unsignedOp = true; break;
            case 0x5F: opText = "&"; prec = PREC_BAND; break;
            case 0x60: opText = "|"; prec = PREC_BOR; break;
            case 0x61: opText = "^"; prec = PREC_BXOR; break;
            case 0x62: opText = "<<"; prec = PREC_SHIFT; break;
            case 0x63: opText = ">>"; prec = PREC_SHIFT; break;
            case 0x64: opText = ">>"; prec = PREC_SHIFT; unsignedOp = true; break;
            default: break;
            }
            if (unsignedOp) { x = toUnsigned(x); }
            ExprPtr bin = mkBin(opText, prec, x, y);
            // Literal-only arithmetic is folded by the C# compiler in checked
            // mode; the IL wrapped, so spell the wrap out.
            if (bin && isConstExpr(bin->a) && isConstExpr(bin->b) && isIntegral(bin->elem) &&
                (std::strcmp(opText, "+") == 0 || std::strcmp(opText, "-") == 0 ||
                 std::strcmp(opText, "*") == 0)) {
                bin->uncheckedCast = true;
                bin->type = "int";
            }
            push(bin);
            break;
        }
        case 0x65: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in neg");
            push(mkUn("-", v));
            break;
        }
        case 0x66: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in not");
            push(mkUn("~", v));
            break;
        }
        case 0x67: if (!conv("sbyte", Elem::I1, false)) return false; break;
        case 0x68: if (!conv("short", Elem::I2, false)) return false; break;
        case 0x69: if (!conv("int", Elem::I4, false)) return false; break;
        case 0x6A: if (!conv("long", Elem::I8, false)) return false; break;
        case 0x6B: if (!conv("float", Elem::R4, false)) return false; break;
        case 0x6C: if (!conv("double", Elem::R8, false)) return false; break;
        case 0x6D: if (!conv("uint", Elem::U4, false)) return false; break;
        case 0x6E: if (!conv("ulong", Elem::U8, false)) return false; break;
        case 0x76: {
            // conv.r.un: unsigned int64 to double.
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in conv.r.un");
            ExprPtr inner = v;
            if (v->type == "long" || v->type == "int") {
                ExprPtr c = mk(Expr::Cast);
                c->text = v->type == "long" ? "ulong" : "uint";
                c->type = c->text;
                c->elem = v->type == "long" ? Elem::U8 : Elem::U4;
                c->prec = PREC_UNARY;
                c->a = std::move(inner);
                inner = c;
            }
            ExprPtr e = mk(Expr::Cast);
            e->text = "double";
            e->type = "double";
            e->elem = Elem::R8;
            e->prec = PREC_UNARY;
            e->a = std::move(inner);
            push(e);
            break;
        }
        case 0x70: { // cpobj
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("cpobj type");
            ExprPtr dst = pop();
            ExprPtr src = pop();
            if (!dst || !src) return fail("stack underflow in cpobj");
            addStmt(pathText(dst) + " = " + pathText(src) + ";", std::string());
            break;
        }
        case 0x71: { // ldobj
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("ldobj type");
            ExprPtr addr = pop();
            if (!addr || !addr->address) return fail("ldobj without address");
            push(pathExpr(pathText(addr), typeName(st)));
            break;
        }
        case 0x72: {
            std::u16string s;
            if (!md.userString(in.token, s)) return fail("bad ldstr token");
            ExprPtr e = mk(Expr::Str);
            e->text = escapeString(utf16ToUtf8(s));
            e->type = "string";
            e->elem = Elem::String;
            e->pure = true;
            push(e);
            break;
        }
        case 0x73: {
            const Callee c = resolveCallee(in.token);
            if (!c.ok || !c.isCtor) return fail("bad newobj token");
            std::vector<ExprPtr> args(c.sig.params.size());
            for (size_t i = args.size(); i-- > 0;) {
                ExprPtr v = pop();
                if (!v) return fail("stack underflow in newobj");
                args[i] = v;
            }
            if (!c.ownerShort.empty() && c.ownerShort.back() == ']') {
                const size_t bracket = c.ownerShort.rfind('[');
                if (bracket != std::string::npos && c.ownerShort.size() - bracket > 2) {
                    std::string text = "new " + c.ownerShort.substr(0, bracket) + "[";
                    for (size_t i = 0; i < args.size(); i++) {
                        if (i) text += ", ";
                        text += render(args[i], 0);
                    }
                    text += "]";
                    ExprPtr lit = mk(Expr::Path);
                    lit->text = text;
                    lit->type = c.ownerShort;
                    push(lit);
                    break;
                }
            }
            ExprPtr e = mk(Expr::New);
            e->text = c.ownerShort.empty() ? std::string("<type>") : c.ownerShort;
            e->type = e->text;
            e->prec = PREC_POSTFIX;
            if (args.size() == 2 && args[1] && args[1]->kind == Expr::MethodGroup) {
                ExprPtr mg = mk(Expr::MethodGroup);
                const std::string method = args[1]->text;
                if (args[0] && args[0]->kind != Expr::Null) {
                    // `new D(this.Foo)`: the receiver replaces the qualifier.
                    const size_t dot = method.rfind('.');
                    const std::string shortName =
                        dot == std::string::npos ? method : method.substr(dot + 1);
                    mg->text = render(args[0], PREC_POSTFIX) + "." + shortName;
                } else {
                    mg->text = method;
                }
                mg->type = "method";
                mg->prec = PREC_PRIMARY;
                e->args.push_back(mg);
            } else {
                e->args = args;
            }
            push(e);
            break;
        }
        case 0x74:
        case 0x75: { // castclass / isinst
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("castclass type");
            ExprPtr obj = pop();
            if (!obj) return fail("stack underflow in cast");
            const std::string type = typeName(st);
            ExprPtr e = mk(op == 0x74 ? Expr::Cast : Expr::TypeAs);
            e->text = type;
            e->type = type;
            e->elem = st.elem;
            e->prec = op == 0x74 ? PREC_UNARY : PREC_REL;
            e->a = obj;
            push(e);
            break;
        }
        case 0x79: { // unbox -> managed pointer to the payload
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("unbox type");
            ExprPtr obj = pop();
            if (!obj) return fail("stack underflow in unbox");
            push(pathExpr("(*(" + typeName(st) + "*)(" + render(obj, 0) + "))",
                          typeName(st)));
            break;
        }
        case 0x7A: {
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in throw");
            addStmt("throw " + render(v, 0) + ";", std::string());
            terminated = true;
            break;
        }
        case 0x7B:
        case 0x7C:
            if (!emitField(in.token, false, op == 0x7C)) return false;
            break;
        case 0x7D: { // stfld
            const FieldInfo f = resolveFieldToken(in.token);
            if (!f.ok) return fail("unresolved field token " + hex(in.token));
            ExprPtr val = pop();
            ExprPtr obj = pop();
            if (!val || !obj) return fail("stack underflow in stfld");
            val = coerceTo(std::move(val), f.type.elem, typeName(f.type));
            ExprPtr target = mk(Expr::Field);
            target->a = obj;
            target->text = csharpName(f.name);
            target->prec = PREC_POSTFIX;
            addStmt(render(target, 0) + " = " + render(val, PREC_ASSIGN) + ";",
                    std::string());
            break;
        }
        case 0x7E:
        case 0x7F:
            if (!emitField(in.token, true, op == 0x7F)) return false;
            break;
        case 0x80: { // stsfld
            const FieldInfo f = resolveFieldToken(in.token);
            if (!f.ok) return fail("unresolved field token " + hex(in.token));
            ExprPtr val = pop();
            if (!val) return fail("stack underflow in stsfld");
            std::string name = csharpName(f.name);
            if (!f.ownerShort.empty() && f.ownerShort != ownerShortQualified)
                name = f.ownerShort + "." + name;
            val = coerceTo(std::move(val), f.type.elem, typeName(f.type));
            addStmt(name + " = " + render(val, PREC_ASSIGN) + ";", std::string());
            break;
        }
        case 0x81: { // stobj
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("stobj type");
            ExprPtr val = pop();
            ExprPtr addr = pop();
            if (!val || !addr) return fail("stack underflow in stobj");
            addStmt(pathText(addr) + " = " + render(val, PREC_ASSIGN) + ";", std::string());
            break;
        }
        case 0x82: case 0x83: case 0x84: case 0x85:
            if (!conv(op == 0x82 ? "sbyte" : op == 0x83 ? "short" : op == 0x84 ? "int" : "long",
                      op == 0x82 ? Elem::I1 : op == 0x83 ? Elem::I2
                      : op == 0x84 ? Elem::I4 : Elem::I8, true))
                return false;
            break;
        case 0x86: case 0x87: case 0x88: case 0x89:
            if (!conv(op == 0x86 ? "byte" : op == 0x87 ? "ushort" : op == 0x88 ? "uint" : "ulong",
                      op == 0x86 ? Elem::U1 : op == 0x87 ? Elem::U2
                      : op == 0x88 ? Elem::U4 : Elem::U8, true))
                return false;
            break;
        case 0x8A: if (!conv("nint", Elem::I, true)) return false; break;
        case 0x8B: if (!conv("nuint", Elem::U, true)) return false; break;
        case 0x8C: { // box
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in box");
            ExprPtr e = mk(Expr::Cast);
            e->text = "object";
            e->type = "object";
            e->elem = Elem::Object;
            e->prec = PREC_UNARY;
            e->a = v;
            push(e);
            break;
        }
        case 0x8D: { // newarr
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("newarr element");
            ExprPtr len = pop();
            if (!len) return fail("stack underflow in newarr");
            const std::string elemName = typeName(st);
            std::string base = elemName;
            std::string suffix;
            while (!base.empty() && base.back() == ']') {
                const size_t p = base.rfind('[');
                if (p == std::string::npos) break;
                suffix = base.substr(p) + suffix;
                base = base.substr(0, p);
            }
            ExprPtr e = mk(Expr::NewArray);
            e->text = base;
            e->suffix = suffix;
            e->type = elemName + "[]";
            e->prec = PREC_POSTFIX;
            e->a = len;
            push(e);
            break;
        }
        case 0x8E: { // ldlen
            ExprPtr arr = pop();
            if (!arr) return fail("stack underflow in ldlen");
            ExprPtr e = mk(Expr::ArrayLength);
            e->a = arr;
            e->type = "int";
            e->elem = Elem::I4;
            e->prec = PREC_POSTFIX;
            push(e);
            break;
        }
        case 0x8F: { // ldelema
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("ldelema type");
            ExprPtr idx = pop();
            ExprPtr arr = pop();
            if (!idx || !arr) return fail("stack underflow in ldelema");
            push(pathExpr(render(arr, PREC_POSTFIX) + "[" + render(idx, 0) + "]",
                          typeName(st)));
            break;
        }
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
        case 0x96: case 0x97: case 0x98: case 0x99: case 0x9A: {
            ExprPtr idx = pop();
            ExprPtr arr = pop();
            if (!idx || !arr) return fail("stack underflow in ldelem");
            const char* type = "int";
            switch (op) {
            case 0x90: type = "sbyte"; break;
            case 0x91: type = "byte"; break;
            case 0x92: type = "short"; break;
            case 0x93: type = "ushort"; break;
            case 0x94: type = "int"; break;
            case 0x95: type = "uint"; break;
            case 0x96: type = "long"; break;
            case 0x97: type = "nint"; break;
            case 0x98: type = "float"; break;
            case 0x99: type = "double"; break;
            case 0x9A: type = "object"; break;
            default: break;
            }
            ExprPtr e = mk(Expr::Index);
            e->a = arr;
            e->b = idx;
            e->type = type;
            e->prec = PREC_POSTFIX;
            push(e);
            break;
        }
        case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F:
        case 0xA0: case 0xA1: case 0xA2: {
            ExprPtr val = pop();
            ExprPtr idx = pop();
            ExprPtr arr = pop();
            if (!val || !idx || !arr) return fail("stack underflow in stelem");
            ExprPtr e = mk(Expr::Index);
            e->a = arr;
            e->b = idx;
            e->prec = PREC_POSTFIX;
            addStmt(render(e, 0) + " = " + render(val, PREC_ASSIGN) + ";", std::string());
            break;
        }
        case 0xA3: case 0xA4: {
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("array element type");
            if (op == 0xA3) {
                ExprPtr idx = pop();
                ExprPtr arr = pop();
                if (!idx || !arr) return fail("stack underflow in ldelem");
                ExprPtr e = mk(Expr::Index);
                e->a = arr;
                e->b = idx;
                e->type = typeName(st);
                e->prec = PREC_POSTFIX;
                push(e);
            } else {
                ExprPtr val = pop();
                ExprPtr idx = pop();
                ExprPtr arr = pop();
                if (!val || !idx || !arr) return fail("stack underflow in stelem");
                ExprPtr e = mk(Expr::Index);
                e->a = arr;
                e->b = idx;
                e->prec = PREC_POSTFIX;
                addStmt(render(e, 0) + " = " + render(val, PREC_ASSIGN) + ";",
                        std::string());
            }
            break;
        }
        case 0xA5: { // unbox.any
            SigType st;
            if (!typeFromToken(in.token, st)) return fail("unbox.any type");
            ExprPtr v = pop();
            if (!v) return fail("stack underflow in unbox.any");
            ExprPtr e = mk(Expr::Cast);
            e->text = typeName(st);
            e->type = e->text;
            e->elem = st.elem;
            e->prec = PREC_UNARY;
            e->a = v;
            push(e);
            break;
        }
        case 0xC2: return fail("refanyval is not supported");
        case 0xC3: return fail("ckfinite has no C# equivalent");
        case 0xC6: return fail("mkrefany is not supported");
        case 0xD0: { // ldtoken
            const Table t = table_of_token(in.token);
            if (t == Table::TypeDef || t == Table::TypeRef || t == Table::TypeSpec) {
                SigType st;
                if (!typeFromToken(in.token, st)) return fail("ldtoken type");
                ExprPtr e = mk(Expr::TypeOf);
                e->text = "typeof(" + typeName(st) + ")";
                e->type = "System.RuntimeTypeHandle";
                push(e);
                break;
            }
            if (t == Table::Field) {
                ExprPtr e = mk(Expr::DataHandle);
                e->token = in.token;
                e->text = "field:" + hex(in.token);
                e->type = "System.RuntimeFieldHandle";
                push(e);
                break;
            }
            return fail("ldtoken of a non-type handle");
        }
        case 0xB3: if (!conv("sbyte", Elem::I1, true)) return false; break;
        case 0xB4: if (!conv("byte", Elem::U1, true)) return false; break;
        case 0xB5: if (!conv("short", Elem::I2, true)) return false; break;
        case 0xB6: if (!conv("ushort", Elem::U2, true)) return false; break;
        case 0xB7: if (!conv("int", Elem::I4, true)) return false; break;
        case 0xB8: if (!conv("uint", Elem::U4, true)) return false; break;
        case 0xB9: if (!conv("long", Elem::I8, true)) return false; break;
        case 0xBA: if (!conv("ulong", Elem::U8, true)) return false; break;
        case 0xD1: if (!conv("ushort", Elem::U2, false)) return false; break;
        case 0xD2: if (!conv("byte", Elem::U1, false)) return false; break;
        case 0xD3: if (!conv("nint", Elem::I, false)) return false; break;
        case 0xE0: if (!conv("nuint", Elem::U, false)) return false; break;
        case 0xD4: if (!conv("nint", Elem::I, true)) return false; break;
        case 0xD5: if (!conv("nuint", Elem::U, true)) return false; break;
        case 0xD6:
        case 0xD7:
        case 0xD8:
        case 0xD9:
        case 0xDA:
        case 0xDB: {
            // ECMA-335: 0xD6..0xDB are the checked arithmetic forms, not
            // conversions (see interp.cpp, which is the ground truth here).
            ExprPtr y = pop();
            ExprPtr x = pop();
            if (!x || !y) return fail("stack underflow in checked arithmetic");
            const bool uns = op == 0xD7 || op == 0xD9 || op == 0xDB;
            if (uns) { x = toUnsigned(x); }
            const bool sub = op == 0xDA || op == 0xDB;
            const bool mul = op == 0xD8 || op == 0xD9;
            ExprPtr e = mk(Expr::Bin);
            e->text = sub ? "-" : mul ? "*" : "+";
            e->prec = mul ? PREC_MUL : PREC_ADD;
            e->a = x;
            e->b = y;
            e->type = numType(e->a, e->b);
            e->elem = Elem::I4;
            e->checkedCast = true;
            push(e);
            break;
        }
        case 0xDC:
        case 0xDD:
        case 0xDE:
            terminated = true;
            break;
        default:
            return fail("unsupported opcode " + in.name);
        }
        if (terminated) break;
    }

    if (!stack.empty()) {
        // A value left on the stack flows to the successors; each predecessor
        // stores it into the destination (or temp) the join consumes.
        if (b.tail.kind == TailKind::Cond) {
            const std::vector<ExprPtr> values = stack;
            if (!materializeMerge(b.end, values, stmts))
                return fail("value merge into the fallthrough block");
            if (!materializeMerge(b.tail.target, values, stmts))
                return fail("value merge into the branch target");
        } else if (b.tail.kind == TailKind::Br || b.tail.kind == TailKind::Fall) {
            const u32 succ = b.tail.kind == TailKind::Br ? b.tail.target : b.end;
            if (!materializeMerge(succ, stack, stmts))
                return fail("value merge into the successor block");
        } else {
            return fail("value left on the stack at a terminator");
        }
        stack.clear();
    }
    b.stmts = std::move(stmts);
    return true;
}

// --- structuring ------------------------------------------------------------

void Engine::computeLoops()
{
    loops.clear();
    const size_t n = blocks.size();
    if (n == 0) return;
    // C# compilers emit loops as a contiguous interval closed by a backward
    // branch, so the latch's target is the interval start. Reading it that way
    // avoids needing dominance for the very common `br COND` pre-loop jump.
    std::map<u32, std::vector<u32>> latches;
    for (const Block& b : blocks) {
        if (b.tail.kind != TailKind::Br && b.tail.kind != TailKind::Cond) continue;
        if (b.tail.target >= b.start) continue;
        latches[b.tail.target].push_back(b.start);
    }
    for (auto& kv : latches) {
        LoopInfo info;
        info.header = kv.first;
        info.continueAt = kv.first;
        u32 end = 0;
        for (u32 latchStart : kv.second) {
            const Block* lb = blockAt(latchStart);
            if (lb && lb->end > end) end = lb->end;
        }
        if (end <= info.header) continue;
        info.end = end;
        std::set<u32> exits;
        // A successor that only jumps onward (the `leave` stub after a
        // finally) is not the real exit; follow it to the code that runs.
        auto resolveExit = [&](u32 off) -> u32 {
            for (int i = 0; i < 8; i++) {
                const Block* b = blockAt(off);
                if (!b || !b->stmts.empty()) return off;
                if (b->tail.kind == TailKind::Br || b->tail.kind == TailKind::Leave) {
                    off = b->tail.target;
                    continue;
                }
                return off;
            }
            return off;
        };
        for (const Block& b : blocks) {
            if (b.start < info.header || b.start >= end) continue;
            for (u32 sx : succs(indexOf(b.start))) {
                if (sx >= info.header && sx < end) continue;
                exits.insert(resolveExit(sx));
            }
        }
        if (exits.size() == 1) {
            info.hasExit = true;
            info.exit = *exits.begin();
        }
        // A branch from outside into the middle of the body (iterator state
        // machines do this) cannot be written with a C# loop, because C# has no
        // goto into a nested block. Leave the blocks flat with explicit gotos.
        bool entryIntoBody = false;
        for (const Block& b : blocks) {
            if (b.start >= info.header && b.start < end) continue;
            for (u32 sx : succs(indexOf(b.start))) {
                if (sx > info.header && sx < end) entryIntoBody = true;
            }
        }
        if (entryIntoBody) continue;
        if (kv.second.size() == 1) {
            const Block* lb = blockAt(kv.second[0]);
            if (lb && lb->tail.kind == TailKind::Cond) {
                info.continueAt = lb->start;
                info.latchStart = lb->start;
                info.condBottom = true;
                for (const Block& b : blocks) {
                    if (b.start >= info.header && b.start < end) continue;
                    for (u32 sx : succs(indexOf(b.start))) {
                        if (sx == lb->start) info.condFirst = true;
                    }
                }
            }
        }
        loops[info.header] = info;
        if (debug) {
            std::fprintf(stderr, "  loop header IL_%04X end IL_%04X exit IL_%04X%s\n",
                         info.header, info.end, info.exit,
                         info.hasExit ? "" : " (multi-exit)");
        }
    }
}

// --- emission ---------------------------------------------------------------

std::string Engine::signatureLine() const
{
    const u16 flags = mrow.flags;
    std::string acc;
    switch (flags & MD_ACCESS_MASK) {
    case 2: acc = "protected internal"; break;
    case 3: acc = "internal"; break;
    case 4: acc = "protected"; break;
    case 5: acc = "private protected"; break;
    case 6: acc = "public"; break;
    default: acc = "private"; break;
    }
    std::string params;
    for (size_t i = 0; i < sig.params.size(); i++) {
        if (i) params += ", ";
        std::string type = typeName(sig.params[i]);
        std::string modifier;
        if (sig.params[i].elem == Elem::ByRef) {
            if (starts_with(type, "ref ")) type = type.substr(4);
            // `out` is a Param flag; both are the same storage in IL.
            modifier = "ref ";
            const u32 start = methodRow < paramStart.size() ? paramStart[methodRow] : 0;
            const u32 stop = (methodRow + 1 < paramStart.size())
                                 ? paramStart[methodRow + 1]
                                 : md.rowCount(Table::Param) + 1;
            for (u32 r = start; r < stop && r <= md.rowCount(Table::Param); r++) {
                const ParamRow p = md.param(r);
                if (p.sequence != (u16)(i + 1)) continue;
                if ((p.flags & 0x0002) != 0) modifier = "out ";
                break;
            }
        }
        params += modifier + type;
        if (i < argNames.size()) {
            const size_t slot = isStatic ? i : i + 1;
            if (slot < argNames.size() && !argNames[slot].empty())
                params += " " + argNames[slot];
        }
    }
    const u32 arity = md.declaredGenericParams(token_of(Table::MethodDef, methodRow));
    std::string generic;
    if (arity) {
        generic = "<";
        for (u32 i = 0; i < arity; i++) {
            if (i) generic += ", ";
            generic += genericParam(token_of(Table::MethodDef, methodRow), i);
        }
        generic += ">";
    }
    if (isCctor) return "static " + ownerShort + "()";
    // C# rejects a private virtual/abstract member; such IL is an override of a
    // non-public base slot, which a public member still satisfies.
    if (acc == "private" && (flags & (MD_VIRTUAL_FLAG | MD_ABSTRACT_FLAG)) != 0) acc = "public";
    std::string out = acc + " ";
    if ((flags & MD_STATIC_FLAG) != 0) out += "static ";
    else if ((flags & MD_ABSTRACT_FLAG) != 0) out += "abstract ";
    else if ((flags & MD_VIRTUAL_FLAG) != 0) {
        if ((flags & MD_NEW_SLOT) != 0) {
            // `virtual` is illegal on a sealed type; the slot is interface only.
            if (!ownerSealed) out += "virtual ";
        } else if ((flags & MD_FINAL_FLAG) != 0) out += "sealed override ";
        else out += "override ";
    }
    if ((flags & MD_PINVOKE_FLAG) != 0) out += "extern ";
    // Method-level generic constraints, in declaration order.
    std::string whereClauses;
    if (arity) {
        std::vector<std::pair<u32, u32>> gps; // number, row
        const u32 methodToken = token_of(Table::MethodDef, methodRow);
        for (u32 gr = 1; gr <= md.rowCount(Table::GenericParam); gr++) {
            const GenericParamRow gp = md.genericParam(gr);
            const CodedRef owner = md.decode(Coded::TypeOrMethodDef, gp.owner);
            if (!owner.valid || owner.token != methodToken) continue;
            gps.push_back({(u32)gp.number, gr});
        }
        std::sort(gps.begin(), gps.end());
        for (const auto& item : gps) {
            const GenericParamRow gp = md.genericParam(item.second);
            const std::string name = mangleIdent(gp.name);
            std::string cons;
            for (u32 cr = 1; cr <= md.rowCount(Table::GenericParamConstraint); cr++) {
                if (md.readColumn(Table::GenericParamConstraint, cr, 0) != item.second) continue;
                const CodedRef ref = md.decode(Coded::TypeDefOrRef,
                                               md.readColumn(Table::GenericParamConstraint, cr, 1));
                if (!ref.valid) continue;
                SigType st;
                const std::string ctext = typeFromToken(ref.token, st)
                                              ? typeName(st)
                                              : md.typeFullNameFromToken(ref.token);
                if (ctext == "System.Object" || ctext == "System.ValueType" ||
                    ctext == "System.Enum" || ctext == "object")
                    continue;
                if (!cons.empty()) cons += ", ";
                cons += ctext;
            }
            if ((gp.flags & 0x0010) != 0) cons = "struct";
            else if ((gp.flags & 0x0008) != 0)
                cons = cons.empty() ? "class" : "class, " + cons;
            else if ((gp.flags & 0x0020) != 0)
                cons = cons.empty() ? "new()" : cons + ", new()";
            if (!cons.empty()) whereClauses += " where " + name + " : " + cons;
        }
    }
    if (isCtor) return out + ownerShort + "(" + params + ")" + whereClauses;
    out += typeName(sig.ret) + " " + csharpName(methodName) + generic + "(" + params + ")" +
           whereClauses;
    return out;
}

void Engine::ilFallbackLines(const Block& b, int indent)
{
    line(indent, "// IL fallback: " + (b.fail.empty() ? std::string("unsupported") : b.fail));
    for (const Ins& in : b.ins) {
        u32 len = 0;
        std::string text;
        const bool decoded = disassemble(md, body.il, body.ilSize, in.off, len, text);
        if (!decoded && !in.name.empty()) text = in.name;
        line(indent, "//   IL_" + hex_pad(in.off, 4) + "  " + text);
    }
}

void Engine::ilRegionFallback(u32 lo, u32 hi, int indent, const std::string& why)
{
    line(indent, "// IL fallback: " + why);
    for (const Block& b : blocks) {
        if (b.start < lo || b.start >= hi) continue;
        for (const Ins& in : b.ins) {
            if (in.off < lo || in.off >= hi) continue;
            u32 len = 0;
            std::string text;
            const bool decoded = disassemble(md, body.il, body.ilSize, in.off, len, text);
            if (!decoded && !in.name.empty()) text = in.name;
            line(indent, "//   IL_" + hex_pad(in.off, 4) + "  " + text);
        }
    }
}

void Engine::emitGoto(int indent, u32 target)
{
    if (!blockByStart.count(target)) {
        markFailure("branch to unknown offset IL_" + hex_pad(target, 4));
        line(indent, "// branch to unknown offset IL_" + hex_pad(target, 4));
        return;
    }
    usedLabels.insert(labelFor(target));
    gotoSites.push_back({labelFor(target), indent});
    line(indent, "goto " + labelFor(target) + ";");
}

void Engine::line(int indent, const std::string& text)
{
    Line l;
    l.indent = indent;
    l.text = text;
    lines.push_back(std::move(l));
}

void Engine::labelLine(int indent, u32 off)
{
    if (!isBranchTarget(off)) return;
    Line l;
    l.indent = indent;
    l.label = labelFor(off);
    lines.push_back(std::move(l));
}

void Engine::markFailure(const std::string& why)
{
    if (why.empty()) return;
    complete = false;
    if (note.empty()) {
        note = why;
        return;
    }
    if (note.find(why) == std::string::npos) note += "; " + why;
}

void Engine::emitBlock(const Block& b, int indent)
{
    for (const Stmt& s : b.stmts) line(indent, s.text);
}

void Engine::emitTry(const TryRegion& tr, int indent)
{
    bool faultHandler = false;
    bool faultLowerable = false;
    for (const EhGroup& g : tr.handlers) {
        if (g.kind != EhKind::Fault) continue;
        // `fault` runs only on an exceptional exit: `catch { body; throw; }` is
        // the same thing, but only while no other clause shares the region.
        if (tr.handlers.size() == 1) faultLowerable = true;
        else faultHandler = true;
    }
    // The filter condition is the value its endfilter consumes; find that block
    // inside the filter range rather than keying on the filter start.
    auto filterCondText = [&](const EhGroup& g) -> std::string {
        if (g.kind != EhKind::Filter) return std::string();
        for (const Block& b : blocks) {
            if (b.start < g.filterOffset || b.start >= g.handlerOffset) continue;
            if (b.tail.kind != TailKind::EndFilter) continue;
            const auto it = filterCond.find(b.start);
            if (it != filterCond.end()) return it->second;
        }
        return std::string();
    };
    auto filterCondTypeText = [&](const EhGroup& g) -> std::string {
        for (const Block& b : blocks) {
            if (b.start < g.filterOffset || b.start >= g.handlerOffset) continue;
            if (b.tail.kind != TailKind::EndFilter) continue;
            const auto it = filterCondType.find(b.start);
            if (it != filterCondType.end()) return it->second;
        }
        return std::string();
    };
    auto filterIsExpr = [&](const EhGroup& g) {
        for (const Block& b : blocks) {
            if (b.start < g.filterOffset || b.start >= g.handlerOffset) continue;
            if (!b.stmts.empty()) return false;
        }
        return !filterCondText(g).empty();
    };
    // Filters that need statements become a predicate helper called from the
    // `when` clause, which is exactly what the runtime filter does.
    struct FilterPlan {
        const EhGroup* group = nullptr;
        std::string text;    // inline expression
        std::string helper;  // local function name
        std::string param;   // exception parameter name
    };
    std::vector<FilterPlan> filters;
    for (const EhGroup& g : tr.handlers) {
        if (g.kind != EhKind::Filter) continue;
        FilterPlan plan;
        plan.group = &g;
        const auto cn = catchName.find(g.filterOffset);
        plan.param = cn != catchName.end() && !cn->second.empty() ? cn->second : "ex";
        if (filterIsExpr(g)) {
            plan.text = filterCondText(g);
        } else if (!filterCondText(g).empty()) {
            plan.helper = "__filter_" + hex_pad(g.filterOffset, 4);
        } else {
            faultHandler = true; // unrecoverable filter: fall through to IL
        }
        filters.push_back(plan);
    }
    if (faultHandler) {
        markFailure("fault handler or unrecoverable filter at IL_" +
                    hex_pad(tr.tryStart, 4) + " has no C# equivalent");
        ilRegionFallback(tr.tryStart, tr.end, indent, "fault handler / filter");
        return;
    }
    for (const FilterPlan& plan : filters) {
        if (plan.helper.empty()) continue;
        line(indent, "bool " + plan.helper + "(System.Exception " + plan.param + ")");
        line(indent, "{");
        emitRange(plan.group->filterOffset, plan.group->handlerOffset, indent + 1);
        std::string cond = filterCondText(*plan.group);
        if (filterCondTypeText(*plan.group) == "int") cond = "(" + cond + ") != 0";
        line(indent + 1, "return " + cond + ";");
        line(indent, "}");
    }
    line(indent, "try");
    line(indent, "{");
    ehEnds.push_back(tr.tryEnd);
    emitRange(tr.tryStart, tr.tryEnd, indent + 1);
    ehEnds.pop_back();
    line(indent, "}");
    for (const EhGroup& g : tr.handlers) {
        switch (g.kind) {
        case EhKind::Catch:
        case EhKind::Filter: {
            std::string type = "System.Exception";
            if (g.catchToken) {
                SigType st;
                if (typeFromToken(g.catchToken, st)) type = typeName(st);
            }
            std::string var;
            const auto v = catchName.find(g.filterOffset ? g.filterOffset : g.handlerOffset);
            if (v != catchName.end() && !v->second.empty()) var = " " + v->second;
            const auto hv = handlerVar.find(g.handlerOffset);
            if (hv != handlerVar.end()) var = " " + hv->second;
            std::string when;
            if (g.kind == EhKind::Filter) {
                for (const FilterPlan& plan : filters) {
                    if (plan.group != &g) continue;
                    if (!plan.text.empty()) when = " when (" + plan.text + ")";
                    else
                        when = " when (" + plan.helper + "(" + plan.param + "))";
                    break;
                }
            }
            line(indent, "catch (" + type + var + ")" + when);
            break;
        }
        case EhKind::Finally:
            line(indent, "finally");
            break;
        case EhKind::Fault:
            if (!faultLowerable) {
                line(indent, "finally");
                markFailure("fault handler at IL_" + hex_pad(g.handlerOffset, 4) +
                            " shares its try with other clauses");
                break;
            }
            line(indent, "catch");
            break;
        default:
            line(indent, "finally");
            markFailure("unknown handler kind at IL_" + hex_pad(g.handlerOffset, 4));
            break;
        }
        line(indent, "{");
        ehEnds.push_back(g.handlerOffset + g.handlerLength);
        emitRange(g.handlerOffset, g.handlerOffset + g.handlerLength, indent + 1);
        ehEnds.pop_back();
        if (g.kind == EhKind::Fault && faultLowerable) line(indent + 1, "throw;");
        line(indent, "}");
    }
}

void Engine::emitLoop(const LoopInfo& loop, int indent)
{
    const Block* h = blockAt(loop.header);
    if (!h) return;
    const Block* latch = nullptr;
    int backEdges = 0;
    for (const Block& b : blocks) {
        if ((b.tail.kind == TailKind::Br || b.tail.kind == TailKind::Cond) &&
            b.tail.target == loop.header && b.start > loop.header) {
            latch = &b;
            backEdges++;
        }
    }
    const u32 brk = loop.hasExit ? loop.exit : loop.end;
    activeLoops.insert(loop.header);

    bool bottom = false;
    bool condFirst = false;
    u32 bodyLo = 0;
    u32 bodyHi = 0;
    std::string cond;
    if (backEdges == 1 && latch && latch->tail.kind == TailKind::Cond && latch->stmts.empty() &&
        latch->start > loop.header) {
        // Condition at the bottom: `brtrue header`.
        bottom = true;
        condFirst = loop.condFirst;
        bodyLo = loop.header;
        bodyHi = latch->start;
        cond = latch->condTaken;
    } else if (backEdges == 1 && latch && latch->tail.kind == TailKind::Br &&
               h->stmts.empty() && h->tail.kind == TailKind::Cond && loop.hasExit &&
               h->tail.target == loop.exit && h->end < loop.end) {
        // Condition at the top: the header tests and jumps to the exit.
        bodyLo = h->end;
        bodyHi = loop.end;
        cond = h->condFall;
    } else {
        // Unrecognised shape: an unconditional loop with explicit exits keeps
        // the IL semantics exactly.
        line(indent, "while (true)");
        line(indent, "{");
        loopStack.push_back(loop);
        breakTargets.push_back(brk);
        emitRange(loop.header, loop.end, indent + 1);
        breakTargets.pop_back();
        loopStack.pop_back();
        line(indent, "}");
        activeLoops.erase(loop.header);
        return;
    }

    // Counted loop: the body ends with a single update of a local the condition
    // tests, and the initial value is the statement right before the loop.
    {
        // A `continue` would skip the update in the for form, so the fold is
        // only taken when the body never branches back to the condition.
        bool hasContinue = false;
        for (const Block& b : blocks) {
            if (b.start < bodyLo || b.start >= bodyHi) continue;
            if (b.tail.kind != TailKind::Br && b.tail.kind != TailKind::Cond) continue;
            if (b.tail.target == loop.continueAt) hasContinue = true;
        }
        const u32 updStart = prevBlockStart(bodyHi);
        Block* upd = updStart && updStart >= bodyLo ? blockMut(updStart) : nullptr;
        if (!hasContinue && upd && !upd->stmts.empty() && upd->tail.kind != TailKind::Cond) {
            const Stmt& lastStmt = upd->stmts.back();
            const std::string& loc = lastStmt.local;
            if (!loc.empty() && !cond.empty() && cond.find(loc) != std::string::npos &&
                lastStmt.text.find(loc) != std::string::npos && !lines.empty() &&
                lines.back().label.empty() && lines.back().indent == indent &&
                starts_with(lines.back().text, loc + " = ")) {
                const std::string init = trimSemi(lines.back().text);
                const std::string update = trimSemi(lastStmt.text);
                lines.pop_back();
                upd->stmts.pop_back();
                line(indent, "for (" + init + "; " + cond + "; " + update + ")");
                line(indent, "{");
                loopStack.push_back(loop);
                breakTargets.push_back(brk);
                emitRange(bodyLo, bodyHi, indent + 1);
                breakTargets.pop_back();
                loopStack.pop_back();
                line(indent, "}");
                activeLoops.erase(loop.header);
                return;
            }
        }
    }

    if (!bottom) line(indent, "while (" + cond + ")");
    else if (condFirst) line(indent, "while (" + cond + ")");
    else line(indent, "do");
    line(indent, "{");
    loopStack.push_back(loop);
    breakTargets.push_back(brk);
    emitRange(bodyLo, bodyHi, indent + 1);
    breakTargets.pop_back();
    loopStack.pop_back();
    line(indent, "}");
    if (bottom && !condFirst) line(indent, "while (" + cond + ");");
    activeLoops.erase(loop.header);
}

// True when a block outside [lo,hi) branches to a block strictly inside it.
// Such a region cannot be written as a nested C# statement: the entry would be
// a goto into a block scope. The caller then falls back to flat blocks + gotos,
// which stay at one level and are legal.
bool Engine::hasExternalEntry(u32 lo, u32 hi, u32 exemptA, u32 exemptB) const
{
    if (hi <= lo) return false;
    for (const Block& b : blocks) {
        if (b.start >= lo && b.start < hi) continue;
        if (b.start == exemptA || b.start == exemptB) continue;
        for (u32 sx : succs(indexOf(b.start))) {
            if (sx > lo && sx < hi) return true;
        }
    }
    return false;
}

bool Engine::switchJoin(const Block& b, u32 hi, u32& joinOut, u32& defStart,
                        std::vector<u32>& bounds) const
{
    std::vector<u32> targets;
    for (u32 t : b.tail.targets) {
        if (std::find(targets.begin(), targets.end(), t) == targets.end()) targets.push_back(t);
    }
    std::sort(targets.begin(), targets.end());
    if (targets.empty()) return false;
    // The block after the table is either the default body or a single jump to it.
    u32 def = b.end;
    const Block* fb = blockAt(b.end);
    if (fb && fb->tail.kind == TailKind::Br) {
        if (!fb->stmts.empty()) return false;
        def = fb->tail.target;
    }
    bounds = targets;
    bounds.push_back(def);
    std::sort(bounds.begin(), bounds.end());
    bounds.erase(std::unique(bounds.begin(), bounds.end()), bounds.end());
    if (bounds.back() >= hi) return false;

    u32 commonJoin = 0;
    u32 maxEnd = 0;
    for (size_t i = 0; i < bounds.size(); i++) {
        u32 off = bounds[i];
        const Block* cur = blockAt(off);
        if (!cur) return false;
        while (cur && cur->tail.kind == TailKind::Fall) {
            off = cur->end;
            cur = blockAt(off);
        }
        if (!cur) return false;
        const u32 regionEnd = cur->end;
        if (i + 1 < bounds.size() && regionEnd > bounds[i + 1]) return false;
        if (regionEnd > maxEnd) maxEnd = regionEnd;
        switch (cur->tail.kind) {
        case TailKind::Br: {
            const u32 j = cur->tail.target;
            if (j <= bounds.back()) return false; // case fallthrough or loop
            if (!commonJoin) commonJoin = j;
            else if (commonJoin != j) return false;
            break;
        }
        case TailKind::Ret:
        case TailKind::Throw:
        case TailKind::Rethrow:
        case TailKind::Leave:
            break;
        default:
            return false;
        }
    }
    const u32 join = commonJoin ? commonJoin : maxEnd;
    if (join > hi) return false;
    joinOut = join;
    defStart = def;
    return true;
}

void Engine::emitSwitch(const Block& b, u32 join, u32 defStart,
                        const std::vector<u32>& bounds, bool structured, int indent)
{
    // A switch over an enum needs a constant of that enum type per label.
    const bool enumSwitch =
        !b.switchType.empty() && b.switchType != "int" && b.switchType != "uint" &&
        b.switchType != "long" && b.switchType != "ulong" && b.switchType != "short" &&
        b.switchType != "ushort" && b.switchType != "byte" && b.switchType != "sbyte" &&
        b.switchType != "string" && b.switchType != "char" && b.switchType != "bool";
    auto caseLabel = [&](size_t k) -> std::string {
        const std::string value = std::to_string(k);
        if (!enumSwitch) return value;
        return "(" + b.switchType + ")" + value;
    };
    std::vector<u32> targets;
    for (u32 t : b.tail.targets) {
        if (std::find(targets.begin(), targets.end(), t) == targets.end()) targets.push_back(t);
    }
    std::sort(targets.begin(), targets.end());
    if (!structured) {
        // A jump table is exactly the IL table: every case is an explicit
        // branch, and the untaken default falls through to the next block.
        line(indent, "switch (" + b.switchExpr + ")");
        line(indent, "{");
        for (size_t i = 0; i < b.tail.targets.size(); i++) {
            line(indent + 1, "case " + std::to_string(i) + ":");
            usedLabels.insert(labelFor(b.tail.targets[i]));
            line(indent + 2, "goto " + labelFor(b.tail.targets[i]) + ";");
        }
        line(indent + 1, "default:");
        line(indent + 2, "break;");
        line(indent, "}");
        return;
    }
    line(indent, "switch (" + b.switchExpr + ")");
    line(indent, "{");
    for (size_t i = 0; i < targets.size(); i++) {
        for (size_t k = 0; k < b.tail.targets.size(); k++) {
            if (b.tail.targets[k] != targets[i]) continue;
            line(indent + 1, "case " + caseLabel(k) + ":");
        }
        // The region ends at the next boundary in the recovered layout.
        u32 regionEnd = join;
        for (u32 bound : bounds) {
            if (bound > targets[i]) {
                regionEnd = bound;
                break;
            }
        }
        // A `br` to the switch join is the case's break, not a goto.
        regionJoins.push_back(join);
        emitRange(targets[i], regionEnd, indent + 2);
        regionJoins.pop_back();
        const u32 lastStart = prevBlockStart(regionEnd);
        const Block* last = lastStart ? blockAt(lastStart) : nullptr;
        while (last && last->tail.kind == TailKind::Fall) {
            const u32 nextStart = last->end;
            last = nextStart < regionEnd ? blockAt(nextStart) : nullptr;
        }
        const bool terminates =
            last && (last->tail.kind == TailKind::Ret || last->tail.kind == TailKind::Throw ||
                     last->tail.kind == TailKind::Rethrow || last->tail.kind == TailKind::Leave);
        if (!terminates) line(indent + 2, "break;");
    }
    if (defStart < join &&
        std::find(targets.begin(), targets.end(), defStart) == targets.end()) {
        line(indent + 1, "default:");
        emitRange(defStart, join, indent + 2);
    }
    line(indent, "}");
}

void Engine::emitRange(u32 lo, u32 hi, int indent)
{
    u32 pos = lo;
    int guard = 0;
    while (pos < hi && guard++ < 200000) {
        size_t tryIndex = (size_t)-1;
        u32 tryEnd = 0;
        for (size_t i = 0; i < tries.size(); i++) {
            const TryRegion& t = tries[i];
            if (t.tryStart != pos) continue;
            if (t.end > hi) continue;
            if (activeTries.count(i)) continue;
            // The outer clause of a try/catch/finally starts at the same
            // offset as the inner one; emit the widest region first so the
            // finally wraps the catch.
            if (tryIndex == (size_t)-1 || t.end > tryEnd) {
                tryIndex = i;
                tryEnd = t.end;
            }
        }
        if (tryIndex != (size_t)-1) {
            activeTries.insert(tryIndex);
            emitTry(tries[tryIndex], indent);
            activeTries.erase(tryIndex);
            pos = tryEnd;
            continue;
        }
        const auto lit = loops.find(pos);
        if (!flat && lit != loops.end() && lit->second.end <= hi && !activeLoops.count(pos)) {
            emitLoop(lit->second, indent);
            pos = lit->second.end;
            continue;
        }
        const Block* b = blockAt(pos);
        if (!b) break;
        labelLine(indent, b->start);
        if (!b->ok) {
            ilFallbackLines(*b, indent);
            markFailure("IL_" + hex_pad(b->start, 4) + ": " + b->fail);
            pos = b->end;
            continue;
        }
        emitBlock(*b, indent);
        switch (b->tail.kind) {
        case TailKind::Fall:
            pos = b->end;
            break;
        case TailKind::Ret:
        case TailKind::Throw:
        case TailKind::Rethrow:
        case TailKind::EndFinally:
        case TailKind::EndFilter:
            pos = b->end;
            break;
        case TailKind::Leave:
            // Only a leave that is the last instruction of the enclosing
            // protected body is a natural completion. Anywhere else it must be
            // spelled out, because the blocks after it are still reachable
            // through a label (an iterator's resume point lives there) while
            // the leave itself must leave the try.
            if (!ehEnds.empty() && b->end == ehEnds.back() && b->tail.target >= ehEnds.back()) {
                pos = hi;
                break;
            }
            if (!breakTargets.empty() && b->tail.target == breakTargets.back()) {
                // Leaving a protected region for the loop/switch exit is a
                // break; the finally still runs.
                line(indent, "break;");
                pos = b->end;
                break;
            }
            emitGoto(indent, b->tail.target);
            pos = b->end;
            break;
        case TailKind::Br: {
            const LoopInfo* lp = currentLoop();
            const auto nextLoop = loops.find(b->end);
            const bool outerOfNext = lp && nextLoop != loops.end() &&
                                     lp->header == nextLoop->first;
            if (nextLoop != loops.end() && !outerOfNext && nextLoop->second.condBottom &&
                nextLoop->second.condFirst &&
                b->tail.target == nextLoop->second.latchStart) {
                pos = b->end;
            } else if (!regionJoins.empty() && b->end == hi &&
                       b->tail.target == regionJoins.back()) {
                pos = hi;
            } else if (b->tail.target == hi && b->end == hi) {
                pos = hi;
            } else if (lp && b->tail.target == lp->continueAt) {
                if (b->end == hi) pos = hi;
                else {
                    line(indent, "continue;");
                    pos = b->end;
                }
            } else if (!breakTargets.empty() && b->tail.target == breakTargets.back()) {
                line(indent, "break;");
                pos = b->end;
            } else {
                emitGoto(indent, b->tail.target);
                pos = b->end;
            }
            break;
        }
        case TailKind::Cond: {
            const u32 target = b->tail.target;
            if (flat) {
                line(indent, "if (" + b->condTaken + ")");
                emitGoto(indent + 1, target);
                pos = b->end;
                break;
            }
            const LoopInfo* lp = currentLoop();
            if (target == b->end) {
                pos = b->end;
                break;
            }
            if (lp && target == lp->continueAt) {
                line(indent, "if (" + b->condTaken + ") continue;");
                pos = b->end;
                break;
            }
            if (!breakTargets.empty() && target == breakTargets.back()) {
                line(indent, "if (" + b->condTaken + ") break;");
                pos = b->end;
                break;
            }
            if (target == hi) {
                // The taken branch leaves the region, so the rest of the
                // region only runs when the fallthrough condition holds.
                line(indent, "if (" + b->condFall + ")");
                line(indent, "{");
                emitRange(b->end, hi, indent + 1);
                line(indent, "}");
                pos = hi;
                break;
            }
            if (target <= b->end || target > hi) {
                line(indent, "if (" + b->condTaken + ")");
                emitGoto(indent + 1, target);
                pos = b->end;
                break;
            }
            const u32 fall = b->end;
            // A branch from outside into the middle of the then part means the
            // region is not single-entry, so nested statements cannot express
            // it; keep the block flat and branch explicitly instead.
            if (hasExternalEntry(fall, target, b->start, 0)) {
                line(indent, "if (" + b->condTaken + ")");
                emitGoto(indent + 1, target);
                pos = b->end;
                break;
            }
            // The taken branch leaves the fallthrough region, so the `then`
            // part is exactly [fall, target); anything that jumps past it is a
            // goto and keeps its own label.
            u32 thenEnd = target;
            if (thenEnd > hi) thenEnd = hi;
            bool haveElse = false;
            u32 join = 0;
            if (thenEnd == target && target > fall) {
                const u32 prevStart = prevBlockStart(target);
                const Block* prev = prevStart ? blockAt(prevStart) : nullptr;
                if (prev && prev->tail.kind == TailKind::Br && prev->tail.target > target &&
                    prev->tail.target <= hi) {
                    haveElse = true;
                    join = prev->tail.target;
                }
            }
            if (haveElse) {
                // A jump from the then part into the middle of the else part
                // would need a label inside a block, which C# forbids. Keep the
                // else off and let both parts live at the same nesting level.
                for (u32 off = fall; off < target;) {
                    const Block* in = blockAt(off);
                    if (!in) break;
                    u32 target2 = 0;
                    bool has = false;
                    if (in->tail.kind == TailKind::Br) { target2 = in->tail.target; has = true; }
                    else if (in->tail.kind == TailKind::Cond) {
                        target2 = in->tail.target;
                        has = true;
                    } else if (in->tail.kind == TailKind::SwitchTail) {
                        for (u32 x : in->tail.targets) {
                            if (x >= target && x < join) { haveElse = false; break; }
                        }
                    }
                    // Reaching the else block from the then part is a jump into
                    // a nested block; keep both parts at one level instead.
                    if (has && target2 >= target && target2 < join) {
                        haveElse = false;
                        break;
                    }
                    off = in->end;
                }
            }
            // Fold a run of single-condition blocks that all test their way to
            // the same join into one `&&` expression.
            std::string cond = b->condFall;
            u32 bodyStart = fall;
            if (!haveElse) {
                for (int pass = 0; pass < 16; pass++) {
                    const Block* c2 = blockAt(bodyStart);
                    if (!c2 || !c2->ok || !c2->stmts.empty()) break;
                    if (c2->tail.kind != TailKind::Cond || c2->tail.target != target) break;
                    if (c2->end >= thenEnd) break;
                    if (c2->condFall.empty()) break;
                    cond += " && " + c2->condFall;
                    bodyStart = c2->end;
                }
            }
            line(indent, "if (" + cond + ")");
            line(indent, "{");
            regionJoins.push_back(haveElse ? join : thenEnd);
            emitRange(bodyStart, thenEnd, indent + 1);
            regionJoins.pop_back();
            line(indent, "}");
            if (haveElse) {
                line(indent, "else");
                line(indent, "{");
                emitRange(target, join, indent + 1);
                line(indent, "}");
                pos = join;
            } else {
                pos = thenEnd;
            }
            break;
        }
        case TailKind::SwitchTail: {
            u32 join = 0;
            u32 defStart = 0;
            std::vector<u32> bounds;
            const bool structured = !flat && switchJoin(*b, hi, join, defStart, bounds);
            emitSwitch(*b, join, defStart, bounds, structured, indent);
            if (!structured) {
                // A jump table is exactly the IL table: each case is an explicit
                // branch and the default falls through. Nothing is lost.
                pos = b->end;
            } else {
                pos = join;
            }
            break;
        }
        case TailKind::Bad:
            ilFallbackLines(*b, indent);
            markFailure("undecodable block");
            pos = b->end;
            break;
        }
    }
}

std::string Engine::emitBody()
{
    lines.clear();
    usedLabels.clear();
    if (!decodeAll()) {
        markFailure("IL_" + hex_pad(0, 4) + ": method body could not be decoded");
        lines.clear();
        line(1, "// IL fallback: method body could not be decoded");
        if (sig.ret.elem != Elem::Void)
            line(1, "throw new System.NotSupportedException(\"decompiler fallback: "
                    "undecodable IL\");");
        std::string body = "{\n";
        for (const Line& l : lines)
            body += std::string((size_t)l.indent * 4, ' ') + l.text + "\n";
        body += "}";
        return body;
    }
    buildTries();
    prepareLocalNames();
    simulateAll();
    computeLoops();
    if (debug) {
        size_t bad = 0;
        for (const Block& b : blocks) if (!b.ok) bad++;
        std::fprintf(stderr,
                     "[clr] %s::%s blocks=%zu eh=%zu tries=%zu loops=%zu "
                     "unrecovered_blocks=%zu\n",
                     ownerFull.c_str(), methodName.c_str(), blocks.size(),
                     body.clauses.size(), tries.size(), loops.size(), bad);
    }
    emitRange(0, body.ilSize, 1);

    // A goto whose label was never emitted (or emitted twice) would not be the
    // control flow the IL describes. Re-check before trusting the text.
    std::map<std::string, int> labelCounts;
    for (const Line& l : lines) {
        if (!l.label.empty() && usedLabels.count(l.label)) labelCounts[l.label]++;
    }
    bool badLabels = false;
    for (const std::string& label : usedLabels) {
        if (labelCounts[label] != 1) badLabels = true;
    }
    if (!badLabels) {
        // C# cannot jump into a nested block: the label must sit at the same or
        // a shallower indentation than the goto.
        std::map<std::string, int> labelIndent;
        for (const Line& l : lines) {
            if (!l.label.empty() && usedLabels.count(l.label)) labelIndent[l.label] = l.indent;
        }
        for (const auto& site : gotoSites) {
            const auto it = labelIndent.find(site.first);
            if (it != labelIndent.end() && it->second > site.second) badLabels = true;
        }
    }
    if (badLabels && !flat && std::getenv("X64SBX_DECOMPILE_NOGUARD") == nullptr) {
        // A branch into a nested block cannot be written as nested statements.
        // Re-emit the method as flat blocks plus explicit gotos: the IL order is
        // kept exactly and every label sits at one level.
        flat = true;
        lines.clear();
        usedLabels.clear();
        gotoSites.clear();
        labelCounts.clear();
        regionJoins.clear();
        loopStack.clear();
        breakTargets.clear();
        activeLoops.clear();
        activeTries.clear();
        ehEnds.clear();
        emitRange(0, body.ilSize, 1);
        badLabels = false;
        for (const Line& l : lines) {
            if (!l.label.empty() && usedLabels.count(l.label)) labelCounts[l.label]++;
        }
        for (const std::string& label : usedLabels) {
            if (labelCounts[label] != 1) badLabels = true;
        }
        flat = false;
    }
    if (badLabels && std::getenv("X64SBX_DECOMPILE_NOGUARD") == nullptr) {
        std::string bad;
        for (const std::string& label : usedLabels) {
            if (labelCounts[label] == 1) continue;
            bad = label + " emitted " + std::to_string(labelCounts[label]) + " times";
            break;
        }
        if (bad.empty()) {
            std::map<std::string, int> labelIndent;
            for (const Line& l : lines) {
                if (!l.label.empty() && usedLabels.count(l.label)) labelIndent[l.label] = l.indent;
            }
            for (const auto& site : gotoSites) {
                const auto it = labelIndent.find(site.first);
                if (it != labelIndent.end() && it->second > site.second) {
                    bad = "branch target " + site.first + " is outside the goto's scope";
                    break;
                }
            }
        }
        markFailure(bad.rfind("branch target", 0) == 0 ? bad : "branch target " + bad);
        lines.clear();
        ilRegionFallback(0, body.ilSize, 1, "branch structure");
    }

    std::string out = "{\n";
    for (size_t i = 0; i < localNames.size(); i++) {
        if (!localUsed[i]) continue;
        // A local that exists only to receive the exception object is declared
        // by the catch clause itself; declaring it again would shadow.
        if (catchLocals.count((u32)i) && i < localRefs.size() && localRefs[i] <= 1) continue;
        out += "    " + localTypes[i] + " " + localNames[i] + ";\n";
    }
    // Merge temporaries are declared once, at the top, so both branches of the
    // construct that assigns them share one scope.
    // Merge temporaries start at default so a path that assigns later still
    // satisfies definite assignment; every real use overwrites them first.
    for (const auto& kv : tempTypes)
        out += "    " + kv.second + " " + kv.first + " = default(" + kv.second + ");\n";
    if (!complete && sig.ret.elem != Elem::Void) {
        std::string reason = note.empty() ? std::string("construct not recovered") : note;
        for (char& c : reason) {
            if (c == '"' || c == '\\' || (unsigned char)c < 0x20) c = ' ';
        }
        line(1, "throw new System.NotSupportedException(\"decompiler fallback: " + reason +
                    "\");");
    }
    for (const Line& l : lines) {
        const bool keepLabel = !l.label.empty() && usedLabels.count(l.label) != 0;
        std::string indentStr((size_t)l.indent * 4, ' ');
        if (l.text.empty()) {
            if (keepLabel) out += indentStr + l.label + ":;\n";
            continue;
        }
        if (keepLabel) out += indentStr + l.label + ":\n";
        out += indentStr + l.text + "\n";
    }
    out += "}";
    return out;
}

} // namespace

Decompiler::Decompiler(Assembly& assembly, Runtime* runtime)
    : assembly_(assembly), runtime_(runtime)
{
}

void Decompiler::buildIndex()
{
    if (indexed_) return;
    indexed_ = true;
    Metadata& md = assembly_.md;
    const u32 typeRows = md.rowCount(Table::TypeDef);
    const u32 methodRows = md.rowCount(Table::MethodDef);
    const u32 fieldRows = md.rowCount(Table::Field);
    methodOwner_.assign(methodRows + 1, 0);
    fieldOwner_.assign(fieldRows + 1, 0);
    paramStart_.assign(methodRows + 2, 0);
    for (u32 row = 1; row <= typeRows; row++) {
        for (u32 i = md.typeDefMethodStart(row); i < md.typeDefMethodEnd(row); i++) {
            const u32 m = md.methodRowForListIndex(i);
            if (m && m <= methodRows && !methodOwner_[m]) methodOwner_[m] = row;
        }
        for (u32 i = md.typeDefFieldStart(row); i < md.typeDefFieldEnd(row); i++) {
            const u32 f = md.fieldRowForListIndex(i);
            if (f && f <= fieldRows && !fieldOwner_[f]) fieldOwner_[f] = row;
        }
    }
    for (u32 row = 1; row <= methodRows; row++)
        paramStart_[row] = md.methodDef(row).paramList;
    paramStart_[methodRows + 1] = md.rowCount(Table::Param) + 1;

    // Emitted type names: nested types are flattened to the top level, every
    // segment is mangled to a legal identifier, and duplicates get a suffix so
    // a reference always resolves to exactly one declaration.
    typeNames_.assign(md.rowCount(Table::TypeDef) + 1, std::string());
    std::set<std::string> used;
    for (u32 row = 1; row <= typeRows; row++) {
        if (md.typeDef(row).name == "<Module>") continue;
        std::string simple = mangleIdent(md.typeDef(row).name);
        std::string ns = md.typeDef(row).ns;
        u32 enclosing = md.enclosingTypeOf(row);
        int depth = 0;
        while (enclosing && depth++ < 32) {
            const u32 outer = enclosing;
            std::string outerSimple = mangleIdent(md.typeDef(outer).name);
            if (!md.typeDef(outer).ns.empty()) ns = md.typeDef(outer).ns;
            simple = outerSimple + "_" + simple;
            enclosing = md.enclosingTypeOf(outer);
        }
        std::string full = ns.empty() ? simple : ns + "." + simple;
        if (!used.insert(full).second) {
            for (int i = 2; i < 4096; i++) {
                const std::string cand = full + "_" + std::to_string(i);
                if (used.insert(cand).second) {
                    full = cand;
                    break;
                }
            }
        }
        typeNames_[row] = full;
    }
}

DecompiledMethod Decompiler::method(u32 methodToken)
{
    DecompiledMethod out;
    if (table_of_token(methodToken) != Table::MethodDef) return out;
    const u32 row = row_of_token(methodToken);
    if (row == 0 || !assembly_.md.valid()) return out;
    buildIndex();

    Engine engine(assembly_, *this, methodOwner_, fieldOwner_, paramStart_, typeNames_);
    engine.methodRow = row;
    engine.mrow = assembly_.md.methodDef(row);
    engine.methodName = engine.mrow.name;
    engine.ownerRow = row < methodOwner_.size() ? methodOwner_[row] : 0;
    if (engine.ownerRow) {
        const TypeDefRow owner = assembly_.md.typeDef(engine.ownerRow);
        engine.ownerFull = owner.fullName();
        engine.ownerShort = engine.ownerRow < typeNames_.size() &&
                                    !typeNames_[engine.ownerRow].empty()
                                ? lastSegment(typeNames_[engine.ownerRow])
                                : mangleIdent(owner.name);
        engine.ownerShortQualified = engine.ownerRow < typeNames_.size() &&
                                             !typeNames_[engine.ownerRow].empty()
                                         ? typeNames_[engine.ownerRow]
                                         : owner.fullName();
        engine.ownerSealed = (owner.flags & TD_SEALED) != 0;
    }
    std::string err;
    if (!parseMethodSig(assembly_.md, engine.mrow.signature, engine.sig, err)) {
        out.name = mangleIdent(engine.ownerFull) + "::" + engine.methodName;
        out.signature = out.name;
        out.body = "{\n    // IL fallback: method signature could not be parsed\n}";
        out.complete = false;
        out.note = err;
        return out;
    }
    engine.isStatic = (engine.mrow.flags & MD_STATIC_FLAG) != 0;
    engine.isCtor = engine.methodName == ".ctor";
    engine.isCctor = engine.methodName == ".cctor";
    if (engine.ownerRow) {
        const TypeDefRow owner = assembly_.md.typeDef(engine.ownerRow);
        if (owner.extends.valid) {
            const std::string base =
                owner.extends.table == Table::TypeDef
                    ? assembly_.md.typeDef(owner.extends.row).fullName()
                    : assembly_.md.typeRef(owner.extends.row).fullName();
            engine.ownerIsValueType = base == "System.ValueType" || base == "System.Enum";
        }
    }
    engine.prepareArgNames();
    engine.body = MethodBodyInfo{};
    const bool hasBody = assembly_.md.methodBody(row, engine.body);
    out.name = mangleIdent(engine.ownerFull) + "::" + engine.methodName;
    if (!hasBody || !engine.body.il || engine.body.ilSize == 0) {
        out.signature = engine.signatureLine();
        out.body = "{\n    // IL fallback: no IL body (abstract, extern or native)\n}";
        // An abstract or interface member is declared, not implemented: the
        // signature line plus `;` is the exact C# spelling, so it is complete.
        const bool declaredOnly =
            (engine.mrow.flags & MD_ABSTRACT_FLAG) != 0 ||
            (engine.ownerRow && (assembly_.md.typeDef(engine.ownerRow).flags & TD_INTERFACE) != 0);
        out.complete = declaredOnly;
        if (!declaredOnly) out.note = "no IL body";
        return out;
    }
    // Local variable signature, if any.
    if (engine.body.localSigToken) {
        LocalSig ls;
        std::string lerr;
        const Table lt = table_of_token(engine.body.localSigToken);
        const u32 lrow = row_of_token(engine.body.localSigToken);
        if (lt == Table::StandAloneSig && lrow && lrow <= assembly_.md.rowCount(lt)) {
            const u32 blob = assembly_.md.readColumn(lt, lrow, 0);
            if (parseLocalSig(assembly_.md, blob, ls, lerr)) engine.locals = ls.locals;
        }
    }
    out.signature = engine.signatureLine();
    out.body = engine.emitBody();
    out.complete = engine.complete;
    out.note = engine.note;
    return out;
}

namespace {

// Removes a leading accessibility keyword so an interface member or an
// explicit interface implementation satisfies C#.
std::string stripLeadingAccess(const std::string& sig)
{
    static const char* words[] = {"private protected ", "protected internal ", "public ",
                                 "private ", "protected ", "internal "};
    for (const char* w : words) {
        const size_t n = std::strlen(w);
        if (sig.compare(0, n, w) == 0) return sig.substr(n);
    }
    return sig;
}

std::string indentText(const std::string& text, int spaces)
{
    const std::string pad((size_t)spaces, ' ');
    std::string out;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t nl = text.find('\n', pos);
        const size_t end = nl == std::string::npos ? text.size() : nl;
        out += pad;
        out.append(text, pos, end - pos);
        if (nl == std::string::npos) break;
        out += '\n';
        pos = nl + 1;
    }
    return out;
}

// A constructor's base/this chain becomes the initialiser clause; C# has no
// `base..ctor()` statement.
std::string hoistCtorChain(const std::string& body, std::string& init)
{
    std::string out;
    size_t pos = 0;
    bool done = false;
    while (pos < body.size()) {
        const size_t nl = body.find('\n', pos);
        const size_t end = nl == std::string::npos ? body.size() : nl;
        const std::string line = body.substr(pos, end - pos);
        const size_t open = line.find("..ctor(");
        const bool chain = !done && open != std::string::npos &&
                           (line.find("base..ctor(") != std::string::npos ||
                            line.find("this..ctor(") != std::string::npos);
        if (chain) {
            done = true;
            const bool isBase = line.find("base..ctor(") != std::string::npos;
            const size_t at = line.find(isBase ? "base..ctor(" : "this..ctor(");
            std::string args = line.substr(at + (isBase ? 11 : 11));
            if (!args.empty() && args.back() == ';') args.pop_back();
            if (!args.empty() && args.back() == ')') args.pop_back();
            init = std::string(" : ") + (isBase ? "base(" : "this(") + args + ")";
        } else {
            if (!out.empty()) out += '\n';
            out += line;
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return out;
}

// Constant table value for a literal field (including enum members).
bool constantText(Metadata& md, u32 fieldRow, std::string& out)
{
    for (u32 row = 1; row <= md.rowCount(Table::Constant); row++) {
        const ConstantRow c = md.constant(row);
        if (!c.parent.valid || c.parent.table != Table::Field || c.parent.row != fieldRow)
            continue;
        const BlobView b = md.blobAt(c.value);
        auto need = [&](u32 n) { return b.data && b.size >= n; };
        switch (c.type) {
        case 0x02:
            if (!need(1)) return false;
            out = b.data[0] ? "true" : "false";
            return true;
        case 0x03:
            if (!need(2)) return false;
            out = "(char)" + std::to_string((u32)b.data[0] | ((u32)b.data[1] << 8));
            return true;
        case 0x04:
            if (!need(1)) return false;
            out = std::to_string((s8)b.data[0]);
            return true;
        case 0x05:
            if (!need(1)) return false;
            out = std::to_string((u32)b.data[0]);
            return true;
        case 0x06:
            if (!need(2)) return false;
            out = std::to_string((s16)((u32)b.data[0] | ((u32)b.data[1] << 8)));
            return true;
        case 0x07:
            if (!need(2)) return false;
            out = std::to_string((u32)b.data[0] | ((u32)b.data[1] << 8));
            return true;
        case 0x08:
        case 0x09: {
            if (!need(4)) return false;
            u32 v = (u32)b.data[0] | ((u32)b.data[1] << 8) | ((u32)b.data[2] << 16) |
                    ((u32)b.data[3] << 24);
            out = c.type == 0x08 ? std::to_string((s32)v) : std::to_string(v) + "u";
            return true;
        }
        case 0x0A:
        case 0x0B: {
            if (!need(8)) return false;
            u64 v = 0;
            for (int i = 7; i >= 0; i--) v = (v << 8) | b.data[i];
            out = c.type == 0x0A ? std::to_string((s64)v) + "L" : std::to_string(v) + "UL";
            return true;
        }
        case 0x0C: {
            if (!need(4)) return false;
            u32 bits = (u32)b.data[0] | ((u32)b.data[1] << 8) | ((u32)b.data[2] << 16) |
                       ((u32)b.data[3] << 24);
            float f = 0;
            std::memcpy(&f, &bits, 4);
            out = floatLiteral((double)f, true);
            return true;
        }
        case 0x0D: {
            if (!need(8)) return false;
            u64 bits = 0;
            for (int i = 7; i >= 0; i--) bits = (bits << 8) | b.data[i];
            double d = 0;
            std::memcpy(&d, &bits, 8);
            out = floatLiteral(d, false);
            return true;
        }
        case 0x0E: {
            if (!b.data || b.size < 2) return false;
            std::u16string u;
            for (u32 i = 0; i + 1 < b.size; i += 2)
                u.push_back((char16_t)((u32)b.data[i] | ((u32)b.data[i + 1] << 8)));
            out = escapeString(utf16ToUtf8(u));
            return true;
        }
        default:
            return false;
        }
    }
    return false;
}

} // namespace

std::string Decompiler::compilationUnit()
{
    Metadata& md = assembly_.md;
    if (!md.valid()) return std::string();
    buildIndex();
    std::string out;
    out += "// decompiled from " + assembly_.name + "\n";
    const u32 typeRows = md.rowCount(Table::TypeDef);
    for (u32 row = 1; row <= typeRows; row++) {
        const TypeDefRow td = md.typeDef(row);
        if (td.name == "<Module>") continue;
        if (row >= typeNames_.size() || typeNames_[row].empty()) continue;
        const std::string qualified = typeNames_[row];
        const size_t dot = qualified.rfind('.');
        const std::string ns = dot == std::string::npos ? std::string() : qualified.substr(0, dot);
        const std::string simple = dot == std::string::npos ? qualified : qualified.substr(dot + 1);

        Engine ten(assembly_, *this, methodOwner_, fieldOwner_, paramStart_, typeNames_);
        ten.ownerRow = row;
        ten.ownerFull = td.fullName();
        ten.ownerShort = simple;

        std::string baseFull;
        std::string baseName;
        if (td.extends.valid) {
            baseFull = md.typeFullNameFromToken(td.extends.token);
            SigType st;
            baseName = ten.typeFromToken(td.extends.token, st) ? ten.typeName(st) : baseFull;
        }
        const bool isInterface = (td.flags & TD_INTERFACE) != 0;
        const bool isEnum = baseFull == "System.Enum";
        const bool isDelegate = baseFull == "System.MulticastDelegate";
        const bool isStruct = baseFull == "System.ValueType";
        const bool isStatic =
            !isInterface && (td.flags & TD_ABSTRACT) != 0 && (td.flags & TD_SEALED) != 0;
        // Data-blob holders carry no behaviour; their fields hold RVA payloads
        // that only the array-initialiser recovery consumes.
        if (isStruct && td.name.find("StaticArrayInitTypeSize") != std::string::npos) continue;
        if (td.name == "<PrivateImplementationDetails>") continue;

        std::vector<std::string> ifaces;
        for (u32 ir = 1; ir <= md.rowCount(Table::InterfaceImpl); ir++) {
            if (md.readColumn(Table::InterfaceImpl, ir, 0) != row) continue;
            const CodedRef cr =
                md.decode(Coded::TypeDefOrRef, md.readColumn(Table::InterfaceImpl, ir, 1));
            if (!cr.valid) continue;
            SigType st;
            ifaces.push_back(ten.typeFromToken(cr.token, st) ? ten.typeName(st)
                                                             : md.typeFullNameFromToken(cr.token));
        }

        // Generic parameters and their constraints.
        std::vector<std::pair<u32, u32>> gps; // number, row
        const u32 typeToken = token_of(Table::TypeDef, row);
        for (u32 gr = 1; gr <= md.rowCount(Table::GenericParam); gr++) {
            const GenericParamRow gp = md.genericParam(gr);
            const CodedRef owner = md.decode(Coded::TypeOrMethodDef, gp.owner);
            if (!owner.valid || owner.token != typeToken) continue;
            gps.push_back({(u32)gp.number, gr});
        }
        std::sort(gps.begin(), gps.end());
        std::string genericSuffix;
        std::string constraints;
        for (size_t i = 0; i < gps.size(); i++) {
            const GenericParamRow gp = md.genericParam(gps[i].second);
            const std::string name = mangleIdent(gp.name);
            genericSuffix += (i ? ", " : "<") + name;
            std::string cons;
            for (u32 cr = 1; cr <= md.rowCount(Table::GenericParamConstraint); cr++) {
                if (md.readColumn(Table::GenericParamConstraint, cr, 0) != gps[i].second) continue;
                const CodedRef ref =
                    md.decode(Coded::TypeDefOrRef, md.readColumn(Table::GenericParamConstraint, cr, 1));
                if (!ref.valid) continue;
                SigType st;
                const std::string ctext = ten.typeFromToken(ref.token, st)
                                              ? ten.typeName(st)
                                              : md.typeFullNameFromToken(ref.token);
                if (ctext == "System.Object" || ctext == "System.ValueType" ||
                    ctext == "System.Enum" || ctext == "object")
                    continue;
                if (!cons.empty()) cons += ", ";
                cons += ctext;
            }
            // class/struct are exclusive and must come first; `new()` last.
            // Object/ValueType/Enum rows only restate the flag.
            if ((gp.flags & 0x0010) != 0) cons = "struct";
            else if ((gp.flags & 0x0008) != 0)
                cons = cons.empty() ? "class" : "class, " + cons;
            else if ((gp.flags & 0x0020) != 0)
                cons = cons.empty() ? "new()" : cons + ", new()";
            if (!cons.empty()) constraints += " where " + name + " : " + cons;
        }
        if (!gps.empty()) genericSuffix += ">";

        std::string members;
        std::string extra; // nested declarations: enum members, delegate signature

        if (isEnum) {
            std::string underlying = "int";
            for (u32 fi = md.typeDefFieldStart(row); fi < md.typeDefFieldEnd(row); fi++) {
                const u32 frow = md.fieldRowForListIndex(fi);
                if (!frow) continue;
                const FieldRow fr = md.field(frow);
                if (fr.name != "value__") continue;
                FieldSig fs;
                std::string err;
                if (parseFieldSig(md, fr.signature, fs, err)) underlying = ten.typeName(fs.type);
            }
            std::string body;
            for (u32 fi = md.typeDefFieldStart(row); fi < md.typeDefFieldEnd(row); fi++) {
                const u32 frow = md.fieldRowForListIndex(fi);
                if (!frow) continue;
                const FieldRow fr = md.field(frow);
                if (fr.name == "value__") continue;
                std::string value;
                const bool have = constantText(md, frow, value);
                if (!body.empty()) body += ",\n";
                body += "            " + csharpName(fr.name) + (have ? " = " + value : "");
            }
            extra = "        public enum " + simple + " : " + underlying + "\n        {\n" +
                    body + "\n        }\n";
        } else if (isDelegate) {
            std::string signature = "public delegate void " + simple + "()";
            for (u32 mi = md.typeDefMethodStart(row); mi < md.typeDefMethodEnd(row); mi++) {
                const u32 mrow = md.methodRowForListIndex(mi);
                if (!mrow) continue;
                if (md.methodDef(mrow).name != "Invoke") continue;
                const DecompiledMethod dm = method(token_of(Table::MethodDef, mrow));
                std::string sig = dm.signature;
                sig = stripLeadingAccess(sig);
                if (sig.compare(0, 6, "void ") == 0) {
                    const size_t at = sig.find(simple);
                    if (at != std::string::npos) sig = sig.substr(at + simple.size());
                }
                signature = "public delegate " + sig + ";";
                if (!signature.empty() && signature.back() != ';') signature += ";";
            }
            extra = "        " + signature + "\n";
        } else {
            // Fields.
            for (u32 fi = md.typeDefFieldStart(row); fi < md.typeDefFieldEnd(row); fi++) {
                const u32 frow = md.fieldRowForListIndex(fi);
                if (!frow) continue;
                const FieldRow fr = md.field(frow);
                FieldSig fs;
                std::string err;
                if (!parseFieldSig(md, fr.signature, fs, err)) continue;
                const std::string type = ten.typeName(fs.type);
                const std::string name = csharpName(fr.name);
                const bool fstatic = (fr.flags & FD_STATIC) != 0;
                const bool literal = (fr.flags & FD_LITERAL) != 0;
                std::string line;
                if (literal) {
                    std::string value;
                    if (!constantText(md, frow, value)) continue;
                    line = "        public const " + type + " " + name + " = " + value + ";";
                } else {
                    line = std::string("        public ") + (fstatic ? "static " : "") + type +
                           " " + name + ";";
                }
                members += line + "\n";
            }
            if (!members.empty()) members += "\n";

            // Explicit interface *accessors* must be emitted as the property
            // they implement; C# rejects `int IFoo.get_X()`.
            struct ExplicitProp {
                std::string prefix;
                std::string prop;
                u32 getter = 0;
                u32 setter = 0;
            };
            std::vector<ExplicitProp> explicitProps;
            auto explicitPropFor = [&](const std::string& name) -> ExplicitProp* {
                const size_t dot = name.rfind('.');
                if (dot == std::string::npos) return nullptr;
                std::string prop = name.substr(dot + 1);
                bool getter = false;
                if (prop.compare(0, 4, "get_") == 0) { prop = prop.substr(4); getter = true; }
                else if (prop.compare(0, 4, "set_") == 0) { prop = prop.substr(4); }
                else return nullptr;
                const std::string prefix = name.substr(0, dot);
                for (ExplicitProp& e : explicitProps) {
                    if (e.prefix == prefix && e.prop == prop) return &e;
                }
                ExplicitProp e;
                e.prefix = prefix;
                e.prop = prop;
                explicitProps.push_back(e);
                ExplicitProp& added = explicitProps.back();
                (void)getter;
                return &added;
            };

            // Methods.
            for (u32 mi = md.typeDefMethodStart(row); mi < md.typeDefMethodEnd(row); mi++) {
                const u32 mrow = md.methodRowForListIndex(mi);
                if (!mrow) continue;
                const MethodDefRow mr = md.methodDef(mrow);
                if (mr.name.find('.') != std::string::npos && mr.name[0] != '.') {
                    if (ExplicitProp* ep = explicitPropFor(mr.name)) {
                        const std::string last = mr.name.substr(mr.name.rfind('.') + 1);
                        if (last.compare(0, 4, "get_") == 0) ep->getter = mrow;
                        else ep->setter = mrow;
                        continue;
                    }
                }
                const DecompiledMethod dm = method(token_of(Table::MethodDef, mrow));
                if (dm.name.empty()) continue;
                std::string sig = dm.signature;
                const bool explicitImpl =
                    mr.name.find('.') != std::string::npos && mr.name[0] != '.';
                const bool abstractOrIface = (mr.flags & MD_ABSTRACT_FLAG) != 0 || isInterface;
                if (explicitImpl) {
                    sig = stripLeadingAccess(sig);
                    static const char* mods[] = {"sealed override ", "virtual ", "override ",
                                                 "abstract ", "static ", "new "};
                    bool stripped = true;
                    while (stripped) {
                        stripped = false;
                        for (const char* m : mods) {
                            const size_t n = std::strlen(m);
                            if (sig.compare(0, n, m) == 0) {
                                sig = sig.substr(n);
                                stripped = true;
                            }
                        }
                    }
                }
                std::string bodyText;
                if (!abstractOrIface) {
                    bodyText = dm.body;
                    if (mr.name == ".ctor") {
                        std::string init;
                        bodyText = hoistCtorChain(bodyText, init);
                        sig += init;
                    }
                    if (bodyText == "{\n}") bodyText = "{\n        }";
                }
                if (!dm.complete) {
                    members += "        // NOTE: incomplete — " + dm.note + "\n";
                }
                if (abstractOrIface) {
                    members += "        " + sig + ";\n";
                } else {
                    members += "        " + sig + "\n" + indentText(bodyText, 8) + "\n";
                }
            }
            for (const ExplicitProp& ep : explicitProps) {
                std::string type = "object";
                std::string getBody;
                std::string setBody;
                if (ep.getter) {
                    const DecompiledMethod dm = method(token_of(Table::MethodDef, ep.getter));
                    std::string sig = dm.signature;
                    sig = stripLeadingAccess(sig);
                    const size_t at = sig.find(' ');
                    if (at != std::string::npos) {
                        type = sig.substr(0, at);
                        const size_t paren = sig.find('(', at);
                        if (paren != std::string::npos) {
                            std::string args = sig.substr(paren + 1);
                            if (!args.empty() && args.back() == ')') args.pop_back();
                            setBody = args;
                        }
                    }
                    getBody = dm.body;
                    if (!dm.complete)
                        members += "        // NOTE: incomplete — " + dm.note + "\n";
                }
                std::string setterBody;
                if (ep.setter) {
                    const DecompiledMethod dm = method(token_of(Table::MethodDef, ep.setter));
                    if (!ep.getter) {
                        std::string sig = stripLeadingAccess(dm.signature);
                        const size_t paren = sig.find('(');
                        const size_t at = sig.find(' ');
                        if (paren != std::string::npos && at != std::string::npos &&
                            at < paren) {
                            std::string params = sig.substr(paren + 1);
                            if (!params.empty() && params.back() == ')') params.pop_back();
                            const size_t sp = params.rfind(' ');
                            type = params.substr(0, sp == std::string::npos ? 0 : sp);
                            (void)setBody;
                        }
                    }
                    if (!dm.complete)
                        members += "        // NOTE: incomplete — " + dm.note + "\n";
                    setterBody = dm.body;
                }
                std::string propDecl = "        " + type + " " + ep.prefix + "." + ep.prop + "\n        {\n";
                if (!getBody.empty())
                    propDecl += "            get\n" + indentText(getBody, 12) + "\n";
                if (!setterBody.empty())
                    propDecl += "            set\n" + indentText(setterBody, 12) + "\n";
                propDecl += "        }\n";
                members += propDecl;
            }
            if (members.empty()) members = "        // no members\n";
        }

        std::string decl;
        if (isEnum || isDelegate) {
            decl = extra;
        } else {
            std::string kind;
            if (isInterface) kind = "interface";
            else if (isStruct) kind = "struct";
            else if (isStatic) kind = "static class";
            else if ((td.flags & TD_ABSTRACT) != 0) kind = "abstract class";
            else if ((td.flags & TD_SEALED) != 0) kind = "sealed class";
            else kind = "class";
            const bool isPublic = (td.flags & 7) == 1 || (td.flags & 7) == 2;
            std::string bases;
            for (const std::string& i : ifaces) bases += (bases.empty() ? " : " : ", ") + i;
            if (bases.empty() && !baseName.empty() && baseFull != "System.Object" &&
                baseFull != "System.ValueType" && baseFull != "System.Enum" &&
                baseFull != "System.MulticastDelegate") {
                bases = " : " + baseName;
            }
            decl = std::string("        ") + (isPublic ? "public " : "internal ") + kind + " " +
                   simple + genericSuffix + bases + constraints + "\n        {\n" + members +
                   "        }\n";
        }

        if (!ns.empty()) {
            out += "\nnamespace " + ns + "\n{\n" + decl + "}\n";
        } else {
            out += "\n" + decl;
        }
    }
    return out;
}

std::vector<DecompiledMethod> Decompiler::all()
{
    std::vector<DecompiledMethod> out;
    if (!assembly_.md.valid()) return out;
    buildIndex();
    const u32 rows = assembly_.md.rowCount(Table::MethodDef);
    for (u32 row = 1; row <= rows; row++) {
        MethodBodyInfo body;
        if (!assembly_.md.methodBody(row, body)) continue;
        if (!body.il || body.ilSize == 0) continue;
        out.push_back(method(token_of(Table::MethodDef, row)));
    }
    return out;
}

} // namespace emu::clr

