// Registered by bcl.cpp: console, configuration, URI and singleton members
// real console tools ask for on startup.
//
// Everything here is state the host reports, never state the host acts on: the
// console is a buffer, ServicePointManager never opens a socket, and Uri parses
// the guest string in place. Console/Uri/StringReader objects are fabricated
// BCL types with no instance fields in this runtime, so their state lives
// host-side keyed by the guest object address (the scheme bcl_reflection.cpp
// uses for ResourceManager) or by Runtime for static members, where two
// runtimes in one process would otherwise share a title.
#include "clr/runtime.h"

#include "clr/text.h"
#include "runtime/machine.h"

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }

u64 argU64(CallContext& c, size_t i) { return argAt(c, i).bits; }
s32 argS32(CallContext& c, size_t i) { return (s32)argAt(c, i).bits; }
bool argBool(CallContext& c, size_t i) { return argAt(c, i).bits != 0; }

std::u16string argU16(CallContext& c, size_t i) { return c.rt.readString(argAt(c, i).bits); }
std::string argUtf8(CallContext& c, size_t i) { return utf16ToUtf8(argU16(c, i)); }

// Sign-extends a guest argument by its declared width: an IntPtr conversion
// operator receives either a narrow primitive or an already-64-bit pointer.
s64 argSigned(CallContext& c, size_t i)
{
    const Value& v = argAt(c, i);
    if (v.address) {
        s64 raw = 0;
        c.rt.readGuest(v.bits, &raw, 8);
        return raw;
    }
    if (!v.type) return (s64)v.bits;
    switch (v.type->kind) {
    case TypeKind::I1: return (s64)(s8)v.bits;
    case TypeKind::I2: return (s64)(s16)v.bits;
    case TypeKind::I4: return (s64)(s32)v.bits;
    case TypeKind::U1: case TypeKind::Bool: return (s64)(u8)v.bits;
    case TypeKind::U2: case TypeKind::Char: return (s64)(u16)v.bits;
    case TypeKind::U4: return (s64)(u32)v.bits;
    default: return (s64)v.bits;
    }
}

void retVoid(CallContext& c) { c.ret = Value{}; }
void retInt(CallContext& c, Elem e, u64 v) { c.ret = Value{v, c.rt.primitiveType(e)}; }
void retI32(CallContext& c, s32 v) { retInt(c, Elem::I4, (u64)(s64)v); }
void retI64(CallContext& c, s64 v) { retInt(c, Elem::I8, (u64)v); }
void retBool(CallContext& c, bool v) { retInt(c, Elem::Bool, v ? 1 : 0); }
void retStr(CallContext& c, const std::u16string& s)
{
    c.ret = Value{c.rt.allocString(s), c.rt.stringType(), false};
}
void retUtf8(CallContext& c, const std::string& s) { retStr(c, utf8ToUtf16(s)); }
void retNullStr(CallContext& c) { c.ret = Value{0, c.rt.stringType(), false}; }
void retObj(CallContext& c, u64 obj, ClrType* t)
{
    c.ret = Value{obj, t ? t : c.rt.objectType(), false};
}
void retNullObj(CallContext& c) { c.ret = Value{0, c.rt.objectType(), false}; }

u64 makeObject(Runtime& rt, const char* typeName)
{
    ClrType* t = rt.ensureBuiltinType(typeName);
    if (!t) return 0;
    rt.ensureLayout(t);
    return rt.allocObject(t);
}

// Encoding carries its variant in the object payload at +8 (bcl.cpp's
// GetBytes/GetString read it there): 0 UTF-8, 1 Unicode, 2 ASCII, 3 Default.
void retEncoding(CallContext& c, u64 kind)
{
    ClrType* t = c.rt.ensureBuiltinType("System.Text.Encoding");
    if (!t) { retNullObj(c); return; }
    c.rt.ensureLayout(t);
    const u64 obj = c.rt.allocObject(t);
    if (obj) c.rt.writeGuest<u64>(obj + 8, kind);
    retObj(c, obj, t);
}

ClrType* typeOfSelf(CallContext& c)
{
    return c.method ? c.method->owner : nullptr;
}

// Instance scalar for an implicit `this` that the interpreter passed as an
// address (IntPtr is a primitive, so its value sits in the payload).
u64 selfScalar(CallContext& c)
{
    ClrType* t = typeOfSelf(c);
    if (!t || !t->isValueType) return c.self;
    const u64 p = c.selfBoxed ? c.self + 8 : c.self;
    u64 v = 0;
    const u32 size = t->size ? (t->size < 8 ? t->size : 8) : 8;
    if (!p || !c.rt.readGuest(p, &v, size)) return 0;
    return v;
}

std::string baseDirectory(CallContext& c)
{
    std::string dir = c.rt.machine().env().currentDir();
    if (dir.empty()) dir = "C:\\Users\\david\\Desktop";
    if (!dir.empty() && dir.back() == '\\') dir.pop_back();
    return dir + "\\";
}

// ---- static state shared by every instance of a type --------------------
struct ConsoleState {
    u64 outputEncoding = 0;
    u64 inputEncoding = 0;
    s32 foreground = 7;   // ConsoleColor.Gray
    s32 background = 0;   // ConsoleColor.Black
    bool cursorVisible = true;
    bool treatControlCAsInput = false;
    std::string title;
};

struct ServicePointState {
    // Tls12. A console tool that ORs in another flag keeps a sane protocol and
    // one that only reads the property sees a value, not zero.
    s32 securityProtocol = 3072;
    bool expect100Continue = true;
    s32 defaultConnectionLimit = 2;
};

struct AppContextState {
    std::string baseDirectory;
    std::map<std::string, bool> switches;
};

std::map<Runtime*, ConsoleState> consoleStates;
std::map<Runtime*, ServicePointState> servicePointStates;
std::map<Runtime*, AppContextState> appContextStates;

ConsoleState& consoleOf(Runtime& rt) { return consoleStates[&rt]; }
ServicePointState& servicePointOf(Runtime& rt) { return servicePointStates[&rt]; }
AppContextState& appContextOf(Runtime& rt) { return appContextStates[&rt]; }

// ---- System.Uri ---------------------------------------------------------
struct UriParts {
    std::string original;
    std::string scheme;
    std::string userInfo;
    std::string host;
    std::string path;
    std::string query;     // includes the leading '?'
    std::string fragment;  // includes the leading '#'
    s32 port = -1;
    bool absolute = false;
};

constexpr size_t kNoPos = std::string::npos;

// Uri is a fabricated type with no fields, so the parse lives here keyed by the
// guest object address; the address stays valid for the life of the heap.
std::map<u64, UriParts> uriPartsById;

bool isSchemeChar(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.';
}

bool isAlpha(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

std::string asciiLower(const std::string& s)
{
    std::string out = s;
    for (char& ch : out) {
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
    }
    return out;
}

s32 parsePort(const std::string& text)
{
    if (text.empty()) return -1;
    u32 v = 0;
    for (char ch : text) {
        if (ch < '0' || ch > '9') return -1;
        v = v * 10 + (u32)(ch - '0');
        if (v > 65535) return -1;
    }
    return (s32)v;
}

UriParts parseUri(const std::string& s)
{
    UriParts u;
    u.original = s;

    size_t i = 0;
    size_t schemeLen = 0;
    if (!s.empty() && isAlpha(s[0])) {
        size_t k = 0;
        while (k < s.size() && isSchemeChar(s[k])) k++;
        if (k < s.size() && s[k] == ':') schemeLen = k;
    }
    if (schemeLen) {
        u.scheme = asciiLower(s.substr(0, schemeLen));
        u.absolute = true;
        i = schemeLen + 1;
        // "C:\dir\file" is a file URI in .NET, not a one-letter scheme.
        if (schemeLen == 1 && s.size() > 2 && s[1] == ':' &&
            (s[2] == '\\' || s[2] == '/')) {
            u.scheme = "file";
            u.path = s;
            return u;
        }
        if (i + 1 < s.size() && s[i] == '/' && s[i + 1] == '/') {
            i += 2;
            const size_t authStart = i;
            while (i < s.size() && s[i] != '/' && s[i] != '?' && s[i] != '#') i++;
            const std::string authority = s.substr(authStart, i - authStart);
            size_t hostStart = 0;
            const size_t at = authority.rfind('@');
            if (at != kNoPos) {
                u.userInfo = authority.substr(0, at);
                hostStart = at + 1;
            }
            const std::string hostPort = authority.substr(hostStart);
            if (!hostPort.empty() && hostPort[0] == '[') {
                const size_t close = hostPort.find(']');
                if (close != kNoPos) {
                    u.host = hostPort.substr(1, close - 1);
                    if (close + 1 < hostPort.size() && hostPort[close + 1] == ':')
                        u.port = parsePort(hostPort.substr(close + 2));
                } else {
                    u.host = hostPort;
                }
            } else {
                const size_t colon = hostPort.rfind(':');
                if (colon != kNoPos) {
                    u.host = hostPort.substr(0, colon);
                    u.port = parsePort(hostPort.substr(colon + 1));
                } else {
                    u.host = hostPort;
                }
            }
        }
    }

    const size_t hash = s.find('#', i);
    const size_t ques = s.find('?', i);
    size_t pathEnd = s.size();
    if (ques != kNoPos && ques < pathEnd) pathEnd = ques;
    if (hash != kNoPos && hash < pathEnd) pathEnd = hash;
    if (pathEnd > i) u.path = s.substr(i, pathEnd - i);
    if (ques != kNoPos && (hash == kNoPos || ques < hash))
        u.query = s.substr(ques, (hash == kNoPos ? s.size() : hash) - ques);
    if (hash != kNoPos) u.fragment = s.substr(hash);
    // .NET reports "/" for an absolute authority URI written without a path.
    if (u.absolute && !u.host.empty() && u.path.empty()) u.path = "/";
    return u;
}

s32 defaultPortFor(const std::string& scheme)
{
    if (scheme == "http" || scheme == "ws") return 80;
    if (scheme == "https" || scheme == "wss") return 443;
    if (scheme == "ftp") return 21;
    return -1;
}

// Truncates at the first of `stop` present in `text`.
void truncateAtAny(std::string& text, const char* stop)
{
    const size_t at = text.find_first_of(stop);
    if (at != kNoPos) text.resize(at);
}

std::string resolveAgainst(const std::string& base, const std::string& rel)
{
    if (rel.empty()) return base;
    if (parseUri(rel).absolute) return rel;

    std::string b = base;
    truncateAtAny(b, "#");
    if (rel[0] == '#') return b + rel;
    truncateAtAny(b, "?");
    if (rel[0] == '?') return b + rel;
    if (rel[0] == '/') {
        const size_t sep = b.find("://");
        if (sep != kNoPos) {
            const size_t authEnd = b.find('/', sep + 3);
            return b.substr(0, authEnd == kNoPos ? b.size() : authEnd) + rel;
        }
        return rel;
    }
    const size_t slash = b.rfind('/');
    if (slash == kNoPos) return rel;
    return b.substr(0, slash + 1) + rel;
}

UriParts& uriOf(CallContext& c)
{
    static UriParts empty;
    auto it = uriPartsById.find(c.self);
    if (it == uriPartsById.end()) {
        empty = UriParts{};
        return empty;
    }
    return it->second;
}

// ---- System.IO.StringReader ---------------------------------------------
struct ReaderState {
    std::u16string text;
    size_t pos = 0;
};

std::map<u64, ReaderState> readers;

// ---- key payloads -------------------------------------------------------
constexpr size_t kKeyInfoBytes = 32;
constexpr u16 kKeyEnter = 13;
constexpr s32 kVirtualEnter = 13;

} // namespace

void installConsoleShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    // ---- System.Console -------------------------------------------------
    add("System.Console::set_OutputEncoding/1", [](CallContext& c) {
        consoleOf(c.rt).outputEncoding = argU64(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Console::get_OutputEncoding/0", [](CallContext& c) {
        // Callers store this and pass it back to StreamWriter, so it has to be
        // a real Encoding object that answers GetBytes/GetString, never null.
        const u64 stored = consoleOf(c.rt).outputEncoding;
        if (stored) {
            retObj(c, stored, c.rt.ensureBuiltinType("System.Text.Encoding"));
            return true;
        }
        retEncoding(c, 0);
        return true;
    });
    add("System.Console::get_InputEncoding/0", [](CallContext& c) {
        const u64 stored = consoleOf(c.rt).inputEncoding;
        if (stored) {
            retObj(c, stored, c.rt.ensureBuiltinType("System.Text.Encoding"));
            return true;
        }
        retEncoding(c, 0);
        return true;
    });
    add("System.Console::set_InputEncoding/1", [](CallContext& c) {
        consoleOf(c.rt).inputEncoding = argU64(c, 0);
        retVoid(c);
        return true;
    });

    add("System.Console::add_CancelKeyPress/1", [](CallContext& c) {
        retVoid(c);
        return true;
    });
    add("System.Console::remove_CancelKeyPress/1", [](CallContext& c) {
        retVoid(c);
        return true;
    });

    add("System.Console::get_ForegroundColor/0", [](CallContext& c) {
        retI32(c, consoleOf(c.rt).foreground);
        return true;
    });
    add("System.Console::set_ForegroundColor/1", [](CallContext& c) {
        consoleOf(c.rt).foreground = argS32(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Console::get_BackgroundColor/0", [](CallContext& c) {
        retI32(c, consoleOf(c.rt).background);
        return true;
    });
    add("System.Console::set_BackgroundColor/1", [](CallContext& c) {
        consoleOf(c.rt).background = argS32(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Console::ResetColor/0", [](CallContext& c) {
        ConsoleState& st = consoleOf(c.rt);
        st.foreground = 7;
        st.background = 0;
        retVoid(c);
        return true;
    });

    add("System.Console::get_Title/0", [](CallContext& c) {
        std::string title = consoleOf(c.rt).title;
        if (title.empty()) title = c.rt.assemblyName();
        if (title.empty()) title = "Console";
        retUtf8(c, title);
        return true;
    });
    add("System.Console::set_Title/1", [](CallContext& c) {
        consoleOf(c.rt).title = argUtf8(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Console::get_CursorVisible/0", [](CallContext& c) {
        retBool(c, consoleOf(c.rt).cursorVisible);
        return true;
    });
    add("System.Console::set_CursorVisible/1", [](CallContext& c) {
        consoleOf(c.rt).cursorVisible = argBool(c, 0);
        retVoid(c);
        return true;
    });

    add("System.Console::Clear/0", [](CallContext& c) {
        retVoid(c);
        return true;
    });
    add("System.Console::Beep/0", [](CallContext& c) {
        retVoid(c);
        return true;
    });

    // conhost defaults: a 120x9001 buffer inside a 120x30 window.
    add("System.Console::get_BufferWidth/0", [](CallContext& c) {
        retI32(c, 120);
        return true;
    });
    add("System.Console::get_BufferHeight/0", [](CallContext& c) {
        retI32(c, 9001);
        return true;
    });
    add("System.Console::get_WindowWidth/0", [](CallContext& c) {
        retI32(c, 120);
        return true;
    });
    add("System.Console::get_WindowHeight/0", [](CallContext& c) {
        retI32(c, 30);
        return true;
    });

    // No input queue is ever attached, so a poll is always false.
    add("System.Console::get_KeyAvailable/0", [](CallContext& c) {
        retBool(c, false);
        return true;
    });

    // ReadKey must not block: it hands back Enter with no modifiers. The block
    // is stamped with the type id at +0 so the value behaves as a real object
    // reference, and carries the ConsoleKeyInfo payload from +8 (KeyChar at
    // +8, Key at +12, Modifiers at +16) so a field read lands on sensible
    // bytes even though this runtime fabricates the struct as a class.
    const std::function<bool(CallContext&)> readKey = [](CallContext& c) {
        ClrType* t = c.method ? c.method->sig.ret.resolvedType : nullptr;
        if (!t) t = c.rt.ensureBuiltinType("System.ConsoleKeyInfo");
        const u64 p = c.rt.frameAlloc(c.rt.frame(), (u32)kKeyInfoBytes, 8);
        if (p) {
            std::vector<u8> zero(kKeyInfoBytes, 0);
            c.rt.writeGuest(p, zero.data(), kKeyInfoBytes);
            if (t) c.rt.writeGuest<u64>(p, (u64)t->id);
            c.rt.writeGuest<u16>(p + 8, kKeyEnter);
            c.rt.writeGuest<s32>(p + 12, kVirtualEnter);
            c.rt.writeGuest<s32>(p + 16, 0);
        }
        retObj(c, p, t);
        return true;
    };
    add("System.Console::ReadKey/0", readKey);
    add("System.Console::ReadKey/1", readKey);

    add("System.Console::get_TreatControlCAsInput/0", [](CallContext& c) {
        retBool(c, consoleOf(c.rt).treatControlCAsInput);
        return true;
    });
    add("System.Console::set_TreatControlCAsInput/1", [](CallContext& c) {
        consoleOf(c.rt).treatControlCAsInput = argBool(c, 0);
        retVoid(c);
        return true;
    });

    // stdout/stderr are captured buffers in this runtime, so all three streams
    // report redirected and tools take their plain, non-ANSI path.
    add("System.Console::get_IsOutputRedirected/0", [](CallContext& c) {
        retBool(c, true);
        return true;
    });
    add("System.Console::get_IsInputRedirected/0", [](CallContext& c) {
        retBool(c, true);
        return true;
    });
    add("System.Console::get_IsErrorRedirected/0", [](CallContext& c) {
        retBool(c, true);
        return true;
    });

    // ---- System.Configuration.ConfigurationManager ----------------------
    // appSettings is empty, so the collection itself is the whole surface a
    // caller touches: index it, count it, and a foreach over it does nothing.
    add("System.Configuration.ConfigurationManager::get_AppSettings/0", [](CallContext& c) {
        const char* const typeName = "System.Collections.Specialized.NameValueCollection";
        const u64 obj = makeObject(c.rt, typeName);
        retObj(c, obj, c.rt.ensureBuiltinType(typeName));
        return true;
    });
    add("System.Collections.Specialized.NameValueCollection::.ctor/0", [](CallContext& c) {
        retVoid(c);
        return true;
    });
    add("System.Collections.Specialized.NameValueCollection::get_Item/1", [](CallContext& c) {
        (void)argAt(c, 0);
        retNullStr(c);
        return true;
    });
    add("System.Collections.Specialized.NameValueCollection::get_Count/0",
        [](CallContext& c) {
            retI32(c, 0);
            return true;
        });

    // ---- System.Net.ServicePointManager ---------------------------------
    add("System.Net.ServicePointManager::set_SecurityProtocol/1", [](CallContext& c) {
        servicePointOf(c.rt).securityProtocol = argS32(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Net.ServicePointManager::get_SecurityProtocol/0", [](CallContext& c) {
        retI32(c, servicePointOf(c.rt).securityProtocol);
        return true;
    });
    add("System.Net.ServicePointManager::set_Expect100Continue/1", [](CallContext& c) {
        servicePointOf(c.rt).expect100Continue = argBool(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Net.ServicePointManager::set_DefaultConnectionLimit/1", [](CallContext& c) {
        servicePointOf(c.rt).defaultConnectionLimit = argS32(c, 0);
        retVoid(c);
        return true;
    });
    add("System.Net.ServicePointManager::get_DefaultConnectionLimit/0", [](CallContext& c) {
        retI32(c, servicePointOf(c.rt).defaultConnectionLimit);
        return true;
    });

    // ---- System.Uri -----------------------------------------------------
    add("System.Uri::.ctor/1", [](CallContext& c) {
        uriPartsById[c.self] = parseUri(argUtf8(c, 0));
        retVoid(c);
        return true;
    });
    add("System.Uri::.ctor/2", [](CallContext& c) {
        const Value& first = argAt(c, 0);
        if (first.type && first.type->kind == TypeKind::String) {
            // Uri(string, UriKind): the kind only decides whether a relative
            // string is accepted, and the parser already records that.
            uriPartsById[c.self] = parseUri(argUtf8(c, 0));
            retVoid(c);
            return true;
        }
        auto base = uriPartsById.find(first.bits);
        if (base != uriPartsById.end()) {
            uriPartsById[c.self] = parseUri(resolveAgainst(base->second.original, argUtf8(c, 1)));
        } else {
            uriPartsById[c.self] = parseUri(argUtf8(c, 1));
        }
        retVoid(c);
        return true;
    });
    add("System.Uri::get_AbsoluteUri/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).original);
        return true;
    });
    add("System.Uri::get_OriginalString/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).original);
        return true;
    });
    add("System.Uri::get_Host/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).host);
        return true;
    });
    add("System.Uri::get_Scheme/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).scheme);
        return true;
    });
    add("System.Uri::get_PathAndQuery/0", [](CallContext& c) {
        const UriParts& u = uriOf(c);
        retUtf8(c, u.path + u.query);
        return true;
    });
    add("System.Uri::get_IsAbsoluteUri/0", [](CallContext& c) {
        retBool(c, uriOf(c).absolute);
        return true;
    });
    add("System.Uri::get_LocalPath/0", [](CallContext& c) {
        const UriParts& u = uriOf(c);
        std::string path = u.path;
        if (u.scheme == "file") {
            // "/C:/dir/file.txt" is the Windows local form "C:\dir\file.txt".
            if (path.size() >= 3 && path[0] == '/' && isAlpha(path[1]) && path[2] == ':')
                path.erase(0, 1);
            for (char& ch : path) {
                if (ch == '/') ch = '\\';
            }
        }
        retUtf8(c, path);
        return true;
    });
    add("System.Uri::ToString/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).original);
        return true;
    });
    add("System.Uri::get_AbsolutePath/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).path);
        return true;
    });
    add("System.Uri::get_Query/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).query);
        return true;
    });
    add("System.Uri::get_Fragment/0", [](CallContext& c) {
        retUtf8(c, uriOf(c).fragment);
        return true;
    });
    add("System.Uri::get_Port/0", [](CallContext& c) {
        const UriParts& u = uriOf(c);
        retI32(c, u.port >= 0 ? u.port : defaultPortFor(u.scheme));
        return true;
    });

    // ---- System.IO.StringReader -----------------------------------------
    add("System.IO.StringReader::.ctor/1", [](CallContext& c) {
        ReaderState& st = readers[c.self];
        st.text = argU16(c, 0);
        st.pos = 0;
        retVoid(c);
        return true;
    });
    add("System.IO.StringReader::ReadToEnd/0", [](CallContext& c) {
        auto it = readers.find(c.self);
        if (it == readers.end()) { retStr(c, std::u16string()); return true; }
        std::u16string rest = it->second.pos < it->second.text.size()
                                  ? it->second.text.substr(it->second.pos)
                                  : std::u16string();
        it->second.pos = it->second.text.size();
        retStr(c, rest);
        return true;
    });
    add("System.IO.StringReader::ReadLine/0", [](CallContext& c) {
        auto it = readers.find(c.self);
        // End of input is null, not an empty string: callers loop on null.
        if (it == readers.end() || it->second.pos >= it->second.text.size()) {
            retNullStr(c);
            return true;
        }
        std::u16string& text = it->second.text;
        size_t end = it->second.pos;
        while (end < text.size() && text[end] != u'\n') end++;
        std::u16string line = text.substr(it->second.pos, end - it->second.pos);
        if (!line.empty() && line.back() == u'\r') line.pop_back();
        it->second.pos = end < text.size() ? end + 1 : end;
        retStr(c, line);
        return true;
    });
    add("System.IO.StringReader::Read/0", [](CallContext& c) {
        auto it = readers.find(c.self);
        if (it == readers.end() || it->second.pos >= it->second.text.size()) {
            retI32(c, -1);
            return true;
        }
        const u16 ch = (u16)it->second.text[it->second.pos++];
        retI32(c, (s32)ch);
        return true;
    });
    add("System.IO.StringReader::Peek/0", [](CallContext& c) {
        auto it = readers.find(c.self);
        if (it == readers.end() || it->second.pos >= it->second.text.size()) {
            retI32(c, -1);
            return true;
        }
        retI32(c, (s32)it->second.text[it->second.pos]);
        return true;
    });
    add("System.IO.StringReader::get_EndOfStream/0", [](CallContext& c) {
        auto it = readers.find(c.self);
        retBool(c, it == readers.end() || it->second.pos >= it->second.text.size());
        return true;
    });
    add("System.IO.StringReader::Close/0", [](CallContext& c) {
        retVoid(c);
        return true;
    });
    add("System.IO.StringReader::Dispose/0", [](CallContext& c) {
        retVoid(c);
        return true;
    });

    // ---- System.AppContext ----------------------------------------------
    add("System.AppContext::SetSwitch/2", [](CallContext& c) {
        appContextOf(c.rt).switches[argUtf8(c, 0)] = argBool(c, 1);
        retVoid(c);
        return true;
    });
    add("System.AppContext::TryGetSwitch/2", [](CallContext& c) {
        AppContextState& st = appContextOf(c.rt);
        auto it = st.switches.find(argUtf8(c, 0));
        if (it == st.switches.end()) { retBool(c, false); return true; }
        const u64 out = argU64(c, 1);
        // bool is one byte in managed memory; a wider store would clobber the
        // neighbouring slot of an `out bool` caller.
        if (out) c.rt.writeGuest<u8>(out, it->second ? 1 : 0);
        retBool(c, true);
        return true;
    });
    add("System.AppContext::GetData/1", [](CallContext& c) {
        (void)argAt(c, 0);
        retNullObj(c);
        return true;
    });
    add("System.AppContext::set_BaseDirectory/1", [](CallContext& c) {
        appContextOf(c.rt).baseDirectory = argUtf8(c, 0);
        retVoid(c);
        return true;
    });
    add("System.AppContext::get_BaseDirectory/0", [](CallContext& c) {
        const std::string& stored = appContextOf(c.rt).baseDirectory;
        retUtf8(c, stored.empty() ? baseDirectory(c) : stored);
        return true;
    });
    add("System.AppContext::get_TargetFrameworkName/0", [](CallContext& c) {
        retUtf8(c, ".NETFramework,Version=v4.8");
        return true;
    });

    // ---- System.Array / System.IntPtr -----------------------------------
    add("System.Array::Empty/0", [](CallContext& c) {
        ClrType* elem = nullptr;
        if (c.method) {
            if (!c.method->methodArgs.empty()) elem = c.method->methodArgs[0];
            if (!elem && !c.method->typeArgs.empty()) elem = c.method->typeArgs[0];
        }
        if (!elem) elem = c.rt.objectType();
        const u64 arr = c.rt.allocArray(elem, 0);
        c.ret = Value{arr, c.rt.arrayType(elem), false};
        return true;
    });
    add("System.IntPtr::get_Size/0", [](CallContext& c) {
        retI32(c, 8);
        return true;
    });
    add("System.IntPtr::get_Zero/0", [](CallContext& c) {
        retInt(c, Elem::I, 0);
        return true;
    });
    add("System.IntPtr::.ctor/2", [](CallContext& c) {
        const u64 payload = c.selfBoxed ? c.self + 8 : c.self;
        if (payload) c.rt.writeGuest<u64>(payload, argU64(c, 0));
        retVoid(c);
        return true;
    });
    add("System.IntPtr::op_Explicit/1", [](CallContext& c) {
        // Both directions of the conversion share this name and arity, so the
        // declared return type decides: IntPtr out, or a narrow integer out.
        s64 value = 0;
        if (c.method && c.method->isStatic && !c.args.empty()) value = argSigned(c, 0);
        else value = (s64)selfScalar(c);
        const Elem ret = c.method ? c.method->sig.ret.elem : Elem::I;
        switch (ret) {
        case Elem::I4: retI32(c, (s32)value); break;
        case Elem::I8: retI64(c, value); break;
        case Elem::U4: retInt(c, Elem::U4, (u64)(u32)value); break;
        case Elem::U8: retInt(c, Elem::U8, (u64)value); break;
        default: retInt(c, Elem::I, (u64)value); break;
        }
        return true;
    });
}

} // namespace emu::clr
