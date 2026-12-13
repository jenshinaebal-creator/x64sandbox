#pragma once

#include "clr/metadata.h"

#include <string>
#include <vector>

namespace emu::clr {

struct Assembly;
class Runtime;

// One recovered method. `body` is already indented and includes the braces.
// `complete` is false when any construct had to be emitted as a verified IL
// comment block; `note` then names the reason(s).
struct DecompiledMethod {
    std::string name;      // Namespace.Type::Method
    std::string signature; // C# signature line, e.g. "public static int Add(int a, int b)"
    std::string body;      // C# body, already indented, braces included
    bool complete = false; // false when a construct was emitted as verified IL fallback
    std::string note;      // why incomplete, empty when complete
};

// C#-like decompiler for IL method bodies.
//
// The receiver is the loaded Assembly, not Runtime: Runtime keeps its assembly
// list private (no public accessor) and every fact the recovery needs - rows,
// signatures, IL, EH clauses, params - lives in Assembly::md. The optional
// Runtime* is accepted for callers that already hold one; it is not required
// for correct output and is currently unused by the engine.
class Decompiler {
public:
    explicit Decompiler(Assembly& assembly, Runtime* runtime = nullptr);

    // methodToken is a MethodDef token (0x06xxxxxx); 0 returns an empty result.
    DecompiledMethod method(u32 methodToken);

    // Every method in the assembly that owns an IL body, in metadata order.
    std::vector<DecompiledMethod> all();

    // The whole assembly as one compilable C# file: namespace blocks, type
    // declarations with their fields, and every method inside its own type.
    // `--decompile all` prints this; `all()` stays method-oriented for tools.
    std::string compilationUnit();

private:
    void buildIndex();

    Assembly& assembly_;
    Runtime* runtime_ = nullptr;
    // Row maps used by the engine; built once, indexed by metadata row.
    bool indexed_ = false;
    std::vector<u32> methodOwner_; // MethodDef row -> TypeDef row (0 when unknown)
    std::vector<u32> fieldOwner_;  // Field row -> TypeDef row
    std::vector<u32> paramStart_;  // MethodDef row -> first Param row of its list
    // TypeDef row -> emitted (mangled, flattened, namespace-qualified) name.
    std::vector<std::string> typeNames_;
};

} // namespace emu::clr
