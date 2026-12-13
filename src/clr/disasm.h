#pragma once

#include "clr/metadata.h"

#include <string>

namespace emu::clr {

enum class Operand : u8 {
    None,
    I1,
    U1,
    I2,
    U2,
    I4,
    I8,
    R4,
    R8,
    Branch1,
    Branch4,
    Var1,
    Var2,
    Token,
    Switch,
};

struct OpInfo {
    u8 code = 0;
    u8 prefix = 0; // 0 or 0xFE
    const char* name = nullptr;
    Operand operand = Operand::None;
};

const OpInfo* lookup_opcode(u8 code, u8 prefix = 0);
const char* opcode_name(u8 code, u8 prefix = 0);

// Decodes one instruction. Returns false when the opcode is unknown or the
// instruction runs past the end of the method. `length` is the full byte
// length including the opcode and prefix.
bool decode_instruction(const u8* il, u32 size, u32 ip, u32& length,
                        const OpInfo*& info);

// Human-readable instruction used by reports and loud diagnostics. Token
// operands are resolved against metadata when possible.
bool disassemble(const Metadata& md, const u8* il, u32 size, u32 ip,
                 u32& length, std::string& text);

} // namespace emu::clr
