#include "clr/disasm.h"

#include "clr/signature.h"

#include <array>
#include <cstring>

namespace emu::clr {

namespace {

struct Tables {
    std::array<OpInfo, 256> one{};
    std::array<OpInfo, 256> two{};

    Tables()
    {
        for (auto& o : one) o = OpInfo{};
        for (auto& o : two) { o = OpInfo{}; o.prefix = 0xFE; }
        auto add = [this](u8 code, const char* name, Operand op) {
            one[code] = OpInfo{code, 0, name, op};
        };
        auto add2 = [this](u8 code, const char* name, Operand op) {
            two[code] = OpInfo{code, 0xFE, name, op};
        };
        add(0x00, "nop", Operand::None);
        add(0x01, "break", Operand::None);
        add(0x02, "ldarg.0", Operand::None);
        add(0x03, "ldarg.1", Operand::None);
        add(0x04, "ldarg.2", Operand::None);
        add(0x05, "ldarg.3", Operand::None);
        add(0x06, "ldloc.0", Operand::None);
        add(0x07, "ldloc.1", Operand::None);
        add(0x08, "ldloc.2", Operand::None);
        add(0x09, "ldloc.3", Operand::None);
        add(0x0A, "stloc.0", Operand::None);
        add(0x0B, "stloc.1", Operand::None);
        add(0x0C, "stloc.2", Operand::None);
        add(0x0D, "stloc.3", Operand::None);
        add(0x0E, "ldarg.s", Operand::Var1);
        add(0x0F, "ldarga.s", Operand::Var1);
        add(0x10, "starg.s", Operand::Var1);
        add(0x11, "ldloc.s", Operand::Var1);
        add(0x12, "ldloca.s", Operand::Var1);
        add(0x13, "stloc.s", Operand::Var1);
        add(0x14, "ldnull", Operand::None);
        add(0x15, "ldc.i4.m1", Operand::None);
        add(0x16, "ldc.i4.0", Operand::None);
        add(0x17, "ldc.i4.1", Operand::None);
        add(0x18, "ldc.i4.2", Operand::None);
        add(0x19, "ldc.i4.3", Operand::None);
        add(0x1A, "ldc.i4.4", Operand::None);
        add(0x1B, "ldc.i4.5", Operand::None);
        add(0x1C, "ldc.i4.6", Operand::None);
        add(0x1D, "ldc.i4.7", Operand::None);
        add(0x1E, "ldc.i4.8", Operand::None);
        add(0x1F, "ldc.i4.s", Operand::I1);
        add(0x20, "ldc.i4", Operand::I4);
        add(0x21, "ldc.i8", Operand::I8);
        add(0x22, "ldc.r4", Operand::R4);
        add(0x23, "ldc.r8", Operand::R8);
        add(0x25, "dup", Operand::None);
        add(0x26, "pop", Operand::None);
        add(0x27, "jmp", Operand::Token);
        add(0x28, "call", Operand::Token);
        add(0x29, "calli", Operand::Token);
        add(0x2A, "ret", Operand::None);
        add(0x2B, "br.s", Operand::Branch1);
        add(0x2C, "brfalse.s", Operand::Branch1);
        add(0x2D, "brtrue.s", Operand::Branch1);
        add(0x2E, "beq.s", Operand::Branch1);
        add(0x2F, "bge.s", Operand::Branch1);
        add(0x30, "bgt.s", Operand::Branch1);
        add(0x31, "ble.s", Operand::Branch1);
        add(0x32, "blt.s", Operand::Branch1);
        add(0x33, "bne.un.s", Operand::Branch1);
        add(0x34, "bge.un.s", Operand::Branch1);
        add(0x35, "bgt.un.s", Operand::Branch1);
        add(0x36, "ble.un.s", Operand::Branch1);
        add(0x37, "blt.un.s", Operand::Branch1);
        add(0x38, "br", Operand::Branch4);
        add(0x39, "brfalse", Operand::Branch4);
        add(0x3A, "brtrue", Operand::Branch4);
        add(0x3B, "beq", Operand::Branch4);
        add(0x3C, "bge", Operand::Branch4);
        add(0x3D, "bgt", Operand::Branch4);
        add(0x3E, "ble", Operand::Branch4);
        add(0x3F, "blt", Operand::Branch4);
        add(0x40, "bne.un", Operand::Branch4);
        add(0x41, "bge.un", Operand::Branch4);
        add(0x42, "bgt.un", Operand::Branch4);
        add(0x43, "ble.un", Operand::Branch4);
        add(0x44, "blt.un", Operand::Branch4);
        add(0x45, "switch", Operand::Switch);
        add(0x46, "ldind.i1", Operand::None);
        add(0x47, "ldind.u1", Operand::None);
        add(0x48, "ldind.i2", Operand::None);
        add(0x49, "ldind.u2", Operand::None);
        add(0x4A, "ldind.i4", Operand::None);
        add(0x4B, "ldind.u4", Operand::None);
        add(0x4C, "ldind.i8", Operand::None);
        add(0x4D, "ldind.i", Operand::None);
        add(0x4E, "ldind.r4", Operand::None);
        add(0x4F, "ldind.r8", Operand::None);
        add(0x50, "ldind.ref", Operand::None);
        add(0x51, "stind.ref", Operand::None);
        add(0x52, "stind.i1", Operand::None);
        add(0x53, "stind.i2", Operand::None);
        add(0x54, "stind.i4", Operand::None);
        add(0x55, "stind.i8", Operand::None);
        add(0x56, "stind.r4", Operand::None);
        add(0x57, "stind.r8", Operand::None);
        add(0x58, "add", Operand::None);
        add(0x59, "sub", Operand::None);
        add(0x5A, "mul", Operand::None);
        add(0x5B, "div", Operand::None);
        add(0x5C, "div.un", Operand::None);
        add(0x5D, "rem", Operand::None);
        add(0x5E, "rem.un", Operand::None);
        add(0x5F, "and", Operand::None);
        add(0x60, "or", Operand::None);
        add(0x61, "xor", Operand::None);
        add(0x62, "shl", Operand::None);
        add(0x63, "shr", Operand::None);
        add(0x64, "shr.un", Operand::None);
        add(0x65, "neg", Operand::None);
        add(0x66, "not", Operand::None);
        add(0x67, "conv.i1", Operand::None);
        add(0x68, "conv.i2", Operand::None);
        add(0x69, "conv.i4", Operand::None);
        add(0x6A, "conv.i8", Operand::None);
        add(0x6B, "conv.r4", Operand::None);
        add(0x6C, "conv.r8", Operand::None);
        add(0x6D, "conv.u4", Operand::None);
        add(0x6E, "conv.u8", Operand::None);
        add(0x6F, "callvirt", Operand::Token);
        add(0x70, "cpobj", Operand::Token);
        add(0x71, "ldobj", Operand::Token);
        add(0x72, "ldstr", Operand::Token);
        add(0x73, "newobj", Operand::Token);
        add(0x74, "castclass", Operand::Token);
        add(0x75, "isinst", Operand::Token);
        add(0x76, "conv.r.un", Operand::None);
        add(0x79, "unbox", Operand::Token);
        add(0x7A, "throw", Operand::None);
        add(0x7B, "ldfld", Operand::Token);
        add(0x7C, "ldflda", Operand::Token);
        add(0x7D, "stfld", Operand::Token);
        add(0x7E, "ldsfld", Operand::Token);
        add(0x7F, "ldsflda", Operand::Token);
        add(0x80, "stsfld", Operand::Token);
        add(0x81, "stobj", Operand::Token);
        add(0x82, "conv.ovf.i1.un", Operand::None);
        add(0x83, "conv.ovf.i2.un", Operand::None);
        add(0x84, "conv.ovf.i4.un", Operand::None);
        add(0x85, "conv.ovf.i8.un", Operand::None);
        add(0x86, "conv.ovf.u1.un", Operand::None);
        add(0x87, "conv.ovf.u2.un", Operand::None);
        add(0x88, "conv.ovf.u4.un", Operand::None);
        add(0x89, "conv.ovf.u8.un", Operand::None);
        add(0x8A, "conv.ovf.i.un", Operand::None);
        add(0x8B, "conv.ovf.u.un", Operand::None);
        add(0x8C, "box", Operand::Token);
        add(0x8D, "newarr", Operand::Token);
        add(0x8E, "ldlen", Operand::None);
        add(0x8F, "ldelema", Operand::Token);
        add(0x90, "ldelem.i1", Operand::None);
        add(0x91, "ldelem.u1", Operand::None);
        add(0x92, "ldelem.i2", Operand::None);
        add(0x93, "ldelem.u2", Operand::None);
        add(0x94, "ldelem.i4", Operand::None);
        add(0x95, "ldelem.u4", Operand::None);
        add(0x96, "ldelem.i8", Operand::None);
        add(0x97, "ldelem.i", Operand::None);
        add(0x98, "ldelem.r4", Operand::None);
        add(0x99, "ldelem.r8", Operand::None);
        add(0x9A, "ldelem.ref", Operand::None);
        add(0x9B, "stelem.i", Operand::None);
        add(0x9C, "stelem.i1", Operand::None);
        add(0x9D, "stelem.i2", Operand::None);
        add(0x9E, "stelem.i4", Operand::None);
        add(0x9F, "stelem.i8", Operand::None);
        add(0xA0, "stelem.r4", Operand::None);
        add(0xA1, "stelem.r8", Operand::None);
        add(0xA2, "stelem.ref", Operand::None);
        add(0xA3, "ldelem", Operand::Token);
        add(0xA4, "stelem", Operand::Token);
        add(0xA5, "unbox.any", Operand::Token);
        add(0xB3, "conv.ovf.i1", Operand::None);
        add(0xB4, "conv.ovf.u1", Operand::None);
        add(0xB5, "conv.ovf.i2", Operand::None);
        add(0xB6, "conv.ovf.u2", Operand::None);
        add(0xB7, "conv.ovf.i4", Operand::None);
        add(0xB8, "conv.ovf.u4", Operand::None);
        add(0xB9, "conv.ovf.i8", Operand::None);
        add(0xBA, "conv.ovf.u8", Operand::None);
        add(0xC2, "refanyval", Operand::Token);
        add(0xC3, "ckfinite", Operand::None);
        add(0xC6, "mkrefany", Operand::Token);
        add(0xD0, "ldtoken", Operand::Token);
        add(0xD1, "conv.u2", Operand::None);
        add(0xD2, "conv.u1", Operand::None);
        add(0xD3, "conv.i", Operand::None);
        // ECMA-335 Partition III opcode encodings: 0xD4/0xD5 convert to the
        // native int with overflow checking, and 0xD6-0xDB are the checked
        // add/mul/sub forms, not conv.ovf variants.
        add(0xD4, "conv.ovf.i", Operand::None);
        add(0xD5, "conv.ovf.u", Operand::None);
        add(0xD6, "add.ovf", Operand::None);
        add(0xD7, "add.ovf.un", Operand::None);
        add(0xD8, "mul.ovf", Operand::None);
        add(0xD9, "mul.ovf.un", Operand::None);
        add(0xDA, "sub.ovf", Operand::None);
        add(0xDB, "sub.ovf.un", Operand::None);
        add(0xDC, "endfinally", Operand::None);
        add(0xDD, "leave", Operand::Branch4);
        add(0xDE, "leave.s", Operand::Branch1);
        add(0xDF, "stind.i", Operand::None);
        add(0xE0, "conv.u", Operand::None);

        add2(0x00, "arglist", Operand::None);
        add2(0x01, "ceq", Operand::None);
        add2(0x02, "cgt", Operand::None);
        add2(0x03, "cgt.un", Operand::None);
        add2(0x04, "clt", Operand::None);
        add2(0x05, "clt.un", Operand::None);
        add2(0x06, "ldftn", Operand::Token);
        add2(0x07, "ldvirtftn", Operand::Token);
        add2(0x09, "ldarg", Operand::Var2);
        add2(0x0A, "ldarga", Operand::Var2);
        add2(0x0B, "starg", Operand::Var2);
        add2(0x0C, "ldloc", Operand::Var2);
        add2(0x0D, "ldloca", Operand::Var2);
        add2(0x0E, "stloc", Operand::Var2);
        add2(0x0F, "localloc", Operand::None);
        add2(0x11, "endfilter", Operand::None);
        add2(0x12, "unaligned.", Operand::U1);
        add2(0x13, "volatile.", Operand::None);
        add2(0x14, "tail.", Operand::None);
        add2(0x15, "initobj", Operand::Token);
        add2(0x16, "constrained.", Operand::Token);
        add2(0x17, "cpblk", Operand::None);
        add2(0x18, "initblk", Operand::None);
        add2(0x19, "no.", Operand::U1);
        add2(0x1C, "sizeof", Operand::Token);
        add2(0x1D, "refanytype", Operand::None);
        add2(0x1E, "readonly.", Operand::None);
    }
};

const Tables& tables()
{
    static const Tables t;
    return t;
}

u32 read_u16(const u8* p) { return (u32)p[0] | ((u32)p[1] << 8); }
u32 read_u32(const u8* p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

std::string token_text(const Metadata& md, u32 token)
{
    const Table t = table_of_token(token);
    const u32 row = row_of_token(token);
    switch (t) {
    case Table::TypeDef: return "type " + md.typeDef(row).fullName();
    case Table::TypeRef: {
        const TypeRefRow r = md.typeRef(row);
        return "type " + r.fullName();
    }
    case Table::TypeSpec: {
        SigType ts;
        std::string err;
        if (parseTypeSig(md, md.typeSpec(row).signature, ts, err))
            return "type " + sigTypeToString(md, ts);
        return "typespec " + hex(token);
    }
    case Table::MethodDef: {
        MethodDefRow m = md.methodDef(row);
        MethodSig sig;
        std::string err;
        if (parseMethodSig(md, m.signature, sig, err))
            return methodSigToString(md, m.name, sig);
        return "method " + m.name;
    }
    case Table::MemberRef: {
        MemberRefRow m = md.memberRef(row);
        MethodSig sig;
        std::string err;
        std::string owner = m.parent.valid ? md.typeFullNameFromToken(m.parent.token) : "?";
        if (parseMethodSig(md, m.signature, sig, err))
            return owner + "::" + methodSigToString(md, m.name, sig);
        return owner + "::" + m.name;
    }
    case Table::Field: return "field " + md.field(row).name;
    case Table::MethodSpec: {
        MethodSpecRow ms = md.methodSpec(row);
        std::string name = ms.method.valid ? token_text(md, ms.method.token) : "?";
        return name + "<...>";
    }
    default: return hex(token);
    }
}

} // namespace

const OpInfo* lookup_opcode(u8 code, u8 prefix)
{
    const Tables& t = tables();
    if (prefix == 0xFE) {
        const OpInfo& o = t.two[code];
        return o.name ? &o : nullptr;
    }
    const OpInfo& o = t.one[code];
    return o.name ? &o : nullptr;
}

const char* opcode_name(u8 code, u8 prefix)
{
    const OpInfo* o = lookup_opcode(code, prefix);
    return o ? o->name : "?";
}

bool decode_instruction(const u8* il, u32 size, u32 ip, u32& length,
                        const OpInfo*& info)
{
    length = 0;
    info = nullptr;
    if (!il || ip >= size) return false;
    u8 code = il[ip];
    u8 prefix = 0;
    u32 pos = ip + 1;
    if (code == 0xFE) {
        if (pos >= size) return false;
        prefix = 0xFE;
        code = il[pos++];
    }
    info = lookup_opcode(code, prefix);
    if (!info) return false;
    switch (info->operand) {
    case Operand::None: break;
    case Operand::I1:
    case Operand::U1:
    case Operand::Var1:
    case Operand::Branch1: pos += 1; break;
    case Operand::I2:
    case Operand::U2:
    case Operand::Var2: pos += 2; break;
    case Operand::I4:
    case Operand::R4:
    case Operand::Branch4:
    case Operand::Token: pos += 4; break;
    case Operand::I8:
    case Operand::R8: pos += 8; break;
    case Operand::Switch: {
        if (pos + 4 > size) return false;
        const u32 n = read_u32(il + pos);
        if (n > 0x100000) return false;
        pos += 4 + n * 4;
        break;
    }
    }
    if (pos > size) return false;
    length = pos - ip;
    return true;
}

bool disassemble(const Metadata& md, const u8* il, u32 size, u32 ip,
                 u32& length, std::string& text)
{
    const OpInfo* info = nullptr;
    if (!decode_instruction(il, size, ip, length, info)) {
        text = "db " + hex(il && ip < size ? il[ip] : 0, 2);
        length = 1;
        return false;
    }
    text = info->name;
    const u8* p = il + ip + (info->prefix == 0xFE ? 2 : 1);
    auto append_target = [&](u32 target) {
        text += " IL_" + hex_pad(target, 4);
    };
    switch (info->operand) {
    case Operand::None: break;
    case Operand::I1:
        text += " " + std::to_string((s32)(s8)p[0]);
        break;
    case Operand::U1:
    case Operand::Var1:
        text += " " + std::to_string(p[0]);
        break;
    case Operand::I2:
        text += " " + std::to_string((s32)(s16)read_u16(p));
        break;
    case Operand::U2:
    case Operand::Var2:
        text += " " + std::to_string(read_u16(p));
        break;
    case Operand::I4: {
        s32 v = (s32)read_u32(p);
        text += " " + std::to_string(v);
        break;
    }
    case Operand::R4: {
        float f = 0;
        std::memcpy(&f, p, 4);
        text += " " + std::to_string(f);
        break;
    }
    case Operand::R8: {
        double d = 0;
        std::memcpy(&d, p, 8);
        text += " " + std::to_string(d);
        break;
    }
    case Operand::I8: {
        s64 v = 0;
        std::memcpy(&v, p, 8);
        text += " " + std::to_string(v);
        break;
    }
    case Operand::Branch1: {
        const s32 delta = (s8)p[0];
        append_target((u32)((s64)ip + length + delta));
        break;
    }
    case Operand::Branch4: {
        const s32 delta = (s32)read_u32(p);
        append_target((u32)((s64)ip + length + delta));
        break;
    }
    case Operand::Token: {
        const u32 token = read_u32(p);
        if (info->code == 0x72 && info->prefix == 0) {
            std::u16string s;
            if (md.userString(token, s)) {
                std::string utf8;
                for (char16_t c : s) utf8 += (c < 0x80) ? (char)c : '?';
                text += " \"" + utf8 + "\"";
            } else {
                text += " us:" + hex(token);
            }
        } else {
            text += " " + token_text(md, token);
        }
        break;
    }
    case Operand::Switch: {
        const u32 n = read_u32(p);
        text += " [" + std::to_string(n) + "]";
        break;
    }
    }
    return true;
}

} // namespace emu::clr
