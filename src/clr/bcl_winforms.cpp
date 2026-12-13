// Headless no-op System.Windows.Forms and System.Drawing shims; nothing here blocks or faults.
#include "clr/runtime.h"

#include "clr/text.h"

#include <functional>
#include <string>
#include <vector>

namespace emu::clr {

namespace {

Value& argAt(CallContext& c, size_t i) { return c.args[i]; }

void retVoid(CallContext& c) { c.ret = Value{}; }
void retI32(CallContext& c, s32 v) { c.ret = Value{(u64)(s64)v, c.rt.primitiveType(Elem::I4)}; }
void retIPtr(CallContext& c, u64 v) { c.ret = Value{v, c.rt.primitiveType(Elem::I)}; }
void retBool(CallContext& c, bool v)
{
    c.ret = Value{(u64)(v ? 1 : 0), c.rt.primitiveType(Elem::Bool)};
}
void retStr(CallContext& c, const char* s)
{
    c.ret = Value{c.rt.allocString(utf8ToUtf16(std::string(s))), c.rt.stringType(), false};
}
void retObjNull(CallContext& c, const char* typeName)
{
    c.ret = Value{0, c.rt.ensureBuiltinType(typeName), false};
}

u64 retPayload(CallContext& c, const char* typeName)
{
    ClrType* t = c.rt.ensureBuiltinType(typeName);
    if (!t) return 0;
    c.rt.ensureLayout(t);
    const u32 size = t->size ? t->size : 8;
    const u64 p = c.rt.frameAlloc(c.rt.frame(), size, 8);
    if (p) {
        std::vector<u8> zero(size, 0);
        c.rt.writeGuest(p, zero.data(), size);
    }
    c.ret = Value{p, t, false};
    return p;
}

void retNewObject(CallContext& c, const char* typeName)
{
    ClrType* t = c.rt.ensureBuiltinType(typeName);
    const u64 obj = t ? c.rt.allocObject(t) : 0;
    c.ret = Value{obj, t, false};
}

} // namespace

void installWinFormsShims(
    const std::function<void(const std::string&, std::function<bool(CallContext&)>)>& add)
{
    const std::function<bool(CallContext&)> noop = [](CallContext& c) {
        retVoid(c);
        return true;
    };
    const std::function<bool(CallContext&)> setter = [](CallContext& c) {
        if (!c.args.empty()) (void)argAt(c, 0).bits;
        retVoid(c);
        return true;
    };
    const std::function<bool(CallContext&)> zeroI32 = [](CallContext& c) {
        retI32(c, 0);
        return true;
    };
    const std::function<bool(CallContext&)> falseBool = [](CallContext& c) {
        retBool(c, false);
        return true;
    };

    // ---- Application ---------------------------------------------------
    add("System.Windows.Forms.Application::EnableVisualStyles/0", noop);
    add("System.Windows.Forms.Application::SetCompatibleTextRenderingDefault/1", [](CallContext& c) {
        retBool(c, argAt(c, 0).bits != 0);
        return true;
    });
    add("System.Windows.Forms.Application::Run/0", noop);
    add("System.Windows.Forms.Application::Run/1", noop);
    add("System.Windows.Forms.Application::Exit/0", noop);
    add("System.Windows.Forms.Application::DoEvents/0", noop);
    add("System.Windows.Forms.Application::add_Idle/1", noop);
    add("System.Windows.Forms.Application::remove_Idle/1", noop);

    const struct { const char* name; const char* value; } appProps[] = {
        {"StartupPath", "C:\\app"},
        {"ExecutablePath", "C:\\app\\app.exe"},
        {"ProductVersion", "1.0.0.0"},
        {"CompanyName", "Headless"},
        {"ProductName", "Headless"},
        {"UserAppDataPath", "C:\\Users\\User\\AppData\\Roaming"},
        {"CommonAppDataPath", "C:\\ProgramData"},
    };
    for (const auto& prop : appProps) {
        const std::string type = "System.Windows.Forms.Application";
        const std::string name = prop.name;
        const std::string value = prop.value;
        add(type + "::get_" + name + "/0", [value](CallContext& c) {
            retStr(c, value.c_str());
            return true;
        });
        add(type + "::" + name + "/0", [value](CallContext& c) {
            retStr(c, value.c_str());
            return true;
        });
    }

    // ---- Form ----------------------------------------------------------
    add("System.Windows.Forms.Form::.ctor/0", noop);
    add("System.Windows.Forms.Form::Show/0", noop);
    add("System.Windows.Forms.Form::Show/1", noop);
    add("System.Windows.Forms.Form::ShowDialog/0", [](CallContext& c) {
        retI32(c, 0);
        return true;
    });
    add("System.Windows.Forms.Form::ShowDialog/1", [](CallContext& c) {
        retI32(c, 0);
        return true;
    });
    add("System.Windows.Forms.Form::Hide/0", noop);
    add("System.Windows.Forms.Form::Close/0", noop);
    add("System.Windows.Forms.Form::Dispose/0", noop);
    add("System.Windows.Forms.Form::set_Text/1", setter);
    add("System.Windows.Forms.Form::set_Width/1", setter);
    add("System.Windows.Forms.Form::set_Height/1", setter);
    add("System.Windows.Forms.Form::set_Size/1", setter);
    add("System.Windows.Forms.Form::set_ClientSize/1", setter);
    add("System.Windows.Forms.Form::set_StartPosition/1", setter);
    add("System.Windows.Forms.Form::set_FormBorderStyle/1", setter);
    add("System.Windows.Forms.Form::set_MaximizeBox/1", setter);
    add("System.Windows.Forms.Form::set_MinimizeBox/1", setter);
    add("System.Windows.Forms.Form::set_BackColor/1", setter);
    add("System.Windows.Forms.Form::set_ForeColor/1", setter);
    add("System.Windows.Forms.Form::add_Load/1", noop);
    add("System.Windows.Forms.Form::get_Handle/0", [](CallContext& c) {
        static u64 nextHandle = 0x00010001ull;
        retIPtr(c, nextHandle++);
        return true;
    });

    // ---- Control -------------------------------------------------------
    add("System.Windows.Forms.Control::set_Visible/1", setter);
    add("System.Windows.Forms.Control::set_Enabled/1", setter);
    add("System.Windows.Forms.Control::set_Dock/1", setter);
    add("System.Windows.Forms.Control::set_Anchor/1", setter);
    add("System.Windows.Forms.Control::set_TabIndex/1", setter);
    add("System.Windows.Forms.Control::set_Name/1", setter);
    add("System.Windows.Forms.Control::get_Width/0", zeroI32);
    add("System.Windows.Forms.Control::get_Height/0", zeroI32);
    add("System.Windows.Forms.Control::add_Click/1", noop);
    add("System.Windows.Forms.Control::add_Load/1", noop);
    add("System.Windows.Forms.Control::SuspendLayout/0", noop);
    add("System.Windows.Forms.Control::ResumeLayout/0", noop);
    add("System.Windows.Forms.Control::ResumeLayout/1", noop);
    add("System.Windows.Forms.Control::PerformLayout/0", noop);
    add("System.Windows.Forms.Control::Invalidate/0", noop);
    add("System.Windows.Forms.Control::Refresh/0", noop);
    add("System.Windows.Forms.Control::Update/0", noop);

    // ---- MessageBox ----------------------------------------------------
    const std::function<bool(CallContext&)> boxResult = [](CallContext& c) {
        s32 result = 1;
        if (c.args.size() >= 3) {
            const s32 buttons = (s32)(argAt(c, 2).bits & 0xFFFFFFFFull);
            if (buttons == 4 || buttons == 5) result = 6;
        }
        retI32(c, result);
        return true;
    };
    add("System.Windows.Forms.MessageBox::Show/1", boxResult);
    add("System.Windows.Forms.MessageBox::Show/2", boxResult);
    add("System.Windows.Forms.MessageBox::Show/3", boxResult);
    add("System.Windows.Forms.MessageBox::Show/4", boxResult);
    add("System.Windows.Forms.MessageBox::Show/5", boxResult);

    // ---- Timer ---------------------------------------------------------
    add("System.Windows.Forms.Timer::.ctor/0", noop);
    add("System.Windows.Forms.Timer::Start/0", noop);
    add("System.Windows.Forms.Timer::Stop/0", noop);
    add("System.Windows.Forms.Timer::Dispose/0", noop);
    add("System.Windows.Forms.Timer::set_Interval/1", setter);
    add("System.Windows.Forms.Timer::get_Interval/0", zeroI32);
    add("System.Windows.Forms.Timer::set_Enabled/1", setter);
    add("System.Windows.Forms.Timer::get_Enabled/0", falseBool);
    add("System.Windows.Forms.Timer::add_Tick/1", noop);
    add("System.Windows.Forms.Timer::remove_Tick/1", noop);

    // ---- Drawing: Point / Size / Rectangle -----------------------------
    add("System.Drawing.Point::.ctor/2", noop);
    add("System.Drawing.Point::get_X/0", zeroI32);
    add("System.Drawing.Point::get_Y/0", zeroI32);
    add("System.Drawing.Size::.ctor/2", noop);
    add("System.Drawing.Size::get_Width/0", zeroI32);
    add("System.Drawing.Size::get_Height/0", zeroI32);
    add("System.Drawing.Rectangle::.ctor/4", noop);
    add("System.Drawing.Rectangle::get_X/0", zeroI32);
    add("System.Drawing.Rectangle::get_Y/0", zeroI32);
    add("System.Drawing.Rectangle::get_Width/0", zeroI32);
    add("System.Drawing.Rectangle::get_Height/0", zeroI32);

    // ---- Drawing: Color ------------------------------------------------
    add("System.Drawing.Color::FromArgb/1", [](CallContext& c) {
        const u32 argb = (u32)(argAt(c, 0).bits & 0xFFFFFFFFull);
        const u64 p = retPayload(c, "System.Drawing.Color");
        if (p) c.rt.writeGuest<u32>(p, argb);
        return true;
    });
    add("System.Drawing.Color::FromArgb/3", [](CallContext& c) {
        const u32 rgb = ((u32)(argAt(c, 0).bits & 0xFF) << 16) |
                        ((u32)(argAt(c, 1).bits & 0xFF) << 8) |
                        (u32)(argAt(c, 2).bits & 0xFF);
        const u64 p = retPayload(c, "System.Drawing.Color");
        if (p) c.rt.writeGuest<u32>(p, 0xFF000000ull | rgb);
        return true;
    });
    add("System.Drawing.Color::FromArgb/4", [](CallContext& c) {
        const u32 argb = ((u32)(argAt(c, 0).bits & 0xFF) << 24) |
                         ((u32)(argAt(c, 1).bits & 0xFF) << 16) |
                         ((u32)(argAt(c, 2).bits & 0xFF) << 8) |
                         (u32)(argAt(c, 3).bits & 0xFF);
        const u64 p = retPayload(c, "System.Drawing.Color");
        if (p) c.rt.writeGuest<u32>(p, argb);
        return true;
    });
    add("System.Drawing.Color::ToArgb/0", [](CallContext& c) {
        const u64 self = c.selfBoxed ? c.self + 8 : c.self;
        u32 argb = 0;
        if (self) c.rt.readGuest<u32>(self, argb);
        retI32(c, (s32)argb);
        return true;
    });
    add("System.Drawing.Color::get_A/0", zeroI32);
    add("System.Drawing.Color::get_R/0", zeroI32);
    add("System.Drawing.Color::get_G/0", zeroI32);
    add("System.Drawing.Color::get_B/0", zeroI32);

    // ---- Drawing: Font / Graphics / Image / Bitmap ---------------------
    add("System.Drawing.Font::.ctor/1", noop);
    add("System.Drawing.Font::.ctor/2", noop);
    add("System.Drawing.Font::.ctor/3", noop);
    add("System.Drawing.Font::Dispose/0", noop);

    add("System.Drawing.Graphics::FromImage/1", [](CallContext& c) {
        retObjNull(c, "System.Drawing.Graphics");
        return true;
    });
    add("System.Drawing.Graphics::DrawString/3", noop);
    add("System.Drawing.Graphics::DrawLine/3", noop);
    add("System.Drawing.Graphics::FillRectangle/2", noop);
    add("System.Drawing.Graphics::Clear/1", noop);
    add("System.Drawing.Graphics::Dispose/0", noop);

    add("System.Drawing.Image::FromFile/1", [](CallContext& c) {
        retObjNull(c, "System.Drawing.Image");
        return true;
    });
    add("System.Drawing.Image::FromStream/1", [](CallContext& c) {
        retObjNull(c, "System.Drawing.Image");
        return true;
    });
    add("System.Drawing.Image::get_Width/0", zeroI32);
    add("System.Drawing.Image::get_Height/0", zeroI32);
    add("System.Drawing.Image::Dispose/0", noop);

    add("System.Drawing.Bitmap::.ctor/1", noop);
    add("System.Drawing.Bitmap::.ctor/2", noop);
    add("System.Drawing.Bitmap::Save/1", noop);
    add("System.Drawing.Bitmap::Save/2", noop);
    add("System.Drawing.Bitmap::get_Width/0", zeroI32);
    add("System.Drawing.Bitmap::get_Height/0", zeroI32);
    add("System.Drawing.Bitmap::Dispose/0", noop);

    // ---- Control surface fanned out across concrete types --------------
    // Shim lookup matches the declaring type's full name with no base-chain
    // walk for fabricated builtins, so every derived WinForms type needs its
    // own copy of the members it inherits from Control.
    const std::function<bool(CallContext&)> controls = [](CallContext& c) {
        retNewObject(c, "System.Windows.Forms.ControlCollection");
        return true;
    };

    enum class Act { Noop, Set, Zero, False, Handle, Controls };
    const struct { const char* name; int arity; Act act; } members[] = {
        {"set_Visible", 1, Act::Set}, {"set_Enabled", 1, Act::Set},
        {"set_Dock", 1, Act::Set}, {"set_Anchor", 1, Act::Set},
        {"set_TabIndex", 1, Act::Set}, {"set_Name", 1, Act::Set},
        {"set_Text", 1, Act::Set}, {"set_Size", 1, Act::Set},
        {"set_ClientSize", 1, Act::Set}, {"set_Location", 1, Act::Set},
        {"set_AutoSize", 1, Act::Set}, {"set_AutoScroll", 1, Act::Set},
        {"set_Padding", 1, Act::Set}, {"set_Margin", 1, Act::Set},
        {"set_BackColor", 1, Act::Set}, {"set_ForeColor", 1, Act::Set},
        {"set_Font", 1, Act::Set}, {"set_Image", 1, Act::Set},
        {"set_Icon", 1, Act::Set}, {"set_RightToLeft", 1, Act::Set},
        {"set_UseVisualStyleBackColor", 1, Act::Set},
        {"set_AutoScaleDimensions", 1, Act::Set},
        {"set_AutoScaleMode", 1, Act::Set},
        {"get_Width", 0, Act::Zero}, {"get_Height", 0, Act::Zero},
        {"get_Text", 0, Act::Zero},
        {"get_Enabled", 0, Act::False}, {"get_Visible", 0, Act::False},
        {"get_Handle", 0, Act::Handle}, {"get_Controls", 0, Act::Controls},
        {"SuspendLayout", 0, Act::Noop}, {"ResumeLayout", 0, Act::Noop},
        {"ResumeLayout", 1, Act::Noop}, {"PerformLayout", 0, Act::Noop},
        {"Invalidate", 0, Act::Noop}, {"Refresh", 0, Act::Noop},
        {"Update", 0, Act::Noop},
        {"add_Load", 1, Act::Noop}, {"add_Click", 1, Act::Noop},
        {"add_TextChanged", 1, Act::Noop}, {"add_CheckedChanged", 1, Act::Noop},
        {"add_SelectedIndexChanged", 1, Act::Noop},
        {"add_FormClosing", 1, Act::Noop}, {"add_FormClosed", 1, Act::Noop},
        {"add_SizeChanged", 1, Act::Noop}, {"add_Paint", 1, Act::Noop},
        {"add_KeyDown", 1, Act::Noop}, {"add_KeyPress", 1, Act::Noop},
    };
    const char* const containers[] = {
        "System.Windows.Forms.Form", "System.Windows.Forms.UserControl",
        "System.Windows.Forms.Panel", "System.Windows.Forms.Button",
        "System.Windows.Forms.Label", "System.Windows.Forms.TextBox",
        "System.Windows.Forms.GroupBox", "System.Windows.Forms.CheckBox",
        "System.Windows.Forms.RadioButton", "System.Windows.Forms.ListBox",
        "System.Windows.Forms.ComboBox", "System.Windows.Forms.PictureBox",
        "System.Windows.Forms.TabControl", "System.Windows.Forms.TabPage",
        "System.Windows.Forms.TableLayoutPanel",
        "System.Windows.Forms.FlowLayoutPanel",
        "System.Windows.Forms.SplitContainer",
        "System.Windows.Forms.StatusStrip", "System.Windows.Forms.ToolStrip",
        "System.Windows.Forms.MenuStrip", "System.Windows.Forms.ProgressBar",
        "System.Windows.Forms.NumericUpDown",
        "System.Windows.Forms.DateTimePicker",
        "System.Windows.Forms.LinkLabel",
        "System.Windows.Forms.ToolStripMenuItem",
        "System.Windows.Forms.ToolStripStatusLabel",
    };
    for (const char* typeName : containers) {
        const std::string type = typeName;
        add(type + "::.ctor/0", noop);
        add(type + "::.ctor/1", noop);
        add(type + "::Dispose/0", noop);
        add(type + "::BringToFront/0", noop);
        add(type + "::SendToBack/0", noop);
        add(type + "::Focus/0", noop);
        add(type + "::Select/0", noop);
        for (const auto& m : members) {
            const std::string key = type + "::" + m.name + "/" + std::to_string(m.arity);
            switch (m.act) {
            case Act::Noop: add(key, noop); break;
            case Act::Set: add(key, setter); break;
            case Act::Zero: add(key, zeroI32); break;
            case Act::False: add(key, falseBool); break;
            case Act::Handle: add(key, [](CallContext& c) {
                static u64 nextHandle = 0x00010001ull;
                retIPtr(c, nextHandle++);
                return true;
            }); break;
            case Act::Controls: add(key, controls); break;
            }
        }
    }

    // ---- Container plumbing used by designer-generated IL ---------------
    add("System.Windows.Forms.ControlCollection::Add/1", noop);
    add("System.Windows.Forms.ControlCollection::AddRange/1", noop);
    add("System.Windows.Forms.ControlCollection::Remove/1", noop);
    add("System.Windows.Forms.ControlCollection::Clear/0", noop);
    add("System.Windows.Forms.ControlCollection::get_Count/0", zeroI32);

    add("System.Drawing.SizeF::.ctor/2", noop);
    add("System.Drawing.SizeF::get_Width/0", zeroI32);
    add("System.Drawing.SizeF::get_Height/0", zeroI32);
    add("System.Drawing.PointF::.ctor/2", noop);
    add("System.Drawing.PointF::get_X/0", zeroI32);
    add("System.Drawing.PointF::get_Y/0", zeroI32);

    add("System.ComponentModel.ComponentResourceManager::.ctor/1", noop);
    add("System.ComponentModel.ComponentResourceManager::.ctor/2", noop);
    add("System.ComponentModel.ComponentResourceManager::ApplyResources/2", noop);
    add("System.ComponentModel.ComponentResourceManager::GetObject/1", [](CallContext& c) {
        c.ret = Value{0, c.rt.objectType(), false};
        return true;
    });
    add("System.ComponentModel.ComponentResourceManager::GetObject/2", [](CallContext& c) {
        c.ret = Value{0, c.rt.objectType(), false};
        return true;
    });
}

} // namespace emu::clr
