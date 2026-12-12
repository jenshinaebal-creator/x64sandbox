#include "runtime/environment.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace emu {

namespace {

std::string trimRoot(std::string p)
{
    for (auto& c : p) if (c == '/') c = '\\';
    std::string out;
    out.reserve(p.size());
    bool lastSlash = false;
    for (char c : p) {
        if (c == '\\') {
            if (!lastSlash) out.push_back(c);
            lastSlash = true;
        } else {
            out.push_back(c);
            lastSlash = false;
        }
    }
    while (out.size() > 3 && out.back() == '\\') out.pop_back();
    return out;
}

} // namespace

Environment::Environment() = default;

std::string Environment::normalizePath(const std::string& input) const
{
    std::string p = input;
    for (auto& c : p) if (c == '/') c = '\\';

    if (p.size() >= 2 && p[1] == ':' && !(p.size() > 2 && p[2] == '\\')) {
        std::string rest = p.substr(2);
        if (rest.empty() || rest[0] != '\\') rest = "\\" + rest;
        p = p.substr(0, 2) + rest;
    } else if (p.rfind(".\\", 0) == 0) {
        p = currentDir_ + "\\" + p.substr(2);
    } else if (!p.empty() && p[0] != '\\' && !(p.size() > 1 && p[1] == ':')) {
        p = currentDir_ + "\\" + p;
    }

    // Collapse ".." and "." segments.
    std::string drive;
    std::string rest;
    if (p.size() >= 2 && p[1] == ':') {
        drive = p.substr(0, 2);
        rest = p.size() > 2 ? p.substr(2) : "";
    } else {
        rest = p;
    }
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < rest.size()) {
        while (i < rest.size() && rest[i] == '\\') i++;
        size_t j = i;
        while (j < rest.size() && rest[j] != '\\') j++;
        if (j > i) {
            std::string seg = rest.substr(i, j - i);
            if (seg == ".") {
            } else if (seg == "..") {
                if (!segs.empty()) segs.pop_back();
            } else {
                segs.push_back(seg);
            }
        }
        i = j;
    }
    std::string out = drive.empty() ? "\\" : drive + "\\";
    for (size_t k = 0; k < segs.size(); k++) {
        out += segs[k];
        if (k + 1 < segs.size()) out += "\\";
    }
    if (out.empty() || out == "\\") out = drive.empty() ? "\\" : drive + "\\";
    return trimRoot(out);
}

std::string Environment::currentDir() const
{
    return currentDir_;
}

void Environment::setCurrentDir(const std::string& p)
{
    std::string n = normalizePath(p);
    currentDir_ = n.empty() ? "C:\\" : n;
}

void Environment::addFile(const std::string& path, std::vector<u8> data)
{
    VFile f;
    f.display = path;
    f.isDir = false;
    f.attributes = 0x80;
    f.timestamp = 0x01D9C00000000000ull;
    f.data = std::move(data);
    files_[lower_ascii(normalizePath(path))] = std::move(f);
}

void Environment::addDir(const std::string& path)
{
    VFile f;
    f.display = path;
    f.isDir = true;
    f.attributes = 0x10;
    f.timestamp = 0x01D9C00000000000ull;
    files_[lower_ascii(normalizePath(path))] = std::move(f);
}

bool Environment::fileExists(const std::string& path) const
{
    return files_.count(lower_ascii(normalizePath(path))) != 0;
}

bool Environment::isDirectory(const std::string& path) const
{
    auto it = files_.find(lower_ascii(normalizePath(path)));
    return it != files_.end() && it->second.isDir;
}

u64 Environment::fileSize(const std::string& path) const
{
    auto it = files_.find(lower_ascii(normalizePath(path)));
    return it == files_.end() ? 0 : it->second.data.size();
}

std::optional<std::vector<u8>> Environment::readFile(const std::string& path) const
{
    auto it = files_.find(lower_ascii(normalizePath(path)));
    if (it == files_.end() || it->second.isDir) return std::nullopt;
    return it->second.data;
}

bool Environment::writeFile(const std::string& path, const std::vector<u8>& data, bool append)
{
    std::string key = lower_ascii(normalizePath(path));
    auto it = files_.find(key);
    if (it == files_.end()) {
        VFile f;
        f.display = normalizePath(path);
        f.isDir = false;
        f.attributes = 0x80;
        f.timestamp = 0x01D9C00000000000ull;
        f.data = data;
        files_[key] = std::move(f);
        return true;
    }
    if (it->second.isDir) return false;
    if (append) it->second.data.insert(it->second.data.end(), data.begin(), data.end());
    else it->second.data = data;
    return true;
}

bool Environment::deleteFile(const std::string& path)
{
    auto it = files_.find(lower_ascii(normalizePath(path)));
    if (it == files_.end() || it->second.isDir) return false;
    files_.erase(it);
    return true;
}

bool Environment::createDirectory(const std::string& path)
{
    const std::string key = lower_ascii(normalizePath(path));
    if (files_.find(key) != files_.end()) return false; // already exists
    addDir(path);
    return true;
}

bool Environment::removeDirectory(const std::string& path)
{
    std::string key = lower_ascii(normalizePath(path));
    auto it = files_.find(key);
    if (it == files_.end() || !it->second.isDir) return false;
    for (auto& kv : files_)
        if (kv.first != key && kv.first.rfind(key, 0) == 0) return false;
    files_.erase(it);
    return true;
}

std::vector<VFileInfo> Environment::listFiles() const
{
    std::vector<VFileInfo> out;
    out.reserve(files_.size());
    for (auto& kv : files_) {
        VFileInfo fi;
        fi.path = kv.second.display;
        fi.isDir = kv.second.isDir;
        fi.size = kv.second.data.size();
        fi.attributes = kv.second.attributes;
        fi.timestamp = kv.second.timestamp;
        out.push_back(std::move(fi));
    }
    std::sort(out.begin(), out.end(), [](const VFileInfo& a, const VFileInfo& b) {
        return lower_ascii(a.path) < lower_ascii(b.path);
    });
    return out;
}

std::vector<std::string> Environment::findFiles(const std::string& path,
                                                const std::string& pattern, bool& ok) const
{
    std::string dir = lower_ascii(normalizePath(path));
    std::string pat = lower_ascii(pattern);

    auto wildcard = [](const std::string& s, const std::string& p) {
        size_t si = 0, pi = 0, star = std::string::npos, match = 0;
        while (si < s.size()) {
            if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) {
                si++; pi++;
            } else if (pi < p.size() && p[pi] == '*') {
                star = pi++;
                match = si;
            } else if (star != std::string::npos) {
                pi = star + 1;
                si = ++match;
            } else {
                return false;
            }
        }
        while (pi < p.size() && p[pi] == '*') pi++;
        return pi == p.size();
    };

    std::vector<std::string> out;
    ok = true;
    if (!isDirectory(dir)) { ok = false; return out; }

    if (wildcard(".", pat)) out.push_back(".");
    if (wildcard("..", pat)) out.push_back("..");
    for (auto& kv : files_) {
        const std::string& full = kv.first;
        if (full.size() <= dir.size()) continue;
        if (full.compare(0, dir.size(), dir) != 0) continue;
        std::string rest = full.substr(dir.size());
        if (!rest.empty() && rest[0] == '\\') rest = rest.substr(1);
        if (rest.empty() || rest.find('\\') != std::string::npos) continue;
        if (wildcard(rest, pat)) out.push_back(rest);
    }
    return out;
}

void Environment::seedDefaultFilesystem(const std::string& samplePath,
                                        const std::vector<u8>& sampleData)
{
    const char* dirs[] = {
        "C:\\", "C:\\Windows", "C:\\Windows\\System32", "C:\\Windows\\SysWOW64",
        "C:\\Windows\\Temp", "C:\\Windows\\System32\\drivers",
        "C:\\Windows\\System32\\drivers\\etc", "C:\\Windows\\System32\\config",
        "C:\\Users", "C:\\Users\\david", "C:\\Users\\david\\Desktop",
        "C:\\Users\\david\\Documents", "C:\\Users\\david\\Downloads",
        "C:\\Users\\david\\AppData", "C:\\Users\\david\\AppData\\Local",
        "C:\\Users\\david\\AppData\\Local\\Temp",
        "C:\\Users\\david\\AppData\\Roaming",
        "C:\\ProgramData", "C:\\Program Files", "C:\\Program Files (x86)"
    };
    for (const char* d : dirs) addDir(d);

    const char* sysdlls[] = {
        "kernel32.dll", "ntdll.dll", "kernelbase.dll", "user32.dll", "advapi32.dll",
        "gdi32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll", "ws2_32.dll",
        "wininet.dll", "winhttp.dll", "msvcrt.dll", "ucrtbase.dll", "comctl32.dll",
        "comdlg32.dll", "shlwapi.dll", "psapi.dll", "version.dll", "crypt32.dll",
        "bcrypt.dll", "secur32.dll", "iphlpapi.dll", "dnsapi.dll", "netapi32.dll",
        "mswsock.dll", "userenv.dll", "rpcrt4.dll", "setupapi.dll", "winmm.dll",
        "imm32.dll", "uxtheme.dll", "dwmapi.dll"
    };
    for (const char* dll : sysdlls)
        addFile(std::string("C:\\Windows\\System32\\") + dll, std::vector<u8>(0x1000, 0));

    addFile("C:\\Windows\\explorer.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\notepad.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\System32\\cmd.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\System32\\svchost.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\System32\\conhost.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\System32\\rundll32.exe", std::vector<u8>{'M','Z',0x90,0});
    addFile("C:\\Windows\\System32\\drivers\\etc\\hosts",
            std::vector<u8>{'#',' ','h','o','s','t','s','\n'});
    addFile("C:\\Windows\\win.ini", std::vector<u8>{';',' ','w','i','n','.','i','n','i','\n'});

    if (!samplePath.empty()) {
        std::string display = samplePath;
        if (display.size() > 1 && display[1] == ':') {
            addFile(display, sampleData);
        } else {
            addFile("C:\\Users\\david\\Desktop\\" + display, sampleData);
        }
    }
}

// ---------------------------------------------------------------- registry

bool Environment::regKeyExists(const std::string& key) const
{
    std::string k = lower_ascii(trimRoot(key));
    if (k == "hklm" || k == "hkcu" || k == "hkcr" || k == "hku") return true;
    return regKeys_.count(k) != 0;
}

bool Environment::regOpenKey(const std::string& basePath, const std::string& sub,
                             std::string& fullPath) const
{
    std::string b = trimRoot(basePath);
    if (!sub.empty() && sub != "\\") {
        b = trimRoot(b + "\\" + sub);
    }
    if (!regKeyExists(b)) return false;
    fullPath = b;
    return true;
}

bool Environment::regCreateKey(const std::string& basePath, const std::string& sub,
                               std::string& fullPath)
{
    std::string b = trimRoot(basePath);
    if (!sub.empty() && sub != "\\") b = trimRoot(b + "\\" + sub);
    regKeys_.insert(lower_ascii(b));
    fullPath = b;
    return true;
}

bool Environment::regQueryValue(const std::string& key, const std::string& name,
                                RegValue& out) const
{
    std::string k = trimRoot(key);
    std::string full = lower_ascii(k + "\\" + (name.empty() ? "(default)" : name));
    auto it = regValues_.find(full);
    if (it == regValues_.end()) return false;
    out = it->second;
    return true;
}

bool Environment::regSetValue(const std::string& key, const std::string& name,
                              const RegValue& val)
{
    std::string k = trimRoot(key);
    regKeys_.insert(lower_ascii(k));
    std::string full = lower_ascii(k + "\\" + (name.empty() ? "(default)" : name));
    regValues_[full] = val;
    return true;
}

bool Environment::regDeleteValue(const std::string& key, const std::string& name)
{
    std::string full = lower_ascii(trimRoot(key) + "\\" + (name.empty() ? "(default)" : name));
    return regValues_.erase(full) != 0;
}

bool Environment::regDeleteKey(const std::string& key)
{
    std::string k = lower_ascii(trimRoot(key));
    bool any = regKeys_.erase(k) != 0;
    for (auto it = regKeys_.begin(); it != regKeys_.end();) {
        if (it->rfind(k + "\\", 0) == 0) it = regKeys_.erase(it);
        else ++it;
    }
    for (auto it = regValues_.begin(); it != regValues_.end();) {
        if (it->first.rfind(k + "\\", 0) == 0) it = regValues_.erase(it);
        else ++it;
    }
    return any;
}

std::vector<std::string> Environment::regEnumKeys(const std::string& key) const
{
    std::string k = lower_ascii(trimRoot(key));
    if (!k.empty() && k.back() != '\\') k += "\\";
    std::vector<std::string> out;
    for (auto& kk : regKeys_) {
        if (kk.size() <= k.size()) continue;
        if (kk.compare(0, k.size(), k) != 0) continue;
        std::string rest = kk.substr(k.size());
        if (rest.find('\\') != std::string::npos) continue;
        out.push_back(rest);
    }
    return out;
}

std::vector<std::pair<std::string, RegValue>> Environment::regEnumValues(const std::string& key) const
{
    std::string k = lower_ascii(trimRoot(key));
    if (!k.empty() && k.back() != '\\') k += "\\";
    std::vector<std::pair<std::string, RegValue>> out;
    for (auto& kv : regValues_) {
        if (kv.first.size() <= k.size()) continue;
        if (kv.first.compare(0, k.size(), k) != 0) continue;
        std::string rest = kv.first.substr(k.size());
        if (rest.find('\\') != std::string::npos) continue;
        out.emplace_back(rest, kv.second);
    }
    return out;
}

std::map<std::string, std::vector<std::pair<std::string, RegValue>>>
Environment::registrySnapshot() const
{
    std::map<std::string, std::vector<std::pair<std::string, RegValue>>> out;
    for (const std::string& key : regKeys_) out[key];
    for (const auto& kv : regValues_) {
        const size_t slash = kv.first.find_last_of('\\');
        if (slash == std::string::npos) continue;
        const std::string key = kv.first.substr(0, slash);
        const std::string name = kv.first.substr(slash + 1);
        out[key].emplace_back(name, kv.second);
    }
    return out;
}

void Environment::seedDefaultRegistry(const HostProfile& p)
{
    auto sz = [](const std::string& s) {
        RegValue v; v.type = 1; v.data = s + '\0'; return v;
    };
    auto dword = [](u32 d) {
        RegValue v; v.type = 4; v.data.resize(4);
        std::memcpy(v.data.data(), &d, 4);
        return v;
    };
    auto key = [&](const std::string& k) { regKeys_.insert(lower_ascii(trimRoot(k))); };
    auto val = [&](const std::string& k, const std::string& n, RegValue v) {
        regKeys_.insert(lower_ascii(trimRoot(k)));
        regValues_[lower_ascii(trimRoot(k) + "\\" + n)] = std::move(v);
    };

    key("HKLM"); key("HKLM\\HARDWARE"); key("HKLM\\HARDWARE\\DESCRIPTION");
    key("HKLM\\HARDWARE\\DESCRIPTION\\System");
    key("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS");
    key("HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0");
    key("HKLM\\SYSTEM"); key("HKLM\\SYSTEM\\CurrentControlSet");
    key("HKLM\\SYSTEM\\CurrentControlSet\\Control");
    key("HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation");
    key("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum");
    key("HKLM\\SOFTWARE");
    key("HKLM\\SOFTWARE\\Microsoft");
    key("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion");
    key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    key("HKCU"); key("HKCU\\Software");
    key("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion");
    key("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer");
    key("HKCU\\Environment");
    key("HKCR"); key("HKU");

    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVendor", sz(p.biosVendor));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSVersion", sz(p.biosVersion));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BIOSReleaseDate", sz(p.biosDate));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemManufacturer", sz(p.systemVendor));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "SystemProductName", sz(p.systemProduct));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardManufacturer", sz(p.baseboard));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardProduct", sz(p.baseboardProd));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString", sz("Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz"));
    val("HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "~MHz", dword(p.cpuMhz));
    val("HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
        "ComputerName", sz(p.computerName));
    val("HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
        "SystemManufacturer", sz(p.systemVendor));
    val("HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
        "SystemProductName", sz(p.systemProduct));
    val("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum", "0",
        sz(p.diskModel));
    val("HKLM\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum", "Count", dword(1));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName",
        sz("Windows 10 Pro"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "EditionID", sz("Professional"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", sz("19045"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", sz("19045"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "DisplayVersion", sz("22H2"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentVersion", sz("6.3"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId",
        sz("00330-80000-00000-AA123"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "InstallDate", dword(1662604800));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "RegisteredOwner", sz(p.userName));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "RegisteredOrganization", sz(""));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "BuildLab",
        sz("19041.vb_release.191206-1406"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR", dword(3803));
    val("HKCU\\Environment", "TEMP", sz("C:\\Users\\" + p.userName + "\\AppData\\Local\\Temp"));
    val("HKCU\\Environment", "TMP", sz("C:\\Users\\" + p.userName + "\\AppData\\Local\\Temp"));
    val("HKCU\\Environment", "USERPROFILE", sz("C:\\Users\\" + p.userName));
    val("HKCU\\Environment", "USERNAME", sz(p.userName));
    val("HKCU\\Environment", "COMPUTERNAME", sz(p.computerName));
    val("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
        "Desktop", sz("C:\\Users\\" + p.userName + "\\Desktop"));
    val("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
        "AppData", sz("C:\\Users\\" + p.userName + "\\AppData\\Roaming"));
    val("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "SecurityHealth",
        sz("\"C:\\Windows\\System32\\SecurityHealthSystray.exe\""));
}

// ---------------------------------------------------------------- handles

u64 Environment::allocHandle(const HandleInfo& h)
{
    u64 hv = nextHandle_;
    while (handles_.count(hv)) hv += 4;
    nextHandle_ = hv + 4;
    handles_[hv] = h;
    return hv;
}

HandleInfo* Environment::getHandle(u64 handle)
{
    auto it = handles_.find(handle);
    return it == handles_.end() ? nullptr : &it->second;
}

const HandleInfo* Environment::getHandle(u64 handle) const
{
    auto it = handles_.find(handle);
    return it == handles_.end() ? nullptr : &it->second;
}

void Environment::closeHandle(u64 handle)
{
    auto it = handles_.find(handle);
    if (it != handles_.end()) {
        std::string d = it->second.desc.empty() ? it->second.path : it->second.desc;
        if (it->second.type == HandleInfo::File && !it->second.path.empty())
            d = it->second.path;
        closedDescriptions_[handle] = d;
        while (closedDescriptions_.size() > 64)
            closedDescriptions_.erase(closedDescriptions_.begin());
    }
    handles_.erase(handle);
}

std::string Environment::describeHandle(u64 handle) const
{
    auto it = handles_.find(handle);
    if (it == handles_.end()) {
        auto c = closedDescriptions_.find(handle);
        if (c != closedDescriptions_.end()) return c->second + " [closed]";
        return hex(handle) + " (closed)";
    }
    const HandleInfo& h = it->second;
    std::string t;
    switch (h.type) {
    case HandleInfo::File: t = "file"; break;
    case HandleInfo::Find: t = "find"; break;
    case HandleInfo::Process: t = "process"; break;
    case HandleInfo::Thread: t = "thread"; break;
    case HandleInfo::Event: t = "event"; break;
    case HandleInfo::Mutex: t = "mutex"; break;
    case HandleInfo::RegistryKey: t = "regkey"; break;
    case HandleInfo::Socket: t = "socket"; break;
    case HandleInfo::Internet: t = "internet"; break;
    case HandleInfo::Token: t = "token"; break;
    case HandleInfo::Heap: t = "heap"; break;
    case HandleInfo::Section: t = "section"; break;
    default: t = "handle"; break;
    }
    std::string s = t + " " + hex(handle);
    if (!h.path.empty()) s += " (" + h.path + ")";
    else if (!h.desc.empty()) s += " (" + h.desc + ")";
    return s;
}

std::map<u64, HandleInfo> Environment::handlesSnapshot() const
{
    return handles_;
}

u64 Environment::nextPid()
{
    return ++pidCounter_;
}

u64 Environment::nextTid()
{
    return ++tidCounter_;
}

void Environment::reset()
{
    files_.clear();
    regValues_.clear();
    regKeys_.clear();
    handles_.clear();
    closedDescriptions_.clear();
    nextHandle_ = 0x210;
    lastError_ = 0;
    pidCounter_ = 1000;
    tidCounter_ = 2000;
    currentDir_ = "C:\\Users\\david\\Desktop";
}

} // namespace emu
