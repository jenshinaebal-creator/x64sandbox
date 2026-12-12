#pragma once

#include "common/types.h"

#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace emu {

struct RegValue {
    u32 type = 1; // REG_SZ
    std::string data;
};

struct HandleInfo {
    enum Type {
        File, Find, Process, Thread, Event, Mutex, RegistryKey,
        Socket, Internet, Token, Heap, Section, Other
    };
    Type type = Other;
    std::string desc;
    std::string path;
    std::string subKey;
    u64 pos = 0;
    u64 value = 0;
    u64 pid = 0;
    u64 tid = 0;
    u32 access = 0;
    bool signalled = false;
    u32 lastError = 0;
    std::vector<std::string> findList;
    size_t findIndex = 0;
};

struct VFileInfo {
    std::string path;
    u64 size = 0;
    bool isDir = false;
    u32 attributes = 0x80;
    u64 timestamp = 0;
};

class Environment {
public:
    Environment();

    // File system
    std::string normalizePath(const std::string& p) const;
    std::string currentDir() const;
    void setCurrentDir(const std::string& p);
    bool fileExists(const std::string& path) const;
    bool isDirectory(const std::string& path) const;
    std::optional<std::vector<u8>> readFile(const std::string& path) const;
    bool writeFile(const std::string& path, const std::vector<u8>& data, bool append = false);
    bool deleteFile(const std::string& path);
    bool createDirectory(const std::string& path);
    bool removeDirectory(const std::string& path);
    std::vector<VFileInfo> listFiles() const;
    std::vector<std::string> findFiles(const std::string& path, const std::string& pattern,
                                       bool& ok) const;
    u64 fileSize(const std::string& path) const;
    void seedDefaultFilesystem(const std::string& samplePath, const std::vector<u8>& sampleData);

    // Registry
    bool regKeyExists(const std::string& key) const;
    bool regOpenKey(const std::string& basePath, const std::string& sub,
                    std::string& fullPath) const;
    bool regCreateKey(const std::string& basePath, const std::string& sub,
                      std::string& fullPath);
    bool regQueryValue(const std::string& key, const std::string& name, RegValue& out) const;
    bool regSetValue(const std::string& key, const std::string& name, const RegValue& val);
    bool regDeleteValue(const std::string& key, const std::string& name);
    bool regDeleteKey(const std::string& key);
    std::vector<std::string> regEnumKeys(const std::string& key) const;
    std::vector<std::pair<std::string, RegValue>> regEnumValues(const std::string& key) const;
    std::map<std::string, std::vector<std::pair<std::string, RegValue>>> registrySnapshot() const;
    void seedDefaultRegistry(const HostProfile& profile);

    // Handles
    u64 allocHandle(const HandleInfo& h);
    HandleInfo* getHandle(u64 handle);
    const HandleInfo* getHandle(u64 handle) const;
    void closeHandle(u64 handle);
    std::string describeHandle(u64 handle) const;
    std::map<u64, HandleInfo> handlesSnapshot() const;

    u32 lastError() const { return lastError_; }
    void setLastError(u32 e) { lastError_ = e; }

    u64 nextPid();
    u64 nextTid();
    void reset();

    mutable std::mutex mutex;

private:
    struct VFile {
        std::string display;
        std::vector<u8> data;
        bool isDir = false;
        u32 attributes = 0x80;
        u64 timestamp = 0;
    };

    std::map<std::string, VFile> files_; // normalized lowercase path
    std::map<std::string, RegValue> regValues_;
    std::set<std::string> regKeys_;
    std::string currentDir_ = "C:\\Users\\david\\Desktop";
    std::map<u64, HandleInfo> handles_;
    std::map<u64, std::string> closedDescriptions_;
    u64 nextHandle_ = 0x210;
    u32 lastError_ = 0;
    u64 pidCounter_ = 1000;
    u64 tidCounter_ = 2000;

    void addFile(const std::string& path, std::vector<u8> data);
    void addDir(const std::string& path);
};

} // namespace emu
