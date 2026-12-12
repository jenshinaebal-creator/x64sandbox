#pragma once

#include "common/types.h"

#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace emu {

constexpr u64 PAGE_SHIFT = 12;
constexpr u64 PAGE_SIZE  = 1ull << PAGE_SHIFT;
constexpr u64 PAGE_MASK  = ~(PAGE_SIZE - 1);

enum MemPerm : u8 {
    PERM_NONE  = 0,
    PERM_READ  = 1,
    PERM_WRITE = 2,
    PERM_EXEC  = 4,
    PERM_RW    = PERM_READ | PERM_WRITE,
    PERM_RX    = PERM_READ | PERM_EXEC,
    PERM_RWX   = PERM_READ | PERM_WRITE | PERM_EXEC,
};

struct Page {
    std::unique_ptr<u8[]> data;
    u8 perm = PERM_RW;
};

// Sparse paged guest memory. Not internally synchronised: the machine's
// execution thread owns it, the GUI receives snapshots.
class Memory {
public:
    Memory();
    Memory(const Memory&) = delete;
    Memory& operator=(const Memory&) = delete;

    // Maps at page granularity; zero fills newly created pages only.
    bool map(u64 addr, u64 size, u8 perm, bool zero = true);
    bool unmap(u64 addr, u64 size);
    bool protect(u64 addr, u64 size, u8 perm);
    bool is_mapped(u64 addr) const { return find_page(addr) != nullptr; }
    u8   perm_at(u64 addr) const;

    bool read(u64 addr, void* out, size_t n) const;
    bool write(u64 addr, const void* in, size_t n);

    template <typename T> bool read(u64 addr, T& out) const
    {
        return read(addr, &out, sizeof(T));
    }
    template <typename T> bool write(u64 addr, const T& in)
    {
        return write(addr, &in, sizeof(T));
    }
    template <typename T> std::optional<T> read(u64 addr) const
    {
        T v{};
        if (!read(addr, &v, sizeof(T))) return std::nullopt;
        return v;
    }

    bool zero(u64 addr, size_t n);

    // Allocates `size` bytes of zeroed memory somewhere in [lo, hi).
    std::optional<u64> alloc(u64 size, u64 lo, u64 hi, u8 perm);
    // Allocates at a fixed address if free.
    bool alloc_at(u64 addr, u64 size, u8 perm);

    std::vector<std::pair<u64, u64>> regions() const; // sorted (start, size)
    std::vector<std::pair<u64, u8>>   pages() const;

    // Writes a flat image + JSON sidecar index: returns bytes written.
    bool dump_flat(const std::string& binPath, std::string* err = nullptr) const;

    u64 bytes_allocated() const { return pageCount_ * PAGE_SIZE; }
    void set_alloc_hint(u64 hint) { allocHint_ = hint; }
    void reset() { pages_.clear(); pageCount_ = 0; allocHint_ = 0x0000000100000000ull; }

private:
    Page*       find_page(u64 addr);
    const Page* find_page(u64 addr) const;
    Page&       get_or_create(u64 pageNo, u8 perm, bool zero);

    std::unordered_map<u64, Page> pages_;
    u64 pageCount_ = 0;
    u64 allocHint_ = 0x0000000100000000ull;
};

} // namespace emu
