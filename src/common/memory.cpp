#include "common/memory.h"

#include <algorithm>
#include <fstream>
#include <map>

namespace emu {

Memory::Memory() = default;

Page* Memory::find_page(u64 addr)
{
    auto it = pages_.find(addr & PAGE_MASK);
    return it == pages_.end() ? nullptr : &it->second;
}

const Page* Memory::find_page(u64 addr) const
{
    auto it = pages_.find(addr & PAGE_MASK);
    return it == pages_.end() ? nullptr : &it->second;
}

u8 Memory::perm_at(u64 addr) const
{
    if (const Page* p = find_page(addr)) return p->perm;
    return PERM_NONE;
}

Page& Memory::get_or_create(u64 pageNo, u8 perm, bool zero)
{
    auto it = pages_.find(pageNo);
    if (it != pages_.end()) return it->second;
    Page p;
    p.data = std::make_unique<u8[]>(PAGE_SIZE);
    if (zero) std::memset(p.data.get(), 0, PAGE_SIZE);
    p.perm = perm;
    pageCount_++;
    return pages_.emplace(pageNo, std::move(p)).first->second;
}

bool Memory::map(u64 addr, u64 size, u8 perm, bool zero)
{
    (void)zero; // newly created pages are zero-initialised; overlays keep bytes
    if (size == 0) return true;
    u64 begin = addr & PAGE_MASK;
    u64 end   = (addr + size + PAGE_SIZE - 1) & PAGE_MASK;
    if (end < begin) return false;
    for (u64 p = begin; p < end; p += PAGE_SIZE) {
        auto it = pages_.find(p);
        if (it == pages_.end()) {
            get_or_create(p, perm, true);
        } else {
            // Existing bytes belong to an earlier mapping; overlays must not
            // erase them. The header is page-shared with the first section.
            it->second.perm = perm;
        }
    }
    return true;
}

bool Memory::unmap(u64 addr, u64 size)
{
    u64 begin = addr & PAGE_MASK;
    u64 end   = (addr + size + PAGE_SIZE - 1) & PAGE_MASK;
    for (u64 p = begin; p < end; p += PAGE_SIZE) {
        auto it = pages_.find(p);
        if (it != pages_.end()) {
            pages_.erase(it);
            pageCount_--;
        }
    }
    return true;
}

bool Memory::protect(u64 addr, u64 size, u8 perm)
{
    u64 begin = addr & PAGE_MASK;
    u64 end   = (addr + size + PAGE_SIZE - 1) & PAGE_MASK;
    for (u64 p = begin; p < end; p += PAGE_SIZE) {
        auto it = pages_.find(p);
        if (it != pages_.end()) it->second.perm = perm;
    }
    return true;
}

bool Memory::read(u64 addr, void* out, size_t n) const
{
    u8* dst = (u8*)out;
    while (n) {
        const Page* p = find_page(addr);
        if (!p || !(p->perm & PERM_READ)) return false;
        u64 off = addr & (PAGE_SIZE - 1);
        size_t chunk = (size_t)std::min<u64>(n, PAGE_SIZE - off);
        std::memcpy(dst, p->data.get() + off, chunk);
        dst += chunk;
        addr += chunk;
        n -= chunk;
    }
    return true;
}

bool Memory::write(u64 addr, const void* in, size_t n)
{
    const u8* src = (const u8*)in;
    while (n) {
        Page* p = find_page(addr);
        if (!p || !(p->perm & PERM_WRITE)) return false;
        u64 off = addr & (PAGE_SIZE - 1);
        size_t chunk = (size_t)std::min<u64>(n, PAGE_SIZE - off);
        std::memcpy(p->data.get() + off, src, chunk);
        src += chunk;
        addr += chunk;
        n -= chunk;
    }
    return true;
}

bool Memory::zero(u64 addr, size_t n)
{
    static const u8 z[4096] = {};
    while (n) {
        size_t chunk = std::min<size_t>(n, sizeof(z));
        if (!write(addr, z, chunk)) return false;
        addr += chunk;
        n -= chunk;
    }
    return true;
}

std::optional<u64> Memory::alloc(u64 size, u64 lo, u64 hi, u8 perm)
{
    if (size == 0) size = PAGE_SIZE;
    u64 rounded = (size + PAGE_SIZE - 1) & PAGE_MASK;
    u64 p = (std::max(lo, allocHint_) + PAGE_SIZE - 1) & PAGE_MASK;
    while (p + rounded <= hi) {
        bool conflict = false;
        for (u64 q = p; q < p + rounded; q += PAGE_SIZE) {
            if (pages_.count(q)) { conflict = true; break; }
        }
        if (!conflict) {
            map(p, rounded, perm);
            allocHint_ = p + rounded;
            return p;
        }
        p += rounded;
    }
    return std::nullopt;
}

bool Memory::alloc_at(u64 addr, u64 size, u8 perm)
{
    u64 begin = addr & PAGE_MASK;
    u64 end   = (addr + size + PAGE_SIZE - 1) & PAGE_MASK;
    for (u64 p = begin; p < end; p += PAGE_SIZE)
        if (pages_.count(p)) return false;
    map(addr, size, perm);
    return true;
}

std::vector<std::pair<u64, u64>> Memory::regions() const
{
    std::vector<u64> starts;
    starts.reserve(pages_.size());
    for (auto& kv : pages_) starts.push_back(kv.first);
    std::sort(starts.begin(), starts.end());

    std::vector<std::pair<u64, u64>> out;
    for (size_t i = 0; i < starts.size();) {
        size_t j = i + 1;
        while (j < starts.size() && starts[j] == starts[j - 1] + PAGE_SIZE) j++;
        out.emplace_back(starts[i], (j - i) * PAGE_SIZE);
        i = j;
    }
    return out;
}

std::vector<std::pair<u64, u8>> Memory::pages() const
{
    std::vector<std::pair<u64, u8>> out;
    out.reserve(pages_.size());
    for (auto& kv : pages_) out.emplace_back(kv.first, kv.second.perm);
    std::sort(out.begin(), out.end());
    return out;
}

bool Memory::dump_flat(const std::string& binPath, std::string* err) const
{
    std::ofstream f(binPath, std::ios::binary);
    if (!f) {
        if (err) *err = "cannot open " + binPath;
        return false;
    }
    auto rs = regions();
    u64 total = 0;
    for (auto& r : rs) total += r.second;

    f.write("X64SBX01", 8);
    u64 count = rs.size();
    f.write((const char*)&count, 8);
    for (auto& r : rs) {
        f.write((const char*)&r.first, 8);
        f.write((const char*)&r.second, 8);
    }
    for (auto& r : rs) {
        for (u64 off = 0; off < r.second; off += PAGE_SIZE) {
            const Page* p = find_page(r.first + off);
            static const u8 zeros[PAGE_SIZE] = {};
            f.write((const char*)(p ? p->data.get() : zeros), PAGE_SIZE);
        }
    }
    f.flush();
    if (!f) {
        if (err) *err = "write failed";
        return false;
    }

    std::ofstream idx(binPath + ".json");
    if (idx) {
        idx << "{\n  \"image\": \"" << binPath << "\",\n  \"header\": \"X64SBX01\",\n";
        idx << "  \"total_bytes\": " << total << ",\n  \"regions\": [\n";
        for (size_t i = 0; i < rs.size(); i++) {
            idx << "    {\"address\": \"0x" << std::hex << rs[i].first
                << "\", \"size\": " << std::dec << rs[i].second << "}"
                << (i + 1 < rs.size() ? "," : "") << "\n";
        }
        idx << "  ]\n}\n";
    }
    return true;
}

} // namespace emu
