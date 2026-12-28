#include "padhook_internal.hpp"

namespace padhook
{
    namespace detail
    {

        padhook::LogFn g_log = nullptr;

        __attribute__((format(printf, 2, 3))) void logf(int severity, const char* fmt, ...)
        {
            char message[1024];
            va_list args;

            va_start(args, fmt);
            vsnprintf(message, sizeof(message), fmt, args);
            va_end(args);
            if (g_log)
                g_log(severity, message);
        }

        long now_ms()
        {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
        }

        uintptr_t align_down(uintptr_t value, uintptr_t alignment)
        {
            return value & ~(alignment - 1);
        }

        uintptr_t align_up(uintptr_t value, uintptr_t alignment)
        {
            return align_down(value + alignment - 1, alignment);
        }

        uint32_t reloc_symbol(uint64_t info)
        {
            return (uint32_t)(info >> 32);
        }

        uint32_t reloc_type(uint64_t info)
        {
            return (uint32_t)(info & 0xffffffffu);
        }

        constexpr uint64_t kPtePresent = 0x1;
        constexpr uint64_t kPteLarge = 0x80;
        constexpr uint64_t kPhysMask = 0x000ffffffffff000ull;

        constexpr uint64_t kMdbgAuthid = 0x4800000000000006ull;
        constexpr long kMdbgSyscall = 573;
        constexpr uint64_t kMdbgRead = 0x12;
        constexpr uint64_t kMdbgWrite = 0x13;

        struct DbgArg1
        {
            uint32_t type;
            uint32_t pad0;
            uint64_t cmd;
            uint8_t pad[0x10];
        };

        struct DbgIoArg
        {
            int32_t pid;
            uint32_t pad0;
            uint64_t src;
            uint64_t dst;
            uint64_t length;
            uint8_t pad[0x20];
        };

        struct DbgArg3
        {
            int64_t err;
            uint64_t length;
            uint8_t pad[0x10];
        };

        static_assert(sizeof(DbgArg1) == 0x20, "mdbg arg1 must be 0x20 bytes");
        static_assert(sizeof(DbgIoArg) == 0x40, "mdbg arg2 must be 0x40 bytes");
        static_assert(sizeof(DbgArg3) == 0x20, "mdbg arg3 must be 0x20 bytes");

        bool mdbg_copy(pid_t pid, uintptr_t address, void* buffer, size_t length, bool write)
        {
            DbgArg1 arg1 = {};
            DbgIoArg arg2 = {};
            DbgArg3 arg3 = {};
            pid_t self = getpid();
            uint64_t authid = kernel_get_ucred_authid(self);

            arg1.type = 1;
            arg1.cmd = write ? kMdbgWrite : kMdbgRead;
            arg2.pid = (int32_t)pid;
            arg2.src = address;
            arg2.dst = (uint64_t)(uintptr_t)buffer;
            arg2.length = length;

            kernel_set_ucred_authid(self, kMdbgAuthid);
            long rc = __crt_syscall(kMdbgSyscall, &arg1, &arg2, &arg3);
            kernel_set_ucred_authid(self, authid);

            if (rc == 0 && arg3.length == length)
                return true;

            static int reported;
            if (reported < 4)
            {
                reported++;
                logf(padhook::kWarn, "mdbg %s at %#lx: rc=%ld err=%lld len=%llu/%zu (pid %d)", write ? "write" : "read", (unsigned long)address, rc, (long long)arg3.err, (unsigned long long)arg3.length, length, (int)pid);
            }
            return false;
        }

        struct Dmap
        {
            pid_t pid = -1;
            uint64_t cr3 = 0;
            uint64_t dmap = 0;
            bool ready = false;
        };

        Dmap g_dmap;

        off_t pmap_offset()
        {
            off_t offset = KERNEL_OFFSET_VMSPACE_VM_PMAP;
            if (offset)
                return offset;

            uint32_t fw = kernel_get_fw_version();
            uint32_t major = fw > 0xffff ? fw >> 16 : fw;
            if (major >= 0x600)
                return 0x2e8;
            if (major >= 0x300)
                return 0x2e0;
            return 0x2c0;
        }

        bool dmap_open(pid_t pid, Dmap& out)
        {
            uint64_t vmspace = 0;
            uint64_t pair[2] = {0, 0};

            out = Dmap();
            out.pid = pid;

            intptr_t proc = kernel_get_proc(pid);
            if (!proc)
            {
                logf(padhook::kWarn, "kdirect: pid %d has no proc entry", (int)pid);
                return false;
            }
            if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace, sizeof(vmspace)) != 0 || !vmspace)
            {
                logf(padhook::kWarn, "kdirect: pid %d has no readable vmspace", (int)pid);
                return false;
            }
            if (kernel_copyout((intptr_t)(vmspace + pmap_offset() + 0x20), pair, sizeof(pair)) != 0 || !pair[1])
            {
                logf(padhook::kWarn, "kdirect: pid %d has no readable pmap", (int)pid);
                return false;
            }

            out.cr3 = pair[1];
            out.dmap = pair[0] - pair[1];
            out.ready = true;
            logf(padhook::kInfo, "kdirect: pid %d cr3=%#llx dmap=%#llx (sdk %#lx, fw %#x)", (int)pid, (unsigned long long)out.cr3, (unsigned long long)out.dmap, (unsigned long)KERNEL_ADDRESS_DMAP_BASE, (unsigned)kernel_get_fw_version());
            return true;
        }

        bool dmap_translate(const Dmap& ctx, uintptr_t address, uint64_t& phys, uint64_t& limit, uint64_t* leaf = nullptr)
        {
            uint64_t table = ctx.cr3;

            for (int level = 39; level >= 12; level -= 9)
            {
                uint64_t index = (address >> level) & 0x1ff;
                uint64_t entry = 0;
                intptr_t where = (intptr_t)(ctx.dmap + table + index * 8);

                if (kernel_copyout(where, &entry, sizeof(entry)) != 0)
                {
                    static int reported;
                    if (reported++ < 4)
                        logf(padhook::kWarn, "kdirect: cannot read the level-%d entry for %#lx", level, (unsigned long)address);
                    return false;
                }
                if (!(entry & kPtePresent))
                {
                    static int reported;
                    if (reported++ < 4)
                        logf(padhook::kWarn, "kdirect: %#lx is not mapped (level %d, entry %#llx)", (unsigned long)address, level, (unsigned long long)entry);
                    return false;
                }
                if ((entry & kPteLarge) || level == 12)
                {
                    uint64_t offset = (1ull << level) - 1;
                    phys = (entry & kPhysMask) | (address & offset);
                    limit = (phys | offset) + 1;
                    if (leaf)
                        *leaf = entry;
                    return true;
                }
                table = entry & kPhysMask;
            }
            return false;
        }

        bool dmap_copy(const Dmap& ctx, uintptr_t address, void* buffer, size_t length, bool write)
        {
            uint8_t* bytes = (uint8_t*)buffer;
            constexpr size_t kChunkMax = 0x4000;

            while (length)
            {
                uint64_t phys = 0;
                uint64_t limit = 0;

                if (!dmap_translate(ctx, address, phys, limit))
                    return false;

                size_t chunk = (size_t)(limit - phys);
                if (chunk > kChunkMax)
                    chunk = kChunkMax;
                if (chunk > length)
                    chunk = length;
                if (chunk == 0)
                    return false;

                intptr_t where = (intptr_t)(ctx.dmap + phys);
                int rc = write ? kernel_copyin(bytes, where, chunk) : kernel_copyout(where, bytes, chunk);

                if (rc != 0)
                {
                    logf(padhook::kWarn,
                         "kdirect: %s of %zu bytes at %#lx (phys %#llx) "
                         "failed (rc=%d)",
                         write ? "write" : "read", chunk, (unsigned long)address, (unsigned long long)phys, rc);
                    return false;
                }
                address += chunk;
                bytes += chunk;
                length -= chunk;
            }
            return true;
        }

        bool dmap_read_write(pid_t pid, uintptr_t address, void* buffer, size_t length, bool write)
        {
            bool cached = g_dmap.pid == pid && g_dmap.ready;

            if (cached || dmap_open(pid, g_dmap))
            {
                if (dmap_copy(g_dmap, address, buffer, length, write))
                    return true;
                if (cached && dmap_open(pid, g_dmap) && dmap_copy(g_dmap, address, buffer, length, write))
                    return true;
            }

            if (mdbg_copy(pid, address, buffer, length, write))
            {
                static bool noted;
                if (!noted)
                {
                    noted = true;
                    logf(padhook::kInfo, "memory: mdbg is serving pid %d (the direct map did not)", (int)pid);
                }
                return true;
            }
            return false;
        }

        bool proc_read(pid_t pid, uintptr_t address, void* buffer, size_t length)
        {
            if (length == 0)
                return true;
            return dmap_read_write(pid, address, buffer, length, false);
        }

        bool proc_write(pid_t pid, uintptr_t address, const void* buffer, size_t length)
        {
            if (length == 0)
                return true;
            return dmap_read_write(pid, address, const_cast<void*>(buffer), length, true);
        }

        bool page_permissions(pid_t pid, uintptr_t address, bool& writable, bool& executable)
        {
            uint64_t phys = 0;
            uint64_t limit = 0;
            uint64_t leaf = 0;
            bool cached = g_dmap.pid == pid && g_dmap.ready;

            if (!cached && !dmap_open(pid, g_dmap))
                return false;
            if (!dmap_translate(g_dmap, address, phys, limit, &leaf))
            {
                if (!cached || !dmap_open(pid, g_dmap) || !dmap_translate(g_dmap, address, phys, limit, &leaf))
                    return false;
            }
            writable = (leaf & 0x2) != 0;
            executable = (leaf & 0x8000000000000000ull) == 0;
            return true;
        }

        bool mapping_at(pid_t pid, uintptr_t address, unsigned char wanted_prot, uintptr_t& start, uintptr_t& end)
        {
            unsigned long entry = kernel_get_vmem_entry(pid, (unsigned long)address);
            unsigned long s = 0;
            unsigned long e = 0;
            unsigned char prot = 0;

            if (!entry)
                return false;
            if (kernel_copyout((intptr_t)(entry + 0x20), &s, sizeof(s)) != 0 || kernel_copyout((intptr_t)(entry + 0x28), &e, sizeof(e)) != 0 || kernel_copyout((intptr_t)(entry + 0x64), &prot, sizeof(prot)) != 0)
                return false;
            if (!(prot & wanted_prot) || e <= s || s > address || address >= e)
                return false;

            start = (uintptr_t)s;
            end = (uintptr_t)e;
            return true;
        }

        bool read_blob(pid_t pid, uintptr_t address, size_t length, std::vector<uint8_t>& out)
        {
            out.assign(length, 0);
            if (length == 0)
                return true;
            return proc_read(pid, address, out.data(), length);
        }

        bool is_kernel_pointer(uintptr_t address)
        {
            return (address & 0xffff000000000000ull) != 0;
        }

        bool read_any(pid_t pid, uintptr_t address, size_t length, std::vector<uint8_t>& out)
        {
            constexpr size_t kKernelChunk = 0x4000;

            out.assign(length, 0);
            if (length == 0)
                return true;
            if (!is_kernel_pointer(address))
                return proc_read(pid, address, out.data(), length);

            size_t done = 0;
            while (done < length)
            {
                size_t chunk = length - done;
                if (chunk > kKernelChunk)
                    chunk = kKernelChunk;
                if (kernel_copyout((intptr_t)(address + done), out.data() + done, chunk) != 0)
                    return false;
                done += chunk;
            }
            return true;
        }

    }
}
