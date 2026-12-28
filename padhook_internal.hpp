#pragma once

#include "padhook.hpp"

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <ps5/kernel.h>

extern "C" {
long __crt_syscall(long sysno, ...);
extern intptr_t KERNEL_ADDRESS_DMAP_BASE;
unsigned long kernel_get_vmem_entry(int pid, unsigned long addr);
}

namespace padhook
{
    namespace detail
    {

        constexpr const char* kPadNids[] = {
            "YndgXqQVV7c",
            "q1cHNfGycLI",
            "Uq6LgTJEmQs",
            "gjP9-KQzoUk",
        };

        constexpr uint32_t kLibkernelHandle = 0x1;
        constexpr uint32_t kSystemHandle = 0x2001;

        constexpr size_t kPageSize = 0x1000;
        constexpr size_t kMaxRelocations = 16384;
        constexpr size_t kMaxSymbols = 262144;
        constexpr size_t kMaxScanBytes = 16u * 1024u * 1024u;
        constexpr size_t kMaxSlots = 4;
        constexpr size_t kMaxModules = 8;
        constexpr long kArmWaitMs = 2000;

        constexpr size_t kContextSize = 0x130;
        constexpr size_t kContextPadFn = 0x00;
        constexpr size_t kContextMmapFn = 0x08;
        constexpr size_t kContextModuleStart = 0x10;
        constexpr size_t kContextEntryFn = 0x18;
        constexpr size_t kContextMapSize = 0x20;
        constexpr size_t kContextPath = 0x28;
        constexpr size_t kContextMapBase = 0x120;
        constexpr size_t kContextState = 0x128;
        constexpr size_t kContextEntryRet = 0x12c;
        constexpr size_t kContextPathMax = kContextMapBase - kContextPath;

        const uint8_t kStub[] = {
            0x9c, 0x41, 0x56, 0x41, 0x57, 0x50, 0x51, 0x52, 0x56, 0x57, 0x53, 0x55, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55, 0x48, 0x83, 0xec, 0x08, 0x49, 0xbf, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x49, 0x89, 0xfc, 0x49, 0x89, 0xf5, 0x49, 0x8b, 0x07, 0xff, 0xd0, 0x41, 0x89, 0xc6, 0x85, 0xc0, 0x0f, 0x85, 0xc1, 0x00, 0x00, 0x00, 0x41, 0x8b, 0x87, 0x28, 0x01, 0x00, 0x00, 0x85, 0xc0, 0x74, 0x0e, 0x83, 0xf8, 0x02, 0x0f, 0x84, 0x82, 0x00, 0x00, 0x00, 0xe9, 0xa8, 0x00, 0x00, 0x00, 0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x31, 0xff, 0x49, 0x8b, 0x77, 0x20, 0xba, 0x03, 0x00, 0x00, 0x00, 0xb9, 0x02, 0x10, 0x00, 0x00, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x48, 0x83, 0xec, 0x10, 0x49, 0x8d, 0x87, 0x20, 0x01, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0x49, 0x8b, 0x47, 0x08, 0xff, 0xd0, 0x48, 0x83, 0xc4, 0x10, 0x85, 0xc0, 0x75, 0x25, 0x49, 0x8b, 0x87, 0x20, 0x01, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x19, 0x48, 0x89, 0xc7, 0x31, 0xc0, 0x49, 0x8b, 0x4f, 0x20, 0xfc, 0xf3, 0xaa, 0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x42, 0x48, 0x63, 0xc0, 0x49, 0x89, 0x87, 0x20, 0x01, 0x00, 0x00, 0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xeb, 0x2b, 0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x31, 0xff, 0x31, 0xf6, 0x49, 0x8b, 0x57, 0x10, 0x49, 0x8b, 0x47, 0x18, 0xff, 0xd0, 0x41, 0x89, 0x87, 0x2c, 0x01, 0x00, 0x00, 0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0x41, 0x5d, 0x41, 0x5c, 0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58, 0x5d, 0x5b, 0x5f, 0x5e, 0x5a, 0x59, 0x58, 0x41, 0x5f, 0x44, 0x89, 0xf0, 0x41, 0x5e, 0x9d, 0xc3,
        };
        constexpr size_t kStubSize = sizeof(kStub);
        constexpr size_t kStubContextOffset = 0x1e;

#ifndef DT_NULL
#define DT_NULL 0
#endif
#ifndef DT_PLTRELSZ
#define DT_PLTRELSZ 2
#endif
#ifndef DT_HASH
#define DT_HASH 4
#endif
#ifndef DT_STRTAB
#define DT_STRTAB 5
#endif
#ifndef DT_SYMTAB
#define DT_SYMTAB 6
#endif
#ifndef DT_RELA
#define DT_RELA 7
#endif
#ifndef DT_RELASZ
#define DT_RELASZ 8
#endif
#ifndef DT_STRSZ
#define DT_STRSZ 10
#endif
#ifndef DT_SYMENT
#define DT_SYMENT 11
#endif
#ifndef DT_JMPREL
#define DT_JMPREL 23
#endif
#ifndef DT_NEEDED
#define DT_NEEDED 1
#endif
#ifndef DT_RELAENT
#define DT_RELAENT 9
#endif
#ifndef DT_INIT
#define DT_INIT 12
#endif
#ifndef DT_PLTREL
#define DT_PLTREL 20
#endif

        constexpr int64_t kDtGnuHash = 0x6ffffef5;
        constexpr uint32_t kRelTypeAbs64 = 1;
        constexpr uint32_t kRelTypeGlobDat = 6;
        constexpr uint32_t kRelTypeJumpSlot = 7;
        constexpr uint32_t kRelTypeRelative = 8;

        extern LogFn g_log;

        __attribute__((format(printf, 2, 3))) void logf(int severity, const char* fmt, ...);

        long now_ms();
        uintptr_t align_down(uintptr_t value, uintptr_t alignment);
        uintptr_t align_up(uintptr_t value, uintptr_t alignment);
        uint32_t reloc_symbol(uint64_t info);
        uint32_t reloc_type(uint64_t info);

        bool proc_read(pid_t pid, uintptr_t address, void* buffer, size_t length);
        bool proc_write(pid_t pid, uintptr_t address, const void* buffer, size_t length);
        bool page_permissions(pid_t pid, uintptr_t address, bool& writable, bool& executable);
        bool mapping_at(pid_t pid, uintptr_t address, unsigned char wanted_prot, uintptr_t& start, uintptr_t& end);
        bool read_blob(pid_t pid, uintptr_t address, size_t length, std::vector<uint8_t>& out);
        bool is_kernel_pointer(uintptr_t address);
        bool read_any(pid_t pid, uintptr_t address, size_t length, std::vector<uint8_t>& out);

        struct ModuleInfo
        {
            uint32_t handle = 0;
            uintptr_t base = 0;
            uintptr_t mapsize = 0;
            uintptr_t textsize = 0;
            uintptr_t database = 0;
            uintptr_t datasize = 0;
            uintptr_t entry = 0;
            uintptr_t pltgot = 0;
            uintptr_t dynsec = 0;
            std::vector<Elf64_Phdr> phdrs;
        };

        struct Slot
        {
            uintptr_t address = 0;
            uintptr_t value = 0;
        };

        bool find_module(pid_t pid, const char* name, ModuleInfo& out);
        bool find_eboot_module(pid_t pid, ModuleInfo& out);
        bool collect_relocation_slots(pid_t pid, const ModuleInfo& module, const char* label, const char* nid, std::vector<Slot>& slots);
        bool scan_rw_slots(pid_t pid, const ModuleInfo& module, const char* label, uintptr_t needle, std::vector<Slot>& slots);
        bool collect_value_slots(pid_t pid, const ModuleInfo& module, uintptr_t needle, std::vector<Slot>& slots);
        bool collect_modules(pid_t pid, ModuleInfo& eboot, std::vector<ModuleInfo>& out);
        bool find_scratch(pid_t pid, const std::vector<ModuleInfo>& modules, uintptr_t& code, uintptr_t& context, uintptr_t& code_page);
        intptr_t resolve_by_name(pid_t pid, const char* name);
        uint32_t dynlib_handle_any(pid_t pid, const char* name);

        int stage_prx(const padhook::Request& request);

        struct Installed
        {
            pid_t pid = -1;
            std::string path;
            uintptr_t code = 0;
            uintptr_t context = 0;
            long armed_ms = 0;
            std::vector<Slot> slots;
            bool patched = false;
        };

        extern Installed g_installed;

        bool stub_intact(pid_t pid, uintptr_t code);
        void restore_installed();
        bool install_stub(pid_t pid, uintptr_t code, uintptr_t context, const std::string& game_path, uintptr_t pad_fn, uintptr_t mmap_fn, uint64_t map_size);
        bool wait_for_state(pid_t pid, uintptr_t context, const uint32_t* wanted, size_t count, long deadline, uint32_t& state);

        struct ManualPrx
        {
            std::vector<uint8_t> file;
            std::vector<Elf64_Phdr> phdrs;
            size_t map_size = 0;
            uint64_t init = 0;
            uint64_t dynamic_va = 0;
            size_t dynamic_size = 0;
        };

        bool open_prx(const std::string& path, ManualPrx& prx);
        padhook::Result manual_load(pid_t pid, uintptr_t context, const ManualPrx& prx, const std::string& path, int seconds);

    }
}
