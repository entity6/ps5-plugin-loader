#include "padhook_internal.hpp"

namespace padhook
{

    using namespace detail;

    void set_logger(LogFn log)
    {
        g_log = log;
    }

    bool is_protected_title(const std::string& title)
    {
        return title.size() >= 4 && title.compare(0, 4, "PPSA") == 0;
    }

    Result inject(const Request& request)
    {
        if (request.pid <= 1)
        {
            logf(kError, "padhook: invalid pid %d", (int)request.pid);
            return Result::Failed;
        }
        if (request.timeout_s <= 0)
            return Result::Failed;

        if (g_installed.pid == request.pid && g_installed.path == request.game_path && g_installed.patched && stub_intact(request.pid, g_installed.code))
        {
            ManualPrx prx;

            if (!open_prx(request.source_path, prx))
            {
                restore_installed();
                return Result::Failed;
            }

            Result result = manual_load(request.pid, g_installed.context, prx, request.game_path, (int)(kArmWaitMs / 1000));

            if (result == Result::Loaded)
            {
                logf(kInfo, "padhook: %s is running in pid %d", request.game_path.c_str(), (int)request.pid);
                return result;
            }
            if (result == Result::Failed)
            {
                restore_installed();
                return result;
            }
            if (now_ms() - g_installed.armed_ms > (long)request.timeout_s * 1000L)
            {
                logf(kWarn,
                     "padhook: the game did not read the pad within %d s; "
                     "restoring the got",
                     request.timeout_s);
                restore_installed();
                return Result::Failed;
            }
            return Result::Pending;
        }

        if (g_installed.pid > 1)
            restore_installed();

        int staged = stage_prx(request);
        if (staged < 0)
            return Result::Failed;
        if (staged == 0)
            return Result::Pending;

        ModuleInfo pad;
        bool have_pad = find_module(request.pid, "libScePad.sprx", pad);
        if (!have_pad)
            logf(kWarn, "padhook: libScePad is not loaded in pid %d yet", (int)request.pid);

        ModuleInfo eboot;
        std::vector<ModuleInfo> modules;
        if (!collect_modules(request.pid, eboot, modules))
        {
            logf(kWarn, "padhook: the main module of pid %d is not readable yet", (int)request.pid);
            return Result::Pending;
        }

        logf(kInfo,
             "padhook: pid %d memory is readable (main module %#lx, %zu "
             "segment(s), %zu module(s) found)",
             (int)request.pid, (unsigned long)eboot.base, eboot.phdrs.size(), modules.size());

        ManualPrx prx;
        if (!open_prx(request.source_path, prx))
            return Result::Failed;

        intptr_t mmap_fn = resolve_by_name(request.pid, "sceKernelMmap");
        if (!mmap_fn)
        {
            logf(kWarn, "padhook: cannot resolve sceKernelMmap in libkernel");
            return Result::Pending;
        }

        logf(kInfo, "padhook: sceKernelMmap at %#lx, %zu bytes to map", (unsigned long)mmap_fn, prx.map_size);

        std::vector<Slot> slots;
        intptr_t pad_fn = 0;
        const char* pad_nid = nullptr;

        for (const char* candidate : kPadNids)
        {
            intptr_t fn = 0;
            if (have_pad)
                fn = kernel_dynlib_resolve(request.pid, pad.handle, candidate);
            if (!fn)
                fn = kernel_dynlib_resolve(request.pid, kSystemHandle, candidate);
            if (!fn)
                continue;

            if (!pad_fn)
            {
                pad_fn = fn;
                pad_nid = candidate;
            }
            if (collect_relocation_slots(request.pid, eboot, "the main module", candidate, slots))
            {
                pad_fn = fn;
                pad_nid = candidate;
                break;
            }
        }

        if (!pad_fn)
        {
            logf(kWarn, "padhook: cannot resolve any pad entry point in pid %d", (int)request.pid);
            return Result::Pending;
        }

        if (slots.empty())
        {
            logf(kWarn, "padhook: no relocation for a pad entry point in the main "
                        "module yet; matching the got slots by value");
            if (!collect_value_slots(request.pid, eboot, (uintptr_t)pad_fn, slots) && !scan_rw_slots(request.pid, eboot, "the main module", (uintptr_t)pad_fn, slots))
            {
                logf(kWarn, "padhook: no got slot for a pad entry point yet");
                return Result::Pending;
            }
        }

        logf(kInfo, "padhook: hooking %s (%#lx)", pad_nid, (unsigned long)pad_fn);

        uintptr_t code = 0;
        uintptr_t context = 0;
        uintptr_t code_page = 0;
        if (!find_scratch(request.pid, modules, code, context, code_page))
        {
            logf(kError, "padhook: no usable scratch page in pid %d", (int)request.pid);
            return Result::Failed;
        }

        if (!install_stub(request.pid, code, context, request.game_path, (uintptr_t)pad_fn, (uintptr_t)mmap_fn, prx.map_size))
            return Result::Failed;

        g_installed = Installed();
        g_installed.pid = request.pid;
        g_installed.path = request.game_path;
        g_installed.code = code;
        g_installed.context = context;
        g_installed.armed_ms = now_ms();
        g_installed.slots = slots;
        g_installed.patched = true;

        for (const Slot& slot : slots)
        {
            uint64_t value = (uint64_t)code;
            if (!proc_write(request.pid, slot.address, &value, sizeof(value)))
            {
                logf(kError, "padhook: cannot patch %#lx", (unsigned long)slot.address);
                restore_installed();
                return Result::Failed;
            }
        }

        uint64_t check = 0;
        if (!proc_read(request.pid, slots[0].address, &check, sizeof(check)) || check != (uint64_t)code)
        {
            logf(kError, "padhook: the got patch did not stick at %#lx", (unsigned long)slots[0].address);
            restore_installed();
            return Result::Failed;
        }

        logf(kInfo,
             "padhook: armed at %#lx (context %#lx, %d slot(s)); waiting for "
             "the game to read the pad",
             (unsigned long)code, (unsigned long)context, (int)slots.size());

        Result result = manual_load(request.pid, context, prx, request.game_path, (int)(kArmWaitMs / 1000));

        if (result == Result::Loaded)
        {
            logf(kInfo, "padhook: %s is running in pid %d", request.game_path.c_str(), (int)request.pid);
            return Result::Loaded;
        }
        if (result == Result::Pending)
        {
            logf(kWarn, "padhook: the game has not read the pad yet; the hook stays "
                        "armed for the next attempt");
            return Result::Pending;
        }

        logf(kError,
             "padhook: the manual load of %s failed (see the error above); "
             "restoring the got",
             request.game_path.c_str());
        restore_installed();
        return Result::Failed;
    }

}
