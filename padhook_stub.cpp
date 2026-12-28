#include "padhook_internal.hpp"

namespace padhook
{
    namespace detail
    {

        Installed g_installed;

        bool stub_intact(pid_t pid, uintptr_t code)
        {
            if (!code)
                return false;

            std::vector<uint8_t> now(kStubSize, 0);
            if (!proc_read(pid, code, now.data(), now.size()))
                return false;

            for (size_t i = 0; i < kStubSize; i++)
            {
                if (i >= kStubContextOffset && i < kStubContextOffset + 8)
                    continue;
                if (now[i] != kStub[i])
                    return false;
            }
            return true;
        }

        void restore_installed()
        {
            if (g_installed.pid > 1 && g_installed.patched)
            {
                for (const Slot& slot : g_installed.slots)
                {
                    uint64_t current = 0;
                    uint64_t value = (uint64_t)slot.value;

                    if (!proc_read(g_installed.pid, slot.address, &current, sizeof(current)) || current != (uint64_t)g_installed.code)
                    {
                        logf(padhook::kWarn,
                             "restore: %#lx no longer holds the stub, "
                             "leaving it alone",
                             (unsigned long)slot.address);
                        continue;
                    }
                    if (!proc_write(g_installed.pid, slot.address, &value, sizeof(value)))
                        logf(padhook::kWarn, "restore: cannot write %#lx back", (unsigned long)slot.address);
                }
                logf(padhook::kInfo, "restore: %d got slot(s) of pid %d restored", (int)g_installed.slots.size(), (int)g_installed.pid);
            }
            g_installed = Installed();
        }

        bool install_stub(pid_t pid, uintptr_t code, uintptr_t context, const std::string& game_path, uintptr_t pad_fn, uintptr_t mmap_fn, uint64_t map_size)
        {
            if (game_path.size() + 1 > kContextPathMax)
            {
                logf(padhook::kError, "install: the path is too long (%d bytes)", (int)game_path.size());
                return false;
            }

            std::vector<uint8_t> block(kContextSize, 0);
            uint64_t value = (uint64_t)pad_fn;
            memcpy(block.data() + kContextPadFn, &value, sizeof(value));
            value = (uint64_t)mmap_fn;
            memcpy(block.data() + kContextMmapFn, &value, sizeof(value));
            memcpy(block.data() + kContextMapSize, &map_size, sizeof(map_size));
            memcpy(block.data() + kContextPath, game_path.c_str(), game_path.size());

            if (!proc_write(pid, context, block.data(), block.size()))
                return false;

            std::vector<uint8_t> stub(kStub, kStub + kStubSize);
            uint64_t address = (uint64_t)context;
            memcpy(stub.data() + kStubContextOffset, &address, sizeof(address));
            if (!proc_write(pid, code, stub.data(), stub.size()))
                return false;

            std::vector<uint8_t> verify(stub.size(), 0);
            if (!proc_read(pid, code, verify.data(), verify.size()) || memcmp(verify.data(), stub.data(), stub.size()) != 0)
            {
                logf(padhook::kError, "install: the stub did not survive the write");
                return false;
            }
            return true;
        }

        bool wait_for_state(pid_t pid, uintptr_t context, const uint32_t* wanted, size_t count, long deadline, uint32_t& state)
        {
            for (;;)
            {
                if (!proc_read(pid, context + kContextState, &state, sizeof(state)))
                    return false;
                for (size_t i = 0; i < count; i++)
                    if (state == wanted[i])
                        return true;
                if (now_ms() >= deadline)
                    return false;
                usleep(10000);
            }
        }

    }
}
