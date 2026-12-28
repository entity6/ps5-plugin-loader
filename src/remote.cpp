#include "remote.hpp"
#include "process.hpp"

int call_ptrace(int request, pid_t pid, caddr_t addr, int data)
{
    pid_t self = getpid();
    static int warned = 0;
    uint64_t saved = kernel_get_ucred_authid(self);

    if (!saved)
    {
        if (!warned)
        {
            warned = 1;
            logf("own authid read as 0 (read failed); using debugger identity");
        }
        saved = kAuthidDebugger;
    }

    kernel_set_ucred_authid(self, kAuthidDebugger);
    int rc = (int)syscall(SYS_ptrace, request, pid, addr, data);
    int saved_errno = errno;
    kernel_set_ucred_authid(self, saved);
    errno = saved_errno;
    return rc;
}

int wait_for_stop(pid_t pid, int* status, int timeout_ms)
{
    for (int waited = 0;; waited += 10)
    {
        pid_t rc = waitpid(pid, status, WNOHANG);

        if (rc == pid)
            return 1;
        if (rc < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (waited >= timeout_ms)
            return 0;
        usleep(10000);
    }
}

int remote_attach(pid_t pid)
{
    if (pid <= 1)
        return -1;

    for (int attempt = 0; attempt < 3; attempt++)
    {
        if (call_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
        {
            int attach_errno = errno;
            logf("attach: PT_ATTACH refused (errno %d) attempt %d", attach_errno, attempt + 1);
            if (attach_errno == ESRCH)
                return -1;
            usleep(300000);
            continue;
        }

        int status = 0;
        int stopped = wait_for_stop(pid, &status, 2000);
        int wait_errno = errno;

        if (stopped > 0)
        {
            struct reg regs;
            if (call_ptrace(PT_GETREGS, pid, (caddr_t)&regs, 0) == 0)
            {
                logf("attach: stopped (status %#x, signal %d), rip=%#llx rsp=%#llx", status, WSTOPSIG(status), (unsigned long long)regs.r_rip, (unsigned long long)regs.r_rsp);
                return 0;
            }
            logf("attach: stop did not answer registers (status %#x)", status);
        }
        else
        {
            logf("attach: no stop within 2000 ms (wait=%d status=%#x errno=%d)", stopped, status, wait_errno);
        }

        call_ptrace(PT_DETACH, pid, nullptr, 0);
        if (stopped < 0 && wait_errno == ESRCH)
            return -1;
        usleep(300000);
    }
    return -1;
}

struct DetachJob
{
    pid_t pid;
    volatile int done;
    volatile int rc;
};

void* detach_worker(void* raw)
{
    DetachJob* job = (DetachJob*)raw;
    int old_state = 0;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_state);
    job->rc = call_ptrace(PT_DETACH, job->pid, nullptr, 0);
    job->done = 1;
    pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, nullptr);
    return nullptr;
}

int remote_detach(pid_t pid)
{
    if (!process_is_alive(pid))
    {
        logf_sev(LogSeverity::Warn, "detach: pid %d is already gone", pid);
        return -1;
    }

    DetachJob job = {pid, 0, -1};
    pthread_t thread;

    if (pthread_create(&thread, nullptr, detach_worker, &job) != 0)
        return call_ptrace(PT_DETACH, pid, nullptr, 0);

    for (long waited = 0; !job.done && waited < 3000; waited += 10)
        usleep(10000);

    if (!job.done)
    {
        logf_sev(LogSeverity::Warn,
                 "detach: PT_DETACH on pid %d did not "
                 "finish within 3000 ms; giving up",
                 pid);
        pthread_cancel(thread);
        pthread_join(thread, nullptr);
        return -1;
    }

    pthread_join(thread, nullptr);
    if (job.rc != 0)
        logf_sev(LogSeverity::Error,
                 "detach: PT_DETACH failed (errno %d): "
                 "title may be stopped",
                 errno);
    return job.rc;
}

struct AttachGuard
{
    pid_t pid;
    bool attached;

    explicit AttachGuard(pid_t p) : pid(p), attached(remote_attach(p) == 0)
    {
    }
    ~AttachGuard()
    {
        if (attached)
            remote_detach(pid);
    }
    operator bool() const
    {
        return attached;
    }
    void release()
    {
        if (attached)
        {
            remote_detach(pid);
            attached = false;
        }
    }
};

int remote_read(pid_t pid, intptr_t src, void* dst, size_t len)
{
    struct ptrace_io_desc io = {};
    io.piod_op = PIOD_READ_D;
    io.piod_offs = (void*)src;
    io.piod_addr = dst;
    io.piod_len = len;
    return call_ptrace(PT_IO, pid, (caddr_t)&io, 0);
}

int remote_write(pid_t pid, const void* src, intptr_t dst, size_t len)
{
    struct ptrace_io_desc io = {};
    io.piod_op = PIOD_WRITE_D;
    io.piod_offs = (void*)dst;
    io.piod_addr = (void*)src;
    io.piod_len = len;
    return call_ptrace(PT_IO, pid, (caddr_t)&io, 0);
}

static int direct_read_running(pid_t pid, intptr_t src, void* dst, size_t len)
{
    uint8_t* out = (uint8_t*)dst;
    size_t done = 0;

    memset(dst, 0, len);

    while (done < len)
    {
        intptr_t paddr = 0;
        size_t chunk = 0;

        if (kernel_proc_getpaddr(pid, src + (intptr_t)done, &paddr, &chunk) != 0)
            break;
        if (chunk > len - done)
            chunk = len - done;
        if (chunk == 0)
            break;
        if (kernel_copyout(KERNEL_ADDRESS_DMAP_BASE + paddr, out + done, chunk) != 0)
            break;
        done += chunk;
    }
    return done == len ? 0 : -1;
}

int remote_read_running(pid_t pid, intptr_t src, void* dst, size_t len)
{
    if (direct_read_running(pid, src, dst, len) == 0)
        return 0;
    if (remote_attach(pid) != 0)
        return -1;

    int rc = remote_read(pid, src, dst, len);
    remote_detach(pid);
    if (rc != 0)
        memset(dst, 0, len);
    return rc;
}

intptr_t remote_resolve_nid(pid_t pid, const char* nid)
{
    intptr_t addr = kernel_dynlib_resolve(pid, 0x1, nid);
    return addr ? addr : kernel_dynlib_resolve(pid, 0x2001, nid);
}

bool loader_is_up(pid_t pid, intptr_t& load_fn, intptr_t& pthread_fn)
{
    load_fn = remote_resolve_nid(pid, kNidLoadStartModule);
    pthread_fn = remote_resolve_nid(pid, kNidPthreadCreate);
    return load_fn != 0 && pthread_fn != 0;
}

uintptr_t private_entry_stack(uintptr_t interrupted_rsp)
{
    return (interrupted_rsp & ~(uintptr_t)0xf) - (uintptr_t)0x108;
}

int step_until_return(pid_t pid, struct reg* live, uintptr_t entry_rsp)
{
    long started = now_ms();

    while ((uintptr_t)live->r_rsp <= entry_rsp)
    {
        if (now_ms() - started > 5000)
            return -1;
        if (call_ptrace(PT_STEP, pid, (caddr_t)1, 0) != 0)
            return -1;

        int status = 0;
        for (;;)
        {
            pid_t waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid)
                break;
            if (waited < 0)
                return -1;
            if (now_ms() - started > 5000)
                return -1;
            usleep(1000);
        }
        if (!WIFSTOPPED(status))
            return -1;
        if (call_ptrace(PT_GETREGS, pid, (caddr_t)live, 0) != 0)
            return -1;
    }
    return 0;
}

long remote_syscall(pid_t pid, int sysno, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6)
{
    intptr_t stub = remote_resolve_nid(pid, kNidGetpid);
    if (!stub)
        return -1;

    struct reg saved;
    if (call_ptrace(PT_GETREGS, pid, (caddr_t)&saved, 0) != 0)
        return -1;

    struct reg live = saved;
    live.r_rip = stub + 0xa;
    live.r_rsp = private_entry_stack(saved.r_rsp);
    live.r_rax = (uint64_t)sysno;
    live.r_rdi = arg1;
    live.r_rsi = arg2;
    live.r_rdx = arg3;
    live.r_r10 = arg4;
    live.r_r8 = arg5;
    live.r_r9 = arg6;

    if (call_ptrace(PT_SETREGS, pid, (caddr_t)&live, 0) != 0)
    {
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -1;
    }
    if (step_until_return(pid, &live, (uintptr_t)live.r_rsp) != 0)
    {
        logf_sev(LogSeverity::Error,
                 "remote_syscall %d: single-step failed "
                 "or timed out; registers restored (the caller's attach guard detaches)",
                 sysno);
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -1;
    }

    long result = (long)live.r_rax;
    call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
    return result;
}

bool valid_mapping(intptr_t page, bool aligned = false)
{
    if (page < 0x10000 || page >= (intptr_t)0x0000800000000000LL)
        return false;
    return !aligned || (page & (kRegionBlock - 1)) == 0;
}

int remote_access(pid_t pid, const std::string& path, int& code)
{
    code = 0;

    if (pid <= 1 || path.empty())
    {
        code = EINVAL;
        return -1;
    }

    AttachGuard guard(pid);
    if (!guard)
    {
        code = EIO;
        return -1;
    }

    constexpr size_t kProbePage = 0x1000;
    intptr_t page = (intptr_t)remote_syscall(pid, SYS_mmap, 0, kProbePage, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    int rc = -1;

    if (valid_mapping(page))
    {
        if (remote_write(pid, path.c_str(), page, path.size() + 1) == 0)
        {
            long result = remote_syscall(pid, SYS_access, (uint64_t)page, R_OK, 0, 0, 0, 0);
            rc = (int)result;
            code = rc;
        }
        remote_syscall(pid, SYS_munmap, (uint64_t)page, kProbePage, 0, 0, 0, 0);
    }
    else
        code = ENOMEM;
    return rc;
}

void remote_release_region(pid_t pid, intptr_t region)
{
    if (valid_mapping(region))
        remote_syscall(pid, SYS_munmap, (uint64_t)region, kRegionSize, 0, 0, 0, 0);
    else if (region)
        logf_sev(LogSeverity::Warn,
                 "remote_release_region: %#lx is not a "
                 "valid mapping; skipping munmap",
                 (unsigned long)region);
}

intptr_t remote_new_region(pid_t pid)
{
    intptr_t region = (intptr_t)remote_syscall(pid, SYS_mmap, 0, kRegionSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (valid_mapping(region, true))
        return region;

    logf_sev(LogSeverity::Error,
             "  remote mmap returned %#lx; not unmapping "
             "or detaching an invalid region",
             (unsigned long)region);
    return 0;
}

constexpr int kStubStackTopOffset = 0x02;
constexpr int kStubArg1Offset = 0x2f;
constexpr int kStubArg2Offset = 0x39;
constexpr int kStubArg3Offset = 0x43;
constexpr int kStubArg4Offset = 0x4d;
constexpr int kStubFunctionOffset = 0x5d;
constexpr int kStubResultOffset = 0x69;
constexpr int kStubSavedRspOffset = 0x91;
constexpr int kStubSavedRipOffset = 0x9f;
constexpr int kCallStubSize = 0xa7;

const uint8_t kCallStub[] = {
    0x48, 0xbc, 0, 0, 0, 0, 0, 0, 0, 0, 0x9c, 0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x20, 0x48, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0xba, 0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xd0, 0x48, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x89, 0x01, 0x48, 0x89, 0xec, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58, 0x5f, 0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x58, 0x9d, 0x48, 0xbc, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
static_assert(sizeof(kCallStub) == kCallStubSize, "call stub changed shape");

const uint8_t kLoadThreadStub[] = {
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x20, 0x48, 0x89, 0x7c, 0x24, 0x10, 0x48, 0x8b, 0x07, 0x48, 0x8b, 0x7f, 0x08, 0x31, 0xf6, 0x31, 0xd2, 0x31, 0xc9, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0xff, 0xd0, 0x48, 0x8b, 0x54, 0x24, 0x10, 0x48, 0x89, 0x42, 0x10, 0xc9, 0xc3,
};

const uint8_t kMainCallStub[] = {
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x28, 0x49, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0xf6, 0x31, 0xd2, 0x31, 0xc9, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x41, 0xff, 0xd7, 0x48, 0x89, 0xec, 0x5d, 0xcc,
};
constexpr size_t kMainCallFnOffset = 14;
constexpr intptr_t kMainStackSize = 0x100000;
constexpr uint32_t kMaxXstateSize = 0x40000;
static_assert(sizeof(kMainCallStub) >= kMainCallFnOffset + sizeof(uint64_t), "main call stub changed shape");

int remote_start_call(pid_t pid, const RemoteCall& call)
{
    static const int arg_offsets[4] = {kStubArg1Offset, kStubArg2Offset, kStubArg3Offset, kStubArg4Offset};

    if (pid <= 1 || !call.stub || !call.stack_top || !call.function || !call.result_slot)
        return -1;

    struct reg interrupted;
    if (call_ptrace(PT_GETREGS, pid, (caddr_t)&interrupted, 0) != 0)
        return -1;

    uint8_t code[kCallStubSize];
    uint64_t value = (uint64_t)call.stack_top;

    memcpy(code, kCallStub, sizeof(code));
    memcpy(code + kStubStackTopOffset, &value, sizeof(value));
    for (int i = 0; i < 4; i++)
    {
        value = call.args[i];
        memcpy(code + arg_offsets[i], &value, sizeof(value));
    }
    value = (uint64_t)call.function;
    memcpy(code + kStubFunctionOffset, &value, sizeof(value));
    value = (uint64_t)call.result_slot;
    memcpy(code + kStubResultOffset, &value, sizeof(value));
    value = (uint64_t)interrupted.r_rsp;
    memcpy(code + kStubSavedRspOffset, &value, sizeof(value));
    value = (uint64_t)interrupted.r_rip;
    memcpy(code + kStubSavedRipOffset, &value, sizeof(value));

    if (remote_write(pid, code, call.stub, sizeof(code)) != 0)
    {
        logf("  arm: writing the call stub failed");
        return -1;
    }
    if (kernel_mprotect(pid, call.stub & ~(intptr_t)(kRegionBlock - 1), kRegionBlock, PROT_READ | PROT_EXEC) != 0)
    {
        logf("  arm: mprotect failed");
        return -1;
    }

    struct reg armed = interrupted;
    armed.r_rip = (uint64_t)call.stub;
    if (call_ptrace(PT_SETREGS, pid, (caddr_t)&armed, 0) != 0)
    {
        logf("  arm: setting rip failed");
        return -1;
    }

    logf("arm: thread was at rip=%#llx rsp=%#llx", (unsigned long long)interrupted.r_rip, (unsigned long long)interrupted.r_rsp);
    return 0;
}

LoadResult classify_load_result(long result)
{
    uint32_t code = (uint32_t)result;

    if ((int32_t)code > 0)
        return LoadResult::Confirmed;
    if (code == 0x80020016)
    {
        logf("  load refused with %#x (EINVAL): the title is not ready yet", code);
        return LoadResult::Again;
    }
    logf("  load refused with %#x: an error from the module loader", code);
    return LoadResult::Failed;
}

static LoadResult poll_load(pid_t pid, intptr_t context_page, const std::string& path, long timeout_ms, long poll_ms)
{
    long started = now_ms();

    for (;;)
    {
        if (!process_is_alive(pid))
        {
            uint32_t handle = 0;
            if (find_module_handle(pid, path, handle) == 0)
                return LoadResult::Confirmed;
            logf("  target died before publishing a result");
            return LoadResult::Failed;
        }

        LoadContext context = {};
        int read_rc = remote_read_running(pid, context_page, &context, sizeof(context));

        if (read_rc == 0)
        {
            if (context.call_result != kPending && context.call_result != 0)
            {
                logf("  pthread_create failed in the target with %lld", (long long)context.call_result);
                return LoadResult::Failed;
            }
            if (context.result != kPending)
            {
                long result = (long)context.result;
                logf("  load returned %ld (%#x) after %ld ms", result, (unsigned)result, now_ms() - started);
                return classify_load_result(result);
            }
        }
        else if (!process_is_alive(pid))
        {
            uint32_t handle = 0;
            if (find_module_handle(pid, path, handle) == 0)
                return LoadResult::Confirmed;
            logf_sev(LogSeverity::Error,
                     "  the target died while the load "
                     "was pending (read_rc %d)",
                     read_rc);
            return LoadResult::Failed;
        }
        else
        {
            logf_sev(LogSeverity::Warn,
                     "  remote read failed (rc %d) while "
                     "the target is alive; retrying",
                     read_rc);
        }

        long elapsed = now_ms() - started;
        if (elapsed > timeout_ms)
        {
            uint32_t handle = 0;
            if (find_module_handle(pid, path, handle) == 0)
            {
                logf("  no result published, but the module is mapped");
                return LoadResult::Confirmed;
            }
            logf("  still starting after %ld ms", elapsed);
            return LoadResult::Started;
        }
        usleep(poll_ms * 1000);
    }
}

static void log_loaded_module(pid_t pid, const std::string& path, LoadResult result)
{
    if (result != LoadResult::Confirmed)
        return;

    uint32_t handle = 0;
    if (find_module_handle(pid, path, handle) != 0)
    {
        logf("  the load reported a handle but the module table does not list it");
        return;
    }
    logf("  module check: handle %u, mapbase=%#lx entry=%#lx init=%#lx fini=%#lx", handle, (unsigned long)kernel_dynlib_mapbase_addr(pid, handle), (unsigned long)kernel_dynlib_entry_addr(pid, handle), (unsigned long)kernel_dynlib_init_addr(pid, handle), (unsigned long)kernel_dynlib_fini_addr(pid, handle));
}

static bool save_xstate(pid_t pid, std::vector<uint8_t>& out)
{
    struct ptrace_xstate_info info = {};

    if (call_ptrace(PT_GETXSTATE_INFO, pid, (caddr_t)&info, sizeof(info)) != 0)
        return false;
    if (info.xsave_len == 0 || info.xsave_len > kMaxXstateSize)
        return false;

    out.resize(info.xsave_len);
    if (call_ptrace(PT_GETXSTATE, pid, (caddr_t)out.data(), (int)out.size()) != 0)
    {
        out.clear();
        return false;
    }
    return true;
}

static void restore_xstate(pid_t pid, const std::vector<uint8_t>& state)
{
    if (!state.empty())
        call_ptrace(PT_SETXSTATE, pid, (caddr_t)state.data(), (int)state.size());
}

static int remote_call_main(pid_t pid, intptr_t stub, intptr_t path, long timeout_ms, long& result, intptr_t stack_top, std::vector<uint8_t>& xstate)
{
    struct reg saved;
    if (call_ptrace(PT_GETREGS, pid, (caddr_t)&saved, 0) != 0)
        return -1;

    static bool xstate_warned = false;
    if (!save_xstate(pid, xstate) && !xstate_warned)
    {
        xstate_warned = true;
        logf_sev(LogSeverity::Warn, "  held load: extended state unavailable; "
                                    "SIMD registers are not preserved");
    }

    struct reg live = saved;
    live.r_rip = (uint64_t)stub;
    live.r_rdi = (uint64_t)path;
    if (stack_top)
        live.r_rsp = (uint64_t)stack_top;

    if (call_ptrace(PT_SETREGS, pid, (caddr_t)&live, 0) != 0)
        return -1;

    logf("  holding thread: interrupted rip=%#llx rsp=%#llx, call rip=%#llx "
         "rsp=%#llx with rdi=%#llx",
         (unsigned long long)saved.r_rip, (unsigned long long)saved.r_rsp, (unsigned long long)live.r_rip, (unsigned long long)live.r_rsp, (unsigned long long)path);

    if (call_ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) != 0)
    {
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -1;
    }

    int status = 0;
    int stopped = wait_for_stop(pid, &status, (int)timeout_ms);
    if (stopped > 0 && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP)
    {
        struct reg done;
        if (call_ptrace(PT_GETREGS, pid, (caddr_t)&done, 0) != 0)
        {
            call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
            return -1;
        }

        result = (long)done.r_rax;
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return 0;
    }

    if (stopped > 0 && WIFSTOPPED(status))
    {
        logf_sev(LogSeverity::Warn,
                 "  held load stopped with signal %d "
                 "(status %#x)",
                 WSTOPSIG(status), status);
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -2;
    }

    if (stopped > 0)
    {
        logf("  the title exited during the held load (status %#x)", status);
        return -2;
    }

    logf_sev(LogSeverity::Warn,
             "  held load did not trap within %ld ms "
             "(wait=%d status=%#x)",
             timeout_ms, stopped, status);
    return -3;
}

static void release_main_stack(pid_t pid, intptr_t stack)
{
    if (stack)
        remote_syscall(pid, SYS_munmap, (uint64_t)stack, kMainStackSize, 0, 0, 0, 0);
}

LoadResult load_plugin(pid_t pid, const std::string& path, bool blocking)
{
    logf("load %s into pid %d (%s)", path.c_str(), pid, blocking ? "title held" : "remote thread");

    intptr_t load_fn = 0;
    intptr_t pthread_fn = 0;
    if (!loader_is_up(pid, load_fn, pthread_fn))
    {
        logf("  the title's loader is not up yet (load=%#lx pthread=%#lx)", (unsigned long)load_fn, (unsigned long)pthread_fn);
        return LoadResult::Again;
    }

    AttachGuard guard(pid);
    if (!guard)
    {
        logf("  the title would not be paused at this instant");
        return LoadResult::Again;
    }

    intptr_t region = remote_new_region(pid);
    if (!region)
        return LoadResult::Failed;

    intptr_t context_page = region + kRegionContext;
    LoadContext context = {};
    context.load_start_module = (uint64_t)load_fn;
    context.module_path = (uint64_t)(context_page + kModulePathOffset);
    context.result = kPending;
    context.call_result = kPending;

    bool written = remote_write(pid, &context, context_page, sizeof(context)) == 0 && remote_write(pid, path.c_str(), (intptr_t)context.module_path, path.size() + 1) == 0;
    if (!written)
    {
        logf_sev(LogSeverity::Error, "  writing the load context failed");
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }

    logf("  region %#lx, context %#lx, path \"%s\"", (unsigned long)region, (unsigned long)context_page, path.c_str());

    if (!blocking)
    {
        if (remote_write(pid, kLoadThreadStub, region, sizeof(kLoadThreadStub)) != 0)
        {
            logf_sev(LogSeverity::Error, "  writing the loader thread stub failed");
            remote_release_region(pid, region);
            return LoadResult::Failed;
        }

        RemoteCall call = {};
        call.stub = region + kRegionStub;
        call.stack_top = region + kRegionStackTop;
        call.function = pthread_fn;
        call.result_slot = context_page + offsetof(LoadContext, call_result);
        call.args[0] = (uint64_t)(region + kRegionThread);
        call.args[1] = 0;
        call.args[2] = (uint64_t)region;
        call.args[3] = (uint64_t)context_page;

        if (remote_start_call(pid, call) != 0)
        {
            logf_sev(LogSeverity::Error, "  arming the loader thread failed");
            remote_release_region(pid, region);
            return LoadResult::Failed;
        }
        guard.release();
        logf("  loader thread armed; the title runs while the plugin starts");

        LoadResult result = poll_load(pid, context_page, path, kLoadWaitMs, 50);
        log_loaded_module(pid, path, result);
        return result;
    }

    intptr_t stack = (intptr_t)remote_syscall(pid, SYS_mmap, 0, kMainStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    intptr_t stack_top = 0;
    if (valid_mapping(stack))
        stack_top = stack + kMainStackSize;
    else
    {
        logf_sev(LogSeverity::Warn, "  private stack mmap returned %#lx", (unsigned long)stack);
        stack = 0;
    }

    intptr_t stub = region + kRegionStub;
    intptr_t path_addr = (intptr_t)context.module_path;
    uint8_t code[sizeof(kMainCallStub)];
    uint64_t value = (uint64_t)load_fn;

    memcpy(code, kMainCallStub, sizeof(code));
    memcpy(code + kMainCallFnOffset, &value, sizeof(value));

    if (remote_write(pid, code, stub, sizeof(code)) != 0)
    {
        logf_sev(LogSeverity::Error, "  writing the held loader stub failed");
        release_main_stack(pid, stack);
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }
    if (kernel_mprotect(pid, region, kRegionBlock, PROT_READ | PROT_EXEC) != 0)
    {
        logf_sev(LogSeverity::Error, "  mprotect on the held loader stub failed");
        release_main_stack(pid, stack);
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }

    long started = now_ms();
    long result = 0;
    std::vector<uint8_t> xstate;
    int rc = remote_call_main(pid, stub, path_addr, kBlockingLoadWaitMs, result, stack_top, xstate);

    if (rc == -3)
    {
        logf_sev(LogSeverity::Warn, "  the held load did not return in time; "
                                    "the title resumes while the thread finishes");
        guard.release();
        return LoadResult::Started;
    }

    if (process_is_alive(pid))
    {
        remote_syscall(pid, SYS_munmap, (uint64_t)region, kRegionSize, 0, 0, 0, 0);
        release_main_stack(pid, stack);
        restore_xstate(pid, xstate);
    }
    else
    {
        logf("  the title died while the held load ran");
    }
    guard.release();

    if (rc == -2)
    {
        uint32_t handle = 0;
        if (find_module_handle(pid, path, handle) == 0)
        {
            logf("  the held load faulted and the module is already mapped "
                 "(handle %u)",
                 handle);
            return LoadResult::Failed;
        }
        logf("  the held load faulted; the title was resumed and the load "
             "will be retried");
        return LoadResult::Again;
    }

    if (rc != 0)
    {
        logf_sev(LogSeverity::Error, "  the held load did not return");
        return LoadResult::Again;
    }

    logf("  load returned %ld (%#x) after %ld ms on the held thread", result, (unsigned)result, now_ms() - started);
    LoadResult load_result = classify_load_result(result);
    log_loaded_module(pid, path, load_result);
    return load_result;
}
