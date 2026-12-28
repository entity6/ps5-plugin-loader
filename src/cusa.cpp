#include "cusa.hpp"
#include "config.hpp"
#include "deps.hpp"
#include "process.hpp"
#include "sandbox.hpp"
#include "target.hpp"

#include <signal.h>

bool is_cusa_title(const std::string& title)
{
    return title.size() >= 4 && title.compare(0, 4, "CUSA") == 0;
}

bool cusa_target_ready(pid_t pid)
{
    if (process_name(pid) != "eboot.bin")
        return false;

    int observed = target_observe(pid);
    if (!(observed & (1 << 1)))
        return false;
    return (observed & (0xf << 2)) != 0;
}

void detect_cusa_targets(std::unordered_set<pid_t>& seen)
{
    RunningApp app;
    if (running_app(app))
    {
        if (!is_cusa_title(app.title))
            return;

        pid_t pid = find_app_pid(app.app_id);
        if (pid > 1)
        {
            if (!find_target(pid) && !seen.count(pid))
            {
                if (!collect_plugins(app.title).empty())
                    add_target(pid, app.title);
                else
                    seen_insert(seen, pid);
            }
            return;
        }
        log_service_no_process(app);
    }

    for (pid_t pid : collect_process_ids())
    {
        if (seen.count(pid) || find_target(pid))
            continue;

        std::string title;
        if (read_app_title_id(pid, title) != 0)
            continue;
        if (!is_cusa_title(title))
            continue;
        if (collect_plugins(title).empty())
        {
            seen_insert(seen, pid);
            continue;
        }
        add_target(pid, title);
    }
}

static bool restore_or_kill(pid_t pid, const std::string& title, const Credentials& saved, const char* why)
{
    bool restored = restore_credentials(pid, saved);
    if (restored)
        restored = credentials_intact(pid, saved);

    if (!restored)
    {
        logf_sev(LogSeverity::Critical,
                 "[%s] CRITICAL: credential restore "
                 "failed %s, killing the process to prevent a filesystem escape",
                 title.c_str(), why);
        notify("[PLOADER] [%s] credential restore failed - process killed for safety", title.c_str());
        kill(pid, SIGKILL);
    }
    return restored;
}

CusaOutcome cusa_inject(pid_t pid, const std::string& title, const std::string& path, bool blocking, bool data_mounted, int attempt)
{
    CusaOutcome outcome;
    Credentials saved;

    if (!capture_credentials(pid, saved))
    {
        outcome.retryable = true;
        outcome.reason = "cannot read credentials";
        return outcome;
    }

    if (!grant_ucred(pid))
    {
        if (!restore_or_kill(pid, title, saved, "after a failed privilege grant"))
        {
            outcome.restore_failed = true;
            outcome.reason = "credential restore failed";
            return outcome;
        }
        outcome.retryable = true;
        outcome.reason = "cannot grant privileges";
        return outcome;
    }

    bool sandbox_escaped = false;
    int access_code = 0;
    bool native_sandbox = data_mounted && remote_access(pid, path, access_code) == 0;

    if (!native_sandbox)
    {
        std::string access_note = data_mounted ? format("not readable from the title's sandbox (code %d)", access_code) : "/data is not mirrored in the sandbox";
        logf("[%s] %s: %s; pointing rootdir/jaildir at the kernel root for "
             "this load",
             title.c_str(), path.c_str(), access_note.c_str());

        sandbox_escaped = grant_sandbox(pid);
        if (!sandbox_escaped)
        {
            if (!restore_or_kill(pid, title, saved, "after a failed sandbox escape"))
            {
                outcome.restore_failed = true;
                outcome.reason = "credential restore failed";
                return outcome;
            }
            outcome.retryable = true;
            outcome.reason = "cannot open the sandbox";
            return outcome;
        }
    }

    logf("[%s] injecting %s (attempt %d, sandbox %s, %s); main=%#lx", title.c_str(), path.c_str(), attempt, sandbox_escaped ? "escaped" : "native", dependencies_text(pid, path).c_str(), (unsigned long)kernel_dynlib_mapbase_addr(pid, 0));

    outcome.result = load_plugin(pid, path, blocking);

    if (!restore_or_kill(pid, title, saved, "after the load attempt"))
    {
        outcome.restore_failed = true;
        outcome.reason = "credential restore failed";
    }
    return outcome;
}
