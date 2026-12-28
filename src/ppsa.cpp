#include "ppsa.hpp"
#include "config.hpp"
#include "padhook.hpp"
#include "process.hpp"
#include "target.hpp"

bool is_ppsa_title(const std::string& title)
{
    return padhook::is_protected_title(title);
}

bool ppsa_target_ready(pid_t pid)
{
    return pid > 1 && kernel_dynlib_mapbase_addr(pid, 0) > 0;
}

void detect_ppsa_targets(std::unordered_set<pid_t>& seen)
{
    RunningApp app;
    if (running_app(app))
    {
        if (!is_ppsa_title(app.title))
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
        if (!is_ppsa_title(title))
            continue;
        if (collect_plugins(title).empty())
        {
            seen_insert(seen, pid);
            continue;
        }
        add_target(pid, title);
    }
}

LoadResult ppsa_inject(pid_t pid, const std::string& title, const std::string& path)
{
    logf("[%s] %s: protected (PPSA) title, using the pad hook", title.c_str(), path.c_str());

    padhook::Request request;
    request.pid = pid;
    request.title = title;
    request.game_path = path;
    request.source_path = path;
    request.owner = kernel_get_ucred_uid(pid);
    request.group = kernel_get_ucred_rgid(pid);
    request.timeout_s = 60;

    switch (padhook::inject(request))
    {
        case padhook::Result::Loaded:
            return LoadResult::Confirmed;
        case padhook::Result::Pending:
            return LoadResult::Again;
        default:
            return LoadResult::Failed;
    }
}
