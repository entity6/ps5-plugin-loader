#include "service.hpp"
#include "config.hpp"
#include "cusa.hpp"
#include "deps.hpp"
#include "ppsa.hpp"
#include "process.hpp"
#include "remote.hpp"
#include "sandbox.hpp"
#include "target.hpp"

#include <algorithm>

void dump_processes()
{
    std::vector<pid_t> pids = collect_process_ids();

    logf("process scan #%d: %d process(es)", g_dump_count, (int)pids.size());

    for (pid_t pid : pids)
    {
        AppInfo info = {};
        int rc = sceKernelGetAppInfo(pid, &info);
        char title[17] = {};

        if (rc == 0)
            memcpy(title, info.title_id, sizeof(info.title_id));

        std::string name = process_name(pid);
        std::string plugins = "-";

        if (title[0] != '\0')
            plugins = collect_plugins(title).empty() ? "none" : "configured";

        logf("  pid %5d %-24s appinfo=%d app_id=%d type=%d title=%s plugins=%s", (int)pid, name.empty() ? "?" : name.c_str(), rc, rc == 0 ? (int)info.app_id : -1, rc == 0 ? (int)info.app_type : -1, title[0] ? title : "-", plugins.c_str());
    }
}

static bool wait_for_dependencies(Target& target, const ResolvedPlugin& plugin, long now)
{
    std::vector<std::string> missing;
    int missing_count = missing_dependencies(target.pid, plugin.path, missing);

    if (missing_count > 0)
    {
        if (target.dep_missing.empty())
        {
            target.dep_since_ms = now;
            target.dep_gave_up = false;
        }
        if (target.dep_missing != missing)
        {
            target.dep_missing = missing;
            logf("[%s] %s: waiting for %d of %d libraries the plugin "
                 "declares: %s",
                 target.title.c_str(), plugin.path.c_str(), missing_count, (int)plugin_deps(plugin.path).declared.size(), join_names(missing).c_str());
        }

        if (!target.dep_gave_up && now - target.dep_since_ms < kDepWaitMs)
            return true;
        if (!target.dep_gave_up)
        {
            logf("[%s] %s: still missing %s after %ld ms; injecting "
                 "anyway (the title may trap on the first import call)",
                 target.title.c_str(), plugin.path.c_str(), join_names(missing).c_str(), kDepWaitMs);
            target.dep_gave_up = true;
        }
    }
    else if (!target.dep_missing.empty())
    {
        logf("[%s] %s: all declared libraries are loaded", target.title.c_str(), plugin.path.c_str());
        target.dep_missing.clear();
    }
    return false;
}

void service_targets(std::unordered_set<pid_t>& seen)
{
    for (auto it = g_targets.begin(); it != g_targets.end();)
    {
        Target& target = *it;

        auto drop = [&]() {
            seen_insert(seen, target.pid);
            it = g_targets.erase(it);
        };

        std::vector<ResolvedPlugin> plugins = collect_plugins(target.title);
        if (plugins.empty())
        {
            drop();
            continue;
        }

        if (target.state.size() != plugins.size())
            target.state.resize(plugins.size(), kStatePending);

        target_log_modules(target, now_ms());

        TargetStats stats = target_stats(target);
        if (stats.pending < 0)
        {
            logf("[%s] all plugins handled", target.title.c_str());
            drop();
            continue;
        }

        if (target.ready_ms < 0)
        {
            long now = now_ms();
            int observed = target_observe(target.pid);

            if (observed != target.observed)
            {
                target.observed = observed;
                logf("[%s] image now %s", target.title.c_str(), target_observe_text(observed).c_str());
            }

            bool ready = is_ppsa_title(target.title) ? ppsa_target_ready(target.pid) : cusa_target_ready(target.pid);

            if (ready)
            {
                target.ready_ms = now;
                int first = target_stats(target).pending;
                long first_delay = first >= 0 ? plugins[first].delay_ms : 0;
                target.next_at_ms = now + first_delay;
                logf("[%s] image ready +%ld ms after detection (absolute "
                     "%ld ms): the delay clock starts now (first plugin in "
                     "%ld ms)",
                     target.title.c_str(), now - target.detected_ms, now, first_delay);
            }
            else if (now - target.detected_ms >= kImageWaitMs)
            {
                logf("[%s] no image evidence after %ld ms; dropping the pid", target.title.c_str(), kImageWaitMs);
                drop();
                continue;
            }
            else
            {
                ++it;
                continue;
            }
        }

        long now = now_ms();
        if (g_options.expose_data && !target.data_mounted && target.bind_passes < kBindPasses && now >= target.mount_retry_at_ms)
        {
            std::vector<std::string> mounts;
            if (mount_system_data(target.pid, target.title, mounts))
            {
                target.data_mounted = true;
                target.data_mounts = mounts;
            }
            else if (!target.mount_fail_notified && target.bind_passes + 1 == kBindPasses)
            {
                target.mount_fail_notified = true;
                logf("[%s] /data mirror unavailable; blocking plugins "
                     "use the transient sandbox escape instead",
                     target.title.c_str());
            }
            target.bind_passes++;
            target.mount_retry_at_ms = now_ms() + kBindRetryMs;
        }

        now = now_ms();
        int pending = target_stats(target).pending;
        if (pending < 0)
        {
            ++it;
            continue;
        }

        const ResolvedPlugin& plugin = plugins[pending];

        if (now < target.next_at_ms)
        {
            ++it;
            continue;
        }

        intptr_t load_fn = 0;
        intptr_t pthread_fn = 0;
        bool loader_ready = loader_is_up(target.pid, load_fn, pthread_fn);
        int load_up = load_fn != 0;
        int pthread_up = pthread_fn != 0;

        if (load_up != target.load_up || pthread_up != target.pthread_up)
        {
            target.load_up = load_up;
            target.pthread_up = pthread_up;
            logf("[%s] loader state: load=%d pthread=%d (title loader %s)", target.title.c_str(), load_up, pthread_up, loader_ready ? "ready" : "not up yet");
        }

        if (!loader_ready)
        {
            target.next_at_ms = now + kRetryMs;
            ++it;
            continue;
        }
        if (wait_for_dependencies(target, plugin, now))
        {
            target.next_at_ms = now + kRetryMs;
            ++it;
            continue;
        }

        int attempt = target.refusals + 1;
        LoadResult result = LoadResult::Failed;

        auto finish_failure = [&](const std::string& reason) {
            logf_sev(LogSeverity::Error, "[%s] %s: %s", target.title.c_str(), plugin.path.c_str(), reason.c_str());
            notify("[PLOADER] %s %s Fail", target.title.c_str(), file_name(plugin.path.c_str()));
            target.state[pending] = kFailed;
            target.dep_missing.clear();
            target.dep_gave_up = false;
            target.next_at_ms = now_ms() + kSlowRetryMs;
        };

        if (!process_is_alive(target.pid))
        {
            logf("[%s] target died before plugin %s", target.title.c_str(), plugin.path.c_str());
            release_target_data_mount(target);
            drop();
            continue;
        }

        if (access(plugin.path.c_str(), R_OK) != 0)
        {
            finish_failure(format("not found (errno %d)", errno));
            ++it;
            continue;
        }

        if (is_ppsa_title(target.title))
        {
            result = ppsa_inject(target.pid, target.title, plugin.path);
        }
        else
        {
            CusaOutcome outcome = cusa_inject(target.pid, target.title, plugin.path, plugin.blocking, target.data_mounted, attempt);

            if (outcome.restore_failed)
            {
                finish_failure(outcome.reason.empty() ? "credential restore failed" : outcome.reason);
                pid_t gone = target.pid;
                release_target_data_mount(target);
                it = g_targets.erase(it);
                seen_insert(seen, gone);
                continue;
            }
            if (outcome.retryable)
            {
                finish_failure(outcome.reason);
                ++it;
                continue;
            }
            result = outcome.result;
        }

        if (result == LoadResult::Again)
        {
            target.refusals++;
            if (target.refusals >= kMaxRefusals)
            {
                logf_sev(LogSeverity::Error,
                         "[%s] %s: the title refused %d "
                         "times, giving up",
                         target.title.c_str(), plugin.path.c_str(), target.refusals);
                notify("[PLOADER] %s %s Fail", target.title.c_str(), file_name(plugin.path.c_str()));
                target.state[pending] = kFailed;
                target.dep_missing.clear();
                target.dep_gave_up = false;
                target.next_at_ms = now + kSlowRetryMs;
            }
            else
            {
                long base = plugin.blocking ? kBlockingRetryMs : kRetryMs;
                long retry_ms = base << std::min(target.refusals / 8, 6);
                if (retry_ms > kSlowRetryMs)
                    retry_ms = kSlowRetryMs;
                logf("[%s] %s: not ready yet (refusal %d of %d), retrying "
                     "in %ld ms",
                     target.title.c_str(), plugin.path.c_str(), target.refusals, kMaxRefusals, retry_ms);
                target.next_at_ms = now_ms() + retry_ms;
            }
            ++it;
            continue;
        }

        target.refusals = 0;
        bool loaded = result == LoadResult::Confirmed || result == LoadResult::Started;

        if (loaded)
        {
            target.state[pending] = kLoaded;
            logf("[%s] %s -> %s", target.title.c_str(), plugin.path.c_str(), result == LoadResult::Confirmed ? "Success" : "Starting");
            notify("[PLOADER] %s %s Success!", target.title.c_str(), file_name(plugin.path.c_str()));
        }
        else
        {
            target.state[pending] = kFailed;
            logf("[%s] %s -> Failed", target.title.c_str(), plugin.path.c_str());
            notify("[PLOADER] %s %s Fail", target.title.c_str(), file_name(plugin.path.c_str()));
        }

        target.dep_missing.clear();
        target.dep_gave_up = false;

        int next = pending + 1 < (int)plugins.size() ? pending + 1 : pending;
        target.next_at_ms = now_ms() + plugins[next].delay_ms;

        if (loaded && g_options.expose_data && !target.data_repaired)
        {
            repair_target_data(target.pid);
            target.data_repaired = true;
        }
        ++it;
    }
}

pid_t read_lock_owner(const char* path)
{
    FILE* file = fopen(path, "r");
    if (!file)
        return 0;

    char text[32] = {};
    pid_t owner = 0;
    if (fgets(text, sizeof(text), file))
        owner = (pid_t)atoi(text);
    fclose(file);
    return owner;
}

static bool lock_owner_is_loader(pid_t owner)
{
    if (owner <= 1 || !process_is_alive(owner))
        return false;

    std::string mine = process_name(getpid());
    std::string theirs = process_name(owner);

    if (mine.empty())
        return true;
    if (!theirs.empty() && mine == theirs)
        return true;

    logf("lock: pid %d is \"%s\", not another \"%s\"; treating the lock as stale", (int)owner, theirs.empty() ? "?" : theirs.c_str(), mine.c_str());
    return false;
}

bool acquire_lock()
{
    for (;;)
    {
        int fd = open(kLockPath, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0)
        {
            char text[32];
            int length = snprintf(text, sizeof(text), "%d\n", getpid());
            ssize_t written = write(fd, text, (size_t)length);
            close(fd);
            if (written == length)
                return true;
            unlink(kLockPath);
            return false;
        }
        if (errno != EEXIST)
            return false;

        pid_t owner = read_lock_owner(kLockPath);
        if (owner <= 1)
        {
            usleep(10000);
            owner = read_lock_owner(kLockPath);
        }
        if (lock_owner_is_loader(owner))
            return false;

        char stale[64];
        snprintf(stale, sizeof(stale), "%s.%d", kLockPath, (int)getpid());

        if (rename(kLockPath, stale) != 0)
        {
            if (errno == ENOENT)
                continue;
            return false;
        }

        pid_t taken = read_lock_owner(stale);
        for (int i = 0; i < 10 && taken <= 1; i++)
        {
            usleep(10000);
            taken = read_lock_owner(stale);
        }
        if (lock_owner_is_loader(taken))
        {
            link(stale, kLockPath);
            unlink(stale);
            return false;
        }
        unlink(stale);
    }
}

void release_lock()
{
    char mine[32];
    snprintf(mine, sizeof(mine), "%d", getpid());

    FILE* file = fopen(kLockPath, "r");
    if (!file)
        return;

    char text[32] = {};
    bool owns = fgets(text, sizeof(text), file) && trim(text) == mine;
    fclose(file);
    if (owns)
        unlink(kLockPath);
}

void run()
{
    std::unordered_set<pid_t> seen;
    long started = now_ms();
    bool forever = g_options.timeout_s <= 0;
    long timeout_ms = (long)g_options.timeout_s * 1000L;
    long next_dump_ms = started;

    for (;;)
    {
        long now = now_ms();
        if (!forever && now - started >= timeout_ms)
            break;

        for (auto it = seen.begin(); it != seen.end();)
        {
            if (process_is_alive(*it))
                ++it;
            else
                it = seen.erase(it);
        }
        drop_dead_targets();
        detect_cusa_targets(seen);
        detect_ppsa_targets(seen);

        if (g_targets.empty() && now >= next_dump_ms)
        {
            dump_processes();
            next_dump_ms = now + (g_dump_count < 10 ? 15000 : 300000);
            g_dump_count++;
        }

        service_targets(seen);
        heartbeat();
        usleep((g_targets.empty() ? 200 : kScanIntervalMs) * 1000);
    }

    if (forever)
        logf("stopped (the loader was asked to run forever)");
    else
        logf("timeout after %d s", g_options.timeout_s);
}
