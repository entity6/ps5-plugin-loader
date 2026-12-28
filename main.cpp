#include "config.hpp"
#include "deps.hpp"
#include "padhook.hpp"
#include "process.hpp"
#include "service.hpp"

int main()
{
    g_log_start_ms = now_ms();
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);

    Options defaults;
    g_options = defaults;

    bool config_ok = config_load(kConfigPath);
    log_open(kLogPath);
    padhook::set_logger(padhook_log);

    logf("================================================================");
    logf("pid %d, uid %d, monotonic base %ld ms", (int)getpid(), (int)getuid(), now_ms());
    logf("own authid %#llx", (unsigned long long)kernel_get_ucred_authid(getpid()));

    if (!acquire_lock())
    {
        pid_t owner = read_lock_owner(kLockPath);
        logf_sev(LogSeverity::Error, "another ploader holds %s (pid %d); exiting", kLockPath, (int)owner);
        notify("[PLOADER] already running (pid %d)", (int)owner);
        console_out("another ploader is running, or the lock is held: %s", kLockPath);
        return 0;
    }

    if (!config_ok)
    {
        logf("config not found: %s", kConfigPath);
        notify("[PLOADER] config not found");
        console_out("config not found at %s", kConfigPath);
        release_lock();
        return 0;
    }

    if (!g_warning.empty())
    {
        logf("config warning: %s", g_warning.c_str());
        notify("[PLOADER] config: %s", g_warning.c_str());
    }

    logf("options: timeout_s=%d delay_ms=%d debug_log=%d console_log=%d "
         "expose_data=%d blocking=%d",
         g_options.timeout_s, g_options.delay_ms, g_options.debug_log, g_options.console_log, g_options.expose_data, g_options.blocking);

    for (const PluginConfig& plugin : g_plugins)
    {
        logf("plugin: title=%s path=%s inject=%d delay_ms=%d blocking=%d", plugin.title.c_str(), plugin.path.c_str(), plugin.inject, plugin.delay_ms, plugin.blocking);

        const char* format_error = plugin_format_error(plugin.title, plugin.path);
        if (format_error && plugin.inject != 0)
        {
            logf_sev(LogSeverity::Error, "plugin: %s (%s): %s", plugin.title.c_str(), plugin.path.c_str(), format_error);
            notify("[PLOADER] %s %s: %s", plugin.title.c_str(), file_name(plugin.path.c_str()), format_error);
            continue;
        }

        struct stat file = {};
        if (stat(plugin.path.c_str(), &file) != 0)
        {
            logf_sev(LogSeverity::Warn, "plugin: %s does not exist (errno %d)", plugin.path.c_str(), errno);
        }
        else
        {
            logf("plugin: %s is present (%ld bytes)", plugin.path.c_str(), (long)file.st_size);
            if (file.st_size == 0)
                logf_sev(LogSeverity::Warn,
                         "plugin: %s is empty (0 bytes); "
                         "copy it to the console again",
                         plugin.path.c_str());
        }
        log_plugin_deps(plugin.path);
    }

    if (!has_enabled_plugins())
    {
        logf("no valid plugins configured");
        notify("[PLOADER] no valid plugins configured");
        console_out("no valid plugins configured in %s", kConfigPath);
        release_lock();
        return 0;
    }

    notify("[PLOADER] Started!");
    resolve_system_service();

    console_out("pid %d, %d plugin(s) configured, watching %s", (int)getpid(), (int)g_plugins.size(), g_options.timeout_s > 0 ? format("%d s", g_options.timeout_s).c_str() : "forever");
    logf("watching for %s", g_options.timeout_s > 0 ? format("%d s", g_options.timeout_s).c_str() : "ever");
    run();

    console_out("exiting");
    logf("exiting");
    notify("[PLOADER] Exiting...");

    if (g_log)
        fclose(g_log);
    release_lock();
    return 0;
}
