#include "process.hpp"
#include <dlfcn.h>

bool process_is_alive(pid_t pid)
{
    if (pid <= 1)
        return false;
    if (kill(pid, 0) == 0)
        return true;
    return errno == EPERM;
}

int read_app_title_id(pid_t pid, std::string& out)
{
    AppInfo info = {};

    if (sceKernelGetAppInfo(pid, &info) != 0)
        return -1;

    size_t length = strnlen(info.title_id, sizeof(info.title_id));
    if (length == 0)
        return -1;

    out.assign(info.title_id, length);
    return 0;
}

std::string process_name(pid_t pid)
{
    char name[0x20] = {};

    if (sceKernelGetProcessName(pid, name) != 0)
        return {};
    return name;
}

std::vector<pid_t> collect_process_ids()
{
    int mib[4] = {1, 14, 8, 0};
    size_t size = 0;

    if (sysctl(mib, 4, nullptr, &size, nullptr, 0) < 0)
        return {};

    std::vector<uint8_t> buffer(size > 4096 ? size : 4096);

    if (sysctl(mib, 4, buffer.data(), &size, nullptr, 0) < 0)
        return {};

    std::vector<pid_t> pids;
    uint8_t* begin = buffer.data();
    uint8_t* end = begin + size;

    for (uint8_t* entry = begin; entry + 0x4C <= end;)
    {
        int length = *(int*)entry;
        if (length < 0x4C || entry + length > end)
            break;

        pid_t pid = *(pid_t*)(entry + 0x48);
        if (pid > 1)
            pids.push_back(pid);
        entry += length;
    }
    return pids;
}

std::vector<std::string> module_name_candidates(const std::string& path)
{
    std::string base = file_name(path.c_str());
    std::vector<std::string> candidates = {base, path};
    size_t dot = base.rfind('.');

    if (dot != std::string::npos && dot > 0)
    {
        std::string stem = base.substr(0, dot);
        std::string extension = base.substr(dot);

        candidates.push_back(stem);
        candidates.push_back(stem + (iequals(extension, ".prx") ? ".sprx" : ".prx"));
    }

    std::vector<std::string> names;
    for (const std::string& name : candidates)
        if (!name.empty() && std::find(names.begin(), names.end(), name) == names.end())
            names.push_back(name);
    return names;
}

int find_module_handle(pid_t pid, const std::string& path, uint32_t& out_handle)
{
    for (const std::string& name : module_name_candidates(path))
    {
        uint32_t handle = 0;
        if (kernel_dynlib_handle(pid, name.c_str(), &handle) == 0 && handle != 0)
        {
            out_handle = handle;
            return 0;
        }
    }
    return -1;
}

bool module_loaded(pid_t pid, const char* name)
{
    uint32_t handle = 0;
    return find_module_handle(pid, name, handle) == 0;
}

bool named_module_is_mapped(pid_t pid, const char* name)
{
    uint32_t handle = 0;

    if (find_module_handle(pid, name, handle) != 0)
        return 0;
    return kernel_dynlib_mapbase_addr(pid, handle) > 0;
}

pid_t find_app_pid(int app_id)
{
    for (pid_t pid : collect_process_ids())
    {
        AppInfo info = {};
        if (sceKernelGetAppInfo(pid, &info) == 0 && (int)info.app_id == app_id)
            return pid;
    }
    return -1;
}

SystemService& resolve_system_service()
{
    static SystemService service = [] {
        SystemService resolved;
        void* handle = dlopen("libSceSystemService.sprx", RTLD_LAZY);

        if (!handle)
        {
            logf("system service: dlopen(libSceSystemService.sprx) failed; "
                 "falling back to the process scan");
            return resolved;
        }

        resolved.running_big_app = (SystemService::get_running_big_app_fn)dlsym(handle, "sceSystemServiceGetAppIdOfRunningBigApp");
        resolved.app_title_id = (SystemService::get_app_title_id_fn)dlsym(handle, "sceSystemServiceGetAppTitleId");
        resolved.lnc_running_big_app = (SystemService::get_running_big_app_fn)dlsym(handle, "sceLncUtilGetAppIdOfRunningBigApp");
        resolved.lnc_app_title_id = (SystemService::get_app_title_id_fn)dlsym(handle, "sceLncUtilGetAppTitleId");

        logf("system service: running_app=%p title_id=%p lnc_running=%p lnc_title=%p", (void*)resolved.running_big_app, (void*)resolved.app_title_id, (void*)resolved.lnc_running_big_app, (void*)resolved.lnc_app_title_id);

        if (!resolved.running_big_app && !resolved.lnc_running_big_app)
            logf("system service: symbol lookup failed; falling back to the process scan");
        return resolved;
    }();

    return service;
}

bool running_app(RunningApp& out)
{
    SystemService& service = resolve_system_service();
    struct Pair
    {
        SystemService::get_running_big_app_fn running;
        SystemService::get_app_title_id_fn title;
        const char* name;
    };
    Pair pairs[2] = {
        {service.running_big_app, service.app_title_id, "system"},
        {service.lnc_running_big_app, service.lnc_app_title_id, "lnc"},
    };

    for (const Pair& pair : pairs)
    {
        if (!pair.running || !pair.title)
            continue;

        int app_id = pair.running();
        if (app_id < 0)
            continue;

        char title[32] = {};
        if (pair.title(app_id, title) != 0 || !title[0])
            continue;

        out.app_id = app_id;
        out.title = title;
        out.source = pair.name;
        return true;
    }
    return false;
}

void log_service_no_process(const RunningApp& app)
{
    static long last_log_ms = 0;
    long now = now_ms();

    if (now - last_log_ms < 5000)
        return;
    last_log_ms = now;
    logf("system service (%s): app %d (%s) has no matching process yet; scanning", app.source ? app.source : "?", app.app_id, app.title.c_str());
}
