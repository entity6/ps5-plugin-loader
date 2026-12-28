#pragma once

#include "common.hpp"

struct AppInfo
{
    uint32_t app_id;
    uint32_t app_type;
    uint64_t unknown1;
    char title_id[16];
    char reserved[0x100];
};
static_assert(offsetof(AppInfo, title_id) == 16, "unexpected app info layout");

struct SystemService
{
    using get_running_big_app_fn = int (*)();
    using get_app_title_id_fn = int (*)(int, char*);
    get_running_big_app_fn running_big_app = nullptr;
    get_app_title_id_fn app_title_id = nullptr;
    get_running_big_app_fn lnc_running_big_app = nullptr;
    get_app_title_id_fn lnc_app_title_id = nullptr;
};

struct RunningApp
{
    int app_id = -1;
    std::string title;
    const char* source = nullptr;
};

bool process_is_alive(pid_t pid);
int read_app_title_id(pid_t pid, std::string& out);
std::string process_name(pid_t pid);
std::vector<pid_t> collect_process_ids();
pid_t find_app_pid(int app_id);
SystemService& resolve_system_service();
bool running_app(RunningApp& out);
void log_service_no_process(const RunningApp& app);
std::vector<std::string> module_name_candidates(const std::string& path);
int find_module_handle(pid_t pid, const std::string& path, uint32_t& out_handle);
bool module_loaded(pid_t pid, const char* name);
bool named_module_is_mapped(pid_t pid, const char* name);
