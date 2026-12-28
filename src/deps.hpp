#pragma once

#include "common.hpp"

#ifndef DT_NEEDED
#define DT_NEEDED 1
#endif
#ifndef DT_NULL
#define DT_NULL 0
#endif
#ifndef PT_DYNAMIC
#define PT_DYNAMIC 2
#endif
#ifndef PT_DYNLIBDATA
#define PT_DYNLIBDATA 0x61000000
#endif

struct PluginDeps
{
    bool readable = false;
    std::string reason;
    std::vector<std::string> declared;
    long long stamp = -1;
};

const PluginDeps& plugin_deps(const std::string& path);
int missing_dependencies(pid_t pid, const std::string& path, std::vector<std::string>& missing);
std::string join_names(const std::vector<std::string>& names);
std::string dependencies_text(pid_t pid, const std::string& path);
void log_plugin_deps(const std::string& path);
