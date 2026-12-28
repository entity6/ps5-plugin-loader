#pragma once

#include "common.hpp"

struct PluginConfig
{
    std::string title;
    std::string path;
    int inject = -1;
    int delay_ms = -1;
    int blocking = -1;
};

struct Options
{
    int timeout_s = 0;
    int delay_ms = 1000;
    int debug_log = 0;
    int console_log = 0;
    int expose_data = 0;
    int blocking = 0;
};

struct ResolvedPlugin
{
    std::string path;
    int delay_ms = 0;
    bool blocking = false;
};

extern Options g_options;
extern std::vector<PluginConfig> g_plugins;
extern std::string g_warning;

bool config_load(const char* path);
bool has_enabled_plugins();
std::vector<ResolvedPlugin> collect_plugins(const std::string& title);
const char* plugin_format_error(const std::string& title, const std::string& path);
