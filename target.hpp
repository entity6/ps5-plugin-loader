#pragma once

#include "common.hpp"

#include <list>
#include <unordered_set>

enum PluginState
{
    kStatePending = 0,
    kLoaded = 1,
    kFailed = 2
};

struct Target
{
    pid_t pid = -1;
    std::string title;
    long detected_ms = 0;
    long ready_ms = -1;
    long next_at_ms = 0;
    int observed = -1;
    int load_up = -1;
    int pthread_up = -1;
    int refusals = 0;
    long dep_since_ms = 0;
    bool dep_gave_up = false;
    bool data_mounted = false;
    bool data_repaired = false;
    bool mount_fail_notified = false;
    long mount_retry_at_ms = 0;
    int bind_passes = 0;
    unsigned int modules_seen = 0;
    std::vector<std::string> data_mounts;
    std::vector<std::string> dep_missing;
    std::vector<int> state;
};

struct TargetStats
{
    int pending;
    int loaded;
    int failed;
};

extern std::list<Target> g_targets;
extern long g_next_heartbeat_ms;
extern int g_dump_count;

void seen_insert(std::unordered_set<pid_t>& seen, pid_t pid);
void add_target(pid_t pid, const std::string& title);
void drop_dead_targets();
Target* find_target(pid_t pid);
void release_target_data_mount(Target& target);
void target_log_modules(Target& target, long now);
int target_observe(pid_t pid);
std::string target_observe_text(int observed);
TargetStats target_stats(const Target& target);
void heartbeat();
