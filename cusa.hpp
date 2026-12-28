#pragma once

#include "common.hpp"
#include "remote.hpp"

#include <unordered_set>

struct CusaOutcome
{
    LoadResult result = LoadResult::Failed;
    bool restore_failed = false;
    bool retryable = false;
    std::string reason;
};

bool is_cusa_title(const std::string& title);
bool cusa_target_ready(pid_t pid);
void detect_cusa_targets(std::unordered_set<pid_t>& seen);
CusaOutcome cusa_inject(pid_t pid, const std::string& title, const std::string& path, bool blocking, bool data_mounted, int attempt);
