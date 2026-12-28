#pragma once

#include "common.hpp"
#include "remote.hpp"

#include <unordered_set>

bool is_ppsa_title(const std::string& title);
bool ppsa_target_ready(pid_t pid);
void detect_ppsa_targets(std::unordered_set<pid_t>& seen);
LoadResult ppsa_inject(pid_t pid, const std::string& title, const std::string& path);
