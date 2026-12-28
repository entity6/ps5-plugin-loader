#pragma once

#include "common.hpp"

pid_t read_lock_owner(const char* path);
bool acquire_lock();
void release_lock();
void run();
