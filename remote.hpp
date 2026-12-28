#pragma once

#include "common.hpp"

struct LoadContext
{
    uint64_t load_start_module;
    uint64_t module_path;
    int64_t result;
    int64_t call_result;
};
static_assert(sizeof(LoadContext) == 32, "unexpected load context layout");

struct RemoteCall
{
    intptr_t stub;
    intptr_t stack_top;
    intptr_t function;
    intptr_t result_slot;
    uint64_t args[4];
};

enum class LoadResult
{
    Failed,
    Confirmed,
    Started,
    Again
};

int call_ptrace(int request, pid_t pid, caddr_t addr, int data);
int wait_for_stop(pid_t pid, int* status, int timeout_ms);
int remote_attach(pid_t pid);
int remote_detach(pid_t pid);
int remote_read(pid_t pid, intptr_t src, void* dst, size_t len);
int remote_write(pid_t pid, const void* src, intptr_t dst, size_t len);
int remote_read_running(pid_t pid, intptr_t src, void* dst, size_t len);
intptr_t remote_resolve_nid(pid_t pid, const char* nid);
bool loader_is_up(pid_t pid, intptr_t& load_fn, intptr_t& pthread_fn);
long remote_syscall(pid_t pid, int sysno, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6);
bool valid_mapping(intptr_t page, bool aligned);
int remote_access(pid_t pid, const std::string& path, int& code);
void remote_release_region(pid_t pid, intptr_t region);
intptr_t remote_new_region(pid_t pid);
LoadResult classify_load_result(long result);
LoadResult load_plugin(pid_t pid, const std::string& path, bool blocking);
