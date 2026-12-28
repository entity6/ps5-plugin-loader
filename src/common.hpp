#pragma once

#include <ps5/kernel.h>

#include <dlfcn.h>
#include <elf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <machine/reg.h>
#include <pthread.h>
#include <signal.h>
#include <sys/time.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <list>
#include <map>
#include <string>
#include <unordered_set>
#include <vector>

enum class LogSeverity
{
    Info,
    Warn,
    Error,
    Critical
};

extern "C" {
int sceKernelGetProcessName(pid_t pid, char* name);
int sceKernelGetAppInfo(pid_t pid, void* info);
int sceKernelSendNotificationRequest(int, const void*, size_t, int);
int kernel_proc_getpaddr(pid_t pid, intptr_t addr, intptr_t* paddr, size_t* len);
extern intptr_t KERNEL_ADDRESS_DMAP_BASE;
}

constexpr const char* kConfigPath = "/data/plugins/ploader.toml";
constexpr const char* kLogPath = "/data/plugins/ploader.log";
constexpr const char* kLockPath = "/data/plugins/ploader.lock";
constexpr const char* kPluginDir = "/data/plugins/";

constexpr uint64_t kAuthidDebugger = 0x4800000000010003ULL;
constexpr uint64_t kAuthidSystem = 0x4801000000000013ULL;

constexpr const char* kNidLoadStartModule = "wzvqT4UqKX8";
constexpr const char* kNidPthreadCreate = "OxhIB8LB-PQ";
constexpr const char* kNidGetpid = "HoLVWNanBBc";

constexpr long kScanIntervalMs = 50;
constexpr long kRetryMs = 50;
constexpr long kSlowRetryMs = 1000;
constexpr long kBindRetryMs = 2500;
constexpr int kBindPasses = 3;
constexpr long kImageWaitMs = 5000;
constexpr long kLoadWaitMs = 30000;
constexpr long kBlockingLoadWaitMs = 120000;
constexpr long kBlockingRetryMs = 250;
constexpr long kDepWaitMs = 15000;
constexpr int kMaxRefusals = 200;

constexpr intptr_t kRegionBlock = 0x4000;
constexpr intptr_t kRegionSize = 0x10000;
constexpr intptr_t kRegionStub = 0x0100;
constexpr intptr_t kRegionContext = 0x4000;
constexpr intptr_t kRegionThread = 0x4800;
constexpr intptr_t kRegionStackTop = kRegionSize;
constexpr intptr_t kModulePathOffset = 0x0100;

constexpr int64_t kPending = INT64_MIN;

constexpr int kMaxPluginsPerTitle = 16;
constexpr int kMaxTrackedTargets = 256;
constexpr int kMaxSeenPids = 1024;

extern FILE* g_log;
extern long g_log_start_ms;

long now_ms();
std::string format(const char* fmt, ...);
std::string format(const char* fmt, va_list args);
void logf(const char* fmt, ...);
void logf_sev(LogSeverity severity, const char* fmt, ...);
void log_open(const char* path);
void padhook_log(int severity, const char* message);
void notify(const char* fmt, ...);
void console_out(const char* fmt, ...);
bool iequals(const std::string& a, const std::string& b);
bool has_extension(const std::string& path, const char* extension);
std::string trim(const std::string& text);
const char* file_name(const char* path);
