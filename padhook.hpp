#pragma once

#include <sys/types.h>

#include <string>

namespace padhook
{

    enum Severity
    {
        kInfo = 0,
        kWarn = 1,
        kError = 2,
        kCritical = 3,
    };

    using LogFn = void (*)(int severity, const char* message);

    void set_logger(LogFn log);

    bool is_protected_title(const std::string& title);

    enum class Result
    {
        Loaded,
        Pending,
        Failed,
    };

    struct Request
    {
        pid_t pid = -1;
        std::string title;
        std::string game_path;
        std::string source_path;
        uid_t owner = (uid_t)-1;
        gid_t group = (gid_t)-1;
        int timeout_s = 15;
    };

    Result inject(const Request& request);

}
