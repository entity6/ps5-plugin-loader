#include "common.hpp"
#include "config.hpp"
#include "padhook.hpp"

FILE* g_log = nullptr;
long g_log_start_ms = 0;

long now_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

std::string format(const char* fmt, va_list args)
{
    char buffer[2048];
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    return buffer;
}

std::string format(const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    std::string out = format(fmt, args);
    va_end(args);
    return out;
}
const char* severity_prefix(LogSeverity severity)
{
    switch (severity)
    {
        case LogSeverity::Warn:
            return "WARN";
        case LogSeverity::Error:
            return "ERROR";
        case LogSeverity::Critical:
            return "CRITICAL";
        default:
            return "INFO";
    }
}

void log_emit(const char* prefix, const std::string& message)
{
    long ms = now_ms() - g_log_start_ms;
    char line[2200];

    if (g_log)
    {
        if (prefix)
            snprintf(line, sizeof(line), "[%7ld ms] [%s] %s\n", ms, prefix, message.c_str());
        else
            snprintf(line, sizeof(line), "[%7ld ms] %s\n", ms, message.c_str());
        fputs(line, g_log);
        fflush(g_log);
    }
    if (g_options.console_log)
    {
        if (prefix)
            printf("[%7ld ms] [%s] %s\n", ms, prefix, message.c_str());
        else
            printf("[%7ld ms] %s\n", ms, message.c_str());
        fflush(stdout);
    }
}

void logf(const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    std::string message = format(fmt, args);
    va_end(args);
    log_emit(nullptr, message);
}

void logf_sev(LogSeverity severity, const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    std::string message = format(fmt, args);
    va_end(args);
    log_emit(severity_prefix(severity), message);
}

void log_open(const char* path)
{
    if (!g_options.debug_log || g_log)
        return;

    struct stat info = {};
    if (stat(path, &info) == 0 && info.st_size > 4 * 1024 * 1024)
        unlink(path);

    g_log = fopen(path, "a");
    if (g_log_start_ms == 0)
        g_log_start_ms = now_ms();
}

void padhook_log(int severity, const char* message)
{
    LogSeverity level = LogSeverity::Info;

    switch (severity)
    {
        case padhook::kWarn:
            level = LogSeverity::Warn;
            break;
        case padhook::kError:
            level = LogSeverity::Error;
            break;
        case padhook::kCritical:
            level = LogSeverity::Critical;
            break;
        default:
            break;
    }
    logf_sev(level, "[padhook] %s", message);
}

void notify(const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    std::string message = format(fmt, args);
    va_end(args);

    struct
    {
        char unused[45];
        char text[3075];
    } request = {};

    snprintf(request.text, sizeof(request.text), "%s", message.c_str());
    sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
}

void console_out(const char* fmt, ...)
{
    if (!g_options.console_log)
        return;

    va_list args;
    va_start(args, fmt);
    std::string message = format(fmt, args);
    va_end(args);

    printf("ploader: %s\n", message.c_str());
    fflush(stdout);
}

bool iequals(const std::string& a, const std::string& b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
            return false;
    return true;
}

bool has_extension(const std::string& path, const char* extension)
{
    size_t length = strlen(extension);
    return path.size() >= length && iequals(path.substr(path.size() - length), extension);
}

std::string trim(const std::string& text)
{
    size_t begin = 0;
    size_t end = text.size();

    while (begin < end && isspace((unsigned char)text[begin]))
        begin++;
    while (end > begin && isspace((unsigned char)text[end - 1]))
        end--;
    return text.substr(begin, end - begin);
}

const char* file_name(const char* path)
{
    const char* slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}
