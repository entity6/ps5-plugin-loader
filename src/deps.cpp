#include "deps.hpp"
#include "process.hpp"
#include <elf.h>
#include <limits.h>

constexpr int kMaxDependencies = 32;
constexpr size_t kDependencyNameLen = 64;
constexpr long kDynlibStringBase = 0x18;

bool looks_like_module_name(const char* name, size_t length)
{
    if (length < 5 || length >= kDependencyNameLen)
        return false;
    for (size_t i = 0; i < length; i++)
        if (name[i] < 0x20 || name[i] > 0x7e)
            return false;
    return strcmp(name + length - 4, ".prx") == 0 || strncmp(name + length - 5, ".sprx", 5) == 0;
}

void read_declared_dependencies(FILE* file, PluginDeps& deps)
{
    auto read_at = [file](long offset, void* out, size_t size) {
        return fseek(file, offset, SEEK_SET) == 0 && fread(out, 1, size, file) == size;
    };

    auto dependency_name_at = [&](long dynlib_offset, uint64_t name_offset, std::string& out) {
        const long bases[] = {dynlib_offset + kDynlibStringBase, dynlib_offset, 0};

        for (long base : bases)
        {
            char buffer[kDependencyNameLen];

            if (base < 0 || name_offset > (uint64_t)LONG_MAX)
                continue;
            if (!read_at(base + (long)name_offset, buffer, sizeof(buffer)))
                continue;

            size_t length = strnlen(buffer, sizeof(buffer));
            if (!looks_like_module_name(buffer, length))
                continue;
            out.assign(buffer, length);
            return true;
        }
        return false;
    };

    Elf64_Ehdr header = {};

    if (!read_at(0, &header, sizeof(header)))
    {
        deps.reason = "cannot read the ELF header";
        return;
    }
    if (memcmp(header.e_ident,
               "\x7f"
               "ELF",
               4) != 0)
    {
        deps.reason = "not an ELF module";
        return;
    }
    if (header.e_phentsize != sizeof(Elf64_Phdr) || header.e_phnum == 0 || header.e_phnum > 64)
    {
        deps.reason = format("unexpected program headers (%u)", header.e_phnum);
        return;
    }

    long dynamic_offset = -1;
    long dynlib_offset = -1;
    size_t dynamic_size = 0;

    for (int i = 0; i < header.e_phnum; i++)
    {
        Elf64_Phdr phdr = {};
        long offset = (long)header.e_phoff + (long)i * sizeof(phdr);

        if (!read_at(offset, &phdr, sizeof(phdr)))
        {
            deps.reason = "an unreadable program header";
            return;
        }
        if (phdr.p_type == PT_DYNAMIC)
        {
            dynamic_offset = (long)phdr.p_offset;
            dynamic_size = phdr.p_filesz;
        }
        else if (phdr.p_type == PT_DYNLIBDATA)
            dynlib_offset = (long)phdr.p_offset;
    }

    if (dynamic_offset < 0 || dynlib_offset < 0)
    {
        deps.reason = "no dynamic table";
        return;
    }

    int needed = 0;

    for (size_t offset = 0; offset + sizeof(Elf64_Dyn) <= dynamic_size; offset += sizeof(Elf64_Dyn))
    {
        Elf64_Dyn entry = {};

        if (!read_at(dynamic_offset + (long)offset, &entry, sizeof(entry)))
            break;
        if (entry.d_tag == DT_NULL)
            break;
        if (entry.d_tag != DT_NEEDED)
            continue;

        needed++;

        std::string name;
        if (!dependency_name_at(dynlib_offset, entry.d_un.d_val, name))
            continue;
        if (std::find(deps.declared.begin(), deps.declared.end(), name) != deps.declared.end())
            continue;
        if ((int)deps.declared.size() >= kMaxDependencies)
            continue;
        deps.declared.push_back(name);
    }

    if (needed > 0 && deps.declared.empty())
        deps.reason = "declared dependencies could not be named";
}

long long plugin_file_stamp(const std::string& path)
{
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return -1;
    return ((long long)st.st_mtime << 32) ^ (long long)st.st_size;
}

const PluginDeps& plugin_deps(const std::string& path)
{
    static std::map<std::string, PluginDeps> cache;
    long long stamp = plugin_file_stamp(path);
    auto cached = cache.find(path);

    if (cached != cache.end())
    {
        if (cached->second.stamp == stamp)
            return cached->second;
        logf("deps %s: changed on disk; re-reading the dependency table", path.c_str());
        cache.erase(cached);
    }

    PluginDeps deps;
    FILE* file = fopen(path.c_str(), "rb");

    if (!file)
        deps.reason = format("cannot open (errno %d)", errno);
    else
    {
        read_declared_dependencies(file, deps);
        fclose(file);
        deps.readable = deps.reason.empty();
    }
    deps.stamp = stamp;
    return cache.emplace(path, deps).first->second;
}

int missing_dependencies(pid_t pid, const std::string& path, std::vector<std::string>& missing)
{
    const PluginDeps& deps = plugin_deps(path);

    missing.clear();
    for (const std::string& name : deps.declared)
        if (!module_loaded(pid, name.c_str()))
            missing.push_back(name);
    return (int)missing.size();
}

std::string join_names(const std::vector<std::string>& names)
{
    std::string out;
    for (const std::string& name : names)
        out += std::string(out.empty() ? "" : ", ") + name;
    return out;
}

std::string dependencies_text(pid_t pid, const std::string& path)
{
    const PluginDeps& deps = plugin_deps(path);

    if (!deps.readable)
        return format("deps unreadable (%s)", deps.reason.c_str());
    if (deps.declared.empty())
        return "no deps declared";

    std::vector<std::string> missing;
    missing_dependencies(pid, path, missing);
    int loaded = (int)deps.declared.size() - (int)missing.size();

    if (missing.empty())
        return format("deps %d/%d loaded", loaded, (int)deps.declared.size());
    return format("deps %d/%d loaded, missing %s", loaded, (int)deps.declared.size(), join_names(missing).c_str());
}

void log_plugin_deps(const std::string& path)
{
    const PluginDeps& deps = plugin_deps(path);

    if (!deps.readable)
        logf("deps %s: unreadable (%s); injection will not wait for libraries", path.c_str(), deps.reason.c_str());
    else if (deps.declared.empty())
        logf("deps %s: none declared", path.c_str());
    else
        logf("deps %s: %d declared: %s", path.c_str(), (int)deps.declared.size(), join_names(deps.declared).c_str());
}
