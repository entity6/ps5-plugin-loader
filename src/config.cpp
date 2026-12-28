#include "config.hpp"
#include <algorithm>

Options g_options;
std::vector<PluginConfig> g_plugins;
std::string g_warning;

void strip_comment(std::string& line)
{
    char quote = '\0';

    for (size_t i = 0; i < line.size(); i++)
    {
        char c = line[i];

        if (quote != '\0')
        {
            if (c == '\\' && quote == '"' && i + 1 < line.size())
                i++;
            else if (c == quote)
                quote = '\0';
            continue;
        }
        if (c == '"' || c == '\'')
        {
            quote = c;
            continue;
        }
        if ((c == '#' || c == ';') && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t'))
        {
            line.resize(i);
            return;
        }
    }
}

bool parse_bool(const std::string& value, int& out)
{
    static const char* const yes[] = {"1", "true", "yes", "on"};
    static const char* const no[] = {"0", "false", "no", "off"};

    for (const char* word : yes)
    {
        if (iequals(value, word))
        {
            out = 1;
            return true;
        }
    }
    for (const char* word : no)
    {
        if (iequals(value, word))
        {
            out = 0;
            return true;
        }
    }
    return false;
}

bool parse_int(const std::string& value, int& out)
{
    errno = 0;
    char* end = nullptr;
    long parsed = strtol(value.c_str(), &end, 10);

    if (end == value.c_str() || errno == ERANGE)
        return false;
    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return false;
    out = (int)parsed;
    return true;
}

std::string parse_string(const std::string& value)
{
    if (value.empty())
        return {};

    char quote = value[0];
    if (quote != '"' && quote != '\'')
        return trim(value);

    std::string out;
    for (size_t i = 1; i < value.size(); i++)
    {
        char c = value[i];

        if (c == quote)
            return out;
        if (c == '\\' && i + 1 < value.size())
        {
            char next = value[++i];
            if (next == 'n')
                out.push_back('\n');
            else if (next == 't')
                out.push_back('\t');
            else
                out.push_back(next);
            continue;
        }
        out.push_back(c);
    }
    return {};
}

void set_warning(const std::string& warning)
{
    if (!g_warning.empty())
        g_warning += "; ";
    g_warning += warning;
}

std::string normalize_path(const std::string& path)
{
    if (path.empty() || path.size() > 255 || path.find("..") != std::string::npos)
        return {};
    if (path[0] == '/')
        return path;
    return std::string(kPluginDir) + path;
}

void apply_loader_option(const std::string& key, const std::string& value)
{
    int parsed = 0;

    if (iequals(key, "timeout_s"))
    {
        if (!parse_int(value, parsed) || parsed < 0 || parsed > 86400)
            set_warning("bad timeout_s value");
        else
            g_options.timeout_s = parsed;
    }
    else if (iequals(key, "debug_log"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad debug_log value");
        else
            g_options.debug_log = parsed;
    }
    else if (iequals(key, "console_log"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad console_log value");
        else
            g_options.console_log = parsed;
    }
    else if (iequals(key, "delay_ms") || iequals(key, "plugin_delay_ms"))
    {
        if (!parse_int(value, parsed) || parsed < 0 || parsed > 60000)
            set_warning("bad delay_ms value");
        else
            g_options.delay_ms = parsed;
    }
    else if (iequals(key, "expose_data"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad expose_data value");
        else
            g_options.expose_data = parsed;
    }
    else if (iequals(key, "blocking"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad blocking value");
        else
            g_options.blocking = parsed;
    }
    else
        set_warning("unknown option " + key);
}

void apply_plugin_option(PluginConfig& pending, bool& started, const std::string& key, const std::string& value)
{
    int parsed = 0;

    started = true;

    if (iequals(key, "title") || iequals(key, "title_id"))
    {
        pending.title = parse_string(value);
        if (pending.title.empty())
            set_warning("bad plugin title");
    }
    else if (iequals(key, "path"))
    {
        pending.path = parse_string(value);
        if (pending.path.empty())
            set_warning("bad plugin path");
    }
    else if (iequals(key, "inject"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad inject value");
        else
            pending.inject = parsed;
    }
    else if (iequals(key, "delay_ms"))
    {
        if (!parse_int(value, parsed) || parsed < 0 || parsed > 60000)
            set_warning("bad delay_ms value");
        else
            pending.delay_ms = parsed;
    }
    else if (iequals(key, "blocking"))
    {
        if (!parse_bool(value, parsed))
            set_warning("bad blocking value");
        else
            pending.blocking = parsed;
    }
    else
        set_warning("unknown option " + key);
}

void flush_plugin(PluginConfig& pending, bool& started)
{
    if (!started)
        return;

    PluginConfig done = pending;
    pending = PluginConfig();
    started = false;

    if (done.path.empty())
    {
        set_warning("a plugin has no path");
        return;
    }
    if (done.title.empty())
    {
        set_warning("plugin " + done.path + " has no title");
        return;
    }

    std::string path = normalize_path(done.path);
    if (path.empty())
    {
        set_warning("bad plugin path " + done.path);
        return;
    }
    done.path = path;
    g_plugins.push_back(done);
}

bool config_load(const char* path)
{
    g_options = Options();
    g_plugins.clear();
    g_warning.clear();

    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;

    std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    if (text.size() >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF)
        text.erase(0, 3);

    std::string normalized;
    normalized.reserve(text.size());
    for (char c : text)
    {
        if (c == '\0')
            continue;
        if (c == '\r')
            c = '\n';
        normalized.push_back(c);
    }

    enum Section
    {
        kNone,
        kLoader,
        kPlugin
    } section = kNone;
    PluginConfig pending;
    bool pending_started = false;

    size_t cursor = 0;
    while (cursor <= normalized.size())
    {
        size_t newline = normalized.find('\n', cursor);
        std::string line = normalized.substr(cursor, newline == std::string::npos ? std::string::npos : newline - cursor);

        strip_comment(line);
        line = trim(line);

        if (!line.empty())
        {
            if (line.front() == '[')
            {
                flush_plugin(pending, pending_started);

                size_t begin = 1;
                if (begin < line.size() && line[begin] == '[')
                    begin++;
                size_t end = line.find(']', begin);
                std::string table = end == std::string::npos ? std::string() : trim(line.substr(begin, end - begin));

                if (iequals(table, "loader"))
                    section = kLoader;
                else if (iequals(table, "plugin"))
                    section = kPlugin;
                else
                {
                    set_warning("unknown table [" + table + "]");
                    section = kNone;
                }
            }
            else
            {
                size_t equals = std::string::npos;
                char quote = '\0';

                for (size_t i = 0; i < line.size(); i++)
                {
                    char c = line[i];
                    if (quote != '\0')
                    {
                        if (c == quote)
                            quote = '\0';
                        continue;
                    }
                    if (c == '"' || c == '\'')
                    {
                        quote = c;
                        continue;
                    }
                    if (c == '=')
                    {
                        equals = i;
                        break;
                    }
                }

                if (equals == std::string::npos)
                    set_warning("cannot read line: " + line);
                else
                {
                    std::string key = trim(line.substr(0, equals));
                    std::string value = trim(line.substr(equals + 1));

                    if (section == kLoader)
                        apply_loader_option(key, value);
                    else if (section == kPlugin)
                        apply_plugin_option(pending, pending_started, key, value);
                    else
                        set_warning(key + " is outside any table");
                }
            }
        }

        if (newline == std::string::npos)
            break;
        cursor = newline + 1;
    }

    flush_plugin(pending, pending_started);
    return true;
}

bool has_enabled_plugins()
{
    for (const PluginConfig& plugin : g_plugins)
        if (plugin.inject != 0 && !plugin_format_error(plugin.title, plugin.path))
            return true;
    return false;
}

const char* plugin_format_error(const std::string& title, const std::string& path)
{
    if (title.size() >= 4 && title.compare(0, 4, "PPSA") == 0)
    {
        if (!has_extension(path, ".prx"))
            return "PPSA titles only accept .prx (raw ELF/PRX); .sprx is only for CUSA titles";
        return nullptr;
    }
    if (title.size() >= 4 && title.compare(0, 4, "CUSA") == 0)
    {
        if (!has_extension(path, ".prx") && !has_extension(path, ".sprx"))
            return "CUSA titles only accept .prx or .sprx";
        return nullptr;
    }
    if (!has_extension(path, ".prx") && !has_extension(path, ".sprx"))
        return "plugin path must end in .prx or .sprx";
    return nullptr;
}

std::vector<ResolvedPlugin> collect_plugins(const std::string& title)
{
    std::vector<ResolvedPlugin> out;

    auto add = [&](const PluginConfig& plugin) {
        if (plugin.inject == 0)
            return;
        if (plugin_format_error(title, plugin.path))
            return;
        for (const ResolvedPlugin& entry : out)
            if (iequals(entry.path, plugin.path))
                return;
        if ((int)out.size() >= kMaxPluginsPerTitle)
            return;

        ResolvedPlugin entry;
        entry.path = plugin.path;
        entry.delay_ms = plugin.delay_ms < 0 ? g_options.delay_ms : plugin.delay_ms;
        entry.blocking = (plugin.blocking < 0 ? g_options.blocking : plugin.blocking) != 0;
        out.push_back(entry);
    };

    std::vector<const PluginConfig*> wildcards;
    std::vector<const PluginConfig*> titled;

    for (const PluginConfig& plugin : g_plugins)
    {
        if (plugin.title == "*")
            wildcards.push_back(&plugin);
        else if (iequals(plugin.title, title))
            titled.push_back(&plugin);
    }
    for (const PluginConfig* plugin : wildcards)
        add(*plugin);
    for (const PluginConfig* plugin : titled)
        add(*plugin);
    return out;
}
