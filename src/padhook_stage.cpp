#include "padhook_internal.hpp"

namespace padhook
{
    namespace detail
    {

        bool ensure_dir(const std::string& path)
        {
            if (mkdir(path.c_str(), 0777) == 0)
            {
                chmod(path.c_str(), 0777);
                return true;
            }
            return errno == EEXIST;
        }

        bool make_relative_dirs(const std::string& root, const std::string& relative)
        {
            std::string current = root;
            size_t pos = 0;

            while (pos < relative.size())
            {
                size_t slash = relative.find('/', pos);
                std::string part = relative.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
                if (!part.empty())
                {
                    current += '/';
                    current += part;
                    if (!ensure_dir(current))
                        return false;
                }
                if (slash == std::string::npos)
                    break;
                pos = slash + 1;
            }
            return true;
        }

        bool copy_file(const std::string& source, const std::string& target)
        {
            int in = open(source.c_str(), O_RDONLY);
            if (in < 0)
                return false;

            std::string temporary = target + ".ploader-new";
            int out = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0777);
            if (out < 0)
            {
                close(in);
                return false;
            }

            uint8_t buffer[65536];
            bool ok = true;
            long long total = 0;

            for (;;)
            {
                ssize_t got = read(in, buffer, sizeof(buffer));
                if (got < 0)
                {
                    ok = false;
                    break;
                }
                if (got == 0)
                    break;

                ssize_t done = 0;
                while (done < got)
                {
                    ssize_t written = write(out, buffer + done, (size_t)(got - done));
                    if (written <= 0)
                    {
                        ok = false;
                        break;
                    }
                    done += written;
                }
                if (!ok)
                    break;
                total += got;
            }
            close(in);
            close(out);

            if (!ok)
            {
                unlink(temporary.c_str());
                return false;
            }
            if (rename(temporary.c_str(), target.c_str()) != 0)
            {
                logf(padhook::kError,
                     "stage: cannot replace %s with the %lld-byte copy "
                     "(errno %d)",
                     target.c_str(), total, errno);
                unlink(temporary.c_str());
                return false;
            }
            chmod(target.c_str(), 0777);

            struct stat landed;
            if (stat(target.c_str(), &landed) != 0)
            {
                logf(padhook::kError, "stage: %s disappeared after the copy (errno %d)", target.c_str(), errno);
                return false;
            }
            if (landed.st_size != total)
            {
                logf(padhook::kError, "stage: %s is %lld bytes after the copy, expected %lld", target.c_str(), (long long)landed.st_size, total);
                return false;
            }
            return true;
        }

        std::string title_view(pid_t pid, const std::string& game_path)
        {
            char root[64];
            snprintf(root, sizeof(root), "/proc/%d/root", (int)pid);
            return std::string(root) + game_path;
        }

        bool same_module(const struct stat& a, const struct stat& b)
        {
            return a.st_ino == b.st_ino && a.st_size == b.st_size && a.st_mtime == b.st_mtime;
        }

        void log_title_view(pid_t pid, const std::string& game_path)
        {
            std::string path = title_view(pid, game_path);
            int fd = open(path.c_str(), O_RDONLY);

            if (fd < 0)
            {
                logf(padhook::kWarn, "stage: cannot open %s (errno %d)", path.c_str(), errno);
                return;
            }

            uint8_t head[32] = {};
            ssize_t got = read(fd, head, sizeof(head));
            close(fd);

            if (got <= 0)
            {
                logf(padhook::kWarn, "stage: %s returned %d bytes (errno %d)", path.c_str(), (int)got, errno);
                return;
            }
            logf(padhook::kInfo,
                 "stage: %s reads back %d bytes: %02x %02x %02x %02x "
                 "%02x %02x %02x %02x",
                 path.c_str(), (int)got, head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]);
        }

        std::string relative_game_path(const std::string& game_path)
        {
            const std::string prefix = "/data/";
            if (game_path.compare(0, prefix.size(), prefix) != 0)
                return std::string();
            return game_path.substr(prefix.size());
        }

        int stage_prx(const padhook::Request& request)
        {
            std::string relative = relative_game_path(request.game_path);

            if (relative.empty() || relative.find("..") != std::string::npos)
            {
                logf(padhook::kError,
                     "stage: refusing to stage \"%s\" (a PPSA title only "
                     "sees files under /data)",
                     request.game_path.c_str());
                return -1;
            }

            struct stat source;
            if (stat(request.source_path.c_str(), &source) != 0)
            {
                logf(padhook::kError, "stage: cannot stat %s (errno %d)", request.source_path.c_str(), errno);
                return -1;
            }
            if (source.st_size <= 0)
            {
                logf(padhook::kError,
                     "stage: %s is empty (%lld bytes); copy the plugin "
                     "to the console again",
                     request.source_path.c_str(), (long long)source.st_size);
                return -1;
            }

            const std::string view_path = title_view(request.pid, request.game_path);
            struct stat view;

            if (stat(view_path.c_str(), &view) == 0 && S_ISREG(view.st_mode) && same_module(view, source))
            {
                logf(padhook::kInfo,
                     "stage: the title already sees %s (%lld bytes); "
                     "nothing to copy",
                     request.game_path.c_str(), (long long)view.st_size);
                log_title_view(request.pid, request.game_path);
                return 1;
            }

            std::string prefix = request.title + "_";
            DIR* dir = opendir("/mnt/sandbox");
            if (!dir)
            {
                logf(padhook::kWarn, "stage: cannot open /mnt/sandbox (errno %d)", errno);
                return 0;
            }

            int staged = 0;
            int found = 0;
            struct dirent* entry;

            while ((entry = readdir(dir)))
            {
                std::string name = entry->d_name;
                if (name.compare(0, prefix.size(), prefix) != 0)
                    continue;
                if (name.find("..") != std::string::npos)
                    continue;

                std::string data_root = "/mnt/sandbox/" + name + "/data";
                struct stat root_stat;
                if (stat(data_root.c_str(), &root_stat) != 0)
                    continue;

                found++;
                std::string target = data_root + "/" + relative;
                size_t slash = relative.rfind('/');
                if (slash != std::string::npos && !make_relative_dirs(data_root, relative.substr(0, slash)))
                {
                    logf(padhook::kWarn, "stage: cannot create the folders for %s (errno %d)", target.c_str(), errno);
                    continue;
                }

                struct stat existing;
                if (stat(target.c_str(), &existing) == 0 && same_module(existing, source))
                {
                    staged++;
                    continue;
                }
                if (!copy_file(request.source_path, target))
                {
                    logf(padhook::kWarn, "stage: cannot copy to %s (errno %d)", target.c_str(), errno);
                    continue;
                }
                if (request.owner != (uid_t)-1 || request.group != (gid_t)-1)
                    chown(target.c_str(), request.owner, request.group);
                staged++;
            }
            closedir(dir);

            if (staged == 0)
            {
                if (found == 0)
                {
                    logf(padhook::kWarn, "stage: /mnt/sandbox/%s_*/data is not there yet", request.title.c_str());
                    return 0;
                }
                logf(padhook::kError, "stage: could not write %s into any of the %d sandbox(es)", relative.c_str(), found);
                return -1;
            }

            logf(padhook::kInfo, "stage: %s staged in %d sandbox(es)", relative.c_str(), staged);

            if (stat(view_path.c_str(), &view) == 0)
                logf(padhook::kInfo, "stage: the title now sees %s (%lld bytes, mode %o)", request.game_path.c_str(), (long long)view.st_size, view.st_mode & 0777);
            else
                logf(padhook::kWarn, "stage: the title cannot see %s (errno %d)", request.game_path.c_str(), errno);

            log_title_view(request.pid, request.game_path);

            if (stat(request.source_path.c_str(), &view) == 0 && view.st_size != source.st_size)
                logf(padhook::kError, "stage: %s changed size while staging (%lld -> %lld bytes)", request.source_path.c_str(), (long long)source.st_size, (long long)view.st_size);
            return staged;
        }

    }
}
