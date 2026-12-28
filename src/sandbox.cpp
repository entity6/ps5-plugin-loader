#include "sandbox.hpp"
#include "process.hpp"

bool capture_credentials(pid_t pid, Credentials& out, bool quiet)
{
    if (pid <= 1)
        return false;
    if (kernel_get_proc(pid) == 0)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn, "capture_credentials: kernel_get_proc(%d) failed", pid);
        return false;
    }

    out = Credentials();
    out.ucred = kernel_get_proc_ucred(pid);
    out.uid = kernel_get_ucred_uid(pid);
    out.ruid = kernel_get_ucred_ruid(pid);
    out.svuid = kernel_get_ucred_svuid(pid);
    out.rgid = kernel_get_ucred_rgid(pid);
    out.svgid = kernel_get_ucred_svgid(pid);
    out.authid = kernel_get_ucred_authid(pid);

    if (!out.ucred)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn, "capture_credentials: pid %d reports a zero ucred", pid);
        return false;
    }
    if (!out.authid)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn, "capture_credentials: pid %d reports a zero authid", pid);
        return false;
    }
    if (kernel_copyout(out.ucred + 0x10, &out.ngroups, sizeof(out.ngroups)) < 0)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn,
                     "capture_credentials: cannot read the "
                     "group count of pid %d",
                     pid);
        return false;
    }
    if (kernel_get_ucred_caps(pid, out.caps) < 0)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn, "capture_credentials: cannot read the caps of pid %d", pid);
        return false;
    }
    if (kernel_get_ucred_attrs(pid, out.attrs) < 0)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn, "capture_credentials: cannot read the attrs of pid %d", pid);
        return false;
    }

    out.rootdir = kernel_get_proc_rootdir(pid);
    out.jaildir = kernel_get_proc_jaildir(pid);
    if (!out.rootdir || !out.jaildir)
    {
        if (!quiet)
            logf_sev(LogSeverity::Warn,
                     "capture_credentials: pid %d reports "
                     "rootdir=%#lx jaildir=%#lx",
                     pid, (unsigned long)out.rootdir, (unsigned long)out.jaildir);
        return false;
    }
    return true;
}

bool credentials_intact(pid_t pid, const Credentials& creds)
{
    intptr_t rootdir = kernel_get_proc_rootdir(pid);
    intptr_t jaildir = kernel_get_proc_jaildir(pid);

    if (rootdir != creds.rootdir || jaildir != creds.jaildir)
    {
        logf_sev(LogSeverity::Error,
                 "pid %d: sandbox not restored "
                 "(rootdir=%#lx want %#lx, jaildir=%#lx want %#lx)",
                 pid, (unsigned long)rootdir, (unsigned long)creds.rootdir, (unsigned long)jaildir, (unsigned long)creds.jaildir);
        return false;
    }
    return true;
}

bool grant_ucred(pid_t pid)
{
    static const uint8_t full_caps[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    };

    if (pid <= 1 || kernel_get_proc(pid) == 0)
        return false;
    if (kernel_set_ucred_uid(pid, 0) != 0 || kernel_set_ucred_ruid(pid, 0) != 0 || kernel_set_ucred_svuid(pid, 0) != 0 || kernel_set_ucred_rgid(pid, 0) != 0 || kernel_set_ucred_svgid(pid, 0) != 0 || kernel_set_ucred_caps(pid, full_caps) != 0)
        return false;

    uint8_t attrs[32] = {};
    if (kernel_get_ucred_attrs(pid, attrs) != 0)
        return false;
    attrs[3] |= 0x80;
    return kernel_set_ucred_attrs(pid, attrs) == 0;
}

bool grant_sandbox(pid_t pid)
{
    intptr_t root = kernel_get_root_vnode();
    if (!root)
        return false;
    return kernel_set_proc_rootdir(pid, root) == 0 && kernel_set_proc_jaildir(pid, root) == 0;
}

bool restore_credentials(pid_t pid, const Credentials& creds)
{
    if (pid <= 1 || !creds.ucred)
        return false;

    if (kernel_set_ucred_uid(pid, creds.uid) != 0 || kernel_set_ucred_ruid(pid, creds.ruid) != 0 || kernel_set_ucred_svuid(pid, creds.svuid) != 0 || kernel_set_ucred_rgid(pid, creds.rgid) != 0 || kernel_set_ucred_svgid(pid, creds.svgid) != 0 || kernel_set_ucred_authid(pid, creds.authid) != 0 || kernel_set_ucred_caps(pid, creds.caps) != 0 || kernel_set_ucred_attrs(pid, creds.attrs) != 0)
        return false;
    if (kernel_set_proc_rootdir(pid, creds.rootdir) != 0 || kernel_set_proc_jaildir(pid, creds.jaildir) != 0)
        return false;

    kernel_copyin(&creds.ngroups, creds.ucred + 0x10, sizeof(creds.ngroups));
    return true;
}

struct SystemCreds
{
    Credentials saved;
    bool captured = false;
    bool elevated = false;
    int authid_rc = -1;
    uint64_t authid = 0;
    pid_t pid;

    explicit SystemCreds(pid_t target) : pid(target)
    {
        captured = capture_credentials(pid, saved, true);
        authid = captured ? saved.authid : kernel_get_ucred_authid(pid);
        authid_rc = kernel_set_ucred_authid(pid, kAuthidSystem);
        elevated = authid_rc == 0 && grant_ucred(pid);
    }

    void restore()
    {
        if (captured)
        {
            restore_credentials(pid, saved);
            captured = false;
        }
        else if (authid)
        {
            kernel_set_ucred_authid(pid, authid);
            authid = 0;
        }
    }

    ~SystemCreds()
    {
        if (captured || authid)
            restore();
    }
};

int mount_nullfs(const char* source, const char* target)
{
    const char* const values[] = {"fstype", "nullfs", "from", source, "fspath", target};
    struct iovec iov[6] = {};

    for (int i = 0; i < 6; i++)
        iov[i] = {(void*)values[i], strlen(values[i]) + 1};
    return nmount(iov, 6, 0);
}

constexpr int kDataTreeDepth = 8;

struct TreeWidenStats
{
    int files = 0;
    int dirs = 0;
    int chmod_fail = 0;
    int chown_fail = 0;
};

bool has_module_extension(const char* name)
{
    size_t length = strlen(name);
    return (length > 4 && iequals(name + length - 4, ".prx")) || (length > 5 && iequals(name + length - 5, ".sprx")) || (length > 4 && iequals(name + length - 4, ".elf"));
}

void widen_tree_to_title(const char* dir, int depth, uid_t owner, gid_t group, bool change_owner, TreeWidenStats& stats)
{
    DIR* d = opendir(dir);
    if (!d)
        return;

    struct dirent* ent;
    while ((ent = readdir(d)))
    {
        const char* name = ent->d_name;
        if (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2])))
            continue;

        std::string path = std::string(dir) + "/" + name;
        struct stat st;
        if (lstat(path.c_str(), &st) != 0)
            continue;

        if (S_ISDIR(st.st_mode))
        {
            if (chmod(path.c_str(), 0777) != 0)
                stats.chmod_fail++;
            else
                stats.dirs++;
            if (change_owner && lchown(path.c_str(), owner, group) != 0)
                stats.chown_fail++;
            if (depth < kDataTreeDepth)
                widen_tree_to_title(path.c_str(), depth + 1, owner, group, change_owner, stats);
        }
        else if (S_ISREG(st.st_mode))
        {
            mode_t mode = has_module_extension(name) ? 0777 : (0666 | (st.st_mode & 0111));
            if (chmod(path.c_str(), mode) != 0)
                stats.chmod_fail++;
            else
                stats.files++;
            if (change_owner && lchown(path.c_str(), owner, group) != 0)
                stats.chown_fail++;
        }
    }
    closedir(d);
}

void repair_data_tree(uid_t owner, gid_t group)
{
    TreeWidenStats stats;
    widen_tree_to_title("/data/plugins", 0, owner, group, true, stats);
    logf("bind: relaxed %d file(s) and %d dir(s) below /data/plugins "
         "(%d chmod fails, %d chown fails)",
         stats.files, stats.dirs, stats.chmod_fail, stats.chown_fail);
}

void repair_data_tree_as_system(uid_t owner, gid_t group)
{
    SystemCreds creds(getpid());

    if (creds.elevated)
        repair_data_tree(owner, group);
    else
        logf("bind: cannot elevate own privileges for chmod/chown "
             "(authidrc %d, errno %d)",
             creds.authid_rc, errno);
    creds.restore();
}

void repair_target_data(pid_t pid)
{
    uid_t owner = kernel_get_ucred_uid(pid);
    gid_t group = kernel_get_ucred_rgid(pid);

    if (owner == (uid_t)-1)
        owner = getuid();
    if (group == (gid_t)-1)
        group = getgid();
    repair_data_tree_as_system(owner, group);
}

std::string find_sandbox_root(const std::string& title, pid_t pid)
{
    char link[PATH_MAX];
    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/root", (int)pid);

    ssize_t len = readlink(proc_path, link, sizeof(link) - 1);
    if (len > 0)
    {
        link[len] = '\0';
        std::string path(link);
        std::string needle = "/mnt/sandbox/" + title + "_";

        if (path.find(needle) == 0)
        {
            if (path.find("..") != std::string::npos)
            {
                logf_sev(LogSeverity::Warn,
                         "bind: sandbox root for %s "
                         "contains '..' (%s); ignoring it",
                         title.c_str(), path.c_str());
            }
            else
            {
                struct stat st;
                if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
                {
                    logf_sev(LogSeverity::Warn,
                             "bind: sandbox root for %s "
                             "is not a real directory (%s); ignoring it",
                             title.c_str(), path.c_str());
                }
                else
                    return path;
            }
        }
    }

    std::string prefix = title + "_";
    std::string fallback;
    DIR* d = opendir("/mnt/sandbox");
    if (!d)
        return {};

    struct dirent* ent;
    while ((ent = readdir(d)))
    {
        std::string name = ent->d_name;
        if (name.compare(0, prefix.size(), prefix) != 0)
            continue;
        if (name.find("..") != std::string::npos)
            continue;

        std::string base = "/mnt/sandbox/" + name;
        std::string eboot = base + "/app0/eboot.bin";
        struct stat st;

        if (stat(eboot.c_str(), &st) == 0)
        {
            closedir(d);
            return base;
        }
        if (fallback.empty() && stat(base.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
            fallback = base;
    }

    closedir(d);
    return fallback;
}

bool mount_system_data(pid_t pid, const std::string& title, std::vector<std::string>& mounts)
{
    std::string root = find_sandbox_root(title, pid);
    if (root.empty())
    {
        logf("bind: sandbox root for %s not found", title.c_str());
        return false;
    }

    std::string mount_point = root + "/data";
    SystemCreds creds(getpid());

    if (!creds.elevated)
        logf("bind: cannot elevate own privileges (authidrc %d, errno %d)", creds.authid_rc, errno);

    if (mkdir(mount_point.c_str(), 0777) != 0 && errno != EEXIST)
    {
        logf("bind: mkdir %s: %s", mount_point.c_str(), strerror(errno));
        creds.restore();
        return false;
    }
    chmod(mount_point.c_str(), 0777);

    struct statfs existing;
    if (statfs(mount_point.c_str(), &existing) == 0)
        logf("bind: %s is already mounted (from \"%.*s\", fstype \"%.*s\"); "
             "forcing the unmount first",
             mount_point.c_str(), (int)sizeof(existing.f_mntfromname), existing.f_mntfromname, (int)sizeof(existing.f_fstypename), existing.f_fstypename);

    if (unmount(mount_point.c_str(), MNT_FORCE) != 0)
        logf("bind: unmount %s before the (re)mount failed (errno %d); "
             "attempting the mount anyway",
             mount_point.c_str(), errno);

    errno = 0;
    int rc = mount_nullfs("/data", mount_point.c_str());
    int mount_errno = errno;
    creds.restore();

    if (rc != 0)
    {
        logf("bind: nmount /data -> %s: %s (errno %d)", mount_point.c_str(), strerror(mount_errno), mount_errno);
        return false;
    }

    mounts.push_back(mount_point);
    logf("bind: /data mounted at %s; the game's own root/sandbox is "
         "untouched (save stays intact)",
         mount_point.c_str());
    return true;
}

void unmount_data_mounts(const std::string& title, std::vector<std::string>& mounts, bool& data_mounted)
{
    for (const std::string& mount : mounts)
    {
        if (unmount(mount.c_str(), MNT_FORCE) == 0)
        {
            logf("[%s] unmounted %s", title.c_str(), mount.c_str());
            rmdir(mount.c_str());
        }
    }
    mounts.clear();
    data_mounted = false;
}
