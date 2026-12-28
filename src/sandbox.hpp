#pragma once

#include "common.hpp"

struct Credentials
{
    intptr_t ucred = 0;
    uid_t uid = 0;
    uid_t ruid = 0;
    uid_t svuid = 0;
    gid_t rgid = 0;
    gid_t svgid = 0;
    uint32_t ngroups = 0;
    uint64_t authid = 0;
    uint8_t caps[16] = {};
    uint8_t attrs[32] = {};
    intptr_t rootdir = 0;
    intptr_t jaildir = 0;
};

bool capture_credentials(pid_t pid, Credentials& out, bool quiet = false);
bool credentials_intact(pid_t pid, const Credentials& creds);
bool grant_ucred(pid_t pid);
bool grant_sandbox(pid_t pid);
bool restore_credentials(pid_t pid, const Credentials& creds);
bool mount_system_data(pid_t pid, const std::string& title, std::vector<std::string>& mounts);
void unmount_data_mounts(const std::string& title, std::vector<std::string>& mounts, bool& data_mounted);
void repair_target_data(pid_t pid);
