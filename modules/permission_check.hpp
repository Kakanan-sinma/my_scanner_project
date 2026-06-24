#ifndef PERMISSION_CHECK_HPP
#define PERMISSION_CHECK_HPP

#include <filesystem>
#include <string>

namespace fs = std::filesystem;

bool checkFileBehavior(const fs::directory_entry& entry);

bool isSUID(const fs::perms& p);

#endif
