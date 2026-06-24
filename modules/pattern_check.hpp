#ifndef PATTERN_CHECK_HPP
#define PATTERN_CHECK_HPP

#include <filesystem>
#include <string>

namespace fs = std::filesystem;

bool checkFilePatterns(const fs::directory_entry& entry);

#endif
