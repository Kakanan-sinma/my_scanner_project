#ifndef HASH_CHECK_HPP
#define HASH_CHECK_HPP

#include <string>

std::string calculate_file_hash(const std::string& file_path, const std::string& algorithm = "sha256");

#endif
