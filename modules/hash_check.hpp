#ifndef HASH_CHECK_HPP
#define HASH_CHECK_HPP

#include <string>
#include <unordered_set>

std::string calculate_file_hash(const std::string& file_path, const std::string& algorithm = "sha256");

std::unordered_set<std::string> load_hash_list(const std::string& hash_file_path);

bool is_known_malware_hash(const std::string& file_hash, const std::unordered_set<std::string>& known_hashes);


#endif
