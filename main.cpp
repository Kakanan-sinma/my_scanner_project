#include <iostream>
#include <filesystem>
#include <string>
#include <unordered_set>
#include "modules/permission_check.hpp"
#include "modules/pattern_check.hpp"
#include "modules/hash_check.hpp"

namespace fs = std::filesystem;

void scanDirectory(const std::string& targetPath, const std::unordered_set<std::string>& knownHashes){
	std::cout << "[*] Starting behavioral scan in: " << targetPath << "\n";
	std::cout << "-----------------------------------------------------\n";
	int suspiciousCount = 0;

	try{
		for(const auto& entry : fs::recursive_directory_iterator(targetPath, fs::directory_options::skip_permission_denied)){
			if(fs::is_regular_file(entry.path())){

				bool isMalicious = false;

				if(checkFileBehavior(entry)){
					isMalicious = true;
				}

				if(checkFilePatterns(entry)){
					isMalicious = true;
				}

				std::string file_str_path = entry.path().string();
				std::string file_sha256 = calculate_file_hash(file_str_path, "sha256");

				if(is_known_malware_hash(file_sha256, knownHashes)){
					std::cout << "\n[ALERT - KNOWN MALWARE HASH DETECTED!]\n";
					isMalicious = true;
				}

				if(isMalicious){
					suspiciousCount++;

				//	std::string file_str_path = entry.path().string();
				//	std::string file_sha256 = calculate_file_hash(file_str_path, "sha256");

					std::cout << "[!] SUSPICIOUS: " << file_str_path << "\n";
					std::cout << "     [+] SHA-256: " << file_sha256 << "\n";
					std::cout << "-----------------------------------------------\n";

				}
			}
		}
	}catch(const std::exception& e){
		std::cerr << "[-] Error during scan: " << e.what() << "\n";
	}
	std::cout << "[*] Scan completed. Found " << suspiciousCount << " suspicious file(s).\n";
}


int main(int argc, char* argv[]){
	if(argc < 2){
		std::cout << "Usage: " << argv[0] << " <directory_to_scan> [hash_list_file]\n";
		return 1;
	}
	std::string path = argv[1];
	std::string hashListPath = (argc >= 3) ? argv[2] : "hash_list.txt";

	auto knownHashes = load_hash_list(hashListPath);

	scanDirectory(path, knownHashes);

	return 0;
}
