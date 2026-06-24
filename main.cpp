#include <iostream>
#include <filesystem>
#include <string>
#include "modules/permission_check.hpp"
#include "modules/pattern_check.hpp"

namespace fs = std::filesystem;

void scanDirectory(const std::string& targetPath){
	std::cout << "[*] Starting behavioral scan in: " << targetPath << "\n";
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

				if(isMalicious){
					suspiciousCount++;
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
		std::cout << "Usage: " << argv[0] << " <directory_to_scan>\n";
		return 1;
	}
	std::string path = argv[1];
	scanDirectory(path);

	return 0;
}
