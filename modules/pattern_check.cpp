#include "pattern_check.hpp"
#include <iostream>
#include <fstream>
#include <vector>

bool checkFilePatterns(const fs::directory_entry& entry){
	try{
		std::vector<std::string> suspiciousPatterns = {
			"/dev/tcp/",
			"wget ",
			"curl ",
			"base64 -d",
			"chmod +x"
		};
		std::ifstream file(entry.path());
		if(!file.is_open()) return false;

		std::string line;
		int lineNumber = 1;

		while(std::getline(file, line)){
			for(const auto& pattern : suspiciousPatterns){
				if(line.find(pattern) != std::string::npos){
					std::cout << "\n[ALERT - SUSPICIOUS PATTERN] Dangerous keyword detected inside file!\n"
						<< "Path: " << entry.path().string() << "\n"
						<< "Line " << lineNumber << ": " << line << "\n"
						<< "Matched Pattern: [" << pattern << "]\n"
						<< "--------------------------\n";
					file.close();
					return true;
				}
			}
			lineNumber++;
		}
		file.close();
	}catch(...){
		return false;
	}
	return false;
}

