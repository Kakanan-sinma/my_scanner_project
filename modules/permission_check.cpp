#include "permission_check.hpp"
#include <iostream>

bool isSUID(const fs::perms& p){
	return (p & fs::perms::set_uid) != fs::perms::none;
}

bool checkFileBehavior(const fs::directory_entry& entry){
	try{
		fs::file_status status = entry.status();
		fs::perms p = status.permissions();
		std::string pathStr = entry.path().string();

		if(isSUID(p)){
			std::cout << "\n[ALERT - SUID] Privileged file detected!\n"
				<< "Path: " << pathStr << "\n"
				<< "Notice: This file runs with Root privileges.\n"
				<< "-----------------------------------\n";
			return true;
		}
		bool isExecutable = (p & (fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec)) != fs::perms::none;

		if(pathStr.find("/tmp/") != std::string::npos && isExecutable){
			std::cout << "\n[ALERT - SUSPICIOUS LOCATION] Executable file found in temporary directory!\n"
				<< "Path: " << pathStr << "\n"
				<< "Notice: Attackers often drop payloads in /tmp.\n"
				<< "------------------------------------\n";
			return true;
		}
	}catch(const std::exception& e){
		return false;
	}
	return false;
}
