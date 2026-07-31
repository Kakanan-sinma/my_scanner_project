#include "hash_check.hpp"
#include <iostream>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <openssl/evp.h>

std::string calculate_file_hash(const std::string& file_path, const std::string& algorithm){
	std::ifstream file(file_path, std::ios::binary);
	if(!file.is_open()){
		return "ERROR: Cannot open file";
	}
	const EVP_MD* md = nullptr;
	if(algorithm == "md5"){
		md = EVP_md5();
	}else{
		md = EVP_sha256();
	}

	EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
	if(mdctx == nullptr) return "ERROR: Context creation failed";

	if(EVP_DigestInit_ex(mdctx, md, nullptr) != 1){
		EVP_MD_CTX_free(mdctx);
		return "ERROR Init failed";
	}

	char buffer[4096];
	while(file.read(buffer, sizeof(buffer)) || file.gcount() > 0){
		if(EVP_DigestUpdate(mdctx, buffer, file.gcount()) != 1){
			EVP_MD_CTX_free(mdctx);
			return "ERROR: Update failed";
		}
	}

	unsigned char hash_value[EVP_MAX_MD_SIZE];
	unsigned int hash_len = 0;

	if(EVP_DigestFinal_ex(mdctx, hash_value, &hash_len) != 1){
		EVP_MD_CTX_free(mdctx);
		return "ERROR: Final failed";
	}

	EVP_MD_CTX_free(mdctx);

	std::stringstream ss;
	for(unsigned int i = 0; i < hash_len; ++i){
		ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash_value[i];
	}
	return ss.str();
}

std::unordered_set<std::string> load_hash_list(const std::string& hash_file_path){
	std::unordered_set<std::string> hash_set;
	std::ifstream file(hash_file_path);
	if(!file.is_open()){
		std::cerr << "[-] Warning: Could not open hash list file: " << hash_file_path << "\n";
		return hash_set;
	}
	std::string line;
	while(std::getline(file, line)){
		if(!line.empty()){
			hash_set.insert(line);
		}
	}
	std::cout << "[*] Loaded " << hash_set.size() << " signature hash(es) from " << hash_file_path << "\n";
	return hash_set;
}

bool is_known_malware_hash(const std::string& file_hash, const std::unordered_set<std::string>& known_hashes){
	return known_hashes.find(file_hash) != known_hashes.end();
}
