#include <iostream>
#include <filesystem>
#include <string>
#include <unordered_set>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <atomic>
#include <condition_variable>

#include "modules/permission_check.hpp"
#include "modules/pattern_check.hpp"
#include "modules/hash_check.hpp"

namespace fs = std::filesystem;

std::mutex coutMutex;
std::mutex queueMutex;
std::condition_variable cv;
std::queue<fs::directory_entry> fileQueue;
bool doneCollecting = false;

std::atomic<int> suspiciousCount{0};

void workerThread(const std::unordered_set<std::string>& knownHashes){
	while(true){
		fs::directory_entry entry;
		{
			std::unique_lock<std::mutex> lock(queueMutex);
			cv.wait(lock, [] { return !fileQueue.empty() || doneCollecting; });

			if(fileQueue.empty() && doneCollecting){
				return;
			}

			entry = fileQueue.front();
			fileQueue.pop();
		}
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
			std::lock_guard<std::mutex> lock(coutMutex);
			std::cout << "\n[ALERT - KNOWN MALWARE HASH DETECTED!]\n";
			isMalicious = true;
		}

		if(isMalicious){
			suspiciousCount++;

			std::lock_guard<std::mutex> lock(coutMutex);
			std::cout << "[!] SUSPICIOUS: " << file_str_path << "\n";
			std::cout << "	  [+] SHA-256: " << file_sha256 << "\n";
			std::cout << "---------------------------------------------\n";
		}
	}
}


void scanDirectoryParallel(const std::string& targetPath, const std::unordered_set<std::string>& knownHashes){
	unsigned int numThreads = std::thread::hardware_concurrency();
	if(numThreads == 0) numThreads = 4;

	std::cout << "[*] Starting parallel scan in: " << targetPath << "\n";
	std::cout << "[*] Spawning " << numThreads << " worker threads...\n";
	std::cout << "-----------------------------------------------------\n";

	std::vector<std::thread> threads;
	for(unsigned int i = 0; i < numThreads; ++i){
		threads.emplace_back(workerThread, std::cref(knownHashes));
	}

	try{
		for(const auto& entry : fs::recursive_directory_iterator(targetPath, fs::directory_options::skip_permission_denied)){
			if(fs::is_regular_file(entry.path())){
				{
					std::lock_guard<std::mutex> lock(queueMutex);
					fileQueue.push(entry);
				}
				cv.notify_one();
			}
		}
	}catch(const std::exception& e){
		std::lock_guard<std::mutex> lock(coutMutex);
		std::cerr << "[-] Error during directory traversal: " << e.what() << "\n";
	}
	{
		std::lock_guard<std::mutex> lock(queueMutex);
		doneCollecting = true;
	}
	cv.notify_all();

	for(auto& t : threads){
		if(t.joinable()){
			t.join();
		}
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

	scanDirectoryParallel(path, knownHashes);

	return 0;
}
