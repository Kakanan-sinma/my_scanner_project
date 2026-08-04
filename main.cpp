#include <iostream>
#include <fstream>
#include <filesystem>
#include <string>
#include <unordered_set>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <chrono>
#include <ctime>
#include <iomanip>

#include "modules/permission_check.hpp"
#include "modules/pattern_check.hpp"
#include "modules/hash_check.hpp"

namespace fs = std::filesystem;

class Logger{
private:
	std::ofstream logFile;
	std::mutex logMutex;

	std::string getCurrentTimestamp(){
		auto now = std::chrono::system_clock::now();
		auto in_time_t = std::chrono::system_clock::to_time_t(now);
		std::stringstream ss;
		ss << std::put_time(std::localtime(&in_time_t), "%Y-%m-%d %H:%M:%S");
		return ss.str();
	}
public:
	bool open(const std::string& filename){
		std::lock_guard<std::mutex> lock(logMutex);
		logFile.open(filename, std::ios::out | std::ios::app);
		if(logFile.is_open()){
			logFile << "\n=====================================================\n";
			logFile << "[*] SCAN SESSION STARTED AT: " << getCurrentTimestamp() << "\n";
			logFile << "=====================================================\n";
			return true;
		}
		return false;
	}

	void logAlert(const std::string& message){
		std::lock_guard<std::mutex> lock(logMutex);

		std::cout << message;

		if(logFile.is_open()){
			logFile << "[" << getCurrentTimestamp() << "] " << message;
			logFile.flush();
		}
	}

	void close(){
		std::lock_guard<std::mutex> lock(logMutex);
		if(logFile.is_open()){
			logFile << "[*] SCAN SESSION COMPLETED AT: " << getCurrentTimestamp() << "\n";
			logFile << "======================================================\n\n";
			logFile.close();
		}
	}

	~Logger(){
		close();
	}
};

Logger logger;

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
		std::stringstream alertMsg;

		if(checkFileBehavior(entry)){
			isMalicious = true;
		}
		if(checkFilePatterns(entry)){
			isMalicious = true;
		}

		std::string file_str_path = entry.path().string();
		std::string file_sha256 = calculate_file_hash(file_str_path, "sha256");

		bool isKnownMalware = is_known_malware_hash(file_sha256, knownHashes);
		if(isKnownMalware){
			isMalicious = true;
		}

		if(isMalicious){
			suspiciousCount++;

			if(isKnownMalware){
				alertMsg << "[ALERT - KNOWN MALWARE HASH DETECTED!]\n";
			}
			alertMsg << "[!] SUSPICIOUS: " << file_str_path << "\n";
			alertMsg << "    [+] SHA-256: " << file_sha256 << "\n";
			alertMsg << "---------------------------------------------------\n";

			logger.logAlert(alertMsg.str());
		}

	}
}


void scanDirectoryParallel(const std::string& targetPath, const std::unordered_set<std::string>& knownHashes){
	unsigned int numThreads = std::thread::hardware_concurrency();
	if(numThreads == 0) numThreads = 4;

	std::cout << "[*] Starting parallel scan in: " << targetPath << "\n";
	std::cout << "[*] Spawning " << numThreads << " worker threads...\n";
	std::cout << "-----------------------------------------------------\n";

	if(!logger.open("scan_report.log")){
		std::cerr << "[-] Warning: Could not open scan_report.log for writing!\n";
	}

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
		logger.logAlert("[-] Error during directory traversal: " + std::string(e.what()) + "\n");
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

	std::string summary = "[*] Scan completed. Found " + std::to_string(suspiciousCount) + " suspicious file(s).\n";
	std::cout << summary;

	logger.close();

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
