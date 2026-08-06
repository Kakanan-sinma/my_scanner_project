# 🛡️ Behavioral & Signature-based File Scanner (C++17)

A multi-threaded C++17 security tool designed to detect maliious files, dynamic threats, and suspicious administrative activities on Linux systems through **Behavioral Analysis**, **Pattern Matching**, and **Malware Hash Signature Matching**.

---

## Features

* **Multi-threaded Scanning Engine:** Implements a ThreadPool model with custom 'std::mutwx', 'std::condition_variable', and 'std::atomic' to scan thousands of files in parallel based on avilable CPU cores.
* **Behavioral & Permission Analysis ('permission_check'):**
 * Detects files executing with elevated SUID privileges('set_uid').
 * Flags suspicious executable files dropping inside temporary directories like '/tmp'.
* **Pattern & Heuristic Search('pattern_check'):**
 * Scans raw file contents for dangerous indicators of compromise(IOCs) such as reverse shells('/dev/tcp/'),encoded payloads('base64 -d'), downloader scripts('curl, 'wget'), and permission escalation attempts('chmod +x').
* **Hash Signature Matching('hash_check'):**
 * Computes cryptographic 'SHA-256' / 'MD5' hashes using OpenSSL's High-Level EVP API('EVP_DigetInit_ex').
 * Performs $O(1)$ fast lookups using 'std::unordered_set' againnst database lists containing over 1M+ malware signatures.
* **Thread-Safe Logging:** Automatically streams scan reports to 'scn_report.log' wih detailed timestamping and audit trails.
* **Threat Feed Updater:** Includes a automated Bash script('update_hashes.sh') to download and clean daily SHA-256 malware dumps from **MalwareBazaar (abuse.ch)**.

---

## Project Architecture
```
.
├── main.cpp                 # Main scanner logic & thread pool supervisor
├── Makefile                 # Build system configuration
├── update_hashes.sh         # Malware feed update script
├── modules/
│   ├── permission_check.hpp # Permission & SUID detection headers
│   ├── permission_check.cpp # Permission logic implementation
│   ├── pattern_check.hpp    # String pattern heuristic headers
│   ├── pattern_check.cpp    # Pattern matching implementation
│   ├── hash_check.hpp       # OpenSSL Hashing & Hash database headers
│   └── hash_check.cpp       # EVP Hashing implementation & hash set loader
├── hash_list.txt            # Local malware SHA-256 database (Git-ignored)
└── scan_report.log          # Scan execution logs (Git-ignored)

```

---

## 🚀 Getting Started

### Prerequisites

* **Operating System:** Linux (Ubuntu/Debian recommended)
* **Compiler:** `g++` with C++17 support
* **Libraries:** OpenSSL development libraries (`libssl-dev`), POSIX Threads (`pthread`)
* **Utilities:** `curl`, `unzip`, `make`

#### Install dependencies on Debian/Ubuntu:
```bash
sudo apt update
sudo apt install build-essential libssl-dev curl unzip

⚙️ Building the Scanner
1.Clone the repository:
git clone [https://github.com/Kakanan-sinma/my_scanner_project.git](https://github.com/Kakanan-sinma/my_scanner_project.git)
cd my_scanner_project

2.Compile using Makefile:
make
To re-compile cleanly: make clean && make

3.Fetch Latest Malware Hashes (Optional but Recommended):
chmod +x update_hashes.sh
./update_hashes.sh

Run behavior_scanner by providing the target directory path and optionally pointing to a custom hash_list.txt:
./behavior_scanner <directory_to_scan> [hash_list_file]

Examples
./behavior_scanner /tmp /path/to/custom_hashes.txt
