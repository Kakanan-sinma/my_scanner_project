#!/bin/bash

# =====================================================================
# MalwareBazaar Hash List Fetcher for Behavior Scanner
# =====================================================================

OUTPUT_FILE="hash_list.txt"
TMP_ZIP="full_sha256.zip"
TMP_TXT="full_sha256.txt"
URL="https://bazaar.abuse.ch/export/txt/sha256/full/"

if [ -f "$OUTPUT_FILE" ]; then
	chmod 644 "$OUTPUT_FILE"
fi

echo "[*] Downloading MalwareBazaar SHA-256 hash database..."
curl -s -L -o "$TMP_ZIP" "$URL"

if [ $? -ne 0 ] || [ ! -f "$TMP_ZIP" ]; then
	echo "[-] Error: Failed to download database from MalwareBazaar."
	[ -f "$OUTPUT_FILE" ] && chmod 444 "$OUTPUT_FILE"
	exit 1
fi

echo "[*] Unzipping database..."
unzip -q -o "$TMP_ZIP" -d .

if [ ! -f "$TMP_TXT" ]; then
	echo "[-] Error: Unzipping failed or expected file ($TMP_TXT) not found."
	rm -f "$TMP_ZIP"
	exit 1
fi

echo "[*] Processing and cleaning hashes..."

grep -v '^#' "$TMP_TXT" | grep -v '^[[:space:]]*$' | tr '[:upper:]' '[:lower:]' > "$OUTPUT_FILE"

rm -f "$TMP_ZIP" "$TMP_TXT"

chmod 444 "$OUTPUT_FILE"

HASH_COUNT=$(wc -l < "$OUTPUT_FILE" | tr -d ' ')
echo "[+] Successfully updated '$OUTPUT_FILE' with $HASH_COUNT malware hashes!"
echo "[*] Locked '$OUTPUT_FILE' to Read-Only mode (chmod 444)."
