#!/bin/bash

# Define a safe, temporary directory for the test files
# Using $RANDOM ensures a unique directory name for isolation
TEST_DIR="/tmp/ransom_test_$RANDOM"
mkdir -p $TEST_DIR
cd $TEST_DIR

echo "--- Simulating Ransomware Attack ---"
echo "Creating 10 dummy files in $TEST_DIR..."

# Create dummy files
for i in {1..10}; do
    # Correctly using $i for both data and filename
    echo "This is confidential file data $i" > testfile$i.txt
done

echo "Starting encryption cycle (Rename, Write, Delete)..."

# Simulate rapid encryption/renaming (mv), writing encrypted data (echo >>), and deletion (rm)
for i in {1..10}; do
    # 1. Rename/Encrypt: Triggers UNLINKAT (old name) and OPEN (new name)
    # The .crypt extension is critical for the TP heuristic in loader.py
    mv testfile$i.txt testfile$i.crypt
    
    # 2. Write: Triggers a WRITE syscall on the new file (critical for detection)
    echo "ENCRYPTED BLOCK $(date +%s)" >> testfile$i.crypt 
    
    # 3. Cleanup: Triggers an UNLINKAT/DELETE syscall on the new file
    rm testfile$i.crypt 
done

echo "Simulation complete."

# Clean up the test directory entirely
# Note: Since the test runs as root, this cleanup is guaranteed to succeed.
cd /
rm -rf $TEST_DIR
