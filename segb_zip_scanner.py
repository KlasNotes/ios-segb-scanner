#!/usr/bin/env python3
"""
Name: segb_scanner.py
Description: High-speed SEGB (Biome/Duet) signature scanner for forensic ZIPs.
Part of the DFIR-Notebooks collection: https://github.com/KlasNotes/DFIR-Notebooks
"""

import zipfile
import mmap
import os
import sys
import time
import struct
import json
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

def check_file_batch(zip_path, task_batch):
    """
    Worker function to scan a batch of files for the 'SEGB' signature.
    Identifies V1 (offset 0), V2 (offset 52), or other variants.
    """
    SIG = b'SEGB'
    found_in_batch = []
    
    with open(zip_path, 'rb') as f:
        # Map the zip into memory for fast random access
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for header_offset, filename in task_batch:
                try:
                    # Parse Local File Header (LFH) to find the start of actual data
                    # n = filename length, m = extra field length
                    n = struct.unpack('<H', mm[header_offset+26 : header_offset+28])[0]
                    m = struct.unpack('<H', mm[header_offset+28 : header_offset+30])[0]
                    data_base_offset = header_offset + 30 + n + m
                    
                    # Read a 128-byte chunk from the start of the file data
                    header_chunk = mm[data_base_offset : data_base_offset + 128]
                    
                    if SIG in header_chunk:
                        offset = header_chunk.find(SIG)
                        
                        # Forensic versioning logic
                        if offset == 0:
                            version = "V1"
                        elif offset == 52:
                            version = "V2"
                        else:
                            version = f"other (offset {offset})"
                            
                        found_in_batch.append({
                            "filepath": filename,
                            "sig": version
                        })
                except (struct.error, ValueError, IndexError):
                    continue
    return found_in_batch

def run_scanner(zip_path, max_workers=None):
    if not os.path.exists(zip_path):
        print(f"Error: File '{zip_path}' not found.")
        return

    start_time = time.time()
    target_dir = os.path.dirname(os.path.abspath(zip_path))
    zip_basename = os.path.splitext(os.path.basename(zip_path))[0]
    
    print(f"[{datetime.now().strftime('%H:%M:%S')}] --- SCAN START: {zip_basename} ---")

    # 1. Indexing Phase: Collect offsets from the Central Directory
    tasks = []
    with zipfile.ZipFile(zip_path, 'r') as zf:
        all_info = zf.infolist()
        total_in_zip = len(all_info)
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Indexing {total_in_zip} entries...")
        
        for info in all_info:
            # Skip directories and files too small to contain a signature
            if not info.is_dir() and info.file_size >= 4:
                tasks.append((info.header_offset, info.filename))

    num_tasks = len(tasks)
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Indexing Complete. {num_tasks} files to scan.")
    print("-" * 85)

    # 2. Multithreaded Scanning Phase
    if max_workers is None:
        max_workers = os.cpu_count() or 4
        
    chunk_size = max(1, num_tasks // (max_workers * 10))
    batches = [tasks[i:i + chunk_size] for i in range(0, num_tasks, chunk_size)]
    
    final_results = []
    processed_count = 0
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_batch = {executor.submit(check_file_batch, zip_path, b): b for b in batches}
        
        for future in future_to_batch:
            batch_data = future.result()
            processed_count += len(future_to_batch[future])
            if batch_data:
                final_results.extend(batch_data)
            
            # Real-time progress update
            if processed_count % (chunk_size * 2) == 0 or processed_count == num_tasks:
                curr_ts = datetime.now().strftime("%H:%M:%S")
                print(f"[{curr_ts}] Progress: {processed_count}/{num_tasks} | Hits: {len(final_results)} | Elapsed: {time.time() - start_time:.2f}s")

    # 3. Terminal Reporting
    if final_results:
        print("\n" + "="*85)
        print(f"{'SIG':<12}\tFILEPATH")
        print("-" * 85)
        for entry in final_results:
            print(f"{entry['sig']}\t{entry['filepath']}")
        print("="*85 + "\n")
    else:
        print("\nNo SEGB signatures found.\n")

    # 4. JSON Export
    timestamp = int(time.time())
    json_filename = f"SEGB_found_in_{zip_basename}-{timestamp}.json"
    full_output_path = os.path.join(target_dir, json_filename)
    
    with open(full_output_path, 'w') as f:
        json.dump(final_results, f, indent=4)

    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] --- SCAN COMPLETE ---")
    print(f"Total SEGB Files Found: {len(final_results)}")
    print(f"Results saved to: {full_output_path}")
    print(f"Total Execution Time: {time.time() - start_time:.2f}s")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan a Forensic ZIP for SEGB signatures.")
    parser.add_argument("zip_path", help="Path to the .zip file to scan")
    parser.add_argument("--workers", type=int, default=None, help="Number of threads (default: CPU count)")
    
    args = parser.parse_args()
    run_scanner(args.zip_path, args.workers)