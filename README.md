# Forensic SEGB Scanner

A high-performance Python tool designed to scan large forensic filesystem extractions (specifically Full Filesystem Zips from tools like Cellebrite) for the `SEGB` (Biome/Duet) signature.

## Features
- **Fast Scanning**: Uses `mmap` and `ThreadPoolExecutor` for parallelized processing.
- **Direct Zip Access**: Parses the Zip Local File Headers to find exact data offsets without extracting the zip.
- **Version Detection**: 
    - **V1**: `SEGB` found at offset 0.
    - **V2**: `SEGB` found at offset 52.
    - **Other**: Reports specific offsets for unknown variants.
- **Clean Output**: Displays results in a tab-separated terminal view and saves a full report to JSON.

## Usage
```bash
python3 segb_scanner.py /path/to/extraction.zip