import csv
import os
import win32api
import re
import hashlib

# Filenames to always skip (Windows metadata, not real user transfers)
SKIP_FILENAMES = {
    "desktop.ini",
    "thumbs.db",
    "thumbs.db:encryptable",
    "$recycle.bin",
    "autorun.inf",
    "system volume information",
}

def parse_detail(detail):
    timestamps = {}
    for field in ["CreationTime", "LastAccessTime", "LastWriteTime", "ChangeTime"]:
        match = re.search(rf"{field}:\s*([^,\n]+)", detail)
        if match:
            timestamps[field] = match.group(1).strip()
    return timestamps

def extract_drive_letter(path):
    drive = os.path.splitdrive(path)[0].upper()
    return drive if len(drive) == 2 and drive[1] == ":" else None

def sha256_of_file(filepath):
    """Read the file in chunks and return its SHA256 hex digest."""
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError) as e:
        print(f"  Could not hash '{filepath}': {e}")
        return "unavailable"

def find_usb_transfers(csv_file_path):
    logs_dir = r"C:\ProcessMonitor\output\logs"
    os.makedirs(logs_dir, exist_ok=True)
    output_path = os.path.join(logs_dir, "log.csv")

    results = []
    system_drive = os.getenv("SystemDrive", "C:").upper()

    with open(csv_file_path, encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    print(f"[SysDrive] System drive: {system_drive}")
    print(f"[Scan] Scanning {len(rows)} ProcMon rows...")

    # Collects all CreateFile operations on non-system drives
    external_creates = []
    for row in rows:
        if row.get("Operation") != "CreateFile":
            continue
        path = row.get("Path", "")
        drive = extract_drive_letter(path)
        if not drive or drive == system_drive:
            continue
        filename = os.path.basename(path)
        if not filename:
            continue
        external_creates.append(row)

    print(f"[Results] Found {len(external_creates)} CreateFile operation(s) on external drives")

    # de-dupes and skippes windows filesnames that don't matter
    seen = set()
    unique_creates = []
    for row in external_creates:
        filename = os.path.basename(row.get("Path", ""))
        if not filename:
            continue
        if filename.lower() in SKIP_FILENAMES:
            continue
        if filename not in seen:
            seen.add(filename)
            unique_creates.append(row)

    print(f"[Results] Found {len(unique_creates)} unique file(s) on external drives")

    # finds QueryBasicInformationFile rows on the system drive
    for ext_row in unique_creates:
        ext_path = ext_row.get("Path", "")
        filename = os.path.basename(ext_path)

        source_row = None
        for row in rows:
            if row.get("Process Name", "").lower() != "explorer.exe":
                continue
            if row.get("Operation") != "QueryBasicInformationFile":
                continue
            row_path = row.get("Path", "")
            if os.path.basename(row_path) == filename and row_path.upper().startswith(system_drive):
                source_row = row
                break

        # detects if the file was only on the usb and if so ignores it
        if not source_row:
            print(f"[Skipped] Skipping '{filename}' — no system drive source found (likely native to USB)")
            continue

        source_path = source_row.get("Path")

        # Hashes the file from its system drive path
        sha256 = sha256_of_file(source_path)
        print(f"[Hash] SHA256 '{filename}': {sha256}")

        timestamps = parse_detail(source_row.get("Detail", ""))
        result = {
            "filename": filename,
            "source_path": source_path,
            "usb_path": ext_path,
            "time_of_transfer": ext_row.get("Time of Day"),
            "user": win32api.GetUserName(),
            "sha256": sha256,
            **timestamps
        }
        results.append(result)

    print(f"[Transfers] {len(results)} confirmed transfer(s) from system drive to external drive")

    # Writes results
    fieldnames = [
        "filename", "source_path", "usb_path", "time_of_transfer", "user", "sha256",
        "CreationTime", "LastAccessTime", "LastWriteTime", "ChangeTime"
    ]

    file_exists = os.path.exists(output_path) and os.path.getsize(output_path) > 0

    with open(output_path, 'a', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerows(results)

    print(f"[Results] Results written to {output_path}")
    return results