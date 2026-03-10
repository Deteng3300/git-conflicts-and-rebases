import os
import time
from datetime import datetime
from pathlib import Path
import shutil
import subprocess
import threading
import queue
import csv_filter_hash

PSEXEC = rf"C:\ProcessMonitor\psexec64.exe"
PROCMON = rf"C:\ProcessMonitor\Procmon64.exe"
CONFIG = rf"C:\ProcessMonitor\csv_filter_NTFS_maybe.pmc"
FILECOPY = rf"C:\ProcessMonitor\output\logs\filecopy"
loop = True

# Queue holds completed .pml paths waiting to be processed
pml_queue = queue.Queue()
print_lock = threading.Lock()

def tprint(*args, **kwargs):
    with print_lock:
        print(*args, **kwargs)


def wait_for_psexec_exit(cmd):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in proc.stdout:
        if "exited on" in line and ("error code 0" in line or "error code 1" in line):
            print("[Exit] Detected procmon exit.")
            return
    print("[Exit] Warning: psexec stdout closed without detecting exit message.")


def delete_log(pml_file_path, csv_file_path):
    for path in [pml_file_path, csv_file_path]:
        try:
            os.remove(path)
            print(f"[Delete] Deleted {path}")
        except FileNotFoundError:
            print(f"[Delete] File not found: {path}")
        except PermissionError:
            print(f"[Delete] Permission denied: {path}")
        except Exception as e:
            print(f"[Delete] Unexpected error deleting {path}: {e}")


def copy_detected_file(source_path: str):
    os.makedirs(FILECOPY, exist_ok=True)
    if not source_path:
        return
    src = Path(source_path)
    if not src.exists() or not src.is_file():
        print(f"[Copy] Copy skipped (missing or invalid): {source_path}")
        return
    timestamp = datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
    dst = Path(FILECOPY) / f"{timestamp}__{src.name}"
    for attempt in range(3):
        try:
            shutil.copy2(str(src), str(dst))
            print(f"[Copy] Copied flagged file → {dst}")
            return
        except PermissionError:
            time.sleep(0.5)
        except Exception as e:
            print(f"[Copy] Copy failed: {e}")
            return
    print(f"[Copy] Copy failed after retries: {source_path}")


def process_worker():
    # Runs in a background thread.
    # Picks up finished .pml files from the queue, converts + filters them
    # while the main thread is already capturing the next cycle.
    while True:
        item = pml_queue.get()
        if item is None:
            break

        pml_file_path, csv_file_path = item

        tprint(f"[Worker] Converting {Path(pml_file_path).name} to CSV...")
        wait_for_psexec_exit(
            [PSEXEC, "-s", "-accepteula", "-nobanner", PROCMON, "/AcceptEula", "/Quiet", "/OpenLog", pml_file_path, "/SaveAs", csv_file_path])
        print(f"[Worker] Conversion done. Filtering...")

        results = csv_filter_hash.find_usb_transfers(csv_file_path)
        for d in results:
            copy_detected_file(d.get("source_path"))
            copy_detected_file(d.get("usb_path"))

        delete_log(pml_file_path, csv_file_path)
        pml_queue.task_done()
def main():

    #changes the directory to the intended directory for procmon
    os.chdir(rf'C:\ProcessMonitor')

    # Start the background processing thread
    worker_thread = threading.Thread(target=process_worker, daemon=True)
    worker_thread.start()


    try:
        while loop:
            current_time = datetime.now()
            timestamp_str = current_time.strftime("%Y-%m-%dT%H-%M-%S")

            pml_file_path = rf"C:\ProcessMonitor\output\{timestamp_str}.pml"
            csv_file_path = rf"C:\ProcessMonitor\output\csvlogs\{timestamp_str}.CSV"

            tprint(f"[Main] Capturing with Procmon for 10 seconds...")
            wait_for_psexec_exit(
                [PSEXEC, "-s", "-accepteula", "-nobanner", PROCMON, "/AcceptEula", "/Quiet", "/LoadConfig", CONFIG, "/BackingFile", pml_file_path, "/Runtime", "10"])
            
            # Hand off to worker thread immediately main loop restarts capture now
            print(f"[Main] Capture done. Queuing {Path(pml_file_path).name} for processing.")
            pml_queue.put((pml_file_path, csv_file_path))

    except KeyboardInterrupt:
        print("\nStopping... waiting for worker to finish current task.")
        pml_queue.put(None)  # Signal worker to shut down cleanly if you inturrupt it
        worker_thread.join()
        print("Done.")
if __name__ == "__main__":
    main()