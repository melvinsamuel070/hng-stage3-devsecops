import json
import time
import os

# Requirement: Nginx logs must be in this specific path within the shared volume
LOG_FILE = "/var/log/nginx/hng-access.log"

def follow(callback):
    """
    Continuously tails the Nginx JSON access log and passes 
    parsed dictionaries to the main processing engine.
    """
    print(f"👀 Sentinel is now monitoring: {LOG_FILE}", flush=True)
    
    # Wait for the log file to be created by Nginx if it doesn't exist yet
    while not os.path.exists(LOG_FILE):
        time.sleep(1)
        
    with open(LOG_FILE, "r") as f:
        # Move the cursor to the end of the file (seek 0, offset 2) 
        # to avoid processing old historical logs on restart.
        f.seek(0, 2)
        
        while True:
            line = f.readline()
            if not line:
                # Sleep briefly to prevent high CPU usage while waiting for new logs
                time.sleep(0.1)
                continue
            
            try:
                # Parse the JSON line and send it to the 'process' function in main.py
                log_data = json.loads(line.strip())
                callback(log_data)
            except (json.JSONDecodeError, ValueError):
                # Skip malformed lines to prevent the daemon from crashing
                continue
