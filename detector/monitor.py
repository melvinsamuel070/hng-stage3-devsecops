import json
import time
import os

LOG_FILE = "/var/log/nginx/hng-access.log"

def follow(callback):
    while not os.path.exists(LOG_FILE):
        time.sleep(1)
        
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            try:
                callback(json.loads(line.strip()))
            except:
                continue
