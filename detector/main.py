import time
import requests
import threading
import os  # Added for environment variables
from flask import Flask, jsonify
from monitor import follow
from detector import update, ip_rate, global_rate
from baseline import add_sample, mean, stddev
from blocker import block_ip, unblock_ip

# --- CONFIGURATION ---
# Fetches from environment; defaults to an empty string if not set
SLACK_WEBHOOK = os.getenv("SLACK_WEBHOOK", "")
LEARNING_PERIOD = 30 
# Backoff intervals in seconds: 5m, 15m, 1h
BACKOFF_TIMES = [300, 900, 3600]

# --- STATE TRACKING ---
ban_registry = {} # { ip: {"unban_at": timestamp, "offenses": 1} }
last_tick = int(time.time())
start_time = int(time.time())

# --- LIVE METRICS DASHBOARD ---
app = Flask(__name__)

@app.route('/')
def metrics():
    return jsonify({
        "status": "active",
        "current_baseline": round(mean(), 2),
        "global_traffic": global_rate(),
        "active_bans": len(ban_registry),
        "banned_ips": {ip: f"{int(info['unban_at'] - time.time())}s left" for ip, info in ban_registry.items()}
    })

def run_dashboard():
    app.run(host='0.0.0.0', port=5000)

# --- AUTO-UNBAN SCHEDULER ---
def unban_scheduler():
    while True:
        now = time.time()
        expired = [ip for ip, info in ban_registry.items() if now >= info["unban_at"]]
        for ip in expired:
            unblock_ip(ip)
            del ban_registry[ip]
            audit(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] UNBAN {ip} | Cooldown expired")
        time.sleep(10)

def send_slack(msg):
    if not SLACK_WEBHOOK:
        return
    try:
        requests.post(SLACK_WEBHOOK, json={"text": f"🚨 *HNG Alert*: {msg}"}, timeout=5)
    except:
        pass

def audit(msg):
    print(msg, flush=True)
    try:
        with open("/app/audit.log", "a") as f:
            f.write(msg + "\n")
    except:
        pass

def process(log):
    global last_tick
    
    ip = log.get("source_ip", "").split(",")[0].strip()
    if not ip or ip in ["127.0.0.1", ""]: return

    update(ip)
    now = int(time.time())

    if now != last_tick:
        g = global_rate()
        if g < (mean() * 10 if mean() > 0 else 100):
            add_sample(g)
        last_tick = now

    if now - start_time < LEARNING_PERIOD:
        return

    current = ip_rate(ip)
    avg = mean()
    sd = stddev()
    z = (current - avg) / sd if sd > 0 else 0

    if ip not in ban_registry and current > 10:
        if z > 3 or (avg > 0 and current > avg * 5):
            offenses = 1 
            wait_time = BACKOFF_TIMES[0]
            
            block_ip(ip)
            ban_registry[ip] = {
                "unban_at": now + wait_time,
                "offenses": offenses
            }
            
            ts = time.strftime('%Y-%m-%d %H:%M:%S')
            log_msg = f"[{ts}] BAN {ip} | z-score={z:.2f} | rate={current} | baseline={avg:.2f} | {wait_time//60}m"
            audit(log_msg)
            send_slack(log_msg)

if __name__ == "__main__":
    print(" Detector started with Auto-Unban & Metrics...", flush=True)
    threading.Thread(target=run_dashboard, daemon=True).start()
    threading.Thread(target=unban_scheduler, daemon=True).start()
    follow(process)
