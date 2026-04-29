import time
import requests
import threading
import os
import psutil  # Requirement: System metrics
import yaml
from datetime import datetime, timedelta
from flask import Flask, render_template_string, jsonify
from monitor import follow
from detector import update, ip_rate, global_rate, get_ip_error_rate, get_global_error_avg, get_top_10_ips
from baseline import add_sample, mean, stddev
from blocker import block_ip, unblock_ip

# --- LOAD CONFIGURATION ---
with open("config.yaml", 'r') as f:
    cfg = yaml.safe_load(f)

SLACK_WEBHOOK = os.getenv("SLACK_WEBHOOK", cfg['network']['slack_webhook'])
LEARNING_PERIOD = cfg['windows']['window_seconds']
BACKOFF_TIMES = cfg['mitigation']['backoff_intervals']

# --- STATE TRACKING ---
ban_registry = {} # { ip: {"unban_at": timestamp, "offenses": 0} }
last_tick = int(time.time())
start_time = time.time()

# --- LIVE METRICS DASHBOARD ---
app = Flask(__name__)

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="3"> 
    <title>HNG Security Shield | Dashboard</title>
    <style>
        body { font-family: 'Inter', sans-serif; background: #0d1117; color: #c9d1d9; padding: 20px; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .card { background: #161b22; border: 1px solid #30363d; padding: 20px; border-radius: 10px; }
        .stat { font-size: 28px; font-weight: bold; color: #58a6ff; margin: 10px 0; }
        .danger { color: #f85149; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { text-align: left; padding: 10px; border-bottom: 1px solid #30363d; font-size: 14px; }
        .badge { background: #238636; color: white; padding: 2px 8px; border-radius: 10px; font-size: 12px; }
    </style>
</head>
<body>
    <div style="display:flex; justify-content:space-between; align-items:center;">
        <h1>🛡️ HNG Cloud Shield</h1>
        <div>Uptime: <b>{{ uptime }}</b></div>
    </div>
    
    <div class="grid">
        <div class="card">
            <div style="color: #8b949e; font-size: 12px; text-transform: uppercase;">Traffic Analysis</div>
            <div class="stat">{{ g_rate }} req/s</div>
            <div style="font-size: 12px;">Mean: {{ b_mean }} | StdDev: {{ b_std }}</div>
        </div>
        <div class="card">
            <div style="color: #8b949e; font-size: 12px; text-transform: uppercase;">Resource Usage</div>
            <div class="stat">{{ cpu }}% <small style="font-size:14px; color:#8b949e;">CPU</small></div>
            <div style="font-size: 12px;">RAM: {{ ram }}%</div>
        </div>
        <div class="card">
            <div style="color: #8b949e; font-size: 12px; text-transform: uppercase;">Active Mitigations</div>
            <div class="stat danger">{{ active_bans }}</div>
            <div style="font-size: 12px;" class="danger">Kernel-Level Blocks Active</div>
        </div>
    </div>

    <div class="grid" style="margin-top: 20px; grid-template-columns: 2fr 1fr;">
        <div class="card">
            <h3>🚫 Current Active Bans</h3>
            <table>
                <thead><tr><th>IP Address</th><th>Condition</th><th>Expires In</th></tr></thead>
                <tbody>
                    {% for ip, info in bans.items() %}
                    <tr>
                        <td><code>{{ ip }}</code></td>
                        <td><span class="badge">Anomaly Detected</span></td>
                        <td>{{ (info.unban_at - now)|int }}s</td>
                    </tr>
                    {% else %}
                    <tr><td colspan="3" style="text-align:center;">Monitoring for threats...</td></tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        <div class="card">
            <h3>🔝 Top 10 IPs</h3>
            <table>
                {% for ip, count in top_ips %}
                <tr><td><code>{{ ip }}</code></td><td>{{ count }} req</td></tr>
                {% endfor %}
            </table>
        </div>
    </div>
</body>
</html>
"""

@app.route('/')
def metrics():
    uptime_str = str(timedelta(seconds=int(time.time() - start_time)))
    return render_template_string(DASHBOARD_HTML, 
        g_rate=global_rate(), 
        b_mean=round(mean(), 2), 
        b_std=round(stddev(), 2),
        active_bans=len(ban_registry),
        bans=ban_registry,
        cpu=psutil.cpu_percent(),
        ram=psutil.virtual_memory().percent,
        uptime=uptime_str,
        top_ips=get_top_10_ips(),
        now=time.time()
    )

def run_dashboard():
    app.run(host='0.0.0.0', port=cfg['network']['dashboard_port'])

# --- AUTO-UNBAN SCHEDULER ---
def unban_scheduler():
    while True:
        now = time.time()
        expired = [ip for ip, info in ban_registry.items() if now >= info["unban_at"]]
        for ip in expired:
            unblock_ip(ip)
            del ban_registry[ip]
            msg = f"✅ UNBAN {ip} | Cooldown period expired."
            audit(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}")
            send_slack(msg)
        time.sleep(10)

def send_slack(msg):
    if not SLACK_WEBHOOK: return
    try:
        requests.post(SLACK_WEBHOOK, json={"text": f"🛡️ *HNG Sentinel*: {msg}"}, timeout=5)
    except: pass

def audit(msg):
    print(msg, flush=True)
    try:
        with open("security_audit.log", "a") as f:
            f.write(msg + "\n")
    except: pass

def process(log):
    global last_tick
    
    ip = log.get("source_ip", "").split(",")[0].strip()
    status = int(log.get("status", 200))
    if not ip or ip in ["127.0.0.1", ""]: return

    update(ip, status)
    now = time.time()

    if int(now) != last_tick:
        add_sample(global_rate())
        last_tick = int(now)

    # Global Anomaly Check
    if global_rate() > (mean() * cfg['thresholds']['spike_multiplier']) and mean() > 2:
        send_slack(f"⚠️ *GLOBAL ANOMALY*: Current rate {global_rate()} exceeds baseline {mean():.2f}")

    if now - start_time < LEARNING_PERIOD: return

    if ip not in ban_registry:
        current = ip_rate(ip)
        avg = mean()
        sd = stddev()
        ip_errors = get_ip_error_rate(ip)
        global_err_avg = get_global_error_avg()

        z = (current - avg) / sd if sd > 0 else 0

        # Requirement: Error Surge Logic
        if ip_errors > (global_err_avg * cfg['thresholds']['error_surge_multiplier']):
            z = z * 1.5 

        # Detection Condition: Z > Threshold OR Rate > Spike Multiplier
        if (z > cfg['thresholds']['z_threshold'] or (avg > 0 and current > avg * cfg['thresholds']['spike_multiplier'])) and current > 5:
            offenses = 0 
            wait_time = BACKOFF_TIMES[min(offenses, len(BACKOFF_TIMES)-1)]
            
            block_ip(ip)
            ban_registry[ip] = {
                "unban_at": now + wait_time,
                "offenses": offenses + 1
            }
            
            ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            condition = "Z-Score" if z > cfg['thresholds']['z_threshold'] else "Volume Spike"
            log_msg = f"[{ts}] ACTION BAN | {ip} | {condition} | rate={current} | baseline={avg:.2f} | duration={wait_time//60}m"
            audit(log_msg)
            send_slack(log_msg)

if __name__ == "__main__":
    print(f"🚀 Sentinel active on port {cfg['network']['dashboard_port']}...", flush=True)
    threading.Thread(target=run_dashboard, daemon=True).start()
    threading.Thread(target=unban_scheduler, daemon=True).start()
    follow(process)
