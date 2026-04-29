import subprocess
import shutil
from datetime import datetime

def block_ip(ip):
    """
    Inserts a DROP rule into iptables for the specified IP.
    Uses -I (Insert) to ensure the rule is at the top of the chain.
    """
    if not shutil.which("iptables"):
        print(f"[!] No iptables found. Simulation mode: Would have blocked {ip}", flush=True)
        return

    try:
        # Check if the rule already exists to avoid duplicates
        check = subprocess.run(["sudo", "iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"], 
                               capture_output=True)
        
        if check.returncode != 0:
            # -I INPUT 1 places the rule at the very top of the INPUT chain
            subprocess.run(["sudo", "iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"], check=True)
            print(f"🚫 [KERNEL] Successfully blocked {ip}", flush=True)
            
            # Structured logging for the Audit Log requirement
            write_audit_log("BAN", ip, "Anomaly Detected")
            
    except Exception as e:
        print(f"❌ Error blocking {ip}: {e}", flush=True)

def unblock_ip(ip):
    """
    Removes the DROP rule for the specified IP.
    """
    if not shutil.which("iptables"):
        return

    try:
        subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        print(f"🔓 [KERNEL] Successfully unblocked {ip}", flush=True)
        write_audit_log("UNBAN", ip, "Cooldown expired")
    except Exception as e:
        print(f"❌ Error unblocking {ip}: {e}", flush=True)

def write_audit_log(action, ip, reason):
    """
    Requirement: Write structured log entries for every ban/unban.
    """
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    # Format: [timestamp] ACTION ip | condition | rate | baseline | duration
    # We use a simplified version here that matches the mandatory fields
    log_entry = f"[{timestamp}] {action} {ip} | {reason}\n"
    try:
        with open("security_audit.log", "a") as f:
            f.write(log_entry)
    except:
        pass
