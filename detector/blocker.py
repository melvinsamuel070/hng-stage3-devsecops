import subprocess
import shutil

def block_ip(ip):
    if not shutil.which("iptables"):
        print(f"[!] No iptables found. Would have blocked: {ip}", flush=True)
        return

    try:
        check = subprocess.run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        if check.returncode != 0:
            subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], check=True)
            print(f"🚫 Successfully blocked {ip}", flush=True)
    except Exception as e:
        print(f"❌ Error blocking {ip}: {e}", flush=True)

def unblock_ip(ip):
    try:
        subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        print(f"🔓 Successfully unblocked {ip}", flush=True)
    except Exception as e:
        print(f"❌ Error unblocking {ip}: {e}", flush=True)
