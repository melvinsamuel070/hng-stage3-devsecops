from collections import defaultdict, deque
import time

ip_windows = defaultdict(deque)
global_window = deque()

def update(ip):
    now = time.time()

    ip_windows[ip].append(now)
    global_window.append(now)

    while ip_windows[ip] and now - ip_windows[ip][0] > 60:
        ip_windows[ip].popleft()

    while global_window and now - global_window[0] > 60:
        global_window.popleft()

def ip_rate(ip):
    return len(ip_windows[ip])

def global_rate():
    return len(global_window)
