from collections import defaultdict, deque, Counter
import time

# Threshold for the sliding window (1 minute as per requirements)
WINDOW_SIZE = 60

# Data structures for tracking
ip_windows = defaultdict(deque)
error_windows = defaultdict(deque)
global_window = deque()
global_error_window = deque()

def update(ip, status=200):
    """
    Updates traffic and error counts for a specific IP.
    Called by main.py for every log line parsed.
    """
    now = time.time()

    # 1. Update Traffic Volume
    ip_windows[ip].append(now)
    global_window.append(now)

    # 2. Update Error Counts (Requirement: Error Surge Logic)
    # Track 4xx and 5xx status codes specifically
    if status >= 400:
        error_windows[ip].append(now)
        global_error_window.append(now)

    # 3. Clean up expired data (Sliding Window)
    _cleanup(ip, now)

def _cleanup(ip, now):
    """Removes data points older than 60 seconds."""
    # Per-IP Clean
    while ip_windows[ip] and now - ip_windows[ip][0] > WINDOW_SIZE:
        ip_windows[ip].popleft()
    while error_windows[ip] and now - error_windows[ip][0] > WINDOW_SIZE:
        error_windows[ip].popleft()
    
    # Global Clean
    while global_window and now - global_window[0] > WINDOW_SIZE:
        global_window.popleft()
    while global_error_window and now - global_error_window[0] > WINDOW_SIZE:
        global_error_window.popleft()

def ip_rate(ip):
    """Returns requests per minute for a specific IP."""
    return len(ip_windows[ip])

def global_rate():
    """Returns total requests per minute for the server."""
    return len(global_window)

def get_ip_error_rate(ip):
    """Requirement: Used to trigger the Error Surge multiplier."""
    return len(error_windows[ip])

def get_global_error_avg():
    """Calculates the average error rate across all active users."""
    active_ips = len([ip for ip in ip_windows if len(ip_windows[ip]) > 0])
    if active_ips == 0:
        return 0
    return len(global_error_window) / active_ips

def get_top_10_ips():
    """Requirement: Data for the Live Metrics Dashboard."""
    counts = {ip: len(window) for ip, window in ip_windows.items() if len(window) > 0}
    return Counter(counts).most_common(10)
