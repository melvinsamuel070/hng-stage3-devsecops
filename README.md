````markdown
# HNG Stage 3 – DevSecOps Anomaly Detection / DDoS Detection Tool

## Project Overview

This project is a lightweight anomaly detection and automated blocking system built for the HNG DevOps Stage 3 task.

The system monitors live NGINX access logs, detects suspicious traffic spikes or repeated requests from a single IP address, and automatically blocks malicious traffic using `iptables`.

The protected application used in this setup is a containerized **Nextcloud** instance behind an **NGINX reverse proxy**.

It is designed as a self-defending web stack capable of detecting Layer 7 DoS attacks, brute force attempts, and automated scanners in real time.

---

## Architecture

```text
Internet Traffic
      |
      v
+------------------+
|      NGINX       |
| Reverse Proxy    |
| Port 80          |
+------------------+
      |
      v
+------------------+
|   Nextcloud App  |
| File Platform    |
+------------------+

      |
      v
+------------------+
|   Detector App   |
| Python Security  |
| Reads Logs       |
| Detects Threats  |
| Blocks IPs       |
+------------------+
      |
      v
+------------------+
|    IPTABLES      |
| Kernel Firewall  |
+------------------+

      |
      v
+------------------+
| Slack Alerts     |
| Notifications    |
+------------------+
````

| Service         | Purpose                                   |
| --------------- | ----------------------------------------- |
| NGINX           | Reverse Proxy + JSON Access Logs          |
| Nextcloud       | Target Application                        |
| Python Detector | Monitors traffic and blocks malicious IPs |
| IPTables        | Drops attacker traffic                    |
| Docker Compose  | Multi-container orchestration             |
| Slack Webhook   | Real-time alerting                        |

---

## Features

* Real-time NGINX log monitoring
* Detect repeated requests from same IP
* Detect traffic anomalies using Z-Score
* Automatic IP blocking with `iptables`
* Exponential auto-unban policy
* Dockerized deployment
* Shared log volume between containers
* Lightweight Python implementation
* Slack alert integration
* Live metrics dashboard support

---

## Folder Structure

```text
hng-project/
│── docker-compose.yml
│── README.md
│
├── nginx/
│   └── nginx.conf
│
└── detector/
    ├── Dockerfile
    ├── main.py
    ├── monitor.py
    ├── detector.py
    ├── blocker.py
    ├── baseline.py
    ├── config.yaml
    └── requirements.txt
```

---

## How Detection Works

The detector continuously watches:

```text
/var/log/nginx/hng-access.log
```

NGINX writes structured JSON logs like:

```json
{
  "source_ip":"105.112.188.88",
  "timestamp":"2026-04-28T00:46:25+00:00",
  "method":"GET",
  "path":"/",
  "status":200,
  "response_size":6674
}
```

---

## Detection Methodology – Z-Score Model

Unlike static rate-limiting, this system uses statistical baselines.

### 1. Sliding Window

The detector stores recent request activity in a **600-second (10-minute)** rolling window using Python `deque`.

This allows the system to learn normal traffic behavior while adapting quickly.

### 2. Statistical Formula

For each IP:

```text
Z = (x - μ) / σ
```

Where:

* `x` = Current request rate of the IP
* `μ` = Average traffic baseline
* `σ` = Standard deviation of traffic

### 3. Trigger Conditions

An IP is blocked when:

* Z-Score > 3
  **OR**
* Traffic exceeds 5x baseline average
  **OR**
* More than 5 rapid repeated requests

---

## Mitigation Action

When suspicious traffic is confirmed:

```bash
iptables -I DOCKER-USER -s <IP> -j DROP
```

This blocks traffic instantly at kernel firewall level.

---

## Self-Healing / Auto Unban Policy

To avoid permanent bans for legitimate users:

| Offense Count | Ban Duration |
| ------------- | ------------ |
| 1st           | 5 Minutes    |
| 2nd           | 15 Minutes   |
| 3rd           | 60 Minutes   |

---

## Deployment Guide

## 1. Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/hng-stage3-devsecops.git
cd hng-stage3-devsecops
```

---

## 2. Configure Environment

Create `.env`

```env
SLACK_WEBHOOK=https://hooks.slack.com/services/YOUR_WEBHOOK_URL
```

---

## 3. Start Containers

```bash
docker-compose up --build -d
```

---

## 4. Verify Running Containers

```bash
docker ps
```

Expected:

* nginx
* nextcloud
* detector

---

## 5. Access Application

```text
http://YOUR_SERVER_IP
```

Example:

```text
http://98.83.25.251
```

---

## Live Metrics Dashboard

```text
http://YOUR_SERVER_IP:5000
```

Example:

```text
http://98.83.25.251:5000
```

---

## Testing the Detection Engine

Generate flood traffic:

```bash
seq 1 500 | xargs -P 50 curl -s http://YOUR_SERVER_IP > /dev/null
```

---

## Check Detector Logs

```bash
docker logs -f detector
```

Example:

```text
Detector started...
Blocked IP: 105.112.188.88
BAN 105.112.188.88 | rate=6 | baseline=1.50 | z=9.00
```

---

## Check Firewall Rules

```bash
sudo iptables -L DOCKER-USER -n
```

Example:

```text
DROP all -- 105.112.188.88 0.0.0.0/0
```

---

## Key Files Explanation

## nginx/nginx.conf

* Reverse proxy config
* Writes structured JSON logs
* Routes traffic to Nextcloud

## detector/main.py

Main anomaly detection engine.

## detector/monitor.py

Reads live log stream.

## detector/detector.py

Tracks IP request counts.

## detector/blocker.py

Executes firewall blocking commands.

## detector/baseline.py

Stores averages and deviations.

## detector/config.yaml

Threshold tuning values.

---

## Security Improvements Possible

* GeoIP blocking
* Rate limiting
* Redis distributed counters
* Prometheus metrics
* Grafana dashboards
* Machine learning anomaly models
* Email alerts
* Telegram alerts

---

## Challenges Faced

* Docker networking rules
* Read-only log paths
* Missing `iptables` package
* Secret scanning push protection
* Branch naming conflicts
* Container privilege requirements

---

## Final Result

Successfully built a working DevSecOps anomaly detection platform that:

* Detects malicious request floods
* Blocks attacker IPs automatically
* Protects containerized web apps
* Uses dynamic statistical baselines
* Sends alerts in real time
* Runs fully inside Docker environment

---

## Project Status

| Component         | Status     |
| ----------------- | ---------- |
| Cloud Protection  | Active     |
| Traffic Detection | Active     |
| Auto Blocking     | Active     |
| Alerting          | Functional |
| Deployment        | Complete   |

---

## Author

**Ugwu Samuel Ebube**
HNG DevOps Track – Stage 3

