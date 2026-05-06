# 🛡️ CyberSec Network Tool — Web Edition

A web-based Cyber Security Network Tool with Deep Packet Inspection,
live packet graphs, firewall rule management, and admin login.

---

## 📁 Project Structure

```
CyberSecurity_WebTool/
├── app.py              ← Flask web server (routes, auth, API)
├── dpi_engine.py       ← DPI engine (Scapy capture / simulation)
├── requirements.txt    ← Python dependencies
├── README.md           ← This file
├── templates/
│   ├── base.html       ← Sidebar layout, topbar, clock
│   ├── login.html      ← Admin login page
│   ├── dashboard.html  ← Stats cards + live charts
│   ├── rules.html      ← IP & website firewall rules
│   └── capture.html    ← Live packet feed + graphs + tabs
└── static/
    └── css/
        └── style.css   ← Dark cyber theme stylesheet
```

---

## ⚙️ Setup & Run

### 1. Install Python 3.10+
Download from https://python.org

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the server

**Windows (as Administrator — required for firewall & hosts file):**
```bat
python app.py
```
Right-click Command Prompt → "Run as Administrator" first.

**Linux/macOS (as root for Scapy):**
```bash
sudo python app.py
```

### 4. Open browser
```
http://127.0.0.1:5000
```

### 5. Login
```
Username: admin
Password: admin123
```

---

## 🖥️ Pages

| Page | URL | Description |
|------|-----|-------------|
| Login | `/login` | Admin authentication |
| Dashboard | `/dashboard` | Stats, live charts, alerts, flows |
| Rules | `/rules` | IP block/unblock, website blocking |
| Capture | `/capture` | Live packet feed, rate graph, protocol chart |

---

## 📡 Capture Modes

| Mode | When | Description |
|------|------|-------------|
| 🟢 Scapy Live | Scapy installed + Admin rights | Real live network packet capture |
| 🟡 Simulation | Scapy missing or non-admin | Simulated traffic for demo/testing |

---

## 🔒 Features

- **Admin Login** — Session-based authentication
- **Dashboard** — 4 stat cards + live packet-per-second graph + protocol donut chart
- **Rules Manager** — Block/unblock IPs (Windows Firewall / iptables) & websites (hosts file)
- **Packet Capture** — Live feed with color-coded protocols, tabs for Packets / Flows / Alerts
- **Live Graphs** — Chart.js powered: packet rate timeline + protocol bar chart
- **SSE Streaming** — Real-time packet push to browser using Server-Sent Events
- **Alert Detection** — Suspicious keyword scan (malware, exploit, attack, hack, etc.)
- **Flow Tracking** — Per-IP-pair session table with packet count and byte totals

---

## 🔧 Changing Admin Password

Edit `app.py` lines:
```python
ADMIN_USER = "admin"
ADMIN_PASS = "admin123"
```

---

## 📦 Dependencies

| Package | Purpose |
|---------|---------|
| Flask | Web framework |
| Scapy | Network packet capture (optional) |
| Colorama | Terminal color support |

---

## ⚠️ Notes

- Firewall rule commands require **Administrator (Windows)** or **root (Linux)** privileges.
- Scapy packet capture also requires elevated privileges.
- Without admin rights, all features work in simulation/demo mode.
- This is an **educational project** — not a production security system.

---

*S.B.E.S. College of Science, Chhatrapati Sambhajinagar — CS/IT Department — 2025-26*
