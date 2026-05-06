# ================================================================
# FILE: dpi_engine.py
# PROJECT: Cyber Security Web Tool
# PURPOSE: Deep Packet Inspection engine that runs as a background
#          thread and feeds data to the Flask web dashboard.
# ================================================================

import threading
import time
import random
from collections import defaultdict, deque
from datetime import datetime

# ── Shared state (thread-safe via lock) ────────────────────────
lock = threading.Lock()

FLOW_TABLE   = defaultdict(lambda: {"packet_count": 0, "bytes": 0, "protocol": "OTHER", "last_seen": ""})
ALERTS       = deque(maxlen=200)   # Rolling window of last 200 alerts
PACKET_LOG   = deque(maxlen=500)   # Rolling window of last 500 packets
STATS        = {
    "total_packets":  0,
    "total_bytes":    0,
    "total_alerts":   0,
    "is_capturing":   False,
    "start_time":     None,
}
# Time-series data for the graph (last 60 seconds)
TIMESERIES   = deque(maxlen=60)

SUSPICIOUS_KEYWORDS = [b"malware", b"attack", b"exploit", b"hack",
                       b"trojan", b"ransomware", b"phishing", b"rootkit"]

PROTOCOL_COUNTS = defaultdict(int)   # {HTTP: N, HTTPS: N, DNS: N, OTHER: N}

_sniff_thread = None
_use_scapy    = False   # Set True if Scapy available & running as admin

# ── Try importing Scapy ────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, Raw
    _use_scapy = True
except ImportError:
    _use_scapy = False


# ──────────────────────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────────────────────

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _log_alert(src_ip, keyword, severity="HIGH"):
    entry = {
        "timestamp": _now(),
        "src_ip":    src_ip,
        "keyword":   keyword,
        "severity":  severity,
        "message":   f"Suspicious keyword '{keyword}' detected from {src_ip}",
    }
    with lock:
        ALERTS.appendleft(entry)
        STATS["total_alerts"] += 1

def _detect_protocol(pkt):
    if TCP in pkt:
        dport, sport = pkt[TCP].dport, pkt[TCP].sport
        if dport == 80  or sport == 80:  return "HTTP"
        if dport == 443 or sport == 443: return "HTTPS/TLS"
        if dport == 22  or sport == 22:  return "SSH"
        if dport == 21  or sport == 21:  return "FTP"
        if dport == 25  or sport == 25:  return "SMTP"
    elif UDP in pkt:
        dport = pkt[UDP].dport
        if dport == 53:  return "DNS"
        if dport == 67 or dport == 68: return "DHCP"
    return "OTHER"


# ──────────────────────────────────────────────────────────────
# SCAPY REAL CAPTURE
# ──────────────────────────────────────────────────────────────

def _inspect_packet(pkt):
    if IP not in pkt:
        return

    src      = pkt[IP].src
    dst      = pkt[IP].dst
    proto    = _detect_protocol(pkt)
    pkt_len  = len(pkt)

    entry = {
        "timestamp": _now(),
        "src_ip":    src,
        "dst_ip":    dst,
        "protocol":  proto,
        "length":    pkt_len,
        "info":      pkt.summary(),
    }

    with lock:
        STATS["total_packets"] += 1
        STATS["total_bytes"]   += pkt_len
        PROTOCOL_COUNTS[proto] += 1

        flow_id = f"{src} → {dst}"
        FLOW_TABLE[flow_id]["packet_count"] += 1
        FLOW_TABLE[flow_id]["bytes"]        += pkt_len
        FLOW_TABLE[flow_id]["protocol"]      = proto
        FLOW_TABLE[flow_id]["last_seen"]     = _now()

        PACKET_LOG.appendleft(entry)

    # Payload inspection
    if Raw in pkt:
        payload = pkt[Raw].load.lower()
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in payload:
                sev = "CRITICAL" if kw in [b"ransomware", b"rootkit"] else "HIGH"
                _log_alert(src, kw.decode(), sev)


def _scapy_thread():
    sniff(filter="ip", prn=_inspect_packet, store=False,
          stop_filter=lambda _: not STATS["is_capturing"])


# ──────────────────────────────────────────────────────────────
# SIMULATION MODE (when Scapy unavailable / non-root)
# ──────────────────────────────────────────────────────────────

_SIM_IPS = [
    "192.168.1.10","192.168.1.20","10.0.0.5",
    "10.0.0.15","172.16.0.3","172.16.0.8",
    "8.8.8.8","1.1.1.1","142.250.80.46","151.101.1.140",
]
_SIM_PROTO_DIST = ["HTTP"]*10 + ["HTTPS/TLS"]*30 + ["DNS"]*20 + \
                  ["OTHER"]*15 + ["SSH"]*5 + ["FTP"]*3 + ["SMTP"]*2

def _simulate_packet():
    src    = random.choice(_SIM_IPS)
    dst    = random.choice(_SIM_IPS)
    proto  = random.choice(_SIM_PROTO_DIST)
    length = random.randint(64, 1500)
    info   = f"{src}:{random.randint(1024,65535)} > {dst}:{random.randint(1,1024)} {proto}"

    entry = {
        "timestamp": _now(),
        "src_ip":    src,
        "dst_ip":    dst,
        "protocol":  proto,
        "length":    length,
        "info":      info,
    }

    with lock:
        STATS["total_packets"] += 1
        STATS["total_bytes"]   += length
        PROTOCOL_COUNTS[proto] += 1

        flow_id = f"{src} → {dst}"
        FLOW_TABLE[flow_id]["packet_count"] += 1
        FLOW_TABLE[flow_id]["bytes"]        += length
        FLOW_TABLE[flow_id]["protocol"]      = proto
        FLOW_TABLE[flow_id]["last_seen"]     = _now()

        PACKET_LOG.appendleft(entry)

    # Occasionally fire a simulated alert (~3% chance)
    if random.random() < 0.03:
        kw  = random.choice(["malware","exploit","attack","hack","phishing"])
        sev = "CRITICAL" if kw in ["ransomware","rootkit"] else "HIGH"
        _log_alert(src, kw, sev)

def _simulation_thread():
    while STATS["is_capturing"]:
        count = random.randint(3, 12)   # burst of packets
        for _ in range(count):
            _simulate_packet()
        # Update time-series every second
        with lock:
            TIMESERIES.append({
                "time":    datetime.now().strftime("%H:%M:%S"),
                "packets": count,
                "alerts":  STATS["total_alerts"],
            })
        time.sleep(1)


# ──────────────────────────────────────────────────────────────
# PUBLIC API
# ──────────────────────────────────────────────────────────────

def start_capture():
    global _sniff_thread
    with lock:
        if STATS["is_capturing"]:
            return False
        STATS["is_capturing"] = True
        STATS["start_time"]   = _now()

    if _use_scapy:
        _sniff_thread = threading.Thread(target=_scapy_thread, daemon=True)
    else:
        _sniff_thread = threading.Thread(target=_simulation_thread, daemon=True)

    _sniff_thread.start()
    return True

def stop_capture():
    with lock:
        STATS["is_capturing"] = False
    return True

def reset_all():
    with lock:
        FLOW_TABLE.clear()
        ALERTS.clear()
        PACKET_LOG.clear()
        PROTOCOL_COUNTS.clear()
        TIMESERIES.clear()
        STATS["total_packets"] = 0
        STATS["total_bytes"]   = 0
        STATS["total_alerts"]  = 0
        STATS["is_capturing"]  = False
        STATS["start_time"]    = None

def get_stats():
    with lock:
        return {
            **STATS,
            "protocol_counts": dict(PROTOCOL_COUNTS),
            "flow_count":      len(FLOW_TABLE),
            "scapy_available": _use_scapy,
        }

def get_packets(limit=50):
    with lock:
        return list(PACKET_LOG)[:limit]

def get_alerts(limit=50):
    with lock:
        return list(ALERTS)[:limit]

def get_flows(limit=50):
    with lock:
        rows = []
        for flow_id, data in FLOW_TABLE.items():
            rows.append({"flow": flow_id, **data})
        rows.sort(key=lambda x: x["packet_count"], reverse=True)
        return rows[:limit]

def get_timeseries():
    with lock:
        return list(TIMESERIES)
