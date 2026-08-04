"""
config.py
Central configuration for the Basic Network Sniffer project.
Keeping constants here avoids magic numbers/strings scattered
across the codebase and makes the tool easy to tune.
"""

import os

# --- Paths -------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")
EXPORT_DIR = os.path.join(BASE_DIR, "exports")

LOG_FILE = os.path.join(LOG_DIR, "sniffer.log")

# --- Capture defaults ----------------------------------------------------
DEFAULT_PACKET_COUNT = 20
PAYLOAD_PREVIEW_BYTES = 32

# --- Protocol identification --------------------------------------------
# Well-known ports used to identify application-layer protocols on top
# of TCP/UDP. This is a heuristic (real traffic can run on any port),
# but it's the standard lightweight approach for a tool like this.
PORT_PROTOCOL_MAP = {
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
}

# --- Display colors (used by dashboard.py with `rich`) -------------------
PROTOCOL_COLORS = {
    "TCP": "cyan",
    "UDP": "green",
    "ICMP": "red",
    "DNS": "magenta",
    "HTTP": "yellow",
    "HTTPS": "bright_yellow",
    "OTHER": "white",
}

# --- Export -------------------------------------------------------------
CSV_FIELDNAMES = [
    "timestamp", "protocol", "transport_protocol", "src_ip", "src_port",
    "dst_ip", "dst_port", "src_mac", "dst_mac", "ttl", "size", "payload_preview",
]

# --- Security alert thresholds -------------------------------------------
# All "windows" are sliding time windows in seconds. Crossing a threshold
# within its window triggers an alert; ALERT_COOLDOWN_SECONDS prevents the
# same (source, alert type) pair from re-alerting every single packet.
PORT_SCAN_THRESHOLD = 15          # distinct destination ports from one source
PORT_SCAN_WINDOW_SECONDS = 5

SYN_FLOOD_THRESHOLD = 50          # bare SYN packets from one source
SYN_FLOOD_WINDOW_SECONDS = 5

ICMP_FLOOD_THRESHOLD = 30         # ICMP packets from one source
ICMP_FLOOD_WINDOW_SECONDS = 5

ALERT_COOLDOWN_SECONDS = 10

ALERT_COLORS = {
    "PORT_SCAN": "yellow",
    "SYN_FLOOD": "red",
    "ICMP_FLOOD": "bright_red",
}
