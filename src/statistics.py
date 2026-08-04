"""
statistics.py
Tracks live statistics during a capture session: packet counts per
protocol, total bytes, and elapsed-time-based throughput.
"""

import time
from collections import defaultdict


class StatsTracker:
    def __init__(self):
        self.protocol_counts = defaultdict(int)
        self.total_packets = 0
        self.total_bytes = 0
        self.start_time = time.time()

    def record(self, packet_info):
        """Update running stats with a newly captured packet."""
        self.protocol_counts[packet_info.protocol] += 1
        self.total_packets += 1
        self.total_bytes += packet_info.size

    def elapsed_seconds(self):
        return max(time.time() - self.start_time, 0.0001)

    def packets_per_second(self):
        return round(self.total_packets / self.elapsed_seconds(), 2)

    def summary(self):
        """Return a plain dict summary, useful for logging/export/tests."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_counts": dict(self.protocol_counts),
            "duration_seconds": round(self.elapsed_seconds(), 2),
            "packets_per_second": self.packets_per_second(),
        }
