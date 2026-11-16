"""Statistical anomaly detection (FR-09, SAD A-07).

Packets are counted per (host, protocol) in fixed time buckets. Each bucket is compared
with the mean and standard deviation of the previous `window` buckets for the same host
and protocol; a count more than `threshold` standard deviations above the mean raises an
alert with source "anomaly". Quiet buckets count as zero, so a host that suddenly starts
sending is compared against its real, mostly idle, history.

Settings come from the environment: PPS_ANOMALY_BUCKET_SECONDS (default 10),
PPS_ANOMALY_WINDOW (30 buckets) and PPS_ANOMALY_THRESHOLD (3.0 standard deviations).
"""

import os
import statistics
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from pps_analysis.traffic import TrafficRecord
from pps_contracts.alerts import SOURCE_ANOMALY, Alert

ALERT_KIND = "PPS::Traffic_Spike"
# A perfectly steady baseline has a standard deviation of 0, which would flag every
# extra packet. Treat the spread as at least one packet per bucket.
MIN_STD = 1.0


@dataclass(frozen=True)
class AnomalyConfig:
    bucket_seconds: float = 10.0
    window: int = 30
    threshold: float = 3.0
    min_history: int = 5

    def __post_init__(self):
        if self.bucket_seconds <= 0 or self.window < 1 or self.threshold <= 0:
            raise ValueError("bucket size, window and threshold must be positive")
        if not 1 <= self.min_history <= self.window:
            raise ValueError("min_history must be between 1 and the window size")

    @classmethod
    def from_env(cls, env=os.environ) -> "AnomalyConfig":
        defaults = cls()
        window = int(env.get("PPS_ANOMALY_WINDOW", defaults.window))
        return cls(
            bucket_seconds=float(env.get("PPS_ANOMALY_BUCKET_SECONDS", defaults.bucket_seconds)),
            window=window,
            threshold=float(env.get("PPS_ANOMALY_THRESHOLD", defaults.threshold)),
            min_history=min(defaults.min_history, window),
        )


def bucket_counts(
    records: Iterable[TrafficRecord], bucket_seconds: float
) -> dict[tuple[str, str], dict[int, int]]:
    """Packets per (sending host, protocol) per bucket index."""
    counts: dict[tuple[str, str], dict[int, int]] = defaultdict(lambda: defaultdict(int))
    for record in records:
        if not record.src_addr or record.src_addr == "unknown":
            continue
        bucket = int(record.timestamp.timestamp() // bucket_seconds)
        counts[(record.src_addr, record.protocol)][bucket] += 1
    return counts


def detect_anomalies(
    records: Iterable[TrafficRecord],
    agent_id: str,
    session_id: str,
    config: AnomalyConfig | None = None,
) -> list[Alert]:
    config = config or AnomalyConfig()
    alerts = []
    for (host, protocol), buckets in bucket_counts(records, config.bucket_seconds).items():
        history: deque[int] = deque(maxlen=config.window)
        for bucket in range(min(buckets), max(buckets) + 1):
            count = buckets.get(bucket, 0)
            if len(history) >= config.min_history:
                mean = statistics.fmean(history)
                std = max(statistics.pstdev(history), MIN_STD)
                if count > mean + config.threshold * std:
                    alerts.append(Alert(
                        source=SOURCE_ANOMALY,
                        kind=ALERT_KIND,
                        message=(f"{count} {protocol} packets from {host} in "
                                 f"{config.bucket_seconds:g} s; baseline {mean:.1f} +/- {std:.1f} "
                                 f"over the previous {len(history)} intervals "
                                 f"(threshold {config.threshold:g} sigma)"),
                        time=datetime.fromtimestamp(bucket * config.bucket_seconds, UTC),
                        agent_id=agent_id,
                        session_id=session_id,
                        src=host,
                    ))
            history.append(count)
    return sorted(alerts, key=lambda a: a.time)
