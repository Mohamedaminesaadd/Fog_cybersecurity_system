"""Rule-based local threat detection (not a complete IDS)."""

from fog_agent.detection.local_detector import DetectorStats, LocalDetector
from fog_agent.detection.rules import (
    CorrelationConfig,
    DetectionConfig,
    RepeatedConnectionsConfig,
    SuricataAlertsConfig,
    SuspiciousDnsConfig,
    UnusualTrafficConfig,
)

__all__ = [
    "CorrelationConfig",
    "DetectionConfig",
    "DetectorStats",
    "LocalDetector",
    "RepeatedConnectionsConfig",
    "SuricataAlertsConfig",
    "SuspiciousDnsConfig",
    "UnusualTrafficConfig",
]
