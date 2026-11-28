"""Conversion of raw collector records into the unified SecurityEvent model."""

from fog_agent.normalization.event_normalizer import (
    SURICATA_ALERT_SEVERITY,
    SURICATA_MAPPING,
    ZEEK_MAPPINGS,
    EventNormalizer,
    FieldMapping,
    NormalizationError,
    NormalizationResult,
    NormalizerStats,
    RejectedRecord,
    normalize_suricata,
    normalize_zeek,
    parse_timestamp,
)

__all__ = [
    "SURICATA_ALERT_SEVERITY",
    "SURICATA_MAPPING",
    "ZEEK_MAPPINGS",
    "EventNormalizer",
    "FieldMapping",
    "NormalizationError",
    "NormalizationResult",
    "NormalizerStats",
    "RejectedRecord",
    "normalize_suricata",
    "normalize_zeek",
    "parse_timestamp",
]
