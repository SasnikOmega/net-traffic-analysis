from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict


@dataclass(frozen=True)
class TrafficPacket:
    """Один учётный фрагмент трафика (упрощённо — не полный IP-пакет)."""

    protocol: str
    bytes_count: int
    direction: str  # "in" | "out"

    def __post_init__(self) -> None:
        if self.bytes_count < 0:
            raise ValueError("bytes_count не может быть отрицательным")
        if self.direction not in ("in", "out"):
            raise ValueError("direction должен быть 'in' или 'out'")
        if not self.protocol.strip():
            raise ValueError("protocol не может быть пустым")


@dataclass
class TrafficWindow:
    """Агрегат за окно наблюдения."""

    started_at: float
    ended_at: float
    total_bytes: int
    bytes_per_second: float
    by_protocol: Dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Alert:
    rule_name: str
    message: str
    metric_value: float
    threshold: float