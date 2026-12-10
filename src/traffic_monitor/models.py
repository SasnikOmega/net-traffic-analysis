from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass(frozen=True)
class PacketDetails:
    """Расширенные поля; источник заполняет только то, что знает."""

    timestamp: Optional[float] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[int] = None

    def __post_init__(self) -> None:
        for port in (self.src_port, self.dst_port):
            if port is not None and not (0 <= port <= 65535):
                raise ValueError("порт должен быть в диапазоне 0..65535")


@dataclass(frozen=True)
class TrafficPacket:
    """Учётная единица трафика для агрегатора и будущих графиков."""

    protocol: str
    bytes_count: int
    direction: str  # "in" | "out"
    details: Optional[PacketDetails] = None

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