from __future__ import annotations

import random
from typing import List, Sequence

from traffic_monitor.models import TrafficPacket
from traffic_monitor.sources.base import TrafficSource

_DEFAULT_PROTOCOLS = ("TCP", "UDP", "ICMP")


class SimulatedTrafficSource(TrafficSource):
    """
    Демо-источник без прав администратора и без привязки к интерфейсу.
    Объём трафика задаётся параметром intensity_bytes.
    """

    def __init__(
        self,
        *,
        intensity_bytes: int = 10_000,
        protocols: Sequence[str] = _DEFAULT_PROTOCOLS,
        seed: int | None = None,
    ) -> None:
        if intensity_bytes < 0:
            raise ValueError("intensity_bytes не может быть отрицательным")
        self._intensity = intensity_bytes
        self._protocols = tuple(protocols)
        self._rng = random.Random(seed)

    def read_packets(self) -> List[TrafficPacket]:
        if self._intensity == 0:
            return []
        n = max(1, self._intensity // 500)
        packets: List[TrafficPacket] = []
        remaining = self._intensity
        for _ in range(n):
            size = min(remaining, self._rng.randint(200, 2000))
            remaining -= size
            packets.append(
                TrafficPacket(
                    protocol=self._rng.choice(self._protocols),
                    bytes_count=size,
                    direction=self._rng.choice(("in", "out")),
                )
            )
            if remaining <= 0:
                break
        return packets