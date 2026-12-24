from __future__ import annotations

import random
from typing import List, Sequence

from traffic_monitor.models import PacketDetails, TrafficPacket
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
        rich_details: bool = True,
        time_origin: float = 1_000_000.0,
    ) -> None:
        if intensity_bytes < 0:
            raise ValueError("intensity_bytes не может быть отрицательным")
        self._intensity = intensity_bytes
        self._protocols = tuple(protocols)
        self._seed = seed
        self._rng = random.Random(seed)
        self._rich_details = rich_details
        self._time_origin = time_origin
        self._seq = 0

    @property
    def intensity_bytes(self) -> int:
        return self._intensity

    def fresh_copy(self) -> SimulatedTrafficSource:
        """Копия с тем же seed — для проб без сдвига основного генератора."""
        return SimulatedTrafficSource(
            intensity_bytes=self._intensity,
            protocols=self._protocols,
            seed=self._seed,
            rich_details=self._rich_details,
            time_origin=self._time_origin,
        )

    def read_packets(self) -> List[TrafficPacket]:
        if self._intensity == 0:
            return []
        n = max(1, self._intensity // 500)
        packets: List[TrafficPacket] = []
        remaining = self._intensity
        for _ in range(n):
            size = min(remaining, self._rng.randint(200, 2000))
            remaining -= size
            protocol = self._rng.choice(self._protocols)
            direction = self._rng.choice(("in", "out"))
            details = None
            if self._rich_details:
                self._seq += 1
                src_host = self._rng.randint(1, 254)
                dst_host = self._rng.randint(1, 254)
                details = PacketDetails(
                    timestamp=self._time_origin + self._seq * 0.001,
                    src_ip=f"10.0.0.{src_host}",
                    dst_ip=f"192.168.1.{dst_host}",
                    src_port=self._rng.randint(1024, 65535) if protocol != "ICMP" else None,
                    dst_port=self._rng.choice((80, 443, 53, 8080)) if protocol != "ICMP" else None,
                    tcp_flags=0x18 if protocol == "TCP" else None,
                )
            packets.append(
                TrafficPacket(
                    protocol=protocol,
                    bytes_count=size,
                    direction=direction,
                    details=details,
                )
            )
            if remaining <= 0:
                break
        return packets