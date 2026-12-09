from __future__ import annotations

import time
from typing import Dict, Iterable, List

from traffic_monitor.models import TrafficPacket, TrafficWindow


class TrafficAggregator:
    """Считает объём и скорость за скользящее окно."""

    def __init__(self, window_seconds: float) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds должен быть > 0")
        self._window_seconds = window_seconds
        self._packets: List[TrafficPacket] = []
        self._window_start: float | None = None

    def add_packets(self, packets: Iterable[TrafficPacket], *, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        if self._window_start is None:
            self._window_start = ts
        self._packets.extend(packets)

    def build_window(self, *, now: float | None = None) -> TrafficWindow:
        ts = time.time() if now is None else now
        start = self._window_start if self._window_start is not None else ts
        end = max(ts, start)
        duration = end - start
        if duration <= 0:
            duration = self._window_seconds
            start = end - duration
        elif duration > self._window_seconds:
            duration = self._window_seconds
            start = end - duration

        by_protocol: Dict[str, int] = {}
        total = 0
        for p in self._packets:
            total += p.bytes_count
            by_protocol[p.protocol] = by_protocol.get(p.protocol, 0) + p.bytes_count

        bps = total / duration
        window = TrafficWindow(
            started_at=start,
            ended_at=end,
            total_bytes=total,
            bytes_per_second=bps,
            by_protocol=by_protocol,
        )
        self._packets.clear()
        self._window_start = end
        return window

    def top_protocol(self, window: TrafficWindow) -> str | None:
        if not window.by_protocol:
            return None
        return max(window.by_protocol, key=window.by_protocol.get)