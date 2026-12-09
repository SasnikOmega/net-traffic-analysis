from __future__ import annotations

from typing import Callable, Dict, List, Tuple

from traffic_monitor.models import TrafficPacket
from traffic_monitor.sources.base import TrafficSource

# iface -> (bytes_recv, bytes_sent)
CounterSnapshot = Dict[str, Tuple[int, int]]
CounterReader = Callable[[], CounterSnapshot]


def _default_counter_reader() -> CounterSnapshot:
    import psutil

    pernic = psutil.net_io_counters(pernic=True)
    if pernic:
        return {name: (stat.bytes_recv, stat.bytes_sent) for name, stat in pernic.items()}
    total = psutil.net_io_counters()
    if total is None:
        return {}
    return {"_total": (total.bytes_recv, total.bytes_sent)}


class PsutilCounterTrafficSource(TrafficSource):
    """
    Реальный (в смысле ОС) источник: приращения байт по интерфейсам между опросами.
    Не разбирает TCP/UDP — в поле protocol имя интерфейса (метка для агрегатора).
    Первый опрос после старта отдаёт пустой список (калибровка базовой линии).
    """

    def __init__(self, *, counter_reader: CounterReader | None = None) -> None:
        self._reader = counter_reader or _default_counter_reader
        self._last: CounterSnapshot | None = None

    def read_packets(self) -> List[TrafficPacket]:
        current = self._reader()
        if self._last is None:
            self._last = current
            return []

        packets: List[TrafficPacket] = []
        for iface, (recv_now, sent_now) in current.items():
            recv_prev, sent_prev = self._last.get(iface, (recv_now, sent_now))
            delta_in = max(0, recv_now - recv_prev)
            delta_out = max(0, sent_now - sent_prev)
            label = iface if iface != "_total" else "TOTAL"
            if delta_in:
                packets.append(
                    TrafficPacket(protocol=label, bytes_count=delta_in, direction="in")
                )
            if delta_out:
                packets.append(
                    TrafficPacket(protocol=label, bytes_count=delta_out, direction="out")
                )

        self._last = current
        return packets