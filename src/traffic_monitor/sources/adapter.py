from __future__ import annotations

from typing import Callable, List

from traffic_monitor.models import TrafficPacket
from traffic_monitor.sources.base import TrafficSource

PacketSupplier = Callable[[], List[TrafficPacket]]


class CallableTrafficSourceAdapter(TrafficSource):
    """
    Структурный паттерн «Адаптер»: оборачивает произвольную функцию-поставщик
    в интерфейс TrafficSource (например, вывод netstat / импорт PCAP в будущем).
    """

    def __init__(self, supplier: PacketSupplier) -> None:
        if supplier is None:
            raise ValueError("supplier обязателен")
        self._supplier = supplier

    def read_packets(self) -> List[TrafficPacket]:
        packets = self._supplier()
        if packets is None:
            raise RuntimeError("supplier вернул None")
        return list(packets)