from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from traffic_monitor.models import TrafficPacket


class TrafficSource(ABC):
    """Единый интерфейс для реального захвата, PCAP-импорта или симуляции."""

    @abstractmethod
    def read_packets(self) -> List[TrafficPacket]:
        """Вернуть пакеты за текущий опрос (с момента прошлого вызова или за окно)."""