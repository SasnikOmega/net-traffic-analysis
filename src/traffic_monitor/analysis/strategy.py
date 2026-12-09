from __future__ import annotations

from abc import ABC, abstractmethod

from traffic_monitor.models import TrafficWindow


class ThresholdMetricStrategy(ABC):
    """Поведенческий паттерн «Стратегия»: способ вычислить метрику для правила."""

    @abstractmethod
    def value(self, window: TrafficWindow) -> float:
        pass

    @property
    @abstractmethod
    def metric_name(self) -> str:
        pass


class BytesPerSecondStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return window.bytes_per_second

    @property
    def metric_name(self) -> str:
        return "bytes_per_second"


class TotalBytesStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return float(window.total_bytes)

    @property
    def metric_name(self) -> str:
        return "total_bytes"