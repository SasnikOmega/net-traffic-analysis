from __future__ import annotations

from typing import Callable, Optional

from traffic_monitor.analysis.strategy import ThresholdMetricStrategy
from traffic_monitor.models import Alert, TrafficWindow

CompareFn = Callable[[float, float], bool]


def _greater_than(value: float, threshold: float) -> bool:
    return value > threshold


class ThresholdRule:
    def __init__(
        self,
        name: str,
        strategy: ThresholdMetricStrategy,
        threshold: float,
        *,
        compare: CompareFn = _greater_than,
    ) -> None:
        if not name.strip():
            raise ValueError("имя правила не может быть пустым")
        if threshold < 0:
            raise ValueError("threshold не может быть отрицательным")
        self.name = name
        self._strategy = strategy
        self._threshold = threshold
        self._compare = compare

    def evaluate(self, window: TrafficWindow) -> Optional[Alert]:
        metric = self._strategy.value(window)
        if self._compare(metric, self._threshold):
            return Alert(
                rule_name=self.name,
                message=(
                    f"Превышен порог {self._strategy.metric_name}: "
                    f"{metric:.2f} > {self._threshold:.2f}"
                ),
                metric_value=metric,
                threshold=self._threshold,
            )
        return None