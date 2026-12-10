from __future__ import annotations

from typing import Iterable, List, Optional

from traffic_monitor.alerts.dedup import DeduplicatingAlertNotifier
from traffic_monitor.alerts.observer import AlertNotifier
from traffic_monitor.aggregation.aggregator import TrafficAggregator
from traffic_monitor.analysis.strategy import BytesPerSecondStrategy
from traffic_monitor.config import MonitorSettings
from traffic_monitor.models import TrafficWindow
from traffic_monitor.rules.base import TrafficRule
from traffic_monitor.rules.chain import RuleChain
from traffic_monitor.rules.threshold import ThresholdRule
from traffic_monitor.sources.base import TrafficSource


class TrafficMonitor:
    """
    Фасад ядра: один цикл — опрос источника, агрегация, проверка правил, оповещение.
    Бизнес-логика сосредоточена здесь и в отдельных компонентах, не в GUI.
    """

    def __init__(
        self,
        source: TrafficSource,
        settings: MonitorSettings,
        *,
        rules: Optional[Iterable[TrafficRule]] = None,
        notifier: Optional[AlertNotifier] = None,
        aggregator: Optional[TrafficAggregator] = None,
        alert_cooldown_seconds: float | None = None,
    ) -> None:
        self._source = source
        self._settings = settings
        self._aggregator = aggregator or TrafficAggregator(settings.window_seconds)
        cooldown = (
            settings.alert_cooldown_seconds
            if alert_cooldown_seconds is None
            else alert_cooldown_seconds
        )
        if notifier is None:
            self._notifier: AlertNotifier = DeduplicatingAlertNotifier(cooldown)
        else:
            self._notifier = notifier
        if rules is None:
            rule_list: list[TrafficRule] = [
                ThresholdRule(
                    name="high_throughput",
                    strategy=BytesPerSecondStrategy(),
                    threshold=settings.bytes_per_second_alert_threshold,
                )
            ]
        else:
            rule_list = list(rules)
        self._rule_chain = RuleChain(rule_list)

    @property
    def notifier(self) -> AlertNotifier:
        return self._notifier

    def run_cycle(self, *, now: float | None = None) -> TrafficWindow:
        packets = self._source.read_packets()
        if now is not None:
            self._aggregator.add_packets(packets, now=now)
            window = self._aggregator.build_window(now=now + self._settings.window_seconds)
        else:
            self._aggregator.add_packets(packets)
            window = self._aggregator.build_window()
        for alert in self._rule_chain.evaluate(window):
            self._notifier.notify(alert)
        return window

    def run_cycles(self, count: int, *, time_step: float = 1.0, start_time: float = 0.0) -> List[TrafficWindow]:
        if count < 0:
            raise ValueError("count не может быть отрицательным")
        windows: List[TrafficWindow] = []
        t = start_time
        for _ in range(count):
            windows.append(self.run_cycle(now=t))
            t += time_step
        return windows