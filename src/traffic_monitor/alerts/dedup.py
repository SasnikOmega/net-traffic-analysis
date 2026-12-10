from __future__ import annotations

import time
from typing import Callable, Dict

from traffic_monitor.alerts.observer import AlertNotifier
from traffic_monitor.models import Alert


class DeduplicatingAlertNotifier(AlertNotifier):
    """
    Не слать повторный алерт с тем же rule_name чаще, чем раз в cooldown_seconds.
    cooldown <= 0 — подавление отключено.
    """

    def __init__(
        self,
        cooldown_seconds: float,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__()
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds не может быть отрицательным")
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._last_by_rule: Dict[str, float] = {}

    def notify(self, alert: Alert) -> None:
        if self._cooldown > 0:
            now = self._clock()
            last = self._last_by_rule.get(alert.rule_name)
            if last is not None and now - last < self._cooldown:
                return
            self._last_by_rule[alert.rule_name] = now
        super().notify(alert)