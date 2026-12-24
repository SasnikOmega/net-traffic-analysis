from __future__ import annotations

from typing import List, Protocol

from traffic_monitor.models import Alert


class AlertListener(Protocol):
    def on_alert(self, alert: Alert) -> None:
        ...


class AlertNotifier:
    """Поведенческий паттерн «Наблюдатель»: подписчики на события алертов."""

    def __init__(self) -> None:
        self._listeners: List[AlertListener] = []

    def subscribe(self, listener: AlertListener) -> None:
        self._listeners.append(listener)

    def clear_listeners(self) -> None:
        self._listeners.clear()

    def notify(self, alert: Alert) -> None:
        for listener in list(self._listeners):
            listener.on_alert(alert)


class CollectingAlertListener:
    """Тестовый и демо-подписчик: накапливает алерты в списке."""

    def __init__(self) -> None:
        self.alerts: List[Alert] = []

    def on_alert(self, alert: Alert) -> None:
        self.alerts.append(alert)

    def clear(self) -> None:
        self.alerts.clear()