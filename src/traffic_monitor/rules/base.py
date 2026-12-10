from __future__ import annotations

from typing import Optional, Protocol

from traffic_monitor.models import Alert, TrafficWindow


class TrafficRule(Protocol):
    """Контракт правила: по окну трафика — опциональный алерт."""

    name: str

    def evaluate(self, window: TrafficWindow) -> Optional[Alert]:
        ...