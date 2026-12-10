from __future__ import annotations

from dataclasses import dataclass


@dataclass
class MonitorSettings:
    """Настройки прототипа; пороги задаются здесь или в правилах явно."""

    window_seconds: float = 1.0
    bytes_per_second_alert_threshold: float = 50_000.0
    alert_cooldown_seconds: float = 30.0

    def __post_init__(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("window_seconds должен быть > 0")
        if self.bytes_per_second_alert_threshold < 0:
            raise ValueError("bytes_per_second_alert_threshold не может быть отрицательным")
        if self.alert_cooldown_seconds < 0:
            raise ValueError("alert_cooldown_seconds не может быть отрицательным")