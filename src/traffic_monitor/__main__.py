"""Демо запуска ядра из командной строки: python -m traffic_monitor"""

from __future__ import annotations

from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def main() -> None:
    settings = MonitorSettings(
        window_seconds=1.0,
        bytes_per_second_alert_threshold=5_000.0,
    )
    source = SimulatedTrafficSource(intensity_bytes=12_000, seed=42)
    monitor = TrafficMonitor(source, settings)
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)

    windows = monitor.run_cycles(3, time_step=1.0, start_time=1000.0)
    for i, w in enumerate(windows, start=1):
        top = max(w.by_protocol, key=w.by_protocol.get) if w.by_protocol else "—"
        print(
            f"Окно {i}: {w.total_bytes} байт, "
            f"{w.bytes_per_second:.0f} байт/с, топ протокол: {top}"
        )
    if listener.alerts:
        print(f"Алертов: {len(listener.alerts)}")
        for a in listener.alerts:
            print(f"  [{a.rule_name}] {a.message}")
    else:
        print("Алертов нет (порог не превышен).")


if __name__ == "__main__":
    main()