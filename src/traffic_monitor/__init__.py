"""Ядро инструмента мониторинга и анализа сетевого трафика."""

from traffic_monitor.config import MonitorSettings
from traffic_monitor.service import TrafficMonitor

__all__ = ["MonitorSettings", "TrafficMonitor"]