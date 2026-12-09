from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.analysis.strategy import BytesPerSecondStrategy
from traffic_monitor.config import MonitorSettings
from traffic_monitor.models import TrafficPacket
from traffic_monitor.rules.threshold import ThresholdRule
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.adapter import CallableTrafficSourceAdapter
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def test_adapter_wraps_callable():
    data = [TrafficPacket("ICMP", 42, "in")]

    def supplier():
        return data

    source = CallableTrafficSourceAdapter(supplier)
    assert source.read_packets() == data


def test_monitor_cycle_with_simulated_source():
    settings = MonitorSettings(window_seconds=1.0, bytes_per_second_alert_threshold=100.0)
    source = SimulatedTrafficSource(intensity_bytes=5000, seed=1)
    monitor = TrafficMonitor(source, settings)
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    window = monitor.run_cycle(now=0.0)
    assert window.total_bytes > 0
    assert window.bytes_per_second == window.total_bytes / settings.window_seconds
    assert len(listener.alerts) >= 1


def test_monitor_respects_low_threshold_no_alert():
    settings = MonitorSettings(window_seconds=1.0, bytes_per_second_alert_threshold=1_000_000.0)
    source = SimulatedTrafficSource(intensity_bytes=100, seed=2)
    monitor = TrafficMonitor(source, settings)
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    assert listener.alerts == []


def test_invalid_monitor_settings():
    try:
        MonitorSettings(window_seconds=0)
        assert False
    except ValueError:
        pass