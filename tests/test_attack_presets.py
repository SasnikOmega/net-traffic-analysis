import pytest

from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.rules.presets import build_rules_for_presets, normalize_preset_id
from traffic_monitor.rules.threshold import ThresholdRule
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.scenarios import ScenarioTrafficSource


def test_normalize_preset_aliases():
    assert normalize_preset_id("syn") == "syn_flood"
    assert normalize_preset_id("common") == "common_attacks"


def test_syn_preset_fires_on_scenario():
    rules = build_rules_for_presets(["syn"])
    monitor = TrafficMonitor(
        ScenarioTrafficSource("syn_flood", packet_count=50),
        MonitorSettings(alert_cooldown_seconds=0),
        rules=rules,
        alert_cooldown_seconds=0,
    )
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    names = {a.rule_name for a in listener.alerts}
    assert "syn_flood" in names or "syn_flood_rate" in names


def test_port_scan_preset_fires():
    rules = build_rules_for_presets(["scan"])
    monitor = TrafficMonitor(
        ScenarioTrafficSource("port_scan", packet_count=25),
        MonitorSettings(alert_cooldown_seconds=0),
        rules=rules,
        alert_cooldown_seconds=0,
    )
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    assert any(a.rule_name == "port_scan" for a in listener.alerts)


def test_icmp_preset_quiet_on_syn_scenario():
    rules = build_rules_for_presets(["icmp"])
    monitor = TrafficMonitor(
        ScenarioTrafficSource("syn_flood", packet_count=50),
        MonitorSettings(alert_cooldown_seconds=0),
        rules=rules,
        alert_cooldown_seconds=0,
    )
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    assert not any(a.rule_name == "icmp_flood" for a in listener.alerts)


def test_unknown_preset_raises():
    with pytest.raises(ValueError):
        build_rules_for_presets(["not_a_preset"])


dpkt = pytest.importorskip("dpkt")


def test_common_presets_on_smallest_pcap():
    from pathlib import Path

    from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource

    pcap = Path(__file__).resolve().parents[1] / "pcaps" / "10.0.0.40.dradis.heartbleed.pcap"
    if not pcap.is_file():
        pytest.skip("нет pcap")
    rules = build_rules_for_presets(["common"], bandwidth_bps_threshold=100_000.0)
    source = CaptureFileTrafficSource(pcap, batch_size=800)
    monitor = TrafficMonitor(
        source,
        MonitorSettings(alert_cooldown_seconds=0),
        rules=rules,
        alert_cooldown_seconds=0,
    )
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    assert listener.alerts, "ожидался хотя бы один алерт на heartbleed pcap"