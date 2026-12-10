from traffic_monitor.alerts.dedup import DeduplicatingAlertNotifier
from traffic_monitor.alerts.observer import AlertNotifier, CollectingAlertListener
from traffic_monitor.analysis.strategy import BytesPerSecondStrategy, TotalBytesStrategy
from traffic_monitor.config import MonitorSettings
from traffic_monitor.models import TrafficWindow
from traffic_monitor.rules.chain import RuleChain
from traffic_monitor.rules.threshold import ThresholdRule
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def _window(bps: float, total: int = 1000) -> TrafficWindow:
    return TrafficWindow(
        started_at=0.0,
        ended_at=1.0,
        total_bytes=total,
        bytes_per_second=bps,
        by_protocol={"TCP": total},
    )


def test_rule_chain_collects_multiple_alerts():
    rules = [
        ThresholdRule("bps", BytesPerSecondStrategy(), threshold=50.0),
        ThresholdRule("volume", TotalBytesStrategy(), threshold=500.0),
    ]
    chain = RuleChain(rules)
    alerts = chain.evaluate(_window(100.0, total=800))
    names = {a.rule_name for a in alerts}
    assert names == {"bps", "volume"}


def test_rule_chain_empty_rules():
    assert RuleChain([]).evaluate(_window(1000.0)) == []


def test_dedup_suppresses_repeat_within_cooldown():
    notifier = DeduplicatingAlertNotifier(cooldown_seconds=10.0, clock=lambda: 100.0)
    collector = CollectingAlertListener()
    notifier.subscribe(collector)
    rule = ThresholdRule("high", BytesPerSecondStrategy(), threshold=10.0)
    alert = rule.evaluate(_window(20.0))
    assert alert is not None
    notifier.notify(alert)
    notifier.notify(alert)
    assert len(collector.alerts) == 1


def test_dedup_allows_after_cooldown():
    times = [100.0, 111.0]

    def clock():
        return times.pop(0) if times else 200.0

    notifier = DeduplicatingAlertNotifier(cooldown_seconds=10.0, clock=clock)
    collector = CollectingAlertListener()
    notifier.subscribe(collector)
    alert = ThresholdRule("high", BytesPerSecondStrategy(), 1.0).evaluate(_window(50.0))
    assert alert is not None
    notifier.notify(alert)
    notifier.notify(alert)
    assert len(collector.alerts) == 2


def test_monitor_multiple_rules_one_cycle():
    settings = MonitorSettings(bytes_per_second_alert_threshold=100.0, alert_cooldown_seconds=0)
    rules = [
        ThresholdRule("bps", BytesPerSecondStrategy(), threshold=100.0),
        ThresholdRule("volume", TotalBytesStrategy(), threshold=100.0),
    ]
    source = SimulatedTrafficSource(intensity_bytes=5000, seed=1)
    monitor = TrafficMonitor(
        source,
        settings,
        rules=rules,
        alert_cooldown_seconds=0,
    )
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)
    monitor.run_cycle(now=0.0)
    assert len(listener.alerts) == 2