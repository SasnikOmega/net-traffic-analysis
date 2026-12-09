from traffic_monitor.alerts.observer import AlertNotifier, CollectingAlertListener
from traffic_monitor.analysis.strategy import BytesPerSecondStrategy, TotalBytesStrategy
from traffic_monitor.models import TrafficWindow
from traffic_monitor.rules.threshold import ThresholdRule


def _window(bps: float, total: int = 1000) -> TrafficWindow:
    return TrafficWindow(
        started_at=0.0,
        ended_at=1.0,
        total_bytes=total,
        bytes_per_second=bps,
        by_protocol={"TCP": total},
    )


def test_threshold_rule_fires_above():
    rule = ThresholdRule("test", BytesPerSecondStrategy(), threshold=100.0)
    alert = rule.evaluate(_window(150.0))
    assert alert is not None
    assert alert.metric_value == 150.0


def test_threshold_rule_not_fires_at_boundary():
    rule = ThresholdRule("test", BytesPerSecondStrategy(), threshold=100.0)
    assert rule.evaluate(_window(100.0)) is None


def test_threshold_rule_not_fires_below():
    rule = ThresholdRule("test", BytesPerSecondStrategy(), threshold=100.0)
    assert rule.evaluate(_window(50.0)) is None


def test_strategy_total_bytes():
    rule = ThresholdRule("volume", TotalBytesStrategy(), threshold=500.0)
    alert = rule.evaluate(_window(bps=10.0, total=800))
    assert alert is not None
    assert alert.metric_value == 800.0


def test_observer_receives_alert():
    notifier = AlertNotifier()
    collector = CollectingAlertListener()
    notifier.subscribe(collector)
    rule = ThresholdRule("high", BytesPerSecondStrategy(), threshold=10.0)
    alert = rule.evaluate(_window(20.0))
    assert alert is not None
    notifier.notify(alert)
    assert len(collector.alerts) == 1
    assert collector.alerts[0].rule_name == "high"