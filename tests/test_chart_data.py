from traffic_monitor.models import SecurityMetrics, TrafficWindow
from traffic_monitor.session.analysis_runner import AnalysisRunResult
from traffic_monitor.visualization.chart_data import (
    build_chart_series,
    build_chart_summary,
    default_metric_keys,
)


def _window(total: int, bps: float, syn: int) -> TrafficWindow:
    return TrafficWindow(
        started_at=0.0,
        ended_at=1.0,
        total_bytes=total,
        bytes_per_second=bps,
        by_protocol={"TCP": total},
        security=SecurityMetrics(packet_count=10, syn_count=syn),
    )


def test_default_metrics_non_empty():
    assert "bytes_per_second" in default_metric_keys()


def test_build_series_single_not_normalized():
    windows = [_window(100, 50.0, 1), _window(200, 150.0, 5)]
    series = build_chart_series(windows, ["bytes_per_second"])
    assert len(series) == 1
    assert not series[0].normalized
    assert series[0].display_values == (50.0, 150.0)


def test_build_series_multi_normalized():
    windows = [_window(100, 50.0, 2), _window(200, 100.0, 10)]
    series = build_chart_series(windows, ["bytes_per_second", "syn_count"])
    assert len(series) == 2
    assert all(s.normalized for s in series)
    assert series[0].display_values[1] == 100.0
    assert series[1].display_values[1] == 100.0


def test_summary_mentions_alerts():
    result = AnalysisRunResult(
        windows=[_window(100, 80.0, 0)],
        alerts=[],
    )
    series = build_chart_series(result.windows, default_metric_keys())
    text = build_chart_summary(result, series)
    assert "Всего окон: 1" in text
    assert "срабатываний правил: 0" in text