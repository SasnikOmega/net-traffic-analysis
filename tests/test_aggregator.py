from traffic_monitor.aggregation.aggregator import TrafficAggregator
from traffic_monitor.models import TrafficPacket


def test_aggregator_empty_window():
    agg = TrafficAggregator(window_seconds=1.0)
    w = agg.build_window(now=10.0)
    assert w.total_bytes == 0
    assert w.bytes_per_second == 0.0
    assert w.by_protocol == {}


def test_aggregator_computes_bytes_per_second():
    agg = TrafficAggregator(window_seconds=2.0)
    agg.add_packets(
        [
            TrafficPacket("TCP", 1000, "in"),
            TrafficPacket("UDP", 500, "out"),
        ],
        now=0.0,
    )
    w = agg.build_window(now=2.0)
    assert w.total_bytes == 1500
    assert w.bytes_per_second == 750.0
    assert w.by_protocol == {"TCP": 1000, "UDP": 500}


def test_aggregator_rate_uses_elapsed_not_capped_window():
    agg = TrafficAggregator(window_seconds=1.0)
    agg.add_packets([TrafficPacket("TCP", 1000, "in")], now=0.0)
    w = agg.build_window(now=5.0)
    assert w.total_bytes == 1000
    assert w.bytes_per_second == 200.0
    assert w.ended_at - w.started_at == 5.0


def test_aggregator_build_with_non_monotonic_now():
    agg = TrafficAggregator(window_seconds=2.0)
    agg.add_packets([TrafficPacket("UDP", 100, "in")], now=10.0)
    w = agg.build_window(now=8.0)
    assert w.total_bytes == 100
    assert w.started_at == 8.0
    assert w.ended_at == 10.0


def test_packet_rejects_negative_bytes():
    try:
        TrafficPacket("TCP", -1, "in")
        assert False, "ожидалось ValueError"
    except ValueError:
        pass