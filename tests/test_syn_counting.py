from traffic_monitor.aggregation.aggregator import TrafficAggregator
from traffic_monitor.models import PacketDetails, TrafficPacket


def test_syn_ack_does_not_increment_syn_count():
    agg = TrafficAggregator(window_seconds=1.0)
    packets = [
        TrafficPacket(
            "TCP",
            60,
            "in",
            PacketDetails(
                timestamp=1.0,
                src_ip="1.2.3.4",
                dst_ip="5.6.7.8",
                src_port=1,
                dst_port=80,
                tcp_flags=0x12,
            ),
        ),
        TrafficPacket(
            "TCP",
            60,
            "in",
            PacketDetails(
                timestamp=2.0,
                src_ip="1.2.3.4",
                dst_ip="5.6.7.8",
                src_port=2,
                dst_port=80,
                tcp_flags=0x02,
            ),
        ),
    ]
    agg.add_packets(packets, now=0.0)
    window = agg.build_window(now=1.0)
    assert window.security.syn_count == 1