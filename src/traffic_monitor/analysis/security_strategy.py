from __future__ import annotations

from traffic_monitor.analysis.strategy import ThresholdMetricStrategy
from traffic_monitor.models import TrafficWindow


class PacketsPerSecondStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return window.security.packets_per_second

    @property
    def metric_name(self) -> str:
        return "packets_per_second"


class SynCountStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return float(window.security.syn_count)

    @property
    def metric_name(self) -> str:
        return "syn_count"


class SynPerSecondStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return window.security.syn_per_second

    @property
    def metric_name(self) -> str:
        return "syn_per_second"


class IcmpCountStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return float(window.security.icmp_count)

    @property
    def metric_name(self) -> str:
        return "icmp_count"


class UdpPacketCountStrategy(ThresholdMetricStrategy):
    def value(self, window: TrafficWindow) -> float:
        return float(window.security.udp_packet_count)

    @property
    def metric_name(self) -> str:
        return "udp_packet_count"


class MaxSourcesToOneDstStrategy(ThresholdMetricStrategy):
    """Много источников на один IP назначения (признак fan-in / DDoS)."""

    def value(self, window: TrafficWindow) -> float:
        return float(window.security.max_sources_to_one_dst)

    @property
    def metric_name(self) -> str:
        return "max_sources_to_one_dst"


class MaxDstPortsPerSrcStrategy(ThresholdMetricStrategy):
    """Один источник и множество портов назначения (эвристика port scan)."""

    def value(self, window: TrafficWindow) -> float:
        return float(window.security.max_dst_ports_per_src)

    @property
    def metric_name(self) -> str:
        return "max_dst_ports_per_src"