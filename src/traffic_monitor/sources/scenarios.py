from __future__ import annotations

from typing import List

from traffic_monitor.models import PacketDetails, TrafficPacket
from traffic_monitor.sources.base import TrafficSource

_TCP_SYN = 0x02


class ScenarioTrafficSource(TrafficSource):
    """Синтетические сценарии для тестов и демо чувствительности правил."""

    def __init__(self, scenario: str, *, packet_count: int = 80) -> None:
        self._scenario = scenario.strip().lower()
        self._count = packet_count

    def read_packets(self) -> List[TrafficPacket]:
        if self._scenario == "syn_flood":
            return self._syn_flood()
        if self._scenario == "port_scan":
            return self._port_scan()
        if self._scenario == "icmp_flood":
            return self._icmp_flood()
        raise ValueError(f"неизвестный сценарий: {self._scenario}")

    def _syn_flood(self) -> List[TrafficPacket]:
        packets: List[TrafficPacket] = []
        for i in range(self._count):
            packets.append(
                TrafficPacket(
                    protocol="TCP",
                    bytes_count=64,
                    direction="in",
                    details=PacketDetails(
                        timestamp=float(i),
                        src_ip=f"10.0.0.{i % 200 + 1}",
                        dst_ip="192.168.1.50",
                        src_port=40_000 + i,
                        dst_port=443,
                        tcp_flags=_TCP_SYN,
                    ),
                )
            )
        return packets

    def _port_scan(self) -> List[TrafficPacket]:
        packets: List[TrafficPacket] = []
        for port in range(20, 20 + self._count):
            packets.append(
                TrafficPacket(
                    protocol="TCP",
                    bytes_count=40,
                    direction="out",
                    details=PacketDetails(
                        timestamp=float(port),
                        src_ip="10.0.0.5",
                        dst_ip="203.0.113.10",
                        src_port=50_000,
                        dst_port=port,
                        tcp_flags=_TCP_SYN,
                    ),
                )
            )
        return packets

    def _icmp_flood(self) -> List[TrafficPacket]:
        return [
            TrafficPacket(
                protocol="ICMP",
                bytes_count=56,
                direction="in",
                details=PacketDetails(
                    timestamp=float(i),
                    src_ip=f"198.51.100.{i % 50 + 1}",
                    dst_ip="192.168.1.1",
                ),
            )
            for i in range(self._count)
        ]