from __future__ import annotations

import time
from collections import defaultdict
from typing import DefaultDict, Dict, Iterable, List, Set

from traffic_monitor.models import SecurityMetrics, TrafficPacket, TrafficWindow

_TCP_SYN_FLAG = 0x02
_TCP_ACK_FLAG = 0x10


class TrafficAggregator:
    """Считает объём, скорость и security-метрики за скользящее окно."""

    def __init__(self, window_seconds: float) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds должен быть > 0")
        self._window_seconds = window_seconds
        self._packets: List[TrafficPacket] = []
        self._window_start: float | None = None

    def add_packets(self, packets: Iterable[TrafficPacket], *, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        if self._window_start is None:
            self._window_start = ts
        self._packets.extend(packets)

    def _security_metrics(self, packets: List[TrafficPacket], duration: float) -> SecurityMetrics:
        packet_count = len(packets)
        syn_count = 0
        icmp_count = 0
        udp_packet_count = 0
        src_ips: Set[str] = set()
        dst_to_srcs: DefaultDict[str, Set[str]] = defaultdict(set)
        src_to_ports: DefaultDict[str, Set[int]] = defaultdict(set)

        for packet in packets:
            if packet.protocol == "ICMP":
                icmp_count += 1
            elif packet.protocol == "UDP":
                udp_packet_count += 1

            details = packet.details
            if details is None:
                continue
            if details.src_ip:
                src_ips.add(details.src_ip)
            if details.tcp_flags is not None:
                # Только SYN без ACK (0x02); SYN+ACK — нормальный ответ сервера
                if (details.tcp_flags & _TCP_SYN_FLAG) and not (
                    details.tcp_flags & _TCP_ACK_FLAG
                ):
                    syn_count += 1
            if details.src_ip and details.dst_ip:
                dst_to_srcs[details.dst_ip].add(details.src_ip)
            if details.src_ip and details.dst_port is not None:
                src_to_ports[details.src_ip].add(details.dst_port)

        max_sources = max((len(s) for s in dst_to_srcs.values()), default=0)
        max_ports = max((len(ports) for ports in src_to_ports.values()), default=0)
        safe_duration = max(duration, 1e-9)

        return SecurityMetrics(
            packet_count=packet_count,
            packets_per_second=packet_count / safe_duration,
            syn_count=syn_count,
            syn_per_second=syn_count / safe_duration,
            icmp_count=icmp_count,
            udp_packet_count=udp_packet_count,
            unique_src_ips=len(src_ips),
            max_sources_to_one_dst=max_sources,
            max_dst_ports_per_src=max_ports,
        )

    def build_window(self, *, now: float | None = None) -> TrafficWindow:
        ts = time.time() if now is None else now
        if self._window_start is None:
            self._window_start = ts

        start = self._window_start
        # Не двигаем конец окна назад во времени (ошибка часов / now не по порядку).
        end = ts if ts >= start else start
        elapsed = end - start

        if elapsed <= 0:
            # Мгновенный срез или пустое окно — скорости 0, номинальная длина для метаданных.
            rate_duration = self._window_seconds
            interval_start = end - self._window_seconds
            interval_end = end
        else:
            # Скорость по фактическому интервалу наблюдения, без «сжатия» до window_seconds.
            rate_duration = elapsed
            interval_start = start
            interval_end = end

        by_protocol: Dict[str, int] = {}
        total = 0
        for p in self._packets:
            total += p.bytes_count
            by_protocol[p.protocol] = by_protocol.get(p.protocol, 0) + p.bytes_count

        bps = 0.0 if total == 0 else total / max(rate_duration, 1e-9)
        security_duration = rate_duration if total > 0 else self._window_seconds
        security = self._security_metrics(self._packets, security_duration)
        window = TrafficWindow(
            started_at=interval_start,
            ended_at=interval_end,
            total_bytes=total,
            bytes_per_second=bps,
            by_protocol=by_protocol,
            security=security,
        )
        self._packets.clear()
        self._window_start = end
        return window

    def top_protocol(self, window: TrafficWindow) -> str | None:
        if not window.by_protocol:
            return None
        return max(window.by_protocol, key=window.by_protocol.get)