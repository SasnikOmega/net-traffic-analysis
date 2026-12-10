from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional

from traffic_monitor.models import PacketDetails, TrafficPacket
from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format
from traffic_monitor.sources.requirements import RequirementIssue, RequirementLevel, RequirementsReport


def assess_pcap_import_requirements() -> RequirementsReport:
    issues: List[RequirementIssue] = []
    try:
        import dpkt  # noqa: F401
    except ImportError:
        issues.append(
            RequirementIssue(
                RequirementLevel.ERROR,
                "Для импорта PCAP нужен пакет dpkt. Установка: pip install -r requirements-pcap.txt",
            )
        )
        return RequirementsReport(can_use_real=False, issues=issues)
    return RequirementsReport(can_use_real=True, issues=issues)


def _ip_to_str(addr: bytes) -> str:
    import dpkt

    if len(addr) == 4:
        return ".".join(str(b) for b in addr)
    try:
        return dpkt.ip6.ntop(addr)
    except Exception:
        return addr.hex()


def _guess_direction(src_ip: str, dst_ip: str) -> str:
    private_prefixes = ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.")
    if any(src_ip.startswith(p) for p in private_prefixes):
        return "out"
    if any(dst_ip.startswith(p) for p in private_prefixes):
        return "in"
    return "in"


def _packet_from_frame(timestamp: float, buf: bytes) -> Optional[TrafficPacket]:
    import dpkt

    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except dpkt.UnpackError:
        return None

    ip = eth.data
    if isinstance(ip, dpkt.ip.IP):
        pass
    elif isinstance(ip, dpkt.ip6.IP6):
        pass
    else:
        return None

    l4 = ip.data
    protocol = "IP"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None

    if isinstance(l4, dpkt.tcp.TCP):
        protocol = "TCP"
        src_port = l4.sport
        dst_port = l4.dport
        tcp_flags = l4.flags
    elif isinstance(l4, dpkt.udp.UDP):
        protocol = "UDP"
        src_port = l4.sport
        dst_port = l4.dport
    elif isinstance(l4, dpkt.icmp.ICMP):
        protocol = "ICMP"
    elif isinstance(l4, dpkt.icmp6.ICMP6):
        protocol = "ICMP6"

    src_ip = _ip_to_str(ip.src)
    dst_ip = _ip_to_str(ip.dst)
    direction = _guess_direction(src_ip, dst_ip)
    details = PacketDetails(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
    )
    return TrafficPacket(
        protocol=protocol,
        bytes_count=len(buf),
        direction=direction,
        details=details,
    )


@dataclass
class PcapBatchReader:
    """Потоковое чтение PCAP батчами (не грузит весь файл в память)."""

    path: Path
    batch_size: int = 500

    def __post_init__(self) -> None:
        if self.batch_size < 1:
            raise ValueError("batch_size должен быть >= 1")
        fmt = detect_capture_format(self.path)
        if fmt != CaptureFormat.PCAP:
            raise ValueError(
                f"формат {self.path.name} не поддержан (нужен classic PCAP; PCAP-NG — позже)"
            )

    def _open_reader(self, handle: BinaryIO):
        import dpkt

        return dpkt.pcap.Reader(handle)

    def iter_batches(self) -> Iterator[List[TrafficPacket]]:
        import dpkt

        with self.path.open("rb") as handle:
            try:
                reader = self._open_reader(handle)
            except dpkt.NeedData:
                raise ValueError(f"не удалось прочитать PCAP: {self.path}") from None

            batch: List[TrafficPacket] = []
            for ts, buf in reader:
                packet = _packet_from_frame(ts, buf)
                if packet is not None:
                    batch.append(packet)
                if len(batch) >= self.batch_size:
                    yield batch
                    batch = []
            if batch:
                yield batch

    def read_next_batch(self, state: Optional[_PcapReadState]) -> tuple[List[TrafficPacket], _PcapReadState]:
        if state is None:
            state = _PcapReadState(self)
        return state.read_next()


class _PcapReadState:
    def __init__(self, reader: PcapBatchReader) -> None:
        self._reader = reader
        self._iterator = reader.iter_batches()
        self._exhausted = False

    def read_next(self) -> tuple[List[TrafficPacket], _PcapReadState]:
        if self._exhausted:
            return [], self
        try:
            batch = next(self._iterator)
            return batch, self
        except StopIteration:
            self._exhausted = True
            return [], self


def summarize_pcap_file(path: Path, *, batch_size: int = 500) -> dict:
    """Сводка для тестов и независимой проверки дампов (линейно по файлу)."""
    total_packets = 0
    total_bytes = 0
    by_protocol: dict[str, int] = {}
    t_min: float | None = None
    t_max: float | None = None
    for batch in PcapBatchReader(path=path, batch_size=batch_size).iter_batches():
        for packet in batch:
            total_packets += 1
            total_bytes += packet.bytes_count
            by_protocol[packet.protocol] = by_protocol.get(packet.protocol, 0) + packet.bytes_count
            if packet.details and packet.details.timestamp is not None:
                ts = packet.details.timestamp
                t_min = ts if t_min is None else min(t_min, ts)
                t_max = ts if t_max is None else max(t_max, ts)
    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "by_protocol": by_protocol,
        "time_start": t_min,
        "time_end": t_max,
    }


class PcapFileTrafficSource(TrafficSource):
    """TrafficSource: по одному батчу PCAP на вызов read_packets()."""

    def __init__(self, path: Path, *, batch_size: int = 500) -> None:
        self._reader = PcapBatchReader(path=path, batch_size=batch_size)
        self._state: _PcapReadState | None = None
        self.exhausted = False

    def read_packets(self) -> List[TrafficPacket]:
        packets, self._state = self._reader.read_next_batch(self._state)
        if self._state is not None and self._state._exhausted and not packets:
            self.exhausted = True
        return packets