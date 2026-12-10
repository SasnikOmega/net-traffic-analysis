from __future__ import annotations

from typing import List, Optional

from traffic_monitor.models import PacketDetails, TrafficPacket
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
    if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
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