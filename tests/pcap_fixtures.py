from __future__ import annotations

from pathlib import Path


def write_minimal_tcp_pcap(path: Path, *, packet_count: int = 5) -> None:
    """Минимальный PCAP для тестов без каталога pcaps/ в репозитории."""
    import dpkt

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for index in range(packet_count):
            eth = dpkt.ethernet.Ethernet()
            eth.src = b"\x00\x11\x22\x33\x44\x55"
            eth.dst = b"\xff\xff\xff\xff\xff\xff"
            eth.type = dpkt.ethernet.ETH_TYPE_IP
            ip = dpkt.ip.IP()
            ip.src = b"\x0a\x00\x00\x28"
            ip.dst = b"\x0a\x00\x00\x01"
            ip.p = dpkt.ip.IP_PROTO_TCP
            tcp = dpkt.tcp.TCP(sport=40_000 + index, dport=443, flags=dpkt.tcp.TH_SYN)
            ip.data = tcp
            eth.data = ip
            frame = bytes(eth)
            writer.writepkt(frame, float(index))


def write_empty_pcap(path: Path) -> None:
    """Глобальный заголовок PCAP без записей."""
    import dpkt

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        dpkt.pcap.Writer(handle)


def write_non_ip_pcap(path: Path, *, frame_count: int = 3) -> None:
    """Кадры Ethernet без IP — парсер их пропускает."""
    import dpkt

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for index in range(frame_count):
            # LLC/SNAP-подобный кадр без IPv4
            frame = bytes(
                b"\x00" * 6 + b"\xff" * 6 + b"\x08\x00" + b"\xde\xad\xbe\xef" + bytes([index])
            )
            writer.writepkt(frame, float(index))