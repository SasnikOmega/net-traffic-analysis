from pathlib import Path

import pytest

dpkt = pytest.importorskip("dpkt")

from traffic_monitor.sources.formats.capture import summarize_capture_file
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format


@pytest.fixture
def minimal_pcapng(tmp_path: Path) -> Path:
    path = tmp_path / "mini.pcapng"
    import dpkt
    from dpkt.ethernet import Ethernet
    from dpkt.ip import IP
    from dpkt.tcp import TCP

    payload = bytes(Ethernet(src=b"\x00" * 6, dst=b"\x00" * 6, data=IP(src=b"\x0a\x00\x00\x01", dst=b"\x08\x08\x08\x08", data=TCP(sport=1234, dport=80, flags=2))))
    with path.open("wb") as handle:
        writer = dpkt.pcapng.Writer(handle)
        writer.writepkt(payload, ts=1_700_000_000.0)
        writer.writepkt(payload, ts=1_700_000_001.0)
    return path


def test_detect_pcapng(minimal_pcapng: Path):
    assert detect_capture_format(minimal_pcapng) == CaptureFormat.PCAPNG


def test_summarize_pcapng(minimal_pcapng: Path):
    summary = summarize_capture_file(minimal_pcapng)
    assert summary.capture_format == "pcapng"
    assert summary.parsed_packets == 2
    assert summary.total_bytes > 0
    assert "TCP" in summary.by_protocol or "IP" in summary.by_protocol