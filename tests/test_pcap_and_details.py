from pathlib import Path

import pytest

from traffic_monitor.service import TrafficMonitor
from traffic_monitor.config import MonitorSettings
from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource, summarize_pcap_file
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.simulated import SimulatedTrafficSource

from pcap_fixtures import write_minimal_tcp_pcap

PCAPS_DIR = Path(__file__).resolve().parents[1] / "pcaps"
SMALLEST_PCAP = PCAPS_DIR / "10.0.0.40.dradis.heartbleed.pcap"

dpkt = pytest.importorskip("dpkt")


def test_simulated_rich_details_by_default():
    source = SimulatedTrafficSource(intensity_bytes=2000, seed=0, rich_details=True)
    packets = source.read_packets()
    assert packets
    assert packets[0].details is not None
    assert packets[0].details.src_ip is not None
    assert packets[0].details.timestamp is not None


def test_simulated_plain_without_details():
    source = SimulatedTrafficSource(intensity_bytes=1000, seed=1, rich_details=False)
    assert source.read_packets()[0].details is None


@pytest.mark.skipif(not SMALLEST_PCAP.is_file(), reason="нет файла в pcaps/")
def test_smallest_pcap_summary():
    summary = summarize_pcap_file(SMALLEST_PCAP, batch_size=400)
    # 3069 кадров в файле; часть не парсится как IPv4/IPv6 — ожидаем стабильное подмножество
    assert summary["total_packets"] == 3046
    assert summary["total_bytes"] > 0
    assert summary["by_protocol"].get("TCP", 0) > 2000
    assert summary["time_start"] is not None
    assert summary["time_end"] >= summary["time_start"]


@pytest.mark.skipif(not SMALLEST_PCAP.is_file(), reason="нет файла в pcaps/")
def test_pcap_slice_reduces_count():
    full = summarize_pcap_file(SMALLEST_PCAP)
    part = summarize_pcap_file(SMALLEST_PCAP, packet_slice=PacketSlice(0, 100, 1))
    assert part["frames_selected"] == 100
    assert part["total_packets"] <= full["total_packets"]


def test_pcap_source_through_monitor(tmp_path):
    pcap = tmp_path / "minimal.pcap"
    write_minimal_tcp_pcap(pcap, packet_count=8)
    source = CaptureFileTrafficSource(pcap, batch_size=3)
    settings = MonitorSettings(
        window_seconds=1.0,
        bytes_per_second_alert_threshold=1.0,
        alert_cooldown_seconds=0,
    )
    monitor = TrafficMonitor(source, settings, alert_cooldown_seconds=0)
    total_bytes = 0
    cycles = 0
    while not source.exhausted and cycles < 20:
        window = monitor.run_cycle(now=1000.0 + cycles)
        total_bytes += window.total_bytes
        cycles += 1
    assert total_bytes == summarize_pcap_file(pcap, batch_size=3)["total_bytes"]
    assert source.exhausted


@pytest.mark.skipif(not SMALLEST_PCAP.is_file(), reason="нет файла в pcaps/")
def test_pcap_source_through_monitor_large_sample():
    """Интеграция с реальным образцом — только при локальном каталоге pcaps/."""
    source = CaptureFileTrafficSource(SMALLEST_PCAP, batch_size=1000)
    settings = MonitorSettings(bytes_per_second_alert_threshold=1.0, alert_cooldown_seconds=0)
    monitor = TrafficMonitor(source, settings, alert_cooldown_seconds=0)
    total_bytes = 0
    cycles = 0
    while not source.exhausted and cycles < 20:
        window = monitor.run_cycle(now=1000.0 + cycles)
        total_bytes += window.total_bytes
        cycles += 1
    assert total_bytes == summarize_pcap_file(SMALLEST_PCAP, batch_size=1000)["total_bytes"]
    assert source.exhausted