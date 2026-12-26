"""Нестандартные сценарии: отмена, пустой PCAP, исчерпание источника, ошибки путей."""
from __future__ import annotations

import threading
from pathlib import Path

import pytest

from traffic_monitor.config import MonitorSettings
from traffic_monitor.rules.chain import RuleChain
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.session.analysis_runner import (
    AnalysisRunConfig,
    detach_monitor,
    run_analysis,
)
from traffic_monitor.sources.adapter import CallableTrafficSourceAdapter
from traffic_monitor.sources.factory import SourceMode, resolve_traffic_source
from traffic_monitor.sources.formats.capture import (
    CaptureBatchReader,
    CaptureFileTrafficSource,
    summarize_capture_file,
)
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format
from traffic_monitor.sources.scenarios import ScenarioTrafficSource
from traffic_monitor.sources.simulated import SimulatedTrafficSource
from pcap_fixtures import write_empty_pcap, write_minimal_tcp_pcap, write_non_ip_pcap

dpkt = pytest.importorskip("dpkt")


def test_missing_pcap_path_raises():
    path = Path("/nonexistent/for/sure/missing.pcap")
    with pytest.raises(FileNotFoundError, match="файл не найден"):
        detect_capture_format(path)


def test_missing_pcap_auto_fallback_non_interactive(tmp_path):
    missing = tmp_path / "missing.pcap"
    resolution = resolve_traffic_source(
        pcap_path=missing,
        auto_fallback=True,
        interactive=False,
    )
    assert resolution.fell_back_to_simulation
    assert resolution.mode == SourceMode.SIMULATED
    assert resolution.source.read_packets()


def test_unknown_capture_magic(tmp_path):
    path = tmp_path / "not_a_capture.bin"
    path.write_bytes(b"RIFF----fake----")
    assert detect_capture_format(path) == CaptureFormat.UNKNOWN
    with pytest.raises(ValueError, match="неизвестный формат"):
        CaptureBatchReader(path)


def test_empty_pcap_file(tmp_path):
    path = tmp_path / "empty.pcap"
    write_empty_pcap(path)
    summary = summarize_capture_file(path)
    assert summary.parsed_packets == 0
    assert summary.total_bytes == 0
    source = CaptureFileTrafficSource(path, batch_size=10)
    assert source.read_packets() == []
    assert source.exhausted


def test_non_ip_frames_skipped(tmp_path):
    path = tmp_path / "no_ip.pcap"
    write_non_ip_pcap(path, frame_count=4)
    summary = summarize_capture_file(path)
    assert summary.frames_selected == 4
    assert summary.parsed_packets == 0
    assert summary.total_bytes == 0
    assert summary.skipped_unparsed == 4


def test_pcap_exhausted_stops_analysis_early(tmp_path):
    path = tmp_path / "tiny.pcap"
    write_minimal_tcp_pcap(path, packet_count=2)
    source = CaptureFileTrafficSource(path, batch_size=50)
    config = AnalysisRunConfig(
        source=source,
        mode=SourceMode.PCAP_FILE,
        settings=MonitorSettings(window_seconds=1.0),
        rules=None,
        planned_cycles=100,
    )
    result = run_analysis(config)
    assert source.exhausted
    assert len(result.windows) <= 100
    assert sum(w.total_bytes for w in result.windows) == summarize_capture_file(path).total_bytes


def test_pcap_trailing_empty_window_when_draining(tmp_path):
    """После последнего батча с данными нужен ещё один цикл, чтобы выставить exhausted."""
    path = tmp_path / "one_batch.pcap"
    write_minimal_tcp_pcap(path, packet_count=3)
    source = CaptureFileTrafficSource(path, batch_size=100)
    settings = MonitorSettings(window_seconds=1.0)
    monitor = TrafficMonitor(source, settings)
    windows = []
    for cycle in range(5):
        if source.exhausted:
            break
        windows.append(monitor.run_cycle(now=1000.0 + cycle))
        if source.exhausted:
            break
    assert len(windows) >= 1
    assert windows[0].total_bytes > 0
    if len(windows) >= 2:
        assert windows[-1].total_bytes == 0


def test_empty_packet_slice_on_nonempty_file(tmp_path):
    path = tmp_path / "data.pcap"
    write_minimal_tcp_pcap(path, packet_count=5)
    summary = summarize_capture_file(path, packet_slice=PacketSlice(0, 0, 1))
    assert summary.frames_selected == 0
    assert summary.total_bytes == 0


def test_analysis_cancel_before_start():
    cancel = threading.Event()
    cancel.set()
    config = AnalysisRunConfig(
        source=SimulatedTrafficSource(intensity_bytes=1000, seed=0),
        mode=SourceMode.SIMULATED,
        settings=MonitorSettings(window_seconds=1.0),
        rules=None,
        planned_cycles=10,
    )
    result = run_analysis(config, cancel_event=cancel)
    assert result.cancelled
    assert result.windows == []


def test_analysis_cancel_mid_run():
    cancel = threading.Event()
    progress_hits = 0

    def on_progress(_snap) -> None:
        nonlocal progress_hits
        progress_hits += 1
        if progress_hits >= 2:
            cancel.set()

    config = AnalysisRunConfig(
        source=SimulatedTrafficSource(intensity_bytes=8000, seed=1),
        mode=SourceMode.SIMULATED,
        settings=MonitorSettings(window_seconds=1.0),
        rules=None,
        planned_cycles=50,
    )
    result = run_analysis(config, progress=on_progress, cancel_event=cancel)
    assert result.cancelled
    assert 0 < len(result.windows) < 50


def test_analysis_zero_planned_cycles():
    config = AnalysisRunConfig(
        source=SimulatedTrafficSource(seed=0),
        mode=SourceMode.SIMULATED,
        settings=MonitorSettings(window_seconds=1.0),
        rules=None,
        planned_cycles=0,
    )
    result = run_analysis(config)
    assert result.windows == []
    assert result.cancelled is False


def test_monitor_run_cycles_zero():
    monitor = TrafficMonitor(
        SimulatedTrafficSource(seed=0),
        MonitorSettings(window_seconds=1.0),
    )
    assert monitor.run_cycles(0) == []


def test_monitor_empty_rules_list_no_crash():
    monitor = TrafficMonitor(
        SimulatedTrafficSource(intensity_bytes=50_000, seed=2),
        MonitorSettings(window_seconds=1.0, bytes_per_second_alert_threshold=1_000_000.0),
        rules=[],
    )
    window = monitor.run_cycle(now=0.0)
    assert window.total_bytes > 0
    assert RuleChain([]).evaluate(window) == []


def test_callable_adapter_empty_supplier():
    calls = {"n": 0}

    def supplier():
        calls["n"] += 1
        return []

    source = CallableTrafficSourceAdapter(supplier)
    monitor = TrafficMonitor(source, MonitorSettings(window_seconds=2.0))
    window = monitor.run_cycle(now=10.0)
    assert window.total_bytes == 0
    assert calls["n"] == 1


def test_callable_adapter_none_raises():
    source = CallableTrafficSourceAdapter(lambda: None)  # type: ignore[arg-type]
    monitor = TrafficMonitor(source, MonitorSettings(window_seconds=1.0))
    with pytest.raises(RuntimeError, match="None"):
        monitor.run_cycle(now=0.0)


def test_detach_monitor_clears_subscribers():
    monitor = TrafficMonitor(SimulatedTrafficSource(seed=0), MonitorSettings(window_seconds=1.0))
    monitor.notifier.subscribe(type("L", (), {"on_alert": lambda _a: None})())
    detach_monitor(monitor)
    monitor.run_cycle(now=0.0)
    assert monitor.notifier._listeners == []  # noqa: SLF001 — осознанная проверка очистки GUI


def test_unknown_scenario_raises():
    with pytest.raises(ValueError, match="неизвестный сценарий"):
        ScenarioTrafficSource("not_real").read_packets()


def test_scenario_replays_each_cycle_by_design():
    """Сценарий отдаёт полный набор на каждый цикл — так задумано для демо правил."""
    source = ScenarioTrafficSource("icmp_flood", packet_count=30)
    first = source.read_packets()
    second = source.read_packets()
    assert len(first) == len(second) == 30


def test_truncated_pcap_reads_partial_without_crash(tmp_path):
    """Обрезанный файл: dpkt может вернуть часть кадров без исключения — это допустимо."""
    path = tmp_path / "broken.pcap"
    write_minimal_tcp_pcap(path, packet_count=3)
    data = path.read_bytes()
    path.write_bytes(data[: len(data) // 2])
    summary = summarize_capture_file(path)
    assert 0 <= summary.parsed_packets < 3