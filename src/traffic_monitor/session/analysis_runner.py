from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from traffic_monitor.alerts.observer import AlertNotifier, CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.models import Alert, TrafficWindow
from traffic_monitor.rules.base import TrafficRule
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.session.source_estimate import estimate_work_for_source
from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate
from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.factory import SourceMode
from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource


@dataclass(frozen=True)
class ProgressSnapshot:
    fraction: float
    elapsed_seconds: float
    remaining_seconds: float | None
    detail: str


@dataclass
class AnalysisRunConfig:
    source: TrafficSource
    mode: SourceMode
    settings: MonitorSettings
    rules: Optional[List[TrafficRule]]
    planned_cycles: int
    real_time_sleep: bool = False


@dataclass
class AnalysisRunResult:
    windows: List[TrafficWindow] = field(default_factory=list)
    alerts: List[Alert] = field(default_factory=list)
    cancelled: bool = False
    mode_label: str = ""


ProgressCallback = Callable[[ProgressSnapshot], None]


def run_analysis(
    config: AnalysisRunConfig,
    *,
    progress: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> AnalysisRunResult:
    cancel = cancel_event or threading.Event()
    listener = CollectingAlertListener()
    monitor = TrafficMonitor(
        config.source,
        config.settings,
        rules=config.rules,
        alert_cooldown_seconds=0,
    )
    monitor.notifier.subscribe(listener)
    try:
        return _run_analysis_loop(
            config,
            monitor=monitor,
            listener=listener,
            cancel=cancel,
            progress=progress,
        )
    finally:
        detach_monitor(monitor)


def _run_analysis_loop(
    config: AnalysisRunConfig,
    *,
    monitor: TrafficMonitor,
    listener: CollectingAlertListener,
    cancel: threading.Event,
    progress: ProgressCallback | None,
) -> AnalysisRunResult:
    estimate = estimate_work_for_source(config.source, planned_cycles=config.planned_cycles)
    work_total, work_done = _initial_work_progress(config.source, estimate)
    started = time.perf_counter()

    def emit(detail: str) -> None:
        if progress is None:
            return
        elapsed = time.perf_counter() - started
        fraction = min(1.0, work_done / work_total) if work_total > 0 else 0.0
        remaining = _estimate_remaining_seconds(
            elapsed=elapsed,
            fraction=fraction,
            initial_estimate=estimate,
        )
        progress(
            ProgressSnapshot(
                fraction=fraction,
                elapsed_seconds=elapsed,
                remaining_seconds=remaining,
                detail=detail,
            )
        )

    windows: List[TrafficWindow] = []
    if progress:
        emit("Старт…")
    i = 0
    while i < config.planned_cycles and not cancel.is_set():
        if isinstance(config.source, CaptureFileTrafficSource) and config.source.exhausted:
            break
        if config.real_time_sleep and config.mode == SourceMode.REAL_COUNTERS and i > 0:
            time.sleep(config.settings.window_seconds)

        if config.mode == SourceMode.SIMULATED or config.mode == SourceMode.PCAP_FILE:
            w = monitor.run_cycle(now=1000.0 + i * config.settings.window_seconds)
        else:
            w = monitor.run_cycle()

        windows.append(w)
        work_total, work_done = _work_progress_after_cycle(
            config.source,
            estimate=estimate,
            window=w,
            prev_done=work_done,
            prev_total=work_total,
        )
        emit(f"Окно {i + 1}: {w.total_bytes} байт")
        i += 1
        if isinstance(config.source, CaptureFileTrafficSource) and config.source.exhausted:
            break

    if progress:
        emit("Готово" if not cancel.is_set() else "Остановлено")

    return AnalysisRunResult(
        windows=windows,
        alerts=list(listener.alerts),
        cancelled=cancel.is_set(),
        mode_label=config.mode.value,
    )


def _initial_work_progress(
    source: TrafficSource,
    estimate: AnalysisRateEstimate,
) -> tuple[float, float]:
    if isinstance(source, CaptureFileTrafficSource):
        budget = source.selected_frame_budget()
        if budget is not None:
            return float(max(budget, 1)), 0.0
        return max(float(source.path.stat().st_size), 1.0), 0.0
    return max(float(estimate.file_size), 1.0), 0.0


def _work_progress_after_cycle(
    source: TrafficSource,
    *,
    estimate: AnalysisRateEstimate,
    window: TrafficWindow,
    prev_done: float,
    prev_total: float,
) -> tuple[float, float]:
    if isinstance(source, CaptureFileTrafficSource):
        budget = source.selected_frame_budget()
        total = float(budget) if budget is not None else max(float(source.path.stat().st_size), 1.0)
        done = (
            float(source.frames_selected_total)
            if budget is not None
            else float(max(source.bytes_read_from_file, 0))
        )
        return total, min(done, total)

    total = prev_total
    done = prev_done + max(float(window.total_bytes), 1.0)
    return total, min(done, total)


def _estimate_remaining_seconds(
    *,
    elapsed: float,
    fraction: float,
    initial_estimate: AnalysisRateEstimate,
) -> float | None:
    """ETA по фактическому прогрессу; до первого шага — по калибровке."""
    if fraction > 1e-4 and fraction < 1.0:
        return elapsed * (1.0 - fraction) / fraction
    if initial_estimate.estimated_total_seconds < float("inf"):
        return max(0.0, initial_estimate.estimated_total_seconds - elapsed)
    return None


def detach_monitor(monitor: TrafficMonitor) -> None:
    """Явно разорвать ссылки подписчиков (повторные запуски GUI)."""
    monitor.notifier.clear_listeners()