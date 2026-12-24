from __future__ import annotations

import time

from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate, estimate_capture_duration
from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def estimate_work_for_source(source: TrafficSource, *, planned_cycles: int) -> AnalysisRateEstimate:
    """
    Единая оценка «объёма работы» для предупреждения о длительности.
    PCAP — проба IO; симуляция — проба генерации; прочее — по циклам.
    """
    if isinstance(source, CaptureFileTrafficSource):
        return _estimate_capture(source)

    if isinstance(source, SimulatedTrafficSource):
        return _estimate_simulated(source, planned_cycles)

    return _estimate_by_cycles_only(planned_cycles)


def _estimate_capture(source: CaptureFileTrafficSource) -> AnalysisRateEstimate:
    base = estimate_capture_duration(source.path)
    budget = source.selected_frame_budget()
    if budget is None or base.frames_scanned <= 0:
        return base

    frames_per_sec = base.frames_scanned / max(base.sample_elapsed, 1e-9)
    est_time = budget / max(frames_per_sec, 1e-9)
    percent_per_second = (100.0 / est_time) if est_time > 0 else 0.0
    avg_bytes = base.bytes_scanned / max(base.frames_scanned, 1)
    work_units = max(int(budget * avg_bytes), 1)
    return AnalysisRateEstimate(
        percent_per_second=percent_per_second,
        estimated_total_seconds=est_time,
        file_size=work_units,
        bytes_scanned=base.bytes_scanned,
        frames_scanned=base.frames_scanned,
        sample_elapsed=base.sample_elapsed,
    )


def _estimate_by_cycles_only(planned_cycles: int) -> AnalysisRateEstimate:
    # ~1 с на цикл по умолчанию
    elapsed = max(planned_cycles, 1) * 1.0
    return AnalysisRateEstimate.from_probe(
        file_size=100,
        bytes_scanned=1,
        frames_scanned=1,
        elapsed=elapsed,
    )


def _estimate_simulated(source: SimulatedTrafficSource, planned_cycles: int) -> AnalysisRateEstimate:
    """Один цикл генерации (как в run_cycle), не «заливка» за 2 с пробой."""
    probe = source.fresh_copy()
    samples: list[float] = []
    for _ in range(3):
        started = time.perf_counter()
        probe.read_packets()
        samples.append(max(time.perf_counter() - started, 1e-9))
    cycle_time = sum(samples) / len(samples)
    planned_total = max(source.intensity_bytes, 1) * max(planned_cycles, 1)
    est_total_time = cycle_time * max(planned_cycles, 1)
    percent_per_second = (100.0 / est_total_time) if est_total_time > 0 else 0.0
    return AnalysisRateEstimate(
        percent_per_second=percent_per_second,
        estimated_total_seconds=est_total_time,
        file_size=planned_total,
        bytes_scanned=source.intensity_bytes,
        frames_scanned=1,
        sample_elapsed=cycle_time,
    )