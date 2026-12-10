from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path

from traffic_monitor.sources.formats.capture import probe_capture_io


@dataclass(frozen=True)
class AnalysisRateEstimate:
    """
    Линейная оценка по первым секундам чтения.
    percent_per_second: доля файла (в %) за 1 с; 0.5 => ~200 с на 100%.
    """

    percent_per_second: float
    estimated_total_seconds: float
    file_size: int
    bytes_scanned: int
    frames_scanned: int
    sample_elapsed: float

    @property
    def is_complete_in_sample(self) -> bool:
        return self.bytes_scanned >= self.file_size

    @classmethod
    def from_probe(
        cls,
        *,
        file_size: int,
        bytes_scanned: int,
        frames_scanned: int,
        elapsed: float,
    ) -> AnalysisRateEstimate:
        if file_size <= 0:
            return cls(0.0, 0.0, 0, 0, 0, elapsed)
        if bytes_scanned >= file_size:
            return cls(100.0 / max(elapsed, 1e-9), elapsed, file_size, file_size, frames_scanned, elapsed)
        if elapsed <= 0 or bytes_scanned <= 0:
            return cls(0.0, float("inf"), file_size, bytes_scanned, frames_scanned, elapsed)

        fraction = bytes_scanned / file_size
        percent_per_second = (fraction * 100.0) / elapsed
        if percent_per_second <= 0:
            estimated_total = float("inf")
        else:
            estimated_total = 100.0 / percent_per_second
        return cls(
            percent_per_second=percent_per_second,
            estimated_total_seconds=estimated_total,
            file_size=file_size,
            bytes_scanned=bytes_scanned,
            frames_scanned=frames_scanned,
            sample_elapsed=elapsed,
        )


def estimate_capture_duration(
    path: Path,
    *,
    sample_seconds: float = 2.0,
) -> AnalysisRateEstimate:
    file_size = path.stat().st_size
    bytes_scanned, frames_scanned, elapsed = probe_capture_io(path, sample_seconds=sample_seconds)
    return AnalysisRateEstimate.from_probe(
        file_size=file_size,
        bytes_scanned=bytes_scanned,
        frames_scanned=frames_scanned,
        elapsed=elapsed,
    )


class CaptureRateCalibrationThread(threading.Thread):
    """Калибровка в фоне — задел под GUI Gauge (периодический опрос estimate)."""

    def __init__(self, path: Path, *, sample_seconds: float = 2.0) -> None:
        super().__init__(daemon=True, name="capture-rate-calibration")
        self._path = path
        self._sample_seconds = sample_seconds
        self.estimate: AnalysisRateEstimate | None = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.estimate = estimate_capture_duration(
                self._path, sample_seconds=self._sample_seconds
            )
        except BaseException as exc:
            self.error = exc


def run_calibration_thread(
    path: Path,
    *,
    sample_seconds: float = 2.0,
    join_timeout_extra: float = 5.0,
) -> AnalysisRateEstimate:
    worker = CaptureRateCalibrationThread(path, sample_seconds=sample_seconds)
    worker.start()
    worker.join(timeout=sample_seconds + join_timeout_extra)
    if worker.is_alive():
        raise TimeoutError("калибровка скорости чтения PCAP не завершилась вовремя")
    if worker.error is not None:
        raise worker.error
    assert worker.estimate is not None
    return worker.estimate