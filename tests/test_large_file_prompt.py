from pathlib import Path

from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate
from traffic_monitor.sources.formats.large_file_policy import (
    LARGE_CAPTURE_BYTES,
    MEDIUM_CAPTURE_BYTES,
    should_prompt_capture_policy,
)


def _est(*, file_size: int, seconds: float) -> AnalysisRateEstimate:
    return AnalysisRateEstimate.from_probe(
        file_size=file_size,
        bytes_scanned=min(file_size // 4, file_size),
        frames_scanned=100,
        elapsed=2.0,
    )


def test_prompt_by_size_large(tmp_path: Path) -> None:
    p = tmp_path / "big.pcap"
    p.write_bytes(b"\x00" * (LARGE_CAPTURE_BYTES + 1))
    est = _est(file_size=p.stat().st_size, seconds=30.0)
    assert est.estimated_total_seconds < 600
    assert should_prompt_capture_policy(p, est)


def test_prompt_by_time_not_size(tmp_path: Path) -> None:
    p = tmp_path / "small.pcap"
    p.write_bytes(b"\x00" * 1024)
    est = AnalysisRateEstimate(
        percent_per_second=0.1,
        estimated_total_seconds=1200.0,
        file_size=1024,
        bytes_scanned=512,
        frames_scanned=5,
        sample_elapsed=2.0,
    )
    assert should_prompt_capture_policy(p, est)


def test_no_prompt_tiny_file_fits_probe(tmp_path: Path) -> None:
    p = tmp_path / "tiny.pcap"
    p.write_bytes(b"\x00" * 512)
    est = AnalysisRateEstimate.from_probe(
        file_size=512,
        bytes_scanned=512,
        frames_scanned=3,
        elapsed=0.1,
    )
    assert not should_prompt_capture_policy(p, est)


def test_prompt_medium_file(tmp_path: Path) -> None:
    p = tmp_path / "med.pcap"
    p.write_bytes(b"\x00" * (MEDIUM_CAPTURE_BYTES + 1))
    est = _est(file_size=p.stat().st_size, seconds=5.0)
    assert should_prompt_capture_policy(p, est)