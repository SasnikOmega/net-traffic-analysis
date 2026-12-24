from traffic_monitor.session.analysis_runner import _estimate_remaining_seconds
from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate


def test_remaining_from_fraction():
    est = AnalysisRateEstimate.from_probe(
        file_size=1000,
        bytes_scanned=500,
        frames_scanned=10,
        elapsed=10.0,
    )
    rem = _estimate_remaining_seconds(elapsed=5.0, fraction=0.25, initial_estimate=est)
    assert rem is not None
    assert abs(rem - 15.0) < 0.01


def test_remaining_before_progress_uses_calibration():
    est = AnalysisRateEstimate.from_probe(
        file_size=1_000_000,
        bytes_scanned=500_000,
        frames_scanned=1000,
        elapsed=100.0,
    )
    rem = _estimate_remaining_seconds(elapsed=10.0, fraction=0.0, initial_estimate=est)
    assert rem is not None
    assert abs(rem - 190.0) < 0.01


def test_simulated_estimate_is_not_instant():
    from traffic_monitor.session.source_estimate import estimate_work_for_source
    from traffic_monitor.sources.simulated import SimulatedTrafficSource

    src = SimulatedTrafficSource(intensity_bytes=12_000, seed=1)
    est = estimate_work_for_source(src, planned_cycles=5)
    assert abs(est.estimated_total_seconds - est.sample_elapsed * 5) < 1e-6