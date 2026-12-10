from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate


def test_percent_per_second_implies_total_duration():
    # 0.5 %/с => 200 с на весь файл
    est = AnalysisRateEstimate.from_probe(
        file_size=1_000_000,
        bytes_scanned=500_000,
        frames_scanned=1000,
        elapsed=100.0,
    )
    assert est.percent_per_second == 0.5
    assert abs(est.estimated_total_seconds - 200.0) < 0.01


def test_complete_in_sample():
    est = AnalysisRateEstimate.from_probe(
        file_size=1000,
        bytes_scanned=1000,
        frames_scanned=10,
        elapsed=0.5,
    )
    assert est.is_complete_in_sample
    assert est.estimated_total_seconds == 0.5


def test_recommended_slice_large_file(tmp_path):
    from traffic_monitor.sources.formats.large_file_policy import (
        LARGE_CAPTURE_BYTES,
        recommended_slice_for_file,
    )

    big = tmp_path / "big.pcap"
    big.write_bytes(b"\x00" * (LARGE_CAPTURE_BYTES + 1))
    sl = recommended_slice_for_file(big)
    assert sl.stop == 20_000 and sl.step == 1