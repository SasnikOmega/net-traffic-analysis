from pathlib import Path

import pytest

from traffic_monitor.validation.capture_catalog import (
    default_slice_for_file,
    run_capture_catalog,
)
from traffic_monitor.sources.formats.packet_slice import PacketSlice

PCAPS_DIR = Path(__file__).resolve().parents[1] / "pcaps"
pytest.importorskip("dpkt")


@pytest.mark.skipif(not PCAPS_DIR.is_dir(), reason="нет каталога pcaps")
def test_catalog_runs_on_smallest_file():
    smallest = PCAPS_DIR / "10.0.0.40.dradis.heartbleed.pcap"
    if not smallest.is_file():
        pytest.skip("нет тестового pcap")
    rows = run_capture_catalog(PCAPS_DIR, files=[smallest], slice_by_size=False)
    assert len(rows) == 1
    assert rows[0].parsed_packets > 0


def test_default_slice_for_huge_file(tmp_path: Path):
    big = tmp_path / "big.fake"
    big.write_bytes(b"\x00" * (60 * 1024 * 1024))
    sl = default_slice_for_file(big)
    assert sl == PacketSlice(0, 20_000, 1)