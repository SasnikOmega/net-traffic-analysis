from __future__ import annotations

from pathlib import Path

from traffic_monitor.sources.formats.packet_slice import PacketSlice

LARGE_CAPTURE_BYTES = 50 * 1024 * 1024
MEDIUM_CAPTURE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_ANALYSIS_SECONDS = 600.0
DEFAULT_CALIBRATION_SECONDS = 2.0

# Совпадает с автоматическим срезом в каталоге валидации
SLICE_LARGE_FILE = PacketSlice(start=0, stop=20_000, step=1)
SLICE_MEDIUM_FILE = PacketSlice(start=0, stop=5_000, step=5)


def recommended_slice_for_file(path: Path) -> PacketSlice:
    """Срез при выборе «сократить» — по размеру файла на диске."""
    size = path.stat().st_size
    if size >= LARGE_CAPTURE_BYTES:
        return SLICE_LARGE_FILE
    if size >= MEDIUM_CAPTURE_BYTES:
        return SLICE_MEDIUM_FILE
    return PacketSlice(start=0, stop=1_000, step=1)


def default_slice_for_catalog(path: Path) -> PacketSlice | None:
    """Как в validation catalog: None = весь файл (малые дампы)."""
    size = path.stat().st_size
    if size >= LARGE_CAPTURE_BYTES:
        return SLICE_LARGE_FILE
    if size >= MEDIUM_CAPTURE_BYTES:
        return SLICE_MEDIUM_FILE
    return None