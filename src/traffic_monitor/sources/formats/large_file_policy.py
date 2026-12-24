from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from traffic_monitor.sources.formats.packet_slice import PacketSlice

if TYPE_CHECKING:
    from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate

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


def should_prompt_capture_policy(
    path: Path,
    estimate: AnalysisRateEstimate,
    *,
    max_analysis_seconds: float = DEFAULT_MAX_ANALYSIS_SECONDS,
) -> bool:
    """
    Нужен ли диалог «весь файл / срез / отмена».
    По размеру на диске (≥10 МБ) или если оценка полного разбора дольше лимита времени.
    Маленький файл, уместившийся в пробу калибровки, не спрашиваем.
    """
    if estimate.is_complete_in_sample:
        return False
    size = path.stat().st_size
    if size >= MEDIUM_CAPTURE_BYTES:
        return True
    return estimate.estimated_total_seconds > max_analysis_seconds


def default_slice_for_catalog(path: Path) -> PacketSlice | None:
    """Как в validation catalog: None = весь файл (малые дампы)."""
    size = path.stat().st_size
    if size >= LARGE_CAPTURE_BYTES:
        return SLICE_LARGE_FILE
    if size >= MEDIUM_CAPTURE_BYTES:
        return SLICE_MEDIUM_FILE
    return None