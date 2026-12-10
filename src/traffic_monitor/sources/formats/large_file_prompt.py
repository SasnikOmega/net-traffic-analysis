from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Literal, Optional, TextIO

from traffic_monitor.sources.formats.analysis_rate import (
    AnalysisRateEstimate,
    run_calibration_thread,
)
from traffic_monitor.sources.formats.large_file_policy import (
    DEFAULT_CALIBRATION_SECONDS,
    DEFAULT_MAX_ANALYSIS_SECONDS,
    recommended_slice_for_file,
)
from traffic_monitor.sources.formats.packet_slice import PacketSlice

LargeFileChoice = Literal["full", "slice", "abort"]


def _default_is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def prompt_large_capture_policy(
    path: Path,
    estimate: AnalysisRateEstimate,
    *,
    stream: TextIO = sys.stdout,
    input_fn: Callable[[str], str] = input,
) -> LargeFileChoice:
    minutes = estimate.estimated_total_seconds / 60.0
    print(
        f"\nФайл большой: оценка полного разбора ~{minutes:.1f} мин "
        f"({estimate.percent_per_second:.3f}% файла/с, "
        f"проба {estimate.sample_elapsed:.1f} с, "
        f"{estimate.frames_scanned} кадров).",
        file=stream,
    )
    suggested = recommended_slice_for_file(path)
    print(
        f"  [Y] — анализировать весь файл\n"
        f"  [S] — сократить (срез {suggested.as_display()})\n"
        f"  [N] — выход",
        file=stream,
    )
    while True:
        answer = input_fn("Ваш выбор [Y/s/n]: ").strip().lower()
        if answer in ("", "y", "yes", "д", "ды"):
            return "full"
        if answer in ("s", "slice", "с"):
            return "slice"
        if answer in ("n", "no", "q", "quit", "н", "нет"):
            return "abort"
        print("Введите Y (весь файл), S (срез) или N (выход).", file=stream)


def resolve_packet_slice_for_capture(
    path: Path,
    explicit_slice: PacketSlice | None,
    *,
    max_analysis_seconds: float = DEFAULT_MAX_ANALYSIS_SECONDS,
    calibration_seconds: float = DEFAULT_CALIBRATION_SECONDS,
    force_full: bool = False,
    auto_slice: bool = False,
    interactive: bool | None = None,
    input_fn: Callable[[str], str] = input,
    err_stream: TextIO = sys.stderr,
) -> Optional[PacketSlice]:
    """
    None — весь файл; иначе срез. Raises SystemExit(0) при отмене пользователем.
  """
    if explicit_slice is not None or force_full:
        return explicit_slice

    estimate = run_calibration_thread(path, sample_seconds=calibration_seconds)
    if estimate.is_complete_in_sample:
        return None
    if estimate.estimated_total_seconds <= max_analysis_seconds:
        print(
            f"Оценка полного разбора: ~{estimate.estimated_total_seconds:.0f} с "
            f"({estimate.percent_per_second:.3f}%/с) — в пределах лимита.",
            file=err_stream,
        )
        return None

    print(
        f"ПРЕДУПРЕЖДЕНИЕ: оценка полного разбора ~{estimate.estimated_total_seconds:.0f} с "
        f"(>{max_analysis_seconds:.0f} с).",
        file=err_stream,
    )
    is_interactive = _default_is_interactive() if interactive is None else interactive

    if auto_slice or not is_interactive:
        sl = recommended_slice_for_file(path)
        print(f"Применяется срез {sl.as_display()} (--auto-slice-large или не TTY).", file=err_stream)
        return sl

    choice = prompt_large_capture_policy(path, estimate, stream=err_stream, input_fn=input_fn)
    if choice == "abort":
        raise SystemExit(0)
    if choice == "slice":
        sl = recommended_slice_for_file(path)
        print(f"Выбран срез {sl.as_display()}.", file=err_stream)
        return sl
    print("Выбран полный разбор файла.", file=err_stream)
    return None