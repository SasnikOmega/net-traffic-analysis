from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Literal, Optional, Protocol, TextIO

from traffic_monitor.sources.formats.analysis_rate import (
    AnalysisRateEstimate,
    run_calibration_thread,
)
from traffic_monitor.sources.formats.large_file_policy import (
    DEFAULT_CALIBRATION_SECONDS,
    DEFAULT_MAX_ANALYSIS_SECONDS,
    recommended_slice_for_file,
    should_prompt_capture_policy,
)
from traffic_monitor.sources.formats.packet_slice import PacketSlice

LargeFileChoice = Literal["full", "slice", "abort"]


class LargeFileChoiceProvider(Protocol):
    def __call__(self, path: Path, estimate: AnalysisRateEstimate) -> LargeFileChoice:
        ...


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
    size_mb = path.stat().st_size / (1024 * 1024)
    print(
        f"\n{path.name}: {size_mb:.1f} МБ. Целиком — примерно {minutes:.1f} мин "
        f"({estimate.percent_per_second:.3f}% файла/с за пробу {estimate.sample_elapsed:.1f} с).",
        file=stream,
    )
    suggested = recommended_slice_for_file(path)
    print(
        f"  [Y] — читать весь файл\n"
        f"  [S] — взять срез {suggested.as_display()}\n"
        f"  [N] — выйти",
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
    choice_provider: LargeFileChoiceProvider | None = None,
    input_fn: Callable[[str], str] = input,
    err_stream: TextIO | None = sys.stderr,
) -> Optional[PacketSlice]:
    """
    None — весь файл; иначе срез. Raises SystemExit(0) при отмене пользователем.
  """
    if explicit_slice is not None or force_full:
        return explicit_slice

    estimate = run_calibration_thread(path, sample_seconds=calibration_seconds)
    if not should_prompt_capture_policy(
        path, estimate, max_analysis_seconds=max_analysis_seconds
    ):
        if err_stream is not None:
            print(
                f"Оценка полного разбора: ~{estimate.estimated_total_seconds:.0f} с "
                f"({estimate.percent_per_second:.3f}%/с) — идём без дополнительного вопроса.",
                file=err_stream,
            )
        return None

    if err_stream is not None:
        size_mb = path.stat().st_size / (1024 * 1024)
        print(
            f"Файл {size_mb:.1f} МБ — полный проход ~{estimate.estimated_total_seconds:.0f} с. Как поступить?",
            file=err_stream,
        )
    is_interactive = _default_is_interactive() if interactive is None else interactive

    if auto_slice or (not is_interactive and choice_provider is None):
        sl = recommended_slice_for_file(path)
        if err_stream is not None:
            print(
                f"Берём срез {sl.as_display()} (--auto-slice-large или без интерактива).",
                file=err_stream,
            )
        return sl

    if choice_provider is not None:
        choice = choice_provider(path, estimate)
    else:
        stream = err_stream if err_stream is not None else sys.stdout
        choice = prompt_large_capture_policy(path, estimate, stream=stream, input_fn=input_fn)
    if choice == "abort":
        raise SystemExit(0)
    if choice == "slice":
        sl = recommended_slice_for_file(path)
        if err_stream is not None:
            print(f"Срез: {sl.as_display()}.", file=err_stream)
        return sl
    if err_stream is not None:
        print("Читаем файл целиком.", file=err_stream)
    return None