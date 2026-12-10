from __future__ import annotations

import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Optional, TextIO

from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource
from traffic_monitor.sources.formats.large_file_prompt import resolve_packet_slice_for_capture
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.formats.pcap import assess_pcap_import_requirements
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format
from traffic_monitor.sources.psutil_counters import PsutilCounterTrafficSource
from traffic_monitor.sources.requirements import RequirementLevel, assess_real_source_requirements
from traffic_monitor.sources.simulated import SimulatedTrafficSource


class SourceMode(str, Enum):
    SIMULATED = "simulated"
    REAL_COUNTERS = "real_counters"
    PCAP_FILE = "pcap_file"


@dataclass(frozen=True)
class SourceResolution:
    source: TrafficSource
    mode: SourceMode
    fell_back_to_simulation: bool


def _default_is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _emit_issues(issues, *, stream: TextIO) -> None:
    for issue in issues:
        prefix = "ПРЕДУПРЕЖДЕНИЕ" if issue.level == RequirementLevel.WARNING else "ОШИБКА"
        print(f"{prefix}: {issue.message}", file=stream)


def prompt_fallback_or_exit(
    *,
    reason: str = "Запрошенный режим недоступен",
    input_fn: Callable[[str], str] = input,
    stream: TextIO = sys.stdout,
) -> SourceMode:
    print(
        f"{reason}. Переключиться на симуляцию или выйти?",
        file=stream,
    )
    print("  [S] — симуляция (fallback)", file=stream)
    print("  [Q] — выход", file=stream)
    while True:
        answer = input_fn("Ваш выбор [S/q]: ").strip().lower()
        if answer in ("", "s", "sim", "y", "yes", "д", "ды"):
            return SourceMode.SIMULATED
        if answer in ("q", "quit", "exit", "н", "нет"):
            raise SystemExit(1)
        print("Введите S (симуляция) или Q (выход).", file=stream)


def _fallback_on_failure(
    *,
    sim: SimulatedTrafficSource,
    errors,
    interactive: bool | None,
    auto_fallback: bool,
    input_fn: Callable[[str], str],
    err_stream: TextIO,
    reason: str,
) -> SourceResolution:
    _emit_issues(errors, stream=err_stream)
    is_interactive = _default_is_interactive() if interactive is None else interactive
    if auto_fallback or not is_interactive:
        print(
            "Переключение на симуляцию (--auto-fallback или неинтерактивный запуск).",
            file=err_stream,
        )
        return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=True)
    choice = prompt_fallback_or_exit(reason=reason, input_fn=input_fn)
    if choice == SourceMode.SIMULATED:
        print("Используется симуляция (fallback).", file=err_stream)
        return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=True)
    raise SystemExit(1)


def resolve_traffic_source(
    *,
    prefer_real: bool = False,
    pcap_path: Optional[Path] = None,
    pcap_batch_size: int = 500,
    pcap_slice: PacketSlice | None = None,
    pcap_slice_explicit: bool = False,
    max_pcap_analysis_seconds: float = 600.0,
    force_full_pcap: bool = False,
    auto_slice_large_pcap: bool = False,
    intensity_bytes: int = 12_000,
    seed: int | None = 42,
    interactive: bool | None = None,
    auto_fallback: bool = False,
    input_fn: Callable[[str], str] = input,
    err_stream: TextIO = sys.stderr,
) -> SourceResolution:
    """
    Симуляция по умолчанию; при prefer_real — проверка требований,
    предупреждения, при критических ошибках — fallback или выход.
    """
    sim = SimulatedTrafficSource(intensity_bytes=intensity_bytes, seed=seed)
    if pcap_path is not None:
        return _resolve_pcap_source(
            pcap_path=pcap_path,
            batch_size=pcap_batch_size,
            packet_slice=pcap_slice,
            pcap_slice_explicit=pcap_slice_explicit,
            max_analysis_seconds=max_pcap_analysis_seconds,
            force_full=force_full_pcap,
            auto_slice=auto_slice_large_pcap,
            sim=sim,
            interactive=interactive,
            auto_fallback=auto_fallback,
            input_fn=input_fn,
            err_stream=err_stream,
        )
    if not prefer_real:
        return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=False)

    report = assess_real_source_requirements()
    if report.warnings:
        _emit_issues(report.warnings, stream=err_stream)
    if report.can_use_real:
        print(
            "Режим --real: сбор по счётчикам интерфейсов (psutil). "
            "Первый цикл — калибровка, без трафика.",
            file=err_stream,
        )
        return SourceResolution(
            source=PsutilCounterTrafficSource(),
            mode=SourceMode.REAL_COUNTERS,
            fell_back_to_simulation=False,
        )

    return _fallback_on_failure(
        sim=sim,
        errors=report.errors,
        interactive=interactive,
        auto_fallback=auto_fallback,
        input_fn=input_fn,
        err_stream=err_stream,
        reason="Режим --real недоступен",
    )


def _resolve_pcap_source(
    *,
    pcap_path: Path,
    batch_size: int,
    packet_slice: PacketSlice | None,
    pcap_slice_explicit: bool,
    max_analysis_seconds: float,
    force_full: bool,
    auto_slice: bool,
    sim: SimulatedTrafficSource,
    interactive: bool | None,
    auto_fallback: bool,
    input_fn: Callable[[str], str],
    err_stream: TextIO,
) -> SourceResolution:
    report = assess_pcap_import_requirements()
    if report.warnings:
        _emit_issues(report.warnings, stream=err_stream)
    if not report.can_use_real:
        return _fallback_on_failure(
            sim=sim,
            errors=report.errors,
            interactive=interactive,
            auto_fallback=auto_fallback,
            input_fn=input_fn,
            err_stream=err_stream,
            reason="Импорт PCAP недоступен",
        )
    try:
        fmt = detect_capture_format(pcap_path)
    except FileNotFoundError as exc:
        from traffic_monitor.sources.requirements import RequirementIssue

        return _fallback_on_failure(
            sim=sim,
            errors=[RequirementIssue(RequirementLevel.ERROR, str(exc))],
            interactive=interactive,
            auto_fallback=auto_fallback,
            input_fn=input_fn,
            err_stream=err_stream,
            reason="Файл PCAP не найден",
        )
    if fmt not in (CaptureFormat.PCAP, CaptureFormat.PCAPNG):
        from traffic_monitor.sources.requirements import RequirementIssue

        return _fallback_on_failure(
            sim=sim,
            errors=[
                RequirementIssue(
                    RequirementLevel.ERROR,
                    "Неподдерживаемый формат файла (нужен PCAP или PCAP-NG)",
                )
            ],
            interactive=interactive,
            auto_fallback=auto_fallback,
            input_fn=input_fn,
            err_stream=err_stream,
            reason="Формат захвата не поддержан",
        )
    resolved_slice = packet_slice
    if not pcap_slice_explicit:
        resolved_slice = resolve_packet_slice_for_capture(
            pcap_path,
            None,
            max_analysis_seconds=max_analysis_seconds,
            force_full=force_full,
            auto_slice=auto_slice,
            interactive=interactive,
            input_fn=input_fn,
            err_stream=err_stream,
        )
    else:
        resolved_slice = packet_slice

    slice_label = (resolved_slice or PacketSlice()).as_display()
    print(
        f"Режим --pcap: {pcap_path.name} ({fmt.value}), срез `{slice_label}`, "
        f"батч до {batch_size} кадров на цикл",
        file=err_stream,
    )
    return SourceResolution(
        source=CaptureFileTrafficSource(
            pcap_path, batch_size=batch_size, packet_slice=resolved_slice
        ),
        mode=SourceMode.PCAP_FILE,
        fell_back_to_simulation=False,
    )