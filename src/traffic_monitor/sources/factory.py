from __future__ import annotations

import sys
from dataclasses import dataclass
from enum import Enum
from typing import Callable, TextIO

from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.psutil_counters import PsutilCounterTrafficSource
from traffic_monitor.sources.requirements import RequirementLevel, assess_real_source_requirements
from traffic_monitor.sources.simulated import SimulatedTrafficSource


class SourceMode(str, Enum):
    SIMULATED = "simulated"
    REAL_COUNTERS = "real_counters"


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
    input_fn: Callable[[str], str] = input,
    stream: TextIO = sys.stdout,
) -> SourceMode:
    print(
        "Режим --real недоступен. Переключиться на симуляцию или выйти?",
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


def resolve_traffic_source(
    *,
    prefer_real: bool,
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

    _emit_issues(report.errors, stream=err_stream)
    is_interactive = _default_is_interactive() if interactive is None else interactive

    if auto_fallback or not is_interactive:
        print(
            "Переключение на симуляцию (--auto-fallback или неинтерактивный запуск).",
            file=err_stream,
        )
        return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=True)

    choice = prompt_fallback_or_exit(input_fn=input_fn)
    if choice == SourceMode.SIMULATED:
        print("Используется симуляция (fallback).", file=err_stream)
        return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=True)

    raise SystemExit(1)