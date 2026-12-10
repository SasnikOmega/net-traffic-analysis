from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Sequence

from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.factory import SourceMode, resolve_traffic_source
from traffic_monitor.sources.formats.packet_slice import PacketSlice


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Демо ядра мониторинга сетевого трафика (тема 4).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--sim",
        action="store_true",
        help="Симулированный источник (по умолчанию, если не указан --real).",
    )
    mode.add_argument(
        "--real",
        action="store_true",
        help="Счётчики интерфейсов ОС через psutil (после проверки требований).",
    )
    mode.add_argument(
        "--pcap",
        type=Path,
        metavar="FILE",
        help="Офлайн-дамп classic PCAP (dpkt, батчами).",
    )
    parser.add_argument(
        "--auto-fallback",
        action="store_true",
        help="При ошибке --real сразу перейти на симуляцию без вопроса (удобно для скриптов).",
    )
    parser.add_argument(
        "--cycles",
        type=int,
        default=3,
        metavar="N",
        help="Число циклов мониторинга (по умолчанию 3).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=5_000.0,
        metavar="BPS",
        help="Порог алерта, байт/с (по умолчанию 5000).",
    )
    parser.add_argument(
        "--pcap-slice",
        type=str,
        default="",
        metavar="START:STOP:STEP",
        help="Срез кадров в файле (как slice; пример 0:5000:10). Пусто — весь файл.",
    )
    return parser


def _parse_pcap_slice(spec: str) -> PacketSlice | None:
    if not spec.strip():
        return None
    return PacketSlice.parse(spec)


def run_demo(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.cycles < 1:
        print("Ошибка: --cycles должен быть >= 1", file=sys.stderr)
        return 2

    try:
        pcap_slice = _parse_pcap_slice(args.pcap_slice)
    except ValueError as exc:
        print(f"Ошибка --pcap-slice: {exc}", file=sys.stderr)
        return 2

    resolution = resolve_traffic_source(
        prefer_real=bool(args.real),
        pcap_path=args.pcap,
        pcap_slice=pcap_slice,
        auto_fallback=args.auto_fallback,
    )

    settings = MonitorSettings(
        window_seconds=1.0,
        bytes_per_second_alert_threshold=args.threshold,
    )
    monitor = TrafficMonitor(resolution.source, settings)
    listener = CollectingAlertListener()
    monitor.notifier.subscribe(listener)

    mode_label = {
        SourceMode.SIMULATED: "симуляция",
        SourceMode.REAL_COUNTERS: "реальные счётчики (psutil)",
        SourceMode.PCAP_FILE: "файл PCAP",
    }[resolution.mode]
    if resolution.fell_back_to_simulation:
        mode_label += " (fallback)"

    print(f"Источник: {mode_label}")

    windows = []
    if resolution.mode == SourceMode.PCAP_FILE:
        for i in range(args.cycles):
            if getattr(resolution.source, "exhausted", False):
                break
            windows.append(monitor.run_cycle(now=1000.0 + i * settings.window_seconds))
            if getattr(resolution.source, "exhausted", False):
                break
    else:
        for i in range(args.cycles):
            if resolution.mode == SourceMode.REAL_COUNTERS and i > 0:
                time.sleep(settings.window_seconds)
            if resolution.mode == SourceMode.SIMULATED:
                windows.append(monitor.run_cycle(now=1000.0 + i * settings.window_seconds))
            else:
                windows.append(monitor.run_cycle())

    for i, w in enumerate(windows, start=1):
        top = max(w.by_protocol, key=w.by_protocol.get) if w.by_protocol else "—"
        print(
            f"Окно {i}: {w.total_bytes} байт, "
            f"{w.bytes_per_second:.0f} байт/с, топ метка: {top}"
        )

    if listener.alerts:
        print(f"Алертов: {len(listener.alerts)}")
        for a in listener.alerts:
            print(f"  [{a.rule_name}] {a.message}")
    else:
        print("Алертов нет (порог не превышен или окно пустое).")

    return 0