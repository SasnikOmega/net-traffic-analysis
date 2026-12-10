from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Sequence

from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.rules.presets import build_rules_for_presets, describe_presets_text, parse_preset_arg
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.factory import SourceMode, SourceResolution, resolve_traffic_source
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.scenarios import ScenarioTrafficSource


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
        help="Порог для bandwidth_flood / high_throughput (байт/с).",
    )
    parser.add_argument(
        "--preset",
        action="append",
        default=[],
        metavar="NAME",
        help="Пресет правил (повторяемо или через запятую: syn,port_scan). См. --list-presets.",
    )
    parser.add_argument(
        "--list-presets",
        action="store_true",
        help="Список пресетов эвристик и выход.",
    )
    parser.add_argument(
        "--scenario",
        choices=("syn_flood", "port_scan", "icmp_flood"),
        help="Синтетический сценарий атаки для демо (без pcap).",
    )
    parser.add_argument(
        "--pcap-slice",
        type=str,
        default="",
        metavar="START:STOP:STEP",
        help="Срез кадров (явный; без калибровки и предупреждения о длительности).",
    )
    parser.add_argument(
        "--max-analysis-minutes",
        type=float,
        default=10.0,
        metavar="MIN",
        help="Порог оценки длительности полного PCAP до вопроса (по умолчанию 10).",
    )
    parser.add_argument(
        "--full-pcap",
        action="store_true",
        help="Всегда разбирать весь PCAP без оценки и вопроса.",
    )
    parser.add_argument(
        "--auto-slice-large",
        action="store_true",
        help="При долгой оценке сразу применить рекомендуемый срез (без вопроса).",
    )
    return parser


def _parse_pcap_slice(spec: str) -> PacketSlice | None:
    if not spec.strip():
        return None
    return PacketSlice.parse(spec)


def run_demo(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.list_presets:
        print(describe_presets_text())
        return 0
    if args.cycles < 1:
        print("Ошибка: --cycles должен быть >= 1", file=sys.stderr)
        return 2

    pcap_slice = None
    pcap_slice_explicit = False
    if args.pcap_slice.strip():
        try:
            pcap_slice = _parse_pcap_slice(args.pcap_slice)
            pcap_slice_explicit = True
        except ValueError as exc:
            print(f"Ошибка --pcap-slice: {exc}", file=sys.stderr)
            return 2

    if args.full_pcap and args.auto_slice_large:
        print("Ошибка: --full-pcap и --auto-slice-large вместе", file=sys.stderr)
        return 2

    if args.scenario and (args.pcap or args.real):
        print("Ошибка: --scenario не сочетается с --pcap / --real", file=sys.stderr)
        return 2

    if args.scenario:
        resolution = SourceResolution(
            source=ScenarioTrafficSource(args.scenario),
            mode=SourceMode.SIMULATED,
            fell_back_to_simulation=False,
        )
    else:
        resolution = resolve_traffic_source(
            prefer_real=bool(args.real),
            pcap_path=args.pcap,
            pcap_slice=pcap_slice,
            pcap_slice_explicit=pcap_slice_explicit,
            max_pcap_analysis_seconds=max(args.max_analysis_minutes, 0.1) * 60.0,
            force_full_pcap=args.full_pcap,
            auto_slice_large_pcap=args.auto_slice_large,
            auto_fallback=args.auto_fallback,
        )

    preset_parts: list[str] = []
    for item in args.preset:
        preset_parts.extend(parse_preset_arg(item))

    rules = None
    if preset_parts:
        try:
            rules = build_rules_for_presets(
                preset_parts,
                bandwidth_bps_threshold=args.threshold,
            )
        except ValueError as exc:
            print(f"Ошибка --preset: {exc}", file=sys.stderr)
            return 2

    settings = MonitorSettings(
        window_seconds=1.0,
        bytes_per_second_alert_threshold=args.threshold,
    )
    monitor = TrafficMonitor(
        resolution.source,
        settings,
        rules=rules,
        alert_cooldown_seconds=0,
    )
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
    if preset_parts:
        print(f"Пресеты правил: {', '.join(preset_parts)}")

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
        sec = w.security
        print(
            f"Окно {i}: {w.total_bytes} байт, "
            f"{w.bytes_per_second:.0f} байт/с, топ метка: {top}; "
            f"пакетов={sec.packet_count}, SYN={sec.syn_count}, "
            f"max портов/src={sec.max_dst_ports_per_src}, "
            f"max src/dst={sec.max_sources_to_one_dst}"
        )

    if listener.alerts:
        print(f"Алертов: {len(listener.alerts)}")
        for a in listener.alerts:
            print(f"  [{a.rule_name}] {a.message}")
    else:
        print("Алертов нет (порог не превышен или окно пустое).")

    return 0