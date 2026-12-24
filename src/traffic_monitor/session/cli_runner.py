from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from traffic_monitor.alerts.observer import CollectingAlertListener
from traffic_monitor.config import MonitorSettings
from traffic_monitor.rules.presets import build_rules_for_presets, describe_presets_text, parse_preset_arg
from traffic_monitor.service import TrafficMonitor
from traffic_monitor.sources.factory import SourceMode, SourceResolution, resolve_traffic_source
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.scenarios import ScenarioTrafficSource


@dataclass
class DemoCliConfig:
    prefer_real: bool = False
    pcap_path: Optional[Path] = None
    pcap_slice: Optional[PacketSlice] = None
    pcap_slice_explicit: bool = False
    max_pcap_analysis_seconds: float = 600.0
    force_full_pcap: bool = False
    auto_slice_large_pcap: bool = False
    auto_fallback: bool = False
    cycles: int = 3
    threshold: float = 5_000.0
    preset_parts: Sequence[str] = ()
    scenario: Optional[str] = None


def run_cli_demo(config: DemoCliConfig) -> int:
    if config.cycles < 1:
        print("Ошибка: cycles должен быть >= 1", file=sys.stderr)
        return 2

    if config.scenario and (config.pcap_path or config.prefer_real):
        print("Ошибка: scenario не сочетается с pcap / real", file=sys.stderr)
        return 2

    if config.scenario:
        resolution = SourceResolution(
            source=ScenarioTrafficSource(config.scenario),
            mode=SourceMode.SIMULATED,
            fell_back_to_simulation=False,
        )
    else:
        resolution = resolve_traffic_source(
            prefer_real=config.prefer_real,
            pcap_path=config.pcap_path,
            pcap_slice=config.pcap_slice,
            pcap_slice_explicit=config.pcap_slice_explicit,
            max_pcap_analysis_seconds=config.max_pcap_analysis_seconds,
            force_full_pcap=config.force_full_pcap,
            auto_slice_large_pcap=config.auto_slice_large_pcap,
            auto_fallback=config.auto_fallback,
        )

    rules = None
    if config.preset_parts:
        rules = build_rules_for_presets(
            list(config.preset_parts),
            bandwidth_bps_threshold=config.threshold,
        )

    settings = MonitorSettings(
        window_seconds=1.0,
        bytes_per_second_alert_threshold=config.threshold,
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
        mode_label += ", вместо этого симуляция"

    print(f"Источник: {mode_label}")
    if config.preset_parts:
        print(f"Пресеты правил: {', '.join(config.preset_parts)}")

    windows = []
    if resolution.mode == SourceMode.PCAP_FILE:
        for i in range(config.cycles):
            if getattr(resolution.source, "exhausted", False):
                break
            windows.append(monitor.run_cycle(now=1000.0 + i * settings.window_seconds))
            if getattr(resolution.source, "exhausted", False):
                break
    else:
        for i in range(config.cycles):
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
        print("Срабатываний нет — пороги не превысили или окно пустое.")

    return 0


def describe_cli_presets() -> str:
    return describe_presets_text()