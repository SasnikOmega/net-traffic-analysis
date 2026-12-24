from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from traffic_monitor.session.cli_runner import DemoCliConfig, describe_cli_presets, run_cli_demo
from traffic_monitor.sources.formats.packet_slice import PacketSlice


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Мониторинг сетевого трафика из командной строки.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sim", action="store_true")
    mode.add_argument("--real", action="store_true")
    mode.add_argument("--pcap", type=Path, metavar="FILE")
    parser.add_argument("--auto-fallback", action="store_true")
    parser.add_argument("--cycles", type=int, default=3, metavar="N")
    parser.add_argument("--threshold", type=float, default=5_000.0, metavar="BPS")
    parser.add_argument("--preset", action="append", default=[], metavar="NAME")
    parser.add_argument("--list-presets", action="store_true")
    parser.add_argument("--scenario", choices=("syn_flood", "port_scan", "icmp_flood"))
    parser.add_argument("--pcap-slice", type=str, default="", metavar="START:STOP:STEP")
    parser.add_argument("--max-analysis-minutes", type=float, default=10.0, metavar="MIN")
    parser.add_argument("--full-pcap", action="store_true")
    parser.add_argument("--auto-slice-large", action="store_true")
    return parser


def _parse_pcap_slice(spec: str) -> PacketSlice | None:
    if not spec.strip():
        return None
    return PacketSlice.parse(spec)


def _config_from_args(args: argparse.Namespace) -> DemoCliConfig:
    from traffic_monitor.rules.presets import parse_preset_arg

    preset_parts: list[str] = []
    for item in args.preset:
        preset_parts.extend(parse_preset_arg(item))

    pcap_slice = None
    pcap_explicit = False
    if args.pcap_slice.strip():
        pcap_slice = _parse_pcap_slice(args.pcap_slice)
        pcap_explicit = True

    return DemoCliConfig(
        prefer_real=bool(args.real),
        pcap_path=args.pcap,
        pcap_slice=pcap_slice,
        pcap_slice_explicit=pcap_explicit,
        max_pcap_analysis_seconds=max(args.max_analysis_minutes, 0.1) * 60.0,
        force_full_pcap=args.full_pcap,
        auto_slice_large_pcap=args.auto_slice_large,
        auto_fallback=args.auto_fallback,
        cycles=args.cycles,
        threshold=args.threshold,
        preset_parts=preset_parts,
        scenario=args.scenario,
    )


def run_demo(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.list_presets:
        print(describe_cli_presets())
        return 0
    if args.full_pcap and args.auto_slice_large:
        print("Ошибка: --full-pcap и --auto-slice-large вместе", file=sys.stderr)
        return 2
    try:
        return run_cli_demo(_config_from_args(args))
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 0