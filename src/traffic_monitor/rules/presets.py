from __future__ import annotations

from dataclasses import dataclass, fields, replace
from typing import Callable, Dict, List, Mapping, Sequence

from traffic_monitor.analysis.security_strategy import (
    IcmpCountStrategy,
    MaxDstPortsPerSrcStrategy,
    MaxSourcesToOneDstStrategy,
    PacketsPerSecondStrategy,
    SynCountStrategy,
    SynPerSecondStrategy,
    UdpPacketCountStrategy,
)
from traffic_monitor.analysis.strategy import BytesPerSecondStrategy
from traffic_monitor.rules.base import TrafficRule
from traffic_monitor.rules.threshold import ThresholdRule

@dataclass(frozen=True)
class PresetThresholds:
    """Значения по умолчанию для пресетов; можно переопределить без правки builders (OCP)."""

    bandwidth_bps: float = 300_000.0
    packet_flood_pps: float = 400.0
    syn_flood_count: float = 25.0
    syn_flood_rate: float = 15.0
    icmp_flood_count: float = 20.0
    udp_flood_count: float = 40.0
    port_scan_max_ports: float = 10.0
    fan_in_ddos_max_sources: float = 15.0


def _merge_preset_thresholds(
    base: PresetThresholds,
    overrides: Mapping[str, float] | None,
) -> PresetThresholds:
    if not overrides:
        return base
    names = {f.name for f in fields(PresetThresholds)}
    updates = {key: float(value) for key, value in overrides.items() if key in names}
    return replace(base, **updates) if updates else base


@dataclass(frozen=True)
class AttackPresetInfo:
    id: str
    title: str
    description: str
    rule_names: tuple[str, ...]


def _rule_bandwidth(threshold: float) -> ThresholdRule:
    return ThresholdRule(
        name="bandwidth_flood",
        strategy=BytesPerSecondStrategy(),
        threshold=threshold,
    )


_PRESET_BUILDERS: Dict[str, Callable[[PresetThresholds], List[ThresholdRule]]] = {
    "bandwidth_flood": lambda th: [_rule_bandwidth(th.bandwidth_bps)],
    "packet_flood": lambda th: [
        ThresholdRule(
            "packet_flood",
            PacketsPerSecondStrategy(),
            threshold=th.packet_flood_pps,
        ),
    ],
    "syn_flood": lambda th: [
        ThresholdRule("syn_flood", SynCountStrategy(), threshold=th.syn_flood_count),
        ThresholdRule(
            "syn_flood_rate",
            SynPerSecondStrategy(),
            threshold=th.syn_flood_rate,
        ),
    ],
    "icmp_flood": lambda th: [
        ThresholdRule("icmp_flood", IcmpCountStrategy(), threshold=th.icmp_flood_count),
    ],
    "udp_flood": lambda th: [
        ThresholdRule("udp_flood", UdpPacketCountStrategy(), threshold=th.udp_flood_count),
    ],
    "port_scan": lambda th: [
        ThresholdRule(
            "port_scan",
            MaxDstPortsPerSrcStrategy(),
            threshold=th.port_scan_max_ports,
        ),
    ],
    "fan_in_ddos": lambda th: [
        ThresholdRule(
            "fan_in_ddos",
            MaxSourcesToOneDstStrategy(),
            threshold=th.fan_in_ddos_max_sources,
        ),
    ],
}

PRESET_CATALOG: Dict[str, AttackPresetInfo] = {
    "bandwidth_flood": AttackPresetInfo(
        "bandwidth_flood",
        "Всплеск объёма",
        "Высокая скорость байт/с — volumetric DoS / заливка канала.",
        ("bandwidth_flood",),
    ),
    "packet_flood": AttackPresetInfo(
        "packet_flood",
        "Лавина пакетов",
        "Много пакетов в секунду при умеренном размере (PPS flood).",
        ("packet_flood",),
    ),
    "syn_flood": AttackPresetInfo(
        "syn_flood",
        "SYN flood",
        "Много TCP SYN за окно — классический признак SYN flood.",
        ("syn_flood", "syn_flood_rate"),
    ),
    "icmp_flood": AttackPresetInfo(
        "icmp_flood",
        "ICMP flood",
        "Массовый ICMP (ping flood).",
        ("icmp_flood",),
    ),
    "udp_flood": AttackPresetInfo(
        "udp_flood",
        "UDP flood",
        "Много UDP-пакетов за окно.",
        ("udp_flood",),
    ),
    "port_scan": AttackPresetInfo(
        "port_scan",
        "Сканирование портов",
        "Один источник обращается к множеству портов назначения.",
        ("port_scan",),
    ),
    "fan_in_ddos": AttackPresetInfo(
        "fan_in_ddos",
        "Много источников на один адрес",
        "Заметно много разных отправителей на одно назначение.",
        ("fan_in_ddos",),
    ),
    "common_attacks": AttackPresetInfo(
        "common_attacks",
        "Всё сразу",
        "Все проверки из списка выше одним набором — удобно для PCAP.",
        (
            "bandwidth_flood",
            "packet_flood",
            "syn_flood",
            "syn_flood_rate",
            "icmp_flood",
            "udp_flood",
            "port_scan",
            "fan_in_ddos",
        ),
    ),
}

_ALIASES = {
    "bandwidth": "bandwidth_flood",
    "syn": "syn_flood",
    "icmp": "icmp_flood",
    "udp": "udp_flood",
    "scan": "port_scan",
    "ddos": "fan_in_ddos",
    "common": "common_attacks",
    "all": "common_attacks",
}


def normalize_preset_id(name: str) -> str:
    key = name.strip().lower().replace("-", "_")
    return _ALIASES.get(key, key)


def list_preset_ids() -> List[str]:
    return sorted(PRESET_CATALOG.keys())


def describe_presets_text() -> str:
    lines = ["Пресеты для --preset:"]
    for pid in list_preset_ids():
        info = PRESET_CATALOG[pid]
        lines.append(f"  {pid}: {info.title} — {info.description}")
    lines.append("Алиасы: bandwidth, syn, icmp, udp, scan, ddos, common, all")
    return "\n".join(lines)


def build_rules_for_presets(
    preset_names: Sequence[str],
    *,
    bandwidth_bps_threshold: float | None = None,
    preset_thresholds: PresetThresholds | None = None,
    threshold_overrides: Mapping[str, float] | None = None,
) -> List[TrafficRule]:
    if not preset_names:
        raise ValueError("нужен хотя бы один пресет")

    overrides: Dict[str, float] = {}
    if threshold_overrides:
        overrides.update({k: float(v) for k, v in threshold_overrides.items()})
    if bandwidth_bps_threshold is not None:
        overrides["bandwidth_bps"] = bandwidth_bps_threshold

    thresholds = _merge_preset_thresholds(preset_thresholds or PresetThresholds(), overrides)

    seen_rules: Dict[str, TrafficRule] = {}
    expanded: List[str] = []
    for raw in preset_names:
        for part in raw.split(","):
            part = part.strip()
            if part:
                expanded.append(normalize_preset_id(part))

    for preset_id in expanded:
        if preset_id == "common_attacks":
            for key in (
                "bandwidth_flood",
                "packet_flood",
                "syn_flood",
                "icmp_flood",
                "udp_flood",
                "port_scan",
                "fan_in_ddos",
            ):
                for rule in _PRESET_BUILDERS[key](thresholds):
                    seen_rules[rule.name] = rule
            continue
        if preset_id not in _PRESET_BUILDERS:
            known = ", ".join(list_preset_ids())
            raise ValueError(f"неизвестный пресет: {preset_id!r}. Известные: {known}")
        for rule in _PRESET_BUILDERS[preset_id](thresholds):
            seen_rules[rule.name] = rule

    return list(seen_rules.values())


def parse_preset_arg(value: str) -> List[str]:
    """Разбор 'syn_flood,port_scan' или повторных --preset."""
    return [p.strip() for p in value.split(",") if p.strip()]