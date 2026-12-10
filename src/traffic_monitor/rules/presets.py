from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Sequence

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

# Учебные пороги для офлайн-окон / батчей PCAP; не NIST — настраиваются в коде (позже YAML).
_DEFAULT_BANDWIDTH_BPS = 300_000.0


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


_PRESET_BUILDERS: Dict[str, Callable[[dict], List[ThresholdRule]]] = {
    "bandwidth_flood": lambda t: [
        _rule_bandwidth(t.get("bandwidth_bps", _DEFAULT_BANDWIDTH_BPS)),
    ],
    "packet_flood": lambda _t: [
        ThresholdRule("packet_flood", PacketsPerSecondStrategy(), threshold=400.0),
    ],
    "syn_flood": lambda _t: [
        ThresholdRule("syn_flood", SynCountStrategy(), threshold=25.0),
        ThresholdRule("syn_flood_rate", SynPerSecondStrategy(), threshold=15.0),
    ],
    "icmp_flood": lambda _t: [
        ThresholdRule("icmp_flood", IcmpCountStrategy(), threshold=20.0),
    ],
    "udp_flood": lambda _t: [
        ThresholdRule("udp_flood", UdpPacketCountStrategy(), threshold=40.0),
    ],
    "port_scan": lambda _t: [
        ThresholdRule("port_scan", MaxDstPortsPerSrcStrategy(), threshold=10.0),
    ],
    "fan_in_ddos": lambda _t: [
        ThresholdRule("fan_in_ddos", MaxSourcesToOneDstStrategy(), threshold=15.0),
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
        "Fan-in / DDoS",
        "Много источников на один IP назначения.",
        ("fan_in_ddos",),
    ),
    "common_attacks": AttackPresetInfo(
        "common_attacks",
        "Типовые атаки (набор)",
        "Все эвристики выше с учебными порогами — для демо на PCAP.",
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
    lines = ["Доступные пресеты правил (--preset):"]
    for pid in list_preset_ids():
        info = PRESET_CATALOG[pid]
        lines.append(f"  {pid}: {info.title} — {info.description}")
    lines.append("Алиасы: bandwidth, syn, icmp, udp, scan, ddos, common, all")
    return "\n".join(lines)


def build_rules_for_presets(
    preset_names: Sequence[str],
    *,
    bandwidth_bps_threshold: float | None = None,
) -> List[TrafficRule]:
    if not preset_names:
        raise ValueError("нужен хотя бы один пресет")

    tuning = {}
    if bandwidth_bps_threshold is not None:
        tuning["bandwidth_bps"] = bandwidth_bps_threshold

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
                for rule in _PRESET_BUILDERS[key](tuning):
                    seen_rules[rule.name] = rule
            continue
        if preset_id not in _PRESET_BUILDERS:
            known = ", ".join(list_preset_ids())
            raise ValueError(f"неизвестный пресет: {preset_id!r}. Известные: {known}")
        for rule in _PRESET_BUILDERS[preset_id](tuning):
            seen_rules[rule.name] = rule

    return list(seen_rules.values())


def parse_preset_arg(value: str) -> List[str]:
    """Разбор 'syn_flood,port_scan' или повторных --preset."""
    return [p.strip() for p in value.split(",") if p.strip()]