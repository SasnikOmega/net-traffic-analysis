from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Sequence, Tuple

from traffic_monitor.models import TrafficWindow
from traffic_monitor.session.analysis_runner import AnalysisRunResult

_MetricFn = Callable[[TrafficWindow], float]


@dataclass(frozen=True)
class MetricDef:
    key: str
    label: str
    unit: str
    extract: _MetricFn


METRIC_DEFS: Tuple[MetricDef, ...] = (
    MetricDef("bytes_per_second", "Скорость (байт/с)", "байт/с", lambda w: w.bytes_per_second),
    MetricDef("total_bytes", "Объём окна (байт)", "байт", lambda w: float(w.total_bytes)),
    MetricDef("packet_count", "Число пакетов", "шт.", lambda w: float(w.security.packet_count)),
    MetricDef(
        "packets_per_second",
        "Пакетов/с",
        "1/с",
        lambda w: w.security.packets_per_second,
    ),
    MetricDef("syn_count", "SYN за окно", "шт.", lambda w: float(w.security.syn_count)),
    MetricDef("syn_per_second", "SYN/с", "1/с", lambda w: w.security.syn_per_second),
    MetricDef(
        "max_dst_ports_per_src",
        "Портов на источник",
        "шт.",
        lambda w: float(w.security.max_dst_ports_per_src),
    ),
    MetricDef(
        "max_sources_to_one_dst",
        "Источников на назначение",
        "шт.",
        lambda w: float(w.security.max_sources_to_one_dst),
    ),
)

METRIC_KEYS: List[str] = [m.key for m in METRIC_DEFS]
_METRIC_BY_KEY: Dict[str, MetricDef] = {m.key: m for m in METRIC_DEFS}


def default_metric_keys() -> List[str]:
    return ["bytes_per_second", "syn_count"]


@dataclass(frozen=True)
class ChartSeries:
    key: str
    label: str
    unit: str
    values: Tuple[float, ...]
    """Для отображения: сырая шкала или нормированная 0..100."""
    display_values: Tuple[float, ...]
    normalized: bool


def build_chart_series(
    windows: Sequence[TrafficWindow],
    metric_keys: Sequence[str],
    *,
    normalize_multi: bool = True,
) -> List[ChartSeries]:
    if not windows:
        return []
    keys = [k for k in metric_keys if k in _METRIC_BY_KEY]
    if not keys:
        keys = default_metric_keys()

    raw_series: List[ChartSeries] = []
    for key in keys:
        md = _METRIC_BY_KEY[key]
        values = tuple(float(md.extract(w)) for w in windows)
        raw_series.append(
            ChartSeries(
                key=key,
                label=md.label,
                unit=md.unit,
                values=values,
                display_values=values,
                normalized=False,
            )
        )

    if len(raw_series) <= 1 or not normalize_multi:
        return raw_series

    out: List[ChartSeries] = []
    for s in raw_series:
        peak = max(s.values) if s.values else 0.0
        scale = peak if peak > 0 else 1.0
        display = tuple(v / scale * 100.0 for v in s.values)
        out.append(
            ChartSeries(
                key=s.key,
                label=f"{s.label} (% от макс.)",
                unit="%",
                values=s.values,
                display_values=display,
                normalized=True,
            )
        )
    return out


def window_axis_labels(count: int) -> List[str]:
    return [str(i) for i in range(1, count + 1)]


def build_chart_summary(result: AnalysisRunResult, series: Sequence[ChartSeries]) -> str:
    n = len(result.windows)
    parts = [f"Всего окон: {n}, срабатываний правил: {len(result.alerts)}."]
    if n == 0:
        return " ".join(parts) + " Нечего рисовать."

    peak_bps_win = max(result.windows, key=lambda w: w.bytes_per_second)
    idx_bps = result.windows.index(peak_bps_win) + 1
    parts.append(
        f"Самая высокая скорость — {peak_bps_win.bytes_per_second:.0f} байт/с, окно {idx_bps}."
    )

    for s in series:
        if not s.values:
            continue
        peak = max(s.values)
        idx = s.values.index(peak) + 1
        md = _METRIC_BY_KEY.get(s.key)
        unit = md.unit if md else ""
        parts.append(f"{md.label if md else s.label}: максимум {peak:.2g} {unit}, окно {idx}.")

    if len(series) > 1 and any(s.normalized for s in series):
        parts.append(
            "Несколько линий на одном рисунке — для сравнения каждая в % от своего пика."
        )
    return " ".join(parts)