from __future__ import annotations

from typing import List, Optional

import wx

from traffic_monitor.sources.factory import SourceMode, SourceResolution
from traffic_monitor.sources.psutil_counters import PsutilCounterTrafficSource
from traffic_monitor.sources.requirements import assess_real_source_requirements
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def resolve_real_counters_for_gui(parent: wx.Window) -> Optional[SourceResolution]:
    """Проверка psutil без stdin; при ошибке — диалог fallback/отмена."""
    report = assess_real_source_requirements()
    warnings: List[str] = []
    for issue in report.warnings:
        warnings.append(issue.message)
    if warnings:
        wx.MessageBox(
            "\n".join(warnings),
            "Предупреждения",
            wx.OK | wx.ICON_WARNING,
            parent=parent,
        )

    if report.can_use_real:
        return SourceResolution(
            source=PsutilCounterTrafficSource(),
            mode=SourceMode.REAL_COUNTERS,
            fell_back_to_simulation=False,
        )

    errors = [i.message for i in report.errors]
    text = "Счётчики Windows не открылись.\n\n" + "\n".join(errors)
    dlg = wx.MessageDialog(
        parent,
        text + "\n\nЗапустить симуляцию вместо этого?",
        "Счётчики недоступны",
        wx.YES_NO | wx.ICON_WARNING,
    )
    if dlg.ShowModal() != wx.ID_YES:
        return None
    dlg.Destroy()
    sim = SimulatedTrafficSource()
    return SourceResolution(source=sim, mode=SourceMode.SIMULATED, fell_back_to_simulation=True)