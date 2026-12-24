from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List

import wx

from traffic_monitor.gui.a11y import add_labeled_control, add_static_box_control
from traffic_monitor.gui.chart_dialog import ChartDialog
from traffic_monitor.gui.format_time import format_seconds_rough
from traffic_monitor.gui.checked_list_ctrl import CheckedListCtrl
from traffic_monitor.gui.report_list_ctrl import ReportListCtrl
from traffic_monitor.session.analysis_runner import AnalysisRunResult
from traffic_monitor.rules.presets import PRESET_CATALOG, list_preset_ids
from traffic_monitor.sources.formats.analysis_rate import AnalysisRateEstimate
from traffic_monitor.sources.formats.large_file_policy import recommended_slice_for_file
from traffic_monitor.sources.formats.large_file_prompt import LargeFileChoice


@dataclass
class SimulationParams:
    intensity_bytes: int = 12_000
    seed: int = 42
    cycles: int = 5
    rich_details: bool = True


class SimulationConfigDialog(wx.Dialog):
    def __init__(self, parent: wx.Window) -> None:
        super().__init__(parent, title="Параметры симуляции", size=(420, 360))
        self.params = SimulationParams()
        panel = wx.Panel(self)
        root = wx.BoxSizer(wx.VERTICAL)

        _, self._intensity = add_labeled_control(
            root,
            panel,
            "Интенсивность (байт за цикл):",
            lambda p: wx.SpinCtrl(p, min=0, max=10_000_000, initial=self.params.intensity_bytes),
        )
        _, self._seed = add_labeled_control(
            root,
            panel,
            "Seed (воспроизводимость):",
            lambda p: wx.SpinCtrl(p, min=0, max=2_000_000_000, initial=self.params.seed),
        )
        _, self._cycles = add_labeled_control(
            root,
            panel,
            "Число циклов:",
            lambda p: wx.SpinCtrl(p, min=1, max=100_000, initial=self.params.cycles),
        )

        self._rich = wx.CheckBox(panel, label="Расширенные поля пакета (IP, порты)")
        self._rich.SetValue(True)
        root.Add(self._rich, 0, wx.ALL, 8)

        btn_start = wx.Button(panel, wx.ID_OK, "Начать")
        btn_cancel = wx.Button(panel, wx.ID_CANCEL, "Отмена")
        btn_row = wx.BoxSizer(wx.HORIZONTAL)
        btn_row.AddStretchSpacer()
        btn_row.Add(btn_start, 0, wx.ALL, 4)
        btn_row.Add(btn_cancel, 0, wx.ALL, 4)

        root.AddStretchSpacer()
        root.Add(btn_row, 0, wx.EXPAND | wx.RIGHT, 8)
        panel.SetSizer(root)

    def get_params(self) -> SimulationParams | None:
        if self.ShowModal() != wx.ID_OK:
            return None
        return SimulationParams(
            intensity_bytes=int(self._intensity.GetValue()),
            seed=int(self._seed.GetValue()),
            cycles=int(self._cycles.GetValue()),
            rich_details=self._rich.GetValue(),
        )


@dataclass
class PrepareAnalysisParams:
    preset_ids: List[str]
    bandwidth_threshold: float


class PrepareAnalysisDialog(wx.Dialog):
    """Правила и порог перед запуском анализа."""

    def __init__(self, parent: wx.Window, *, source_hint: str) -> None:
        super().__init__(parent, title="Перед анализом", size=(520, 480))
        panel = wx.Panel(self)
        root = wx.BoxSizer(wx.VERTICAL)

        hint = wx.StaticText(panel, label=f"Источник: {source_hint}")
        root.Add(hint, 0, wx.ALL, 8)

        lbl_presets = wx.StaticText(panel, label="Какие проверки включить:")
        root.Add(lbl_presets, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        self._preset_list = CheckedListCtrl(
            panel,
            columns=(("Пресет", 160), ("Описание", 300)),
        )
        preset_ids = list_preset_ids()
        for pid in preset_ids:
            info = PRESET_CATALOG[pid]
            idx = self._preset_list.append_row(pid, pid, f"{info.title} — {info.description}")
            if pid == "common_attacks":
                self._preset_list.set_row_checked(idx)
        root.Add(self._preset_list, 1, wx.ALL | wx.EXPAND, 8)

        self._threshold = add_static_box_control(
            root,
            panel,
            "Порог по скорости (байт/с)",
            lambda p: wx.SpinCtrlDouble(p, min=0, max=1e12, initial=300_000),
        )

        btn_start = wx.Button(panel, wx.ID_OK, "Запустить")
        btn_cancel = wx.Button(panel, wx.ID_CANCEL, "Отмена")
        btn_row = wx.BoxSizer(wx.HORIZONTAL)
        btn_row.AddStretchSpacer()
        btn_row.Add(btn_start, 0, wx.ALL, 4)
        btn_row.Add(btn_cancel, 0, wx.ALL, 4)
        root.Add(btn_row, 0, wx.EXPAND | wx.RIGHT, 8)
        panel.SetSizer(root)

    def get_params(self) -> PrepareAnalysisParams | None:
        if self.ShowModal() != wx.ID_OK:
            return None
        checked = self._preset_list.checked_keys()
        if not checked:
            checked = ["common_attacks"]
        return PrepareAnalysisParams(
            preset_ids=checked,
            bandwidth_threshold=float(self._threshold.GetValue()),
        )


class LargeCaptureChoiceDialog(wx.Dialog):
    def __init__(self, parent: wx.Window, path: Path, estimate: AnalysisRateEstimate) -> None:
        super().__init__(parent, title="Файл тяжёлый", size=(480, 240))
        self._choice = LargeFileChoice("abort")
        panel = wx.Panel(self)
        minutes = estimate.estimated_total_seconds / 60.0
        size_mb = path.stat().st_size / (1024 * 1024)
        sl = recommended_slice_for_file(path)
        time_line = (
            f"~{minutes:.1f} мин ({estimate.percent_per_second:.3f}% файла/с)"
            if minutes >= 1.0
            else f"~{estimate.estimated_total_seconds:.0f} с ({estimate.percent_per_second:.3f}% файла/с)"
        )
        text = wx.StaticText(
            panel,
            label=(
                f"{path.name} — {size_mb:.1f} МБ\n"
                f"Если читать целиком: {time_line}.\n"
                f"Можно взять срез {sl.as_display()} — будет быстрее."
            ),
        )
        btn_full = wx.Button(panel, label="Весь файл")
        btn_slice = wx.Button(panel, label="Сократить")
        btn_cancel = wx.Button(panel, wx.ID_CANCEL, "Отмена")

        btn_full.Bind(wx.EVT_BUTTON, lambda _e: self._close("full"))
        btn_slice.Bind(wx.EVT_BUTTON, lambda _e: self._close("slice"))
        btn_cancel.Bind(wx.EVT_BUTTON, lambda _e: self._close("abort"))

        row = wx.BoxSizer(wx.HORIZONTAL)
        row.Add(btn_full, 0, wx.ALL, 4)
        row.Add(btn_slice, 0, wx.ALL, 4)
        row.Add(btn_cancel, 0, wx.ALL, 4)

        root = wx.BoxSizer(wx.VERTICAL)
        root.Add(text, 0, wx.ALL, 12)
        root.Add(row, 0, wx.ALIGN_CENTER)
        panel.SetSizer(root)

    def _close(self, choice: LargeFileChoice) -> None:
        self._choice = choice
        if choice == "abort":
            self.EndModal(wx.ID_CANCEL)
        else:
            self.EndModal(wx.ID_OK)

    def get_choice(self) -> LargeFileChoice:
        return self._choice


class AnalysisProgressDialog(wx.Dialog):
    def __init__(self, parent: wx.Window) -> None:
        super().__init__(
            parent,
            title="Анализ",
            size=(460, 260),
            style=wx.DEFAULT_DIALOG_STYLE | wx.STAY_ON_TOP,
        )
        self._cancel_event = None
        panel = wx.Panel(self)
        btn_cancel = wx.Button(panel, wx.ID_CANCEL, label="Отмена")

        root = wx.BoxSizer(wx.VERTICAL)
        _, self._gauge = add_labeled_control(
            root,
            panel,
            "Индикатор выполнения:",
            lambda p: wx.Gauge(p, range=1000),
        )
        self._gauge.SetValue(0)

        _, self._elapsed = add_labeled_control(
            root,
            panel,
            "Уже прошло:",
            lambda p: wx.StaticText(p, label="0 с"),
        )
        _, self._remaining = add_labeled_control(
            root,
            panel,
            "Осталось примерно:",
            lambda p: wx.StaticText(p, label="—"),
        )
        _, self._detail = add_labeled_control(
            root,
            panel,
            "Сейчас:",
            lambda p: wx.StaticText(p, label=""),
        )

        root.Add(btn_cancel, 0, wx.ALL | wx.ALIGN_CENTER, 8)
        panel.SetSizer(root)

        self.Bind(wx.EVT_BUTTON, self._on_cancel, id=wx.ID_CANCEL)

    def bind_cancel(self, event) -> None:
        self._cancel_event = event

    def _on_cancel(self, _event) -> None:
        if self._cancel_event is not None:
            self._cancel_event.set()
        self._detail.SetLabel("Останавливаю…")

    def update_progress(self, fraction: float, elapsed: float, remaining: float | None, detail: str) -> None:
        self._gauge.SetValue(int(max(0.0, min(1.0, fraction)) * 1000))
        self._elapsed.SetLabel(format_seconds_rough(elapsed))
        self._remaining.SetLabel(format_seconds_rough(remaining))
        self._detail.SetLabel(detail)


class ResultsDialog(wx.Dialog):
    def __init__(self, parent: wx.Window, result: AnalysisRunResult) -> None:
        super().__init__(parent, title="Результаты анализа", size=(720, 520))
        self._result = result
        panel = wx.Panel(self)
        root = wx.BoxSizer(wx.VERTICAL)

        if result.cancelled:
            root.Add(
                wx.StaticText(panel, label="Вы остановили анализ."),
                0,
                wx.ALL,
                8,
            )

        lbl_windows = wx.StaticText(panel, label="По окнам:")
        root.Add(lbl_windows, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        self._windows = ReportListCtrl(
            panel,
            columns=[
                ("Окно", 50),
                ("Байт", 70),
                ("Б/с", 70),
                ("Топ прот.", 70),
                ("Пакеты", 60),
                ("SYN", 45),
                ("Портов/ист.", 75),
                ("Ист./назн.", 70),
            ],
        )
        if result.windows:
            for i, w in enumerate(result.windows, start=1):
                top = max(w.by_protocol, key=w.by_protocol.get) if w.by_protocol else "—"
                s = w.security
                self._windows.append_row(
                    str(i),
                    str(w.total_bytes),
                    f"{w.bytes_per_second:.0f}",
                    top,
                    str(s.packet_count),
                    str(s.syn_count),
                    str(s.max_dst_ports_per_src),
                    str(s.max_sources_to_one_dst),
                )
        else:
            self._windows.append_row("—", "нет данных", "", "", "", "", "", "")
        root.Add(self._windows, 3, wx.ALL | wx.EXPAND, 8)

        lbl_alerts = wx.StaticText(panel, label="Сработавшие правила:")
        root.Add(lbl_alerts, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        if result.alerts:
            self._alerts = ReportListCtrl(
                panel,
                columns=[("Правило", 140), ("Сообщение", 480)],
            )
            for alert in result.alerts:
                self._alerts.append_row(alert.rule_name, alert.message)
            root.Add(self._alerts, 2, wx.ALL | wx.EXPAND, 8)
        else:
            root.Add(
                wx.StaticText(
                    panel,
                    label="Ничего не сработало — по выбранным порогам всё спокойно.",
                ),
                0,
                wx.ALL,
                8,
            )

        btn_graph = wx.Button(panel, label="Показать график")
        has_chart_data = bool(result.windows)
        btn_graph.Enable(has_chart_data)
        if has_chart_data:
            btn_graph.Bind(wx.EVT_BUTTON, self._on_show_chart)
        else:
            btn_graph.SetToolTip("Сначала нужны данные по окнам")
        btn_close = wx.Button(panel, wx.ID_CLOSE, "Закрыть")
        btn_close.Bind(wx.EVT_BUTTON, lambda _e: self.EndModal(wx.ID_CLOSE))
        row = wx.BoxSizer(wx.HORIZONTAL)
        row.Add(btn_graph, 0, wx.ALL, 4)
        row.Add(btn_close, 0, wx.ALL, 4)
        root.Add(row, 0, wx.ALIGN_CENTER | wx.BOTTOM, 8)
        panel.SetSizer(root)

    def _on_show_chart(self, _event) -> None:
        dlg = ChartDialog(self, self._result)
        dlg.ShowModal()
        dlg.Destroy()