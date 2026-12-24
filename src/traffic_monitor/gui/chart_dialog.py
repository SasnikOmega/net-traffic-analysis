from __future__ import annotations

import wx
from matplotlib.backends.backend_wxagg import FigureCanvasWxAgg as FigureCanvas
from matplotlib.figure import Figure

from traffic_monitor.gui.a11y import add_labeled_control, apply_control_caption
from traffic_monitor.gui.checked_list_ctrl import CheckedListCtrl
from traffic_monitor.session.analysis_runner import AnalysisRunResult
from traffic_monitor.visualization.chart_data import (
    METRIC_DEFS,
    build_chart_series,
    build_chart_summary,
    default_metric_keys,
    window_axis_labels,
)


class ChartDialog(wx.Dialog):
    """Один график по окнам наблюдения; несколько метрик — нормированные ряды на общей шкале."""

    def __init__(self, parent: wx.Window, result: AnalysisRunResult) -> None:
        super().__init__(parent, title="График по окнам", size=(820, 620))
        self._result = result
        self._figure = Figure(figsize=(6.4, 3.2), dpi=100)
        self._canvas: FigureCanvas | None = None

        panel = wx.Panel(self)
        root = wx.BoxSizer(wx.VERTICAL)

        lbl_metrics = wx.StaticText(panel, label="Что рисовать:")
        root.Add(lbl_metrics, 0, wx.LEFT | wx.RIGHT | wx.TOP, 8)

        self._metric_list = CheckedListCtrl(
            panel,
            columns=(("Метрика", 220), ("Единица", 80)),
        )
        for md in METRIC_DEFS:
            idx = self._metric_list.append_row(md.key, md.label, md.unit)
            if md.key in default_metric_keys():
                self._metric_list.set_row_checked(idx)
        root.Add(self._metric_list, 0, wx.ALL | wx.EXPAND, 8)

        btn_refresh = wx.Button(panel, label="Обновить график")
        btn_refresh.Bind(wx.EVT_BUTTON, self._on_refresh)
        root.Add(btn_refresh, 0, wx.LEFT | wx.RIGHT, 8)

        def make_canvas(p: wx.Window) -> FigureCanvas:
            canvas = FigureCanvas(p, -1, self._figure)
            apply_control_caption(canvas, "График метрик по окнам наблюдения")
            self._canvas = canvas
            return canvas

        _, canvas = add_labeled_control(
            root,
            panel,
            "График (по горизонтали — номер окна):",
            make_canvas,
            proportion=1,
        )
        self._canvas = canvas

        self._summary = wx.StaticText(panel, label="")
        self._summary.Wrap(760)
        root.Add(self._summary, 0, wx.ALL | wx.EXPAND, 8)

        btn_close = wx.Button(panel, wx.ID_CLOSE, "Закрыть")
        btn_close.Bind(wx.EVT_BUTTON, lambda _e: self.EndModal(wx.ID_CLOSE))
        root.Add(btn_close, 0, wx.ALL | wx.ALIGN_CENTER, 8)

        panel.SetSizer(root)
        self._on_refresh(None)

    def _on_refresh(self, _event) -> None:
        if self._canvas is None:
            return
        keys = self._metric_list.checked_keys()
        if not keys:
            keys = default_metric_keys()

        windows = self._result.windows
        series = build_chart_series(windows, keys)
        labels = window_axis_labels(len(windows))

        self._figure.clear()
        ax = self._figure.add_subplot(111)
        if not series or not windows:
            ax.text(0.5, 0.5, "Нет данных", ha="center", va="center", transform=ax.transAxes)
            ax.set_axis_off()
        else:
            x = list(range(1, len(windows) + 1))
            for s in series:
                ax.plot(x, list(s.display_values), marker="o", linewidth=1.5, label=s.label)

            if self._result.alerts:
                peak = max(windows, key=lambda w: w.bytes_per_second)
                ax.axvline(
                    windows.index(peak) + 1,
                    color="C3",
                    linestyle="--",
                    alpha=0.4,
                    linewidth=1,
                    label="Пик байт/с (было срабатывание)",
                )

            ax.set_xlabel("Окно наблюдения")
            if len(series) > 1:
                ax.set_ylabel("В процентах от своего пика")
                ax.set_ylim(0, 105)
            else:
                ax.set_ylabel(series[0].unit)
            ax.set_xticks(x)
            ax.set_xticklabels(labels)
            ax.grid(True, alpha=0.3)
            ax.legend(loc="best", fontsize=8)

        self._figure.tight_layout()
        self._canvas.draw()
        self._summary.SetLabel(build_chart_summary(self._result, series))

    def Destroy(self) -> bool:
        self._figure.clf()
        return super().Destroy()