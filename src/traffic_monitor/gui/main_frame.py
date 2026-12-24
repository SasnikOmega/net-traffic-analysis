from __future__ import annotations

import threading
from pathlib import Path
from typing import List, Optional

import wx

from traffic_monitor.config import MonitorSettings
from traffic_monitor.gui.dialogs import (
    AnalysisProgressDialog,
    LargeCaptureChoiceDialog,
    PrepareAnalysisDialog,
    ResultsDialog,
    SimulationConfigDialog,
)
from traffic_monitor.gui.source_resolve import resolve_real_counters_for_gui
from traffic_monitor.rules.presets import build_rules_for_presets
from traffic_monitor.session.analysis_runner import AnalysisRunConfig, run_analysis
from traffic_monitor.session.source_estimate import estimate_work_for_source
from traffic_monitor.sources.factory import SourceMode
from traffic_monitor.sources.formats.capture import CaptureFileTrafficSource
from traffic_monitor.sources.formats.large_file_policy import DEFAULT_MAX_ANALYSIS_SECONDS
from traffic_monitor.sources.formats.large_file_prompt import resolve_packet_slice_for_capture
from traffic_monitor.sources.simulated import SimulatedTrafficSource


class MainFrame(wx.Frame):
    def __init__(self) -> None:
        super().__init__(None, title="Мониторинг сетевого трафика", size=(520, 220))
        panel = wx.Panel(self)
        root = wx.BoxSizer(wx.VERTICAL)

        lbl = wx.StaticText(panel, label="Откуда брать трафик:")
        root.Add(lbl, 0, wx.ALL, 10)

        btn_sim = wx.Button(panel, label="Симуляция…")
        btn_real = wx.Button(panel, label="Счётчики ОС (psutil)…")
        btn_file = wx.Button(panel, label="Файл захвата (PCAP)…")
        btn_sim.Bind(wx.EVT_BUTTON, self._on_simulation)
        btn_real.Bind(wx.EVT_BUTTON, self._on_real)
        btn_file.Bind(wx.EVT_BUTTON, self._on_pcap)

        root.Add(btn_sim, 0, wx.ALL | wx.EXPAND, 6)
        root.Add(btn_real, 0, wx.ALL | wx.EXPAND, 6)
        root.Add(btn_file, 0, wx.ALL | wx.EXPAND, 6)
        panel.SetSizer(root)

    def _on_simulation(self, _event) -> None:
        dlg = SimulationConfigDialog(self)
        params = dlg.get_params()
        if params is None:
            return
        source = SimulatedTrafficSource(
            intensity_bytes=params.intensity_bytes,
            seed=params.seed,
            rich_details=params.rich_details,
        )
        self._start_flow(
            source,
            SourceMode.SIMULATED,
            f"Симуляция ({params.intensity_bytes} байт/цикл)",
            params.cycles,
            real_time=False,
        )

    def _on_real(self, _event) -> None:
        resolution = resolve_real_counters_for_gui(self)
        if resolution is None:
            return
        hint = (
            "Счётчики интерфейсов (psutil)"
            if not resolution.fell_back_to_simulation
            else "Симуляция вместо счётчиков"
        )
        self._start_flow(
            resolution.source,
            resolution.mode,
            hint,
            planned_cycles=5,
            real_time=resolution.mode == SourceMode.REAL_COUNTERS,
        )

    def _on_pcap(self, _event) -> None:
        with wx.FileDialog(
            self,
            "Выберите PCAP/PCAP-NG",
            wildcard="Захват (*.pcap;*.pcapng)|*.pcap;*.pcapng|Все|*.*",
            style=wx.FD_OPEN | wx.FD_FILE_MUST_EXIST,
        ) as fd:
            if fd.ShowModal() != wx.ID_OK:
                return
            path = Path(fd.GetPath())

        busy = wx.BusyInfo("Смотрю, как быстро читается файл…")
        try:

            def wx_choice(p: Path, estimate):
                choice_dlg = LargeCaptureChoiceDialog(self, p, estimate)
                if choice_dlg.ShowModal() != wx.ID_OK:
                    return "abort"
                return choice_dlg.get_choice()

            packet_slice = resolve_packet_slice_for_capture(
                path,
                None,
                max_analysis_seconds=DEFAULT_MAX_ANALYSIS_SECONDS,
                interactive=True,
                choice_provider=lambda p, e: wx_choice(p, e),
                err_stream=None,
            )
        except SystemExit:
            return
        except Exception as exc:
            wx.MessageBox(str(exc), "PCAP", wx.OK | wx.ICON_ERROR)
            return
        finally:
            del busy

        source = CaptureFileTrafficSource(path, batch_size=500, packet_slice=packet_slice)
        self._start_flow(
            source,
            SourceMode.PCAP_FILE,
            f"Файл {path.name}",
            planned_cycles=10_000,
            real_time=False,
        )

    def _start_flow(
        self,
        source,
        mode: SourceMode,
        source_hint: str,
        planned_cycles: int,
        *,
        real_time: bool,
    ) -> None:
        estimate = estimate_work_for_source(source, planned_cycles=planned_cycles)
        if estimate.estimated_total_seconds > DEFAULT_MAX_ANALYSIS_SECONDS:
            if (
                wx.MessageBox(
                    f"Похоже, анализ займёт около {estimate.estimated_total_seconds / 60:.1f} мин.\n"
                    "Всё равно запустить?",
                    "Долго ждать",
                    wx.YES_NO | wx.ICON_QUESTION,
                )
                != wx.YES
            ):
                return

        prep = PrepareAnalysisDialog(self, source_hint=source_hint)
        prep_params = prep.get_params()
        if prep_params is None:
            return

        try:
            rules = build_rules_for_presets(
                prep_params.preset_ids,
                bandwidth_bps_threshold=prep_params.bandwidth_threshold,
            )
        except ValueError as exc:
            wx.MessageBox(str(exc), "Пресеты", wx.OK | wx.ICON_ERROR)
            return

        settings = MonitorSettings(
            window_seconds=1.0,
            bytes_per_second_alert_threshold=prep_params.bandwidth_threshold,
        )
        config = AnalysisRunConfig(
            source=source,
            mode=mode,
            settings=settings,
            rules=rules,
            planned_cycles=planned_cycles,
            real_time_sleep=real_time,
        )

        progress_dlg = AnalysisProgressDialog(self)
        cancel_event = threading.Event()
        progress_dlg.bind_cancel(cancel_event)
        result_holder: List = []
        worker_error: List[BaseException] = []

        def worker() -> None:
            try:

                def on_progress(snap) -> None:
                    wx.CallAfter(
                        progress_dlg.update_progress,
                        snap.fraction,
                        snap.elapsed_seconds,
                        snap.remaining_seconds,
                        snap.detail,
                    )

                result_holder.append(
                    run_analysis(config, progress=on_progress, cancel_event=cancel_event)
                )
            except BaseException as exc:
                worker_error.append(exc)
            finally:
                wx.CallAfter(finish)

        def finish() -> None:
            if progress_dlg.IsShown():
                progress_dlg.EndModal(wx.ID_OK)
            if worker_error:
                wx.MessageBox(str(worker_error[0]), "Ошибка", wx.OK | wx.ICON_ERROR)
                return
            if not result_holder:
                return
            result = result_holder[0]
            ResultsDialog(self, result).ShowModal()
            result_holder.clear()

        threading.Thread(target=worker, daemon=True, name="analysis-worker").start()
        progress_dlg.ShowModal()
        progress_dlg.Destroy()
