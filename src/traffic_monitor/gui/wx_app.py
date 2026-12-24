from __future__ import annotations

import wx

from traffic_monitor.gui.main_frame import MainFrame


def main() -> int:
    app = wx.App()
    frame = MainFrame()
    frame.Show()
    app.MainLoop()
    return 0