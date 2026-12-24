from __future__ import annotations

import wx


class ReportListCtrl(wx.ListCtrl):
    """Табличный список только для чтения; прокрутка — стандартная у ListCtrl."""

    def __init__(self, parent: wx.Window, *, columns: list[tuple[str, int]]) -> None:
        super().__init__(parent, style=wx.LC_REPORT | wx.LC_SINGLE_SEL)
        for col, (title, width) in enumerate(columns):
            self.InsertColumn(col, title, width=width)

    def append_row(self, *values: str) -> int:
        idx = self.InsertItem(self.GetItemCount(), values[0] if values else "")
        for col in range(1, len(values)):
            self.SetItem(idx, col, values[col])
        return idx