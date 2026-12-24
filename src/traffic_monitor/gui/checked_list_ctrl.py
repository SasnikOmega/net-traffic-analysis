from __future__ import annotations

from typing import List, Sequence

import wx


class CheckedListCtrl(wx.ListCtrl):
    """
    Список с флажками: ListCtrl + EnableCheckBoxes (не CheckListBox).
    Использовать для любого мультивыбора в GUI проекта.
    """

    def __init__(
        self,
        parent: wx.Window,
        *,
        columns: Sequence[tuple[str, int]],
        id: int = wx.ID_ANY,
    ) -> None:
        super().__init__(parent, id, style=wx.LC_REPORT | wx.LC_SINGLE_SEL)
        self.EnableCheckBoxes(True)
        self._keys: List[str] = []
        for col, (title, width) in enumerate(columns):
            self.InsertColumn(col, title, width=width)

    def append_row(self, key: str, *columns: str) -> int:
        idx = self.InsertItem(self.GetItemCount(), columns[0] if columns else "")
        for col in range(1, len(columns)):
            self.SetItem(idx, col, columns[col])
        self._keys.append(key)
        return idx

    def set_row_checked(self, index: int, *, checked: bool = True) -> None:
        self.CheckItem(index, checked)

    def checked_keys(self) -> List[str]:
        return [self._keys[i] for i in range(self.GetItemCount()) if self.IsItemChecked(i)]