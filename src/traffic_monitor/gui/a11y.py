from __future__ import annotations

from typing import Callable, TypeVar

import wx

_W = TypeVar("_W", bound=wx.Window)


def apply_control_caption(control: wx.Window, caption: str) -> None:
    """Имя/подсказка на контроле и вложенных полях (SpinCtrlDouble → внутренний editor)."""
    if not caption:
        return
    if hasattr(control, "SetName"):
        control.SetName(caption)
    if hasattr(control, "SetToolTip"):
        control.SetToolTip(caption)
    for child in control.GetChildren():
        apply_control_caption(child, caption)


def add_labeled_control(
    sizer: wx.Sizer,
    panel: wx.Window,
    caption: str,
    make_control: Callable[[wx.Window], _W],
    *,
    proportion: int = 0,
    control_border: int = 8,
    caption_border: int = 8,
) -> tuple[wx.StaticText, _W]:
    """
    Подпись StaticText сразу перед контролом в sizer и в порядке дочерних HWND.
    Контрол создаётся через make_control(panel) уже после подписи.
    """
    label = wx.StaticText(panel, label=caption)
    sizer.Add(label, 0, wx.LEFT | wx.RIGHT | wx.TOP, caption_border)
    control = make_control(panel)
    sizer.Add(
        control,
        proportion,
        wx.LEFT | wx.RIGHT | wx.BOTTOM | wx.EXPAND,
        control_border,
    )
    apply_control_caption(control, caption)
    return label, control


def add_static_box_control(
    parent_sizer: wx.Sizer,
    panel: wx.Window,
    box_caption: str,
    make_control: Callable[[wx.Window], _W],
    *,
    proportion: int = 0,
    outer_border: int = 8,
) -> _W:
    """
    Рамка StaticBox с подписью — дополнительная группировка для NVDA
    (удобно после крупных списков, когда подпись StaticText «теряется»).
    """
    box = wx.StaticBox(panel, label=box_caption)
    box_sizer = wx.StaticBoxSizer(box, wx.VERTICAL)
    control = make_control(panel)
    box_sizer.Add(control, proportion, wx.ALL | wx.EXPAND, 6)
    parent_sizer.Add(box_sizer, proportion, wx.LEFT | wx.RIGHT | wx.BOTTOM | wx.EXPAND, outer_border)
    apply_control_caption(control, box_caption)
    return control