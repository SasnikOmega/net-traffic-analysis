from __future__ import annotations


def format_seconds_rough(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    if seconds <= 0:
        return "0 с"
    if seconds < 1.0:
        return "< 1 с"
    if seconds < 60.0:
        return f"{seconds:.0f} с"
    if seconds < 3600.0:
        minutes = int(seconds // 60)
        sec = int(seconds % 60)
        return f"{minutes} мин {sec} с"
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    return f"{hours} ч {minutes} мин"