from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, Optional, Tuple


@dataclass(frozen=True)
class PacketSlice:
    """
    Срез по индексу кадра в файле захвата (0-based), как у slice в Python.
    start включительно, stop исключительно, step > 0.
    Отрицательные индексы не поддерживаются при потоковом чтении.
    """

    start: int = 0
    stop: Optional[int] = None
    step: int = 1

    def __post_init__(self) -> None:
        if self.start < 0:
            raise ValueError("start не может быть отрицательным при потоковом чтении")
        if self.stop is not None and self.stop < 0:
            raise ValueError("stop не может быть отрицательным")
        if self.step <= 0:
            raise ValueError("step должен быть > 0")
        if self.stop is not None and self.stop < self.start:
            raise ValueError("stop не может быть меньше start")

    @classmethod
    def parse(cls, spec: str) -> PacketSlice:
        """
        Строка в стиле slice: «start:stop:step», «start:stop», «start», «:stop», «::step».
        Пустая строка — весь файл.
        """
        text = spec.strip()
        if not text:
            return cls()
        parts = text.split(":")
        if len(parts) > 3:
            raise ValueError(f"неверный срез: {spec!r}")

        while len(parts) < 3:
            parts.append("")

        def _parse_int(part: str, *, field: str) -> Optional[int]:
            if part == "":
                return None
            try:
                value = int(part, 10)
            except ValueError as exc:
                raise ValueError(f"неверное число в {field} среза: {part!r}") from exc
            return value

        start_p = _parse_int(parts[0], field="start")
        stop_p = _parse_int(parts[1], field="stop")
        step_p = _parse_int(parts[2], field="step")

        return cls(
            start=0 if start_p is None else start_p,
            stop=stop_p,
            step=1 if step_p is None else step_p,
        )

    @classmethod
    def from_slice(cls, item: slice) -> PacketSlice:
        if item.step is not None and item.step <= 0:
            raise ValueError("step должен быть > 0")
        if item.step is not None and item.step < 0:
            raise ValueError("отрицательный step не поддерживается при потоковом чтении")
        start = 0 if item.start is None else item.start
        if start < 0:
            raise ValueError("отрицательный start не поддерживается при потоковом чтении")
        stop = item.stop
        if stop is not None and stop < 0:
            raise ValueError("отрицательный stop не поддерживается при потоковом чтении")
        step = 1 if item.step is None else item.step
        return cls(start=start, stop=stop, step=step)

    def as_display(self) -> str:
        stop = "" if self.stop is None else str(self.stop)
        return f"{self.start}:{stop}:{self.step}"


def iter_frame_indices(
    packet_slice: PacketSlice | None,
) -> Iterator[int]:
    """Индексы кадров, которые нужно обработать (без чтения файла — бесконечно до stop)."""
    ps = packet_slice or PacketSlice()
    index = ps.start
    while ps.stop is None or index < ps.stop:
        yield index
        index += ps.step


def select_frames(
    frames: Iterator[Tuple[float, bytes]],
    packet_slice: PacketSlice | None,
) -> Iterator[Tuple[int, float, bytes]]:
    """
    Из потока кадров (ts, buf) выбирает те, что попадают в срез.
    Возвращает (index, ts, buf).
    """
    ps = packet_slice or PacketSlice()
    for index, (ts, buf) in enumerate(frames):
        if index < ps.start:
            continue
        if ps.stop is not None and index >= ps.stop:
            break
        if (index - ps.start) % ps.step == 0:
            yield index, ts, buf