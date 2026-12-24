from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional, Tuple

from traffic_monitor.models import PacketDetails, TrafficPacket
from traffic_monitor.sources.base import TrafficSource
from traffic_monitor.sources.formats.packet_slice import PacketSlice, select_frames
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format
from traffic_monitor.sources.formats.pcap import (  # noqa: F401 — re-export assess
    assess_pcap_import_requirements,
    _guess_direction,
    _ip_to_str,
    _packet_from_frame,
)

__all__ = [
    "assess_pcap_import_requirements",
    "CaptureBatchReader",
    "CaptureFileTrafficSource",
    "summarize_capture_file",
    "PcapBatchReader",
    "PcapFileTrafficSource",
]


def _open_capture_reader(handle: BinaryIO, fmt: CaptureFormat):
    import dpkt

    if fmt == CaptureFormat.PCAP:
        return dpkt.pcap.Reader(handle)
    if fmt == CaptureFormat.PCAPNG:
        return dpkt.pcapng.Reader(handle)
    raise ValueError(f"неподдерживаемый формат: {fmt}")


def _iter_raw_frames(handle: BinaryIO, fmt: CaptureFormat) -> Iterator[Tuple[float, bytes]]:
    import dpkt

    reader = _open_capture_reader(handle, fmt)
    try:
        for ts, buf in reader:
            yield ts, buf
    except (dpkt.NeedData, ValueError) as exc:
        raise ValueError("ошибка чтения файла захвата") from exc


def probe_capture_io(path: Path, *, sample_seconds: float = 2.0) -> tuple[int, int, float]:
    """
    Линейная калибровка: читаем сырье кадры до sample_seconds или EOF.
    Возвращает (байт считано с диска, кадров, затраченное время).
    """
    if sample_seconds <= 0:
        raise ValueError("sample_seconds должен быть > 0")
    fmt = detect_capture_format(path)
    if fmt == CaptureFormat.UNKNOWN:
        raise ValueError(f"неизвестный формат: {path.name}")

    started = time.perf_counter()
    frames = 0
    with path.open("rb") as handle:
        raw = _iter_raw_frames(handle, fmt)
        while True:
            elapsed = time.perf_counter() - started
            if elapsed >= sample_seconds:
                break
            try:
                next(raw)
                frames += 1
            except StopIteration:
                break
        bytes_scanned = handle.tell()
    elapsed_total = time.perf_counter() - started
    return bytes_scanned, frames, elapsed_total


@dataclass
class CaptureBatchReader:
    """Потоковое чтение PCAP / PCAP-NG с опциональным срезом кадров."""

    path: Path
    batch_size: int = 500
    packet_slice: PacketSlice | None = None

    def __post_init__(self) -> None:
        if self.batch_size < 1:
            raise ValueError("batch_size должен быть >= 1")
        self._format = detect_capture_format(self.path)
        if self._format == CaptureFormat.UNKNOWN:
            raise ValueError(f"неизвестный формат файла: {self.path.name}")

    @property
    def capture_format(self) -> CaptureFormat:
        return self._format

    def iter_batches(self) -> Iterator[tuple[List[TrafficPacket], int, int]]:
        """Пакет, число кадров среза в пакете, позиция в файле (байт) после чтения."""
        stats = {"frames_seen": 0, "frames_selected": 0}
        with self.path.open("rb") as handle:
            raw = _iter_raw_frames(handle, self._format)
            batch: List[TrafficPacket] = []
            frames_in_batch = 0
            for _idx, ts, buf in select_frames(raw, self.packet_slice):
                stats["frames_seen"] = max(stats["frames_seen"], _idx + 1)
                stats["frames_selected"] += 1
                frames_in_batch += 1
                packet = _packet_from_frame(ts, buf)
                if packet is not None:
                    batch.append(packet)
                if len(batch) >= self.batch_size:
                    yield batch, frames_in_batch, handle.tell()
                    batch = []
                    frames_in_batch = 0
            if batch or frames_in_batch:
                yield batch, frames_in_batch, handle.tell()
        self._last_stats = stats

    def read_next_batch(self, state: Optional[_CaptureReadState]) -> tuple[List[TrafficPacket], _CaptureReadState]:
        if state is None:
            state = _CaptureReadState(self)
        return state.read_next()


class _CaptureReadState:
    def __init__(self, reader: CaptureBatchReader) -> None:
        self._reader = reader
        self._iterator = reader.iter_batches()
        self._exhausted = False
        self.frames_selected_total = 0
        self.bytes_read = 0

    def read_next(self) -> tuple[List[TrafficPacket], _CaptureReadState]:
        if self._exhausted:
            return [], self
        try:
            batch, frames_in_batch, file_pos = next(self._iterator)
            self.frames_selected_total += frames_in_batch
            self.bytes_read = file_pos
            return batch, self
        except StopIteration:
            self._exhausted = True
            return [], self


@dataclass
class CaptureSummary:
    path: Path
    capture_format: str
    slice_spec: str
    frames_in_file_scanned: int
    frames_selected: int
    parsed_packets: int
    skipped_unparsed: int
    total_bytes: int
    by_protocol: dict[str, int]
    time_start: float | None
    time_end: float | None
    notes: List[str] = field(default_factory=list)


def summarize_capture_file(
    path: Path,
    *,
    batch_size: int = 500,
    packet_slice: PacketSlice | None = None,
) -> CaptureSummary:
    reader = CaptureBatchReader(path=path, batch_size=batch_size, packet_slice=packet_slice)
    parsed = 0
    skipped = 0
    total_bytes = 0
    by_protocol: dict[str, int] = {}
    t_min: float | None = None
    t_max: float | None = None
    frames_selected = 0
    max_index = -1

    with path.open("rb") as handle:
        raw = _iter_raw_frames(handle, reader.capture_format)
        for index, ts, buf in select_frames(raw, packet_slice):
            frames_selected += 1
            max_index = max(max_index, index)
            packet = _packet_from_frame(ts, buf)
            if packet is None:
                skipped += 1
                continue
            parsed += 1
            total_bytes += packet.bytes_count
            by_protocol[packet.protocol] = by_protocol.get(packet.protocol, 0) + packet.bytes_count
            if packet.details and packet.details.timestamp is not None:
                ts_val = packet.details.timestamp
                t_min = ts_val if t_min is None else min(t_min, ts_val)
                t_max = ts_val if t_max is None else max(t_max, ts_val)

    ps = packet_slice or PacketSlice()
    notes: List[str] = []
    if skipped:
        notes.append(f"кадров без IPv4/IPv6: {skipped}")
    return CaptureSummary(
        path=path,
        capture_format=reader.capture_format.value,
        slice_spec=ps.as_display(),
        frames_in_file_scanned=max_index + 1 if max_index >= 0 else 0,
        frames_selected=frames_selected,
        parsed_packets=parsed,
        skipped_unparsed=skipped,
        total_bytes=total_bytes,
        by_protocol=by_protocol,
        time_start=t_min,
        time_end=t_max,
        notes=notes,
    )


class CaptureFileTrafficSource(TrafficSource):
    def __init__(
        self,
        path: Path,
        *,
        batch_size: int = 500,
        packet_slice: PacketSlice | None = None,
    ) -> None:
        self._reader = CaptureBatchReader(
            path=path, batch_size=batch_size, packet_slice=packet_slice
        )
        self._state: _CaptureReadState | None = None
        self.exhausted = False

    @property
    def path(self) -> Path:
        return self._reader.path

    @property
    def packet_slice(self) -> PacketSlice | None:
        return self._reader.packet_slice

    def selected_frame_budget(self) -> int | None:
        """Сколько кадров среза максимум обработать; None — весь файл (без stop в срезе)."""
        sl = self.packet_slice
        if sl is None:
            return None
        if sl.stop is None:
            return None
        return len(range(sl.start, sl.stop, sl.step))

    @property
    def frames_selected_total(self) -> int:
        if self._state is None:
            return 0
        return self._state.frames_selected_total

    @property
    def bytes_read_from_file(self) -> int:
        if self._state is None:
            return 0
        return self._state.bytes_read

    def read_packets(self) -> List[TrafficPacket]:
        packets, self._state = self._reader.read_next_batch(self._state)
        if self._state is not None and self._state._exhausted and not packets:
            self.exhausted = True
        return packets


# Совместимость со старыми именами
PcapBatchReader = CaptureBatchReader
PcapFileTrafficSource = CaptureFileTrafficSource


def summarize_pcap_file(path: Path, *, batch_size: int = 500, packet_slice: PacketSlice | None = None) -> dict:
    summary = summarize_capture_file(path, batch_size=batch_size, packet_slice=packet_slice)
    return {
        "total_packets": summary.parsed_packets,
        "total_bytes": summary.total_bytes,
        "by_protocol": summary.by_protocol,
        "time_start": summary.time_start,
        "time_end": summary.time_end,
        "frames_selected": summary.frames_selected,
        "skipped_unparsed": summary.skipped_unparsed,
        "capture_format": summary.capture_format,
        "slice": summary.slice_spec,
    }