from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Sequence

from traffic_monitor.sources.formats.capture import CaptureSummary, summarize_capture_file
from traffic_monitor.sources.formats.packet_slice import PacketSlice
from traffic_monitor.sources.formats.registry import CaptureFormat, detect_capture_format

LARGE_CAPTURE_BYTES = 50 * 1024 * 1024
_LARGE_SLICE = PacketSlice(start=0, stop=20_000, step=1)
_SAMPLE_SLICE = PacketSlice(start=0, stop=5_000, step=5)


def default_slice_for_file(path: Path) -> PacketSlice | None:
    size = path.stat().st_size
    if size >= LARGE_CAPTURE_BYTES:
        return _LARGE_SLICE
    if size >= 10 * 1024 * 1024:
        return _SAMPLE_SLICE
    return None


def run_capture_catalog(
    pcaps_dir: Path,
    *,
    files: Iterable[Path] | None = None,
    slice_by_size: bool = True,
) -> List[CaptureSummary]:
    if files is None:
        paths = sorted(p for p in pcaps_dir.iterdir() if p.is_file())
    else:
        paths = sorted(files)

    results: List[CaptureSummary] = []
    for path in paths:
        fmt = detect_capture_format(path)
        notes: list[str] = []
        if fmt == CaptureFormat.UNKNOWN:
            results.append(
                CaptureSummary(
                    path=path,
                    capture_format="unknown",
                    slice_spec="—",
                    frames_in_file_scanned=0,
                    frames_selected=0,
                    parsed_packets=0,
                    skipped_unparsed=0,
                    total_bytes=0,
                    by_protocol={},
                    time_start=None,
                    time_end=None,
                    notes=["неподдерживаемый формат"],
                )
            )
            continue

        packet_slice = default_slice_for_file(path) if slice_by_size else None
        if packet_slice is not None:
            notes.append(f"авто-срез для большого файла: {packet_slice.as_display()}")

        summary = summarize_capture_file(path, packet_slice=packet_slice)
        summary.notes.extend(notes)
        results.append(summary)
    return results


def _format_summary_table(summaries: Sequence[CaptureSummary]) -> str:
    lines = [
        "# Валидация каталога PCAP / PCAP-NG",
        "",
        "Автогенерация `traffic_monitor.validation.capture_catalog`. "
        "Срез задаётся для файлов >10 МБ (пример) и >50 МБ (первые 20k кадров). "
        "Сверяйте с известным контекстом дампа вручную.",
        "",
        "| Файл | Формат | Срез | Кадров (до max индекса) | Выбрано | Распознано IP | Байт | Топ протокол | Заметки |",
        "|------|--------|------|-------------------------|---------|---------------|------|--------------|---------|",
    ]
    for item in summaries:
        top = "—"
        if item.by_protocol:
            top = max(item.by_protocol, key=item.by_protocol.get)
        notes = "; ".join(item.notes) if item.notes else "—"
        lines.append(
            f"| `{item.path.name}` | {item.capture_format} | `{item.slice_spec}` | "
            f"{item.frames_in_file_scanned} | {item.frames_selected} | {item.parsed_packets} | "
            f"{item.total_bytes} | {top} | {notes} |"
        )
    lines.extend(
        [
            "",
            "## Как перепроверить",
            "",
            "```powershell",
            "cd final_project",
            "$env:PYTHONPATH = \"src\"",
            "python -m traffic_monitor.validation.capture_catalog",
            "```",
            "",
            "Точечный срез: в коде/tests `PacketSlice.parse(\"0:1000:10\")` или `PacketSlice(0, 1000, 10)`.",
        ]
    )
    return "\n".join(lines) + "\n"


def write_validation_report(summaries: Sequence[CaptureSummary], output: Path) -> None:
    output.write_text(_format_summary_table(summaries), encoding="utf-8")


def main() -> None:
    base = Path(__file__).resolve().parents[3]
    pcaps = base / "pcaps"
    out = base / "docs" / "pcap-validation.md"
    summaries = run_capture_catalog(pcaps)
    write_validation_report(summaries, out)
    print(f"Записано: {out} ({len(summaries)} файлов)")


if __name__ == "__main__":
    main()