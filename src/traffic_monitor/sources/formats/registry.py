from __future__ import annotations

from enum import Enum
from pathlib import Path


class CaptureFormat(str, Enum):
    PCAP = "pcap"
    UNKNOWN = "unknown"


_PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}


def detect_capture_format(path: Path) -> CaptureFormat:
    if not path.is_file():
        raise FileNotFoundError(f"файл не найден: {path}")
    with path.open("rb") as handle:
        header = handle.read(4)
    if header in _PCAP_MAGIC:
        return CaptureFormat.PCAP
    # PCAP-NG: 0x0A0D0D0A — пока без парсера
    if header == b"\x0a\x0d\x0d\x0a":
        return CaptureFormat.UNKNOWN
    return CaptureFormat.UNKNOWN