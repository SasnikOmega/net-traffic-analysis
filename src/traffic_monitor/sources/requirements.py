from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List


class RequirementLevel(str, Enum):
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class RequirementIssue:
    level: RequirementLevel
    message: str


@dataclass
class RequirementsReport:
    can_use_real: bool
    issues: List[RequirementIssue] = field(default_factory=list)

    @property
    def errors(self) -> List[RequirementIssue]:
        return [i for i in self.issues if i.level == RequirementLevel.ERROR]

    @property
    def warnings(self) -> List[RequirementIssue]:
        return [i for i in self.issues if i.level == RequirementLevel.WARNING]


def _is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _npcap_likely_installed() -> bool:
    if sys.platform != "win32":
        return True
    candidates = [
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Npcap",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Npcap",
    ]
    return any(p.is_dir() for p in candidates)


def assess_real_source_requirements() -> RequirementsReport:
    """
    Проверка перед режимом --real.
    Критично только то, без чего не работают счётчики интерфейсов (psutil).
    Scapy/Npcap/админ — предупреждения (захват пакетов пока не реализован).
    """
    issues: List[RequirementIssue] = []

    try:
        import psutil  # noqa: F401
    except ImportError:
        issues.append(
            RequirementIssue(
                RequirementLevel.ERROR,
                "Пакет psutil не установлен. Для --real выполните: pip install psutil",
            )
        )
        return RequirementsReport(can_use_real=False, issues=issues)

    try:
        import psutil

        counters = psutil.net_io_counters(pernic=True)
        if not counters:
            issues.append(
                RequirementIssue(
                    RequirementLevel.WARNING,
                    "psutil не вернул счётчики по интерфейсам — будут использованы суммарные счётчики.",
                )
            )
    except Exception as exc:
        issues.append(
            RequirementIssue(
                RequirementLevel.ERROR,
                f"Не удалось прочитать сетевые счётчики ОС: {exc}",
            )
        )
        return RequirementsReport(can_use_real=False, issues=issues)

    try:
        import scapy  # noqa: F401
    except ImportError:
        issues.append(
            RequirementIssue(
                RequirementLevel.WARNING,
                "Scapy не установлен: захват отдельных пакетов недоступен; "
                "режим --real использует только счётчики интерфейсов через psutil.",
            )
        )

    if sys.platform == "win32" and not _npcap_likely_installed():
        issues.append(
            RequirementIssue(
                RequirementLevel.WARNING,
                "Npcap не обнаружен в типичных путях: для будущего захвата пакетов "
                "понадобится установка Npcap (сейчас не требуется для счётчиков).",
            )
        )

    if sys.platform == "win32" and not _is_windows_admin():
        issues.append(
            RequirementIssue(
                RequirementLevel.WARNING,
                "Процесс без прав администратора: счётчики интерфейсов обычно доступны; "
                "захват пакетов может быть ограничен политикой организации.",
            )
        )

    return RequirementsReport(can_use_real=True, issues=issues)