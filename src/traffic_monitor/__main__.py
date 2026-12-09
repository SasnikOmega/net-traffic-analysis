"""Запуск: python -m traffic_monitor [--sim | --real]"""

from __future__ import annotations

import sys

from traffic_monitor.cli import run_demo


def main() -> None:
    raise SystemExit(run_demo())


if __name__ == "__main__":
    main()