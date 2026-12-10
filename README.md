# Мониторинг сетевого трафика (тема 4)

Учебный прототип **ядра** системы мониторинга и анализа сетевого трафика. Задача — показать архитектуру на ООП и шаблонах проектирования: отдельные источники данных, агрегация, правила, алерты. Полноценный захват пакетов (Scapy/Npcap) **пока не реализован**. Есть **симуляция** (по умолчанию) и дополнительно **`--real`**: счётчики интерфейсов через `psutil` без прав администратора в типичном случае.

## Что умеет сейчас

1. **Источники данных** — симулятор (`--sim`, по умолчанию), реальные счётчики ОС (`--real` после проверки требований), адаптер для своих поставщиков.
2. **Агрегация** — объём за окно, байт/с, разбивка по протоколам (упрощённо).
3. **Правила и алерты** — цепочка правил, пороги, подавление повторов алертов (cooldown).
4. **PCAP** — офлайн PCAP / PCAP-NG батчами (`--pcap`, `dpkt`).
5. **Пресеты атак** — эвристики SYN/ICMP/UDP flood, scan, fan-in (`--preset`, `--list-presets`); см. `docs/attack-presets.md`.
6. **API ядра** — класс `TrafficMonitor`: один вызов `run_cycle()` = опрос → агрегация → проверка правил.

## Требования

- Python **3.10+** (проверено на 3.12).
- Зависимости для разработки: `pytest` (см. `requirements.txt`).

## Установка и тесты

```bash
cd final_project
python -m pip install -r requirements.txt
python -m pip install -r requirements-pcap.txt   # опционально, для --pcap
python -m pytest
```

## Демо из командной строки

```bash
cd final_project
python -m traffic_monitor
```

(модуль лежит в `src/`; `pyproject.toml` настраивает путь для pytest, для запуска модуля укажите `PYTHONPATH=src` на Linux/macOS или на Windows:)

```powershell
cd final_project
$env:PYTHONPATH = "src"
python -m traffic_monitor              # симуляция (по умолчанию)
python -m pip install -r requirements-real.txt
python -m traffic_monitor --real       # счётчики интерфейсов; между циклами — пауза 1 с
python -m traffic_monitor --real --auto-fallback   # при ошибке сразу симуляция
python -m traffic_monitor --pcap pcaps\10.0.0.40.dradis.heartbleed.pcap --cycles 10
python -m traffic_monitor --pcap pcaps\BIG.pcap --pcap-slice 0:20000:1
python -m traffic_monitor.validation.capture_catalog
```

При критической ошибке `--real` в интерактивном терминале предложит **симуляцию (fallback)** или **выход**.

## Структура

```text
final_project/
  src/traffic_monitor/   # ядро
  tests/                 # pytest
  docs/                  # черновики ТЗ и UML
  architecture-journal.md
```

GUI (wxPython) пока **не реализован** — по плану тонкая оболочка поверх `TrafficMonitor`.

## Документация для отчёта

- Черновик ТЗ и архитектуры: `docs/tz-architecture.md`
- Диаграмма классов (Mermaid): `docs/class-diagram.md`
- Журнал решений: `architecture-journal.md`
- Промежуточный review: `docs/mid-review.md`