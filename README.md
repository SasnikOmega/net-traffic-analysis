# Мониторинг сетевого трафика (тема 4)

Учебный прототип **ядра** системы мониторинга и анализа сетевого трафика. Задача — показать архитектуру на ООП и шаблонах проектирования: отдельные источники данных, агрегация, правила, алерты. Полноценный захват пакетов с правами администратора в прототип не входит; для демо используется **симулированный поток** и адаптер под другие форматы.

## Что умеет сейчас

1. **Источник данных** — `SimulatedTrafficSource` (демо без захвата) и `CallableTrafficSourceAdapter` для подключения своих поставщиков пакетов.
2. **Агрегация** — объём за окно, байт/с, разбивка по протоколам (упрощённо).
3. **Правила и алерты** — порог по метрике (по умолчанию байт/с), оповещение подписчиков.
4. **API ядра** — класс `TrafficMonitor`: один вызов `run_cycle()` = опрос → агрегация → проверка правил.

## Требования

- Python **3.10+** (проверено на 3.12).
- Зависимости для разработки: `pytest` (см. `requirements.txt`).

## Установка и тесты

```bash
cd final_project
python -m pip install -r requirements.txt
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
python -m traffic_monitor
```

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