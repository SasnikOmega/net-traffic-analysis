# Мониторинг сетевого трафика

Небольшое приложение для **сбора статистики по сетевому трафику**, проверки простых правил и вывода предупреждений. Данные можно взять из **симулятора**, из **счётчиков интерфейсов** (через `psutil`) или из файла **PCAP / PCAP-NG**. Захват «всех пакетов с провода» (Npcap, Scapy) сюда не входит — зато обычно хватает прав пользователя без администратора.

## Возможности

- **Источники** — симуляция, счётчики ОС (`--real`), импорт PCAP, свой адаптер поверх `TrafficSource`.
- **Окна наблюдения** — сколько байт прошло, байт/с, разбивка по протоколам.
- **Правила** — цепочка порогов, алерты, пауза между повторными сигналами (cooldown).
- **PCAP** — чтение файла пакетами (`dpkt`).
- **Наборы правил** — SYN/ICMP/UDP flood, скан портов, всплеск объёма и т.п. (`--preset`, см. `docs/attack-presets.md`).
- **Ядро** — `TrafficMonitor.run_cycle()`: один проход «источник → агрегат → правила».

## Требования

- Python **3.10+** (проверялось на 3.12).
- Для разработки: `pytest` (`requirements.txt`).

## Установка и тесты

```bash
cd net-traffic-analysis
python -m pip install -r requirements.txt
python -m pip install -r requirements-pcap.txt   # если нужен --pcap
python -m pytest
```

## Командная строка

Модуль лежит в `src/`. На Windows перед запуском:

```powershell
cd net-traffic-analysis
$env:PYTHONPATH = "src"
python -m traffic_monitor                 # симуляция
python -m pip install -r requirements-real.txt
python -m traffic_monitor --real          # счётчики интерфейсов; между циклами пауза 1 с
python -m traffic_monitor --real --auto-fallback
python -m traffic_monitor --pcap pcaps\example1.pcap --cycles 10
python -m traffic_monitor --pcap pcaps\BIG.pcap --pcap-slice 0:20000:1
python -m traffic_monitor --list-presets
python -m traffic_monitor.validation.capture_catalog
```

Если `--real` не работает, в интерактивном терминале будет предложена **симуляция** или выход (на выбор).

## Окно (wxPython)

```powershell
python -m pip install -r requirements-gui.txt
run_gui.cmd
```

Три кнопки на старте: симуляция, счётчики, PCAP. Дальше общий диалог с выбором правил и порогом, прогресс с оценкой времени и таблица результатов; при желании — **график** по окнам. Крупные PCAP — выбор: весь файл, урезанный срез или отмена.

## Структура каталога

```text
net-traffic-analysis/
  src/traffic_monitor/   # ядро и gui
  tests/
  docs/                  # UML, справка по пресетам
```

