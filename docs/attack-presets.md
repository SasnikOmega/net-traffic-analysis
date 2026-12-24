# Наборы правил (пресеты)

Это **не** промышленный IDS: простые пороги по метрикам окна, по мотивам типичных картин (SYN flood, заливка канала, скан портов и т.д.). Пороги можно подкрутить через `--threshold` и код.

| Пресет | Метрика | Порог по умолчанию | Зачем |
|--------|---------|-------------------|--------|
| `bandwidth_flood` | bytes_per_second | 300000 (или `--threshold`) | Заливка канала |
| `packet_flood` | packets_per_second | 400 | Лавина пакетов |
| `syn_flood` | syn_count, syn_per_second | 25 / 15 | TCP SYN flood |
| `icmp_flood` | icmp_count | 20 | Ping flood |
| `udp_flood` | udp_packet_count | 40 | UDP flood |
| `port_scan` | max_dst_ports_per_src | 10 | Много портов с одного IP |
| `fan_in_ddos` | max_sources_to_one_dst | 15 | Много источников на один адрес |
| `common_attacks` / `all` | всё выше | как в таблице | Один раз включить всё |

**CLI**

```text
python -m traffic_monitor --list-presets
python -m traffic_monitor --scenario syn_flood --preset syn
python -m traffic_monitor --pcap pcaps\....pcap --preset common --threshold 200000
```

**Нюансы:** на счётчиках psutil без разбора пакетов SYN/scan не посчитать — нужен PCAP или сценарий. Пороги зависят от размера **окна/батча**. Позже можно вынести в YAML.

**В окне:** те же пресеты из `PRESET_CATALOG`, галочками перед анализом.