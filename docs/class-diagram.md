# UML: диаграмма классов (черновик)

Синхронизировать с кодом в `src/traffic_monitor/` при изменениях.

```mermaid
classDiagram
    class TrafficPacket {
        +str protocol
        +int bytes_count
        +str direction
    }
    class TrafficWindow {
        +float started_at
        +float ended_at
        +int total_bytes
        +float bytes_per_second
        +dict by_protocol
    }
    class Alert {
        +str rule_name
        +str message
        +float metric_value
        +float threshold
    }

    class TrafficSource {
        <<abstract>>
        +read_packets() List~TrafficPacket~
    }
    class SimulatedTrafficSource
    class CallableTrafficSourceAdapter

    class TrafficAggregator {
        +add_packets(packets)
        +build_window() TrafficWindow
    }

    class ThresholdMetricStrategy {
        <<abstract>>
        +value(window) float
        +metric_name str
    }
    class BytesPerSecondStrategy
    class TotalBytesStrategy

    class ThresholdRule {
        +evaluate(window) Alert?
    }

    class AlertNotifier {
        +subscribe(listener)
        +notify(alert)
    }
    class CollectingAlertListener {
        +on_alert(alert)
    }

    class TrafficMonitor {
        +run_cycle() TrafficWindow
    }
    class MonitorSettings

    TrafficSource <|-- SimulatedTrafficSource
    TrafficSource <|-- CallableTrafficSourceAdapter
    ThresholdMetricStrategy <|-- BytesPerSecondStrategy
    ThresholdMetricStrategy <|-- TotalBytesStrategy

    TrafficMonitor --> TrafficSource
    TrafficMonitor --> TrafficAggregator
    TrafficMonitor --> ThresholdRule
    TrafficMonitor --> AlertNotifier
    TrafficMonitor --> MonitorSettings
    ThresholdRule --> ThresholdMetricStrategy
    ThresholdRule ..> Alert
    TrafficAggregator ..> TrafficWindow
    TrafficAggregator ..> TrafficPacket
    AlertNotifier ..> Alert
    CollectingAlertListener ..> AlertNotifier : subscribe
```

## Пояснение связей

- **TrafficMonitor** — единая точка входа в ядро (лёгкий фасад), не смешивает расчёт метрик и отправку уведомлений.
- **TrafficSource** изолирует способ получения данных; адаптер позволит подключить внешние API без изменения монитора.
- **Стратегия** выносит выбор метрики из правила; **Наблюдатель** выносит каналы доставки алертов.