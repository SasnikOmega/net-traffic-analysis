from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Sequence

from traffic_monitor.models import Alert, TrafficWindow
from traffic_monitor.rules.base import TrafficRule


class RuleChainLink(ABC):
    """
    Поведенческий паттерн «Цепочка обязанностей»:
    звено проверяет условие и передаёт окно следующему звену.
    """

    def __init__(self) -> None:
        self._next: RuleChainLink | None = None

    def set_next(self, link: RuleChainLink) -> RuleChainLink:
        self._next = link
        return link

    def handle(self, window: TrafficWindow) -> List[Alert]:
        alerts: List[Alert] = []
        alert = self._evaluate(window)
        if alert is not None:
            alerts.append(alert)
        if self._next is not None:
            alerts.extend(self._next.handle(window))
        return alerts

    @abstractmethod
    def _evaluate(self, window: TrafficWindow) -> Alert | None:
        pass


class ThresholdRuleLink(RuleChainLink):
    def __init__(self, rule: TrafficRule) -> None:
        super().__init__()
        self._rule = rule

    def _evaluate(self, window: TrafficWindow) -> Alert | None:
        return self._rule.evaluate(window)


class RuleChain:
    """Сборка цепочки из упорядоченного списка правил."""

    def __init__(self, rules: Sequence[TrafficRule]) -> None:
        self._head: RuleChainLink | None = None
        if rules:
            self._head = ThresholdRuleLink(rules[0])
            current = self._head
            for rule in rules[1:]:
                link = ThresholdRuleLink(rule)
                current.set_next(link)
                current = link

    def evaluate(self, window: TrafficWindow) -> List[Alert]:
        if self._head is None:
            return []
        return self._head.handle(window)