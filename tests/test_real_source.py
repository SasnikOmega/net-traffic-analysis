import sys

import pytest

from traffic_monitor.sources.factory import SourceMode, resolve_traffic_source
from traffic_monitor.sources.psutil_counters import PsutilCounterTrafficSource
from traffic_monitor.sources.requirements import RequirementLevel, assess_real_source_requirements
from traffic_monitor.sources.simulated import SimulatedTrafficSource


def test_assess_real_requires_psutil(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "psutil":
            raise ImportError("no psutil")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    report = assess_real_source_requirements()
    assert report.can_use_real is False
    assert any(i.level == RequirementLevel.ERROR for i in report.errors)


def test_psutil_source_emits_deltas():
    state = {"eth0": (1000, 500)}

    def reader():
        return dict(state)

    source = PsutilCounterTrafficSource(counter_reader=reader)
    assert source.read_packets() == []

    state["eth0"] = (1600, 800)
    packets = source.read_packets()
    assert len(packets) == 2
    assert {p.direction: p.bytes_count for p in packets} == {"in": 600, "out": 300}
    assert packets[0].protocol == "eth0"


def test_resolve_default_is_simulated():
    res = resolve_traffic_source(prefer_real=False, interactive=False)
    assert isinstance(res.source, SimulatedTrafficSource)
    assert res.mode == SourceMode.SIMULATED
    assert res.fell_back_to_simulation is False


def test_resolve_real_auto_fallback_without_psutil(monkeypatch):
    import traffic_monitor.sources.factory as factory_mod
    from traffic_monitor.sources.requirements import RequirementIssue, RequirementsReport

    def fake_assess():
        return RequirementsReport(
            can_use_real=False,
            issues=[
                RequirementIssue(
                    RequirementLevel.ERROR,
                    "тест: psutil недоступен",
                )
            ],
        )

    monkeypatch.setattr(factory_mod, "assess_real_source_requirements", fake_assess)
    res = resolve_traffic_source(
        prefer_real=True,
        interactive=False,
        auto_fallback=True,
    )
    assert res.fell_back_to_simulation is True
    assert isinstance(res.source, SimulatedTrafficSource)


def test_resolve_real_uses_psutil_when_ok(monkeypatch):
    import traffic_monitor.sources.factory as factory_mod
    from traffic_monitor.sources.requirements import RequirementsReport

    monkeypatch.setattr(
        factory_mod,
        "assess_real_source_requirements",
        lambda: RequirementsReport(can_use_real=True, issues=[]),
    )
    res = resolve_traffic_source(prefer_real=True, interactive=False)
    assert isinstance(res.source, PsutilCounterTrafficSource)
    assert res.mode == SourceMode.REAL_COUNTERS


def test_prompt_fallback_exit():
    from traffic_monitor.sources import factory

    with pytest.raises(SystemExit):
        factory.prompt_fallback_or_exit(input_fn=lambda _: "q")