import pytest

from traffic_monitor.sources.formats.packet_slice import PacketSlice, select_frames


def test_parse_empty_slice():
    assert PacketSlice.parse("") == PacketSlice()


def test_parse_start_stop_step():
    assert PacketSlice.parse("10:20:2") == PacketSlice(10, 20, 2)


def test_parse_stop_only():
    ps = PacketSlice.parse(":100")
    assert ps.start == 0 and ps.stop == 100 and ps.step == 1


def test_invalid_step_zero():
    with pytest.raises(ValueError):
        PacketSlice(0, 10, 0)


def test_invalid_stop_before_start():
    with pytest.raises(ValueError):
        PacketSlice(10, 5, 1)


def test_select_frames_slice():
    frames = [(float(i), bytes([i])) for i in range(10)]
    selected = list(select_frames(iter(frames), PacketSlice(2, 8, 3)))
    assert [idx for idx, _ts, _buf in selected] == [2, 5]
    assert selected[0][2] == bytes([2])


def test_select_frames_empty_range():
    frames = [(0.0, b"x")] * 3
    assert list(select_frames(iter(frames), PacketSlice(0, 0, 1))) == []


def test_from_python_slice():
    assert PacketSlice.from_slice(slice(1, 4, 2)) == PacketSlice(1, 4, 2)