import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import behavioral as bh  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = os.path.join(ROOT, "data", "behavioral", "baseline_normal.jsonl")
ANOM = os.path.join(ROOT, "data", "behavioral", "sample_behavioral_anomaly.jsonl")


def test_baseline_conforms_to_itself():
    base = bh.learn_write_targets(bh.load(BASE))
    assert bh.novel_writes(base, bh.load(BASE)) == []


def test_anomaly_flags_novel_write_only():
    base = bh.learn_write_targets(bh.load(BASE))
    novel = bh.novel_writes(base, bh.load(ANOM))
    assert len(novel) == 1
    assert int(bh._get(novel[0], "modbus.address")) == 8
