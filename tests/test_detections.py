import os, sys, json, glob
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import detect                       # noqa: E402
import metrics                      # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABELS = json.load(open(os.path.join(ROOT, "dataset", "labels.json")))


def _fired(name):
    return detect.fired(detect.load(os.path.join(ROOT, "data", "logs", name)))


def test_every_log_is_labeled():
    files = {os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "data", "logs", "*.jsonl"))}
    assert files == set(LABELS), f"labels.json and data/logs/ disagree: {files ^ set(LABELS)}"


def test_each_sample_fires_exactly_its_label():
    for name, label in LABELS.items():
        fired = _fired(name)
        expected = set() if label == "benign" else {label}
        assert fired == expected, f"{name}: fired {fired}, expected {expected}"


def test_no_false_positives_on_benign():
    for name, label in LABELS.items():
        if label == "benign":
            assert _fired(name) == set(), f"{name} fired a rule"


def test_precision_recall_perfect_on_fixtures():
    for rule, s in metrics.per_rule_scores().items():
        assert s["precision"] == 1.0, f"{rule} precision {s}"
        assert s["recall"] == 1.0, f"{rule} recall {s}"
