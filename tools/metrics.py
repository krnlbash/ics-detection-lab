"""Compute per-rule precision/recall of the detection logic over the labeled
dataset. A sample is positive for rule R if labels.json marks it as R; the rule
should fire on exactly its own positives and nothing else.
"""
import json, os, glob
import detect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def labeled_samples():
    labels = json.load(open(os.path.join(ROOT, "dataset", "labels.json")))
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "data", "logs", "*.jsonl"))):
        name = os.path.basename(path)
        if name in labels:
            out.append((name, labels[name], detect.fired(detect.load(path))))
    return out


def per_rule_scores():
    samples = labeled_samples()
    scores = {}
    for rule in detect.RULES:
        tp = sum(1 for _, lab, fired in samples if lab == rule and rule in fired)
        fp = sum(1 for _, lab, fired in samples if lab != rule and rule in fired)
        fn = sum(1 for _, lab, fired in samples if lab == rule and rule not in fired)
        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        scores[rule] = dict(tp=tp, fp=fp, fn=fn, precision=precision, recall=recall)
    return scores
