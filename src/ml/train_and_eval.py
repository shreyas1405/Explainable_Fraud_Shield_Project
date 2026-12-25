"""Train baseline models and compare them with the rule engine on the held-out test split.

py -m pip install -r requirements-ml.txt
py src/data/build_dataset.py
py src/ml/train_and_eval.py

Writes models/*.json, models/model_card.json and docs/BENCHMARK.md. Thresholds are chosen on the
validation split; the test split is only used for the final numbers.
"""
import hashlib
import json
import platform
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import MaxAbsScaler

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from data.build_dataset import SEED, SETS
from ml.features import combined_features, text_features, upi_features, voice_features
from ml.ml_model import LinearModel
from ml.risk_fusion import RiskFusionEngine
from ml.text_detector import SocialEngineeringDetector
from ml.upi_detector import UPIFraudDetector
from ml.voice_detector import VoicePhishingDetector

PARTS = ("upi", "voice", "text")
# Assumptions, not measurements. Change them and rerun to see another trade-off.
COST_FALSE_ALARM = 100      # rupees: a genuine payment, call or message is stopped and must be sorted out
COST_MISSED_SCAM = 10_000   # rupees: average loss when a scam goes through
REAL_SCAM_RATE = 0.01       # share of scams in live traffic; the test split has far more


def load(kind, split):
    return json.loads((ROOT / "data" / "splits" / f"{kind}_{split}.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- engines

class Rules:
    """The shipped rule engine, with user history taken from the training split."""

    def __init__(self, train):
        self.upi, self.voice, self.text = UPIFraudDetector(), VoicePhishingDetector(), SocialEngineeringDetector()
        self.upi.load_user_history([t for t in train["upi"] if not t["is_fraud"]])
        self.voice.load_user_history([c for c in train["voice"] if not c["is_fraud"]])

    def score(self, kind, event):
        if kind != "compound":
            return getattr(self, kind).predict(event)["risk_score"]
        results = {f"{p}_result": getattr(self, p).predict(event[p]) for p in PARTS if p in event}
        # A fresh engine per case: its memory works on wall-clock time, which replayed data does not have.
        return RiskFusionEngine().fuse(**results, event_context={"user_id": event["upi"]["sender_id"]})["fused_risk_score"]


class Featurizer:
    def __init__(self, rules):
        self.profiles, self.part_models = rules.upi.user_profiles, {}

    def __call__(self, kind, event):
        if kind == "upi":
            return upi_features(event, self.profiles.get(event["sender_id"]))
        if kind == "voice":
            return voice_features(event)
        if kind == "text":
            return text_features(event)
        return combined_features({p: self.part_models[p].logit(self(p, event[p])) for p in PARTS if p in event})


def train_models(rows, featurize, kind):
    feats = [featurize(kind, r) for r in rows]
    y = np.array([r["is_fraud"] for r in rows])
    seen = Counter(k for f in feats for k in f)
    keep = {k for k, n in seen.items() if n >= 5 or not k.startswith("w:")}
    vec, scale = DictVectorizer(), MaxAbsScaler()
    x = scale.fit_transform(vec.fit_transform([{k: v for k, v in f.items() if k in keep} for f in feats]))
    lr = LogisticRegression(max_iter=2000).fit(x, y)
    forest = RandomForestClassifier(200, min_samples_leaf=2, n_jobs=1, random_state=SEED).fit(x, y)
    # Fold the scaling into the weights so the exported model takes raw features.
    weights = {n: float(w) for n, w in zip(vec.get_feature_names_out(), lr.coef_[0] / scale.scale_) if w}
    spec = {"kind": kind, "bias": float(lr.intercept_[0]), "weights": weights}
    return spec, lambda fs, model=forest: model.predict_proba(scale.transform(vec.transform(fs)))[:, 1], \
        lambda fs: lr.predict_proba(scale.transform(vec.transform(fs)))[:, 1]


# ---------------------------------------------------------------- measurement

def cost_per_10k(y, flagged):
    """Expected rupees per 10,000 live events, reweighted from the test mix to REAL_SCAM_RATE."""
    missed, false_alarm = 1 - flagged[y].mean(), flagged[~y].mean()
    return 10_000 * (REAL_SCAM_RATE * missed * COST_MISSED_SCAM + (1 - REAL_SCAM_RATE) * false_alarm * COST_FALSE_ALARM)


def pick_threshold(y, scores):
    candidates = np.unique(np.concatenate([[0.0], (np.sort(scores)[1:] + np.sort(scores)[:-1]) / 2, [1.01]]))
    costs = [cost_per_10k(y, scores >= t) for t in candidates]
    best = np.flatnonzero(np.isclose(costs, min(costs)))
    return float(candidates[best[len(best) // 2]])  # the middle of the best range is the least fragile


def f1(y, flagged):
    tp = (flagged & y).sum()
    return float(2 * tp / max(flagged.sum() + y.sum(), 1))


def f1_interval(y, flagged, groups):
    """95% bootstrap interval. Whole templates are resampled, because rows from one template are near copies."""
    members = [np.flatnonzero(groups == g) for g in np.unique(groups)]
    rng, out = np.random.default_rng(SEED), []
    for _ in range(500):
        idx = np.concatenate([members[i] for i in rng.integers(0, len(members), len(members))])
        out.append(f1(y[idx], flagged[idx]))
    return [round(float(v), 3) for v in np.percentile(out, [2.5, 97.5])]


def measure(y, scores, threshold, rows, latencies):
    flagged = scores >= threshold
    tp, fp, fn, tn = (int(v.sum()) for v in (flagged & y, flagged & ~y, ~flagged & y, ~flagged & ~y))
    hard = np.array([r["hard"] for r in rows])
    groups = np.array([str(r.get("template") or r.get("transcript") or i) for i, r in enumerate(rows)])
    recall, alarm = tp / (tp + fn), fp / (fp + tn)
    rate = lambda mask: round(float(flagged[mask].mean()), 3) if mask.any() else None
    live = REAL_SCAM_RATE * recall + (1 - REAL_SCAM_RATE) * alarm
    return {
        "threshold": round(threshold, 4), "precision": round(tp / max(tp + fp, 1), 3), "recall": round(recall, 3),
        "f1": round(f1(y, flagged), 3), "f1_95ci": f1_interval(y, flagged, groups),
        "pr_auc": round(float(average_precision_score(y, scores)), 3), "roc_auc": round(float(roc_auc_score(y, scores)), 3),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}, "false_alarm_rate": round(alarm, 3),
        "precision_at_live_rate": round(REAL_SCAM_RATE * recall / live, 3) if live else 0.0,
        "cost_per_10k_rupees": round(cost_per_10k(y, flagged)),
        "recall_plain_scams": rate(y & ~hard), "recall_subtle_scams": rate(y & hard),
        "false_alarms_plain": rate(~y & ~hard), "false_alarms_lookalikes": rate(~y & hard),
        "latency_ms": {f"p{p}": round(float(np.percentile(latencies, p)), 3) for p in (50, 95, 99)},
    }


def timed(fn, events):
    scores, ms = [], []
    for e in events:
        start = time.perf_counter()
        scores.append(fn(e))
        ms.append((time.perf_counter() - start) * 1000)
    return np.array(scores), ms


def evaluate():
    train = {k: load(k, "train") for k in SETS}
    featurize = Featurizer(Rules(train))
    specs, results = {}, {}
    for kind in SETS:
        spec, forest, sk_lr = train_models(train[kind], featurize, kind)
        model = LinearModel({**spec, "threshold": 0.5})
        val, test = load(kind, "val"), load(kind, "test")
        yv, yt = (np.array([r["is_fraud"] for r in rows]) for rows in (val, test))
        rules_val, rules_test = Rules(train), Rules(train)

        engines = {
            "Rules": (lambda e: rules_val.score(kind, e), lambda e: rules_test.score(kind, e)),
            "Logistic regression": (lambda e: model.score(featurize(kind, e)),) * 2,
            "Random forest": (lambda e: forest([featurize(kind, e)])[0],) * 2,
        }
        results[kind] = {}
        for name, (on_val, on_test) in engines.items():
            if name == "Random forest":  # slow one row at a time, so score in bulk and time a sample
                sv, st = (forest([featurize(kind, e) for e in rows]) for rows in (val, test))
                _, ms = timed(on_test, test[:150])
            else:
                sv, _ = timed(on_val, val)
                st, ms = timed(on_test, test)
            threshold = pick_threshold(yv, sv)
            if name == "Rules":
                results[kind]["Rules, shipped 0.5"] = measure(yt, st, 0.5, test, ms)
                results[kind]["Rules, alert at 0.4"] = measure(yt, st, 0.4, test, ms)
                results[kind]["Rules, tuned"] = measure(yt, st, threshold, test, ms)
            else:
                results[kind][name] = measure(yt, st, threshold, test, ms)
            if name == "Logistic regression":
                spec["threshold"] = threshold
                drift = np.abs(st - sk_lr([featurize(kind, e) for e in test])).max()
                assert drift < 1e-9, f"exported {kind} model differs from scikit-learn by {drift}"
        specs[kind] = spec
        if kind in PARTS:
            featurize.part_models[kind] = model
    return specs, results


TITLES = {"upi": "UPI payments", "voice": "Calls", "text": "Messages", "compound": "Combined cases (fused engine)"}


def report(results):
    n = {k: load(k, "test") for k in SETS}
    out = ["# Benchmark: rule engine and trained models", "",
           "Generated by `py src/ml/train_and_eval.py`. Every number is from the held-out test split, on synthetic data.", "",
           "**How to read it.** The data was written for this project, so these numbers compare the engines with each other. "
           "They do not predict accuracy on real payments or calls. The models also learn habits of the generator that real "
           "scams would not share, which flatters them.", "",
           "- **Shipped 0.5** is where the API sets `is_fraud`. **Alert at 0.4** is where it first tells the user to be careful. "
           "**Tuned** is the same rule engine with a cutoff chosen on the validation split. "
           "The models' cutoffs are chosen the same way.",
           f"- **Cost** is the expected loss per 10,000 live events, assuming {REAL_SCAM_RATE:.0%} are scams, a missed scam costs "
           f"Rs {COST_MISSED_SCAM:,} and a false alarm costs Rs {COST_FALSE_ALARM}. These three figures are assumptions. "
           f"For scale, stopping nothing costs Rs {10_000 * REAL_SCAM_RATE * COST_MISSED_SCAM:,.0f} and stopping everything "
           f"Rs {10_000 * (1 - REAL_SCAM_RATE) * COST_FALSE_ALARM:,.0f}.",
           f"- **Live precision** is the share of alerts that would be real scams at that {REAL_SCAM_RATE:.0%} rate. The test split holds far more scams than live traffic, so plain precision looks better than it would be.",
           "- F1 ranges are 95% bootstrap intervals over whole message templates and call scripts.", ""]
    for kind, engines in results.items():
        rows = n[kind]
        out += [f"## {TITLES[kind]}", "", f"{len(rows)} test events, {sum(r['is_fraud'] for r in rows)} of them scams.", "",
                "| Engine | Precision | Recall | F1 (95% range) | PR-AUC | ROC-AUC | TP / FP / FN / TN | Live precision | Cost per 10k (Rs) |",
                "|---|---|---|---|---|---|---|---|---|"]
        for name, m in engines.items():
            c = m["confusion"]
            out.append(f"| {name} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} ({m['f1_95ci'][0]:.2f} to {m['f1_95ci'][1]:.2f}) "
                       f"| {m['pr_auc']:.2f} | {m['roc_auc']:.2f} | {c['tp']} / {c['fp']} / {c['fn']} / {c['tn']} "
                       f"| {m['precision_at_live_rate']:.0%} | {m['cost_per_10k_rupees']:,} |")
        out.append("")
    pct = lambda v: "n/a" if v is None else f"{v:.0%}"
    out += ["## Where each engine fails", "",
            "Subtle scams lack the usual signs: the victim pays from their own phone, or the call comes from an Indian number. "
            "Look-alikes are genuine events that resemble scams, such as a rent deposit to a new payee or a bank's real KYC reminder.", "",
            "| Set | Engine | Plain scams caught | Subtle scams caught | Plain genuine stopped | Look-alikes stopped |", "|---|---|---|---|---|---|"]
    for kind, engines in results.items():
        out += [f"| {TITLES[kind]} | {name} | {pct(m['recall_plain_scams'])} | {pct(m['recall_subtle_scams'])} "
                f"| {pct(m['false_alarms_plain'])} | {pct(m['false_alarms_lookalikes'])} |" for name, m in engines.items()]
    out += ["", "## Latency", "", f"Milliseconds per decision, one at a time, including feature extraction. {platform.processor()}, "
            f"Python {platform.python_version()}, other programs running.", "",
            "| Set | Engine | p50 | p95 | p99 |", "|---|---|---|---|---|"]
    for kind, engines in results.items():
        out += [f"| {TITLES[kind]} | {name.replace(', shipped 0.5', '')} | {m['latency_ms']['p50']:.3f} | {m['latency_ms']['p95']:.3f} | {m['latency_ms']['p99']:.3f} |"
                for name, m in engines.items() if name not in ("Rules, tuned", "Rules, alert at 0.4")]
    return "\n".join(out) + "\n"


def write_manifest(folder):
    """Hashes in sha256sum format. The API container checks its mounted models against the copy baked into the image."""
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(folder.glob("*.json"))]
    (folder / "models.sha256").write_bytes("".join(lines).encode())


def write_outputs(specs, results):
    folder = ROOT / "models"
    folder.mkdir(exist_ok=True)
    models = {}
    for kind, spec in specs.items():
        raw = json.dumps(spec, sort_keys=True).encode()
        (folder / f"{kind}.json").write_bytes(raw)
        models[kind] = {"file": f"{kind}.json", "sha256": hashlib.sha256(raw).hexdigest(), "features": len(spec["weights"])}
    card = {
        "name": "Fraud Shield baseline models",
        "type": "Logistic regression with weights as JSON. The random forest is a comparison only and is not saved.",
        "intended_use": "Benchmark against the rule engine, and a second opinion in API replies that never changes the action.",
        "training_data": "Synthetic, from src/data/build_dataset.py",
        "seed": SEED,
        "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__, "numpy": np.__version__},
        "models": models,
        "dataset_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ROOT / "data" / "splits").glob("*.json"))},
        "cost_assumptions": {"false_alarm_rupees": COST_FALSE_ALARM, "missed_scam_rupees": COST_MISSED_SCAM, "live_scam_rate": REAL_SCAM_RATE},
        "limits": ["Never tested on real events.", "The models learn some habits of the data generator.",
                   "The hash detects damage and careless edits, not an attacker who can also edit this file."],
        "test_results": results,
    }
    (folder / "model_card.json").write_bytes((json.dumps(card, indent=2) + "\n").encode())
    write_manifest(folder)
    (ROOT / "docs" / "BENCHMARK.md").write_text(report(results), encoding="utf-8")
    print("Wrote models/ and docs/BENCHMARK.md")


def main():
    specs, results = evaluate()
    write_outputs(specs, results)


if __name__ == "__main__":
    main()
