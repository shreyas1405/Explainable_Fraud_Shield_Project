"""Release gate: the saved models and the rules must stay as good as they were when released.

The floors live here and not in the model card, because retraining rewrites the card.
"""
import json

import pytest

pytest.importorskip("sklearn")
from data import build_dataset
from ml.ml_model import MODEL_DIR, load_model
from ml.train_and_eval import Featurizer, Rules

# lowest accepted F1 on the test split: (rules at 0.5, logistic regression)
FLOORS = {"upi": (0.27, 0.78), "voice": (0.47, 0.87), "text": (0.70, 0.72), "compound": (0.45, 0.92)}


@pytest.fixture(scope="module")
def measured():
    dataset = build_dataset.build()
    train = {k: s["train"] for k, s in dataset.items()}
    featurize = Featurizer(Rules(train))
    models = {k: load_model(k) for k in FLOORS}
    featurize.part_models = models
    return {kind: (f1(rows, [rules.score(kind, r) >= 0.5 for r in rows]),
                   f1(rows, [models[kind].score(featurize(kind, r)) >= models[kind].threshold for r in rows]))
            for kind, rows, rules in ((k, dataset[k]["test"], Rules(train)) for k in FLOORS)}


def f1(rows, flagged):
    hits = sum(f and r["is_fraud"] for f, r in zip(flagged, rows))
    return 2 * hits / (sum(flagged) + sum(r["is_fraud"] for r in rows))


@pytest.mark.parametrize("kind", FLOORS)
def test_no_model_or_rule_got_worse(measured, kind):
    assert measured[kind][0] >= FLOORS[kind][0], "rules got worse"
    assert measured[kind][1] >= FLOORS[kind][1], "model got worse"


@pytest.mark.parametrize("kind", FLOORS)
def test_the_model_card_tells_the_truth(measured, kind):
    card = json.loads((MODEL_DIR / "model_card.json").read_text("utf-8"))["test_results"][kind]
    assert card["Rules, shipped 0.5"]["f1"] == pytest.approx(measured[kind][0], abs=0.001)
    assert card["Logistic regression"]["f1"] == pytest.approx(measured[kind][1], abs=0.001)
