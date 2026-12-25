import json
import shutil

import pytest

from data import build_dataset
from ml import ml_model
from ml.features import text_features, upi_features, voice_features, words
from ml.ml_model import LinearModel, load_model


@pytest.fixture(scope="module")
def dataset():
    return build_dataset.build()


def test_dataset_size_and_split(dataset):
    assert {k: sum(len(rows) for rows in s.values()) for k, s in dataset.items()} == {
        "upi": 5000, "voice": 2000, "text": 5000, "compound": 1000}
    for kind, (total, fraud, *_ ) in build_dataset.SETS.items():
        for split, share in build_dataset.SPLITS.items():
            rows = dataset[kind][split]
            assert len(rows) == round(total * share)
            assert sum(r["is_fraud"] for r in rows) / len(rows) == pytest.approx(fraud, abs=0.002)


def test_dataset_is_deterministic(dataset):
    again = build_dataset.build()
    assert all(build_dataset.to_bytes(dataset[k][s]) == build_dataset.to_bytes(again[k][s])
               for k in dataset for s in dataset[k])


def test_no_wording_is_shared_between_splits(dataset):
    def wording(split):
        messages = dataset["text"][split] + [c["text"] for c in dataset["compound"][split] if "text" in c]
        calls = dataset["voice"][split] + [c["voice"] for c in dataset["compound"][split] if "voice" in c]
        return {m["template"] for m in messages} | {c["transcript"] for c in calls if c["transcript"]}
    train, val, test = map(wording, ("train", "val", "test"))
    assert train and val and test and not (train & val or train & test or val & test)


def test_features_do_not_contain_the_answer(dataset):
    upi, voice, text = (dataset[k]["train"][0] for k in ("upi", "voice", "text"))
    for event, make in ((upi, upi_features), (voice, voice_features), (text, text_features)):
        leaky = {**event, "receiver_vpa": "scammer1@upi", "receiver_id": "UNK1", "receiver_name": "x", "hard": True,
                 "is_fraud": not event["is_fraud"], "fraud_type": "x", "template": "x"}
        assert make(event) == make(leaky)


def test_words_hide_numbers_and_links():
    assert set(words("Pay Rs 5,000 at https://x.example/a1")) == {
        "w:pay", "w:rs", "w:numtoken", "w:at", "w:urltoken", "w:pay rs", "w:rs numtoken", "w:numtoken at", "w:at urltoken"}


@pytest.mark.parametrize("name", ["upi", "voice", "text", "compound"])
def test_saved_models_load(name):
    model = load_model(name)
    assert model.weights and 0 < model.threshold < 1


def test_saved_model_separates_obvious_cases():
    model = load_model("text")
    scam = {"content": "Your KYC is expired. Account will be blocked today, click https://kyc-update.in/verify", "sender": "VK-RBIKYC"}
    fine = {"content": "Reached home. Will call you after dinner", "sender": "+91-9876543210"}
    assert model.score(text_features(scam)) > model.threshold > model.score(text_features(fine))
    assert model.reasons(text_features(scam))


def test_edited_model_is_refused(tmp_path):
    for f in ml_model.MODEL_DIR.glob("*.json"):
        shutil.copy(f, tmp_path)
    load_model("upi", tmp_path)
    spec = json.loads((tmp_path / "upi.json").read_text())
    spec["bias"] += 1
    (tmp_path / "upi.json").write_text(json.dumps(spec))
    with pytest.raises(ValueError, match="SHA-256"):
        load_model("upi", tmp_path)


def test_linear_model_maths():
    model = LinearModel({"weights": {"a": 2.0, "b": -1.0}, "bias": -1.0, "threshold": 0.5})
    assert model.score({"a": 1.0, "b": 1.0, "unknown": 9.0}) == 0.5
    assert model.reasons({"a": 1.0, "b": 1.0}) == [("a", 2.0)]
    assert model.score({"a": 1e6}) == 1.0
