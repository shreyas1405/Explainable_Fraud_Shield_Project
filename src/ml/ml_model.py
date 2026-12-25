"""Load and run the exported logistic-regression models. Needs no ML packages and never unpickles anything.

The SHA-256 in model_card.json catches a damaged or edited model file. It cannot stop someone who can
rewrite the model card as well.
"""
import hashlib
import json
import math
from pathlib import Path
from typing import Dict, List, Tuple

MODEL_DIR = Path(__file__).resolve().parents[2] / "models"


class LinearModel:
    def __init__(self, spec: Dict):
        self.weights: Dict[str, float] = spec["weights"]
        self.bias: float = spec["bias"]
        self.threshold: float = spec["threshold"]

    def logit(self, features: Dict[str, float]) -> float:
        return self.bias + sum(v * self.weights.get(k, 0.0) for k, v in features.items())

    def score(self, features: Dict[str, float]) -> float:
        return 1 / (1 + math.exp(-max(-700.0, min(700.0, self.logit(features)))))

    def reasons(self, features: Dict[str, float], top: int = 5) -> List[Tuple[str, float]]:
        """The features that pushed the score up the most."""
        pushed = [(k, v * self.weights.get(k, 0.0)) for k, v in features.items()]
        return sorted((p for p in pushed if p[1] > 0), key=lambda p: -p[1])[:top]


def load_model(name: str, folder: Path = MODEL_DIR) -> LinearModel:
    """Load models/<name>.json after checking it against the model card."""
    card = json.loads((folder / "model_card.json").read_text(encoding="utf-8"))
    entry = card["models"][name]
    raw = (folder / entry["file"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError(f"{entry['file']} does not match its SHA-256 in model_card.json; refusing to load it")
    return LinearModel(json.loads(raw))
