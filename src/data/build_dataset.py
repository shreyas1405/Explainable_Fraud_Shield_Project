"""Build the benchmark dataset: 5,000 payments, 2,000 calls, 5,000 messages and 1,000 multi-signal cases.

The same seed always gives the same files. Each set is split 70/15/15 with the same share of scams and of
hard cases in every part. Message templates, call scripts and scam domains are divided too, so the
test part only holds wording that no model has seen.

py src/data/build_dataset.py
"""
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from data import generate_text as text
from data import generate_upi as upi
from data import generate_voice as voice

SEED = 20261225
END = datetime(2026, 12, 1)
USERS = [f"USR{i:04d}" for i in range(50)]
SPLITS = {"train": 0.70, "val": 0.15, "test": 0.15}
# rows, share of scams, share of legitimate rows that look like scams, share of scams without the usual signs
SETS = {"upi": (5000, 0.15, 0.25, 0.40), "voice": (2000, 0.30, 0.30, 0.40), "text": (5000, 0.40, 0.40, 0.0),
        "compound": (1000, 0.40, 0.30, 0.40)}
MAKERS = {  # (plain legitimate, look-alike, plain scam, subtle scam); messages have no separate subtle maker
    "upi": (upi.generate_legitimate_transaction, upi.generate_lookalike_transaction,
            upi.generate_fraudulent_transaction, upi.generate_subtle_fraud_transaction),
    "voice": (voice.generate_legitimate_call, voice.generate_lookalike_call,
              voice.generate_fraudulent_call, voice.generate_subtle_fraud_call),
    "text": (text.generate_legitimate_text, text.generate_lookalike_text,
             text.generate_fraudulent_text, text.generate_fraudulent_text),
}
COMPOUND_SCAMS = {"digital_arrest": ("voice", "upi"), "kyc_then_transfer": ("text", "upi"),
                  "otp_theft": ("voice", "text", "upi"), "refund_collect": ("text", "voice", "upi")}


def part_of(items: list, split: str) -> list:
    """The share of a template list that belongs to one split. Every split gets at least one."""
    items = random.Random(SEED).sample(items, len(items))
    test, val = max(1, len(items) // 3), max(1, len(items) // 6)
    return {"test": items[:test], "val": items[test:test + val], "train": items[test + val:]}[split]


def make(kind: str, fraud: bool, hard: bool, split: str, user: str = None, when: datetime = None) -> dict:
    # People mostly pay and talk by day. Obvious scams come at any hour, subtle ones by day.
    hour = random.randint(0, 23) if fraud and not hard or random.random() < 0.08 else random.randint(7, 21)
    when = when or END - timedelta(days=random.randint(1, 60), hours=-hour, minutes=random.randint(0, 59))
    args = [when, user or random.choice(USERS)]
    if kind != "upi":
        args.append(lambda items: random.choice(part_of(items, split)))
    event = MAKERS[kind][2 * fraud + hard](*args)
    event["hard"] = hard
    return event


def make_compound(fraud: bool, hard: bool, split: str) -> dict:
    kind = random.choice(list(COMPOUND_SCAMS))
    parts = COMPOUND_SCAMS[kind] if fraud else random.choice(list(COMPOUND_SCAMS.values()))
    user, start = random.choice(USERS), END - timedelta(days=random.randint(1, 60), hours=-random.randint(7, 20))
    case = {"timestamp": start.isoformat(), "is_fraud": fraud, "fraud_type": kind if fraud else None, "hard": hard}
    for i, part in enumerate(parts):
        # The payment is always the scam; an earlier call or message may be an ordinary one.
        scam = fraud and (part == "upi" or random.random() < 0.75)
        case[part] = make(part, scam, hard, split, user, start + timedelta(minutes=15 * i))
    return case


def build() -> dict:
    """Return {set: {split: rows}}."""
    random.seed(SEED)
    data = {}
    for kind, (total, fraud_rate, lookalike, subtle) in SETS.items():
        data[kind] = {}
        for split, share in SPLITS.items():
            n = round(total * share)
            scams = round(n * fraud_rate)
            rows = []
            for fraud, count, hard_share in ((True, scams, subtle), (False, n - scams, lookalike)):
                for i in range(count):
                    hard = i < round(count * hard_share)
                    rows.append(make_compound(fraud, hard, split) if kind == "compound" else make(kind, fraud, hard, split))
            data[kind][split] = sorted(rows, key=lambda r: r["timestamp"])
    return data


def to_bytes(rows: list) -> bytes:
    return json.dumps(rows, ensure_ascii=False).encode("utf-8")


def main() -> None:
    out = Path(__file__).resolve().parents[2] / "data" / "splits"
    out.mkdir(parents=True, exist_ok=True)
    for kind, splits in build().items():
        for split, rows in splits.items():
            (out / f"{kind}_{split}.json").write_bytes(to_bytes(rows))
            print(f"{kind:9}{split:6}{len(rows):6} rows {sum(r['is_fraud'] for r in rows):5} scams")


if __name__ == "__main__":
    main()
