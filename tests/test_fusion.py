from datetime import timedelta

from ml.risk_fusion import RiskFusionEngine


def result(score, *features, categories=()):
    return {"risk_score": score, "risk_level": "HIGH", "is_fraud": score >= 0.5, "explanations": [],
            "matched_categories": list(categories),
            "top_features": [{"feature": f, "contribution": 0.8} for f in features]}


CALL, PAY = result(0.7, "caller_number"), result(0.6, "new_beneficiary")


def patterns(fused):
    return {c["pattern"] for c in fused["correlations"]}


def test_signals_in_one_request_are_correlated():
    fused = RiskFusionEngine().fuse(upi_result=PAY, voice_result=CALL, event_context={"user_id": "u"})
    assert patterns(fused) == {"vishing_to_upi"} and fused["correlation_boost"] == 0.15


def test_signals_in_separate_requests_are_correlated_per_user_and_then_forgotten():
    engine = RiskFusionEngine()
    engine.fuse(voice_result=CALL, event_context={"user_id": "u"})
    assert patterns(engine.fuse(upi_result=PAY, event_context={"user_id": "other"})) == set()
    assert patterns(engine.fuse(upi_result=PAY, event_context={"user_id": "u"})) == {"vishing_to_upi"}
    for signal in engine.recent_events["u"]:
        signal["seen_at"] -= timedelta(hours=5)
    assert patterns(engine.fuse(upi_result=PAY, event_context={"user_id": "u"})) == set()


def test_all_three_signals():
    text = result(0.8, "suspicious_link", categories=["lottery_prize"])
    fused = RiskFusionEngine().fuse(upi_result=PAY, voice_result=CALL, text_result=text)
    assert {"triple_modal_attack", "lottery_text_then_upi"} <= patterns(fused)


def test_harmless_signals_are_not_correlated():
    calm = result(0.2, "new_beneficiary")
    fused = RiskFusionEngine().fuse(upi_result=calm, voice_result=calm, text_result=calm, event_context={"user_id": "u"})
    assert patterns(fused) == set() and fused["fused_risk_score"] == 0.2
