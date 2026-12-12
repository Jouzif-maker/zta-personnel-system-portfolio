from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.pdp import PolicyDecisionPoint

pdp = PolicyDecisionPoint("unit-test-secret-key-0123456789abcdef")


def test_pdp_risk_evaluation_valid_user():
    assert pdp.evaluate_risk(True, 0.95, 0.05, 0.0) == 0.025


def test_pdp_risk_evaluation_high_risk_denied():
    risk = pdp.evaluate_risk(True, 0.20, 0.90, 0.8)
    assert risk == 0.5
    with pytest.raises(PermissionError):
        pdp.generate_token("attacker_remote", "viewer", risk)


def test_invalid_credentials_always_denied():
    # even on a perfect device, a wrong password alone adds 0.4 > 0.35
    assert pdp.evaluate_risk(False, 1.0, 0.0, 0.0) == 0.4


def test_threshold_boundary_is_exclusive():
    with pytest.raises(PermissionError):
        pdp.generate_token("u", "viewer", 0.35)
    assert pdp.generate_token("u", "viewer", 0.3499)


def test_out_of_range_inputs_rejected():
    with pytest.raises(ValueError):
        pdp.evaluate_risk(True, 1.5, 0.0, 0.0)


def test_jwt_token_signature_and_expiration():
    claims = pdp.verify_token(pdp.generate_token("j_ouzif", "hr_admin", 0.025))
    assert claims["sub"] == "j_ouzif" and claims["role"] == "hr_admin"
    expired = jwt.encode({"sub": "x", "iat": datetime.now(timezone.utc) - timedelta(minutes=20),
                          "exp": datetime.now(timezone.utc) - timedelta(seconds=1)},
                         pdp.secret_key, algorithm="HS256")
    with pytest.raises(jwt.ExpiredSignatureError):
        pdp.verify_token(expired)
    forged = jwt.encode({"sub": "x", "iat": 1, "exp": 9999999999}, "attacker-guessed-key-0123456789abcdef", algorithm="HS256")
    with pytest.raises(jwt.InvalidSignatureError):
        pdp.verify_token(forged)
