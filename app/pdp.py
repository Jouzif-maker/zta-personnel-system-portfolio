"""Module 1: Identity & Policy Decision Point (PDP) verification engine.

Core logic carried over from Unit 5 (Listing 1.1). Unit 6 changes:
timezone-aware expiry, input range checks, and a verify_token() method.
"""
from datetime import datetime, timedelta, timezone

import jwt


class PolicyDecisionPoint:
    def __init__(self, secret_key: str, threshold: float = 0.35, ttl_minutes: int = 15):
        self.secret_key = secret_key
        self.threshold = threshold
        self.ttl_minutes = ttl_minutes
        self.weights = {'cred': 0.4, 'device': 0.3, 'loc': 0.2, 'behavior': 0.1}

    def evaluate_risk(self, cred_valid: bool, device_health: float,
                      loc_risk: float, behavior_anomaly: float) -> float:
        for name, value in (("device_health", device_health), ("loc_risk", loc_risk),
                            ("behavior_anomaly", behavior_anomaly)):
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1, got {value}")
        c_score = 0.0 if cred_valid else 1.0
        risk_score = (self.weights['cred'] * c_score +
                      self.weights['device'] * (1.0 - device_health) +
                      self.weights['loc'] * loc_risk +
                      self.weights['behavior'] * behavior_anomaly)
        return round(risk_score, 4)

    def generate_token(self, user_id: str, role: str, risk_score: float) -> str:
        if risk_score >= self.threshold:
            raise PermissionError(
                f'Access Denied: Risk Score {risk_score} exceeds threshold {self.threshold}')
        now = datetime.now(timezone.utc)
        payload = {'sub': user_id, 'role': role, 'risk': risk_score,
                   'iat': now, 'exp': now + timedelta(minutes=self.ttl_minutes)}
        return jwt.encode(payload, self.secret_key, algorithm='HS256')

    def verify_token(self, token: str) -> dict:
        # leeway=0: an expired token is rejected immediately (Unit 5 clock-skew fix)
        return jwt.decode(token, self.secret_key, algorithms=['HS256'],
                          options={'require': ['sub', 'exp', 'iat']}, leeway=0)
