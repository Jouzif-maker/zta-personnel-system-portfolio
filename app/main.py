"""API gateway: wires the PDP, audit engine, database and context store together."""
import logging
import time
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, audit
from .config import Settings, load_settings
from .context import BehaviourMonitor, ContextStoreUnavailable, make_counter
from .db import Database
from .pdp import PolicyDecisionPoint

STATIC = Path(__file__).parent / "static"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    device_health: float = Field(ge=0, le=1)      # reported by the device agent
    location_risk: float = Field(ge=0, le=1)      # reported by the geo-IP service


class PersonnelIn(BaseModel):          # D7: length limits on every text field
    employee_id: str = Field(max_length=16)
    full_name: str = Field(max_length=80)
    department: str = Field(max_length=32)
    role: str = Field(max_length=60)
    contract_type: str = Field(max_length=16)
    salary: float


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    logging.basicConfig(level=settings.log_level,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    log = logging.getLogger("zta")
    app = FastAPI(title="ZTA Personnel Management System", version=__version__)
    db = Database(settings.db_path)
    pdp = PolicyDecisionPoint(settings.secret_key, settings.risk_threshold,
                              settings.token_ttl_minutes)
    counter = make_counter(settings.redis_url)
    monitor = BehaviourMonitor(counter, settings.max_failed_logins)
    app.state.db = db

    @app.middleware("http")
    async def timing(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Process-Time-ms"] = f"{(time.perf_counter() - start) * 1000:.2f}"
        response.headers.update(SECURITY_HEADERS)          # D5
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def current_user(authorization: str = Header(default="")) -> dict:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "Missing bearer token")
        try:
            return pdp.verify_token(authorization[7:])
        except jwt.ExpiredSignatureError:
            raise HTTPException(401, "Token expired")
        except jwt.InvalidTokenError:
            raise HTTPException(401, "Invalid token")

    def hr_admin(user: dict = Depends(current_user)) -> dict:
        if user["role"] != "hr_admin":
            raise HTTPException(403, "hr_admin role required")
        return user

    @app.exception_handler(ContextStoreUnavailable)
    async def context_down(request: Request, exc: ContextStoreUnavailable):
        # D3: fail closed with a clear 503 instead of an unhandled 500
        log.error("context store unavailable: %s", exc)
        return JSONResponse(status_code=503, content={"detail": {
            "decision": "DENY", "reason": "Behaviour context store unavailable; access denied (fail closed)"}})

    @app.get("/health")
    def health():
        store = counter.ping()
        body = {"status": "ok" if store != "down" else "degraded",
                "version": __version__, "context_store": store}
        return JSONResponse(body, status_code=200 if store != "down" else 503)

    @app.post("/api/auth/login")
    def login(body: LoginRequest):
        role = db.check_password(body.username, body.password)
        anomaly = monitor.anomaly_score(body.username)
        risk = pdp.evaluate_risk(role is not None, body.device_health,
                                 body.location_risk, anomaly)
        try:
            if role is None:   # D1: a wrong password is never overridden by a high threshold
                raise PermissionError(f"Access Denied: invalid credentials (risk score {risk})")
            token = pdp.generate_token(body.username, role, risk)
        except PermissionError as exc:
            monitor.record_failure(body.username)
            log.warning("DENY user=%s risk=%.4f", body.username, risk)
            raise HTTPException(403, {"decision": "DENY", "risk_score": risk,
                                      "threshold": pdp.threshold, "reason": str(exc)})
        monitor.reset(body.username)
        log.info("ALLOW user=%s risk=%.4f", body.username, risk)
        return {"decision": "ALLOW", "risk_score": risk, "threshold": pdp.threshold,
                "role": role, "access_token": token, "expires_in": pdp.ttl_minutes * 60}

    @app.get("/api/personnel")
    def list_personnel(user: dict = Depends(current_user)):
        return db.list_personnel()

    def _save(rec: PersonnelIn, user: dict, action: str) -> dict:
        data = rec.model_dump()
        errors = audit.validate_record(data)
        if errors:
            raise HTTPException(400, {"validation_errors": errors})
        z = audit.salary_zscore(data["salary"], db.salaries_in(data["department"]))
        saved = db.save_personnel(data, actor=user["sub"], action=action)
        flag = z is not None and abs(z) >= settings.zscore_threshold
        return {**saved, "salary_zscore": z, "anomaly_flag": flag}

    @app.post("/api/personnel", status_code=201)
    def create_personnel(rec: PersonnelIn, user: dict = Depends(hr_admin)):
        if db.get_personnel(rec.employee_id):
            raise HTTPException(409, f"{rec.employee_id} already exists")
        return _save(rec, user, "CREATE")

    @app.put("/api/personnel/{employee_id}")
    def update_personnel(employee_id: str, rec: PersonnelIn, user: dict = Depends(hr_admin)):
        if rec.employee_id != employee_id or not db.get_personnel(employee_id):
            raise HTTPException(404, f"{employee_id} not found")
        return _save(rec, user, "UPDATE")

    @app.get("/api/audit/verify")
    def verify(user: dict = Depends(hr_admin)):
        return db.verify_integrity()

    @app.get("/api/audit/log")
    def audit_log(limit: int = Query(15, ge=1, le=500), user: dict = Depends(hr_admin)):  # D6
        return db.audit_entries(limit=limit)

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
