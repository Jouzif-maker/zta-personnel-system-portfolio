# Enterprise Zero Trust Personnel Management System (v1.1.0)

**Portfolio site:** https://jouzif-maker.github.io/zta-personnel-system-portfolio/  ·  **Final report:** [docs/files/Final-Capstone-Report-Amine-Ouzif.pdf](docs/files/Final-Capstone-Report-Amine-Ouzif.pdf)  ·  **Slides:** [docs/files/Presentation-Slides-Amine-Ouzif.pdf](docs/files/Presentation-Slides-Amine-Ouzif.pdf)

MSIT capstone by Joseph Amine Ouzif (University of the People, 2026). A personnel system that risk-scores every login
before issuing a short-lived JWT, and links every record change into a SHA-256 hash chain so tampering is detected.

| Result | Value |
|---|---|
| Test cases (unit, integration, system, acceptance) | 59, all runnable cases pass in v1.1.0 |
| Statement coverage | 98.6% |
| Tamper detection | 600 of 600 injected changes, 0 false alarms |
| Stolen-password logins blocked (threshold 0.20) | 95%, with 0.75% of genuine logins refused |
| Median login latency | 84 ms (target 200 ms) |

![Architecture](docs/assets/architecture.jpg)

## Repository layout
    app/        FastAPI gateway, Policy Decision Point (pdp.py), audit engine (audit.py), data layer, UI
    tests/      unit, integration, system and acceptance suites
    scripts/    seed data, latency benchmark, results summary
    docs/       GitHub Pages portfolio site, report and slides
    .github/    CI workflow (tests, coverage gate, pip-audit, image build)


Integrated MSIT capstone prototype: FastAPI gateway + Policy Decision Point (risk-scored JWT login)
+ SHA-256 hash-chained audit engine + SQLite + Redis behaviour store + browser UI.

## Run with Docker (recommended)
    cp .env.example .env              # then set ZTA_SECRET_KEY to a random 64-char string
    docker compose up -d --build
    docker compose exec api python -m scripts.seed
    open http://localhost:8000        # demo login: j_ouzif / Str0ng!Passphrase

## Run locally (Python 3.12+)
    python -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt pytest pytest-cov httpx
    export ZTA_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
    python -m scripts.seed
    uvicorn app.asgi:app --port 8000

## Test and benchmark
    pytest -v --cov=app
    python -m scripts.benchmark --url http://localhost:8000 --out results.json
    python -m scripts.summarise results.json

## Configuration (environment variables)
| Variable | Default | Purpose |
|---|---|---|
| ZTA_SECRET_KEY | (required, >= 32 chars) | HMAC key for signing JWTs |
| ZTA_DB_PATH | data/zta.db | SQLite file |
| ZTA_REDIS_URL | empty (in-memory) | Redis for failed-login counters |
| ZTA_RISK_THRESHOLD | 0.20 | PDP deny threshold (was 0.35 in v1.1.0) |
| ZTA_TOKEN_TTL_MINUTES | 15 | JWT lifetime |
| ZTA_MAX_FAILED_LOGINS | 5 | failures that make the behaviour score 1.0 |
| ZTA_ZSCORE_THRESHOLD | 3.0 | salary anomaly flag |
| ZTA_LOG_LEVEL | INFO | logging level |

## System and acceptance tests (Unit 7)
    docker compose up -d --build && docker compose exec api python -m scripts.seed
    pip install playwright && python -m playwright install chromium
    # PowerShell: $env:ZTA_BASE_URL="http://localhost:8000"; $env:ZTA_COMPOSE_DIR=(Get-Location).Path
    export ZTA_BASE_URL=http://localhost:8000 ZTA_COMPOSE_DIR=$PWD
    pytest tests/system tests/acceptance -v
