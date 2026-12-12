"""Performance and accuracy benchmark for the integrated system.

Usage: python -m scripts.benchmark --url http://localhost:8000 --out results.json
"""
import argparse
import asyncio
import json
import random
import sqlite3
import statistics
import tempfile
import time
from contextlib import closing

import httpx

from app.db import Database
from app.pdp import PolicyDecisionPoint

LOGIN = {"username": "j_ouzif", "password": "Str0ng!Passphrase", "device_health": 0.95, "location_risk": 0.05}


def pct(values, p):
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def summarise(ms):
    return {"n": len(ms), "mean": round(statistics.mean(ms), 2), "p50": round(pct(ms, 50), 2),
            "p95": round(pct(ms, 95), 2), "p99": round(pct(ms, 99), 2)}


def latency(url, n):
    out = {}
    with httpx.Client(base_url=url, timeout=10) as c:
        token = c.post("/api/auth/login", json=LOGIN).json()["access_token"]
        h = {"Authorization": f"Bearer {token}"}
        cases = {
            "GET /health": lambda i: c.get("/health"),
            "POST /api/auth/login": lambda i: c.post("/api/auth/login", json=LOGIN),
            "GET /api/personnel": lambda i: c.get("/api/personnel", headers=h),
            "POST /api/personnel": lambda i: c.post("/api/personnel", headers=h, json={
                "employee_id": f"EMP-{5000 + i:04d}", "full_name": "Bench User", "department": "Sales",
                "role": "Account Manager", "contract_type": "contractor", "salary": 50000 + i}),
            "GET /api/audit/verify": lambda i: c.get("/api/audit/verify", headers=h),
        }
        for name, call in cases.items():
            for i in range(10):                     # warm-up, not measured
                if name != "POST /api/personnel":
                    call(i)
            ms = []
            for i in range(n):
                t = time.perf_counter()
                r = call(i)
                ms.append((time.perf_counter() - t) * 1000)
                assert r.status_code in (200, 201), (name, r.status_code, r.text)
            out[name] = summarise(ms)
    return out


async def _load(url, path, headers, body, concurrency, seconds):
    done, errors, stop = 0, 0, time.perf_counter() + seconds
    async with httpx.AsyncClient(base_url=url, timeout=10,
                                 limits=httpx.Limits(max_connections=concurrency)) as c:
        async def worker():
            nonlocal done, errors
            while time.perf_counter() < stop:
                r = await (c.post(path, json=body, headers=headers) if body else c.get(path, headers=headers))
                done += 1
                errors += r.status_code >= 400
        start = time.perf_counter()
        await asyncio.gather(*[worker() for _ in range(concurrency)])
        elapsed = time.perf_counter() - start
    return {"concurrency": concurrency, "requests": done, "errors": errors,
            "rps": round(done / elapsed, 1)}


def throughput(url, seconds, reps=3):
    """Closed-loop load test; each concurrency level is repeated `reps` times, median reported."""
    token = httpx.post(f"{url}/api/auth/login", json=LOGIN).json()["access_token"]
    h = {"Authorization": f"Bearer {token}"}
    res = {"GET /api/personnel": [], "POST /api/auth/login": []}
    for conc in (1, 4, 8, 16, 32):
        for name, path, body, hdr in (("GET /api/personnel", "/api/personnel", None, h),
                                      ("POST /api/auth/login", "/api/auth/login", LOGIN, {})):
            runs = [asyncio.run(_load(url, path, hdr, body, conc, seconds)) for _ in range(reps)]
            rps = sorted(r["rps"] for r in runs)
            res[name].append({"concurrency": conc, "rps_median": rps[len(rps) // 2],
                              "rps_min": rps[0], "rps_max": rps[-1],
                              "requests": sum(r["requests"] for r in runs),
                              "errors": sum(r["errors"] for r in runs)})
    return res


def pdp_accuracy(n=2000, seed=42):
    """Synthetic labelled scenarios: legitimate users vs. attackers holding stolen passwords.
    Distributions are modelling assumptions, not field data."""
    rng = random.Random(seed)
    pdp = PolicyDecisionPoint("benchmark-secret-key-0123456789abcdef")
    legit = [(rng.betavariate(9, 1.5), rng.betavariate(1.5, 9), min(1, rng.choice([0, 0, 0, 1, 2]) / 5))
             for _ in range(n)]
    attack = [(rng.betavariate(3, 3), rng.betavariate(4, 2.5), min(1, rng.choice([0, 1, 2, 3, 5]) / 5))
              for _ in range(n)]
    sweep = []
    for th in [x / 100 for x in range(10, 61, 5)]:
        fp = sum(pdp.evaluate_risk(True, d, l, b) >= th for d, l, b in legit)
        tp = sum(pdp.evaluate_risk(True, d, l, b) >= th for d, l, b in attack)
        sweep.append({"threshold": th, "tpr": round(tp / n, 4), "fpr": round(fp / n, 4),
                      "accuracy": round((tp + n - fp) / (2 * n), 4)})
    return {"n_legit": n, "n_attack": n, "seed": seed, "sweep": sweep}


def tamper_detection(trials=20, records=200, tamper=25, seed=1):
    rng = random.Random(seed)
    detected = injected = false_alarms = 0
    ms = []
    for t in range(trials):
        with tempfile.TemporaryDirectory() as d:
            db = Database(f"{d}/t.db")
            for i in range(1, records + 1):
                db.save_personnel({"employee_id": f"EMP-{i:04d}", "full_name": "Person %d" % i,
                                   "department": "HR", "role": "Officer", "contract_type": "permanent",
                                   "salary": 50000 + i}, "bench", "CREATE")
            targets = rng.sample(range(1, records + 1), tamper)
            log_targets = rng.sample(range(1, records + 1), 5)
            with closing(sqlite3.connect(db.path)) as c, c:
                for i in targets:
                    col = rng.choice(["salary", "department", "role"])
                    sql = {"salary": "UPDATE personnel SET salary = salary + 1 WHERE employee_id=?",
                           "department": "UPDATE personnel SET department='Finance' WHERE employee_id=?",
                           "role": "UPDATE personnel SET role='Director' WHERE employee_id=?"}[col]
                    c.execute(sql, (f"EMP-{i:04d}",))
                for s in log_targets:
                    c.execute("UPDATE audit_log SET actor='intruder' WHERE seq=?", (s,))
            start = time.perf_counter()
            r = db.verify_integrity()
            ms.append((time.perf_counter() - start) * 1000)
            expected = {f"EMP-{i:04d}" for i in targets}
            found = set(r["tampered_records"])
            detected += len(found & expected) + len(set(r["broken_chain_links"]) & set(log_targets))
            injected += tamper + len(log_targets)
            false_alarms += len(found - expected) + len(set(r["broken_chain_links"]) - set(log_targets))
    return {"trials": trials, "records_per_trial": records, "tampered_records_per_trial": tamper,
            "tampered_log_entries_per_trial": 5, "injected": injected, "detected": detected,
            "false_alarms": false_alarms, "detection_rate": round(detected / injected, 4),
            "verify_ms": summarise(ms)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--seconds", type=int, default=5)
    ap.add_argument("--out", default="results.json")
    a = ap.parse_args()
    results = {"latency_ms": latency(a.url, a.n), "throughput": throughput(a.url, a.seconds),
               "pdp_accuracy": pdp_accuracy(), "tamper_detection": tamper_detection()}
    json.dump(results, open(a.out, "w"), indent=2)
    print(json.dumps(results, indent=2))
