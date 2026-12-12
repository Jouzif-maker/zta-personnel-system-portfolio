"""Module 2: Automated personnel record audit engine.

Validation rules pipeline + SHA-256 hashing + hash-chained audit log
+ z-score salary anomaly check.
"""
import hashlib
import json
import re
import statistics

DEPARTMENTS = {"Engineering", "Finance", "HR", "Operations", "Sales"}
CONTRACT_TYPES = {"permanent", "fixed-term", "contractor"}
EMPLOYEE_ID = re.compile(r"^EMP-\d{4}$")
GENESIS_HASH = "0" * 64
NAME_PUNCTUATION = set(" '-.")              # D4: no markup characters in stored names
ROLE_PUNCTUATION = set(" '-.,&/()")
RECORD_FIELDS = ("employee_id", "full_name", "department", "role", "contract_type", "salary")


def validate_record(rec: dict) -> list[str]:
    """Run every business rule and return all violations (empty list = valid)."""
    errors = []
    if not EMPLOYEE_ID.match(rec.get("employee_id", "")):
        errors.append("employee_id must look like EMP-0001")
    name = rec.get("full_name", "")
    if len(name.strip()) < 3:
        errors.append("full_name must have at least 3 characters")
    elif not all(ch.isalpha() or ch in NAME_PUNCTUATION for ch in name):
        errors.append("full_name may contain only letters, spaces, hyphens, apostrophes and full stops")
    role = rec.get("role", "")
    if len(role.strip()) < 2 or not all(ch.isalnum() or ch in ROLE_PUNCTUATION for ch in role):
        errors.append("role must have at least 2 characters: letters, digits, spaces and - ' . , & / ( )")
    if rec.get("department") not in DEPARTMENTS:
        errors.append(f"department must be one of {sorted(DEPARTMENTS)}")
    if rec.get("contract_type") not in CONTRACT_TYPES:
        errors.append(f"contract_type must be one of {sorted(CONTRACT_TYPES)}")
    salary = rec.get("salary")
    if not isinstance(salary, (int, float)) or not 0 < salary <= 1_000_000:
        errors.append("salary must be a number between 0 and 1,000,000")
    return errors


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def normalise(rec: dict) -> dict:
    """Canonical field types, so 50000 (int) and 50000.0 (SQLite REAL) hash the same."""
    out = {k: rec[k] for k in RECORD_FIELDS}
    out["salary"] = float(out["salary"])
    return out


def record_hash(rec: dict) -> str:
    return hashlib.sha256(canonical(normalise(rec))).hexdigest()


def chain_hash(prev_hash: str, entry: dict) -> str:
    return hashlib.sha256(prev_hash.encode() + canonical(entry)).hexdigest()


def verify_chain(entries: list[dict]) -> list[int]:
    """Recompute the hash chain; return seq numbers of entries that do not match."""
    broken, prev = [], GENESIS_HASH
    for e in entries:
        body = {k: e[k] for k in ("seq", "ts", "actor", "action", "employee_id", "record_hash")}
        if e["prev_hash"] != prev or chain_hash(prev, body) != e["entry_hash"]:
            broken.append(e["seq"])
        prev = e["entry_hash"]
    return broken


def salary_zscore(value: float, peers: list[float]) -> float | None:
    if len(peers) < 5:
        return None
    sd = statistics.pstdev(peers)
    return None if sd == 0 else round((value - statistics.mean(peers)) / sd, 2)
