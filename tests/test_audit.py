import sqlite3

from app import audit
from app.db import Database

GOOD = {"employee_id": "EMP-0100", "full_name": "Test User", "department": "Finance",
        "role": "Analyst", "contract_type": "permanent", "salary": 60000.0}


def test_validation_rules_accept_good_record():
    assert audit.validate_record(GOOD) == []


def test_validation_rules_report_every_error():
    bad = {**GOOD, "employee_id": "E1", "department": "Marketing", "salary": -5}
    assert len(audit.validate_record(bad)) == 3


def test_record_hash_integrity_verification():
    assert audit.record_hash(GOOD) == audit.record_hash(dict(reversed(GOOD.items())))
    assert len(audit.record_hash(GOOD)) == 64


def test_tampered_payload_detection(tmp_path):
    db = Database(str(tmp_path / "a.db"))
    for i in range(1, 6):
        db.save_personnel({**GOOD, "employee_id": f"EMP-{i:04d}"}, "tester", "CREATE")
    assert db.verify_integrity()["status"] == "PASS"
    c = sqlite3.connect(db.path)               # attacker edits the table directly
    c.execute("UPDATE personnel SET salary=99000 WHERE employee_id='EMP-0003'")
    c.execute("UPDATE audit_log SET actor='ghost' WHERE seq=2")
    c.commit()
    c.close()
    result = db.verify_integrity()
    assert result["tampered_records"] == ["EMP-0003"]
    assert result["broken_chain_links"] == [2]


def test_zscore_anomaly_telemetry_threshold():
    peers = [50000, 51000, 49000, 50500, 49500, 50200, 49800, 50100, 49900, 50000]
    assert abs(audit.salary_zscore(50000, peers)) < 1
    assert audit.salary_zscore(95000, peers) > 3
    assert audit.salary_zscore(95000, peers[:3]) is None


def test_int_and_float_salary_hash_the_same(tmp_path):
    # regression: found by the Unit 6 tamper benchmark (int salary read back as REAL)
    assert audit.record_hash({**GOOD, "salary": 60000}) == audit.record_hash(GOOD)
    db = Database(str(tmp_path / "b.db"))
    db.save_personnel({**GOOD, "salary": 60000}, "tester", "CREATE")
    assert db.verify_integrity()["status"] == "PASS"
