"""Create demo users and personnel records. Usage: python -m scripts.seed"""
import random

from app.config import load_settings
from app.db import Database

FIRST = ["Amina", "Omar", "Lena", "Yusuf", "Sara", "Karim", "Nadia", "Tom", "Ines", "Ravi",
         "Mei", "Jonas", "Leila", "Paulo", "Hana", "Diego", "Zara", "Malik", "Ivy", "Samir"]
LAST = ["Haddad", "Benali", "Okafor", "Novak", "Silva", "Kim", "Rossi", "Mensah", "Laurent", "Patel"]
DEPTS = {"Engineering": 68000, "Finance": 61000, "HR": 52000, "Operations": 47000, "Sales": 50000}
ROLES = {"Engineering": "Software Engineer", "Finance": "Financial Analyst", "HR": "HR Officer",
         "Operations": "Operations Coordinator", "Sales": "Account Manager"}


def seed(db: Database, n: int = 60, rng_seed: int = 7) -> None:
    rng = random.Random(rng_seed)
    db.add_user("j_ouzif", "Str0ng!Passphrase", "hr_admin")
    db.add_user("viewer01", "View0nly!Pass", "viewer")
    depts = list(DEPTS)
    for i in range(1, n + 1):
        d = depts[i % len(depts)]
        rec = {"employee_id": f"EMP-{i:04d}",
               "full_name": f"{rng.choice(FIRST)} {rng.choice(LAST)}",
               "department": d, "role": ROLES[d],
               "contract_type": rng.choice(["permanent", "permanent", "fixed-term", "contractor"]),
               "salary": round(rng.gauss(DEPTS[d], DEPTS[d] * 0.08), -2)}
        db.save_personnel(rec, actor="seed", action="CREATE")


if __name__ == "__main__":
    s = load_settings()
    seed(Database(s.db_path))
    print(f"Seeded users and 60 personnel records into {s.db_path}")
