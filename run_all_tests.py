"""Run every Unit 7 test level with one command and collect the evidence.

Usage (from the project folder, in PowerShell or any terminal):

    python run_all_tests.py              # full run: unit, integration, coverage,
                                         # dependency audit, system, acceptance
    python run_all_tests.py --baseline   # also re-run the tests against v1.0.0
                                         # to reproduce defects D1-D8 (needs Git)
    python run_all_tests.py --no-build   # reuse the Docker image built last time

What it does, in order:
  1. checks Python and Docker Desktop
  2. creates .venv and installs the test tools (first run only)
  3. creates .env with a random secret key (first run only)
  4. builds and starts the containers, waits until healthy, loads demo data
  5. runs each test level, saving logs/<level>.log and logs/<level>.xml
  6. writes logs/summary.txt comparing each result with the expected one
  7. opens the coverage report and the screenshots folder (Windows)

Only the Python standard library is used before the virtual environment exists.
"""
import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOGS = ROOT / "logs"
VENV = ROOT / ".venv"
WINDOWS = os.name == "nt"
VENV_PY = VENV / ("Scripts/python.exe" if WINDOWS else "bin/python")
BASE_URL = "http://localhost:8000"
TOOLS = ["pytest", "pytest-cov", "httpx", "playwright", "pip-audit"]

# level name -> (pytest arguments, needs the running system, expected summary)
LEVELS = [
    ("unit", ["tests/test_pdp.py", "tests/test_audit.py", "tests/test_config_context.py",
              "tests/test_unit7_units.py", "-v"], False, "18 passed, 1 skipped"),
    ("integration", ["tests/test_api.py", "tests/test_integration_unit7.py", "-v"],
     False, "17 passed"),
    ("coverage", ["--cov=app", "--cov-report=term", "--cov-report=html"],
     False, "35 passed, 3 skipped"),
    ("system", ["tests/system", "-v"], True, "12 passed, 1 xfailed"),
    ("acceptance", ["tests/acceptance", "-v", "-s"], True, "10 passed"),
]
BASELINE_ARGS = ["tests/test_api.py", "tests/test_integration_unit7.py",
                 "tests/system", "tests/acceptance", "-q"]
BASELINE_EXPECTED = "13 failed, 26 passed, 1 xfailed"


def banner(text):
    print("\n" + "=" * 70 + f"\n  {text}\n" + "=" * 70, flush=True)


def fail(message):
    print(f"\nSTOPPED: {message}", flush=True)
    sys.exit(1)


def run(cmd, check=True, **kw):
    """Run a command, showing its output on screen."""
    print(f"> {' '.join(str(c) for c in cmd)}", flush=True)
    result = subprocess.run(cmd, cwd=ROOT, **kw)
    if check and result.returncode != 0:
        fail(f"the command above failed (exit code {result.returncode}).")
    return result


def run_logged(cmd, log_name, env=None):
    """Run a command, show its output and save it to logs/<log_name>.log."""
    print(f"> {' '.join(str(c) for c in cmd)}", flush=True)
    child_env = dict(os.environ if env is None else env, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    log_path = LOGS / f"{log_name}.log"
    with open(log_path, "w", encoding="utf-8") as log, subprocess.Popen(
            cmd, cwd=ROOT, env=child_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace") as proc:
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            log.write(line)
    return log_path


# ---------------------------------------------------------------- 1. checks
def check_prerequisites():
    banner("Step 1 of 6: checking Python and Docker")
    if sys.version_info < (3, 10):
        fail(f"Python 3.10 or newer is needed; this is {sys.version.split()[0]}.")
    print(f"Python {sys.version.split()[0]}: OK")
    if not shutil.which("docker"):
        fail("Docker was not found. Install Docker Desktop, then open a NEW PowerShell window.")
    info = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if info.returncode != 0:
        fail("Docker is installed but not running. Open Docker Desktop, wait until it "
             "shows 'Engine running', then run this script again.")
    print("Docker engine: running")


# ------------------------------------------------- 2. virtual env and tools
def ensure_venv(argv):
    """Create .venv on the first run, then restart this script inside it."""
    if Path(sys.prefix).resolve() == VENV.resolve():
        return
    banner("Step 2 of 6: preparing the Python environment")
    marker = VENV / "zta-tools-installed"
    if not marker.exists():
        print("First run: creating .venv and installing packages (2 to 4 minutes).")
        venv.EnvBuilder(with_pip=True).create(VENV)
        run([VENV_PY, "-m", "pip", "install", "--upgrade", "pip"])
        run([VENV_PY, "-m", "pip", "install", "-r", "requirements.txt", *TOOLS])
        if os.environ.get("ZTA_CHROME"):
            print("ZTA_CHROME is set: using that browser instead of downloading Chromium.")
        else:
            run([VENV_PY, "-m", "playwright", "install", "chromium"])
        marker.write_text("ok\n")
    else:
        print(".venv already prepared: skipping installation.")
    sys.stdout.flush()
    sys.exit(subprocess.run([VENV_PY, __file__, *argv], cwd=ROOT).returncode)


# ------------------------------------------------------------- 3. .env file
def ensure_env_file():
    env_file = ROOT / ".env"
    if not env_file.exists():
        shutil.copy(ROOT / ".env.example", env_file)
        print("Created .env from .env.example.")
    text = env_file.read_text(encoding="utf-8")
    match = re.search(r"^ZTA_SECRET_KEY=(.*)$", text, re.M)
    if not match or len(match.group(1).strip()) < 32 or "change-me" in match.group(1):
        key = secrets.token_hex(32)
        line = f"ZTA_SECRET_KEY={key}"
        text = re.sub(r"^ZTA_SECRET_KEY=.*$", line, text, flags=re.M) if match else text + line + "\n"
        env_file.write_text(text, encoding="utf-8")
        print("Wrote a new random ZTA_SECRET_KEY into .env (keep this file private).")
    else:
        print(".env already has a secret key: OK")


def set_threshold(value):
    env_file = ROOT / ".env"
    text = env_file.read_text(encoding="utf-8")
    text = re.sub(r"^ZTA_RISK_THRESHOLD=.*$", f"ZTA_RISK_THRESHOLD={value}", text, flags=re.M)
    env_file.write_text(text, encoding="utf-8")


# -------------------------------------------------------- 4. start the system
def health():
    try:
        with urllib.request.urlopen(BASE_URL + "/health", timeout=3) as r:
            import json
            return json.loads(r.read())
    except Exception:
        return None


def start_system(build=True, seed=True):
    cmd = ["docker", "compose", "up", "-d"] + (["--build"] if build else [])
    if build:
        print("Building the image (the first time takes 2 to 10 minutes).")
    run(cmd)
    print("Waiting for the API to report healthy", end="", flush=True)
    end = time.time() + 180
    while time.time() < end:
        status = health()
        if status and status.get("status") == "ok":
            print(f"\nHealth: {status}")
            break
        print(".", end="", flush=True)
        time.sleep(2)
    else:
        run(["docker", "compose", "logs", "--tail", "30", "api"], check=False)
        fail("the API did not become healthy within 3 minutes (see the log lines above).")
    if seed:
        run(["docker", "compose", "exec", "-T", "api", "python", "-m", "scripts.seed"])
    return status


# ----------------------------------------------------------- 5. test levels
def pytest_summary(log_path):
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in reversed(lines):
        if re.search(r"\d+ (passed|failed|skipped|error)", line) and " in " in line:
            return line.strip("= ").strip()
    return "no summary line found"


def counts(summary):
    """'18 passed, 1 skipped, 1 warning in 1.04s' -> {'passed': 18, 'skipped': 1, ...}"""
    return {k: int(n) for n, k in re.findall(r"(\d+) (passed|failed|skipped|xfailed|xpassed|errors?)", summary)}


def run_level(name, args, deployed, log_name=None):
    log_name = log_name or name
    env = dict(os.environ)
    for var in ("ZTA_BASE_URL", "ZTA_COMPOSE_DIR"):
        env.pop(var, None)
    if deployed:
        env["ZTA_BASE_URL"] = BASE_URL
        env["ZTA_COMPOSE_DIR"] = str(ROOT)
    cmd = [sys.executable, "-m", "pytest", *args, f"--junitxml=logs/{log_name}.xml"]
    return pytest_summary(run_logged(cmd, log_name, env))


def run_audit():
    log = run_logged([sys.executable, "-m", "pip_audit", "-r", "requirements.txt"], "pip-audit")
    text = log.read_text(encoding="utf-8", errors="replace")
    return "No known vulnerabilities found" if "No known vulnerabilities found" in text \
        else "see logs/pip-audit.log"


def run_baseline():
    banner("Optional: reproducing the original defects on version 1.0.0")
    if not shutil.which("git"):
        fail("--baseline needs Git. Install Git for Windows and open a new PowerShell window.")
    try:
        run(["git", "checkout", "v1.0.0", "--", "app"])
        set_threshold("0.35")
        status = start_system(build=True)
        print(f"Running against version {status.get('version')}")
        return run_level("baseline", BASELINE_ARGS, True, "baseline_v1.0.0")
    finally:
        print("\nRestoring version 1.1.0 ...")
        subprocess.run(["git", "checkout", "HEAD", "--", "app"], cwd=ROOT)
        set_threshold("0.20")
        status = start_system(build=True)
        print(f"Restored: version {status.get('version')}")


# --------------------------------------------------------------- 6. summary
def matches(actual, expected):
    if expected is None:
        return True
    want = counts(expected)
    return counts(actual) == want if want else actual == expected


def write_summary(rows):
    width = max(len(r[0]) for r in rows) + 2
    lines = ["Unit 7 test summary  (" + time.strftime("%Y-%m-%d %H:%M") + ")", ""]
    for level, actual, expected in rows:
        mark = "as expected" if matches(actual, expected) \
            else f"DIFFERENT (expected {expected}) - see logs\\{level}.log"
        lines.append(f"{level.ljust(width)}{actual}")
        lines.append(f"{''.ljust(width)}-> {mark}")
    lines += ["", "Evidence:",
              "  logs\\*.log           full output of every run (open with Notepad)",
              "  logs\\*.xml           machine-readable results (JUnit XML)",
              "  htmlcov\\index.html   coverage report",
              "  test-artifacts\\screenshots   acceptance-test screenshots"]
    text = "\n".join(lines) + "\n"
    (LOGS / "summary.txt").write_text(text, encoding="utf-8")
    banner("Step 6 of 6: summary (also saved to logs\\summary.txt)")
    print(text)
    return all(matches(a, e) for _, a, e in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline", action="store_true",
                        help="also reproduce defects D1-D8 on version 1.0.0 (needs Git)")
    parser.add_argument("--no-build", action="store_true",
                        help="reuse the Docker image from the last run (faster)")
    parser.add_argument("--no-open", action="store_true",
                        help="do not open the coverage report and screenshots at the end")
    opts = parser.parse_args()
    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass
    os.chdir(ROOT)

    if Path(sys.prefix).resolve() != VENV.resolve():
        check_prerequisites()
    ensure_venv(sys.argv[1:])
    LOGS.mkdir(exist_ok=True)
    ensure_env_file()

    rows = []
    for name, args, deployed, expected in LEVELS[:3]:
        banner(f"Step 3 of 6: {name} tests" if name != "coverage" else "Step 3 of 6: coverage")
        rows.append((name, run_level(name, args, deployed), expected))
    banner("Step 3 of 6: dependency audit")
    rows.append(("pip-audit", run_audit(), "No known vulnerabilities found"))

    banner("Step 4 of 6: starting the system with Docker")
    start_system(build=not opts.no_build)

    for name, args, deployed, expected in LEVELS[3:]:
        banner(f"Step 5 of 6: {name} tests")
        rows.append((name, run_level(name, args, deployed), expected))

    if opts.baseline:
        rows.append(("baseline_v1.0.0", run_baseline(), BASELINE_EXPECTED))

    ok = write_summary(rows)
    if WINDOWS and not opts.no_open:
        for target in ("htmlcov\\index.html", "test-artifacts\\screenshots"):
            if (ROOT / target).exists():
                os.startfile(ROOT / target)
    print("ALL RESULTS MATCH THE REPORT." if ok else
          "Some results differ from the report: open the log named above.")
    print("The system is still running at http://localhost:8000 . "
          "Stop it with:  docker compose down")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
