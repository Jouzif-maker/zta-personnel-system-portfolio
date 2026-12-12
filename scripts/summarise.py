"""Print benchmark results as tables. Usage: python -m scripts.summarise results.json"""
import json
import sys

r = json.load(open(sys.argv[1]))
print("LATENCY (ms, sequential, n=%d per endpoint)" % next(iter(r["latency_ms"].values()))["n"])
print(f"{'endpoint':26}{'mean':>8}{'p50':>8}{'p95':>8}{'p99':>8}")
for k, v in r["latency_ms"].items():
    print(f"{k:26}{v['mean']:>8.2f}{v['p50']:>8.2f}{v['p95']:>8.2f}{v['p99']:>8.2f}")
print("\nTHROUGHPUT (requests/s, median of 3 x 5 s runs, [min-max])")
print(f"{'clients':>8}  {'GET /api/personnel':>24}  {'POST /api/auth/login':>24}")
g, l = r["throughput"]["GET /api/personnel"], r["throughput"]["POST /api/auth/login"]
for a, b in zip(g, l):
    print(f"{a['concurrency']:>8}  {a['rps_median']:>8.1f} [{a['rps_min']:>6.1f}-{a['rps_max']:>6.1f}]"
          f"  {b['rps_median']:>8.1f} [{b['rps_min']:>6.1f}-{b['rps_max']:>6.1f}]")
errs = sum(x["errors"] for x in g + l); reqs = sum(x["requests"] for x in g + l)
print(f"errors: {errs} of {reqs} requests")
p = r["pdp_accuracy"]
print(f"\nPDP DECISION ACCURACY (synthetic: {p['n_legit']} legitimate, {p['n_attack']} stolen-password logins, seed {p['seed']})")
print(f"{'threshold':>10}{'TPR':>9}{'FPR':>9}{'accuracy':>10}")
for s in p["sweep"]:
    mark = {0.35: "  <- v1.0.0 default", 0.20: "  <- v1.1.0 default"}.get(s["threshold"], "")
    print(f"{s['threshold']:>10.2f}{s['tpr']:>9.4f}{s['fpr']:>9.4f}{s['accuracy']:>10.4f}{mark}")
t = r["tamper_detection"]
print(f"\nTAMPER DETECTION ({t['trials']} trials x {t['records_per_trial']} records)")
print(f"injected: {t['injected']}  detected: {t['detected']}  false alarms: {t['false_alarms']}"
      f"  detection rate: {t['detection_rate']:.2%}  verify p50: {t['verify_ms']['p50']} ms")
