# Changelog
All notable changes follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/). Defect IDs refer to the Unit 7 test summary report.

## [1.1.0] - 2026-11-29
### Fixed
- D1 (high): a wrong password could receive a token if ZTA_RISK_THRESHOLD was set above 0.40. Credentials are now a hard gate.
- D2 (high): a personnel row deleted directly in SQLite was not reported. Verification now lists `missing_records`.
- D3 (medium): a Redis outage made login and /health return HTTP 500. Both now fail closed with HTTP 503.
- D4 (high): stored cross-site scripting through names. The UI escapes all server data and the rules reject markup.
- D5 (medium): no security headers. CSP, X-Content-Type-Options, X-Frame-Options and Referrer-Policy are now sent.
- D6 (low): `/api/audit/log?limit=` accepted 0, negative and huge values. It is now bounded to 1-500.
- D7 (low): text fields had no length limit. Limits of 16-80 characters now apply.
### Changed
- D8: default ZTA_RISK_THRESHOLD lowered from 0.35 to 0.20, following the Unit 6 threshold sweep.
- CI: weekly scheduled run and a pip-audit dependency check (preventive maintenance).
### Known limitations (open)
- L1: no account lockout or rate limit on login (test ST-13 is marked xfail). Planned for 1.2.0.
- L2: no log-out or token revocation; L3: no delete endpoint; L4: audit chain head not anchored outside the database.

## [1.0.0] - 2026-11-27
- Integrated system delivered in Unit 6.
