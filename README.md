# CWU SQL Injection Tester

A Python command-line tool for conservative SQL injection **indicator detection** on web applications you own or are explicitly authorized to assess.

> **Authorization required.** Only scan systems you own or have explicit written permission to test. The scanner requires the `--authorized` confirmation flag. You are responsible for obtaining permission and complying with applicable laws and testing rules.

## What it checks

- URL query parameters and same-origin HTML forms.
- SQL error responses that appear only after a quote probe.
- Boolean response differences using paired true/false conditions.
- Form methods, redirects, timeouts, request limits, and connection errors.
- JSON reports containing timestamps, request counts, findings, and scan errors.

The scanner deliberately uses conservative, non-destructive probes. It does **not** perform UNION-based extraction, database enumeration, stacked queries, writes/deletes, time-delay tests, or out-of-band callbacks. A finding is an indicator that requires manual validation, not proof of exploitability. A clean result does not prove an application is secure.

## Requirements

- Python 3.10+
- Internet access to the authorized target
- Dependencies in `requirements.txt`

## Install

```bash
git clone https://github.com/cyberworlduniversity/sql_injection_tester.git
cd sql_injection_tester
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

Always start with a local lab such as DVWA or WebGoat.

```bash
python sql_injection_tester.py --help
python sql_injection_tester.py http://127.0.0.1/dvwa/ --authorized
```

Save a report and control scan intensity:

```bash
python sql_injection_tester.py https://your-authorized-test-host.example/search?q=test \
  --authorized --delay 0.5 --timeout 10 --max-requests 150 --output report.json
```

Options:

| Option | Purpose | Default |
|---|---|---|
| `--authorized` | Confirm ownership or written permission; required | Off |
| `--delay` | Delay between requests (0–10 seconds) | 0.3 |
| `--timeout` | Per-request timeout (1–60 seconds) | 10 |
| `--max-requests` | Upper request limit (1–2000) | 250 |
| `--insecure` | Disable TLS certificate validation; avoid unless necessary | Off |
| `--output` | Save a JSON report | None |

Exit codes: `0` no indicators found, `1` one or more indicators found, `2` invalid input or scan setup error.

## Validation

```bash
python -m compileall -q .
python -m unittest discover -s tests -v
```

GitHub Actions runs compilation and unit tests on pushes and pull requests.

## Limitations

- The scanner is not a replacement for a professional DAST tool or manual review.
- JavaScript-generated forms, complex multi-step authentication, CSRF workflows, JSON APIs, GraphQL, and application-specific request signing may not be covered.
- Boolean-differential detection uses response similarity heuristics and can miss vulnerabilities or report false positives.
- The tool does not attempt authentication bypass, data extraction, or destructive verification.
- Run only against a test account and non-production environment where possible.

## Responsible use

Use a dedicated test environment, keep request limits low, avoid sensitive data, and stop if the application becomes unstable. Follow the target owner's rules of engagement and responsible-disclosure process.

## Author

Cyber World University — [GitHub organization](https://github.com/cyberworlduniversity)
