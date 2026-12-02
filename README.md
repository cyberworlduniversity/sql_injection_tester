# CWU SQL Injection Tester

A Python command-line tool for conservative SQL injection **indicator detection** on web applications you own or are explicitly authorized to assess.

> **Authorization required.** Only scan systems you own or have explicit written permission to test. The scanner requires `--authorized`. You are responsible for obtaining permission and complying with applicable laws and testing rules.

## Capabilities

- Tests URL query parameters and same-origin HTML forms.
- Identifies SQL error signatures that appear only after quote probes.
- Compares responses from paired boolean probes.
- Produces JSON reports with timestamps, request counts, findings, and errors.
- Supports public targets by default and explicitly opted-in private lab targets.
- Includes local HTTP integration tests that do not contact external systems.

The scanner uses conservative, non-destructive probes. It does **not** perform UNION-based extraction, database enumeration, stacked queries, writes/deletes, time-delay tests, or out-of-band callbacks. A finding is an indicator requiring manual validation, not proof of exploitability. A clean result does not prove an application is secure.

## Safety controls

- Private, loopback, link-local, and reserved IP targets are blocked by default.
- Redirects are not followed; cross-origin form actions are skipped.
- POST form testing is disabled unless `--allow-post` is explicitly supplied.
- Response bodies are capped at 2 MiB; forms, fields, and query parameters are capped.
- Request count, delay, and timeout values are bounded.
- TLS certificate verification is enabled by default.

The DNS check is a practical safeguard, not a complete defense against DNS rebinding or hostile network routing. Use a dedicated lab and network egress controls for local testing. Do not use POST mode against forms that change application state.

## Requirements

- Python 3.10+
- pip
- Network access to the authorized target

## Install from source

```bash
git clone https://github.com/cyberworlduniversity/sql_injection_tester.git
cd sql_injection_tester
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
```

The installation provides both commands:

```bash
cwu-sqli --help
python sql_injection_tester.py --help
```

## Usage

Scan a public endpoint you are authorized to assess:

```bash
cwu-sqli "https://your-authorized-test-host.example/search?q=test" --authorized --output report.json
```

For an intentionally vulnerable local lab such as DVWA, explicitly allow private targets:

```bash
cwu-sqli "http://127.0.0.1/dvwa/" --authorized --allow-private-targets
```

POST form testing is disabled by default because submissions can change application state. Enable it only for a dedicated, harmless test form:

```bash
cwu-sqli "https://your-authorized-test-host.example/search" --authorized --allow-post
```

Tune request intensity and save a report:

```bash
cwu-sqli "https://your-authorized-test-host.example/search?q=test" \
  --authorized --delay 0.5 --timeout 10 --max-requests 150 --output report.json
```

## Options

| Option | Purpose | Default |
|---|---|---|
| `--authorized` | Confirm ownership or written permission; required | Off |
| `--allow-private-targets` | Allow private/loopback targets for an authorized local lab | Off |
| `--allow-post` | Test POST forms; only use with a safe test form | Off |
| `--delay` | Delay between requests (0–10 seconds) | 0.3 |
| `--timeout` | Per-request timeout (1–60 seconds) | 10 |
| `--max-requests` | Upper request limit (1–2000) | 250 |
| `--insecure` | Disable TLS certificate validation; not recommended | Off |
| `--output` | Save a JSON report | None |

Exit codes: `0` no indicators found, `1` one or more indicators found, `2` invalid input or scan setup error.

## Tests

Run the full test suite, including local-only HTTP integration tests:

```bash
python -m unittest discover -s tests -v
python -m compileall -q .
```

GitHub Actions tests Python 3.10, 3.11, 3.12, and 3.13 on pushes and pull requests.

## Limitations

- This is not a replacement for a professional DAST tool or manual security review.
- JavaScript-generated forms, complex authentication, CSRF workflows, JSON APIs, GraphQL, and application-specific request signing are not covered.
- Boolean-differential detection is heuristic and can miss vulnerabilities or report false positives.
- POST forms require explicit opt-in; only use that option with a safe, dedicated test endpoint.
- DNS checks do not replace network-level egress controls.
- The scanner does not attempt authentication bypass, data extraction, or destructive verification.

## Responsible use

Use a dedicated test environment and test account, keep request limits low, avoid sensitive data, and stop if the application becomes unstable. Follow the target owner's rules of engagement and responsible-disclosure process.

## Author

Cyber World University — [GitHub organization](https://github.com/cyberworlduniversity)
