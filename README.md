# AuthGuard

A policy-driven framework for integrated REST API authorization and detection assurance.
This is the final-year project for Shaan Shrestha (6CS007, University of Wolverhampton / Herald College Kathmandu).

AuthGuard checks one test scenario against three separate expectations, all taken from an
independently written policy:

| Layer | Question |
|---|---|
| Authorization | Did the API allow or deny the request as the policy says? |
| Logging | When the API denied the request, did it emit the required event with the mandatory fields? |
| Detection | Did the required (Sigma-subset) rule fire on that event, and did no rule fire when none should? |

Each test gets one of these verdicts: `pass`, `authorization_failure`, `logging_failure`,
`detection_failure`, `combined_failure`, `inconclusive` or `unsupported`.

## Layout

```
authguard/      the tool: policy loader + target allowlist, test generator, runner, Sigma-subset detector, diagnosis
lab_api/        a deliberately configurable FastAPI demo API with dummy users and invoices (the only allowed target)
config/         the independent policy (policy.yaml) and detection rules (rules/*.yml)
tests/          end-to-end tests with labelled faults and negative scope tests
```

## Run

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

1. Start the lab API in terminal 1. Set `LAB_FAULTS` to inject faults:

   ```powershell
   $env:LAB_FAULTS="bola"; .venv\Scripts\uvicorn lab_api.main:app --host 127.0.0.1 --port 8000
   ```

   The available faults are `bola`, `bfla`, `no_deny_log` and `log_missing_actor`. You can combine them with commas.

2. Run AuthGuard in terminal 2. It writes a JSON report to `reports/run-<id>.json`:

   ```powershell
   .venv\Scripts\python -m authguard config/policy.yaml
   ```

3. Run the tests:

   ```powershell
   .venv\Scripts\python -m pytest -q
   ```

The lab uses SQLite by default. To use PostgreSQL instead, run `docker compose up -d` and set
`DATABASE_URL=postgresql+psycopg://authguard:authguard-lab@127.0.0.1:5432/authguard_lab`.

## Safety controls

- The policy loader only accepts loopback targets (`127.0.0.1`, `localhost` or `::1`). Policy paths must be relative to the target, and the HTTP client never follows redirects.
- The number of requests per run is capped by `max_requests`, and every request has a timeout.
- Reports never include tokens. Each report records `policy_sha256`, `rules_sha256`, the run ID and a request ID for every test.
- If the log source is missing, the result is `inconclusive`, not a failure. Rule constructs that AuthGuard cannot evaluate are reported as `unsupported` and never count as a pass.

## Status (Dec 2026)

Done:

- Lab API
- Authorization runner
- Request-to-event correlation
- Required-log checks
- Single-event Sigma subset
- JSON report

Planned (see the proposal's Gantt chart):

- Evidence storage in PostgreSQL with Alembic
- OpenAPI loader
- HTML and CSV reports
- pySigma integration
- A labelled set of about 28 scenarios
- Baseline A/B comparison scripts
