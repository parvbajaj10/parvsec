# Class 15 - Test/CI-Adjacent Data Leakage (Two-Stage Detection)

CWE-200 / CWE-532 · Severity: typically Medium-High depending on data type

## What this is

A target-specific finding class: test workflows that LEAK production-shaped data through CI run logs, artifacts, or chat notifications.

Pattern: a Playwright / Appium / API integration test runs against a staging-or-prod environment, hits real user APIs to acquire OTPs or PII, then either:
- `print()` the response (test logs are publicly readable for CI run logs)
- Uploads the response as an artifact (artifacts are retained 90 days, downloadable)
- Posts to Slack via webhook (depending on channel privacy)
- Writes to S3 bucket (depending on bucket policy)

The data flowing through includes:
- **OTPs** - even though they're per-session and time-limited, leakage during the window enables account takeover
- **Mobile numbers** - SG `^[89]\d{7}$`, IN `^[6-9]\d{9}$` - KYC-grade PII
- **Email addresses** in fixtures or response bodies
- **Auth tokens / session cookies** - usable directly
- **KYC-related fields** - names, DOB, ID numbers, addresses (high-impact under regulatory scope, e.g. the applicable regulatory framework 8 / 11)

## Two-stage detection model

This class is unusual because the YAML alone doesn't show the leak. The workflow looks innocent ("runs test"). The leak source is in the TEST CODE.

**Stage 1 - YAML signal**: identify workflows that have any of these:

1. Artifact upload of test output:
   ```yaml
   - uses: actions/upload-artifact@v4
     with:
       path: |
         test-results/
         playwright-report/
         appium-logs/
   ```

2. Slack/MS-Teams/webhook posting from test output:
   ```yaml
   - run: |
       curl -X POST $SLACK_WEBHOOK -d "$(cat test-output.log)"
   ```

3. S3 upload of test output:
   ```yaml
   - run: aws s3 cp test-results/ s3://ci-test-reports/ --recursive
   ```

4. Pipe-to-log patterns:
   ```yaml
   - run: pytest -s    # -s disables capture; stdout goes to run log
   - run: npm test    # if tests use console.log()
   ```

5. Failure-screenshot patterns (Playwright/Cypress/Appium):
   ```yaml
   - uses: actions/upload-artifact@v4
     if: failure()
     with:
       name: failure-screenshots
       path: screenshots/
   ```

Any of these is a Stage-1 hit. File path is the workflow.

**Stage 2 - Code drill**: read the test code in `~/code/<repo>/` that the workflow invokes. Look for:

### OTP leaks

```python
# bad - <repo>/tests/test_login.py
otp = api.request_otp(phone_number)
print(f"OTP received: {otp}")              # ← logged
return otp
```

Grep patterns:
- `print.*otp`, `print.*verification`, `print.*code`, `print.*token`
- `console\.log.*otp`, `console\.log.*verification`, `console\.log.*code`
- `logger\.info.*otp` / `log\.info.*otp` (Java/Kotlin)
- `System\.out\.println.*otp` (Java)
- `puts.*otp` (Ruby)

### Mobile number leaks

end users are primarily SG and IN.

- SG: `^[89]\d{7}$` (8 digits, starts with 8 or 9; could be prefixed `+65`)
- IN: `^[6-9]\d{9}$` (10 digits, starts with 6-9; could be prefixed `+91`)
- Generic: `^\+?[1-9]\d{6,14}$` (E.164)

Grep:
```bash
grep -rE "(print|console\.log|logger\.info|puts).*(mobile|phone|msisdn)" ~/code/<repo>/tests/
```

Also: hardcoded test phone numbers in fixtures:
```bash
grep -rnE "\+?(91|65)?[\s-]?[6-9][0-9]{6,9}" ~/code/<repo>/tests/ ~/code/<repo>/fixtures/ ~/code/<repo>/__tests__/
```

Beware false positives in regex-only matches - verify each hit is actually a phone (not a PIN code, account number, etc.).

### Email leaks

```bash
grep -rnE "(print|console\.log|logger\.info).*@(gmail|yahoo|hotmail|outlook|example|test|example)\." ~/code/<repo>/tests/
grep -rnE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" ~/code/<repo>/fixtures/
```

### Token / session leaks

```bash
grep -rnE "(print|console\.log|logger\.info).*(token|cookie|session|jwt|bearer)" ~/code/<repo>/tests/
```

Including:
- Cypress: `cy.getCookie('session').then(c => console.log(c))`
- Playwright: `await context.cookies()` followed by log
- Appium: `driver.get_session_id()` followed by log
- REST clients: `console.log(response.headers['set-cookie'])`

### KYC / production-data leaks

Hardcoded test data that mirrors production:
- IDs that match real ID-card formats (NRIC `S1234567A`, Aadhaar 12-digit, PAN `AAAAA1234A`)
- Real-looking DOBs combined with names
- Production-like account numbers

These hit on hardcoded values in fixtures and in test bodies.

### Calls to production endpoints from tests

```bash
grep -rnE "api\.example\.com|app\.example\.com|prod-" ~/code/<repo>/tests/ ~/code/<repo>/playwright.config.*
grep -rE "BASE_URL.*prod" ~/code/<repo>/
```

Tests should hit `staging-` or `dev-` endpoints, never `api.example.com`. Hits here mean the test is generating REAL OTPs against REAL users.

## Detection signals - stage 1

```bash
# all test-runner repos / workflows
find <mirror>/ -name "*.yml" | xargs grep -l "playwright\|appium\|pytest\|cypress\|jest\|robot" 2>/dev/null

# of those, which upload artifacts / post to slack / write to s3
grep -l -A 30 "playwright\|appium\|pytest\|cypress" <mirror>/*.yml | \
  xargs grep -l "upload-artifact\|SLACK_WEBHOOK\|aws s3 cp\|aws s3 sync"
```

## Detection signals - stage 2

Per stage-1 hit, drill into the repo:

```bash
REPO_PATH=~/code/$REPO_NAME
[ -d "$REPO_PATH" ] || echo "MISSING: $REPO_PATH - fetch repo to complete stage 2"

# OTP / token logging
grep -rn -E "(print|console\.log|logger\.|System\.out\.println|puts).*(otp|verification|code|token|cookie|session)" "$REPO_PATH/tests/" 2>/dev/null

# phone numbers
grep -rn -E "(print|console\.log|logger\.).*mobile|phone|msisdn" "$REPO_PATH/tests/" 2>/dev/null
grep -rn -E "\+?(91|65)[\s-]?[6-9][0-9]{6,9}" "$REPO_PATH/tests/" "$REPO_PATH/fixtures/" 2>/dev/null

# emails
grep -rn -E "[a-zA-Z0-9._%+-]+@(example|gmail|yahoo|test|example)\." "$REPO_PATH/tests/" 2>/dev/null

# prod endpoints
grep -rn -E "api\.example\.com|prod-" "$REPO_PATH/tests/" "$REPO_PATH/playwright.config"* 2>/dev/null
```

## Filing the finding

A real Class 15 finding has BOTH stages:

- Stage 1: workflow file + line that uploads/posts/logs the data
- Stage 2: source file + line in test code where the leak originates

Cite both as source/sink:
- `source_file: <mirror>/<repo>/test-suite.yml`, line N - upload-artifact step (data EXFIL)
- `sink_file: ~/code/<repo>/tests/test_login.py`, line M - print(otp) (data SOURCE)

(Yes, source/sink labels are inverted vs. injection patterns - here the SINK is where data exits to the world.)

## In `--quick` mode

Only stage 1 is performed. File the finding as `confidence: low` with a note:

```
This finding was filed in --quick mode. Stage 2 (drill into the
underlying test code to confirm a literal data-logging source) was
not performed. Re-run with --deep to confirm.
```

## False positives

- Test uploads artifacts but the artifacts contain ONLY mock/fixture data with no PII - verify in stage 2.
- Test prints OTP but the OTP was generated by a mock OTP provider in a test-only namespace - verify.
- Slack webhook posts only the test-run summary (pass/fail counts) - not a leak.
- Stage 1 hit but stage 2 finds the data-logging path is gated behind `if env.LOG_VERBOSE:` - flag as Low.

## Mitigations

**Effective**:

- Remove all logging of OTPs, tokens, cookies, phone numbers, emails from test code.
- For necessary debug output, use opt-in flags that DEFAULT to off (`if os.getenv('DEBUG_VERBOSE'):`) AND make CI never set the flag.
- For test fixtures, use synthetic data that cannot collide with real users (e.g., phone numbers in the `+65 9999XXXX` range that the platform recognizes as test-only).
- Move integration tests off shared run logs entirely - write them to a test artifact that requires explicit sign-in to retrieve.
- Restrict artifact retention to <14 days for test workflows.

**Ineffective**:

- Trusting "the test data is fake". Drift over time leads to real users in fixtures.
- Slack channel privacy alone - channel membership changes over time; the data persists.

## Severity

| Data leaked | Severity |
|---|---|
| OTPs (per-session, time-limited) into public log + writes to user accounts | **High** |
| Mobile numbers + emails (KYC PII under the applicable regulatory framework scope) | **High** |
| Auth tokens / session cookies | **Critical** |
| Generic test stack traces without secret content | **Informational** |
| Mock data only confirmed in stage 2 | Not a finding |

## Real-world examples

- the two-stage test-data pattern described above
- internal `api-tests` Slack-notification chain
- (Generic) - Pinterest CI/CD breach 2023 root-caused similarly

## Tools reference

- `tracee-action` (Aqua) - runtime profiling of CI processes; detects unexpected log output of structured patterns
- TruffleHog - entropy + format-based secret detection (catches tokens, less so phones/emails)
- Target-specific phone/email formats and allowlists belong in the context
  pack, not in this reference.
