# Anti-patterns - what generic AI threat modeling looks like

This file is the critic's checklist. Read it after Phase 5 and delete or rewrite
any finding that matches these patterns.

---

## Boilerplate threats to delete on sight

These are the most common generic outputs. If any finding resembles these, it is
a false positive from a prompt-level pattern, not a real analysis of this codebase.
Delete them unless you can make them specific enough to pass Gate 2.

| Generic form | Why it's worthless | What specificity looks like |
|---|---|---|
| "SQL injection on database" | Every web app has a DB. Which endpoint? Which query? What table? | "T-01 can dump the `orders` table via SQLi on `/api/v1/search?q=` - parameterized query missing in `SearchRepository.java:187`" |
| "Sensitive data in transit without encryption" | Every finding needs: which data, which transit path, which protocol is actually used | "DF-04 (app → analytics service) sends raw user emails over HTTP because `ANALYTICS_SSL=false` is set in the staging config committed to repo" |
| "Weak password policy" | Requires evidence: what is the actual policy? Where is it enforced? | "Auth0 tenant config shows minimum password length of 6 with no breach detection - confirmed via context/identity.md" |
| "Insufficient logging and monitoring" | Too vague. Which events aren't logged? Where would they need to go? | "Failed sudo attempts on EC2 instances are not forwarded to CloudWatch - confirmed by absence of `/etc/rsyslog.d/sudo.conf` in repo IaC" |
| "Denial of service attack possible" | Which endpoint? What resource does it exhaust? What's the payload? | "T-01 can exhaust Lambda concurrency on `/api/report/generate` by submitting large date ranges - no timeout or concurrency limit set in `template.yaml`" |
| "Unauthorized access to admin functions" | Which admin function? Missing what check? Evidence? | "T-03 (viewer role) can call `DELETE /api/admin/users/:id` - no role check in `admin.js:203`, only the `/admin` prefix is guarded by middleware" |
| "Cross-site scripting (XSS)" | Which parameter? Reflected or stored? Which template? | "Stored XSS via `profile.bio` field - rendered unescaped in `templates/profile.html:44` using `{{ user.bio | safe }}`" |

---

## Generic attacker descriptions to rewrite

These are signals the attacker profiler output wasn't used:

- "an attacker" → must be a named profile (T-01, T-02…)
- "a malicious user" → same
- "a threat actor" → same
- "an insider" → which insider profile? What access level?
- "a nation-state" → only include if ORG_CONTEXT makes this plausible

If you cannot assign a profile, the finding either needs a new profile created
or should be excluded from the report.

---

## Generic asset references to rewrite

- "sensitive data" → name the classification tier and the asset ID
- "the database" → which DB engine, which schema, which table
- "credentials" → whose credentials, stored where, which format
- "the API" → which endpoint, which method
- "the application" → which service, which component

---

## Over-counting red flags

If the report has >20 findings, run this check first before the false positive gate:

1. Count findings in each STRIDE category. If any category has >4, check for
   duplicates framed differently.
2. Check if any two findings share the same asset AND attacker profile - they
   are usually the same finding described twice.
3. Check if any findings differ only in severity framing - "could exfiltrate"
   vs. "may allow access to" for the same asset/attacker pair.

Target: 10-20 findings total. A report with 8 sharp findings is better than
one with 30 generic findings.

---

## Compliance-padding to remove

Findings that are really compliance reminders rather than threat findings:

- "Encryption at rest is required by PCI DSS" - this is a control gap, not a threat
- "Audit logging is required for SOC 2" - same
- "Password policy must meet NIST 800-63B" - same

These belong in the control advisor output, not in the STRIDE threat table.
The STRIDE table is for threats. Controls are responses to threats.

---

## The final editorial question

After the critic pass, read each remaining finding and ask:

> "If I sent this finding to the engineering team lead with this exact wording,
> would they immediately know what to fix and where to look in the codebase?"

If the answer is "they'd need to ask follow-up questions to understand the scope,"
the finding is not specific enough. Rewrite it or exclude it.

If the answer is "yes, they'd know exactly which file and endpoint to look at,"
the finding passes.
