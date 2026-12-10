# False positive guard

Every finding must clear all three gates before appearing in the main report.
This is not bureaucracy - it is the mechanism that makes the difference between
a threat model your engineers act on and one they file and ignore.

Run this gate for every single finding before writing it to the output.

---

## Gate 1 - Evidence check

**Question**: Is there concrete, specific evidence that this condition exists
in this system - not just that it is a common vulnerability class?

### Evidence weight table

| Evidence type | Weight | Example |
|---|---|---|
| Repo scan: specific file and line number | Strong | "routes/admin.js:87 - no role middleware on DELETE route" |
| Repo scan: configuration file | Strong | "terraform/iam.tf:34 - wildcard resource on Lambda role" |
| Context file explicit | Strong | "controls.md: WAF checkbox unchecked" |
| Context file implicit | Medium | "arch.md lists Stripe integration; no webhook HMAC found in repo scan" |
| DFD annotation in arch-dfd.md | Medium | "DFD annotates DF-12 as 'no HMAC verification - tech debt'" |
| Incident history match | Medium | "incidents.md: previous credential stuffing incident confirms T-01 is realistic" |
| Structural inference from tech stack | Weak | "Django apps commonly have CSRF issues when decorators are misapplied" |
| General vulnerability class for app type | None | "Web applications often have SQL injection vulnerabilities" |

**Rules:**
- Strong evidence → include at stated priority
- Medium evidence → include but tag `[PARTIALLY ASSUMED - verify against <specific thing>]`
- Weak evidence only → finding becomes `[ASSUMED]`, automatically capped at P3
- No evidence → exclude; log in appendix with reason

**Every finding must include its evidence source in the `Evidence:` field.**
A finding with no evidence source does not proceed.

**Special case - unknown = finding:**
If a control is not present in controls.md and cannot be confirmed in the repo,
the absence itself is evidence. "No rate limiting found in middleware scan of
routes directory" is strong evidence of a rate limiting gap. Absence of evidence
is evidence of absence when you have done a thorough scan.

---

## Gate 2 - Specificity check

**Question**: Can this finding be expressed in full threat grammar with
all fields populated from specific evidence?

Run this mental checklist for every candidate finding:

```
□ Attacker: Is this a named profile from the attacker profiler (T-01, T-02...)?
  If the attacker is described as "an attacker" or "a malicious user" → FAIL.
  Assign a profile or exclude.

□ Asset: Is this a named entry from the asset inventory (A-01, A-02...)?
  If the asset is described as "the database" or "sensitive data" → FAIL.
  Name the specific asset with its ID or exclude.

□ Action: Is the attack action specific to this codebase?
  If the action could apply to any web application → FAIL.
  Name the specific endpoint, function, or configuration item.

□ Weakness: Is the weakness located at a specific file:line or config entry?
  If the weakness is described as "missing validation" with no location → FAIL.
  Name the location or mark as [ASSUMED] and downgrade.

□ Goal: Is the attacker's goal a specific business or data outcome?
  If the goal is "gain access" or "cause harm" → FAIL.
  State what data is exfiltrated, what operation is performed, what fraud is enabled.
```

Any checkbox that fails = the finding either needs to be rewritten until
it passes, or excluded from the main report.

**The editorial question:**
Read the finding aloud as if you are presenting it to the engineering lead.
Would they immediately know which file to open? Would they be able to
reproduce the issue themselves using only the threat statement?

If yes → passes Gate 2.
If they would need to ask "which endpoint?" or "which database?" → fails Gate 2.

---

## Gate 3 - Exploitability check

**Question**: Given this org's actual deployment model, trust boundaries,
and attacker starting position, is this attack path reachable in practice?

### Deployment posture questions

Pull these answers from arch.md and controls.md:

**What is the attacker's realistic starting position?**
- `T-01 (external, unauthenticated)` - can only reach internet-facing services.
  Findings that require network adjacency or internal access are not P1 for this actor.
- `T-03 (insider, valid account)` - can reach anything the role permits.
  Findings that require privilege escalation from this starting point are realistic.
- `T-05 (supply chain)` - can execute code in the build environment.
  Findings that require access to CI secrets or artifact registry are realistic.

**What does the network posture look like?**
If the vulnerable component is in a private subnet with no public path:
- Requires a prior foothold to reach → note the precondition explicitly
- Do not cap at P3 - SSRF, compromised third-party, or insider could provide the foothold
- Do cap at P2 unless there is also evidence of a realistic prior-foothold path

**Are there existing controls that reduce exploitability?**
Pull from controls.md. If a WAF is deployed:
- A simple SQLi finding against a WAF-protected endpoint is P3, not P1
- A SQLi finding that bypasses the WAF (specific WAF bypass technique) is still P2/P1
  (do not assume WAF coverage is complete)

### Adjustment rules from exploitability check

| Condition | Adjustment |
|---|---|
| Asset in private subnet, no public path, no evidence of SSRF | Require prior foothold as precondition; do not reduce priority |
| Requires stacking 3+ unconfirmed vulnerabilities | Cap at P3; note chain |
| Existing verified control reduces exploitability | Reduce Exploitability score by 1 in DREAD |
| Attack requires physical access | Cap at P3 unless insider threat actor applies |
| Only works on specific version and version is confirmed current | Full priority |
| Only works on specific version and version is unconfirmed | Mark [ASSUMED: verify version]; reduce by 1 tier |

**The P1 test:**
A finding is P1 only if a realistic attacker (matching one of the named
profiles at their stated starting position) can execute it without needing
another unconfirmed vulnerability to precede it.

If it requires a chain of 3 unconfirmed steps → maximum P2 with all
prerequisite steps documented as separate findings.

---

## Excluded findings appendix

Do not silently drop findings that failed a gate. Every excluded finding
must appear in the appendix. This serves two purposes:
1. Shows reviewers the model thought about this and consciously excluded it
2. Provides a tracking list for future runs when the situation may have changed

```markdown
## Excluded findings

| Candidate finding | Gate failed | Reason | Disposition |
|---|---|---|---|
| JWT `none` algorithm attack | Gate 1 | jwt.verify() confirmed in repo - library rejects none algorithm | Excluded: not applicable to current library version |
| RDS snapshot exfiltration | Gate 3 | Snapshots in separate restricted account - not reachable from app tier | Excluded: requires cross-account compromise not in scope |
| Admin panel brute force | Gate 1 | No admin panel found in repo scan - confirmed with team | Excluded: component does not exist |
| S3 bucket ACL misconfiguration | Gate 2 | Rewritten as TH-06 with specific bucket name and ACL config | Merged into TH-06 |
```

The appendix is not a dumping ground - it is a record of deliberate
exclusion decisions. Each entry must have a specific reason.

---

## Gate outcomes summary

```
Finding passes all three gates
  → Include in main report at stated priority tier
  → Findings built on [ASSUMED] evidence: cap at P3 regardless of DREAD score

Finding fails Gate 1 (no evidence)
  → Exclude
  → Log in appendix with reason

Finding fails Gate 2 (not specific enough)
  → Attempt rewrite (one attempt)
  → If rewrite succeeds: include at potentially reduced priority
  → If rewrite fails: exclude and log in appendix

Finding fails Gate 3 (not reachable from realistic starting position)
  → Downgrade to P3 or P4 with documented precondition
  → Do not exclude - document the precondition chain required

Finding built entirely on [ASSUMED] entries
  → Include as P3 with every assumption tagged
  → These are risks the org has not verified, not confirmed vulnerabilities
  → Owner responsibility is to verify assumptions, not necessarily fix
```
