---
artifact: parvsec-context
schema_version: "2.0"

# --- identity -------------------------------------------------------------
context_id:            # REQUIRED. slug; must equal this pack's directory name
display_name:          # human label, e.g. "Acme Corp" / "HackerOne: Acme VDP"
engagement_type:       # REQUIRED. one of:
                       #   bug-bounty        public/private VDP or paid program
                       #   client-pentest    scoped, contracted assessment
                       #   personal          your own systems / homelab
                       #   employer          internal review of your employer's code
                       #   ctf               capture-the-flag event
                       #   code-audit        source-only review, no live target
                       #   research          vuln research on OSS you don't own
status: active         # active | paused | closed
created:               # YYYY-MM-DD
last_reviewed:         # YYYY-MM-DD

# --- lane enablement ------------------------------------------------------
# Which parvsec lanes this pack authorizes. The blackbox and ctf lanes are
# HARD-GATED on these flags plus the authorization block below.
lanes:
  code: true           # source review - safe, no target interaction
  blackbox: false      # live-target testing - requires authorization block
  ctf: false           # autonomous CTF solving - requires ctf block
---

# 1. Authorization

**The blackbox lane refuses to run unless this section is filled in.** This is
not paperwork; it is the difference between testing and intrusion.

- **Authorized by:**        person/entity granting permission
- **Authority basis:**      program policy URL | signed SOW | "I own this" | CTF rules
- **Evidence of scope:**    link to the program's scope page, SOW section, or asset list
- **Valid from / until:**   YYYY-MM-DD → YYYY-MM-DD
- **Safe harbour:**         does the program offer it? link the clause
- **Contact for issues:**   who to notify if something breaks

# 2. Scope

## In scope

Be explicit. The blackbox lane will only touch hosts matching these entries,
and treats anything else as out of scope even if it is reachable.

- **Domains / wildcards:**   e.g. `*.example.com`, `api.example.com`
- **IP ranges:**
- **Mobile apps:**
- **APIs:**
- **Source repositories:**   for the code lane - org/repo or local paths
- **Cloud accounts:**

## Out of scope

- **Hosts / paths explicitly excluded:**
- **Third-party services:**  usually out of scope even when reachable
- **Known-ignored findings:** what the program says it will not accept

## Prohibited techniques

Default-deny list the blackbox lane enforces. Most programs forbid all of these.

- [ ] Denial of service / stress / volumetric testing
- [ ] Automated scanning above the stated rate limit
- [ ] Social engineering / phishing of staff or users
- [ ] Physical access attempts
- [ ] Destructive actions (delete, overwrite, mass-modify)
- [ ] Accessing or exfiltrating other users' real data
- [ ] Pivoting beyond the first compromised host
- [ ] Persistence / backdoors

# 3. Rules of engagement

- **Max request rate:**        overrides `PARVSEC_BLACKBOX_MAX_RPS`
- **Testing window:**          hours/timezone when testing is permitted
- **Proof-of-concept depth:**  observe-only | benign PoC | full exploitation
- **Data handling:**           what to do if you touch real user data (stop, report, purge)
- **Reporting destination:**   program submission form, client contact, local file
- **Duplicate policy:**        does the program dedupe against known issues?

# 4. Test credentials

Never put live secrets in this file if the pack is version-controlled - point
at an env var or a secret manager instead.

| Role | Username | Secret source | Notes |
|:--|:--|:--|:--|
| low-priv user  |  | `$PARVSEC_CRED_USER_A` | for IDOR/BOLA pairs |
| second user    |  | `$PARVSEC_CRED_USER_B` | the "victim" account |
| admin          |  | `$PARVSEC_CRED_ADMIN`  | if provided |

Two same-privilege accounts are what make authorization testing possible. If
the engagement gives you only one, say so - the blackbox lane will skip
cross-tenant checks rather than guess.

# 5. Target profile

- **Product in one line:**    what it does, who uses it
- **Primary domains:**
- **Tech stack (observed or known):**
- **Frameworks:**
- **Datastores:**
- **Cloud / hosting:**
- **CDN / WAF:**              affects both evasion-free testing and false negatives
- **Auth mechanism:**         session cookie | JWT | OAuth | SAML | API key
- **Tenancy model:**          single | multi-tenant; how tenants are keyed
- **Notable integrations:**

# 6. Architecture and trust boundaries

Fill what you know; the code and blackbox lanes both consume this.

- **Internet-facing:**
- **Authenticated surface:**
- **Internal-only:**
- **Data tier:**
- **Third-party / vendor:**

For each boundary: what enforces the crossing, and what happens if it fails.

# 7. Edge and gateway controls

- **Gateway / proxy:**            e.g. Kong, Envoy, ALB, Cloudflare, API Gateway
- **Headers stripped at edge:**   forging these is an authz bypass if not stripped
- **Headers injected at edge:**   what downstream trusts
- **WAF:**                        vendor, block or log mode
- **Rate limiting:**

# 8. Identity and authorization model

- **Authentication:**
- **Session / token shape:**       cookie flags, JWT claims, expiry
- **Authorization model:**         RBAC | ABAC | ownership checks; enforced where
- **Object-ownership check:**      the function that decides "is this yours"
- **Service-to-service auth:**
- **Step-up auth required for:**
- **Admin surfaces:**

# 9. Crown jewels

Ranked. What an attacker actually wants here.

| # | Asset | Where it lives | What protects it | Blast radius if lost |
|:--|:--|:--|:--|:--|

# 10. Data classification

| Class | Examples | Storage | Encryption | Retention |
|:--|:--|:--|:--|:--|

# 11. Compliance regime

Frameworks that apply and which controls findings should map to. Leave blank
for bug bounty and CTF - it drives the compliance field in reports only.

# 12. Known compensating controls

Controls the finding-judge should credit when rating exploitability. Mark each
as **verified** (you checked) or **claimed** (someone told you). The judge
under-rates real findings if it credits unverified controls, so be honest.

| Control | Where enforced | Verified? | Evidence |
|:--|:--|:--|:--|

# 13. Severity calibration

Deviations from the shipped severity matrix for this engagement. Examples:
"no PII in this system → downgrade profile IDOR to Low"; "payments platform →
any authz gap on a money path is Critical"; "bug bounty → use the program's
published severity table instead of ours".

- **Severity source:**   parvsec-default | CVSS 3.1 | program table | client scale
- **Overrides:**

# 14. Threat priorities

What the owner is most worried about, in their words. Shapes reviewer emphasis
and CTF category ordering - not correctness.

# 15. Accepted risks

Things already known and accepted. The dedup-correlator suppresses these.
Detailed entries go in this pack's `accepted-risk-patterns.md`.

# 16. CTF configuration

Only used when `engagement_type: ctf` and `lanes.ctf: true`.

- **Platform URL:**
- **Platform type:**        auto | ctfd | rctf | htb | wargame | custom  (auto = fingerprint it)
- **Auth method:**          token | credentials
- **Token env var:**        e.g. `$PARVSEC_CTF_TOKEN`
- **Username / password env vars:**
- **Team or user mode:**    team | user
- **Event window:**         start → end
- **Category priority:**    e.g. web, misc, crypto, forensics, rev, pwn
- **Per-challenge step budget:** default 25
- **Flag format regex:**    e.g. `flag\{[^}]+\}` - used to recognize a win early
- **Rules:**                hint costs? flag-sharing banned? rate limits?
- **Out of scope:**         platform infrastructure itself is almost always OFF LIMITS

# 17. Engagement log

Running notes. What you tried, what the target does, dead ends worth remembering.
The value of a pack compounds - a second pass reads this before re-testing.
