# Attacker profiler

## Input
- `ORG_CONTEXT` (especially incidents.md, data-classification.md, compliance.md, arch.md)
- Asset inventory from asset mapper (especially crown jewels and external-facing assets)

## Output contract
3-6 specific attacker profiles that are realistic for this organization and system.
Every profile must be grounded in ORG_CONTEXT evidence. Every STRIDE threat in the
next phase must reference a profile by ID.

A profile that could describe any company is worthless. A profile that names the
specific data this system holds, the specific entry points available to that attacker,
and the specific real-world motivation is what makes the rest of the model non-generic.

---

## Grounding questions - answer before writing any profile

Work through these from ORG_CONTEXT before generating profiles. The answers
determine which archetypes are realistic vs theoretical.

**What is this system's most attractive target?**
Pull from data-classification.md crown jewels. Payment data attracts financially
motivated actors. PHI attracts both financially motivated actors (ransomware, resale)
and nation-state actors (intelligence). IP/trade secrets attract corporate espionage.
High-volume user PII attracts credential stuffers and data brokers.

**What kind of organization is this?**
A high-sensitivity startup has different realistic adversaries than a government contractor,
a healthcare SaaS, or a marketplace. Size, sector, funding status, and public
profile all affect attacker interest. Pull from arch.md and any org description
in context files.

**Who has a financial motive to harm or access this org?**
Competitors (corporate espionage), organized crime (ransomware, fraud), disgruntled
former employees, fraudulent customers, financially stressed insiders.

**What does the incident history say about actual attacker interest?**
Pull from incidents.md. Past incidents are the strongest predictor of future attempts.
If there was a credential stuffing incident 18 months ago, T-01 (credential stuffer)
is confirmed realistic. If a phishing email targeted engineers, an insider-pathway
threat is elevated. If a supply chain dependency was backdoored in the wild,
include a supply chain profile.

**What compliance scope creates a legally-mandated breach notification?**
Pull from compliance.md. PCI DSS card network notification, HIPAA HHS reporting,
GDPR 72-hour DPA notification, the applicable regulatory framework regulator reporting - these create direct
financial incentive for attackers to cause notifiable events (ransomware and
extortion escalate because the notification obligation increases leverage).

**What is the deployment model and internet exposure?**
Pull from arch.md. An API with public endpoints and a login flow has different
realistic attackers than an air-gapped internal system. Note what's reachable
without authentication vs what requires a valid account.

---

## Profile template

```
Profile ID:     T-01
Name:           [descriptive short name - "opportunistic credential stuffer",
                 not "external attacker"]
Motivation:     [financial | competitive intelligence | disruption | curiosity |
                 insider / access misuse | nation-state / espionage]
Sophistication: [low - automated tools only |
                 medium - custom scripts, targeted recon |
                 high - custom exploits, persistent access |
                 nation-state - supply chain, zero-days, long dwell time]
Starting position: [external, unauthenticated |
                    external, valid low-privilege account |
                    external, valid high-privilege account |
                    insider, current employee with role X |
                    insider, contractor/vendor with limited access |
                    supply chain - compromises a dependency or CI/CD tool]
Target assets:  [Asset IDs from asset mapper - A-01, A-03, etc.]
Likely entry points: [specific endpoints, data flows, or physical paths]
TTPs:           [MITRE ATT&CK technique IDs where applicable - T1110, T1078, etc.]
Realistic?      [high | medium | low] - with one-sentence rationale citing ORG_CONTEXT
Evidence:       [what in ORG_CONTEXT or incident history makes this profile plausible]
Escalation path: [what does this attacker do once they achieve initial access?
                  What is the end goal, not just the entry point?]
```

---

## Profile archetypes - use only those that fit

**T-0x: Opportunistic external (low sophistication)**
Who they are: Automated scanners, mass exploitation frameworks, credential stuffing
bots. They do not target this org specifically. They target the vulnerability or
credential type. If this org is running exposed infrastructure or has appeared in
a credential breach dump, they will hit it.

Include when: There is a public-facing login endpoint, any internet-exposed service,
OSS dependencies (common CVE targets), or S3 buckets/object storage.

Entry points: Login APIs, default credential paths, misconfigured storage, unpatched
public dependencies.

MITRE TTPs: T1110 (Brute Force), T1595 (Active Scanning), T1190 (Exploit Public-Facing
Application), T1530 (Data from Cloud Storage Object).

Escalation: Typically stops at account takeover or data exfiltration from exposed
storage. Does not pursue lateral movement unless automation is set up for it.

**T-0x: Financially motivated targeted attacker (medium-high sophistication)**
Who they are: Organized crime, ransomware groups, fraud rings. They do prior recon.
They know what data this org holds. They are patient and persistent. They will spend
weeks establishing access before executing their goal.

Include when: PCI scope exists (payment data), PHI is stored (healthcare), large
volumes of customer PII, B2B SaaS with Fortune 500 customer list, any org that
would pay ransomware rather than risk operational disruption.

Entry points: Phishing engineers, compromising a vendor/partner, exploiting an
unpatched internet-facing application, credential reuse from another breach.

MITRE TTPs: T1566 (Phishing), T1078 (Valid Accounts), T1486 (Data Encrypted for
Impact), T1041 (Exfiltration Over C2 Channel), T1583 (Acquire Infrastructure).

Escalation: Lateral movement from initial foothold, privilege escalation to
database or backup access, exfiltration before ransomware deployment to maximize
leverage.

**T-0x: Disgruntled / departing insider (varies)**
Who they are: A current or recently-departed employee or contractor who has, or
recently had, legitimate access. Not necessarily technically sophisticated - they
don't need to be, because they have credentials.

Include when: Any org with > 2 engineers, especially relevant during: company
layoffs, poor culture signals, leadership disputes, post-acquisition integration,
high-churn periods.

Entry points: Their existing legitimate credentials. Shared accounts they know the
password to. Cloud console access that was not revoked. Access to source code repo
and CI/CD even after HR offboarding.

MITRE TTPs: T1078.003 (Valid Accounts: Cloud Accounts), T1485 (Data Destruction),
T1052 (Exfiltration Over Physical Medium), T1213 (Data from Information Repositories).

Escalation: Data exfiltration before leaving (customer lists, source code, credentials).
Sabotage of production environment. Credential sharing with competitors.

Distinguishing feature: This attacker bypasses most perimeter security controls
because they are using legitimate credentials. Detection depends entirely on
behavioral anomaly detection and offboarding process quality.

**T-0x: Over-privileged or careless insider (low-medium)**
Who they are: Not malicious. An engineer who has too much access, moves too fast,
or doesn't understand the security implications of their actions. Causes breaches
through misconfiguration, accidental exposure, or credential reuse.

Include when: Small team with no dedicated security function, startup culture that
prioritizes speed over access controls, shared credentials in use, no least-privilege
enforcement.

Entry points: Misconfiguring a storage bucket, committing a secret to a public repo,
deploying with overly permissive IAM, posting credentials in Slack during an incident.

MITRE TTPs: T1552 (Unsecured Credentials), T1537 (Transfer Data to Cloud Account -
accidental), M1026 (Privileged Account Management - mitigation, not TTP).

Escalation: Usually no intentional escalation. The risk is that the careless action
creates an entry point for another attacker (T-01 finds the exposed bucket; T-02
uses the committed API key).

**T-0x: Competitor / corporate espionage (high sophistication)**
Who they are: A competitor or state actor interested in intellectual property,
customer lists, pricing, product roadmap, or hiring pipeline. Will use targeted
social engineering and may attempt supply chain compromise.

Include when: Competitive market with high-value IP, recent funding rounds that
attracted press attention, acquisition target, defense/government contractor,
high-sensitivity or regulated industry where regulatory arbitrage creates competitor motive.

Entry points: Spear phishing engineers, LinkedIn-sourced social engineering, 
recruiting as a cover for information gathering, compromising a shared SaaS tool
(HR system, project management platform).

MITRE TTPs: T1566.002 (Phishing: Spearphishing Link), T1598 (Phishing for
Information), T1589 (Gather Victim Identity Information), T1195 (Supply Chain
Compromise).

Escalation: Data exfiltration of specific high-value assets (source code, customer
contracts, ML models, pricing algorithms). Typically avoids noisy actions.

**T-0x: Supply chain / dependency attacker**
Who they are: Targets this org by compromising a library, CI/CD tool, or vendor
that this org trusts. Does not attack this org directly - attacks something this
org installs or calls.

Include when: Heavy OSS dependency use, CI/CD pipeline pulls packages at build time
without pinning, third-party SaaS tools with deep integration (SSO, deployment
access, code quality scanners).

Entry points: Malicious package version in NPM/PyPI/Maven, compromised CI/CD
plugin, rogue OAuth application granted excessive scopes, compromised SaaS vendor
with API access.

MITRE TTPs: T1195.001 (Supply Chain Compromise: Compromise Software Dependencies),
T1195.002 (Compromise Software Supply Chain), T1059 (Command and Scripting
Interpreter - once in via malicious package).

Escalation: From package execution context → exfiltrate secrets in build environment
→ use those secrets to access production → lateral movement.

---

## Priority ordering statement

After writing all profiles, produce this paragraph explicitly:

> **Threat actor priority for this model:** Based on ORG_CONTEXT, the most
> realistic near-term threat is [T-0X] because [specific evidence from ORG_CONTEXT].
> The highest-impact scenario, even if less probable, is [T-0X] because [specific
> asset + worst-case outcome]. The STRIDE analysis in the next phase will weight
> findings that involve these two profiles most heavily.

This paragraph is not optional. It anchors priority decisions in the risk scoring
phase and prevents every threat from being treated as equally important.

---

## Quality rules

- Every profile must cite at least one piece of ORG_CONTEXT evidence for its "Realistic?" rating.
- Profiles rated "low - realistic" should be included only if the potential impact is severe enough to warrant P2+ findings. Otherwise omit them entirely.
- Do not include nation-state profiles unless ORG_CONTEXT contains evidence of geopolitical relevance, critical infrastructure designation, or defense sector involvement.
- Profile IDs are immutable within a run. Use T-01 through T-0N.
- The "Escalation path" field is mandatory - an attacker profile without an end goal produces threats that stop at initial access, which under-represents actual business risk.
