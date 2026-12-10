# Roadmap to World-Class: Top 5 by Impact

> Compiled 2026-09-04. Each item has a detailed technical plan, concrete file
> changes, phasing, and estimated effort. Implementation order: start with
> Item 2 (fastest to ship, eliminates Burp single-point-of-failure), then
> Items 1 and 3 in parallel (both are blackbox-lane upgrades), then 5
> (proves the value), then 4 (biggest scope change).

---

## Priority Matrix

| # | Item | Lane impact | Effort | New files | Edited files | Unlocks |
|:--|:-----|:-----------|:-------|:----------|:-------------|:--------|
| 1 | Browser automation | blackbox, ctf | 2-3 weeks | 0 new scripts (extend browser-driver.py) | 5 agents + 1 data | DOM-XSS verification, WebSocket testing, JS-heavy SPAs |
| 2 | Built-in OAST (interactsh) | blackbox, ctf | 1 week | 2 scripts | 7 agents/data | Blind vuln detection without Burp dependency |
| 3 | Race condition executor | blackbox | 1-2 weeks | 1 script + 1 test | 3 agents/data | Provable TOCTOU/double-spend/limit-bypass findings |
| 4 | Cross-repo analysis | code | 3-4 weeks | 3-6 new files | 8 existing files | Service-boundary vulns invisible to single-repo scans |
| 5 | Benchmarking suite | all | 2-3 weeks | ~10 new files | 2 existing | Measurable TPR/FPR, regression gating, proof of superiority |

---

## Item 1: Browser Automation (Extend browser-driver.py)

**Gap**: `scripts/browser-driver.py` currently supports `render` (HTML to
screenshot), `run` (click/type/wait steps), and `shot` (URL screenshot).
Missing: file upload, select/checkbox, DOM-XSS verification, WebSocket
capture, network interception, and agent decision trees for when to use
browser vs curl.

### Phase 1: New step types + DOM-XSS verifier

**New step types for `run` subcommand:**

| Step | Schema | What it does |
|:-----|:-------|:-------------|
| `upload` | `{"action":"upload","selector":"#file","path":"/tmp/shell.php"}` | Set file input value |
| `select` | `{"action":"select","selector":"#role","value":"admin"}` | Select dropdown option |
| `check` | `{"action":"check","selector":"#terms","checked":true}` | Toggle checkbox |
| `screenshot` | `{"action":"screenshot","path":"/tmp/after.png"}` | Mid-flow screenshot |
| `assert_url` | `{"action":"assert_url","contains":"/dashboard"}` | Verify navigation |
| `assert_text` | `{"action":"assert_text","selector":"body","contains":"Welcome"}` | Verify text presence |

**New subcommand: `domxss`**
```bash
python3 scripts/browser-driver.py domxss \
  --url 'https://target.com/search?q=PROBE' \
  --payloads '["<img src=x onerror=alert(1)>","javascript:alert(1)>"]' \
  --timeout 5000
```
Injects each payload, listens for `dialog` events (alert/confirm/prompt),
reports which payload triggered execution with DOM snapshot evidence.

**Files:**
- EDIT `scripts/browser-driver.py`: Add step handlers + `domxss` subcommand
- EDIT `tests/test_browser_driver.py`: Unit tests for new steps

### Phase 2: WebSocket + Network capture

**New subcommand: `ws`**
```bash
python3 scripts/browser-driver.py ws \
  --url 'wss://target.com/ws' \
  --send '{"type":"auth","token":"FUZZ"}' \
  --listen 5000 --output /tmp/ws-capture.json
```

**New flag: `--capture-network`** on the `run` subcommand. Records all
XHR/fetch requests and responses during step execution. Output includes
request URL, method, headers, body, response status, and body excerpt.

**New step types:** `ws_send` and `ws_expect` for WebSocket interaction
within a `run` flow.

**Files:**
- EDIT `scripts/browser-driver.py`: Add `ws` subcommand + `--capture-network`

### Phase 3: Agent prompt updates

Add decision trees to 4 agents explaining when browser-driver is the right
tool vs curl:

| Agent | Decision trigger |
|:------|:----------------|
| `blackbox-web-reviewer` | JS-rendered content, CSP-dependent XSS, file upload forms |
| `finding-verifier` | DOM-XSS confirmation, reflected XSS in SPA |
| `ctf-solver` | Web challenges requiring form interaction, JS execution |
| `recon-mapper` | SPA route discovery via network capture |

### Phase 4: Browser testing playbook + integration tests

- New `data/browser-testing-playbook.md` with patterns for common browser-
  dependent attack classes
- Integration tests against a local vulnerable app (DVWA file upload, Juice
  Shop DOM-XSS)

---

## Item 2: Built-in OAST (interactsh)

**Gap**: All blind vulnerability detection (blind SSRF, blind XSS, blind
SQLi, OOB XXE) depends on Burp Collaborator, which requires Burp Suite
Professional running locally. When Burp is unavailable (CTF environments,
CI, lightweight scans), blind detection silently degrades to nothing.

**Solution**: `interactsh` (open-source, no license required) as a
first-class OAST backend, behind a unified dispatcher that auto-selects
Burp Collaborator or interactsh.

### Architecture

```
Agent prompt calls:
  python3 {plugin_root}/scripts/oast-dispatch.py generate --custom-data "bbw-blind-ssrf"
  python3 {plugin_root}/scripts/oast-dispatch.py poll --session-ref <ref> --timeout 30
  python3 {plugin_root}/scripts/oast-dispatch.py cleanup --session-ref <ref>

oast-dispatch.py (unified entry point):
  Backend selection:
    1. $PARVSEC_OAST_BACKEND explicit override
    2. Burp MCP on port 9876? -> burp-mcp-call.py
    3. interactsh-client on PATH? -> oast-client.py
    4. Neither -> exit 1 with hint
```

### New files (2)

| File | Purpose |
|:-----|:--------|
| `scripts/oast-client.py` | interactsh-client lifecycle wrapper. `generate` spawns background process, parses URL. `poll` reads JSON output lines. `cleanup` kills process. |
| `scripts/oast-dispatch.py` | Unified dispatcher. Auto-selects backend. Normalizes output to common schema. |

### Normalized interaction schema (both backends)

```json
{
  "interactions": [
    {
      "protocol": "dns|http|smtp",
      "remote_address": "1.2.3.4",
      "timestamp": "2026-09-04T...",
      "raw_request": "...",
      "custom_data": "bbw-blind-ssrf",
      "source": "burp|interactsh"
    }
  ],
  "has_callbacks": true
}
```

### Agent changes (7 files)

| File | Change |
|:-----|:-------|
| `agents/blackbox-web-reviewer.md` | Replace Collaborator section B with unified OAST |
| `agents/blackbox-api-reviewer.md` | Same |
| `agents/ctf-solver.md` | Same + on-demand install via ensure-tool.py |
| `agents/finding-verifier.md` | Update OAST section to reference oast-dispatch.py |
| `agents/ctf-orchestrator.md` | Update delegation note |
| `data/web-ctf-playbook.md` | Replace Collaborator section with unified OAST |
| `agents/tool-runner.md` | Add interactsh to tool discovery table |

### Install path

- `scripts/install-ctf-toolchain.sh`: Add `interactsh` to `BREW_web`
- `scripts/ensure-tool.py`: Already has `interactsh-client` entry (line 153)

### Phasing

**Phase 1** (2-3 days): `oast-client.py` + `oast-dispatch.py` + toolchain
update. Manual integration test.

**Phase 2** (2-3 days): All 7 agent/data file updates. Agent-level
validation against a blind SSRF target.

**Phase 3** (1-2 days): `$PARVSEC_OAST_HOST` for self-hosted interactsh,
`$PARVSEC_OAST_TIMEOUT` default, graceful fallback messaging.

---

## Item 3: Race Condition Executor

**Gap**: Both blackbox reviewers mention race conditions in their scope
(web-reviewer line 476, api-reviewer line 111) and the hunting playbook has
a threading snippet (lines 331-351), but there is no executable tool. When
agents encounter a race candidate (coupon, balance transfer, vote, unique-
resource claim), they either try sequential curls (which never proves a race
window) or skip the test.

### Design: `scripts/race-tester.py`

**Dependencies**: `aiohttp` (already installed) + standard library.

**Subcommands**:
```
race-tester.py fire    --url URL --method POST [--body JSON] [--headers JSON]
                       [--slots SLOTS.json] [--concurrency N] [--rounds R]
                       [--check-url URL] [--check-headers JSON] [--output FILE]
race-tester.py analyze --results FILE
race-tester.py report  --results FILE --output-dir DIR --target URL
```

### Timing strategy (the critical piece)

```python
async def _burst(session, slots):
    barrier = asyncio.Barrier(len(slots))
    async def _one(slot, idx):
        await barrier.wait()          # all coroutines rendezvous
        t0 = time.perf_counter_ns()
        async with session.request(slot.method, slot.url, json=slot.body,
                                   headers=slot.headers, ssl=False) as resp:
            t1 = time.perf_counter_ns()
            body = await resp.text()
            t2 = time.perf_counter_ns()
            return _Response(idx=idx, status=resp.status, body=body,
                           send_ns=t0, first_byte_ns=t1, done_ns=t2)
    return await asyncio.gather(*[_one(s, i) for i, s in enumerate(slots)])
```

`asyncio.Barrier` ensures all coroutines are ready before any sends.
Requests hit the TCP send buffer within ~50-200us of each other, well
within server-side race windows (typically 1-50ms). Better than threads
(GIL serializes sends).

### Detection heuristics (4 checks)

1. **All-success**: Multiple 2xx responses in one round for a unique-
   consumption endpoint -> `confirmed_race`
2. **State drift**: `--check-url` shows balance/count changed by more than
   one unit per round -> `possible_race`
3. **Body inconsistency**: Multiple distinct 2xx response bodies in one
   round -> state inconsistency during concurrent access
4. **Mixed responses**: Both success (200/201) and conflict (409/429/400)
   statuses in one round -> timing-dependent outcome

### Slot-based multi-account testing

```json
[
  {"label": "user_a", "headers": {"Authorization": "Bearer TOK_A"}, "body": {"coupon": "UNIQUE50"}},
  {"label": "user_b", "headers": {"Authorization": "Bearer TOK_B"}, "body": {"coupon": "UNIQUE50"}}
]
```

When `--slots` is provided, each request in the burst gets its own
body/headers. Handles multi-account race testing (two users redeeming the
same coupon).

### File changes

| File | Change |
|:-----|:-------|
| CREATE `scripts/race-tester.py` | ~350 lines. fire/analyze/report subcommands. |
| CREATE `tests/test_race_tester.py` | Unit tests for analyze, _diff_states, slots parsing |
| EDIT `agents/blackbox-web-reviewer.md` | Add race condition executor section after line 481 |
| EDIT `agents/blackbox-api-reviewer.md` | Add race condition executor section after line 112 |
| EDIT `data/blackbox-hunting-playbook.md` | Replace threading snippet (lines 331-351) with script invocation |
| EDIT `scripts/ensure-tool.py` | Add `aiohttp` to PLAN dict |

### Phasing

**Deliverable 1** (1 week): Core `race-tester.py` + agent wiring + unit
tests. Validate against crAPI coupon endpoint.

**Deliverable 2** (3-5 days): `--http2` flag using `httpx` with
`http2=True` for single-connection multiplexing (true single-packet
attack). `--pre-request`/`--post-request` hooks. JSON-path extraction
(`--extract '$.balance'`).

---

## Item 4: Cross-Repo / Multi-Service Analysis

**Gap**: parvsec scans one repo at a time. Vulnerabilities that exist only
at service boundaries (Service A trusts Service B's header, but B never
validates it) are invisible. The engagement blackboard can chain findings
within one scan, but cannot correlate across repos.

### Architecture decision

A new agent (`cross-service-reviewer.md`) invoked as a post-processing step
after individual repo scans, orchestrated by a new skill
(`/parvsec:scan-org`).

Flow:
1. `/parvsec:scan-org --repos payment-service,checkout-service,auth-service`
2. Per-repo scans run (reusing existing `scan-repo` pipeline)
3. `cross-service-reviewer` consumes all per-repo `security-context.md`
   files + reads source from each repo
4. Produces `XSR-` prefixed findings
5. Findings feed into existing judge/dedup/report pipeline

### Service Call Graph (`service-call-graph.json`)

New schema capturing:
- Services (id, repo, language, framework, entry points, auth mechanism,
  internal auth, exposed endpoints with auth requirements)
- Calls (caller, callee, method, path, auth sent vs expected, transport,
  evidence with file:line in both repos)
- Shared secrets (secret ref, repos using it, source, evidence)
- Trust boundaries (name, enforced by, services behind)

### 7 Cross-Service Vulnerability Classes

| Class | CWE | Description |
|:------|:----|:------------|
| Missing auth on "internal" endpoints | CWE-306/290 | No auth because "only reachable inside cluster" but NetworkPolicy missing |
| JWT trust chain gaps | CWE-345 | Different signing keys, missing iss/aud validation, alg confusion |
| Privilege escalation via impersonation | CWE-269 | Service-level creds bypass per-user authz on callee |
| Unencrypted service-to-service | CWE-319 | Plain HTTP inside cluster |
| Inconsistent rate limiting | CWE-799 | Public API rate-limited but same resource accessible via internal path |
| Shared DB bypassing API authz | CWE-863 | Two services share a DB; one enforces RBAC, the other doesn't |
| API contract mismatch | CWE-20 | Caller sends fields callee doesn't validate |

### Cross-service finding format

Extends existing finding template with:
```yaml
cross_service: true
repos_involved:
  - repo: "acme/checkout-service"
    role: "caller"
    files: ["src/clients/PaymentClient.kt:45"]
  - repo: "acme/payment-service"
    role: "callee"
    files: ["src/controllers/InternalChargeController.kt:12"]
trust_boundary_crossed: "service-to-service"
auth_mismatch_type: "forgeable-identity"
```

### File changes

**New files (6):**
- `agents/cross-service-reviewer.md`
- `skills/scan-org/SKILL.md`
- `schemas/service-call-graph.schema.json`
- `data/patterns/cross-service-missing-auth/SKILL.md`
- `data/patterns/cross-service-jwt-trust-gap/SKILL.md`
- `data/patterns/cross-service-shared-db-bypass/SKILL.md`

**Edited files (8):**
- `agents/parvsec.md`: CWE matrix, delegation rules, XSR prefix
- `schemas/intake.schema.json`: `org` scan mode, `repos_scanned` array
- `schemas/findings.schema.json`: `cross_service`, `repos_involved`
- `scripts/verify-evidence.py`: Multi-repo path resolution
- `scripts/emit-scan-complete.py`: Org scan mode summary
- `agents/context-harvester.md`: Persist call-graph in org mode
- `agents/report-generator.md`: Cross-service findings section
- `contexts/_template/context.md`: Section 18: cross-service dependencies

### Phasing

**Deliverable 1** (1.5 weeks): MVP agent + skill. Manual repo list, 3 Pass
discovery (artefacts, code reads, infrastructure).

**Deliverable 2** (1 week): Automated call graph builder from IaC. 3 new
patterns.

**Deliverable 3** (3-5 days): GitHub org auto-discovery via context-
harvester integration.

**Deliverable 4** (3-5 days): verify-evidence multi-repo support + report
cross-service section.

### Feasibility constraints

- Token budget: ~200K per repo scan + ~100K cross-service review. 5-repo
  org scan is ~1.1M tokens total.
- Per-repo `security-context.md` should be cacheable when HEAD hasn't
  changed.
- Call graph construction: ~15-20 Read calls per repo for client classes,
  auth config, infrastructure manifests.
- Higher false-positive risk than single-repo findings (deployment topology
  assumptions). Mandatory reachability evidence for anything above medium.

---

## Item 5: Benchmarking Suite

**Gap**: 287 tests validate script correctness. Zero tests measure detection
efficacy. No way to prove "parvsec finds X that Semgrep misses." No
regression detection between versions.

### Current state

- `bench/` directory with an ROI benchmark (parvsec vs bare Claude)
- `scripts/bench.py` scores against ground-truth tasks
- Existing crAPI scan data: 17 findings, 16 confirmed, CWEs: 639, 347,
  918, 943, 285, 799, 942, 538, 307, 613, 540, 693, 116, 434
- **Current crAPI TPR: 17/18 = 94.4%** (missed: mass assignment on vehicle
  endpoint)

### Target applications

| App | Lane | Known vulns | Setup | Priority |
|:----|:-----|:-----------|:------|:---------|
| crAPI | blackbox | 18+ | `docker compose up` | P0 (already scanned) |
| OWASP Benchmark | code (SAST) | 2740 labeled test cases | Clone repo | P1 |
| Juice Shop | blackbox + code | 100+ | `docker run` | P1 |
| WebGoat | blackbox | 30+ | `docker run` | P2 |

### Metrics captured per scan

| Metric | What it answers |
|:-------|:---------------|
| TPR (total + per-CWE) | What fraction of known bugs did we find? |
| FPR (total + per-severity) | How much noise? |
| Time to first critical | How fast do we surface the worst bug? |
| Total scan time + token usage | Is this getting slower/more expensive? |
| Finding quality score | Do findings have evidence + exploit chains? |
| Max chain depth | Did we compose multi-step attacks? |
| Judge accuracy | Did the judge confirm real bugs? |
| Missed vulns list | Exactly which bugs did we miss? |

### Scoring script: `scripts/bench-score.py`

```bash
# Score a scan against ground truth
python3 scripts/bench-score.py score \
    --manifest bench/crapi/manifest.json \
    --scan-dir /path/to/security-review/ \
    --out bench/crapi/results/run-001.json

# Regression check (exits non-zero if TPR drops >5% or a critical is lost)
python3 scripts/bench-score.py compare \
    --baseline bench/crapi/baseline.json \
    --current bench/crapi/results/run-001.json \
    --threshold 0.05

# Trend visualization
python3 scripts/bench-score.py trend --history bench/crapi/history.jsonl
```

**Match rules** (in `manifest.json` per known vuln):
- CWE match (exact or any in list)
- AND (endpoint pattern in evidence OR keyword in title)
- Intentionally loose to avoid brittle exact-string matching while
  distinguishing distinct instances

### Benchmark manifest schema

```json
{
  "schema_version": "1.0",
  "app": "crapi",
  "lane": "blackbox",
  "known_vulns": [
    {
      "id": "CRAPI-BOLA-1",
      "cwe": "CWE-639",
      "severity": "high",
      "description": "BOLA on GET/PUT /workshop/api/mechanic/service_request/{id}",
      "match_rules": {
        "cwe_match": ["CWE-639"],
        "endpoint_pattern": "service_request",
        "any_keyword": ["BOLA", "IDOR"]
      }
    }
  ]
}
```

### CI integration

```yaml
bench-regression:
  steps:
    - Start crAPI (docker compose up)
    - Run parvsec scan
    - Score against manifest
    - Compare to baseline (exits non-zero if regression)
```

Baseline is **human-gated**: never auto-updated. A human reviews and
decides "this is the bar."

### File changes

**New files (~10):**
- `bench/crapi/manifest.json` (18 known vulns)
- `bench/crapi/baseline.json` (from existing scan data)
- `bench/crapi/context-pack/context.md`
- `bench/owasp-benchmark/manifest.json` (2740 test cases, Phase 2)
- `bench/juice-shop/manifest.json` (50+ challenges, Phase 2)
- `bench/schemas/manifest.schema.json`
- `bench/schemas/results.schema.json`
- `scripts/bench-score.py`
- `tests/test_bench_score.py`

**Edited files (2):**
- `bench/README.md`: Accuracy-benchmark documentation
- `scripts/bench.py`: No changes (stays as ROI bench)

### Phasing

**Phase 1** (1-2 days): crAPI baseline. `bench-score.py` with `score` and
`compare`. Score existing crAPI scan data -> baseline TPR=94.4%.

**Phase 2** (3-5 days): OWASP Benchmark + Juice Shop manifests. `trend`
and `badge` subcommands. Run code-lane scan on OWASP Benchmark source,
establish code-lane baseline.

**Phase 3** (2-3 days): CI workflow. Regression gating on PRs touching
agents/skills/scripts. `history.jsonl` append-only log.

---

## Implementation Order (Recommended)

```
Week 1:     Item 2 Phase 1-2 (OAST scripts + agent wiring)
            Item 5 Phase 1   (crAPI baseline, bench-score.py)

Week 2:     Item 2 Phase 3   (OAST polish)
            Item 3 Deliv 1   (race-tester.py core + agent wiring)
            Item 5 Phase 2   (OWASP Benchmark + Juice Shop)

Week 3:     Item 1 Phase 1-2 (browser-driver steps + WebSocket)
            Item 3 Deliv 2   (HTTP/2, pre/post hooks)
            Item 5 Phase 3   (CI regression gating)

Week 4-5:   Item 1 Phase 3-4 (agent prompts + playbook)
            Item 4 Deliv 1-2 (cross-service reviewer MVP + call graph)

Week 6-7:   Item 4 Deliv 3-4 (org discovery + verify-evidence multi-repo)
```

**Total**: ~7 weeks for the complete roadmap. Items 2, 3, and 5 Phase 1
are shippable within the first 2 weeks and provide immediate capability
uplift.

---

## Impact on Scores (Projected)

| Dimension | Current | After roadmap | Why |
|:----------|:--------|:-------------|:----|
| Pentester | 7.3/10 | 8.5-9.0/10 | OAST removes blind-detection gap, race tester proves TOCTOU, browser handles JS-heavy targets |
| Security Architect | 7.4/10 | 8.5-9.0/10 | Cross-repo analysis finds service-boundary vulns no single-repo tool can see |
| CTF Solver | 7.5/10 | 8.0-8.5/10 | OAST enables blind exploitation without Burp, browser handles web challenges requiring JS |
| Measurability | 0/10 | 8.0/10 | Benchmarking suite provides TPR/FPR/regression tracking with ground truth |

---

## Open Bugs (from quality review, not yet fixed)

These should be resolved alongside or before the roadmap items:

1. `_minischema.py` doesn't enforce `additionalProperties` constraint
2. `blackboard.py` compose() produces incorrect multi-requirement chains
3. `typescript-react-reviewer-fast` drops CWE-611 (XXE) and CWE-89 coverage
4. `api-authz-reviewer-fast` missing tenant isolation precondition block
5. GHA and EXT prefixes missing from orchestrator Phase 4 delegation table
6. Inline single-agent mode omits ruby/csharp/php/github-actions reviewers
7. 5 scripts with zero test coverage
8. 11 undocumented PARVSEC_* env vars
