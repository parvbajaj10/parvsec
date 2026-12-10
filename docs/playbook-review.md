# parvsec capability-playbook review (critical pass)

Reviewer stance: harsh domain-expert benchmark, not a cheerleader. Anchor scale:
**10** = world-class published reference (HackTricks / CTF-wiki / OSCP-CPTS-grade) for
that category; **5** = a usable checklist; **3** = names techniques without executable
detail. Reviewed 12 playbooks in `data/*-playbook.md` in full on 2026-09-03. All internal
scripts they reference (`recon-gen.py`, `prior-art-query.py`, `steg-toolkit.sh`,
`ensure-tool.py`, `ctf-learn.py`) exist and are wired.

Structural note up front: these are deliberately COMPACT operational playbooks (60-150
lines each), so none can score 10 on Completeness against an encyclopedic reference by
construction. They are scored against that gold standard anyway, per the brief. Where they
consistently win is **Decision-guidance** (routing/diagnosis) and **Tooling accuracy**;
where they consistently lose is **Depth** and **Completeness** on the hard 40% of each
category. The single best predictor of a high score is whether the playbook was clearly
battle-tested ("validated on ..." annotations) vs. written from general knowledge.

## Scores

| playbook | Completeness | Depth | Actionability | Decision | Tooling | Gotchas | AVG |
|:--|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| mobile-ctf | 7 | 8 | 8 | 8 | 9 | 9 | **8.17** |
| ai-jailbreak | 8 | 7 | 7 | 9 | 8 | 8 | **7.83** |
| cloud-exploitation | 7 | 8 | 8 | 8 | 8 | 8 | **7.83** |
| privesc | 7 | 7 | 7 | 8 | 8 | 7 | **7.33** |
| blockchain-ctf | 6 | 7 | 7 | 7 | 8 | 8 | **7.17** |
| forensics | 7 | 7 | 7 | 7 | 8 | 7 | **7.17** |
| ctf-recon | 7 | 6 | 7 | 8 | 8 | 6 | **7.00** |
| boot2root | 6 | 7 | 7 | 7 | 8 | 7 | **7.00** |
| ml-security | 7 | 6 | 6 | 7 | 8 | 6 | **6.67** |
| stego-misc | 6 | 6 | 6 | 7 | 7 | 6 | **6.33** |
| reverse-engineering | 5 | 6 | 6 | 7 | 6 | 6 | **6.00** |
| pwn | 5 | 6 | 6 | 8 | 6 | 5 | **6.00** |

**Overall parvsec-playbooks average: 7.04 / 10.**

Distribution: 1 strong (>8), 2 good (7.8), 5 solid (7.0-7.4), 4 weak (<7). The corpus is
uniformly "competent checklist that routes well" with a long tail of shallow depth on the
categories that most reward depth.

## Ranked worst -> best (fix order)

1. **pwn - 6.00** (fix FIRST: high CTF frequency + an actual correctness defect, see below)
2. **reverse-engineering - 6.00** (over-promises "malware triage"; thin on the hard cases)
3. **stego-misc - 6.33** (broad but shallow; a currency gap on tooling)
4. **ml-security - 6.67** (Lane 1 excellent, Lanes 2-5 headline-only)
5. **boot2root - 7.00** (borderline; missing the common-service CVE playbooks)
6. **ctf-recon - 7.00** (borderline; strong as a meta-doc, thin per-category depth)
7. blockchain-ctf - 7.17
8. forensics - 7.17
9. privesc - 7.33
10. cloud-exploitation - 7.83
11. ai-jailbreak - 7.83
12. mobile-ctf - 8.17

## Per weak playbook (avg < 7): concrete additions

### pwn (6.00) - the most urgent, and it ships a wrong technique
- **CORRECTNESS DEFECT, fix now:** the chain section still says overwrite
  `__free_hook`/`__malloc_hook`. Those hooks were **removed in glibc 2.34 (Aug 2021)** and
  do not exist on any modern target. This will send the agent down a dead path on ~every
  current heap challenge. Replace with the modern heap-to-RIP targets: **FSOP** (forge a
  `_IO_FILE` / `_IO_2_1_stdout_`, `_IO_list_all`, house-of-apple/orange), `__exit_funcs` /
  `tls_dtor_list`, and libc GOT / `strlen`-in-libc.
- **Add safe-linking + tcache-key**, absent entirely: glibc **2.32 safe-linking** mangles
  tcache/fastbin fwd pointers (`ptr ^ (addr>>12)`) - you cannot poison tcache on a modern
  target without knowing this; and the **2.29 tcache double-free key** check. These are
  exactly the "cost real time" traps the brief asks for.
- **Heap house-of-\* are named but zero-detail.** Give at least tcache poisoning,
  fastbin dup, unsorted-bin leak, and one house-of-force/orange recipe with the write
  primitive each yields. Right now "house-of-\*" is a single word.
- **seccomp / ORW lane** (`seccomp-tools dump`, open-read-write shellcode when there's no
  `system`) - a very common modern pwn shape, totally absent.
- **Flesh out the named-but-empty**: ret2dlresolve (the fake `Elf64_Rela`/`Sym` build),
  SROP frame construction, ret2csu gadget pattern, and format-string arbitrary-write
  construction (not just "`fmtstr_payload`").

### reverse-engineering (6.00)
- **Drop or deliver on "malware triage."** The title promises it; the body has nothing
  malware-specific (no unpacking-to-OEP, no C2/config extraction, no import reconstruction,
  no sandbox/emulation). Either add a real malware-triage section or retitle to CTF-RE.
- **Modern deobfuscation is missing**: control-flow flattening / OLLVM, VMProtect/Themida
  tells, and the standard responses (Unicorn/qiling partial emulation, `angr` with a custom
  SimProcedure, Ghidra P-code deobf scripts). Only "write a disassembler" is offered for VMs.
- **Tooling currency defect:** `uncompyle6`/`decompyle3` are **dead past Python 3.8/3.9**.
  Modern PyInstaller/pyc needs `pycdc` (decompyle++). Fix the named tools.
- **Z3 direct** for pure-math constraint checks (angr is overkill and often path-explodes) -
  add it as the lighter symbolic option, with the path-explosion failure mode called out.
- **.NET depth**: add `de4dot` (deobfuscation) alongside dnSpy/ilspycmd; it's the standard
  first step on obfuscated .NET crackmes.

### stego-misc (6.33)
- **Tooling currency: add `stegseek`.** The playbook says "try empty + rockyou passphrases"
  with `steghide` - `stegseek` cracks a steghide passphrase against rockyou in seconds and
  is the actual current tool. This is the single highest-value add.
- **Zero-width / unicode-tag stego and whitespace stego (`snow`)** - now common, absent.
- **pyjail is one line and under-powered.** Give the real escape ladder: `__builtins__`
  restoration, `().__class__.__base__.__subclasses__()` -> `os`/`subprocess`, `breakpoint()`,
  audit-hook awareness, f-string/format `{0.__init__.__globals__}` leaks, and the
  no-`__import__` bypasses. This is a frequent misc category and currently near-useless.
- **Add `stegoveritas` / `zsteg -E`** (targeted extraction) and note PNG bit-depth /
  zsteg false-positive noise. Add PDF and Office-macro/hidden-data triage.

### ml-security (6.67)
- **Lanes 2-5 are headline-only** while Lane 1 (deserialization RCE) has a real payload.
  Add a runnable FGSM/PGD snippet for Lane 2 (even ~15 lines of torch), and concrete ART /
  foolbox invocations, so the adversarial/inversion/extraction lanes are executable, not
  just named.
- **Model-format safety map is missing.** Add the "which loaders execute code" table:
  pickle/torch/joblib/keras-Lambda **do**; **`safetensors` does NOT** (stop wasting time
  trying to RCE a safetensors file); ONNX custom-ops and TF SavedModel can. This is a
  direct time-saver and a common confusion.
- **`fickling` usage is named but not shown** - give the actual `fickling` inject/craft
  command line, since it's the recommended weaponizer.
- **Poisoning lane needs a concrete trigger recipe** (a patch/label-flip that flips one
  target class) rather than the current conceptual description.

### Borderline (avg = 7.00), worth a lighter pass
- **boot2root**: add per-service quick-win CVE playbooks for the services that actually
  own HTB/OSCP boxes and are currently absent - Tomcat manager -> WAR deploy, Jenkins
  script console, GitLab/Grafana, Webmin, phpMyAdmin, Drupalgeddon. It routes web to recon
  but gives no "top exploit per common service" table.
- **ctf-recon**: name the external content-discovery/subdomain tools inline
  (ffuf/feroxbuster/amass/subfinder, favicon-hash/Shodan, wappalyzer) instead of deferring
  everything to `recon-gen.py`; add cert-transparency and vhost tooling by name.

## Notable gaps in the ones that scored >=7 (so they don't get complacent)
- **privesc (7.33)** - AD is missing the now-standard 2023+ techniques: **Shadow
  Credentials** (`msDS-KeyCredentialLink` via Whisker/pywhisker/certipy), **coercion ->
  relay** (PetitPotam/PrinterBug -> ADCS **ESC8**), general NTLM relay, GPO abuse, LAPS/gMSA
  reads. Linux is missing container-escape depth (privileged container, `release_agent`,
  `/proc` tricks) beyond the `docker`/`lxd` group line.
- **cloud (7.83)** - Azure/GCP are one paragraph each (no Entra device-code phishing, no
  GCP org-policy/GKE, no Azure SAS abuse); Kubernetes is a recon mention with no RBAC-escalation
  lane (`create pods`/`escalate`/`bind`, service-account token abuse); no OIDC
  (`AssumeRoleWithWebIdentity` / GitHub Actions) trust abuse.
- **blockchain (7.17)** - no DeFi mechanism depth (AMM/oracle math, sandwich/JIT), no
  ERC-specific bugs (ERC777 reentrancy hooks, ERC4626 inflation, approve race), no
  proxy-pattern depth (UUPS uninitialized-impl selfdestruct); fine for Ethernaut, thin for
  QuillCTF-tier.
- **forensics (7.17)** - **volatility3 Linux needs a built ISF symbol table**; the playbook
  lists `linux.pslist/...` with no warning that vol3 fails without matching symbols - the #1
  memory-forensics time-sink, and it's not flagged. No email (.pst/.msg), no yara-on-memory.
- **mobile (8.17)** - even the best one is missing two now-common interception blockers:
  **Flutter apps ignore the system proxy** (need reFlutter / native re-point) and the
  **Android 7+ user-CA -> system-CA trust** problem for HTTPS interception. iOS is much
  thinner than Android (no Frida-iOS script examples, no Keychain-dumper detail).

## Recommendation: dedicated deep-research passes (like ai-jailbreak got)

**Yes, but selectively - not all 12.** The ai-jailbreak deep pass paid off: it is the
best-routing playbook in the set (Decision 9/10) precisely because someone did the SOTA
survey. But a deep pass only pays where the category's *depth is non-obvious* (you either
know the modern technique or you're stuck), NOT where depth is just "run the right tool and
read the man page."

**The 4 that would benefit MOST (highest gap x highest CTF frequency x non-lookup depth):**
1. **pwn** - largest gap between here and a real reference, ships an outright wrong
   technique, and modern heap is pure specialist knowledge. #1 priority, unambiguously.
2. **reverse-engineering** - deep, obfuscation/VM/anti-debug are research-grade, and the
   current doc over-promises. High leverage.
3. **ml-security** - adversarial/poisoning/inversion have genuine research depth and the
   lanes are currently headline-only; the category is also growing fast in CTFs/bounties.
4. **blockchain-ctf** (or a tie with a lighter **privesc-AD** refresh) - DeFi/oracle/proxy
   depth is a real frontier and moves fast; the AD-privesc gaps above are also very much
   "deep-research" shaped (Shadow Creds / ESC8-coercion). Pick blockchain for a full pass;
   handle AD as a targeted patch to privesc rather than a whole new deep doc.

**Do NOT deep-research** stego-misc, forensics, ctf-recon, or boot2root as research
projects - their weaknesses are *breadth and tool currency* (add stegseek, add the
per-service CVE table, name the subdomain tools), which is a checklist-expansion chore, not
a survey. Cloud and mobile are already effectively deep; they need targeted patches
(Azure/GCP/K8s; Flutter/CA-trust), not a fresh pass.

### Depth-vs-context tradeoff: where should the depth LIVE?

The hard constraint is that these playbooks are **Read into the ctf-solver/orchestrator
context at solve time**. mobile-ctf is already ~9.5KB (~2.5-3k tokens per Read); twelve
playbooks at that depth would blow the solver's context budget and slow every run, most of
it never used because a given challenge is one category.

**Recommendation: split the layers.**
- **Keep IN the playbook** the routing + diagnosis + gotchas layer - the fingerprint tables,
  the "what checksec tells you" mapping, the escalation ladder, the validated non-obvious
  traps. This is cheap, always-relevant, and it is exactly where these playbooks already
  earn their scores (mobile/ai/cloud are strong *because* their in-line content is
  decision-and-gotcha, not encyclopedic).
- **Push the DEEP EXECUTABLE DETAIL to a retrievable companion the playbook points to** -
  full house-of-\* recipes, per-ESC ADCS steps, per-CloudGoat exploit scripts, angr-VM
  recipes, FGSM/PGD code. The mechanism **already exists**: `prior-art-query.py --corpus
  ~/.parvsec/prior-art/...`. The fix is to make each deep section end with the *exact* corpus
  query that pulls the recipe on demand, so the agent fetches 300 tokens of the one recipe it
  needs instead of carrying 3k tokens of every recipe on every run.
- **mobile-ctf is the deliberate exception**: its depth is load-bearing at *every* step
  (each gotcha silently breaks the next command), so it can't be deferred - and it's the one
  playbook that has earned its size. Treat it as the pattern for "when inline depth is
  justified," not the pattern for all twelve.

Net: raise the FLOOR by fixing the four weak playbooks' correctness/currency defects inline
(cheap, high-impact - the pwn hooks defect alone is a silent-failure landmine), and raise
the CEILING by moving new deep content into queryable companions rather than inflating every
playbook's always-loaded footprint.
