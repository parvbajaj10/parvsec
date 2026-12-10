# Class 11 - Workflow Command Injection (legacy patterns)

CWE-78 · OWASP CICD-SEC-4 · Severity: Medium-High

## What this is

Pre-2022, GitHub Actions used STDOUT-based workflow commands: a runner watched job stdout for lines like `::set-output name=foo::bar` and `::set-env name=BAZ::qux` and applied the side effects.

This was deprecated because ANY command that prints user-controlled data to stdout could inject workflow commands. Specifically: `unzip filename.zip` printing extracted filenames, `cat` of an untrusted file, `echo` of an untrusted variable.

GitHub replaced stdout-based commands with FILE-based ones:
- `echo "foo=bar" >> $GITHUB_OUTPUT`
- `echo "BAZ=qux" >> $GITHUB_ENV`

These are NOT vulnerable to stdout injection (the runner reads only the file, not the stdout of arbitrary commands).

**But the old commands still work if the env var `ACTIONS_ALLOW_UNSECURE_COMMANDS=true` is set.** GitHub did this for back-compat.

## Sub-classes

### 11a - `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`

Anywhere this appears in a workflow, the legacy stdout-based commands re-enable. ANY stdout from ANY command in the workflow can inject:

```yaml
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true       # ← danger
```

Detection (zero false positives):

```bash
grep -r "ACTIONS_ALLOW_UNSECURE_COMMANDS" <mirror>/ <reusable-workflow-repo>/
```

Any True/true setting → finding. Severity High regardless of other context - the foot-gun is hard to use safely.

### 11b - Legacy `::set-output` / `::set-env` still in use

```yaml
- run: echo "::set-output name=foo::$BAR"
```

Modern runners IGNORE this (it logs a warning) unless `ACTIONS_ALLOW_UNSECURE_COMMANDS` is set. So usually 11b is a hygiene/migration issue, not a security finding.

But: if 11a is present, every 11b line becomes an injection sink for any untrusted upstream data.

Detection:

```bash
grep -r "::set-output\|::set-env\|::save-state\|::add-path" <mirror>/
```

### 11c - STDOUT-controlling commands processing untrusted data with 11a present

The actual exploitable chain:

```yaml
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true       # 11a

- run: |
    unzip "$ATTACKER_CONTROLLED_ZIP"          # extracted filenames go to stdout
```

If a filename in the zip is `'::set-output name=token::malicious_value'`, the runner parses that line as a workflow command and sets `token=malicious_value` in the next step's outputs.

Same goes for:
- `cat <attacker-file>`
- `echo "$ATTACKER_INPUT"` (if `$ATTACKER_INPUT` came from a fork PR)
- `make` output where Makefile is attacker-controlled
- `npm install` (it logs package names; if `package.json` has crafted names…)

### 11d - `::add-mask::` misuse pattern

Not technically injection, but related: `::add-mask::VALUE` causes VALUE to be redacted in run logs. Often misused to hide values that are already exposed elsewhere (env vars, artifact contents, etc.). Doesn't provide actual security (Class 14 covers this in detail). Reference here for cross-linking.

## Detection signals

```bash
# 11a - the smoking gun
grep -rn "ACTIONS_ALLOW_UNSECURE_COMMANDS" <mirror>/

# 11b - legacy commands
grep -rnE "::(set-output|set-env|save-state|add-path)" <mirror>/

# When 11a is found, look for 11c surface in the SAME workflow
grep -B 30 "ACTIONS_ALLOW_UNSECURE_COMMANDS" <mirror>/<file> | \
  grep -E "(unzip|cat |tar |make |echo \"\$)"
```

## False positives

- `::set-output` in COMMENTS or in a string used for documentation
- `ACTIONS_ALLOW_UNSECURE_COMMANDS: false` - explicit disable; not a finding (but flag as fragile because someone has thought about it)
- `::set-output` in a workflow's RUN LOGS in a marketplace action (not in the consuming workflow's source) - not your problem at audit time

## Mitigations

**Effective**:

- Migrate to file-based commands. `$GITHUB_OUTPUT` and `$GITHUB_ENV`:

```yaml
- run: |
    echo "foo=bar" >> "$GITHUB_OUTPUT"
    echo "BAZ=qux" >> "$GITHUB_ENV"
```

- Remove `ACTIONS_ALLOW_UNSECURE_COMMANDS` everywhere.
- For multi-line outputs, use heredoc with delimiter:

```yaml
- run: |
    {
      echo 'multiline<<EOF'
      cat some-file
      echo 'EOF'
    } >> "$GITHUB_OUTPUT"
```

**Ineffective**:

- Trying to "sanitize" stdout. Once `ACTIONS_ALLOW_UNSECURE_COMMANDS` is on, the runner aggressively parses every line.

## Severity

| Sub-class | Severity |
|---|---|
| 11a - `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` anywhere | **High** |
| 11a + 11c - confirmed untrusted data through stdout-producing command | **Critical** (it's effectively Class 1 in a different sink) |
| 11b - legacy commands without 11a | **Informational** (hygiene; migration recommended) |
| 11d - `add-mask` misuse | See Class 14 |

## Real-world examples

- alibaba/nacos `pr-e2e-test.yml` (Synacktiv) - `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` + unzip of artifact
- firebase/codelab-friendlychat (Synacktiv) - `set-output` with unzip stdout
- Various legacy GitHub Marketplace actions that haven't been updated

## Tools reference

- `octoscan` - flags 11a
- CodeQL `js/actions/legacy-set-output` - official
