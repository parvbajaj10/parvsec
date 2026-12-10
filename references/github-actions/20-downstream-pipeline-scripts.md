# Class 20 - Downstream Pipeline Script Integrity

CWE-345 / CWE-494 · OWASP CICD-SEC-3 · Severity: typically High; Critical for repos that execute against production databases or secret managers

## What this is

When a GitHub Actions workflow calls a shell, Python, or SQL script located in the same repo (e.g., `./scripts/db/create_new_user.sh`, `./scripts/vault/action.sh`, `./infrastructure/deploy.py`), the WORKFLOW is the trust boundary. The workflow's `permissions:`, `environment:`, CODEOWNERS, and branch protection together define whether the script's contents are reviewed before execution.

If the script then:

- Executes SQL against production databases (`psql -f`, `mysql --execute=`, `sqlplus @`)
- Manipulates secrets in Vault, AWS Secrets Manager, GCP Secret Manager
- Calls `kubectl apply` against production clusters
- Runs IAM mutations (`aws iam attach-role-policy`, `aws iam put-role-policy`)
- Pushes container images to production registries
- Executes raw `bash` / `sh` / `python` against production endpoints

… and does so WITHOUT integrity verification (checksum, signature, attestation), then a single un-reviewed commit to the script can compromise production. A representative instance: a provisioning script runs `psql -f` against
production using `sed`-substituted SQL templates, with no `sha256sum` /
`md5sum` / secret-manager checksum verification anywhere in the script
directory. Any commit to that script reaches production unreviewed.

## Why this is in scope for the GHA reviewer

The script's CODE is the language reviewer's domain. But the question "is this script's execution gated correctly" is a CI/CD trust boundary question - that's us.

Specifically: we flag when a workflow EXECUTES a script that performs privileged operations AND the script lacks integrity verification at execution time AND the workflow's review gates (CODEOWNERS + branch protection) are insufficient.

Out of scope: bugs IN the script (SQL injection in the script's parameters, command injection in the script's logic) - that's the language reviewer.

## Sub-classes

### 20a - SQL template execution without checksum (the downstream-script integrity class pattern)

The workflow runs a script that does:

```bash
sed -e "s/\$USER_NAME/$USER_NAME/g" \
    -e "s/\$ROLE_NAME/$ROLE_NAME/g" \
    "$SQL_CREATE_USER_TEMPLATE" > "$TEMP_CREATE_SQL_FILE"
psql -v ON_ERROR_STOP=on -f "$TEMP_CREATE_SQL_FILE"
```

No `sha256sum`/`md5sum`/`vault kv get` check before execution. A PR adding `GRANT rds_superuser TO attacker_role;` to the SQL template merges with code owner review and is executed against production.

The audit found this in `<reusable-workflow-repo>/scripts/db/user_management/create_new_user.sh`, lines 52-84.

**Detection**:

```bash
# Workflows that call scripts performing SQL execution
WS="${PARVSEC_WORKSPACE_PATH:-$HOME/code}"
SCRIPT_HOSTS=$(grep -rln -E "run:\s*.*\.(sh|py|sql)" "$WS/<mirror>/")

# For each calling workflow, identify the called script and check for SQL exec + checksum absence
for WF in $SCRIPT_HOSTS; do
  REPO=$(echo "$WF" | sed -nE "s|.*<mirror>/([^/]+)/.*|\1|p")
  SCRIPT_REFS=$(grep -oE "[\\.\/_a-zA-Z0-9-]+\\.(sh|py|sql)" "$WF" | sort -u)
  for SCRIPT in $SCRIPT_REFS; do
    SCRIPT_PATH="$WS/${REPO}-main/$SCRIPT"
    [ -f "$SCRIPT_PATH" ] || SCRIPT_PATH="$WS/${REPO}-master/$SCRIPT"
    [ -f "$SCRIPT_PATH" ] || continue

    # Does it execute SQL against a real DB?
    if grep -qE "psql\s+.*-f|mysql\s+.*--execute|sqlplus\s+@" "$SCRIPT_PATH"; then
      # Is there ANY checksum verification?
      if ! grep -qE "sha256sum|md5sum|shasum|checksum|verify|vault kv get.*sha" "$SCRIPT_PATH"; then
        echo "20a $WF -> $SCRIPT_PATH (SQL exec, no checksum)"
      fi
    fi
  done
done
```

Severity: **Critical** when the database is production; **High** when staging/non-prod.

### 20b - Vault / secret-manager script without integrity check

```bash
# scripts/vault/action.sh
curl -X POST "$VAULT_ADDR/v1/auth/jwt/login" \
  -d "{\"jwt\": \"$GITHUB_TOKEN\", \"role\": \"$VAULT_ROLE\"}" > /tmp/vault-response
VAULT_TOKEN=$(jq -r .auth.client_token /tmp/vault-response)
export VAULT_TOKEN
echo "VAULT_TOKEN=$VAULT_TOKEN" >> "$GITHUB_ENV"
```

A modification to `scripts/vault/action.sh` could exfiltrate the Vault token to an attacker server before assigning it. The script handles the bootstrap of a privileged credential - its integrity at execution time is paramount.

Same root cause as 20a, different target. A secret-bootstrap script - and any
embedded copy of it inside a composite `action.yaml` - commonly lacks both
integrity verification and `::add-mask::` (Class 14d), so fetched secrets land
unmasked in logs.

Severity: **High** standalone; **Critical** when combined with Class 14d (the token is in clear env vars AND the bootstrapping script has no integrity check).

### 20c - Production deploy script without signature / attestation

```bash
# scripts/deploy/prod-deploy.sh
kubectl apply -f k8s/production/
helm upgrade prod-app ./charts/app --install --namespace prod
```

The script applies Kubernetes manifests / Helm charts against production with no signature verification, no checksum verification, no Cosign/Sigstore validation. A PR modifying `k8s/production/deployment.yaml` to point at an attacker-controlled image merges and ships.

Detection: `kubectl apply` / `helm upgrade` / `terraform apply` invocations in scripts where the manifests / charts / state come from the same repo's working directory.

Severity: **High** when prod; **Medium** when non-prod.

### 20d - Container image build without signing

A workflow builds an image, pushes to ECR, but doesn't sign:

```bash
docker build -t $ECR/myapp:$TAG .
docker push $ECR/myapp:$TAG
```

The push goes to production ECR. No `cosign sign` / `docker trust sign`. Downstream Kubernetes deployments can't verify provenance. A compromised builder = a malicious image with no detection signal.

Severity: **Medium** (defense-in-depth) - chains with 20c to elevate.

### 20e - Script downloads dependencies inline without integrity

```bash
curl -fsSL https://get.helm.sh/helm-v3.x.0-linux-amd64.tar.gz | tar xz
./helm install ...
```

The tarball isn't checksummed. A future MITM or supply-chain compromise of the upstream produces a different artifact. Doesn't apply to publicly-known stable URLs that are TOFU-pinned (the runner image's built-in tools), but does apply to `bash <(curl)` patterns.

This overlaps Class 8d (unpinnable actions) - file under whichever has the more concrete sink.

Severity: **Low-Medium**.

## Sources / sinks

For Class 20 findings the model splits cleanly:

- **Source**: the workflow YAML line that invokes the script (`run: ./scripts/db/create_new_user.sh ${{ inputs.user }}`)
- **Sink**: the line in the SCRIPT where the privileged operation occurs (`psql -f` etc.) AND the absence of an integrity check before it

Cite both:

```yaml
source_file: "<mirror>/<reusable-workflow-repo>/create_db_user.yaml"
source_line: 75
source_snippet: "        ./scripts/db/user_management/create_new_user.sh \"$USER\" \"$ROLE\""
sink_file: "<reusable-workflow-repo>/scripts/db/user_management/create_new_user.sh"
sink_line: 63
sink_snippet: '        PGPASSWORD="$DB_ADMIN_PASSWORD" psql -v ON_ERROR_STOP=on ... -f "$TEMP_CREATE_SQL_FILE"'
```

## Mitigations

**Effective**:

- **Vault-stored expected checksums**:
  ```bash
  EXPECTED=$(vault kv get -field=create_new_user_sql_sha256 security/checksums)
  ACTUAL=$(sha256sum "$SQL_CREATE_USER_TEMPLATE" | awk '{print $1}')
  [ "$EXPECTED" = "$ACTUAL" ] || { echo "Template tampered"; exit 1; }
  ```

- **Cosign-signed manifests** for Kubernetes / Helm with verification at apply time:
  ```bash
  cosign verify-blob --signature manifest.sig --certificate manifest.crt manifest.yaml
  kubectl apply -f manifest.yaml
  ```

- **`enforce_admins: true`** on branch protection for the script-host repo - closes the org-admin bypass of CODEOWNERS review for the scripts.

- **pgaudit / DDL logging** on production databases - detection control. Doesn't prevent, but ensures forensic visibility if a compromise ships.

- **Separation of concerns**: script in one repo, checksums in another, signing keys in HSM. Increases the attack surface needed for a successful tampering.

**Ineffective**:

- "Code owner review on the script's repo" alone - see Class 16 state-3 (advisory-only CODEOWNERS) and state-4 with `enforce_admins: false`. Both are bypassable. Class 20 requires runtime integrity verification, not just review-time.
- "Repo is private" - insiders are inside.
- `set -e` / `set -u` shell hardening - these are defensive controls for accidents, not malice.

## Severity summary

| Sub-class | Default severity |
|---|---|
| 20a SQL exec on prod, no checksum | **Critical** |
| 20a SQL exec on non-prod | **High** |
| 20b Vault/secrets script no integrity (+ 14d add-mask gap) | **Critical** |
| 20b Vault/secrets script no integrity standalone | **High** |
| 20c Prod K8s/Helm deploy no signing | **High** |
| 20c Non-prod K8s/Helm | **Medium** |
| 20d Image build no signing | **Medium** |
| 20e Inline dep download no checksum | **Low-Medium** |

## Cross-class chains

Class 20 is rarely alone. Common chains:

- **20a + 16-state-3 + 19c** - privileged SQL execution, advisory-only CODEOWNERS, admin bypass enabled. Single admin merge ships malicious SQL.
- **20b + 14d** - Vault bootstrap script has no integrity check AND the resulting token isn't masked. Both gaps in the same execution path.
- **20a + 6** - issue_comment trigger + database script. The comment body reaches the script's arguments AND the script's contents are mutable.

When filing, note the chain in the finding's `## Attack Chain` section. The orchestrator's report phase can aggregate these into combined attack-path narratives.

## Real-world examples

- provisioning-script SQL execution with no checksum verification, invoked from
  a reusable workflow
- Solarwinds 2020 - build-system tampering of release binary (closest analog at scale)
- 3CX 2023 - installer signing key compromise

## Tools reference

- `gh api` to compare commit SHAs of script files between runs over time - detects drift
- Cosign / Sigstore - signing infrastructure
- Vault's transit secret engine - checksum custody
- pgaudit - PostgreSQL DDL audit logging

## What's NOT this class

- **Bug in the script's logic**: command injection in `read user; psql -c "GRANT TO $user"` - that's the language reviewer's SQL-injection finding. We flag the absence of integrity verification, not the bug in the verified-or-not code.
- **Workflow-side injection that reaches the script's arguments**: Class 1 covers `${{ github.event.X }}` → `run: ./script.sh "${{ X }}"`. The injection is in the workflow, not the script. File under Class 1.
- **General secret handling in the script**: Class 14 covers env-var indirection, masking, CLI-arg leak. Class 20 is about whether the script ITSELF has been tampered between review and execution.
