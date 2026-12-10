#!/usr/bin/env python3
"""burp-normalizer.py - Convert Burp Suite scanner issues to parvsec findings.

Reads Burp issues from either:
  1. MCP: burp-mcp get_scanner_issues (JSON array)
  2. REST API: GET /v0.1/scan/{id}/issues
  3. File: a JSON dump of Burp issues

Writes findings as {output_dir}/findings/EXT-BURP-{NNN}-{slug}.md

Usage:
    python3 burp-normalizer.py --source mcp --output-dir security-review/
    python3 burp-normalizer.py --source file --issues-file burp-issues.json --output-dir security-review/
    python3 burp-normalizer.py --source rest --rest-url http://127.0.0.1:1337 --scan-id <id> --output-dir security-review/
"""

import argparse
import json
import re
import sys
from pathlib import Path
from hashlib import sha256
from datetime import datetime, timezone

# Burp severity -> parvsec severity
SEVERITY_MAP = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "information": "informational",
    "info": "informational",
}

# Burp confidence -> parvsec confidence
CONFIDENCE_MAP = {
    "certain": "high",
    "firm": "high",
    "tentative": "medium",
}

# Burp issue type index -> CWE (most common mappings)
# Full map lives in data/burp-issue-severity-map.json
BURP_CWE_MAP = {
    # Injection
    "sql_injection": "CWE-89",
    "os_command_injection": "CWE-78",
    "server_side_template_injection": "CWE-94",
    "xpath_injection": "CWE-643",
    "ldap_injection": "CWE-90",
    "xml_injection": "CWE-91",
    "header_injection": "CWE-113",
    "email_header_injection": "CWE-93",
    # XSS
    "cross_site_scripting_reflected": "CWE-79",
    "cross_site_scripting_stored": "CWE-79",
    "cross_site_scripting_dom_based": "CWE-79",
    # SSRF
    "server_side_request_forgery": "CWE-918",
    "external_service_interaction": "CWE-918",
    # Path traversal
    "file_path_traversal": "CWE-22",
    "file_path_manipulation": "CWE-73",
    # Auth
    "broken_access_control": "CWE-284",
    "cross_site_request_forgery": "CWE-352",
    # Crypto / TLS
    "tls_certificate": "CWE-295",
    "cleartext_submission_of_password": "CWE-319",
    "strict_transport_security_not_enforced": "CWE-523",
    # Info disclosure
    "information_disclosure": "CWE-200",
    "email_addresses_disclosed": "CWE-200",
    "private_ip_addresses_disclosed": "CWE-200",
    "frameable_response": "CWE-1021",
    "cacheable_https_response": "CWE-525",
    # Deserialization
    "serialized_object_in_http_message": "CWE-502",
    # XXE
    "xml_external_entity_injection": "CWE-611",
    # Open redirect
    "open_redirection": "CWE-601",
    # Cookie
    "cookie_without_httponly_flag": "CWE-1004",
    "cookie_without_secure_flag": "CWE-614",
    "cookie_scoped_to_parent_domain": "CWE-1275",
    # Headers
    "content_type_incorrectly_stated": "CWE-436",
    "cross_origin_resource_sharing": "CWE-942",
    "content_security_policy": "CWE-693",
}


def slugify(text: str) -> str:
    """Convert title to filename-safe slug."""
    text = text.lower()
    text = re.sub(r'[^a-z0-9]+', '-', text)
    text = text.strip('-')
    return text[:60]


def normalize_issue_type(raw_type: str) -> str:
    """Normalize Burp issue type to a lookup key."""
    return re.sub(r'[^a-z_]', '', raw_type.lower().replace(' ', '_').replace('-', '_'))


def hash_finding(issue_type: str, url: str) -> str:
    """Generate deterministic 12-char hash for dedup."""
    h = sha256(f"{issue_type}|{url}".encode()).hexdigest()[:12]
    return h


def extract_request_response(issue: dict) -> tuple:
    """Extract request and response from Burp issue formats."""
    request = ""
    response = ""

    # MCP format
    if "http_messages" in issue:
        for msg in issue["http_messages"]:
            if "request" in msg:
                request = msg["request"][:2000]  # cap for readability
            if "response" in msg:
                response = msg["response"][:2000]

    # REST API format
    if "request" in issue:
        request = str(issue["request"])[:2000]
    if "response" in issue:
        response = str(issue["response"])[:2000]

    # Handle base64 encoded
    if "request_base64" in issue:
        import base64
        try:
            request = base64.b64decode(issue["request_base64"]).decode("utf-8", errors="replace")[:2000]
        except Exception:
            pass

    return request, response


def normalize_issue(issue: dict, index: int) -> dict:
    """Convert one Burp issue to parvsec finding format."""
    # Extract fields (handle both MCP and REST formats)
    name = issue.get("name", issue.get("issue_name", "Unknown Burp Issue"))
    url = issue.get("url", issue.get("path", ""))
    host = issue.get("host", "")
    severity = issue.get("severity", "info").lower()
    confidence = issue.get("confidence", "tentative").lower()
    issue_type = issue.get("type_index", issue.get("issue_type", name))
    detail = issue.get("issue_detail", issue.get("detail", ""))
    background = issue.get("issue_background", issue.get("background", ""))
    remediation = issue.get("remediation_detail", issue.get("remediation_background", ""))

    # Normalize
    type_key = normalize_issue_type(str(issue_type))
    cwe = BURP_CWE_MAP.get(type_key, "CWE-200")  # default to info disclosure
    parvsec_severity = SEVERITY_MAP.get(severity, "informational")
    parvsec_confidence = CONFIDENCE_MAP.get(confidence, "medium")

    finding_hash = hash_finding(type_key, url)
    finding_id = f"BURP-{finding_hash}"
    prefix_id = f"EXT-BURP-{index:03d}"

    request, response = extract_request_response(issue)

    return {
        "finding_id": finding_id,
        "prefix_id": prefix_id,
        "title": name,
        "url": url,
        "host": host,
        "cwe": cwe,
        "severity": parvsec_severity,
        "confidence": parvsec_confidence,
        "detail": detail,
        "background": background,
        "remediation": remediation,
        "request": request,
        "response_extract": response[:500] if response else "",
        "scanner": "burp-suite-pro",
        "evidence_type": "scanner",
        "slug": slugify(name),
    }


def write_finding_md(finding: dict, output_dir: Path) -> Path:
    """Write a finding as a markdown file."""
    findings_dir = output_dir / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)

    filename = f"{finding['prefix_id']}-{finding['slug']}.md"
    filepath = findings_dir / filename

    md = f"""---
finding_id: "{finding['finding_id']}"
title: "{finding['title']}"
vulnerability_class: "Scanner-detected"
cwe: "{finding['cwe']}"
severity: "{finding['severity']}"
confidence: "{finding['confidence']}"
evidence_type: "scanner"
scanner: "burp-suite-pro"
target_url: "{finding['url']}"
target_host: "{finding['host']}"
verdict: "needs-investigation"
dedupe_status: "net_new_candidate"
---

# {finding['title']}

**Target**: `{finding['url']}`
**Severity**: {finding['severity']} | **Confidence**: {finding['confidence']} | **CWE**: {finding['cwe']}

## Detail

{finding['detail'] or 'No additional detail from scanner.'}

## Background

{finding['background'] or 'See CWE reference.'}

## Evidence

### Request
```http
{finding['request'] or 'Not captured.'}
```

### Response (extract)
```http
{finding['response_extract'] or 'Not captured.'}
```

## Remediation

{finding['remediation'] or 'See CWE reference for standard remediation.'}

## Scanner metadata

- Scanner: Burp Suite Professional
- Evidence type: scanner (passive/active)
- Finding ID: {finding['finding_id']}
- Reviewer original ID: {finding['prefix_id']}

> **Note**: Scanner findings always go through the finding-judge.
> A scanner verdict alone is never sufficient for the final report.
"""

    filepath.write_text(md, encoding="utf-8")
    return filepath


def load_issues_from_file(path: str) -> list:
    """Load issues from a JSON file."""
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    if "issues" in data:
        return data["issues"]
    return [data]


def load_issues_from_rest(rest_url: str, scan_id: str = None) -> list:
    """Load issues from Burp REST API."""
    import urllib.request
    url = f"{rest_url}/v0.1/knowledge_base/issue_definitions"
    if scan_id:
        url = f"{rest_url}/v0.1/scan/{scan_id}/issues"

    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())

    if isinstance(data, list):
        return data
    if "issues" in data:
        return data["issues"]
    return []


def main():
    parser = argparse.ArgumentParser(description="Normalize Burp issues to parvsec findings")
    parser.add_argument("--source", choices=["file", "rest", "mcp"], default="file",
                        help="Where to read issues from")
    parser.add_argument("--issues-file", help="Path to JSON file with Burp issues")
    parser.add_argument("--rest-url", default="http://127.0.0.1:1337",
                        help="Burp REST API URL")
    parser.add_argument("--scan-id", help="Scan ID for REST API")
    parser.add_argument("--output-dir", required=True, help="Output directory (security-review/)")
    parser.add_argument("--min-severity", default="low",
                        choices=["critical", "high", "medium", "low", "informational"],
                        help="Minimum severity to include")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)

    # Load issues
    if args.source == "file":
        if not args.issues_file:
            print("ERROR: --issues-file required when --source=file", file=sys.stderr)
            sys.exit(1)
        issues = load_issues_from_file(args.issues_file)
    elif args.source == "rest":
        issues = load_issues_from_rest(args.rest_url, args.scan_id)
    elif args.source == "mcp":
        # MCP issues are passed as stdin JSON (piped from MCP tool call)
        issues = json.load(sys.stdin)
        if not isinstance(issues, list):
            issues = issues.get("issues", [issues])

    # Severity ordering for filtering
    sev_order = ["critical", "high", "medium", "low", "informational"]
    min_idx = sev_order.index(args.min_severity)

    # Normalize and write
    written = []
    for i, issue in enumerate(issues, 1):
        finding = normalize_issue(issue, i)
        # Filter by severity
        try:
            finding_idx = sev_order.index(finding["severity"])
        except ValueError:
            finding_idx = len(sev_order)
        if finding_idx > min_idx:
            continue

        filepath = write_finding_md(finding, output_dir)
        written.append({
            "finding_id": finding["finding_id"],
            "prefix_id": finding["prefix_id"],
            "title": finding["title"],
            "severity": finding["severity"],
            "file": str(filepath),
        })

    # Write summary
    summary = {
        "scanner": "burp-suite-pro",
        "normalized_at": datetime.now(timezone.utc).isoformat(),
        "source": args.source,
        "total_issues": len(issues),
        "findings_written": len(written),
        "min_severity_filter": args.min_severity,
        "findings": written,
    }

    scanners_dir = output_dir / "scanners" / "burp"
    scanners_dir.mkdir(parents=True, exist_ok=True)
    summary_path = scanners_dir / "normalized-findings.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"Normalized {len(written)}/{len(issues)} Burp issues to {output_dir}/findings/")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()
