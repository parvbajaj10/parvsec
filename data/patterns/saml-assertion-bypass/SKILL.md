---
name: saml-assertion-bypass
description: >-
  SAML SSO assertion-forgery and bypass on a live target: the Service Provider
  accepts an assertion whose signature is not actually verified, is verified over
  the wrong element (XML Signature Wrapping / XSW), is broken by comment-truncation
  in the NameID (XSW comment attack), or is a replayed IdP-initiated assertion.
  Any of these lets an attacker mint or alter an assertion and log in as anyone.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "blackbox-web-reviewer"
language_agnostic: true
cwe: ["CWE-347"]
applicable_languages: ["*"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# SAML assertion bypass / forgery

## What This Checks

A SAML Service Provider (SP) that trusts an assertion it did not properly verify.
Sub-classes:

1. **Signature not verified.** The SP parses the assertion and reads `NameID` /
   attributes but never checks the XML signature, or accepts `SignatureMethod`
   including no-signature / an unexpected algorithm. Strip the `<Signature>` and it
   still logs in.
2. **XML Signature Wrapping (XSW).** A valid signature covers one element, but the
   SP READS a different, attacker-injected element. Classic: duplicate the
   `Assertion`, sign the original, move the signature reference, and inject a forged
   assertion the SP consumes while the crypto lib validates the untouched one.
3. **Comment-truncation (XSW comment / canonicalization).** `NameID` like
   `admin@evil.com<!--comment-->.attacker.com` - some parsers return `admin@evil.com`
   for the username while the signature covers the full string, letting an attacker
   authenticate as another user without breaking the signature.
4. **IdP-initiated replay / missing conditions.** No `InResponseTo`, `NotOnOrAfter`,
   `Recipient`, or `Audience` check, and no one-time `ID` cache, so a captured
   assertion is replayed, replayed cross-SP, or used past its window.

## How To Test

```
# Capture a legitimate SAMLResponse (base64 in the POST to /acs or /saml/callback).
# Decode, then try one manipulation at a time and resubmit:
echo "$SAMLRESPONSE" | base64 -d > resp.xml
#  a) remove the <ds:Signature> element entirely       -> still authenticates? (no verify)
#  b) change an attribute (NameID user, a role/group)   -> change reflected? (verify off/partial)
#  c) XSW: wrap - keep the signed original assertion, add a second forged
#     <Assertion> with attacker NameID, adjust IDs/refs   -> which one is honoured?
#  d) comment-truncation: NameID = victim<!--x-->@attacker -> logged in as victim?
#  e) replay the SAME unmodified response twice / after NotOnOrAfter -> accepted?
# Re-encode (base64, url-encode) and POST back to the ACS URL each time.
```

## The differential that proves it

```
baseline:            unmodified signed response -> authenticated as the test user
signature stripped:  still authenticated        -> signature NOT verified (critical)
NameID altered:      logged in as the new value -> forgery / XSW succeeded
replay after expiry: still accepted             -> missing conditions/replay cache
```
A real finding needs a MODIFIED or REPLAYED assertion to actually authenticate.
Test with your own accounts; the win condition is logging in as a DIFFERENT
principal you control.

## Detection Pattern

```bash
# code review: find the SP assertion-consumption path and how it verifies
grep -rniE 'SAMLResponse|Assertion|urn:oasis:names:tc:SAML|/acs|saml.?callback|NameID' .
# signature verification that is absent, optional, or over the wrong node
grep -rniE 'validateSignature|verifySignature|checkSignature|signatureRequired|\
wantAssertionsSigned|SignatureMethod|canonicaliz' \
  --include='*.java' --include='*.kt' --include='*.py' --include='*.rb' \
  --include='*.js' --include='*.ts' --include='*.go' --include='*.xml' .
# missing condition checks
grep -rniE 'NotOnOrAfter|InResponseTo|Audience|Recipient|Destination|assertionID|oneTimeUse' .
```

## Heuristics

- The one question that decides it: is the signature verified over the EXACT
  element whose data the SP consumes? XSW exists because that answer is often "no".
- `wantAssertionsSigned=false` / signature-optional config is a direct finding -
  an unsigned assertion is attacker-mintable.
- Home-grown SAML parsing (string/regex extraction of `NameID`, DOM read after a
  separate validate step) is high-risk for XSW and comment-truncation; a mature
  library that validates-then-extracts from the same node is safer.
- Missing `Audience`/`Recipient`/`Destination` enables cross-SP replay; missing
  `NotOnOrAfter` + ID cache enables time replay. Check all of them.
- Severity is near-always critical: successful bypass is authentication-as-anyone,
  including admins.

## False Positive Guidance

- The library verifies the signature and then reads assertion data FROM THE SIGNED,
  validated element (schema-hardened, XSW-mitigated) - not a finding.
- `wantAssertionsSigned=true`, signature mandatory, and stripping/altering the
  assertion is rejected - the core protection holds.
- `NotOnOrAfter`, `Audience`, `Recipient`, `InResponseTo` are all enforced and the
  assertion `ID` is single-use - replay is closed.
- A pinned IdP certificate/metadata with strict algorithm allowlisting reduces
  forgery scope - note it rather than flagging.

## Remediation Template

Use a maintained SAML library and require signed assertions
(`wantAssertionsSigned=true`); reject unsigned or wrongly-signed responses.
Extract identity ONLY from the signed, schema-validated element to defeat XSW and
comment-truncation (schema-hardening / `Only`-node extraction). Enforce
`Audience`, `Recipient`, `Destination`, `NotOnOrAfter`, and `InResponseTo`, and
cache assertion `ID`s for one-time use. Pin the IdP certificate and an explicit
signature-algorithm allowlist.

## References

- CWE-347: Improper Verification of Cryptographic Signature
- OASIS SAML 2.0 core / security-considerations; XML Signature Wrapping (Somorovsky et al.)
- Duo Labs "Duo Finds SAML Vulnerabilities" (comment-truncation); OWASP SAML Security Cheat Sheet
