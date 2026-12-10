---
name: python-unsafe-deserialization
description: >-
  Detects Python deserialization of untrusted data via pickle, marshal, dill,
  shelve, or yaml.load without SafeLoader. Any of these reached by attacker-
  controlled bytes is remote code execution, not merely data corruption.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-502"]
applicable_languages: ["python"]
applicable_frameworks: ["flask","fastapi","django","starlette","celery"]
applicable_repos: ["all"]
---

# Unsafe deserialization in Python

## What This Checks

Deserialization sinks that execute constructor or reducer code on untrusted
input:

- `pickle.load` / `pickle.loads` / `cPickle` / `_pickle`
- `marshal.load` / `marshal.loads`
- `dill.load` / `dill.loads`
- `shelve.open` on an attacker-writable path
- `yaml.load(...)` **without** `Loader=SafeLoader` / `yaml.safe_load`
- `jsonpickle.decode`
- `torch.load` without `weights_only=True`
- `pandas.read_pickle`

## Detection Pattern

```bash
grep -rnE '\b(pickle|cPickle|_pickle|marshal|dill)\.loads?\(' --include='*.py' .
grep -rnE 'yaml\.load\(' --include='*.py' . | grep -v -i 'safeloader\|safe_load'
grep -rnE 'jsonpickle\.decode|pandas\.read_pickle|torch\.load\(' --include='*.py' .
```

Then trace the argument back to a source. Sources that matter: request body,
query param, header, cookie, uploaded file, message-queue payload, cache/Redis
value, S3 object, or any DB column an attacker can influence.

## Heuristics

- A cache or session store is **not** trusted input by default. Pickled session
  data in Redis is RCE the moment an attacker can write to Redis, and
  "the cache is internal" is a network assumption, not a code control.
- Celery/RQ task payloads count as untrusted whenever a producer is reachable
  by a lower-trust component.
- `yaml.load` with an explicit non-safe Loader (`FullLoader` included) still
  constructs arbitrary Python objects in older PyYAML; treat as unsafe unless
  `SafeLoader`/`safe_load`.

## False Positive Guidance

- Deserializing a file the application itself wrote earlier in the same trust
  domain, with no attacker write path, is Low or informational.
- ML model loading at startup from a pinned, checksummed artefact is acceptable;
  loading a user-supplied model file is not.
- Test fixtures are out of scope unless they run in CI against untrusted PRs.

## Remediation Template

Replace the format, do not try to sanitize it. Use `json`, `msgpack`, or an
explicit schema (pydantic/attrs) that constructs only known types. Where pickle
is unavoidable, sign the payload with HMAC and verify with
`hmac.compare_digest` before deserializing - and keep the key out of the same
store as the data.

## References

- CWE-502: Deserialization of Untrusted Data
- Python `pickle` docs: "never unpickle data from an untrusted source"
- PyYAML `safe_load` documentation
