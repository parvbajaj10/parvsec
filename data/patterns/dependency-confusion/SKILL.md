---
name: dependency-confusion
description: >-
  Dependency confusion / substitution: an internal package name is also
  resolvable from a PUBLIC registry, so an attacker who publishes that name
  publicly (often at a higher version) gets their code installed instead of the
  private one. Roots: no scope/namespace, no registry pinning, a mixed
  public+private resolver that lets a higher public version shadow the internal,
  and install-time code execution. Covers npm, PyPI, RubyGems, Maven/Gradle,
  NuGet, and Go.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "dependency-reviewer"
language_agnostic: true
cwe: ["CWE-1357", "CWE-427"]
applicable_languages: ["javascript", "typescript", "python", "ruby", "java", "kotlin", "csharp", "go", "yaml", "shell"]
applicable_frameworks: ["npm", "yarn", "pnpm", "pip", "poetry", "uv", "bundler", "maven", "gradle", "nuget", "go-modules"]
applicable_repos: ["all"]
---

# Dependency confusion / substitution

## What This Checks

A build resolves an INTERNAL package by a bare name that an attacker can also
register on a PUBLIC registry, so the public copy wins. The conditions:

1. **Internal name resolvable publicly.** A dependency like `acme-auth-utils`,
   `internal-config`, or `@company/thing` (with the scope UN-reserved) that is not
   published publicly - but the name is FREE on npm/PyPI/etc. An attacker registers
   it.
2. **Mixed / public-fallback resolution.** The installer is pointed at both the
   private registry and the public one (or falls back to public on a miss) WITHOUT
   pinning that name to the private source. npm's `--registry` global, pip's
   `--extra-index-url` (public index searched alongside private), Gradle
   `mavenCentral()` before the internal repo, NuGet with a public feed in the list.
3. **Higher public version shadows internal.** Most resolvers pick the HIGHEST
   version across all configured sources. The attacker publishes `99.0.0` publicly;
   it beats the internal `1.4.2`. This defeats "but ours is private" when both feeds
   are searched.
4. **Install-time execution.** npm `preinstall`/`postinstall`, a PyPI `setup.py` /
   PEP 517 build hook, a gem `extconf.rb` - code runs at install with the CI/dev
   environment's secrets.

## Detection Pattern

```bash
# 1. Internal-looking deps with NO scope/namespace (npm) - the highest-risk shape
grep -rnE '"[a-z][a-z0-9._-]+"\s*:\s*"' package.json */package.json 2>/dev/null \
  | grep -vE '@[a-z0-9-]+/'      # unscoped names; cross-check which are private
# 2. Resolution config that searches a public registry alongside/behind private
grep -rniE 'extra-index-url|--index-url|registry\s*=|publishConfig|\
mavenCentral|jcenter|nuget\.org|proxy|upstream|fallback' \
  .npmrc pip.conf requirements*.txt pyproject.toml poetry.toml \
  build.gradle build.gradle.kts settings.gradle pom.xml *.csproj nuget.config 2>/dev/null
# 3. Lockfile resolved URLs - do internal names resolve to the PUBLIC registry?
grep -rnE 'resolved"?\s*[:=].*(registry\.npmjs\.org|pypi\.org|rubygems\.org)' \
  package-lock.json yarn.lock pnpm-lock.yaml poetry.lock Gemfile.lock 2>/dev/null
# 4. Install-time hooks that run on resolution
grep -rnE '"(pre|post)install"|preinstall|postinstall' package.json 2>/dev/null
grep -rnE 'cmdclass|setup\(|build_ext|extconf' setup.py **/setup.py 2>/dev/null
```

## Heuristics

- The core question: for each dependency the org considers PRIVATE, is the name
  also claimable/claimed on the matching public registry, AND could this build
  resolve it there? If yes to both, it is confusable.
- Unscoped npm names and unprefixed PyPI names are the classic exposure; a RESERVED
  scope (`@company/*` owned on npm) or a namespaced group id is the main defence -
  check the scope is actually reserved, not just used.
- `pip --extra-index-url` is the notorious pip footgun: it searches BOTH indexes and
  takes the highest version, so a public `99.0.0` wins. `--index-url` (single) plus
  a private mirror is the safe shape.
- Highest-version-wins is what makes this remote and unattended: no one has to be
  tricked; the next `install`/CI run pulls the attacker version.
- Blast radius = what the install runs with. CI with write tokens / cloud creds and
  install hooks is critical; a developer's local `npm i` is still credential theft.
- The internal registry existing does NOT fix it unless the client is PINNED to it
  for those names (scope->registry map, `--index-url` single source, repository
  content filtering in Gradle/Maven).

## False Positive Guidance

- Every internal name is under a scope/namespace the org OWNS on the public registry
  (`@company/*` reserved, group id controlled) - the name cannot be squatted.
- The installer is pinned to a SINGLE private source for internal names (npm
  `@scope:registry=`, pip `--index-url` only, Gradle `exclusiveContent` / repository
  content filtering, NuGet package source mapping) with no public fallback.
- The private registry proxies public packages but BLOCKS creation of public
  versions for internal names (namespace reservation / "internal wins" policy) -
  confirm the policy is enforced, not assumed.
- The dependency is genuinely a public package with that exact name owned by the org
  or a trusted maintainer - not confusion.
- A pinned lockfile with integrity hashes for a name that resolves only to the
  private source reduces risk - but only if the resolver cannot be pointed elsewhere
  on the next resolve.

## Remediation Template

Reserve every internal package name's scope/namespace on the matching public
registry. Pin internal names to the private source with no public fallback: npm
`@scope:registry=` + `always-auth`, pip `--index-url` (single) not
`--extra-index-url`, Gradle/Maven repository content filtering
(`exclusiveContent`/`includeGroup`), NuGet package source mapping. Enforce
version/integrity pinning via committed lockfiles with hashes. Disable or vet
install-time scripts in CI (`npm ci --ignore-scripts`), and run installs with
least-privilege tokens.

## References

- CWE-1357: Reliance on Insufficiently Trustworthy Component; CWE-427-adjacent (uncontrolled resolution path)
- Alex Birsan, "Dependency Confusion" (2021)
- npm scoped-registry / pip `--index-url` vs `--extra-index-url`; Gradle repository content filtering; NuGet package source mapping
