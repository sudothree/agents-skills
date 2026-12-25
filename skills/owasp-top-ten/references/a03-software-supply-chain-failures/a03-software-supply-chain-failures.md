# A03:2025 Software Supply Chain Failures

Source: [OWASP Top 10:2025 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/)

Mapped CWEs: [List of Mapped CWEs](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/#list-of-mapped-cwes) on this page.

## Overview

Supply chain failures are breakdowns or compromises in building, distributing, or updating software, including third-party code, tools, and dependencies. The page names weak version tracking of direct and transitive components, vulnerable or unmaintained dependencies, missing vulnerability scanning or security bulletins, missing change management across IDEs, repositories, CI/CD, artifacts, and image repositories, weak hardening or separation of duties, untrusted components reaching production, late patching and upgrade testing, and a CI/CD pipeline weaker than the systems it builds.

The page's prevention guidance:

- Maintain an SBOM covering direct and transitive dependencies.
- Remove unused dependencies and reduce the attack surface.
- Continuously inventory versions, monitor CVE, NVD, OSV, and other bulletins, and subscribe to alerts.
- Use official trusted sources over secure links, prefer signed packages, and pin versions.
- Watch for unmaintained components and patch or migrate deliberately.
- Use staged or canary rollouts.
- Track and harden repositories, workstations, CI/CD, artifacts, and infrastructure as code.

An attacker can compromise a dependency from an untrusted package source or a vendor update path and run malicious code inside the build or runtime.

## What fails

The 2025 edition replaces "Vulnerable and Outdated Components" and covers the whole supply chain: dependencies, build tooling, CI/CD, artifact storage, and the people and accounts that touch them. Failures include unpinned or unknown-origin packages, stale components with known vulnerabilities, compromised build pipelines, missing provenance, and changes nobody reviews.

## When to apply

- Adding, upgrading, or removing a dependency in any ecosystem.
- Editing a dependency manifest, lockfile, checksum file, vendored code, or tooling version.
- Changing a Dockerfile, compose image, CI/CD workflow, or third-party action.
- Adding a build step, release artifact, or SBOM generation.
- Auditing dependency age, provenance, and pipeline permissions.

## Classification

| Rule group | Primary CWE | Secondary CWEs | ASVS | Notes |
|---|---|---|---|---|
| Vulnerable third-party dependency | [CWE-1395](classifications/cwe-1395.md) | - | 15.2.1 | Page cites V15. |
| Unmaintained third-party component | [CWE-1104](classifications/cwe-1104.md) | - | 15.1.1 | Page cites V15. |
| Untrusted or unexpected dependency source | [CWE-1357](classifications/cwe-1357.md) | - | 15.2.4 | Page cites V15; also relates to dependency confusion and SBOM inventory (15.1.2). |
| Component that cannot be updated | [CWE-1329](classifications/cwe-1329.md) | - | 15.1.4 | Page cites V15. |

CWE IDs come from [List of Mapped CWEs](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/#list-of-mapped-cwes) on the OWASP page. ASVS IDs refer to OWASP ASVS 5.0.0. One CWE named in the page Background (CWE-477) is not on the mapped list and is not used here. CWE-447 is on the mapped list; its page title is Use of Obsolete Function, while MITRE labels it Unimplemented or Unsupported Feature in UI. The classification file uses the page title and notes the difference.

Rules under `Category-wide controls` have no mapped CWE in this table. In Audit mode, report them with `CWE not mapped` and `ASVS not mapped` and state why. Never invent a CWE or ASVS ID.

## Principles

- Maintain an SBOM for direct and transitive dependencies.
- Remove unused dependencies and features.
- Inventory component versions continuously and check them against CVE feeds with alerts enabled.
- Fetch components only from official or trusted sources over secure links.
- Pin versions, checksums, container images, and CI actions.
- Patch on risk. When an upgrade is blocked, apply a documented compensating control.
- Review and harden the CI/CD pipeline as part of the supply chain.
- Roll out dependency and image updates in stages or canaries.

## Rules

### Vulnerable third-party dependency

- Inventory client and server component versions continuously and check them against CVE feeds such as OSV and NVD, with alerts enabled.
- Patch on risk. Track known vulnerabilities and apply fixes or compensating controls.
- Run a vulnerability scan in the build and fail the build on a policy violation.

### Unmaintained third-party component

- Remove unused dependencies and features.
- Watch for unmaintained components and migrate deliberately.
- Keep build and CI tooling itself up to date.

### Untrusted or unexpected dependency source

- Fetch components only from official or trusted sources over secure links, and prefer signed packages.
- Pin versions and checksums.
- Pin container base images by digest, not only a version tag, and avoid `:latest` in Dockerfiles and compose files.
- Pin third-party CI actions to a full commit SHA and check the pinned commit source; never use a branch or moving tag.

### Component that cannot be updated

- Patch on risk, and apply virtual patching or compensating controls when an upgrade is blocked.
- Document the blocked upgrade, the compensating control, and the review date.

### Category-wide controls

- Generate and maintain an SBOM covering direct and transitive dependencies.
- Track changes to CI/CD definitions, repositories, artifacts, and infrastructure as code through review.
- Harden the pipeline: least privilege, MFA for accounts, separation of duties, signed builds, immutable artifacts with provenance.
- Roll out dependency and image updates in stages or canaries.

## During coding checklist

- [ ] Is the new dependency necessary, maintained, and from a trusted source?
- [ ] Are the dependency manifest and checksum or lock file updated and verified?
- [ ] Are container images pinned by digest or a specific version, not `latest`?
- [ ] Are CI actions pinned by commit SHA, not a branch or floating tag?
- [ ] Does the pipeline run a vulnerability scan and produce an SBOM?
- [ ] Are pipeline credentials scoped to the job and short-lived?

## Language notes

### Go

- Commit `go.sum` and run `go mod verify`.
- Reject CI runs with `GOSUMDB=off`, `GONOSUMDB`, or `GOFLAGS=-mod=mod` that bypass checksum verification.
- Reject `replace` directives that point to local paths, forks, or unverified modules in production builds. Document and review every replacement.
- Run `govulncheck` in CI.

### Python

- Use a lock file or hash-checked requirements with `pip install --require-hashes`.
- Run `pip-audit` in CI.
- Keep `pyproject.toml`, `requirements.txt`, and the lock file in sync.
- Pin container images by digest, not `python:latest`.

### PHP

- Commit `composer.lock` and install with `composer install --no-dev --prefer-dist`.
- Run `composer audit` in CI.
- Avoid floating framework constraints such as `^11` without a lock file.
- Pin container images by digest, not `php:latest`. Laravel and Symfony follow the same Composer rules.

### JavaScript

- Commit `package-lock.json` and install with `npm ci`; set `save-exact=true` and pin exact versions in `package.json`.
- Run `npm audit` in CI and reject floating specifiers, branch URLs, or unverified tarballs.
- Pin third-party CI actions to a full commit SHA and use a read-only token.
- Node.js, Next.js, and React use the same npm dependency and lockfile rules.

## Go example

[A03 Go example](../../examples/go/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): a floating image, unpinned CI action, and unverified module fetch, paired with pinned digest, pinned action SHA, module checksum verification, and a vulnerability scan.

## Python example

[A03 Python example](../../examples/python/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): a `python:latest` image, unpinned requirements and CI action, paired with digest-pinned images, hash-checked installs, `pip-audit`, and a non-root runtime.

## PHP examples

- [A03 Vanilla PHP example](../../examples/php/vanilla/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): a `php:latest` image, unlocked Composer install, and unpinned CI actions, paired with digest-pinned images, `composer.lock` installs, `composer audit`, and a non-root runtime.
- [A03 Laravel example](../../examples/php/laravel/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): a `php:latest` image, unlocked Composer install, floating framework constraint, and unpinned CI actions, paired with digest-pinned images, `composer.lock` installs, `composer audit`, and a non-root runtime.
- [A03 Symfony example](../../examples/php/symfony/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): a `php:latest` image, unlocked Composer install, floating framework constraint, and unpinned CI actions, paired with digest-pinned images, `composer.lock` installs, `composer audit`, and a non-root runtime.

## JavaScript examples

- [A03 Node.js example](../../examples/javascript/node/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): floating dependencies, an ignored lockfile, and a branch-pinned action, paired with exact pins and `npm ci`.
- [A03 Next.js example](../../examples/javascript/nextjs/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): floating Next.js dependencies and an unlocked install, paired with exact versions, lockfile, and pinned actions.
- [A03 React example](../../examples/javascript/react/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md): floating React and Vite versions with an unpinned CI action, paired with exact pins, lockfile, and audit gate.

## Audit checklist

### Vulnerable third-party dependency

- [ ] Does the build produce an SBOM and run a vulnerability scan?

### Unmaintained third-party component

- [ ] Are dependencies unused, unmaintained, or years behind current releases?
- [ ] Is the build and CI tooling itself kept up to date?

### Untrusted or unexpected dependency source

- [ ] Does any module or image use a floating version?
- [ ] Are CI third-party actions pinned to a commit SHA?
- [ ] Is the dependency lock or checksum file committed and verified, with no checksum bypass in CI?
- [ ] Does any replacement directive point at a local path, fork, or unverified module?
- [ ] Are container base images pinned by digest rather than `:latest` or a floating tag?
- [ ] Are third-party CI actions pinned to a full commit SHA instead of a branch or moving tag?

### Component that cannot be updated

- [ ] Is any dependency pinned to a version that cannot be upgraded, with a documented compensating control?

### Category-wide controls

- [ ] Can a workflow modify artifacts or repositories with broad credentials?

## Grep hints

| Language | Patterns |
|---|---|
| Go | `replace .* =>`, `go mod verify`, `-mod=mod`, `GOFLAGS`, `GOSUMDB`, `GONOSUMDB`, `FROM .*:latest`, `FROM .*@sha256:`, `go.sum`, `govulncheck` |
| Python | `requirements.txt`, `--require-hashes`, `pip-audit`, `pyproject.toml`, `poetry.lock`, `FROM python:latest`, `uses: .*@main` |
| PHP | `composer.lock`, `composer audit`, `composer install`, `composer.json`, `FROM php:latest`, `uses: .*@main` |

## Common mistakes

- Adding a dependency without reviewing it or committing the lock or checksum file.
- Pinning a Docker tag but not its digest in a high-risk environment.
- Trusting a workflow action on `@main` because the repository is popular.
- Adding a vulnerability scanner that only runs on a schedule and never blocks a PR.
- Leaving a checksum bypass flag in CI.
- Letting CI jobs share one long-lived token across repositories.

## CWE coverage

Source: [List of Mapped CWEs](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/#list-of-mapped-cwes), fetched 2026-12-22. 6 CWEs.

| CWE | Title | Status | Rule group | ASVS | File |
|---|---|---|---|---|---|
| CWE-447 | Use of Obsolete Function | Coverage only | - | ASVS not mapped | [cwe-447](classifications/cwe-447.md) |
| CWE-1035 | 2017 Top 10 A9: Using Components with Known Vulnerabilities | Coverage only | - | ASVS not mapped | [cwe-1035](classifications/cwe-1035.md) |
| CWE-1104 | Use of Unmaintained Third Party Components | Rule group | Unmaintained third-party component | 15.1.1 | [cwe-1104](classifications/cwe-1104.md) |
| CWE-1329 | Reliance on Component That is Not Updateable | Rule group | Component that cannot be updated | 15.1.4 | [cwe-1329](classifications/cwe-1329.md) |
| CWE-1357 | Reliance on Insufficiently Trustworthy Component | Rule group | Untrusted or unexpected dependency source | 15.2.4 | [cwe-1357](classifications/cwe-1357.md) |
| CWE-1395 | Dependency on Vulnerable Third-Party Component | Rule group | Vulnerable third-party dependency | 15.2.1 | [cwe-1395](classifications/cwe-1395.md) |
