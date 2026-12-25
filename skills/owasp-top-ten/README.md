# owasp-top-ten-agent-skill

An [Agent Skill](https://agentskills.io) that turns [OWASP Top 10:2025](https://top10.owasp.org/2025/) into coding rules and an audit checklist. It is intended for web-facing code such as HTTP handlers, APIs, authorization, input handling, file upload, crypto, configuration, dependencies, logging, and error handling.

The rules and principles are language-neutral. Stack-specific APIs live in each category's language notes. Examples cover Go, Python, vanilla PHP, Laravel, Symfony, Node.js, Next.js, and React.

The skill has two modes:

- **During** (default): applies the relevant category rules while writing or editing code, and adds negative-path tests for the security rules it applies.
- **Audit**: reviews a file, route, or repository and reports findings only. It does not edit code until you approve specific findings.

## Repository layout

```text
SKILL.md                    # Entry point: modes, category router, non-negotiables, verification
references/{category}/{category}.md              # A01–A10 category principles, rules, and checklists
references/{category}/classifications/cwe-<id>.md # CWE classification files
references/audit-rubric.md                       # Audit finding fields, severity, and output format
examples/go/{category}/{category}.md              # Go category examples
examples/python/{category}/{category}.md          # Python category examples
examples/php/{vanilla,laravel,symfony}/{category}/{category}.md # PHP category examples
examples/javascript/{node,nextjs,react}/{category}/{category}.md # JavaScript category examples
examples/{lang}/{category}/classifications/cwe-<id>.md # Classification examples for each CWE
scripts/validate-skill.py   # Schema, link, and coverage validation
LICENSE                     # MIT
```

## OWASP Top 10:2025 categories

| ID  | Category                                        | Rules and checklist                                               | Go example                                                           | Python example                                                                 | PHP examples JavaScript examples |
| --- | ----------------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------- | --- | --- |
| A01 | Broken Access Control                           | [references/a01-broken-access-control/a01-broken-access-control.md](references/a01-broken-access-control/a01-broken-access-control.md) | [examples/go/a01-broken-access-control/a01-broken-access-control.md](examples/go/a01-broken-access-control/a01-broken-access-control.md) | [examples/python/a01-broken-access-control/a01-broken-access-control.md](examples/python/a01-broken-access-control/a01-broken-access-control.md) | [Vanilla](examples/php/vanilla/a01-broken-access-control/a01-broken-access-control.md) / [Laravel](examples/php/laravel/a01-broken-access-control/a01-broken-access-control.md) / [Symfony](examples/php/symfony/a01-broken-access-control/a01-broken-access-control.md) [Node.js](examples/javascript/node/a01-broken-access-control/a01-broken-access-control.md) / [Next.js](examples/javascript/nextjs/a01-broken-access-control/a01-broken-access-control.md) / [React](examples/javascript/react/a01-broken-access-control/a01-broken-access-control.md) |
| A02 | Security Misconfiguration                       | [references/a02-security-misconfiguration/a02-security-misconfiguration.md](references/a02-security-misconfiguration/a02-security-misconfiguration.md) | [examples/go/a02-security-misconfiguration/a02-security-misconfiguration.md](examples/go/a02-security-misconfiguration/a02-security-misconfiguration.md) | [examples/python/a02-security-misconfiguration/a02-security-misconfiguration.md](examples/python/a02-security-misconfiguration/a02-security-misconfiguration.md) | [Vanilla](examples/php/vanilla/a02-security-misconfiguration/a02-security-misconfiguration.md) / [Laravel](examples/php/laravel/a02-security-misconfiguration/a02-security-misconfiguration.md) / [Symfony](examples/php/symfony/a02-security-misconfiguration/a02-security-misconfiguration.md) [Node.js](examples/javascript/node/a02-security-misconfiguration/a02-security-misconfiguration.md) / [Next.js](examples/javascript/nextjs/a02-security-misconfiguration/a02-security-misconfiguration.md) / [React](examples/javascript/react/a02-security-misconfiguration/a02-security-misconfiguration.md) |
| A03 | Software Supply Chain Failures                  | [references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md](references/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) | [examples/go/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md](examples/go/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) | [examples/python/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md](examples/python/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) | [Vanilla](examples/php/vanilla/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) / [Laravel](examples/php/laravel/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) / [Symfony](examples/php/symfony/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) [Node.js](examples/javascript/node/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) / [Next.js](examples/javascript/nextjs/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) / [React](examples/javascript/react/a03-software-supply-chain-failures/a03-software-supply-chain-failures.md) |
| A04 | Cryptographic Failures                          | [references/a04-cryptographic-failures/a04-cryptographic-failures.md](references/a04-cryptographic-failures/a04-cryptographic-failures.md) | [examples/go/a04-cryptographic-failures/a04-cryptographic-failures.md](examples/go/a04-cryptographic-failures/a04-cryptographic-failures.md) | [examples/python/a04-cryptographic-failures/a04-cryptographic-failures.md](examples/python/a04-cryptographic-failures/a04-cryptographic-failures.md) | [Vanilla](examples/php/vanilla/a04-cryptographic-failures/a04-cryptographic-failures.md) / [Laravel](examples/php/laravel/a04-cryptographic-failures/a04-cryptographic-failures.md) / [Symfony](examples/php/symfony/a04-cryptographic-failures/a04-cryptographic-failures.md) [Node.js](examples/javascript/node/a04-cryptographic-failures/a04-cryptographic-failures.md) / [Next.js](examples/javascript/nextjs/a04-cryptographic-failures/a04-cryptographic-failures.md) / [React](examples/javascript/react/a04-cryptographic-failures/a04-cryptographic-failures.md) |
| A05 | Injection                                       | [references/a05-injection/a05-injection.md](references/a05-injection/a05-injection.md) | [examples/go/a05-injection/a05-injection.md](examples/go/a05-injection/a05-injection.md) | [examples/python/a05-injection/a05-injection.md](examples/python/a05-injection/a05-injection.md) | [Vanilla](examples/php/vanilla/a05-injection/a05-injection.md) / [Laravel](examples/php/laravel/a05-injection/a05-injection.md) / [Symfony](examples/php/symfony/a05-injection/a05-injection.md) [Node.js](examples/javascript/node/a05-injection/a05-injection.md) / [Next.js](examples/javascript/nextjs/a05-injection/a05-injection.md) / [React](examples/javascript/react/a05-injection/a05-injection.md) |
| A06 | Insecure Design                                 | [references/a06-insecure-design/a06-insecure-design.md](references/a06-insecure-design/a06-insecure-design.md) | [examples/go/a06-insecure-design/a06-insecure-design.md](examples/go/a06-insecure-design/a06-insecure-design.md) | [examples/python/a06-insecure-design/a06-insecure-design.md](examples/python/a06-insecure-design/a06-insecure-design.md) | [Vanilla](examples/php/vanilla/a06-insecure-design/a06-insecure-design.md) / [Laravel](examples/php/laravel/a06-insecure-design/a06-insecure-design.md) / [Symfony](examples/php/symfony/a06-insecure-design/a06-insecure-design.md) [Node.js](examples/javascript/node/a06-insecure-design/a06-insecure-design.md) / [Next.js](examples/javascript/nextjs/a06-insecure-design/a06-insecure-design.md) / [React](examples/javascript/react/a06-insecure-design/a06-insecure-design.md) |
| A07 | Authentication Failures                         | [references/a07-authentication-failures/a07-authentication-failures.md](references/a07-authentication-failures/a07-authentication-failures.md) | [examples/go/a07-authentication-failures/a07-authentication-failures.md](examples/go/a07-authentication-failures/a07-authentication-failures.md) | [examples/python/a07-authentication-failures/a07-authentication-failures.md](examples/python/a07-authentication-failures/a07-authentication-failures.md) | [Vanilla](examples/php/vanilla/a07-authentication-failures/a07-authentication-failures.md) / [Laravel](examples/php/laravel/a07-authentication-failures/a07-authentication-failures.md) / [Symfony](examples/php/symfony/a07-authentication-failures/a07-authentication-failures.md) [Node.js](examples/javascript/node/a07-authentication-failures/a07-authentication-failures.md) / [Next.js](examples/javascript/nextjs/a07-authentication-failures/a07-authentication-failures.md) / [React](examples/javascript/react/a07-authentication-failures/a07-authentication-failures.md) |
| A08 | Software or Data Integrity Failures             | [references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md](references/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) | [examples/go/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md](examples/go/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) | [examples/python/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md](examples/python/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) | [Vanilla](examples/php/vanilla/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) / [Laravel](examples/php/laravel/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) / [Symfony](examples/php/symfony/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) [Node.js](examples/javascript/node/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) / [Next.js](examples/javascript/nextjs/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) / [React](examples/javascript/react/a08-software-or-data-integrity-failures/a08-software-or-data-integrity-failures.md) |
| A09 | Security Logging and Alerting Failures          | [references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md](references/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) | [examples/go/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md](examples/go/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) | [examples/python/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md](examples/python/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) | [Vanilla](examples/php/vanilla/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) / [Laravel](examples/php/laravel/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) / [Symfony](examples/php/symfony/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) [Node.js](examples/javascript/node/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) / [Next.js](examples/javascript/nextjs/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) / [React](examples/javascript/react/a09-security-logging-and-alerting-failures/a09-security-logging-and-alerting-failures.md) |
| A10 | Mishandling of Exceptional Conditions           | [references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md](references/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) | [examples/go/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md](examples/go/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) | [examples/python/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md](examples/python/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) | [Vanilla](examples/php/vanilla/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) / [Laravel](examples/php/laravel/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) / [Symfony](examples/php/symfony/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) [Node.js](examples/javascript/node/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) / [Next.js](examples/javascript/nextjs/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) / [React](examples/javascript/react/a10-mishandling-of-exceptional-conditions/a10-mishandling-of-exceptional-conditions.md) |

Each category has Go, Python, PHP, and JavaScript examples. Go and Python live under `examples/go/` and `examples/python/`. PHP examples cover three stacks under `examples/php/`: vanilla PHP (`vanilla/`), Laravel (`laravel/`), and Symfony (`symfony/`). JavaScript examples cover Node.js (`examples/javascript/node/`), Next.js (`examples/javascript/nextjs/`), and React (`examples/javascript/react/`). Other languages can be added as `examples/<lang>/`, and framework stacks as `examples/<lang>/<stack>/`.

Each category reference separates language-neutral principles and rules from Go, Python, PHP, and JavaScript language notes. Category examples live at `examples/<lang>/<category>/<category>.md`, and classification examples live at `examples/<lang>/<category>/classifications/cwe-<id>.md`. The same category slugs are used in both layouts. Node.js and Next.js have classification examples for every Rule group and Variant CWE; React has classification examples for the 57 browser-applicable CWEs. Coverage only CWEs do not have examples.

The audit workflow and finding format are defined in [references/audit-rubric.md](references/audit-rubric.md).

## Installation

This skill follows the [Agent Skills specification](https://agentskills.io/specification). A skill is a directory containing `SKILL.md`, and the frontmatter `name` must match the parent directory name. The name in `SKILL.md` is `owasp-top-ten`, so install it into a directory named `owasp-top-ten`, not `owasp-top-ten-agent-skill`.

### Install with npx

The repo is installable with the [`skills` CLI](https://github.com/vercel-labs/skills) (Node.js >= 22.20). Because `SKILL.md` lives at the repository root, the CLI discovers `owasp-top-ten` automatically:

```bash
npx skills add sudothree/owasp-top-ten-agent-skill
```

This installs the skill into `.agents/skills/owasp-top-ten/` and links it into the skill directories of the agents you select. Useful options:

```bash
# Preview available skills without installing
npx skills add sudothree/owasp-top-ten-agent-skill --list

# Install for specific agents without prompts
npx skills add sudothree/owasp-top-ten-agent-skill --skill owasp-top-ten -a claude-code -a codex -a github-copilot -y

# User-level install (available across all projects)
npx skills add sudothree/owasp-top-ten-agent-skill --skill owasp-top-ten -g -y
```

### Manual installation

#### 1. Clone this repository

```bash
git clone --depth 1 https://github.com/sudothree/owasp-top-ten-agent-skill.git /tmp/owasp-top-ten-agent-skill
```

#### 2. Choose a skills directory

The [Agent Skills client implementation guide](https://agentskills.io/client-implementation/adding-skills-support) recommends `.agents/skills/` as the cross-client convention. Client-specific directories also work where that client supports them.

| Client | Project-level | User-level |
| --- | --- | --- | --- |
| Any Agent Skills client (recommended) | `.agents/skills/owasp-top-ten/` | `~/.agents/skills/owasp-top-ten/` |
| Claude Code | `.claude/skills/owasp-top-ten/` | `~/.claude/skills/owasp-top-ten/` |
| Codex | `.agents/skills/owasp-top-ten/` | `~/.agents/skills/owasp-top-ten/` |
| GitHub Copilot / VS Code | `.github/skills/owasp-top-ten/`, `.agents/skills/owasp-top-ten/`, or `.claude/skills/owasp-top-ten/` | `~/.copilot/skills/owasp-top-ten/` or `~/.agents/skills/owasp-top-ten/` |
| Other clients | `.<client>/skills/owasp-top-ten/` | `~/.<client>/skills/owasp-top-ten/` |

Note: current Codex documentation scans `.agents/skills/` in repositories and `~/.agents/skills/` for user-level skills. Some clients or versions use a client-native folder such as `.codex/skills/`, `.cursor/skills/`, or `.github/skills/`; check your client's documentation, and use `.agents/skills/` when you want one install that works across clients.

#### 3. Copy the skill files

Replace `DEST` with the path you chose from the table above. For example, use `.agents/skills/owasp-top-ten` for the cross-client install, `.claude/skills/owasp-top-ten` for Claude Code, `.codex/skills/owasp-top-ten` for a Codex client-native path, or `.github/skills/owasp-top-ten` for GitHub Copilot.

```bash
DEST=.agents/skills/owasp-top-ten
mkdir -p "$DEST"
cp -R /tmp/owasp-top-ten-agent-skill/SKILL.md \
      /tmp/owasp-top-ten-agent-skill/references \
      /tmp/owasp-top-ten-agent-skill/examples \
      /tmp/owasp-top-ten-agent-skill/LICENSE \
      "$DEST/"
```

For a user-level install, change `DEST` to a home directory path, for example:

```bash
DEST=~/.agents/skills/owasp-top-ten
mkdir -p "$DEST"
cp -R /tmp/owasp-top-ten-agent-skill/SKILL.md \
      /tmp/owasp-top-ten-agent-skill/references \
      /tmp/owasp-top-ten-agent-skill/examples \
      /tmp/owasp-top-ten-agent-skill/LICENSE \
      "$DEST/"
```

Clean up the clone when you are done:

```bash
rm -rf /tmp/owasp-top-ten-agent-skill
```

## Usage

Once installed, the skill activates automatically when your task matches its description, or you can invoke it explicitly if your client supports named skills (for example `/owasp-top-ten` in Claude Code).

- **During mode**: ask the agent to implement or review web-facing code. It reads the applicable category files, applies the principles and the matching language notes, runs the checklist, skips the audit-only sections, and adds negative-path tests.
- **Audit mode**: ask for an OWASP Top 10:2025 security audit or review of a file, route, or repository. The agent reports findings with location, evidence, exploit risk, fix, and test, and waits for approval before changing code. Each confirmed finding includes a classification: the CWE, the OWASP 2025 category, and the ASVS requirement, with the CWE linked to its classification file. Category-wide controls without a mapped CWE use `CWE not mapped` and `ASVS not mapped`.

## Validation

Run `python3 scripts/validate-skill.py` from the repository root. It checks the frontmatter, required headings, mode guidance, classification lookup order, relative links, example coverage per configured stack group, classification coverage, React classification coverage, rule-group alignment, and the no-em-dash rule.

## Scope

This skill is for web application security awareness while coding and auditing. It does not replace a penetration test or a formal compliance review.

## License

MIT. See [LICENSE](LICENSE).
