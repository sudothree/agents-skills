# AGENTS.md

Operating guide for AI agents in the `agents-skills` repo. This document defines how work is done here. It does not duplicate skill content. The published skill's rules and audit behavior have one source of truth: `skills/owasp-top-ten/SKILL.md` and `skills/owasp-top-ten/references/`.

## 1. Ground rules

- Read this document and the relevant skill before changing files.
- `skills/owasp-top-ten/SKILL.md`, `skills/owasp-top-ten/references/`, and `skills/owasp-top-ten/examples/` are the skill's source of truth. Do not copy their content into this document or another document that can drift.
- Follow the Agent Skills specification at `https://agentskills.io`. The `name` in each skill's `SKILL.md` frontmatter must match its directory name under `skills/`; `owasp-top-ten` is published from `skills/owasp-top-ten/`.
- Do not invent OWASP facts, CVEs, scores, statistics, or behavior. The live OWASP Top 10:2025 pages are the reference; when a line here and a page disagree, the page wins.
- A change to a category rule, checklist, example, router, or audit behavior updates `skills/owasp-top-ten/SKILL.md`, the affected `skills/owasp-top-ten/references/` file, the matching files under `skills/owasp-top-ten/examples/{go,python,php/{vanilla,laravel,symfony}}/` for every affected stack, and both `README.md` files when the category list or installation instructions change, in the same change.
- Keep `SKILL.md` focused on routing and non-negotiables. Detailed category rules stay in `references/` so they load on demand.
- For non-trivial work, write the plan in `docs/plans/` first with the `writing-plans` skill and wait for an explicit go-ahead before executing.
- Agent tools may draft plans in `~/.commandcode/plans/`. That directory is untracked tool storage, not a deliverable.
- Copy every plan to `docs/plans/{yyyy-mm-dd}_{feature-name}.md` immediately after it is written, before implementation and without waiting to be asked. `docs/plans/` is the plan of record: when a copied plan changes, update it there in the same change.
- On conflict, `skills/owasp-top-ten/SKILL.md` and `skills/owasp-top-ten/references/` win over this document, and this document wins over habits or defaults carried over from agent memory. A user request that changes security rules is a skill change: update the skill files and `README.md` together, never silently.
- Commit and push only when the user asks. Keep each change scoped to one finished item.
- An implementation gap is not an exception to the rules. Record the gap and close it against `SKILL.md` and the category reference.

## 2. Project scope

This repo publishes the **owasp-top-ten** Agent Skill, which turns OWASP Top 10:2025 into coding guardrails and an audit checklist for web-facing code. It is a skill collection: published skills live under `skills/<name>/`, and local agent tooling lives under `.agents/skills/`. Skill content lives in the following paths:

| Set | Paths | Used for |
|---|---|---|
| Skill entry point | `skills/owasp-top-ten/SKILL.md` | The `owasp-top-ten` frontmatter, During and Audit modes, category router, non-negotiables, verification |
| Category references | `skills/owasp-top-ten/references/{category}/{category}.md` (for example `skills/owasp-top-ten/references/a01-broken-access-control/a01-broken-access-control.md`), `skills/owasp-top-ten/references/{category}/classifications/cwe-<id>.md`, `skills/owasp-top-ten/references/audit-rubric.md` | Per-category rules, checklists, and CWE classification files, plus audit finding fields, severity, and output format |
| Stack examples | `skills/owasp-top-ten/examples/go/<category>/<category>.md`, `skills/owasp-top-ten/examples/python/<category>/<category>.md`, and `skills/owasp-top-ten/examples/php/{vanilla,laravel,symfony}/<category>/<category>.md`, with `<category>/classifications/cwe-<id>.md` alongside | Stack-specific category patterns and CWE classification examples for Go, Python, vanilla PHP, Laravel, and Symfony |
| Repository docs | `README.md`, `CHANGELOG.md`, `LICENSE`, `skills/owasp-top-ten/README.md`, `skills/owasp-top-ten/LICENSE` | Collection and skill description, category index, installation, usage, scope, changelog, and MIT license |

Reading order:

1. Read `skills/owasp-top-ten/SKILL.md` before applying this skill or changing its content.
2. Read the relevant `skills/owasp-top-ten/references/{category}/{category}.md` for the category involved, `skills/owasp-top-ten/references/{category}/classifications/` for its CWE files, and `skills/owasp-top-ten/references/audit-rubric.md` for Audit mode.
3. Read the matching `skills/owasp-top-ten/examples/<lang>/<category>/<category>.md` and its `classifications/cwe-<id>.md` when working in that stack (`go`, `python`, or `php/{vanilla,laravel,symfony}`).
4. When a live OWASP page conflicts with a local line, the live page wins.

This repo follows the Agent Skills layout: a directory containing `SKILL.md`, with optional `references/` and `examples/` loaded on demand. The published skill's directory name is `owasp-top-ten`, not the repository name `agents-skills`.

Installation targets documented in `README.md` include `.agents/skills/owasp-top-ten/` as the cross-client convention; client-specific paths such as `.claude/skills/owasp-top-ten/`, `.codex/skills/owasp-top-ten/`, and `.github/skills/owasp-top-ten/` work where the client supports them. The `skills` CLI discovers published skills under `skills/` with `npx skills add sudothree/agents-skills`. `.agents/skills/` in this workspace is local, gitignored agent tooling listed in section 3; it is not the published content of this repo.

## 3. Skills

Skills live in `.agents/skills/<name>/SKILL.md`, and the tables below mirror that directory. Read a skill file before using it. The "Required" column means the skill must not be skipped under the stated condition.

An agent can use more than one skill at the same time. Load every skill whose condition applies to the task, and combine them when their concerns overlap. For example, use `antislop` together with `antislop-copywriting` while updating `SKILL.md`, or `writing-skills` together with `verification-before-completion` while revising a skill. Using one skill does not exclude another.

### 3.1 Core: output and writing quality

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `antislop` | Yes, on every output | Any document, skill text, comment, or user-facing text you write | Core anti-slop filter: rejects technique without purpose, requires a written reason, keeps the result alive |
| `antislop-copywriting` | Yes, when writing prose | `SKILL.md`, references, README, plans, and product text | Removes AI writing patterns, chooses specific words, preserves the author's voice |

### 3.2 Meta and process

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `using-superpowers` | Yes, at session start | Starting a new conversation | Decides how to find and invoke the right skill before responding |
| `brainstorming` | Yes, before creative work | Before building a feature, component, or behavior change | Explores intent, requirements, and design before implementation |
| `writing-plans` | Yes, for multi-step tasks | Writing an implementation plan, after requirements or specs exist and before touching code | Produces an implementation plan that can be executed and reviewed |
| `executing-plans` | Conditional | Executing a plan inline in the current session as the implementer yourself, when no subagent tool is available or inline execution was chosen | Runs tasks in your own context with a durable ledger and one fresh-context review of the whole branch at the end |
| `subagent-driven-development` | Yes, for approved plans | Executing a plan with independent tasks in the same session | Default method: controller, one implementer per task, spec review, then code-quality review |
| `dispatching-parallel-agents` | Conditional | Two or more independent tasks with no shared state | Runs tasks in parallel without waiting on each other |
| `using-git-worktrees` | Conditional | A feature needs isolation from the workspace, or before executing a plan | Creates an isolated worktree with directory selection and safety checks |

### 3.3 Quality and delivery

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `systematic-debugging` | Yes, on any failure | A bug, failing test, or unexpected behavior appears, before proposing a fix | Finds the root cause before changing code |
| `verification-before-completion` | Yes, before claiming completion | Before saying work is done, committing, or opening a PR | Runs verification and shows output as evidence, not assumptions |
| `karpathy-guidelines` | Yes, when touching code | Writing, reviewing, or refactoring code | Keeps changes small, avoids overcomplication, and states assumptions |
| `diagnosing-superpowers` | Conditional | A superpowers session went wrong (repeated work, ignored plans, stumbles, poor results, a skill that did not fire) or a bug report is requested | Reads session transcripts read-only, reports evidence with `path:line` citations, and drafts scrubbed GitHub issues or bundles behind approval gates |
| `skill-inspector` | Conditional | A skill, or a downloaded skill folder, must be judged safe, trustworthy, or installable before it is installed or kept | Reviews a skill as untrusted input: SkillSpector static scan plus source-aware semantic review, ending in an `APPROVE`, `CAUTION`, or `REJECT` verdict |

### 3.4 Domain

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `graphify` | Conditional, always through the wrapper | Architecture or file-relationship questions, or building and updating the knowledge graph | Answers codebase questions from the graph and keeps the graph current; `scripts/graphify` pins output to `docs/graphify/`, which has no graph yet |
| `writing-skills` | Conditional | Creating, editing, or verifying the `owasp-top-ten` skill or any skill | Applies TDD to skill authoring: pressure-test with subagents, watch the baseline fail, then close the loopholes |

### 3.5 Skill example language policy

Code examples in skills that instruct work on this repo use Go and the repo's
stdlib `testing` conventions. These vendored files are adapted from upstream
and diverge locally; reapply the adaptation after any manual skill refresh:

- `writing-plans/SKILL.md` (`docs/plans/` path, `{yyyy-mm-dd}_{feature-name}.md` naming, Go test steps)
- `brainstorming/SKILL.md` (`docs/specs/` path for design documents)
- `systematic-debugging/{SKILL,root-cause-tracing,defense-in-depth,condition-based-waiting}.md`
- `systematic-debugging/condition-based-waiting-example.go`
- `dispatching-parallel-agents/SKILL.md`
- `using-git-worktrees/SKILL.md`

The published skill's own examples live under `skills/owasp-top-ten/examples/` and use each stack's conventions: Go with stdlib `testing` for Go, standard Python patterns for Python, and vanilla, Laravel, or Symfony patterns for PHP. HTML/JS skills (`brainstorming/visual-companion.md`,
`brainstorming/scripts/**`), Python tooling (`graphify/**`),
and generic tooling (`systematic-debugging/find-polluter.sh`,
`writing-skills/render-graphs.js`) keep their language.

## 4. Graphify

This project uses the `graphify` skill for codebase and architecture questions. The project wrapper is `scripts/graphify`; it pins `GRAPHIFY_OUT` to `docs/graphify/`. No graph has been generated yet (`docs/graphify/graph.json` is absent).

Mandatory rules:

- Always run `scripts/graphify <subcommand> ...` when the wrapper exists.
- Never call `graphify` directly, `python -m graphify`, or a binary from another location.
- Never write the graph to `graphify-out/` or any other directory. The official output convention is `docs/graphify/`.
- If `docs/graphify/graph.json` already exists and the question is natural language, query it directly. Do not rebuild the graph.
- After a large content change, update the graph incrementally.
- If the wrapper is missing or unusable, report it as a missing prerequisite. Do not create a new wrapper without a request.
- When working on Graphify itself, use the repository's existing Graphify guidance. For codebase questions, prefer scoped graph queries where available; use the report for broad orientation. Do not use the graph as evidence when the task concerns the graph's correctness itself.
- If `docs/graphify/wiki/index.md` exists, navigate it instead of reading raw files.

Use commands such as:

```bash
scripts/graphify query "how does the category router work"
scripts/graphify path "skills/owasp-top-ten/SKILL.md" "skills/owasp-top-ten/references/a01-broken-access-control/a01-broken-access-control.md"
scripts/graphify explain "skills/owasp-top-ten/references/audit-rubric.md"
scripts/graphify update .
scripts/graphify god-nodes --top 10
```

## 5. Workflow

A **brief** (`docs/brief/{yyyy-mm-dd}_{feature-name}.md`) is a short problem statement: what is needed, why, constraints, and open questions. Write one when the work needs a maintainer decision before a plan can exist (new scope or unclear requirements). A **plan** (section 1) is the execution document for approved scope. Small, fully specified fixes need neither.

1. Establish scope. Read `skills/owasp-top-ten/SKILL.md`, the relevant `skills/owasp-top-ten/references/{category}/{category}.md` files, and the matching `skills/owasp-top-ten/examples/<lang>/<category>/` files.
2. Write a brief in `docs/brief/` or a plan in `docs/plans/`, per the definitions above. Use `writing-plans` for multi-step work.
3. If the plan was drafted in `~/.commandcode/plans/`, copy it to `docs/plans/` as required in section 1.
4. Include all affected skill files in the plan and change: `skills/owasp-top-ten/SKILL.md`, the matching `skills/owasp-top-ten/references/` file, the matching files under `skills/owasp-top-ten/examples/` for each supported stack (Go, Python, vanilla PHP, Laravel, Symfony), and `README.md` / `skills/owasp-top-ten/README.md` when the category list or installation instructions change. Keep `README.md` links, the category index in `skills/owasp-top-ten/README.md`, and the repository tree in sync.
5. Commit and push the documents only when the user asks, then wait for the execution go-ahead for non-trivial work.
6. Execute with test-first discipline where behavior or skill instructions change. Use `writing-skills` to pressure-test skill changes, and `subagent-driven-development` for an approved plan with independent tasks.
7. Run verification for this repo: confirm `skills/owasp-top-ten/SKILL.md` frontmatter keeps `name: owasp-top-ten`, confirm each `references/` category has matching `examples/` files for Go, Python, vanilla PHP, Laravel, and Symfony, confirm every Rule group and Variant CWE has classification example files in all five stacks, confirm relative links in `README.md`, `skills/owasp-top-ten/README.md`, and `SKILL.md` resolve, and confirm no OWASP claim goes beyond the linked OWASP pages. If `skills-ref` is available, validate an installed copy whose directory name is `owasp-top-ten`.
8. Review the result, then commit and push when the user asks.
9. Update the graph with `scripts/graphify update .` when the change affects large-scale structure.

## 6. Prohibitions

- Do not copy `skills/owasp-top-ten/SKILL.md` or `references/` content into this document or into another document that can drift.
- Do not edit `.agents/skills/` as published skill content; it is local, gitignored agent tooling.
- Do not add dependencies, abstractions, or configuration beyond the task's needs.
- Do not invent OWASP facts, CVEs, scores, or statistics; link to the live OWASP pages instead.
- Do not rename a published skill or change its directory name so it no longer matches `name` in `SKILL.md` frontmatter; `owasp-top-ten` stays installed as `owasp-top-ten`.
- Do not add category rules that contradict another category file without updating that file in the same change.
- Do not commit secrets, tokens, or credentials.
- Do not leave a dev server or background process running after testing.
