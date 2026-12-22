# AGENTS.md

Operating guide for AI agents in the `owasp-top-ten-agent-skill` repo. This document defines how work is done here. It does not duplicate the skill content. The skill's rules and audit behavior have one source of truth: `SKILL.md` and `references/`.

## 1. Ground rules

- Read this document and the relevant skill before changing files.
- `SKILL.md`, `references/`, and `examples/go/` are the skill's source of truth. Do not copy their content into this document or another document that can drift.
- Follow the Agent Skills specification at `https://agentskills.io`. The `name` in `SKILL.md` frontmatter is `owasp-top-ten` and must match the installation directory name.
- Do not invent OWASP facts, CVEs, scores, statistics, or behavior. The live OWASP Top 10:2025 pages are the reference; when a line here and a page disagree, the page wins.
- A change to a category rule, checklist, example, router, or audit behavior updates `SKILL.md`, the affected `references/` file, the matching `examples/go/` file when one exists, and `README.md` in the same change.
- Keep `SKILL.md` focused on routing and non-negotiables. Detailed category rules stay in `references/` so they load on demand.
- For non-trivial work, write the plan in `docs/plans/` first with the `writing-plans` skill and wait for an explicit go-ahead before executing.
- Agent tools may draft plans in `~/.commandcode/plans/`. That directory is untracked tool storage, not a deliverable.
- Copy every plan to `docs/plans/{yyyy-mm-dd}_{feature-name}.md` immediately after it is written, before implementation and without waiting to be asked. `docs/plans/` is the plan of record: when a copied plan changes, update it there in the same change.
- On conflict, `SKILL.md` and `references/` win over this document, and this document wins over habits or defaults carried over from agent memory. A user request that changes security rules is a skill change: update the skill files and `README.md` together, never silently.
- Commit and push only when the user asks. Keep each change scoped to one finished item.
- An implementation gap is not an exception to the rules. Record the gap and close it against `SKILL.md` and the category reference.

## 2. Project scope

This repo publishes the **owasp-top-ten** Agent Skill, which turns OWASP Top 10:2025 into coding guardrails and an audit checklist for web-facing code. Skill content lives in the following paths:

| Set | Paths | Used for |
|---|---|---|
| Skill entry point | `SKILL.md` | The `owasp-top-ten` frontmatter, During and Audit modes, category router, non-negotiables, verification |
| Category references | `references/{category}/{category}.md` (for example `references/a01-broken-access-control/a01-broken-access-control.md`), `references/{category}/classifications/cwe-<id>.md`, `references/audit-rubric.md` | Per-category rules, checklists, and CWE classification files, plus audit finding fields, severity, and output format |
| Go examples | `examples/go/a01-broken-access-control.md` through `examples/go/a10-mishandling-of-exceptional-conditions.md` | Language-specific patterns for each category |
| Repository docs | `README.md`, `LICENSE` | Description, category index, installation, usage, scope, and MIT license |

Reading order:

1. Read `SKILL.md` before applying this skill or changing its content.
2. Read the relevant `references/{category}/{category}.md` for the category involved, `references/{category}/classifications/` for its CWE files, and `references/audit-rubric.md` for Audit mode.
3. Read the matching `examples/go/<category>.md` when working in Go.
4. When a live OWASP page conflicts with a local line, the live page wins.

This repo follows the Agent Skills layout: a directory containing `SKILL.md`, with optional `references/` and `examples/` loaded on demand. The skill's installed directory name is `owasp-top-ten`, not the repository name `owasp-top-ten-agent-skill`.

Installation targets documented in `README.md` include `.agents/skills/owasp-top-ten/` as the cross-client convention; client-specific paths such as `.claude/skills/owasp-top-ten/`, `.codex/skills/owasp-top-ten/`, and `.github/skills/owasp-top-ten/` work where the client supports them. `.agents/skills/` in this workspace is local, gitignored agent tooling listed in section 3; it is not the published content of this repo.

## 3. Skills

Skills live in `.agents/skills/<name>/SKILL.md`, and the tables below mirror that directory. Read a skill file before using it. The "Required" column means the skill must not be skipped under the stated condition.

An agent can use more than one skill at the same time. Load every skill whose condition applies to the task, and combine them when their concerns overlap. For example, use `antislop` together with `antislop-copywriting` while updating `SKILL.md`, or `writing-skills` together with `test-driven-development` while revising a skill. Using one skill does not exclude another.

### 3.1 Core: output and writing quality

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `antislop` | Yes, on every output | Any document, skill text, comment, or user-facing text you write | Core anti-slop filter: rejects technique without purpose, requires a written reason, keeps the result alive |
| `antislop-copywriting` | Yes, when writing prose | `SKILL.md`, references, README, plans, and product text | Removes AI writing patterns, chooses specific words, preserves the author's voice |
| `antislop-code` | Yes, when touching comments | Writing or editing code comments, including snippets in `examples/go/` | Removes slop comments, keeps comments that carry information, never changes the code |

### 3.2 UI design and engineering

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `antislop-ui` | Yes, when building or editing UI | Pages, components, color, layout, and motion | Rejects default AI visuals and enforces hierarchy and visual identity |
| `antislop-human` | Yes, when the UI has interaction | Forms, navigation, color, states, and interactive controls | Protects contrast, keyboard access, focus, and states so the UI works for everyone; includes the contrast checker scripts |
| `antislop-layoutmobile` | Yes, when the layout must reflow | Layouts that run from phone to desktop | Enforces breakpoints, grids, overflow, tap targets, and mobile navigation |

### 3.3 Meta and process

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `using-superpowers` | Yes, at session start | Starting a new conversation | Decides how to find and invoke the right skill before responding |
| `brainstorming` | Yes, before creative work | Before building a feature, component, or behavior change | Explores intent, requirements, and design before implementation |
| `writing-specs` | Yes, when writing specs | Writing or revising specs in `docs/specs/`; not for briefs, plans, or general documentation | Produces FSD and TSD, a DRD when data is involved, and ERD/DFD diagrams when requested, with consistent structure, filenames, and location |
| `writing-test-case` | Yes, when creating a TCD | Writing or revising Test Case Documents in `docs/test-cases/`, or agent evaluation scenarios | Defines positive, negative, boundary, failure-path, and acceptance coverage with expected results |
| `writing-plans` | Yes, for multi-step tasks | Writing an implementation plan, after requirements or specs exist and before touching code | Produces an implementation plan that can be executed and reviewed |
| `executing-plans` | Conditional | Executing a plan inline in the current session as the implementer yourself, when no subagent tool is available or inline execution was chosen | Runs tasks in your own context with a durable ledger and one fresh-context review of the whole branch at the end |
| `subagent-driven-development` | Yes, for approved plans | Executing a plan with independent tasks in the same session | Default method: controller, one implementer per task, spec review, then code-quality review |
| `dispatching-parallel-agents` | Conditional | Two or more independent tasks with no shared state | Runs tasks in parallel without waiting on each other |
| `using-git-worktrees` | Conditional | A feature needs isolation from the workspace, or before executing a plan | Creates an isolated worktree with directory selection and safety checks |

### 3.4 Quality and delivery

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `test-driven-development` | Yes, before implementation code | Working on a feature or bugfix | Writes the test first, watches it fail, then writes the minimal code |
| `systematic-debugging` | Yes, on any failure | A bug, failing test, or unexpected behavior appears, before proposing a fix | Finds the root cause before changing code |
| `verification-before-completion` | Yes, before claiming completion | Before saying work is done, committing, or opening a PR | Runs verification and shows output as evidence, not assumptions |
| `requesting-code-review` | Conditional | Finishing a task, a major feature, or before merging | Checks that the result matches the requirements |
| `receiving-code-review` | Yes, when receiving review | Receiving review feedback, before applying suggestions | Judges feedback on technical merit instead of agreeing or applying it blindly |
| `finishing-a-development-branch` | Conditional | Implementation is complete and all tests pass | Chooses the integration step: merge, PR, or cleanup |
| `karpathy-guidelines` | Yes, when touching code | Writing, reviewing, or refactoring code | Keeps changes small, avoids overcomplication, and states assumptions |
| `diagnosing-superpowers` | Conditional | A superpowers session went wrong (repeated work, ignored plans, stumbles, poor results, a skill that did not fire) or a bug report is requested | Reads session transcripts read-only, reports evidence with `path:line` citations, and drafts scrubbed GitHub issues or bundles behind approval gates |
| `skill-inspector` | Conditional | A skill, or a downloaded skill folder, must be judged safe, trustworthy, or installable before it is installed or kept | Reviews a skill as untrusted input: SkillSpector static scan plus source-aware semantic review, ending in an `APPROVE`, `CAUTION`, or `REJECT` verdict |

### 3.5 Domain

| Skill | Required | When to use | What it is for |
|---|---|---|---|
| `graphify` | Conditional, always through the wrapper | Architecture or file-relationship questions, or building and updating the knowledge graph | Answers codebase questions from the graph and keeps the graph current; this repo has no `scripts/graphify` wrapper or `docs/graphify` graph yet |
| `writing-skills` | Conditional | Creating, editing, or verifying the `owasp-top-ten` skill or any skill | Applies TDD to skill authoring: pressure-test with subagents, watch the baseline fail, then close the loopholes |

### 3.6 Skill example language policy

Code examples in skills that instruct work on this repo use Go and the repo's
stdlib `testing` conventions. These vendored files are adapted from upstream
and diverge locally; reapply the adaptation after any manual skill refresh:

- `writing-plans/SKILL.md` (`docs/plans/` path and `{yyyy-mm-dd}_{feature-name}.md` naming)
- `brainstorming/SKILL.md` (`docs/specs/` path for design documents)
- `test-driven-development/SKILL.md`
- `test-driven-development/writing-good-tests.md`
- `systematic-debugging/{SKILL,root-cause-tracing,defense-in-depth,condition-based-waiting}.md`
- `systematic-debugging/condition-based-waiting-example.go`
- `dispatching-parallel-agents/SKILL.md`
- `requesting-code-review/code-reviewer.md`
- `using-git-worktrees/SKILL.md`
- `antislop-code/SKILL.md`

The skill's own Go examples live under `examples/go/` and keep the same Go and
stdlib `testing` conventions. HTML/JS skills (`brainstorming/visual-companion.md`,
`brainstorming/scripts/**`), Python tooling (`antislop-human/**`, `graphify/**`),
and generic tooling (`systematic-debugging/find-polluter.sh`,
`writing-skills/render-graphs.js`) keep their language.

## 4. Graphify

This project uses the `graphify` skill for codebase and architecture questions. It does not currently have a `scripts/graphify` wrapper or a `docs/graphify` graph; both are missing prerequisites.

Mandatory rules:

- Always run `scripts/graphify <subcommand> ...` when the wrapper exists.
- Never call `graphify` directly, `python -m graphify`, or a binary from another location.
- Never write the graph to `graphify-out/` or any other directory. The official output convention is `docs/graphify/`.
- If `docs/graphify/graph.json` already exists and the question is natural language, query it directly. Do not rebuild the graph.
- After a large content change, update the graph incrementally.
- If the wrapper is missing or unusable, report it as a missing prerequisite. Do not create a new wrapper without a request.
- When working on Graphify itself, use the repository's existing Graphify guidance. For codebase questions, prefer scoped graph queries where available; use the report for broad orientation. Do not use the graph as evidence when the task concerns the graph's correctness itself.
- If `docs/graphify/wiki/index.md` exists, navigate it instead of reading raw files.

If the wrapper is later added, use commands such as:

```bash
scripts/graphify query "how does the category router work"
scripts/graphify path "SKILL.md" "references/a01-broken-access-control/a01-broken-access-control.md"
scripts/graphify explain "audit-rubric.md"
scripts/graphify update .
scripts/graphify god-nodes --top 10
```

## 5. Workflow

A **brief** (`docs/brief/{yyyy-mm-dd}_{feature-name}.md`) is a short problem statement: what is needed, why, constraints, and open questions. Write one when the work needs a maintainer decision before a plan can exist (new scope or unclear requirements). A **plan** (section 1) is the execution document for approved scope. Small, fully specified fixes need neither.

1. Establish scope. Read `SKILL.md`, the relevant `references/{category}/{category}.md` files, and the matching `examples/go/` files.
2. Write a brief in `docs/brief/` or a plan in `docs/plans/`, per the definitions above. Use `writing-plans` for multi-step work.
3. If the plan was drafted in `~/.commandcode/plans/`, copy it to `docs/plans/` as required in section 1.
4. Include all affected skill files in the plan and change: `SKILL.md`, the matching `references/` file, the matching `examples/go/` file, and `README.md` when the category list or installation instructions change. Keep `README.md` links and the category index in sync.
5. Commit and push the documents only when the user asks, then wait for the execution go-ahead for non-trivial work.
6. Execute with TDD where behavior or skill instructions change. Use `writing-skills` to pressure-test skill changes, and `subagent-driven-development` for an approved plan with independent tasks.
7. Run verification for this repo: confirm `SKILL.md` frontmatter keeps `name: owasp-top-ten`, confirm each `references/` category has a matching `examples/go/` file, confirm relative links in `SKILL.md` and `README.md` resolve, and confirm no OWASP claim goes beyond the linked OWASP pages. If `skills-ref` is available, validate an installed copy whose directory name is `owasp-top-ten`.
8. Review the result, then commit and push when the user asks.
9. Update the graph with `scripts/graphify update .` when the change affects large-scale structure, once the wrapper exists.

## 6. Prohibitions

- Do not copy `SKILL.md` or `references/` content into this document or into another document that can drift.
- Do not add dependencies, abstractions, or configuration beyond the task's needs.
- Do not invent OWASP facts, CVEs, scores, or statistics; link to the live OWASP pages instead.
- Do not rename the skill or install it under a directory other than `owasp-top-ten`.
- Do not add category rules that contradict another category file without updating that file in the same change.
- Do not commit secrets, tokens, or credentials.
- Do not leave a dev server or background process running after testing.
