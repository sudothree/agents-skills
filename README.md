# agents-skills

A collection of [Agent Skills](https://agentskills.io) for AI coding agents.

## Skills

| Skill | Description |
| --- | --- |
| [owasp-top-ten](skills/owasp-top-ten/) | Turns OWASP Top 10:2025 into coding rules and an audit checklist for web-facing code. Applies category rules while writing code (During mode) and reports findings only on request (Audit mode). |

## Layout

Each skill lives in its own directory under `skills/<skill-name>/` and follows the [Agent Skills specification](https://agentskills.io/specification):

```text
skills/<skill-name>/
├── SKILL.md     # Entry point and frontmatter
├── references/  # Detailed rules and checklists loaded on demand
├── examples/    # Stack-specific examples
├── README.md    # Skill documentation and installation
└── LICENSE
```

## Installation

### Install with npx

Use the [`skills` CLI](https://github.com/vercel-labs/skills) (Node.js >= 22.20):

```bash
npx skills add sudothree/agents-skills
```

Useful options:

```bash
# Preview available skills without installing
npx skills add sudothree/agents-skills --list

# Install a specific skill for specific agents without prompts
npx skills add sudothree/agents-skills --skill owasp-top-ten -a claude-code -a codex -y

# User-level install (available across all projects)
npx skills add sudothree/agents-skills --skill owasp-top-ten -g -y

# Run a skill without installing
npx skills use sudothree/agents-skills@owasp-top-ten --agent claude-code
```

### Manual installation

Install a skill by copying its directory into your client's skills folder. The cross-client convention is `.agents/skills/<skill-name>/` for project-level installs and `~/.agents/skills/<skill-name>/` for user-level installs. Client-specific paths such as `.claude/skills/`, `.codex/skills/`, and `.github/skills/` also work where supported.

See each skill's `README.md` for installation details and usage, for example [skills/owasp-top-ten/README.md](skills/owasp-top-ten/README.md).
