# Skill Registry

## Active SDD Lifecycle Skills

| Skill / Command | Description | Source / Path | Status |
| --- | --- | --- | --- |
| `sdd-init` | SDD Context, testing capabilities, registry, and persistence initialization | SDD Core | Active |
| `sdd-explore` | SDD Architecture exploration and specification discovery | SDD Core | Available |
| `sdd-propose` | Create an SDD change proposal with intent, scope, and approach | SDD Core | Available |
| `sdd-spec` | Write SDD delta specs with requirements and scenarios | SDD Core | Available |
| `sdd-design` | Design architecture decisions, schema, interfaces, and migration plans | SDD Core | Available |
| `sdd-tasks` | Break an SDD change into reviewable implementation tasks | SDD Core | Available |
| `sdd-apply` | Implement tasks with TDD discipline and atomic verification | SDD Core | Available |
| `sdd-verify` | Execute tests and prove implementation matches specs and tasks | SDD Core | Available |
| `sdd-archive` | Archive completed SDD changes and promote specs to canon | SDD Core | Available |

## Installed Domain & Workflow Skills

| Skill Name | Path | Key Triggers & Focus |
| --- | --- | --- |
| `agy-customizations` | `~/.gemini/antigravity-cli/builtin/skills/agy-customizations` | Antigravity customization system, plugins, rules, hooks, MCP servers |
| `antigravity_guide` | `~/.gemini/antigravity-cli/builtin/skills/antigravity_guide` | AGY platform guide, CLI, IDE, Python SDK, slash commands, keybindings |
| `branch-pr` | `~/.gemini/antigravity-cli/skills/branch-pr` | Gentle AI pull requests, issue-first checks, PR preparation |
| `chained-pr` | `~/.gemini/antigravity-cli/skills/chained-pr` | Stacked PRs, oversized changes (>400 lines), review slicing |
| `cognitive-doc-design` | `~/.gemini/antigravity-cli/skills/cognitive-doc-design` | Cognitive load reduction, architecture docs, guides, READMEs, RFCs |
| `comment-writer` | `~/.gemini/antigravity-cli/skills/comment-writer` | PR feedback, review responses, direct collaboration commentary |
| `go-testing` | `~/.gemini/antigravity-cli/skills/go-testing` | Go test suite patterns, bubbletea teatest, golden files, coverage |
| `issue-creation` | `~/.gemini/antigravity-cli/skills/issue-creation` | Gentle AI issue creation, bug reports, feature requests |
| `judgment-day` | `~/.gemini/antigravity-cli/skills/judgment-day` | Blind dual review, adversarial code review, scoped fix rounds |
| `permissioned-github` | `~/.gemini/antigravity-cli/builtin/skills/permissioned-github` | GitHub CLI (`gh`), git permissions, credential restrictions |
| `skill-creator` | `~/.gemini/antigravity-cli/skills/skill-creator` | Authoring new LLM-first skills with frontmatter |
| `skill-improver` | `~/.gemini/antigravity-cli/skills/skill-improver` | Auditing, normalizing, and upgrading existing `SKILL.md` files |
| `work-unit-commits` | `~/.gemini/antigravity-cli/skills/work-unit-commits` | Reviewable work unit commit planning, test/doc co-location |

## Project Capabilities & Configuration

- **Project Name**: NetAudit Pro v2.0
- **Tech Stack**: Python 3.13 / Tkinter / SQLite3 (Zero-Dependencies)
- **Test Runner**: `python3 -m unittest discover -s tests -p "test_*.py"`
- **Strict TDD**: `true`
- **Persistence Mode**: `hybrid`
- **Specification Directory**: `openspec/specs/`
- **Changes Directory**: `openspec/changes/`
