# Patchline

Which shipped versions does this vulnerability affect, which supported lines still need the fix, and what should a customer upgrade to? Computed from Jira versions. A Forge app for Jira (Confluence optional) with a Rovo agent and Atlassian MCP tools. Patchline's code, not a model, computes every version.

- Demo video (2:56): https://youtu.be/0auYuwDhHu4
- Project page: https://devpost.com/software/patchline

## Why

Vendors of self-managed software keep several release lines alive: long-term support (LTS) lines for cautious customers and recent feature lines. When a vulnerability is fixed, someone has to work out, from Jira fix versions and memory, which lines the policy says must get the fix, which exact shipped versions are affected, and what to tell a customer on version X.

It is hard to get right. Atlassian's Security Bug Fix Policy requires a bug-fix release "for all supported LTS releases of the affected product" for critical vulnerabilities. Apache's affected range for Log4Shell is a union of three intervals. The US Cyber Safety Review Board reported that one federal cabinet department spent 33,000 hours on its Log4j response, and that organizations struggled to understand "to which version they should upgrade". A USENIX Security study found that only 59.82% of vulnerability reports strictly match the standardized NVD entries. And a model that compares "9.10.0" with "9.9.0" as text gives a confident wrong answer.

## What it does

- **Reads your releases from Jira.** Versions are grouped into release lines (MAJOR.MINOR); you mark LTS lines and their end of support. One Jira project is one product.
- **Coverage per line, under your policy.** For a vulnerability (severity and the version where the vulnerable code first shipped), code computes which lines must get the fix and each line's status (fixed, scheduled, missing, recommended, exempt, not affected, not released) with the policy reason. Templates: Atlassian's published Security Bug Fix Policy as parameters, a Kubernetes-style "last 3 minor lines", and "latest line only" with the CRA Article 13(10) confirmation.
- **Exact affected ranges.** The affected shipped versions, the minimal ranges (for example `[9.2.0, 9.7.3) ∪ [10.0.0, 10.0.2)`) and the CVE JSON 5 `versions` block, self-checked with the CVE schema's own algorithm against every shipped version.
- **Checks the draft advisory.** Enter what the draft says (`10.0.0 - 10.0.1`, fixed `10.0.2`): Patchline lists the affected versions it misses (in the demo, 29 shipped versions on four lines), then false alarms and fixed versions not listed. It never edits the draft.
- **Answers "is version X affected?"** with one deterministic answer and upgrade advice, for example "no fix on 9.5; nearest fixed version on a newer line: 9.6.4". It never advises a downgrade and never guesses an unknown version.
- **Creates the backports**: one linked work item per missing line, with the next planned version on that line as its fix version.
- **Notices when a published record goes stale.** When a later release changes the truth, Patchline flags the published record, shows the corrected block and comments once.
- **For agents too.** The Patchline agent in Rovo explains coverage and drafts, and creates backports only after the person confirms Rovo's review card. Five read actions are listed in `rovo:mcp`, so a support team's own Rovo Studio agent can add the "Check a version" tool without code.

## Screenshots

![Every vulnerability, every release line](docs/screenshots/04-vulnerabilities.png)

![The draft advisory misses 29 versions](docs/screenshots/07-draft-misses-29-versions.png)

![Backports only after the review card](docs/screenshots/12-agent-review-card.png)

![A no-code Studio agent reuses the tool](docs/screenshots/13-studio-agent-reuses-tool.png)

## How it is built

| Path | What it is |
|---|---|
| `manifest.yml` | Forge modules: `jira:globalPage`, `jira:issuePanel`, `jira:issueGlance`, `jira:entityProperty` (for JQL), triggers on version events and work item updates, `rovo:agent` (11 actions), `rovo:skill`, `rovo:mcp` |
| `src/engine/` | Pure engine, no Forge imports: a strict MAJOR.MINOR.PATCH grammar with numeric ordering, release lines, calendar-month policy windows, coverage, the affected predicate, minimal ranges, the CVE JSON 5 evaluator, the draft claim grammar, per-version answers |
| `src/services/` | Settings, evaluation and recompute, exemptions, backports, draft checks, publishing and the sample data |
| `src/actions/` | Rovo actions |
| `src/platform/`, `src/store/` | Jira and Confluence REST calls, Forge storage |
| `src/frontend/` | UI Kit global page, issue panel and full-width record view |
| `skills/` | The Rovo skill and an open `SKILL.md` for third-party agents |
| `research/` | The Python standard-library oracle and its expected output, written before any app code |
| `test/` | 24 tests |

JQL examples: `patchlineCoverage = gaps`, `patchlineSeverity = critical AND patchlineCoverage != complete`, `patchlineAffected > 20`.

Patchline makes no external calls. It stores release-line settings and vulnerability records in Forge storage, and one issue property per vulnerability work item. It stores no account IDs, names or email addresses.

## Tests

```bash
npm test
```

24 tests with Node's built-in runner (Node.js 22 or later; no install needed). The 20 engine tests reproduce every number of the independent Python oracle in `research/` (coverage rows and reasons, affected versions, ranges, CVE blocks, answers, stale records, draft checks, policy templates), plus edge cases and a 400-case property test that the CVE evaluator agrees with the affected predicate and that the ranges are minimal. Four additional security regression tests verify Jira/Confluence permission guards (`ADMINISTER_PROJECTS`, `EDIT_ISSUES`), read-only portfolio visibility filtering without leaking restricted issues, and Jira-only Confluence fallback handling.

## Deploy your own copy

> **For judges:** A pre-deployed copy is available via the shareable install link on the [Devpost project page](https://devpost.com/software/patchline). Patchline runs natively on Forge (**Runs on Atlassian**, 0 external egress).

You need Node.js 22 or later, the [Forge CLI](https://developer.atlassian.com/platform/forge/getting-started/) and a Jira site where you are an admin (a free developer site works).

```bash
npm install
forge register
forge deploy -e development
forge install -e development --site your-site.atlassian.net --product jira
```

`forge register` writes your own app ID into `manifest.yml`. Then follow [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): create a company-managed project with the key LRK, load the sample data, and try the coverage table, the draft check, JQL and the agent.

## Limitations

- Versions must follow MAJOR.MINOR.PATCH. Calendar versions and Maven qualifiers are not supported yet.
- Patchline computes from the versions and fix versions recorded in Jira; wrong records give wrong answers.

## Sources

- Atlassian Security Bug Fix Policy: https://www.atlassian.com/trust/security/bug-fix-policy
- Apache Log4j security vulnerabilities: https://logging.apache.org/security.html
- Cyber Safety Review Board, Review of the December 2021 Log4j Event (July 2022): https://www.cisa.gov/sites/default/files/publications/CSRB-Report-on-Log4-July-11-2022_508.pdf
- Dong et al., USENIX Security 2019: https://www.usenix.org/conference/usenixsecurity19/presentation/dong
- CVE JSON 5 version ranges: https://github.com/CVEProject/cve-schema/blob/main/schema/docs/versions.md
- Kubernetes version skew policy: https://kubernetes.io/releases/version-skew-policy/
- Cyber Resilience Act, Regulation (EU) 2024/2847: https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847

## License

Apache-2.0. Built for Codegeist 2026. Most of the code, tests and documentation were written with Claude Code (Anthropic's AI coding agent). The demo data is fictional and the narration is synthetic.
