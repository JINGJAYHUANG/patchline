# Patchline: installation and testing instructions for judges

> These are the testing instructions written for the Codegeist 2026 judges. To try the app yourself, first deploy your own copy (see the README). Where a step mentions the installation link from the submission form, use `forge install` on your own site instead, and replace `<your-app-id>` with the app ID that `forge register` gave you.

Patchline is for software teams that ship several supported release lines at once (LTS lines and feature lines). From the project's Jira versions and fix versions, Patchline's code (not a model) answers three questions about a vulnerability: which shipped versions it affects, which supported lines still need the fix under the team's policy, and what a customer on a given version should upgrade to. People, Patchline's Rovo agent, a customer's own Rovo Studio agent and external MCP clients all get the same answer from the same code.

## Requirements

- A Jira site where you are an admin. Confluence and Rovo are optional (steps 10 and 11).
- About 10 minutes for steps 1 to 9.
- For the Rovo steps, a browser window at least 1,440 px wide, so the Rovo panel can open next to the work item.

## 1. Install (1 minute)

Open the installation link from the submission form, choose your site, select Jira (required) and Confluence (optional), and approve the scopes:

- `read:jira-work`, `write:jira-work`: read versions, work items and fix versions; write Patchline's issue property (for JQL and the glance); create backport work items, links and comments;
- `manage:jira-project`: create the 49 sample versions (and, only if you tick the option, a planned patch version on a line that has none);
- `storage:app`: release-line settings and vulnerability records;
- `read:page:confluence`, `write:page:confluence`, `read:space:confluence`: read a draft advisory and write a version table page, as you.

Patchline calls no external services and uses no LLM of its own; Rovo does the language work.

## 2. Create a project (1 minute)

Create a **company-managed** software project named **Larkspur Server** with the key **LRK** (any company-managed template, so Releases are available). In a new project, the sample work items become LRK-1 to LRK-5.

## 3. Load the sample data (1 minute)

Open **Apps > Patchline**, go to the **Settings** tab, choose **Larkspur Server (LRK)** and click **Load sample data**. After about 30 seconds it says: "Created 49 versions (46 released, 3 planned), 5 work items (LRK-1 to LRK-5) and 6 release lines."

Everything is fictional (the product, the advisories LSA-2026-05 to LSA-2026-07 and every version). Dates are relative to the moment you load it, so the results below are the same on any day.

## 4. The vulnerabilities

Open the **Vulnerabilities** tab. Expected: "LRK: 46 shipped versions in 6 release lines", Gaps 2, Scheduled 1, Complete 2:

| Work item | Severity | Coverage | Missing lines | Affected | Ranges |
|---|---|---|---|---|---|
| LRK-1 Deserialization in the import endpoint (LSA-2026-07) | critical | **Gaps** | 9.2, 9.6 | 31 | [9.2.0, 9.7.3) ∪ [10.0.0, 10.0.2) |
| LRK-5 Verbose error reveals the server version | low | **Gaps** | 10.0 | 7 | [9.7.0, ∞) |
| LRK-3 Path traversal in attachment export (LSA-2026-05) | critical | **Scheduled** | scheduled: 9.6 | 16 | [9.5.0, 9.7.3) ∪ [10.0.0, 10.0.2) |
| LRK-2 Stored XSS in the admin audit view (LSA-2026-06) | high | **Complete** | — | 9 | [9.6.0, 10.0.1) |
| LRK-4 Open redirect after login | medium | **Complete** | — | 2 | [10.0.0, 10.0.2) |

Click a work item in the table to open its full record at page width (the same view as the work item's Release-line coverage panel in step 6); **← All vulnerabilities** goes back.

The **Release lines** tab shows the six lines: 8.19 and 9.2 are LTS lines (8.19's support has ended), the others are feature lines. The fix policy is "LTS window", Atlassian's published Security Bug Fix Policy as parameters: a critical fix must reach every supported LTS line, every feature line first released within six months before the fix, and the latest feature line.

## 5. Search with JQL

In the work item search: `patchlineCoverage = gaps ORDER BY key` returns LRK-1 and LRK-5. `patchlineSeverity = critical AND patchlineCoverage != complete` returns LRK-1 and LRK-3. `patchlineAffected > 20` returns LRK-1. Other fields: `patchlineGaps`, `patchlineStale`.

## 6. The draft that misses 29 versions (the key moment)

Open **LRK-1** and open its **Release-line coverage** panel (the apps icon under the title, then Release-line coverage). The glance in the details shows **Patchline: 2 lines missing**. The panel shows:

- "2 supported lines still need a fix", with the policy date (the release date of 9.7.3);
- 8.19 not affected, 9.2 **missing** (supported LTS), 9.5 no fix (not required: first released before the six-month window), 9.6 **missing** (first released within the window), 9.7 fixed in 9.7.3, 10.0 fixed in 10.0.2;
- "31 affected shipped versions (9.2: 15, 9.5: 7, 9.6: 4, 9.7: 3, 10.0: 2)", `[9.2.0, 9.7.3) ∪ [10.0.0, 10.0.2)`, the CVE JSON 5 versions block, and "Self-check with the CVE schema's algorithm: 0 mismatches over 46 shipped versions".

Under **Check a draft advisory**, enter affected `10.0.0 - 10.0.1` and fixed `10.0.2`, then click **Check the draft**. Expected:

- "The draft misses 29 affected shipped versions";
- "Missed 29 affected shipped versions (9.2: 15, 9.5: 7, 9.6: 4, 9.7: 3)";
- "Fixed versions not listed: 9.7.3".

Then try `< 10.0.2`: 14 false alarms (8.19.0 to 8.19.12, and 9.7.3).

## 7. Is a version affected?

Under **Is a version affected?**, check:

- `9.7.1`: affected, "upgrade to 9.7.3";
- `9.7.3`: not affected, "fixed in 9.7.3";
- `8.19.12`: not affected, "the vulnerable code first shipped in 9.2.0";
- `9.2.14`: affected, "no fix on 9.2 (policy gap: this line needs a fix); nearest fixed version on a newer line: 9.7.3";
- `9.3.1`: unknown version (it never shipped).

## 8. Create backports and publish

Click **Create backports for 9.2, 9.6**. Expected: "Created LRK-6 (9.2 → 9.2.15), LRK-7 (9.6 → 9.6.4)." Two linked work items appear, each with the next planned version on its line as fix version. The panel now says "Fixes are scheduled on every required line", and `9.2.14` answers "no fixed version on 9.2 yet; fix planned in 9.2.15".

Click **Mark as published**: "Stored the published record: [9.2.0, 9.7.3) ∪ [10.0.0, 10.0.2) (<today>)." This is the block you would put into the advisory and the CVE record.

## 9. Release the fixes (the second key moment)

In Jira, open **Releases** for LRK and release **9.2.15** and **9.6.4** (the ⋯ menu on each row, then **Release**; if Jira asks about unresolved work items, choose **Ignore unresolved work items**). Within about 20 seconds, reload LRK-1:

- a warning "The published record is out of date": it now misclassifies 9.2.15 and 9.6.4, which contain the fix but are inside the published ranges;
- coverage: "Every required line has a released fix";
- ranges `[9.2.0, 9.2.15) ∪ [9.5.0, 9.6.4) ∪ [9.7.0, 9.7.3) ∪ [10.0.0, 10.0.2)`, self-check 0 mismatches;
- a comment on LRK-1 from Patchline with the corrected ranges. Patchline comments once per change of the stale set: releasing the two versions one after the other gives two comments, the second listing both versions.

LRK-3's preloaded published record is flagged as out of date for 9.6.4 too, and LRK-3 becomes Complete. `patchlineStale = yes` returns LRK-1 and LRK-3. LRK-2's affected count rises from 9 to 10: 9.6.4 shipped without LRK-2's fix, and Patchline counts it.

## 10. Ask Patchline (Rovo, optional)

On LRK-1 click **Ask Patchline**, or open Rovo and choose the **Patchline** agent. Ask "Which supported lines still need a fix?" or "Is 9.6.3 affected?". The agent calls Patchline's actions and quotes their answers (after step 9: every required line is fixed; 9.6.3 is affected, upgrade to 9.6.4).

Paste a draft in prose: `Our draft advisory for LSA-2026-07 says: "Larkspur Server 10.0.0 and 10.0.1 are affected. Upgrade to 10.0.2." Is it correct?` The agent shows how it read the claim (`10.0.0 - 10.0.1`, fixed `10.0.2`), then reports the 29 missed versions per line and the released fixes the draft does not list.

Creating backports and marking a record as published through the agent go through Rovo's review card. If you click **Cancel** on the card, the agent says that nothing was changed.

## 11. Another agent reuses Patchline's tools (Rovo Studio, optional)

This is how a support team would use Patchline without writing code:

1. Open the Rovo panel, click the agent selector at the top, choose **Create agent**, then **Start from blank**. Rovo Studio opens.
2. Name it "Support Assistant". Under **Tools**, click **Add tools**, search for **Check a version**, select it (optionally also **Get affected ranges**) and click **Add**.
3. Instructions: "When a customer asks whether their version is affected by a security advisory or what to upgrade to, call the Check a version tool with the advisory ID and the exact version, then quote its status and reason. Never compare version numbers yourself."
4. Click **Test** and ask: "A customer on Larkspur Server 9.7.1 asks: are we affected by LSA-2026-07, and what should we upgrade to?" Expected: affected, upgrade to 9.7.3. (After step 9, try 9.5.6: affected, no fix on 9.5; nearest fixed version on a newer line: 9.6.4.)

Patchline did not ship this agent; it reuses Patchline's read actions, which Patchline lists in its `rovo:mcp` module.

## 12. Policy templates (optional)

**Release lines** tab → Fix policy **Last 3 minor lines (Kubernetes-style)** → Save release lines. LRK-1's required lines become 9.6, 9.7 and 10.0. **Latest only (CRA Art. 13(10) condition)** asks for a confirmation first. Switch back to **LTS window** afterwards.

## MCP (optional)

The `rovo:mcp` module exposes five read-only tools: `list-gaps`, `get-coverage`, `check-version`, `get-affected-ranges` and `check-advisory`. Creating backports, exemptions and published records are deliberately not tools: only people in Jira change records. External MCP clients connect to `https://mcp.atlassian.com/forge/<your-app-id>` after a site admin turns on Patchline's tools for external clients, and every call runs with the caller's own Jira permissions.

## Clean up

**Apps > Patchline > Settings**, choose the project, **Remove sample data**, then confirm. It deletes the sample work items (and the backports Patchline created for them), the 49 sample versions and the records, in a few passes. Versions and work items you created yourself are not touched.

## Privacy

- Every read for people runs as the current user; Confluence pages are read and written as the current user.
- Patchline stores release-line settings and vulnerability records (severity, introduced-in version, exemptions with reasons, the published block) in Forge storage on your site. It stores no account IDs, names or email addresses.
- It writes one issue property, `patchline` (coverage, gaps, severity, affected, stale), indexed for JQL.
- It calls no external services.
