---
name: answer-affected
description: Answer whether a specific version of the product is affected by a vulnerability, and what the customer should upgrade to, using Patchline's computed answer. Use it when a person asks "are we affected", "is version X vulnerable" or "what should we upgrade to" for an advisory, a CVE or a vulnerability work item.
allowed-tools: check-version get-affected-ranges
---
# Answer "is version X affected?"

1. Find the vulnerability: a work-item key (LRK-1), an advisory ID (LSA-2026-07) or a CVE ID.
2. Call `check-version` with that reference and the exact version (MAJOR.MINOR.PATCH, for example 9.7.1).
   Never compare version strings yourself: 9.10.0 is newer than 9.9.0.
3. Quote the returned `status` and `reason` verbatim:
   - affected with "upgrade to X": tell the customer to upgrade to X;
   - affected with "fix planned in X": say no fixed version exists on that line yet and when X is planned;
   - affected with "nearest fixed version on a newer line": say there is no fix on their line and name that version;
   - not affected: give the reason (fixed in X, or the vulnerable code first shipped later);
   - unknown version: ask for the exact version; do not guess.
4. If the person asks for every affected version, call `get-affected-ranges` and quote `interval`.
5. Do not change records. Backports, exemptions and published records need a person in Jira.
