---
title: Conventions in force
updated: 2026-11-01
budget: 120 lines
---

# Conventions in force

- Knowledge base: frontmatter, status ladder, sourcing, ADR ladder, feature IDs — knowledge/README.md.
- Everything is a ticket. Factory state changes only through `factory/bin/factory`; never edit factory/state/ by hand.
- IDs: tickets `T-0001`, decisions `D-0001`, CEO actions `A-0001`, feedback `F-0001`, epics `E-001`, milestones `M1`, runs `R-…`.
- Ticket branches `factory/T-0001`; conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`); workers never commit to main and never push; the dispatcher merges after QA.
- ManageEngine parity IDs: `ADM-` ADManager Plus · `ADA-` ADAudit Plus · `ADSS-` ADSelfService Plus · `RMP-` RecoveryManager Plus · `M365-` M365 Manager Plus · `ERP-` Exchange Reporter Plus · `AD360-` suite.
- Handoffs: factory/handoffs/<ticket>/<timestamp>.md (template factory/templates/handoff.md); session handoffs under factory/handoffs/session-<id>/.
- Previews for CEO decisions: factory/demos/previews/<slug>/. Product and brand mockups inline activeDIQ's own tokens (web/src/ds/tokens.css, --diq-*, Harbor Teal since D-0032; Ledger before) with fonts as data URIs; only a Factory Board change previews on the board's skenzeriq /tokens.css (D-0005, D-0012, T-0043, 2026-10-02).
- QA evidence: factory/demos/evidence/<ticket>/.
- Prototypes: garage/<name>/ with a README stating owner and expiry date.
- People whose pronouns are unknown are referred to as they/them.
- Licence-register rows put the exact package path(s) in backticks in the Project cell; CI (ADR-0001 `fitness-stack` F4) matches direct dependencies against them. Status `Rejected` = considered, not adopted, kept for the trail. (2026-10-02, T-0002)
- The repository layout and package roots come from the architecture blueprint §1/§1.1. Where a skill or older spec names a path, the blueprint wins until T-0048 aligns them. Each binary links only its own `internal/compose/<role>` package. (2026-10-02, T-0004)
- Go module path `github.com/skenzeriq/activediq`, toolchain `go 1.27.3`; `make ci` is the merge gate and every gate has a failing case in `tools/ci/proof.sh` (standard: knowledge/development/standards/ci-gates.md). (2026-10-02, T-0014)
- An accepted ADR may take an **erratum** (`E<n>` on its Amendments line). It must fix a false factual statement, quote the original wording, and change no rule or fitness check; director + notice. Anything that changes what the decision requires or forbids supersedes. (2026-10-02, T-0134; `adr` skill §5)
- A ticket AC "make ci passes" is met when the pre-merge gate on the merge result (`factory premerge T-…`) reports no new finding vs `main` and the ticket's own targeted checks pass; red causes outside the diff get their own tickets, and no ticket blocks on main-green. Same rule the gate applies (standards/ci-gates.md, red-and-main-red). (2026-11-01, T-1186)
