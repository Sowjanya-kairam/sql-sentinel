# SQL Sentinel release provenance

| Milestone | Original development commit | Original tree |
| --- | --- | --- |
| Frozen RC1 source | `d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df` | `ad07644d6e1e933c603ac8ca5557a24f69ca30c0` |
| RC1 freeze and clean-host verification | `942c63e5e4e74ba6d66db56e50350e3890551717` | See the frozen verification evidence held by the project custodian. |
| WEB-001 · Compare Releases | `2710fe2bc995fc90740adfa1be3355951c86e52c` | `37d217695d3a26f222138e213503b034411fe89e` |
| WEB-002 · Validate SP Change | `2c3413a0f3920a44d03cc70ad5c13831b0692960` | `577ae52b00b75cd7af7b2f7c2ea16a9e99a80b97` |

The public history uses curated milestone snapshots. Each public commit has its own Git identity. The project custodian retains the original Git history and accepted evidence. The frozen RC1 archive SHA-256 is `b43cf33936065b035ec72bc18e8d84739203514bec9f6865fec17c26ce14e9e3`. Its separate clean-host verification reproduced 66 source fingerprints and 153 runtime fingerprints. See the [RC1 guide](RC1.md) for the original replay and expected outputs.

## Compare Releases

The creator accepted WEB-001 after testing the local browser workflow. Chromium replay checked both qualified profiles, and the rendered HTML and original HTML and JSON downloads matched frozen RC1 bytes. A missing proposed revision retained the verified baseline with unresolved dependent cells. The tests exercised failure, retry, cancellation and private loopback access.

## Validate SP Change

The creator accepted WEB-002 after local browser testing and reported 11 passing checks. The extension reuses method facts from the Consolidated application pinned at `4c0856dc0f3f930997b7921ae29ee22199e799cd`. The facts SHA-256 is `646e8a96fef532d898f3191b69d9e3fa8e227f7ce9fd0cd9c574f80b12a27d67`. The accepted checks compared baseline and DB-first observations with RC1, validated all four sample rules, checked source ranges and exercised tamper refusal, failure and bounded cleanup.

The README images show the packaged preview with qualified synthetic inputs. They are Codex browser captures. The creator's original browser screenshots were unavailable. A6 independent holdout and walkthrough reconciliation and A7 competition clearance remain unresolved.

The Web Preview release ZIP carries a member-level SHA-256 manifest and a third-party inventory mapping redistributed DLLs to exact package members. Those third-party binaries have the same bytes as the corresponding frozen RC1 binaries. Package metadata and upstream notices accompany the web runtime. The framework, SDK and cached worker archives are obtained separately. [Third-party materials in frozen RC1](third-party.md)

## Public milestone history

This three-milestone history was derived from the original development records and sanitized for publication. The original development history is retained by the project custodian. The publication packaging adds the [project MIT license](../../LICENSE) and [third-party notices](../../THIRD-PARTY-NOTICES.md).
