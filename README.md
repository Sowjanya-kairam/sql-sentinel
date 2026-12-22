# SQL Sentinel RC1

SQL Sentinel is a local compatibility analyzer for teams that deploy SQL Server databases and C# applications separately. It evaluates direct ADO.NET calls against versioned stored-procedure contracts. The report shows which intermediate deployment pairings expose a structural mismatch, links each confirmed finding to C# and SQL evidence, and keeps missing coverage visible.

RC1 supports two pinned, synthetic OrderFlow revision pairs on qualified Ubuntu x64. It exports a self-contained HTML dashboard and canonical JSON. The engine is deterministic and runs locally with the approved offline worker. Independent held-out and walkthrough acceptance remains open.

## Architecture

1. **Revision acquisition** reads allowlisted Git objects into read-only snapshots and resolves the exact app and SQL inputs.
2. **Contract extraction and binding** use ScriptDom for SQL and Roslyn with pinned SqlClient reference assemblies in a qualified offline worker. The engine recovers bounded command and reader state at each execution site.
3. **Compatibility evaluation** runs the same four rules across the four version pairings. Each cell retains its own verdict, source anchors and coverage gaps.
4. **Report exports** render the same deterministic result as local HTML and canonical JSON, with a shared core digest for replay.

## What RC1 checks

| Rule | Supported check |
| --- | --- |
| SP-001 | A newly required ordinary scalar input is absent from a known parameter collection at execution. |
| SP-002 | A direct command still attaches a supported input that the evaluated procedure no longer declares. |
| SP-004 | An added input has a supported SQL default. RC1 distinguishes known omission, explicit SQL NULL and uncertain binding. A new attachment against the old database can be an unexpected input. |
| SP-008 | A consumed named result alias is absent from a supported explicit projection. RC1 tracks a direct named read or a supported name-derived ordinal to the originating reader. |

| Matrix cell | Application | Database | Release question |
| --- | --- | --- | --- |
| Baseline | Old | Old | What already exists? |
| DB-first | Old | New | What can the existing application hit after the database deploys? |
| App-first | New | Old | What can the new application hit before the database deploys? |
| Target | New | New | What remains after both deploy? |

A finding is **Confirmed**, **Potential**, **Unresolved**, or **Compatible for this check**. Severity describes impact separately. A confirmed mismatch remains visible alongside incomplete coverage. Deployment guidance assumes the named versions can coexist and applies to the exercised code path.

## Install and run

Use Ubuntu 24.04.5 LTS x64 with the qualified Ubuntu .NET SDK 10.0.116, runtime 10.0.16 and MSBuild 18.0.38.57010 at `/usr/lib/dotnet`. You also need Git, Python 3, Bash, GNU coreutils, Linux procfs, `libseccomp.so.2`, Ubuntu package verification tools, and the pinned NuGet archives in the running account's standard cache. Use a browser to view the generated HTML locally.

Follow the [RC1 setup and replay guide](docs/release/RC1.md) to verify the archive, prepare the package cache, run the two profiles and check the expected outputs. It also provides the locked build from the frozen source archive. RC1 source is `d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df`, tree `ad07644d6e1e933c603ac8ca5557a24f69ca30c0`.

## Dashboard walkthrough

![Frozen RC1 consolidated dashboard with all four compatibility pairings](docs/release/screenshots/consolidated.png)

The [missing-revision dashboard screenshot](docs/release/screenshots/missing.png) shows how the report keeps the verified baseline and marks dependent cells unresolved.

1. Open the consolidated HTML. Baseline and Target are **Compatible for this check** on evaluated sites. DB-first has four **Confirmed** observations across three execution sites. App-first has two across two sites.
2. Follow DB-first to `sales.ReadOrder` for missing required `@CustomerId`, `billing.ReadInvoice` for the removed `CustomerId` result alias, and `sales.ReadOrderStatus` for the unexpected `@IncludeCancelled` input. Open both C# and SQL anchors and compare the paths, ranges and revision IDs with JSON. In App-first, inspect the new attachment to the old `sales.ReadOrder` contract.
3. Open the R01 HTML. The app-first pairing shows an unexpected `@CustomerId` at its evaluated call. The other three cells are **Compatible for this check**.
4. Open the missing-revision HTML. The verified baseline remains visible and the other cells are **Unresolved**. Follow a gap to the missing proposed revision and the recovery guidance. Use Tab and Enter to follow anchors, compare the dashboard core digest with JSON, and check print preview.

The release bundle includes the three HTML files and their matching JSON. [Exact demonstration commands and hashes](docs/release/RC1.md#generate-and-inspect-reports)

## Trust and limitations

The worker binds only the two admitted OrderFlow profiles against immutable Git objects and pinned project inputs, provider metadata and package archives. The R01 profile requires explicit T05.1 servicing. The qualified Linux worker restricts networking and bounds execution and scratch use. Treat exported evidence as source-derived material and share it only with authorized recipients.

Dynamic SQL, ambiguous or unsupported projections, fixed column ordinals, unknown receiver ownership, unresolved async paths and unavailable inputs can prevent a conclusion. RC1 checks structural compatibility within its supported scope. Runtime SQL or provider behavior, conversions and collation, ORM calls, wider consumer inventory, arbitrary repositories and actual deployment state are outside that scope. There is no database connection, migration, deployment or AI execution in the product. A human release authority decides rollout.

See the [sanitized Codex Evidence Pack](docs/release/codex-evidence-pack.md) for implementation decisions, verification and open validation gates.
