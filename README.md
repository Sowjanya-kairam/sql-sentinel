# SQL Sentinel

SQL Sentinel checks stored-procedure contract changes against direct ADO.NET calls in C# applications. It shows where a change can break an intermediate database or application rollout and links findings to verified C# and SQL evidence. The Web Preview is a local browser experience for the qualified synthetic OrderFlow project. Frozen RC1 remains available as a separate CLI release.

## Compare Releases

![Compare Releases showing pinned Consolidated OrderFlow revisions and the embedded compatibility report](docs/release/screenshots/compare-releases.png)

1. Choose **Consolidated OrderFlow** or **OrderFlow R01** and review the exact application and database revisions.
2. Select **Analyze**. The browser runs frozen RC1 and opens its report. Follow the C# and SQL source anchors and download the original HTML and canonical JSON.
3. Compare the **Baseline** (old app, old DB), **DB-first** (old app, new DB), **App-first** (new app, old DB) and **Target** (new app, new DB) cells. In Consolidated, DB-first exposes three affected execution sites and App-first exposes two. The [missing-revision example](docs/release/screenshots/missing.png) shows how incomplete coverage is displayed.

## Validate SP Change

![Validate SP Change showing a confirmed required parameter finding with C# and SQL evidence](docs/release/screenshots/validate-sp-change.png)

1. Select **Validate SP Change** and choose one of the three qualified Consolidated procedures. Download the original definition or a built-in sample.
2. Upload one modified UTF-8 definition. For example, choose `sales.ReadOrder` and upload its required-input sample to see SP-001 **Confirmed** at the affected C# method.
3. Inspect the certainty, whether the result is newly introduced or persists from baseline, C# and SQL locations, and coverage gaps. Revise the SQL and rerun the check. The `billing.ReadInvoice` optional-input sample demonstrates SP-004 **Compatible for this check**.

## Quick start

Web Preview **0.1.0-preview.2** is a framework-dependent Linux x64 download. Use qualified Ubuntu 24.04.5 LTS x64 with .NET SDK 10.0.116, .NET and ASP.NET Core runtime 10.0.16, and the pinned NuGet worker cache. The ZIP includes frozen RC1 and both qualified reference profiles.

1. Obtain `sql-sentinel-web-preview-0.1.0-preview.2-linux-x64-pub001.1.zip` and `web-preview.sha256` from the release attachments. Verify the ZIP with `sha256sum -c web-preview.sha256`.
2. Follow the [Web Preview setup guide](docs/release/Web-Preview.md) for prerequisite packages, cache seeding, payload verification, startup and cleanup.
3. Open **http://127.0.0.1:5181/** for Compare Releases or **http://127.0.0.1:5181/Impact** for Validate SP Change. Keep the preview on loopback for one operator.

Use the [frozen RC1 guide](docs/release/RC1.md) for the standalone CLI download and its exact replay. The [release provenance](docs/release/web-provenance.md) identifies the source milestones, qualified inputs and verification record.

## Architecture

- **Compare Releases** invokes the frozen CLI on allowlisted immutable Git revisions. ScriptDom parses the SQL contracts. Roslyn binds the applications with pinned SqlClient references in an offline worker. The analyzer evaluates the four pairings independently and produces HTML and canonical JSON from the same result.
- **Validate SP Change** uses fingerprinted C# method facts from the Consolidated baseline. A bounded offline worker compares the baseline and uploaded procedure using the same structural rules. The result includes affected methods, source evidence and scoped coverage gaps.
- **Web Preview** uses ASP.NET Core Razor Pages for the two workflows. It runs on loopback and retains the latest Compare report pair for the local operator.

## Supported rules

| Rule | Checked behavior |
| --- | --- |
| SP-001 | A newly required ordinary scalar input is missing from a known parameter collection at execution. |
| SP-002 | A command still attaches a supported input removed from the evaluated procedure. |
| SP-004 | A newly added input has a supported SQL default. The check distinguishes omission, explicit SQL NULL and uncertain binding. |
| SP-008 | A consumed named result alias is missing from a supported explicit projection. The analyzer tracks direct named reads and supported name-derived ordinals. |

Certainty is **Confirmed**, **Potential**, **Unresolved**, or **Compatible for this check**. Severity describes impact separately. A confirmed mismatch can coexist with incomplete coverage.

## Limitations

Compare Releases covers the two qualified synthetic OrderFlow profiles. Validate SP Change covers three Consolidated baseline procedures and accepts a single UTF-8 definition up to 64 KiB. Dynamic SQL, wildcard or ambiguous projection, fixed ordinal reads, unknown command ownership and indirect consumers can leave cases unresolved. SQL execution, runtime/provider behavior, deployed schemas, arbitrary repositories, ORM calls and automatic deployment are outside scope. The shipped analyzer is deterministic and uses no AI at runtime. A human release authority decides rollout.

The browser preview is single-operator and loopback-only. Each new Compare run replaces the previous report pair. Use synthetic inputs. **A6 independent validation and A7 competition clearance remain unresolved.** See the [sanitized Codex Evidence Pack](docs/release/codex-evidence-pack.md).
