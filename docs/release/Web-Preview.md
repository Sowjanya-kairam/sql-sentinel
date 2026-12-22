# SQL Sentinel Web Preview 0.1.0-preview.2

This Linux x64 download contains the published web app, the byte-identical frozen RC1 ZIP, and the input preparation script. The embedded RC1 ZIP contains both qualified synthetic OrderFlow profiles and the original CLI demo reports. Preview source is `2c3413a0f3920a44d03cc70ad5c13831b0692960`, tree `577ae52b00b75cd7af7b2f7c2ea16a9e99a80b97`. Frozen RC1 source is `d05e724e2bd5786c3a01d67fd2ebc4ba0c2c68df`. This is a single-operator loopback preview. Keep port 5181 private.

The publication ZIP adds the project license and third-party notices. Retain those notices with the embedded frozen RC1 ZIP if redistributing it. The separately downloadable RC1 publication ZIP carries its own copies of the notices. Use the embedded frozen archive when running `prepare.sh`.

## Prerequisites

- Qualified Ubuntu 24.04.5 LTS x64. Use Ubuntu's .NET SDK 10.0.116, MSBuild 18.0.38.57010, .NET runtime 10.0.16 and ASP.NET Core runtime 10.0.16 at `/usr/lib/dotnet`. Install from signed Ubuntu archives. The RC1 ZIP contains the exact T05.1 qualification receipt and the verifier.
- Git, Python 3, Bash, GNU coreutils, unzip, Ubuntu package verification tools, Linux procfs and `libseccomp.so.2`. Use a modern browser. Run under a private unprivileged account.
- Use the operator's standard `~/.nuget/packages` cache. Prepare the 24 pinned worker archives before going offline. Extract the bundled RC1 ZIP into a separate fresh directory outside a Git checkout and follow the **Verify and qualify** and cache-seeding instructions in its `docs/release/RC1.md`. The seed script checks downloaded archives against the pinned SHA-512 values. An authorized offline copy of the verified archives also works. The preview uses a published runtime and requires no web build or online restore.

## Verify and start

Obtain the Web Preview ZIP and its checksum sidecar from the same authorized release. Run these commands from the directory holding both files.

```bash
umask 077
sha256sum -c web-preview.sha256
mkdir sql-sentinel-web-preview
unzip -q sql-sentinel-web-preview-0.1.0-preview.2-linux-x64-pub001.1.zip -d sql-sentinel-web-preview
cd sql-sentinel-web-preview
sha256sum -c SHA256SUMS
export SQL_SENTINEL_WEB_HOME
SQL_SENTINEL_WEB_HOME=$(bash prepare.sh sql-sentinel-rc1-linux-x64.zip)
/usr/lib/dotnet/dotnet web/SqlSentinel.Web.dll
```

Preparation verifies the frozen RC1 archive, its payload, source and runtime manifests, and the qualified host before materializing both pinned Git stores under a private `/tmp/sql-sentinel-web.*` directory. Keep that directory until the preview exits. Stop with Ctrl+C. To remove the prepared inputs after stopping, run `chmod -R u+w "$SQL_SENTINEL_WEB_HOME" && rm -r -- "$SQL_SENTINEL_WEB_HOME"` in the same shell. Keep the input tree private and use a fresh copy for a new replay.

On the same machine open **http://127.0.0.1:5181/**. For a remote Linux host you administer, forward the private port with `ssh -N -T -o ExitOnForwardFailure=yes -L 127.0.0.1:5181:127.0.0.1:5181 "$SSH_DESTINATION"`. Open the same URL on the workstation.

## Compare Releases

Choose **Consolidated OrderFlow** or **OrderFlow R01**, review the displayed revisions, and select **Analyze**. Open the four compatibility cells and follow C# and SQL evidence. Download the original HTML and JSON. Compare them with the same profile's `demo/` files inside frozen RC1. Only one Compare Releases run and one report pair are retained. Starting a new run replaces the previous pair.

## Validate SP Change

Open **Validate SP Change** at **http://127.0.0.1:5181/Impact**. Choose one of the three allowlisted Consolidated procedures. Download its original SQL or a modified sample. Upload one UTF-8 procedure definition up to 64 KiB, then inspect affected C# methods, certainty, attribution and coverage. The `sales.ReadOrder` sample that adds required `@CustomerId` demonstrates SP-001. The `billing.ReadInvoice` sample that adds optional `@CustomerId = NULL` demonstrates SP-004. Upload processing uses an offline worker. SQL execution and arbitrary project evaluation are outside the preview scope. Do not submit confidential SQL.

Use the two workflows for structural checks on pinned direct ADO.NET sites. Dynamic or ambiguous projections, fixed ordinals, indirect consumers, runtime behavior and deployment state can remain unresolved. Refresh tabs after restart to obtain fresh antiforgery tokens. See the bundled RC1 guide for the trusted scope and original CLI replay.
