# SQL Sentinel Web Preview 0.1.0-preview.2

The **Compare Releases** page runs frozen RC1 on the qualified Consolidated and R01 profiles. This framework-dependent .NET 10 application is a separate project and uses the original CLI reports.

The **Validate SP Change** page uses verified C# facts from the Consolidated baseline. Choose a procedure, view or download its original SQL, and upload one modified UTF-8 definition. Inspect affected methods, findings and unresolved checks, then validate the corrected file. Four downloadable samples cover SP-001, SP-002, SP-004 and SP-008. The app runs the checks in a bounded offline worker and keeps uploads in memory for the run.

## Run the packaged preview

Follow the [Linux x64 download and startup guide](../../docs/release/Web-Preview.md). To build the accepted preview from source, use the locked restore below.

## Build and start from source

Run these commands on the qualified Ubuntu x64 host under a private unprivileged account. Set `RC1_ZIP` to the verified frozen release ZIP. Use the offline NuGet package cache required by [RC1](../../docs/release/RC1.md). Preparation verifies the approved release archive and its manifests, checks the host, materializes the two pinned Git stores and makes the prepared inputs read-only.

```bash
umask 077
preview_publish=$(mktemp -d /tmp/sql-sentinel-web-publish.XXXXXXXX)
/usr/lib/dotnet/dotnet restore extensions/SqlSentinel.Web/SqlSentinel.Web.csproj \
    --locked-mode --source "$HOME/.nuget/packages" -p:NuGetAudit=false
/usr/lib/dotnet/dotnet publish extensions/SqlSentinel.Web/SqlSentinel.Web.csproj \
    -c Release --no-restore -o "$preview_publish"
export SQL_SENTINEL_WEB_HOME
SQL_SENTINEL_WEB_HOME=$(bash extensions/SqlSentinel.Web/prepare.sh \
    "$RC1_ZIP")
/usr/lib/dotnet/dotnet "$preview_publish/SqlSentinel.Web.dll"
```

Run the final command in the foreground. Stop it with Ctrl+C. Each startup resets the job and report state. The in-memory antiforgery key also resets, so refresh existing browser tabs after restarting. Only one active run and one report pair are available at a time. A restarted run clears the previous pair.

The RC1 worker uses its existing qualified scratch layout under `/tmp`. Preserve the account’s private package cache. A forced shutdown during an analyzer write may leave RC1 scratch for review. Keep the package and preview directories private to the operator account.

## Connect from a workstation

Set `EC2_SSH` to the SSH destination of the qualified host you administer. Forward a local loopback port using the existing SSH connection.

```bash
ssh -N -T -o ExitOnForwardFailure=yes -L 127.0.0.1:5181:127.0.0.1:5181 "$EC2_SSH"
```

Open **http://127.0.0.1:5181/Impact** for Validate SP Change or **http://127.0.0.1:5181/** for Compare Releases. If local port 5181 is busy, change the first port in the `-L` argument and the browser URL together.

## Replay verification

Start a fresh preview and run the Chromium test from the repository root while no other test is using RC1 scratch. It uses Node.js built-ins and a local Chromium executable with DevTools pipe support. See the [release provenance](../../docs/release/web-provenance.md) for observed outcomes.

```bash
node extensions/SqlSentinel.Web/verify-preview.mjs "$CHROMIUM" "$SQL_SENTINEL_WEB_HOME"
```

For the separate failure controls, launch the preview with a fresh disposable prepared directory. The script temporarily substitutes a baseline-only copy and then a linked input root, restoring the qualified input store afterward. Run it without concurrent jobs.

```bash
python3 -B extensions/SqlSentinel.Web/verify-controls.py "$SQL_SENTINEL_WEB_HOME" "$CHROMIUM"
```

## Impact checker verification

Capture the RC1 `check-consolidated` outputs for the same qualified repository with `old old` and `old new`. Use the original captures to reproduce the embedded fact bundle and verify the effective baseline and DB-first observations. Run Chromium with the local preview PID to exercise browser cancellation and the deadline in a disposable test run.

```bash
python3 -B extensions/SqlSentinel.Web/Impact/capture-facts.py "$BASELINE_JSON" "$DB_FIRST_JSON" \
    | cmp - extensions/SqlSentinel.Web/Impact/ImpactFacts.json
python3 -B extensions/SqlSentinel.Web/Impact/verify-impact.py "$preview_publish/SqlSentinel.Web.dll" \
    "$SQL_SENTINEL_WEB_HOME" "$BASELINE_JSON" "$DB_FIRST_JSON"
node extensions/SqlSentinel.Web/verify-preview.mjs "$CHROMIUM" "$SQL_SENTINEL_WEB_HOME" --impact "$PREVIEW_PID"
```

[WEB-002 verification and provenance](../../docs/release/web-provenance.md#validate-sp-change)
