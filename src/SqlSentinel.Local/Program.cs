using System.Text.Json;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

if (args is ["binding-worker"]) return await BindingWorker.Run();
bool check = args is ["check-r01", _, "old" or "new", "old" or "new", "--sdk-servicing", "T05.1"];
bool rules = args is ["check-consolidated", _, "old" or "new", "old" or "new"] or
    ["check-rules-r01", _, "old" or "new", "old" or "new", "--sdk-servicing", "T05.1"];
bool matrix = args is ["matrix-r01", _, "--sdk-servicing", "T05.1"];
bool report = args is ["report-r01", _, _, "--sdk-servicing", "T05.1"];
bool dashboard = args is ["report-consolidated", _, _, _] or
    ["dashboard-r01", _, _, _, "--sdk-servicing", "T05.1"];
string? destination = report || dashboard ? args[2] : null;
string? htmlDestination = dashboard ? args[3] : null;
string? applicationRole = check || rules ? args[2] : null;
string? databaseRole = check || rules ? args[3] : null;
bool recover = args is ["recover-r01", _] or ["recover-r01", _, "--sdk-servicing", _];
string? servicing = args is ["bind-r01" or "recover-r01", _, "--sdk-servicing", var qualification] ? qualification : null;
bool consolidated = args is ["bind-consolidated", _] || rules && args[0] == "check-consolidated";
bool binding = consolidated || recover || args is ["bind-r01", _] || servicing != null;
bool extraction = args is ["extract-r01", _];
if (rules || binding || extraction || check || matrix || report || dashboard)
{
    string key = consolidated || args[0] == "report-consolidated" ? ConsolidatedTrust.Key : TrustedProfile.R01Key;
    var profile = TrustedProfile.Load(key)!;
    args = ["ingest", args[1], key, profile.Revisions["old"].Commit, profile.Revisions["new"].Commit,
        TrustedProfile.App, TrustedProfile.Target, profile.Consolidated?.Selection.Procedures ?? "sql/procedures/", "--solution", TrustedProfile.Solution];
}
string? solution = null;
if (args.Length >= 2 && args[^2] == "--solution")
{
    solution = args[^1];
    args = args[..^2];
}
if (args.Length != 8 && args.Length != 11 || args[0] != "ingest")
{
    Console.Error.WriteLine("Usage: report-consolidated REPOSITORY JSON_REPORT HTML_REPORT");
    Console.Error.WriteLine("Usage: dashboard-r01 REPOSITORY JSON_REPORT HTML_REPORT --sdk-servicing T05.1");
    Console.Error.WriteLine("Usage: report-r01 REPOSITORY REPORT --sdk-servicing T05.1");
    Console.Error.WriteLine("Usage: matrix-r01 REPOSITORY --sdk-servicing T05.1");
    Console.Error.WriteLine("Usage: check-r01 REPOSITORY APP_ROLE DB_ROLE --sdk-servicing T05.1");
    Console.Error.WriteLine("Usage: recover-r01 REPOSITORY [--sdk-servicing T05.1]");
    Console.Error.WriteLine("Usage: extract-r01 REPOSITORY");
    Console.Error.WriteLine("Usage: check-consolidated REPOSITORY APP_ROLE DB_ROLE");
    Console.Error.WriteLine("Usage: check-rules-r01 REPOSITORY APP_ROLE DB_ROLE --sdk-servicing T05.1");
    Console.Error.WriteLine("Usage: bind-consolidated REPOSITORY");
    Console.Error.WriteLine("Usage: bind-r01 REPOSITORY [--sdk-servicing T05.1]");
    Console.Error.WriteLine("Usage: ingest REPOSITORY KEY OLD NEW PROJECT FRAMEWORK PROCEDURES [NEW_PROJECT NEW_FRAMEWORK NEW_PROCEDURES] [--solution FILE.sln]");
    return 2;
}
using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancellation.Cancel(); };
bool dashboardStarted = false;
try
{
    if (dashboard) (destination, htmlDestination) = DashboardReport.ValidateDestinations(args[1], destination!, htmlDestination!);
    if (report) destination = R01Report.ValidateDestination(args[1], destination!);
    var old = new Selection(args[3], args[5], args[6], args[7], solution);
    var proposed = args.Length == 8 ? old with { Selector = args[4] } : new Selection(args[4], args[8], args[9], args[10], solution);
    using var session = SnapshotReader.Acquire(args[1], args[2], old, proposed, cancellation.Token);
    if (dashboard)
    {
        dashboardStarted = true;
        return await DashboardReport.Run(session, destination!, htmlDestination!, cancellation.Token);
    }
    if (report) return await R01Report.Run(session, destination!, cancellation.Token);
    if (rules)
    {
        var result = await RulePair.Run(session, applicationRole!, databaseRole!, consolidated ? null : "T05.1", cancellation.Token);
        Console.WriteLine(JsonSerializer.Serialize(result));
        if (cancellation.IsCancellationRequested) return 130;
        return result.BindingGaps.Length > 0 || !result.Database.InventoryComplete ? 1 : 0;
    }
    if (check)
    {
        var app = applicationRole == "old" ? session.Manifest.Old : session.Manifest.New;
        var bound = await BindingSupervisor.Bind(session, app, cancellation.Token, servicing: "T05.1", recover: true);
        var oldSql = SqlSnapshot.Extract(session, session.Manifest.Old, cancellation.Token);
        var newSql = SqlSnapshot.Extract(session, session.Manifest.New, cancellation.Token);
        var documents = InputPair.Evaluate(app, bound, oldSql, newSql, databaseRole!);
        Console.WriteLine(JsonSerializer.Serialize(new { session.Manifest.RepositoryKey, ApplicationRole = app.Role,
            ApplicationCommit = app.Commit, ApplicationTree = app.Tree, DatabaseRole = databaseRole,
            OldSql = oldSql, NewSql = newSql, bound.Servicing, BindingGaps = bound.Gaps, Documents = documents }));
        return bound.Gaps.Length == 0 && (databaseRole == "old" ? oldSql : newSql).InventoryComplete ? 0 : 1;
    }
    if (matrix)
    {
        var result = await ReleaseMatrix.Run(session, cancellation.Token);
        Console.WriteLine(JsonSerializer.Serialize(result));
        if (cancellation.IsCancellationRequested) return 130;
        return result.Cells.Any(cell => cell.InputCheckCoverageIncomplete) ? 1 : 0;
    }
    if (extraction)
    {
        var baseline = SqlSnapshot.Extract(session, session.Manifest.Old, cancellation.Token);
        var target = SqlSnapshot.Extract(session, session.Manifest.New, cancellation.Token);
        Console.WriteLine(JsonSerializer.Serialize(new { session.Manifest.RepositoryKey, session.Manifest.ObjectFormat,
            SqlContractExtractor.Parser, Old = baseline, New = target }));
        return baseline.HasUnresolved || target.HasUnresolved ? 1 : 0;
    }
    if (binding)
    {
        var baseline = await BindingSupervisor.Bind(session, session.Manifest.Old, cancellation.Token, servicing: servicing, recover: recover);
        var target = await BindingSupervisor.Bind(session, session.Manifest.New, cancellation.Token, servicing: servicing, recover: recover);
        Console.WriteLine(JsonSerializer.Serialize(new { session.Manifest, Configuration = "Debug", Old = baseline, New = target }));
        if (cancellation.IsCancellationRequested) return 130;
        return baseline.Gaps.Length + target.Gaps.Length == 0 ? 0 : 1;
    }
    Console.WriteLine(JsonSerializer.Serialize(session.Manifest));
    return session.Manifest.Old.Gaps.Count + session.Manifest.New.Gaps.Count == 0 ? 0 : 1;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine(dashboardStarted
        ? "Dashboard run cancelled after acquisition. Coverage is incomplete. Rerun to produce both reports."
        : "Acquisition cancelled.");
    return 130;
}
catch (Exception ex) when (dashboard && ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException)
{
    Console.Error.WriteLine("Dashboard export failed. Check the pinned source evidence and choose two new local paths outside the repository.");
    return 2;
}
catch (Exception ex) when (report && ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException)
{
    Console.Error.WriteLine("R01 report failed. Check the verified inputs and select a new local report path outside the repository.");
    return 2;
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine(ex.Message);
    return 2;
}
