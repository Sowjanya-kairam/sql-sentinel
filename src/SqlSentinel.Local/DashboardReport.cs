using System.Text.Json;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record DashboardAnchor(string Layer, string Role, string Commit, string Path, string Blob, string Sha256,
    Anchor Range, string Verification);
internal sealed record DashboardFinding(string Id, string Rule, string Check, string? Member, string? Procedure,
    string Project, string Framework, string Path, string Method, Anchor Occurrence, string? ExecutionId,
    string? ReaderId, string Certainty, string? Severity, string Reason, string? MissingEvidence, string Attribution,
    string? AttributionReason, DashboardAnchor[] Evidence);
internal sealed record DashboardGap(string Id, string Layer, MatrixRevision Revision, string Scope, string Subject, string Code, string MissingEvidence,
    DashboardAnchor? Evidence, string? FindingId, bool BlocksCoverage)
{
    public string Certainty => "Unresolved";
}
internal sealed record DashboardCell(string Id, string Slot, MatrixRevision Application, MatrixRevision Database,
    string Assessment, bool CoverageIncomplete, int ObservedExecutions, int EvaluatedExecutions, MatrixCounts Counts,
    DashboardFinding[] Findings, string[] GapIds)
{
    public int ConfirmedAffectedExecutionSites => Findings
        .Where(finding => finding.Certainty == "Confirmed" && finding.ExecutionId != null)
        .Select(finding => (finding.Project, finding.Framework, finding.Path, finding.ExecutionId))
        .Distinct().Count();
}
internal sealed record DashboardSide(string Role, string ExpectedCommit, string? Commit, string? Tree, Selection Selection,
    string BindingProfile, string BindingSha256, string? SdkQualification, Asset[] Tools, bool SqlInventoryComplete);
internal sealed record DashboardOrder(string CellId, string Slot, string Assessment, string Guidance);
internal sealed record DashboardCore(int SchemaVersion, string RuleSet, string AnalysisSha256, string LocalSha256,
    string RepositoryKey, string? ObjectFormat, string Parser, string Coordinates, string Scope, string Status,
    string Coexistence, string ReleaseAuthority, string Replay, DashboardSide[] Sides, DashboardCell[] Cells,
    DashboardGap[] Gaps, DashboardOrder[] Order);

internal static class DashboardReport
{
    internal static (string Json, string Html) ValidateDestinations(string repository, string json, string html)
    {
        // A lexical containment check is sufficient only when the repository has no linked ancestors.
        for (var directory = new DirectoryInfo(Path.GetFullPath(repository)); directory != null; directory = directory.Parent)
            if (directory.LinkTarget != null) throw new IOException();
        json = R01Report.ValidateDestination(repository, json);
        html = R01Report.ValidateDestination(repository, html);
        if (json == html) throw new IOException();
        return (json, html);
    }

    internal static async Task<int> Run(SnapshotSession session, string json, string html, CancellationToken cancellation)
    {
        var manifest = session.Manifest;
        var profile = TrustedProfile.Load(manifest.RepositoryKey) ?? throw new InvalidDataException();
        string? servicing = profile.Consolidated == null ? "T05.1" : null;
        Task<BindingResult> Bind(RevisionInventory side) => BindingSupervisor.Bind(session, side, cancellation,
            servicing: servicing, recover: true, fourRules: true);

        var oldApp = await Bind(manifest.Old);
        cancellation.ThrowIfCancellationRequested();
        var newApp = await Bind(manifest.New);
        cancellation.ThrowIfCancellationRequested();
        var oldSql = SqlSnapshot.Extract(session, manifest.Old, cancellation);
        var newSql = SqlSnapshot.Extract(session, manifest.New, cancellation);
        var changes = StructuralRules.Compare(oldSql, newSql);
        var newBaseline = RulePair.SameInputs(manifest.Old, manifest.New) ? oldApp : null;
        var sources = new DashboardEvidence(session, profile);
        var gaps = new Dictionary<string, DashboardGap>(StringComparer.Ordinal);

        DashboardCell Pair(string slot, BindingResult app, BindingResult? baseline, string dbRole)
        {
            cancellation.ThrowIfCancellationRequested();
            var result = RulePair.Evaluate(manifest, app, baseline, oldSql, newSql, dbRole, changes);
            return BuildCell(slot, result, sources, gaps);
        }

        DashboardCell[] cells = [Pair("Baseline", oldApp, oldApp, "old"), Pair("DB-first", oldApp, oldApp, "new"),
            Pair("App-first", newApp, newBaseline, "old"), Pair("Target", newApp, newBaseline, "new")];
        bool incomplete = cells.Any(cell => cell.CoverageIncomplete);
        DashboardSide[] sides = [Side(manifest.Old, oldApp, oldSql), Side(manifest.New, newApp, newSql)];
        DashboardOrder[] order = cells[1..3].Select(Guidance).ToArray();
        var core = new DashboardCore(1, RulePair.RuleSet, TrustedProfile.Hash(typeof(StructuralRules).Assembly.Location),
            TrustedProfile.Hash(typeof(DashboardReport).Assembly.Location), manifest.RepositoryKey, manifest.ObjectFormat,
            SqlContractExtractor.Parser, "Physical UTF-16 offsets and lengths. Lines and columns are one-based, end exclusive.",
            "Pinned synthetic OrderFlow · Debug · direct Microsoft.Data.SqlClient calls · SP-001, SP-002, SP-004 and bounded SP-008. " +
            "Fixed ordinals, runtime behavior, other consumers and deployment inventory are outside evaluated coverage.",
            incomplete ? "Incomplete coverage" : "Completed for scoped checks",
            "Each intermediate slot assumes the application and database revisions shown can coexist.",
            "Only a human reviewer can authorize release. Verify rollout inventory, other consumers and runtime prerequisites before deployment.",
            profile.Consolidated == null
                ? "dashboard-r01 REPOSITORY JSON_REPORT HTML_REPORT --sdk-servicing T05.1"
                : "report-consolidated REPOSITORY JSON_REPORT HTML_REPORT",
            sides, cells, gaps.Values.OrderBy(gap => gap.Id, StringComparer.Ordinal).ToArray(), order);

        byte[] canonical = CanonicalJson.Encode(core);
        string digest = TrustedProfile.Digest(canonical);
        using var document = JsonDocument.Parse(canonical);
        byte[] jsonBytes = CanonicalJson.Encode(new { Core = document.RootElement, CoreSha256 = digest });
        byte[] htmlBytes = DashboardHtml.Render(core, digest, sources.Excerpts);
        R01Report.Save(json, jsonBytes, cancellation);
        try { R01Report.Save(html, htmlBytes, cancellation); }
        catch
        {
            File.Delete(json);
            throw;
        }
        return incomplete ? 1 : 0;
    }

    private static DashboardSide Side(RevisionInventory side, BindingResult binding, SqlRevision sql)
    {
        var sdk = binding.Servicing;
        string bindingDigest = Identity(binding.Profile, binding.Commit, binding.Tree, binding.Tools, new
        {
            Qualification = sdk?.Qualification, Original = sdk?.OriginalSha256, Effective = sdk?.EffectiveSha256,
            Projects = binding.Projects.Select(project => new
            {
                project.Project, project.Framework, project.Assembly, project.ProjectReferences, project.Language,
                project.Defines, project.Nullable, project.Output, project.Optimization, project.Platform,
                project.WarningLevel, project.Cs1701Policy, project.Sources, project.Configs, project.Analyzers,
                project.Metadata
            })
        });
        return new(side.Role, side.Selection.Selector, side.Commit, side.Tree, side.Selection, binding.Profile,
            bindingDigest, sdk?.Qualification, binding.Tools, sql.InventoryComplete);
    }

    internal static DashboardCell BuildCell(string slot, RulePairResult pair, DashboardEvidence sources,
        Dictionary<string, DashboardGap> gaps)
    {
        var app = pair.Application;
        var db = pair.Database;
        var dbSide = sources.Side(db.Role);
        var appIdentity = new MatrixRevision(app.Role, app.Selection.Selector, app.Commit, app.Tree);
        var dbIdentity = new MatrixRevision(db.Role, dbSide.Selection.Selector, db.Commit, db.Tree);
        string cellId = slot.ToLowerInvariant();
        List<DashboardFinding> findings = [];
        HashSet<string> gapIds = new(StringComparer.Ordinal);
        int observed = 0, evaluated = 0;

        void Gap(string layer, string scope, string subject, string code, string needed,
            DashboardAnchor? evidence = null, string? findingId = null, bool blocks = true)
        {
            var identity = layer == "application" ? appIdentity : dbIdentity;
            string id = "gap-" + Identity(layer, identity, scope, subject, code, needed, evidence, findingId, blocks);
            gaps.TryAdd(id, new(id, layer, identity, scope, subject, code, needed, evidence, findingId, blocks));
            gapIds.Add(id);
        }

        foreach (var gap in app.Gaps.Where(g => g.Scope != "database").Concat(pair.BindingGaps).Distinct())
            Gap("application", gap.Scope, gap.Subject, gap.Code, gap.Resolution);
        foreach (var gap in db.Gaps)
            Gap("database", gap.Scope, gap.Subject, gap.Code, gap.Resolution);
        foreach (var document in db.Documents)
        {
            void SqlGap(SqlGap gap, bool blocks) => Gap("database", gap.Scope, document.Source.Path, gap.Code,
                gap.Resolution, gap.Span == null ? null : sources.Resolve("SQL coverage", db.Role, db.Commit, document.Source, gap.Span),
                blocks: blocks);
            foreach (var gap in document.Gaps) SqlGap(gap, true);
            foreach (var procedure in document.Procedures)
            {
                foreach (var gap in procedure.Gaps) SqlGap(gap, true);
                foreach (var gap in procedure.Parameters.SelectMany(parameter => parameter.Gaps)) SqlGap(gap, false);
                if (procedure.Projection.Gap is { } projection) SqlGap(projection, false);
            }
        }

        foreach (var document in pair.Documents)
        foreach (var method in document.Methods)
        {
            DashboardAnchor Application(StateSite site, string layer = "C# application") =>
                sources.Resolve(layer, app.Role, app.Commit, document.Source, site.Span);
            DashboardAnchor Sql(string layer, string role, SqlWitness witness) =>
                sources.Resolve(layer, role, witness.Commit, witness.Source, witness.Span);

            observed += method.State.Executions.Length;
            evaluated += method.State.Executions.Count(execution => method.Checks.Any(check =>
                check.ExecutionId == execution.Site.Id && check.Certainty is "Confirmed" or "Potential" or "Compatible for this check"));
            foreach (var gap in method.State.Gaps.Where(gap => !method.Checks.Any(check =>
                         check.MissingEvidence != null && check.Site == gap.Site && check.Reason == gap.Reason)))
                Gap("application", "execution or reader state", document.Source.Path, gap.Reason, gap.Resolution,
                    Application(gap.Site, "C# coverage"));

            foreach (var check in method.Checks)
            {
                var currentApp = check.Application.Select(site => Application(site)).Distinct().ToArray();
                var currentSql = check.Sql.Select(witness => Sql("SQL selected database", db.Role, witness)).Distinct().ToArray();
                var occurrence = Application(check.Site, "C# occurrence");
                List<DashboardAnchor> evidence = [.. currentApp, .. currentSql];
                if (!currentApp.Any(anchor => anchor.Range == occurrence.Range)) evidence.Insert(0, occurrence);
                if (check.Change is { } change)
                {
                    evidence.Add(Sql("SQL before change", "old", change.Before));
                    evidence.Add(Sql("SQL after change", "new", change.After));
                    if (change.Default is { } value) evidence.Add(Sql("SQL default", "new", value));
                }
                evidence.AddRange(check.BaselineSql.Select(witness => Sql("SQL baseline comparison", "old", witness)));
                if (check.Certainty is "Confirmed" or "Potential" or "Compatible for this check" &&
                    (currentApp.Length == 0 || currentSql.Length == 0 || evidence.Any(anchor => anchor.Verification != "Verified")))
                    throw new InvalidDataException("Pairing evidence failed source verification.");

                string id = cellId + "-finding-" + Identity(appIdentity, dbIdentity, document.Project, document.Framework,
                    document.Source.Path, method.State.Declaration, check.Site, check.ExecutionId, check.Kind, check.Member);
                var readers = check.Kind == "Named column" ? method.State.Reads
                    .Where(read => read.Site == check.Site && read.ExecutionId == check.ExecutionId)
                    .Select(read => read.ReaderId).Distinct().ToArray() : [];
                findings.Add(new(id, Rule(check), check.Kind, check.Member, check.Procedure,
                    document.Project, document.Framework, document.Source.Path, method.State.Method, check.Site.Span,
                    check.ExecutionId, readers.Length == 1 ? readers[0] : null, check.Certainty, check.Severity, check.Reason, check.MissingEvidence,
                    check.Attribution, check.AttributionReason, evidence.Distinct().ToArray()));
                if (check.MissingEvidence is { } needed)
                    Gap("application", check.Kind, document.Source.Path, check.Reason, needed, occurrence, id);
            }
        }

        var checks = findings.ToLookup(finding => finding.Certainty);
        var counts = new MatrixCounts(checks["Confirmed"].Count(), checks["Potential"].Count(),
            checks["Unresolved"].Count(), checks["Compatible for this check"].Count(), checks["Not applicable"].Count());
        bool incomplete = db.Commit == null || !db.InventoryComplete || counts.Unresolved > 0 ||
            gapIds.Any(id => gaps[id].BlocksCoverage);
        string assessment = counts.Confirmed > 0 ? "Confirmed mismatch" : incomplete ? "Unresolved/incomplete" :
            counts.Potential > 0 ? "Potential mismatch" : counts.Compatible > 0 ? "Compatible for evaluated checks" :
            "No applicable evidence";
        return new(cellId, slot, appIdentity, dbIdentity, assessment, incomplete, observed, evaluated,
            counts, findings.OrderBy(finding => finding.Certainty switch
            {
                "Confirmed" => 0, "Unresolved" => 1, "Potential" => 2, "Compatible for this check" => 3, _ => 4
            }).ToArray(), gapIds.Order(StringComparer.Ordinal).ToArray());
    }

    private static string Rule(RuleObservation check) => check.Change?.Rule ?? (check.Kind switch
    {
        "Named column" => "SP-008",
        "Required input" => "SP-001 / SP-002",
        "Optional input" => "SP-004 / SP-002",
        _ => "SP-001 / SP-002 / SP-004 membership"
    });

    internal static DashboardOrder Guidance(DashboardCell cell) => new(cell.Id, cell.Slot, cell.Assessment,
        cell.Assessment switch
        {
            "Confirmed mismatch" => "This order exposes confirmed structural mismatches if the listed calls are reached. " +
                "Resolve the linked exposures before allowing this coexistence.",
            "Compatible for evaluated checks" => "The evaluated structural checks passed for this pairing. Verify runtime behavior and other consumers before choosing this order.",
            "Potential mismatch" => "Verify the outstanding conditions at the linked calls before choosing this order.",
            "No applicable evidence" => "Establish the inventory of affected callers and contract checks before choosing this order.",
            _ => "Evidence is insufficient to prefer this order. Resolve the linked application or database gaps."
        } + (cell.CoverageIncomplete && cell.Counts.Confirmed > 0
            ? " Independent coverage gaps also need review." : ""));

    private static string Identity(params object?[] values) => TrustedProfile.Digest(CanonicalJson.Encode(values));
}
