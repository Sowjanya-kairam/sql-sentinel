using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record MatrixRevision(string Role, string RequestedCommit, string? Commit, string? Tree);
internal sealed record MatrixGap(string Layer, string Scope, string Subject, string Code, string Resolution,
    Anchor? Span, bool BlocksInputChecks, int? ParserCode = null)
{
    public string Certainty => "Unresolved";
}
internal sealed record MatrixCounts(int Confirmed, int Potential, int Unresolved, int Compatible, int NotApplicable)
{
    public int Evaluated => Confirmed + Potential + Compatible;
}
internal sealed record MatrixCell(string Slot, MatrixRevision Application, MatrixRevision Database, SdkProvenance? Servicing,
    string Assessment, bool InputCheckCoverageIncomplete, int ObservedExecutions, int EvaluatedExecutions,
    MatrixCounts Counts, MatrixGap[] Gaps, InputDocument[] Documents)
{
    public int KnownGapCount => Gaps.Length;
}
internal sealed record MatrixResult(string RepositoryKey, string? ObjectFormat, string CheckScope, string Coexistence,
    string Limitations, SqlRevision OldSql, SqlRevision NewSql, MatrixCell[] Cells);

internal static class ReleaseMatrix
{
    internal static async Task<MatrixResult> Run(SnapshotSession session, CancellationToken cancellation) =>
        (await RunWithBinding(session, cancellation)).Matrix;

    internal static async Task<(MatrixResult Matrix, BindingResult Old, BindingResult New)> RunWithBinding(
        SnapshotSession session, CancellationToken cancellation)
    {
        var manifest = session.Manifest;
        var oldSql = SqlSnapshot.Extract(session, manifest.Old, cancellation);
        var newSql = SqlSnapshot.Extract(session, manifest.New, cancellation);
        var oldApp = await BindingSupervisor.Bind(session, manifest.Old, cancellation, servicing: "T05.1", recover: true);
        var newApp = await BindingSupervisor.Bind(session, manifest.New, cancellation, servicing: "T05.1", recover: true);
        return (Assemble(manifest, oldApp, newApp, oldSql, newSql), oldApp, newApp);
    }

    internal static MatrixResult Assemble(Acquisition manifest, BindingResult oldApp, BindingResult newApp,
        SqlRevision oldSql, SqlRevision newSql)
    {
        MatrixCell Cell(string slot, RevisionInventory app, BindingResult binding, RevisionInventory db, SqlRevision sql) =>
            Evaluate(slot, app, binding, db, sql, oldSql, newSql);

        return new(manifest.RepositoryKey, manifest.ObjectFormat, "SP-004 optional input and unexpected input membership",
            "Coexistence assumed. Deployment inventory was not supplied.",
            "Structural findings apply to observed calls if reached. Reader and runtime behavior, other consumers, " +
            "and rollout prerequisites remain open. Historical attribution requires verified baseline and site correspondence. " +
            "Release authorization belongs to a human.",
            oldSql, newSql,
            [Cell("Baseline", manifest.Old, oldApp, manifest.Old, oldSql),
             Cell("DB-first", manifest.Old, oldApp, manifest.New, newSql),
             Cell("App-first", manifest.New, newApp, manifest.Old, oldSql),
             Cell("Target", manifest.New, newApp, manifest.New, newSql)]);
    }

    // The unselected SQL revision is evidence for history only.
    private static MatrixCell Evaluate(string slot, RevisionInventory app, BindingResult binding, RevisionInventory db,
        SqlRevision selectedSql, SqlRevision oldSql, SqlRevision newSql)
    {
        var documents = InputPair.Evaluate(app, binding, oldSql, newSql, db.Role, selectedSql.InventoryComplete);
        var executions = documents.SelectMany(d => d.Methods).SelectMany(m => m.Executions).ToArray();
        var checks = executions.SelectMany(e => e.Checks).ToLookup(c => c.Certainty);
        var counts = new MatrixCounts(checks["Confirmed"].Count(), checks["Potential"].Count(),
            checks["Unresolved"].Count(), checks["Compatible for this check"].Count(), checks["Not applicable"].Count());
        var gaps = Coverage(app, binding, selectedSql, documents).Distinct().ToArray();
        bool incomplete = counts.Unresolved > 0 || !selectedSql.InventoryComplete || gaps.Any(g => g.BlocksInputChecks);
        string assessment = (counts, incomplete) switch
        {
            ({ Confirmed: > 0 }, _) => "Confirmed mismatch",
            (_, true) => "Unresolved/incomplete",
            ({ Potential: > 0 }, _) => "Potential mismatch",
            ({ Compatible: > 0 }, _) => "Compatible for evaluated checks",
            _ => "No applicable evidence"
        };
        return new(slot, Identity(app), Identity(db), binding.Servicing, assessment, incomplete, executions.Length,
            executions.Count(e => e.Checks.Any(c => c.Certainty is "Confirmed" or "Potential" or "Compatible for this check")),
            counts, gaps, documents);
    }

    private static MatrixRevision Identity(RevisionInventory side) =>
        new(side.Role, side.Selection.Selector, side.Commit, side.Tree);

    private static IEnumerable<MatrixGap> Coverage(RevisionInventory app, BindingResult binding,
        SqlRevision sql, InputDocument[] documents)
    {
        foreach (var gap in app.Gaps.Where(g => g.Scope != "database").Concat(binding.Gaps))
            yield return new("application", gap.Scope, gap.Subject, gap.Code, gap.Resolution, null, true);
        foreach (var gap in sql.Gaps)
            yield return new("database", gap.Scope, gap.Subject, gap.Code, gap.Resolution, null, true);
        foreach (var document in sql.Documents)
        {
            foreach (var gap in document.Gaps)
                yield return Sql(document, gap, true);
            foreach (var procedure in document.Procedures)
            {
                foreach (var gap in procedure.Gaps)
                    yield return Sql(document, gap, true);
                // Parameter check outcomes already account for unsupported applicable declarations.
                foreach (var gap in procedure.Parameters.SelectMany(p => p.Gaps))
                    yield return Sql(document, gap, false);
                if (procedure.Projection.Gap is { } projection)
                    yield return Sql(document, projection, false);
            }
        }
        foreach (var document in documents)
        foreach (var method in document.Methods)
        {
            var readerGaps = method.Reads.Where(read => read.Reason != null)
                .Select(read => new StateGap(read.Site, read.Reason!)).ToHashSet();
            foreach (var gap in method.Gaps.Concat(readerGaps.OrderBy(gap => gap.Site.Span.Offset)
                         .ThenBy(gap => gap.Reason, StringComparer.Ordinal)).Distinct())
            {
                bool reader = readerGaps.Contains(gap) || gap.Reason == "result-set-transition";
                yield return new("application", reader ? "reader" : "execution-state", document.Source.Path,
                    gap.Reason, gap.Resolution, gap.Site.Span, !reader);
            }
        }
    }

    private static MatrixGap Sql(SqlDocument document, SqlGap gap, bool blocks) =>
        new("database", gap.Scope, document.Source.Path, gap.Code, gap.Resolution, gap.Span, blocks, gap.ParserCode);
}
