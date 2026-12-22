using System.Text.Json;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record RuleMethod(MethodState State, RuleObservation[] Checks);
internal sealed record RuleDocument(string Project, string Framework, SourceFile Source, RuleMethod[] Methods);
internal sealed record RulePairResult(string RepositoryKey, string? ObjectFormat, string RuleSet,
    RevisionInventory Application, RevisionInventory BaselineApplication, SqlRevision Database, SqlRevision OldSql, SqlRevision NewSql,
    string Profile, SdkProvenance? Servicing, Asset[] Tools, InputGap[] BindingGaps, bool BaselineApplicationAligned, ContractChange[] Changes, RuleDocument[] Documents);

internal static class RulePair
{
    internal const string RuleSet = "structural-rules-v1";

    internal static async Task<RulePairResult> Run(SnapshotSession session, string appRole, string dbRole,
        string? servicing, CancellationToken cancellation)
    {
        var manifest = session.Manifest;
        var app = appRole == "old" ? manifest.Old : manifest.New;
        Task<BindingResult> Bind(RevisionInventory side) => BindingSupervisor.Bind(session, side, cancellation,
            servicing: servicing, recover: true, fourRules: true);
        var bound = await Bind(app);
        var oldSql = SqlSnapshot.Extract(session, manifest.Old, cancellation);
        var newSql = SqlSnapshot.Extract(session, manifest.New, cancellation);
        // A changed application source already precludes cross-revision alignment.
        var baseline = appRole == "old" ? bound : SameInputs(manifest.Old, app) ? await Bind(manifest.Old) : null;
        return Evaluate(manifest, bound, baseline, oldSql, newSql, dbRole, StructuralRules.Compare(oldSql, newSql));
    }

    internal static bool SameInputs(RevisionInventory baseline, RevisionInventory app) =>
        baseline.Files.Where(f => f.Role != "procedure").SequenceEqual(app.Files.Where(f => f.Role != "procedure"));

    internal static RulePairResult Evaluate(Acquisition manifest, BindingResult bound, BindingResult? baseline,
        SqlRevision oldSql, SqlRevision newSql, string dbRole, ContractChange[] changes)
    {
        string appRole = bound.Role;
        var app = appRole == "old" ? manifest.Old : manifest.New;
        var aligned = baseline != null && bound.Gaps.Length == 0 && baseline.Gaps.Length == 0 &&
            (ReferenceEquals(bound, baseline) || EquivalentBinding(bound, baseline));
        var documents = bound.Projects.Select(project =>
        {
            var source = app.Files.Single(f => f.Path == project.Document);
            var previous = aligned ? baseline!.Projects.Single(p => p.Project == project.Project) : null;
            var methods = project.ExecutionState!.Select(method =>
            {
                var corresponding = previous?.ExecutionState?.SingleOrDefault(m => m.Method == method.Method &&
                    m.Declaration == method.Declaration);
                return new RuleMethod(method, bound.Gaps.Length > 0 ? [] :
                    StructuralRules.Evaluate(oldSql, newSql, dbRole, appRole, method, corresponding, changes));
            }).ToArray();
            return new RuleDocument(project.Project, project.Framework, source, methods);
        }).ToArray();
        return new(manifest.RepositoryKey, manifest.ObjectFormat, RuleSet, app, manifest.Old,
            dbRole == "old" ? oldSql : newSql, oldSql, newSql, bound.Profile, bound.Servicing, bound.Tools, bound.Gaps, aligned, changes, documents);
    }

    private static bool EquivalentBinding(BindingResult current, BindingResult baseline) =>
        current.Profile == baseline.Profile && current.Servicing == baseline.Servicing &&
        current.Tools.SequenceEqual(baseline.Tools) &&
        JsonSerializer.SerializeToUtf8Bytes(current.Projects).AsSpan()
            .SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(baseline.Projects));
}
