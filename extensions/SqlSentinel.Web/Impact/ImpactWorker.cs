using System.Text.Json;
using Microsoft.CodeAnalysis.Text;
using SqlSentinel.Analysis;

namespace SqlSentinel.Web.Impact;

internal sealed record ImpactEvidence(string Origin, string Path, string Sha256, string? Commit, Anchor Location, string? Excerpt);
internal sealed record ImpactSite(string Method, string Api, string Project, string Framework, ImpactEvidence Location);
internal sealed record ImpactCheck(string Rule, string Kind, string? Member, string Method, string Certainty, string Attribution,
    string? Severity, string Explanation, string? MissingEvidence, ImpactEvidence Occurrence,
    ImpactEvidence[] Evidence);
internal sealed record ImpactGap(string Scope, string Reason, string MissingEvidence, ImpactEvidence? Evidence = null);
internal sealed record ImpactResult(string State, string Message, string Procedure, string BaselineCommit, string BaselineTree,
    string FactsSha256, string OriginalSha256, string UploadSha256,
    ImpactSite[] Sites, ImpactCheck[] BaselineChecks, ImpactCheck[] Findings, ImpactGap[] Gaps);

internal static class ImpactWorker
{
    internal static async Task<int> ExecuteAsync(string id)
    {
        try
        {
            SqlSentinel.Local.Offline.Enforce();
            string root = Environment.GetEnvironmentVariable("SQL_SENTINEL_WEB_HOME") ?? throw new InvalidDataException();
            var catalog = new ImpactCatalog(root);
            var procedure = ImpactCatalog.Procedures.Single(candidate => candidate.Id == id);
            var bytes = await ImpactProcess.ReadBoundedAsync(Console.OpenStandardInput(), ImpactCatalog.UploadLimit, default);
            var result = Evaluate(catalog, procedure, bytes, catalog.Facts.Documents);
            await JsonSerializer.SerializeAsync(Console.OpenStandardOutput(), result);
            return 0;
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or
                                       InvalidDataException or PlatformNotSupportedException or JsonException)
        {
            // Never return data parsed from an upload or private paths in failure diagnostics.
            return 2;
        }
    }

    internal static ImpactResult Evaluate(ImpactCatalog catalog, ImpactProcedure procedure, byte[] upload,
        IReadOnlyList<CapturedDocument> documents)
    {
        var facts = catalog.Facts;
        var app = facts.Application;
        var original = catalog.OriginalFile(procedure);
        string uploadedDigest = ImpactCatalog.Digest(upload);
        var texts = new Dictionary<SourceFile, SourceText>();
        SourceText uploadedText;
        try
        {
            uploadedText = ImpactCatalog.Text(upload);
        }
        catch (System.Text.DecoderFallbackException)
        {
            return Invalid("source-encoding", "Upload a UTF-8 SQL file.");
        }
        if (uploadedText.Length == 0 || uploadedText.ToString().Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')))
            return Invalid("source-encoding", "Upload a nonempty UTF-8 SQL file with ordinary text and line breaks.");

        var baseline = SqlContractExtractor.Extract(app, catalog.Read);
        var proposed = SqlContractExtractor.ExtractProcedureReplacement(app, original, upload, catalog.Read);
        var replacement = proposed.Documents.Single(document => document.Source.Path == original.Path);
        if (!baseline.InventoryComplete || baseline.Documents.Any(document => document.Procedures is not [{ DefinitionStatus: "Unique" }]))
            throw new InvalidDataException("The qualified SQL inventory is incomplete.");
        if (replacement.Gaps.Length > 0)
            return Result("invalid", "Correct the SQL before validating again.", [], [], [], replacement.Gaps.Select(gap =>
                new ImpactGap("Uploaded definition", gap.Code, gap.Resolution,
                    gap.Span is null ? null : Source("Uploaded SQL", replacement.Source, null, gap.Span))).ToArray());

        if (replacement.Procedures is not [{ DefinitionStatus: "Unique" } declaration] ||
            declaration.Schema + "." + declaration.Name != procedure.Id || !proposed.InventoryComplete)
            return Invalid("procedure-identity", "Supply exactly one effective definition with the selected schema and procedure name.");

        var sites = new List<ImpactSite>();
        var before = new List<ImpactCheck>();
        var findings = new List<ImpactCheck>();
        var gaps = new List<ImpactGap>();
        var changes = StructuralRules.Compare(baseline, proposed);

        foreach (var document in documents)
        foreach (var captured in document.Methods)
        {
            var method = captured.State;
            foreach (var site in method.AllSites())
                _ = CSharp(document, site);
            foreach (var execution in method.Executions.Where(execution => Selected(execution.Procedure)))
                sites.Add(new(method.Method, execution.Api, document.Project, document.Framework, CSharp(document, execution.Site)));
            foreach (var gap in method.Gaps)
                gaps.Add(new("C# execution or reader state", gap.Reason, gap.Resolution, CSharp(document, gap.Site)));

            foreach (var check in StructuralRules.Evaluate(baseline, proposed, "old", "old", method, method, changes)
                         .Where(check => Selected(check.Procedure)))
                before.Add(Row(document, method, check));

            foreach (var check in StructuralRules.Evaluate(baseline, proposed, "new", "old", method, method, changes))
            {
                if (!Selected(check.Procedure) && !(check.Procedure is null && check.Certainty == "Unresolved"))
                    continue;
                var row = Row(document, method, check);
                findings.Add(row);
                if (check.MissingEvidence is { } needed)
                    gaps.Add(new(Selected(check.Procedure) ? "Selected execution" : "Unassigned C# execution",
                        check.Reason, needed, row.Occurrence));
            }
        }

        foreach (var gap in declaration.Gaps.Concat(declaration.Parameters.SelectMany(parameter => parameter.Gaps))
                     .Concat(declaration.Projection.Gap is { } projection ? [projection] : []))
            gaps.Add(new("Uploaded SQL contract", gap.Code, gap.Resolution,
                gap.Span is null ? null : Source("Uploaded SQL", replacement.Source, null, gap.Span)));

        string state = gaps.Count > 0 ? "incomplete" :
            findings.Any(check => check.Certainty is "Confirmed" or "Potential" or "Compatible for this check")
                ? "completed" : "no-applicable-evidence";
        string message = state switch
        {
            "incomplete" => "Coverage is incomplete. Review the unresolved checks and remaining evidence.",
            "no-applicable-evidence" => "No applicable evidence was recovered for the selected procedure.",
            _ => "Scoped structural checks completed for the pinned application."
        };
        return Result(state, message, sites.ToArray(), before.ToArray(), findings.ToArray(), gaps.Distinct().ToArray());

        bool Selected(string? name) => string.Equals(name, procedure.Id, StringComparison.OrdinalIgnoreCase);

        ImpactResult Invalid(string reason, string explanation) =>
            Result("invalid", "Correct the SQL before validating again.", [], [], [],
                [new("Uploaded definition", reason, explanation)]);

        ImpactResult Result(string state, string message, ImpactSite[] sites, ImpactCheck[] before,
            ImpactCheck[] findings, ImpactGap[] gaps) =>
            new(state, message, procedure.Id, app.Commit!, app.Tree!, ImpactCatalog.FactsSha256,
                original.Sha256, uploadedDigest, sites, before, findings, gaps);

        ImpactCheck Row(CapturedDocument document, MethodState method, RuleObservation check)
        {
            var application = check.Application.Select(site => CSharp(document, site)).ToArray();
            var sql = check.Sql.Select(Sql).Concat(check.BaselineSql.Select(Sql)).ToList();
            if (check.Change is { } change)
            {
                sql.Add(Sql(change.Before));
                sql.Add(Sql(change.After));
                if (change.Default is { } @default)
                    sql.Add(Sql(@default));
            }
            if (check.Certainty is "Confirmed" or "Potential" or "Compatible for this check" &&
                (application.Length == 0 || check.Sql.Length == 0))
                throw new InvalidDataException("A scoped observation lost its causal evidence.");
            return new(Rule(check), check.Kind, check.Member, method.Method, check.Certainty,
                check.Attribution, check.Severity, check.Reason, check.MissingEvidence, CSharp(document, check.Site),
                application.Concat(sql).Distinct().ToArray());
        }

        ImpactEvidence CSharp(CapturedDocument document, StateSite site) =>
            Source("C# application", document.Source, app.Commit, site.Span);

        ImpactEvidence Sql(SqlWitness witness) =>
            Source(witness.Source.Mode == "upload" ? "Uploaded SQL" : "Baseline SQL",
                witness.Source, witness.Commit, witness.Span);

        ImpactEvidence Source(string origin, SourceFile file, string? commit, Anchor range)
        {
            bool uploaded = file.Mode == "upload";
            if (uploaded ? commit != null || file.Path != original.Path || file.Sha256 != uploadedDigest
                : commit != app.Commit || !app.Files.Contains(file))
                throw new InvalidDataException("Evidence provenance did not match the selected input.");
            if (!texts.TryGetValue(file, out var text))
                texts.Add(file, text = uploaded ? uploadedText : ImpactCatalog.Text(catalog.Read(file)));
            if (!ImpactCatalog.ValidRange(text, range))
                throw new InvalidDataException("Evidence could not be located in the verified source.");
            string? excerpt = uploaded ? null : text.ToString(new TextSpan(range.Offset, Math.Min(range.Length, 160)));
            return new(origin, file.Path, file.Sha256, commit, range, excerpt);
        }
    }

    // Rule families mirror the dashboard labels for observations without a proven change.
    private static string Rule(RuleObservation check) => check.Change?.Rule ?? (check.Kind switch
    {
        "Named column" => "SP-008",
        "Required input" => "SP-001 / SP-002",
        "Optional input" => "SP-004 / SP-002",
        _ => "SP-001 / SP-002 / SP-004 membership"
    });
}
