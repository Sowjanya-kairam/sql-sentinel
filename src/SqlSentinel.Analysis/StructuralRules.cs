using static SqlSentinel.Analysis.OptionalInputCheck;

namespace SqlSentinel.Analysis;

public sealed record ContractChange(string Rule, string Procedure, string Member, SqlWitness Before, SqlWitness After,
    SqlWitness? Default = null);
public sealed record RuleObservation(StateSite Site, string? ExecutionId, string? Procedure, string? Member,
    string Kind, string Certainty, string? Severity, string Reason, string? MissingEvidence,
    SqlWitness[] Sql, StateSite[] Application, ContractChange? Change, string Attribution)
{
    public string? AttributionReason { get; init; }
    public SqlWitness[] BaselineSql { get; init; } = [];
}

public static class StructuralRules
{
    private const string Compatible = "Compatible for this check";
    private static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;

    private static bool Simple(string? name) => name is { Length: > 0 } && (char.IsAsciiLetter(name[0]) || name[0] == '_') &&
        name.All(c => c == '_' || char.IsAsciiLetterOrDigit(c));

    private static bool Projected(SqlProjection projection) => projection is { Status: "Extracted", Span: not null, Gap: null } &&
        projection.Columns.Length > 0 && projection.Columns.All(c => Simple(c.Name));

    public static ContractChange[] Compare(SqlRevision oldSql, SqlRevision newSql)
    {
        List<ContractChange> changes = [];
        foreach (var document in oldSql.Documents)
        foreach (var previous in document.Procedures)
        {
            var identity = previous.Schema + "." + previous.Name;
            var old = Candidates(oldSql, identity);
            var next = Candidates(newSql, identity);
            if (!Unique(old, identity) || !Unique(next, identity)) continue;
            var current = next[0].Procedure;
            foreach (var added in current.Parameters.Where(p => !previous.Parameters.Any(q => Names.Equals(p.Name, q.Name))))
            {
                var rule = added.Requirement == "Required" ? "SP-001" : Optional(added) ? "SP-004" : null;
                if (rule != null)
                    changes.Add(new(rule, identity, added.Name, old[0].At(previous.Declaration), next[0].At(added.Declaration),
                        added.DefaultSpan == null ? null : next[0].At(added.DefaultSpan)));
            }
            foreach (var removed in previous.Parameters.Where(p => (p.Requirement == "Required" || Optional(p)) &&
                         !current.Parameters.Any(q => Names.Equals(p.Name, q.Name))))
                changes.Add(new("SP-002", identity, removed.Name, old[0].At(removed.Declaration), next[0].At(current.Declaration)));
            if (!Projected(previous.Projection) || !Projected(current.Projection)) continue;
            foreach (var column in previous.Projection.Columns.Where(c => !current.Projection.Columns.Any(n => Names.Equals(n.Name, c.Name))))
                changes.Add(new("SP-008", identity, column.Name, old[0].At(column.Element), next[0].At(current.Projection.Span!)));
        }
        return changes.ToArray();
    }

    // The caller supplies a baseline method only after verifying equivalent compilation inputs and source identity.
    public static RuleObservation[] Evaluate(SqlRevision oldSql, SqlRevision newSql, string databaseRole,
        string applicationRole, MethodState method, MethodState? alignedBaseline, ContractChange[] changes)
    {
        if (databaseRole is not ("old" or "new") || applicationRole is not ("old" or "new"))
            throw new ArgumentException("Expected old or new revision roles.");
        bool baseline = applicationRole == "old" && databaseRole == "old";
        var selected = databaseRole == "old" ? oldSql : newSql;
        var results = Observe(selected, method, databaseRole == "new");
        var before = !baseline && alignedBaseline != null ? Observe(oldSql, alignedBaseline, false) : [];
        return results.Select(LinkHistory).ToArray();

        RuleObservation LinkHistory(RuleObservation result)
        {
            if (baseline) return result;
            var change = changes.SingleOrDefault(c => c.Procedure == result.Procedure && c.Member == result.Member &&
                (result.Kind, databaseRole, c.Rule) switch
                {
                    ("Required input", "new", "SP-001") or ("Required input", "old", "SP-002") or
                    ("Optional input", "new", "SP-004") or ("Optional input", "old", "SP-002") or
                    ("Unexpected input", "old", "SP-001" or "SP-004") or ("Unexpected input", "new", "SP-002") or
                    ("Named column", "new", "SP-008") => true,
                    _ => false
                });
            result = result with { Change = change };
            if (result.Attribution != "Attribution unresolved") return result;
            if (result.Certainty != "Confirmed")
                return result with { AttributionReason = "The current mismatch is only potential." };
            if (alignedBaseline == null)
                return result with { AttributionReason = "Equivalent baseline compilation inputs and the same bound occurrence are required." };
            var site = before.Where(b => b.Site == result.Site && b.ExecutionId == result.ExecutionId &&
                b.Procedure == result.Procedure).ToArray();
            var matches = site.Where(b => b.Kind == result.Kind && b.Member == result.Member).ToArray();
            var same = matches.Length == 1 ? matches[0] : null;
            if (same?.Certainty == "Confirmed")
                return result with { Attribution = "Persisting mismatch", BaselineSql = same.Sql };
            var negative = same?.Certainty == Compatible ? same : change?.Rule switch
            {
                "SP-001" => site.SingleOrDefault(b => b.Kind == "Unexpected input" && b.Member == null && b.Certainty == Compatible),
                "SP-002" => site.SingleOrDefault(b => b.Kind is "Optional input" or "Required input" &&
                    b.Member == result.Member && b.Certainty == Compatible),
                _ => null
            };
            return negative == null
                ? result with { AttributionReason = "A conclusive baseline check for this exposure is required." }
                : result with { Attribution = "Newly introduced mismatch", BaselineSql = negative.Sql };
        }

        RuleObservation[] Observe(SqlRevision sql, MethodState state, bool selectedNew)
        {
            List<RuleObservation> observations = [];
            foreach (var call in state.Executions)
            {
                // Membership depends only on the selected definition. Historical links are attached separately.
                var removed = selectedNew ? changes.Where(c => c.Rule == "SP-002" && c.Procedure == call.Procedure)
                    .Select(c => c.Member) : [];
                foreach (var check in OptionalInputCheck.Evaluate(sql, sql, "old", "old", call,
                             includeRequired: true, removedMembers: removed))
                    observations.Add(Make(call.Site, call, check.Member, check.Kind, check.Certainty, check.Severity,
                        check.Reason, check.Sql, check.Application));

            }
            foreach (var read in state.Reads)
            {
                var call = state.Executions.SingleOrDefault(e => e.Site.Id == read.ExecutionId);
                var candidates = Candidates(sql, call?.Procedure);
                var definition = Unique(candidates, call?.Procedure) ? candidates[0] : null;
                var projection = definition?.Procedure.Projection;
                var sites = new List<StateSite> { read.Site };
                if (call != null) sites.Add(call.Site);
                bool derived = read.Kind == "NameDerived";
                bool validOrigin = !derived || state.Reads.Any(r => r.Site == read.OriginLookup &&
                    (r.Site.Span.Offset + r.Site.Span.Length <= read.Site.Span.Offset + read.Site.Span.Length) && r.Kind == "GetOrdinal" && r.Key == read.Key &&
                    r.ReaderId == read.ReaderId && r.ExecutionId == read.ExecutionId && r.Reason == null);
                if (derived && validOrigin) sites.Add(read.OriginLookup!);
                string certainty = "Unresolved", reason;
                var anchors = candidates.Select(d => d.At(d.Procedure.Declaration)).ToArray();
                if (call == null || call.InvocationOnly || call.CommandId == null || read.ReaderId != "reader:" + call.Site.Id ||
                    read.Reason != null || !validOrigin)
                    reason = read.Reason ?? "unresolved-reader-provenance";
                else if (read.Kind == "Ordinal")
                {
                    certainty = "Not applicable";
                    reason = "fixed-ordinal";
                }
                else if (definition == null) reason = "incomplete-or-ambiguous-definition";
                else if (read.Kind is not ("GetOrdinal" or "Named" or "NameDerived") || !Simple(read.Key))
                    reason = "unsupported-lookup-name";
                else if (!Projected(projection!))
                {
                    reason = projection!.Gap?.Code ?? "incomplete-projection";
                    if (projection.Span != null) anchors = [definition.At(projection.Span)];
                }
                else
                {
                    var alias = projection!.Columns.SingleOrDefault(c => Names.Equals(c.Name, read.Key));
                    anchors = [definition.At(alias?.Element ?? projection.Span!)];
                    certainty = alias == null ? "Confirmed" : alias.Name == read.Key ? Compatible : "Unresolved";
                    reason = alias == null ? "missing-named-column" : alias.Name == read.Key ? "matched-alias" : "alias-case";
                }
                string? severity = certainty == "Confirmed" ? "Named lookup or linked read fails if reached" :
                    certainty == "Unresolved" ? "Unspecified" : null;
                observations.Add(Make(read.Site, call, read.Kind == "Ordinal" ? null : read.Key, "Named column", certainty, severity, reason, anchors, sites.ToArray()));
            }
            return observations.ToArray();
        }

        RuleObservation Make(StateSite site, ExecutionSnapshot? call, string? member, string kind, string certainty,
            string? severity, string reason, SqlWitness[] sql, StateSite[] application) =>
            new(site, call?.Site.Id, call?.Procedure, member, kind, certainty, severity, reason,
                certainty != "Unresolved" ? null : reason switch
                {
                    "incomplete-or-ambiguous-definition" => "Verify the exact schema-qualified effective definition and its inventory.",
                    "incomplete-execution-state" => "Establish the bound receiver, procedure and completed execution membership.",
                    "uncertain-effective-value" => "Establish a supported input value at this execution.",
                    _ when kind == "Named column" => "Verify the reader origin, exact lookup and complete unique explicit projection.",
                    _ => "Verify the declaration and attached parameter names, directions and ownership at this execution."
                }, sql, application, null, certainty is "Confirmed" or "Potential" ?
                    baseline && certainty == "Confirmed" ? "Existing baseline mismatch" : "Attribution unresolved" : "Not applicable");
    }
}
