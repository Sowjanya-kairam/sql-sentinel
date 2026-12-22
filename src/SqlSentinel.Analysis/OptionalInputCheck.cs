namespace SqlSentinel.Analysis;

public sealed record SqlWitness(string? Commit, SourceFile Source, Anchor Span);
public sealed record OptionalAddition(string Rule, string Procedure, string Member, SqlWitness OldProcedure,
    SqlWitness NewParameter, SqlWitness Default);
public sealed record InputCheck(string Kind, string? Member, string Certainty, string? Severity,
    string Attribution, string Reason, SqlWitness[] Sql, StateSite[] Application, OptionalAddition? Change);

// One execution and one selected SQL revision. The other SQL revision supplies historical evidence only.
public static class OptionalInputCheck
{
    internal sealed record Definition(SqlRevision Revision, SourceFile File, SqlProcedure Procedure)
    {
        public SqlWitness At(Anchor span) => new(Revision.Commit, File, span);
    }

    private static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;
    private const string Compatible = "Compatible for this check";

    internal static Definition[] Candidates(SqlRevision revision, string? identity) =>
        revision.Documents.SelectMany(d => d.Procedures.Where(p =>
            Names.Equals(p.Schema + "." + p.Name, identity)).Select(p => new Definition(revision, d.Source, p))).ToArray();

    internal static bool Unique(Definition[] candidates, string? identity) =>
        candidates is [var d] && d.Revision.InventoryComplete && d.Procedure.DefinitionStatus == "Unique" &&
        d.Procedure.Schema + "." + d.Procedure.Name == identity;

    internal static bool Optional(SqlParameter p) => p.Requirement == "Optional" && p.Modifier == "None" &&
        !p.Output && !p.Varying && p.Gaps.Length == 0 && p.DefaultKind is "ExplicitNull" or "Literal" && p.DefaultSpan != null;

    private static bool KnownName(AttachedParameter p) =>
        p.Name is { Kind: "Constant", Data: { Length: > 1 } name } && name[0] == '@' &&
        (name[1] == '_' || char.IsAsciiLetter(name[1])) && name.Skip(1).All(c => c == '_' || char.IsAsciiLetterOrDigit(c));

    public static InputCheck[] Evaluate(SqlRevision oldSql, SqlRevision newSql, string databaseRole,
        string applicationRole, ExecutionSnapshot call) =>
        Evaluate(oldSql, newSql, databaseRole, applicationRole, call, includeRequired: false);

    internal static InputCheck[] Evaluate(SqlRevision oldSql, SqlRevision newSql, string databaseRole,
        string applicationRole, ExecutionSnapshot call, bool includeRequired, IEnumerable<string>? removedMembers = null)
    {
        if (databaseRole is not ("old" or "new") || applicationRole is not ("old" or "new"))
            throw new ArgumentException("Select old or new revision roles.");
        bool baseline = databaseRole == "old" && applicationRole == "old";
        var old = Candidates(oldSql, call.Procedure);
        var next = Candidates(newSql, call.Procedure);
        var selected = databaseRole == "old" ? old : next;
        var enclosing = selected.Select(d => d.At(d.Procedure.Declaration)).ToArray();
        var causal = call.Evidence.Append(call.Site).Distinct().ToArray();
        var results = new List<InputCheck>();

        void Add(string kind, string? member, string certainty, string reason, SqlWitness[] sql,
            IEnumerable<AttachedParameter>? inputs = null, OptionalAddition? change = null)
        {
            var sites = causal.Concat((inputs ?? []).SelectMany(p => p.Evidence)).Distinct().ToArray();
            var severity = certainty switch { "Confirmed" or "Potential" => "Execution-blocking if reached",
                "Unresolved" => "Unspecified", _ => null };
            var attribution = certainty is "Confirmed" or "Potential"
                ? baseline && certainty == "Confirmed" ? "Existing baseline mismatch" : "Attribution unresolved"
                : "Not applicable";
            results.Add(new(kind, member, certainty, severity, attribution, reason, sql, sites, baseline ? null : change));
        }

        if (call.CommandType is { Kind: "Constant", Data: "Text" })
            Add("Input membership", null, "Not applicable", "text-command", []);
        else if (call.InvocationOnly || call.CommandId == null || call.Procedure == null ||
                 call.CommandType is not { Kind: "Constant", Data: "StoredProcedure" } || call.Parameters == null)
            Add("Input membership", null, "Unresolved", "incomplete-execution-state", enclosing);
        else if (!Unique(selected, call.Procedure))
            Add("Input membership", null, "Unresolved", "incomplete-or-ambiguous-definition", enclosing);
        else
        {
            var definition = selected[0];
            var declarations = definition.Procedure.Parameters;
            var active = call.Parameters.Value.Where(p => p.Direction is not { Kind: "Constant", Data: "ReturnValue" }).ToArray();
            var unknown = active.Where(p => !KnownName(p)).ToArray();
            if (unknown.Length != 0)
                Add("Unexpected input", null, "Unresolved", "unknown-attachment-name", enclosing, unknown);
            var subjects = declarations.Where(p => includeRequired || p.Requirement != "Required").Select(p => p.Name)
                .Concat(removedMembers ?? []).Concat(active.Where(KnownName).Select(p => p.Name.Data!)).Distinct(Names).Order(StringComparer.Ordinal);
            bool completeMembership = unknown.Length == 0;
            foreach (var name in subjects)
            {
                var sql = declarations.Where(p => Names.Equals(p.Name, name)).ToArray();
                var matches = active.Where(p => KnownName(p) && Names.Equals(p.Name.Data, name)).ToArray();
                var anchors = sql.Select(p => definition.At(p.Declaration)).ToArray();
                var kind = sql.Length == 0 ? "Unexpected input" : "Optional input";
                bool ambiguous = sql.Length > 1 || sql.Any(p => p.Name != name) ||
                    matches.Length > 1 || matches.Any(p => p.Name.Data != name ||
                        p.Direction is not { Kind: "Constant", Data: "Input" });
                if (ambiguous || unknown.Length > 0)
                {
                    completeMembership = false;
                    if (includeRequired)
                    {
                        if (sql.Length == 0 && matches.Length == 0)
                            Add("Unexpected input", name, "Unresolved", "unknown-attachment-name", enclosing, unknown);
                        foreach (var declaration in sql)
                            Add(declaration.Requirement == "Optional" ? "Optional input" : "Required input",
                                declaration.Name, "Unresolved", "ambiguous-name-direction-or-ownership",
                                anchors, matches.Concat(unknown));
                        foreach (var match in matches)
                            Add("Unexpected input", match.Name.Data, "Unresolved", "ambiguous-name-direction-or-ownership",
                                anchors.Length == 0 ? enclosing : anchors, matches.Concat(unknown));
                    }
                    else
                        Add("Input membership", name, "Unresolved", "ambiguous-name-direction-or-ownership",
                            anchors.Length == 0 ? enclosing : anchors, matches.Concat(unknown));
                    continue;
                }

                bool usable = matches is [var input] && input.Value.Kind is "Constant" or "DbNull";
                if (sql is [{ Requirement: "Required" }])
                {
                    if (includeRequired)
                    {
                        bool missing = matches.Length == 0;
                        Add("Required input", name, missing ? "Confirmed" : usable ? Compatible : "Unresolved",
                            missing ? "required-input-absent" : usable ? "supported-supplied-input" : "uncertain-effective-value",
                            anchors, matches);
                    }
                    continue;
                }
                OptionalAddition? history = null;
                if (!includeRequired && Unique(old, call.Procedure) && Unique(next, call.Procedure) &&
                    !old[0].Procedure.Parameters.Any(p => Names.Equals(p.Name, name)) &&
                    next[0].Procedure.Parameters.Where(p => Names.Equals(p.Name, name)).ToArray() is [var added] &&
                    added.Name == name && Optional(added))
                    history = new("SP-004", call.Procedure, name, old[0].At(old[0].Procedure.Declaration),
                        next[0].At(added.Declaration), next[0].At(added.DefaultSpan!));
                if (sql.Length == 0 && matches.Length == 0)
                    Add(kind, name, Compatible, "removed-input-omitted", enclosing, active);
                else if (sql.Length == 0)
                {
                    completeMembership = false;
                    Add(kind, name, usable ? "Confirmed" : "Potential",
                        usable ? "undeclared-attached-input" : "undeclared-input-uncertain-effective-value",
                        enclosing, matches, history);
                }
                else if (!Optional(sql[0]))
                    Add(kind, name, "Unresolved", "unsupported-parameter-declaration", anchors, matches);
                else
                    Add(kind, name, matches.Length == 0 || usable ? Compatible : "Unresolved",
                        matches.Length == 0 ? "explicit-default-permits-omission" : usable ? "supported-supplied-input" : "uncertain-effective-value",
                        [.. anchors, definition.At(sql[0].DefaultSpan!)], matches, history);
            }
            if (completeMembership)
                Add("Unexpected input", null, Compatible, "all-attached-names-declared", enclosing, active);
        }
        return results.ToArray();
    }
}
