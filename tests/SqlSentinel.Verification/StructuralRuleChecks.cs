using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using SqlSentinel.Analysis;

internal static class StructuralRuleChecks
{
    private const string Compatible = "Compatible for this check";
    private sealed record Side(string Role, string Source, string Database, SqlRevision Sql, MethodState[] Methods);

    internal static void Run(bool matrixEvidence = false)
    {
        using var inputs = JsonDocument.Parse(File.ReadAllBytes("evidence/implementation/T06/execution-state.json"));
        var references = OptionalInputChecks.References(inputs.RootElement.GetProperty("New").GetProperty("Projects")[0]);
        var provider = references.Single(r => Path.GetFileName(r.FilePath) == "Microsoft.Data.SqlClient.dll");
        const string root = "experiments/compatibility";
        using var oracle = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root, "expectations.json")));
        string[] fixtures = ["opaque", "baseline", "repeated-sites", "uncoordinated", "unrelated-site", "baseline-unknown",
            "unchanged", "ambiguous", "value-states", "removed-null", "optional-bindings", "column-unused", "wildcard",
            "invalidated-reader", "fixed-index", "name-derived", "two-reader-mixed", "invocation-only", "incoming-ownership",
            "no-sites", "mixed-method-gap", "mixed-mismatch-gap", "alias-case", "different-schema", "duplicate-extra"];
        int passed = 0;
        void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidDataException(label);
            passed++;
        }

        MethodState[] Recover(string source)
        {
            var tree = CSharpSyntaxTree.ParseText(source, path: "app.cs");
            var compilation = CSharpCompilation.Create("Fixture", [tree], references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
            Check(!compilation.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error), "fixed-reference binding");
            return ExecutionRecovery.Inspect(compilation, tree, provider, fourRules: true);
        }

        foreach (var name in fixtures)
        {
            var expected = oracle.RootElement.EnumerateArray().Single(f => f.GetProperty("name").GetString() == name);
            Side Load(string role)
            {
                var folder = Path.Combine(root, "fixtures", name, role);
                var source = File.ReadAllText(Path.Combine(folder, "app.cs"));
                var bytes = File.ReadAllBytes(Path.Combine(folder, "db.sql"));
                var sql = ContractChecks.Extract(("db.sql", bytes)) with { Role = role, Commit = name + "/db/" + role };
                return new(role, source, File.ReadAllText(Path.Combine(folder, "db.sql")), sql, Recover(source));
            }
            var old = Load("old");
            var next = Load("new");
            var changes = StructuralRules.Compare(old.Sql, next.Sql);
            Check(changes.Select(c => c.Rule + ":" + c.Member).Order(StringComparer.Ordinal)
                .SequenceEqual(expected.GetProperty("changes").EnumerateArray().Select(e => e.GetString()).Order(StringComparer.Ordinal)),
                name + " historical changes");
            int cell = 0;
            foreach (var app in new[] { old, next })
            foreach (var db in new[] { old, next })
            {
                string pairing = app.Role + "/" + db.Role;
                var checks = app.Methods.SelectMany(m => StructuralRules.Evaluate(old.Sql, next.Sql, db.Role, app.Role, m,
                    app.Source == old.Source ? old.Methods.Single(previous => previous.Method == m.Method &&
                        previous.Declaration == m.Declaration) : null, changes)).ToArray();
                var actual = checks.Select(c => Token(c)).Order(StringComparer.Ordinal).ToArray();
                var wanted = expected.GetProperty("cells")[cell++].EnumerateArray().Select(e => e.GetString()).Order(StringComparer.Ordinal);
                if (name == "no-sites")
                    Check(checks.Length == 0 && app.Methods.Length == 0, "verified zero sites");
                else
                    Check(actual.SequenceEqual(wanted), $"{name} {pairing} expected [{string.Join(" ", wanted)}] actual [{string.Join(" ", actual)}]");
                foreach (var check in checks)
                {
                    Check(check.Application.Contains(check.Site) && check.Application.All(s => Valid(s.Span, app.Source)) &&
                        check.Sql.All(s => s.Commit == db.Sql.Commit && s.Source.Path == "db.sql" && Valid(s.Span, db.Database)),
                        name + " selected source evidence");
                    Check(check.Certainty != "Unresolved" || check.MissingEvidence != null, name + " scoped missing evidence");
                    if (check.Certainty is "Confirmed" or "Potential")
                        Check(check.Sql.Length > 0 && check.Severity == (check.Kind == "Named column" ?
                            "Named lookup or linked read fails if reached" : "Execution-blocking if reached"), name + " impact");
                }
                foreach (var attribute in expected.GetProperty("attribution").EnumerateObject())
                {
                    var fields = attribute.Name.Split(':');
                    if (fields[0] != pairing) continue;
                    var match = checks.Single(c => c.Certainty == "Confirmed" && Kind(c) == fields[1] && c.Member == fields[2]);
                    string status = attribute.Value.GetString() switch {
                        "PreExisting" => "Persisting mismatch", "Introduced" => "Newly introduced mismatch",
                        "Unresolved" => "Attribution unresolved", _ => throw new InvalidDataException() };
                    Check(match.Attribution == status && (status == "Attribution unresolved" ? match.BaselineSql.Length == 0 :
                        match.BaselineSql.Length > 0 && match.BaselineSql.All(s => s.Commit == old.Sql.Commit)), name + " attribution");
                }
                if (expected.TryGetProperty("anchors", out var anchors))
                    foreach (var anchor in anchors.EnumerateArray().Where(a => a.GetProperty("pair").GetString() == pairing))
                    {
                        bool Matches(Anchor span, string source, string key, string index)
                        {
                            var target = anchor.GetProperty(key).GetString()!;
                            int offset = -1;
                            for (int i = 0; i < anchor.GetProperty(index).GetInt32(); i++)
                                offset = source.IndexOf(target, offset + 1, StringComparison.Ordinal);
                            return offset == span.Offset && target.Length == span.Length;
                        }
                        Check(checks.Count(c => c.Certainty == "Confirmed" && c.Member == anchor.GetProperty("member").GetString() &&
                            Kind(c) == anchor.GetProperty("check").GetString() && Matches(c.Site.Span, app.Source, "cs", "occurrence") &&
                            c.Sql.Any(s => Matches(s.Span, db.Database, "sql", "sqlOccurrence"))) == 1, name + " exact occurrence");
                    }

                if (name is "mixed-method-gap" or "mixed-mismatch-gap")
                    Check(app.Methods.SelectMany(m => m.Gaps).Any(g => g.Site.Span.Line == 16 && g.Reason == "outside-sequential-path"),
                        name + " separate uncovered mutation");
                if (name == "baseline")
                    Check(checks.Single(c => c.Member == "@Id") is { Certainty: "Confirmed", Change: null } mismatch &&
                        mismatch.Attribution == (pairing == "old/old" ? "Existing baseline mismatch" : "Persisting mismatch"),
                        "R06 persists independently of optional addition");
                if (name == "name-derived")
                    Check(checks.Single(c => c.Site.Span.Line == 14).Application.Select(s => s.Span.Line)
                        .Order().SequenceEqual([12, 13, 14]), "stored ordinal retains producing execution and lookup");
                if (name == "value-states")
                    Check(checks.Where(c => c.Kind == "Required input").Select(c => (c.Site.Span.Line, c.Certainty))
                        .SequenceEqual([(12, "Unresolved"), (15, Compatible), (18, "Unresolved"), (21, "Unresolved")]),
                        "per-occurrence supply and value states");
                if (matrixEvidence)
                    Console.WriteLine(JsonSerializer.Serialize(new { Scenario = name, Application = name + "/app/" + app.Role,
                        Database = db.Sql.Commit, Pair = pairing, app.Methods, Checks = checks }));
            }
            Console.WriteLine("PASS " + name + " four selected pairings");
        }

        const string source = """
            using Microsoft.Data.SqlClient;
            using System.Data;
            class Readers {
                static int Run() {
                    var c = new SqlCommand("billing.ReadInvoice") { CommandType = CommandType.StoredProcedure };
                    var a = c.ExecuteReader();
                    var b = c.ExecuteReader();
                    var ordinal = a.GetOrdinal("Id");
                    return b.Read() ? b.GetInt32(ordinal) : 0;
                }
            }
            """;
        var sqlControl = ContractChecks.Extract(("db.sql", "CREATE PROCEDURE billing.ReadInvoice AS SELECT 1 AS Id;"u8.ToArray()));
        foreach (var returnExpression in new[] { "b.GetInt32(ordinal)", "b.GetInt32(b.GetOrdinal(\"Id\"))" })
        {
            var method = Recover(source.Replace("b.GetInt32(ordinal)", returnExpression)).Single();
            var getter = StructuralRules.Evaluate(sqlControl, sqlControl, "new", "old", method, null, [])
                .Single(c => c.Site.Span.Line == 9 && c.Site.Span.Length == returnExpression.Length);
            Check(getter.Certainty == (returnExpression.Contains("b.GetOrdinal") ? Compatible : "Unresolved"),
                "conditional getter only uses its own reader's ordinal");
        }
        var multiple = source.Replace("static int Run()", """
            sealed record Row(int First, int Second);
                static int Invalidate(SqlDataReader reader) => 0;
                static Row? Run()
            """).Replace("b.GetInt32(ordinal) : 0", "new Row(Invalidate(a), a.GetInt32(ordinal)) : null");
        var escaped = Recover(multiple).Single(m => m.Reads.Length != 0);
        var afterEscape = StructuralRules.Evaluate(sqlControl, sqlControl, "new", "old", escaped, null, []);
        Check(afterEscape.Last(c => c.Kind == "Named column") is { Certainty: "Unresolved", Reason: "opaque-call" },
            "an earlier constructor argument invalidates the stored ordinal's reader");

        if (matrixEvidence)
        {
            // Both invalidated lookups are on the same source line. The columns and readers distinguish them.
            var twoGaps = Recover(source.Replace("return b.Read() ? b.GetInt32(ordinal) : 0;", """
                a.NextResult();
                b.NextResult();
                _ = a["Id"]; _ = b["Id"];
                return 0;
                """)).Single();
            var checks = StructuralRules.Evaluate(sqlControl, sqlControl, "old", "old", twoGaps, null, []);
            var lookups = twoGaps.Reads.Where(r => r.Site.Span.Line == 11).ToArray();
            Console.WriteLine(JsonSerializer.Serialize(new { Scenario = "two-invalidated-readers", Methods = new[] { twoGaps }, Checks = checks }));
            Check(lookups.Length == 2 && lookups[0].Site.Span.Column != lookups[1].Site.Span.Column &&
                checks.Count(c => c.Kind == "Named column" && c.Certainty == "Unresolved" &&
                    lookups.Any(r => r.Site == c.Site) && c.MissingEvidence != null) == 2,
                "two invalidated readers retain distinct, separately located unresolved lookups");
        }

        var oldDefinition = ContractChecks.Extract(("db.sql", "CREATE PROCEDURE billing.ReadInvoice @Removed INT AS SELECT 1 AS Id;"u8.ToArray()));
        var removal = StructuralRules.Compare(oldDefinition, sqlControl);
        var attachments = Recover("""
            using Microsoft.Data.SqlClient;
            using System.Data;
            class Inputs {
                static void Run() {
                    var c = new SqlCommand("billing.ReadInvoice") { CommandType = CommandType.StoredProcedure };
                    c.Parameters.AddWithValue("@Other", 3);
                    c.ExecuteNonQuery();
                }
            }
            """).Single();
        var independent = StructuralRules.Evaluate(oldDefinition, sqlControl, "new", "old", attachments, attachments, removal);
        Check(independent.Length == 2 && independent.Single(c => c.Member == "@Removed") is
            { Certainty: Compatible, Change.Rule: "SP-002" } && independent.Single(c => c.Member == "@Other") is
            { Certainty: "Confirmed", Attribution: "Persisting mismatch", Change: null },
            "a separate extra input preserves the supported removal omission");
        Console.WriteLine($"{passed} rule assertions passed");
    }

    private static bool Valid(Anchor span, string text)
    {
        if (span.Offset < 0 || span.Length < 1 || span.Offset > text.Length - span.Length) return false;
        var source = Microsoft.CodeAnalysis.Text.SourceText.From(text);
        return Anchor.From(source, new(span.Offset, span.Length)) == span;
    }

    private static string Kind(RuleObservation check) => check.Kind switch {
        "Required input" => "Required", "Unexpected input" => "Unexpected", "Optional input" => "Optional",
        "Named column" => "Named", "Input membership" when check.Reason == "incomplete-or-ambiguous-definition" => "Identity",
        "Input membership" => "Execution", _ => throw new InvalidDataException(check.Kind) };

    private static string Token(RuleObservation check)
    {
        string prefix = check.Certainty switch { Compatible => "C", "Confirmed" => "M", "Potential" => "P",
            "Unresolved" => "U", "Not applicable" => "N", _ => throw new InvalidDataException(check.Certainty) };
        return prefix + ":" + Kind(check) + (check.Member == null || check.Reason == "fixed-ordinal" ? "" : ":" + check.Member);
    }
}
