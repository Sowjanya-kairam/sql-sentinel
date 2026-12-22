using System.Security.Cryptography;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using System.Text.Json;
using SqlSentinel.Analysis;

internal static class OptionalInputChecks
{
    internal static void Run()
    {
        using var sql = JsonDocument.Parse(File.ReadAllBytes("evidence/implementation/T04/orderflow-contracts.json"));
        using var app = JsonDocument.Parse(File.ReadAllBytes("evidence/implementation/T06/execution-state.json"));
        var old = sql.RootElement.GetProperty("Old").Deserialize<SqlRevision>()!;
        var next = sql.RootElement.GetProperty("New").Deserialize<SqlRevision>()!;
        ExecutionSnapshot Call(string role) => app.RootElement.GetProperty(role).GetProperty("Projects")[0]
            .GetProperty("ExecutionState")[0].Deserialize<MethodState>()!.Executions.Single();
        var before = Call("Old");
        var after = Call("New");
        var filter = after.Parameters!.Value[1];
        const string compatible = "Compatible for this check";
        int passed = 0;
        void Check(bool ok, string label)
        {
            if (!ok) throw new InvalidDataException(label);
            Console.WriteLine("PASS " + label);
            passed++;
        }

        InputCheck Member(string db, ExecutionSnapshot call, string role = "new") =>
            OptionalInputCheck.Evaluate(old, next, db, role, call).Single(c => c.Member == "@CustomerId");
        ExecutionSnapshot WithFilter(AttachedParameter parameter) =>
            after with { Parameters = [after.Parameters.Value[0], parameter] };
        var baseline = OptionalInputCheck.Evaluate(old, next, "old", "old", before);
        Check(baseline is [{ Certainty: compatible, Kind: "Unexpected input" }], "old/old complete input membership");
        var omitted = Member("new", before, "old");
        Check(omitted.Certainty == compatible && omitted.Reason == "explicit-default-permits-omission" &&
            omitted.Sql[1].Span.Line == 3 && omitted.Application.Contains(before.Site), "old/new default and membership evidence");
        var extra = Member("old", after);
        Check(extra.Certainty == "Confirmed" && extra.Severity == "Execution-blocking if reached" &&
            extra.Attribution == "Attribution unresolved" && extra.Change?.Rule == "SP-004" &&
            extra.Sql.Single().Commit == old.Commit && extra.Sql.Single().Span.Line == 1 &&
            extra.Change.NewParameter.Commit == next.Commit && extra.Change.Default.Span.Line == 3 &&
            extra.Application.Any(s => s.Span.Line == 19) && extra.Application.Contains(after.Site),
            "new/old extra Input with both revisions and physical anchors");
        Check(Member("new", after) is { Certainty: compatible, Reason: "supported-supplied-input" }, "new/new known supplied value");
        foreach (var value in new[] { "Null", "Unset", "Unknown", "DbNull" })
        {
            var call = WithFilter(filter with { Value = new(value) });
            Check(Member("new", call).Certainty == (value == "DbNull" ? compatible : "Unresolved"), "optional " + value);
            Check(Member("old", call).Certainty == (value == "DbNull" ? "Confirmed" : "Potential"), "undeclared " + value);
        }
        var duplicate = filter with { Id = "duplicate", Evidence = [new(new(1, 1, 1, 2, 1, 3))] };
        var doubled = after with { Parameters = [filter, duplicate] };
        foreach (var db in new[] { "old", "new" })
        {
            var result = Member(db, doubled);
            Check(result.Certainty == "Unresolved" && result.Application.Contains(duplicate.Evidence[0]) &&
                result.Application.Contains(filter.Evidence[0]), db + " competing attachments preserve both causes");
            foreach (var direction in new[] { "Output", "InputOutput", "Unknown" })
                Check(Member(db, WithFilter(filter with { Direction = new("Constant", direction) })).Certainty ==
                    "Unresolved", db + " direction " + direction);
            Check(OptionalInputCheck.Evaluate(old, next, db, "new", after with { Parameters = null })
                is [{ Certainty: "Unresolved" }], db + " unknown membership");
            var unknownName = WithFilter(filter with { Name = new("Unknown") });
            Check(OptionalInputCheck.Evaluate(old, next, db, "new", unknownName).All(c => c.Certainty == "Unresolved"),
                db + " unknown name cannot prove absence");
        }
        Check(Member("new", WithFilter(filter with { Direction = new("Constant", "ReturnValue") })).Reason ==
            "explicit-default-permits-omission", "return-status parameter excluded from ordinary inputs");
        Check(Member("new", WithFilter(filter with { Name = new("Constant", "@customerid") })).Certainty ==
            "Unresolved", "case-only application member");
        Check(Member("old", after, "old") is { Attribution: "Existing baseline mismatch", Change: null },
            "baseline unexpected input has independent attribution");
        var doc = next.Documents.Single();
        var proc = doc.Procedures.Single();
        SqlRevision Change(params SqlProcedure[] definitions) => next with { Documents = [doc with { Procedures = definitions }] };
        var unsupported = proc.Parameters[1] with { DefaultKind = "UnsupportedExpression", Requirement = "Unresolved" };
        var badDefault = Change(proc with { Parameters = [proc.Parameters[0], unsupported] });
        Check(OptionalInputCheck.Evaluate(old, badDefault, "new", "old", before).Single(c => c.Member == "@CustomerId")
            .Certainty == "Unresolved", "unsupported default prevents optional omission");
        Check(OptionalInputCheck.Evaluate(old, badDefault, "old", "new", after).Single(c => c.Member == "@CustomerId")
            is { Certainty: "Confirmed", Change: null }, "independent extra input despite uncertain history");
        foreach (var invalid in new[] { Change(proc, proc), Change(proc with { Name = "readinvoice" }),
                     next with { InventoryComplete = false } })
            Check(OptionalInputCheck.Evaluate(old, invalid, "new", "old", before) is [{ Certainty: "Unresolved" }],
                "ambiguous, case-only or incomplete effective definition");
        foreach (var invalid in new[] { after with { InvocationOnly = true }, after with { CommandId = null },
                     after with { Procedure = null } })
            Check(OptionalInputCheck.Evaluate(old, next, "new", "new", invalid) is [{ Certainty: "Unresolved" }],
                "missing bound identity or completed snapshot");
        Check(OptionalInputCheck.Evaluate(old, next, "new", "old", before with { CommandType = new("Constant", "Text") })
            is [{ Certainty: "Not applicable" }], "proved text command");
        FeasibilityControls(app.RootElement.GetProperty("New").GetProperty("Projects")[0], Check);
        Console.WriteLine($"{passed} assertions passed");
    }

    // Replay the frozen source fixtures without running their application code.
    private static void FeasibilityControls(JsonElement project, Action<bool, string> check)
    {
        var references = References(project);
        var provider = references.Single(r => Path.GetFileName(r.FilePath) == "Microsoft.Data.SqlClient.dll");
        foreach (string fixture in new[] { "optional-bindings", "duplicate-extra" })
        {
            string directory = Path.Combine("experiments/compatibility/fixtures", fixture, "new");
            var database = ContractChecks.Extract(("sql/db.sql", File.ReadAllBytes(Path.Combine(directory, "db.sql"))));
            var tree = CSharpSyntaxTree.ParseText(File.ReadAllText(Path.Combine(directory, "app.cs")));
            var compilation = CSharpCompilation.Create("Fixture", [tree], references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
            check(!compilation.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error), fixture + " binds");
            var calls = ExecutionRecovery.Inspect(compilation, tree, provider).Single().Executions;
            var findings = calls.SelectMany(c => OptionalInputCheck.Evaluate(database, database, "new", "new", c)).ToArray();
            if (fixture == "optional-bindings")
            {
                var actual = findings.Where(c => string.Equals(c.Member, "@TenantId", StringComparison.OrdinalIgnoreCase));
                check(actual.Select(c => c.Certainty).SequenceEqual(Enumerable.Repeat("Compatible for this check", 3)
                    .Concat(Enumerable.Repeat("Unresolved", 5))), "eight U-003F optional-binding source observations");
            }
            else
            {
                check(findings is [{ Certainty: "Unresolved" } result] && calls.Single().Parameters!.Value
                    .Where(p => p.Name.Data is "@Extra" or "@EXTRA").SelectMany(p => p.Evidence)
                    .All(result.Application.Contains), "U-003F duplicate extra preserves competing sites");
            }
        }
    }

    internal static PortableExecutableReference[] References(JsonElement project) =>
        project.GetProperty("Metadata").EnumerateArray().Select(entry =>
        {
            var file = entry.GetProperty("File");
            var parts = file.GetProperty("Path").GetString()!.Split('/', 2);
            string root = parts[0] switch
            {
                "dotnet" => "/usr/lib/dotnet",
                "packages" => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget/packages"),
                _ => throw new InvalidDataException("Unexpected reference root")
            };
            string path = Path.Combine(root, parts[1]);
            using var stream = File.OpenRead(path);
            if (Convert.ToHexStringLower(SHA256.HashData(stream)) != file.GetProperty("Sha256").GetString())
                throw new InvalidDataException("Fixture metadata digest mismatch");
            return MetadataReference.CreateFromFile(path);
        }).ToArray();
}
