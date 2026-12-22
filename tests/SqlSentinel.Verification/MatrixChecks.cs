using System.Text.Json;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class MatrixChecks
{
    internal static void Run()
    {
        using var sql = JsonDocument.Parse(File.ReadAllBytes("evidence/implementation/T04/orderflow-contracts.json"));
        using var app = JsonDocument.Parse(File.ReadAllBytes("evidence/implementation/T06/execution-state.json"));
        var manifest = app.RootElement.GetProperty("Manifest").Deserialize<Acquisition>()!;
        var oldApp = app.RootElement.GetProperty("Old").Deserialize<BindingResult>()!;
        var newApp = app.RootElement.GetProperty("New").Deserialize<BindingResult>()!;
        var oldSql = sql.RootElement.GetProperty("Old").Deserialize<SqlRevision>()!;
        var newSql = sql.RootElement.GetProperty("New").Deserialize<SqlRevision>()!;
        const string compatible = "Compatible for evaluated checks";
        const string incomplete = "Unresolved/incomplete";
        int passed = 0;
        void Check(bool condition, string scenario)
        {
            if (!condition) throw new InvalidDataException(scenario);
            Console.WriteLine("PASS " + scenario);
            passed++;
        }

        MatrixCell[] Cells(BindingResult? before = null, BindingResult? after = null, SqlRevision? proposed = null) =>
            ReleaseMatrix.Assemble(manifest, before ?? oldApp, after ?? newApp, oldSql, proposed ?? newSql).Cells;
        BindingResult Change(BindingResult side, Func<MethodState, MethodState> edit) =>
            side with { Projects = side.Projects.Select(p => p with { ExecutionState = p.ExecutionState!.Select(edit).ToArray() }).ToArray() };

        var healthy = Cells();
        Check(healthy.Select(c => c.Assessment).SequenceEqual([compatible, compatible, "Confirmed mismatch", compatible]),
            "R01 outcomes reflect the independent pairings");
        Check(healthy.All(c => c.KnownGapCount == 2 && c.Gaps.All(g => g.Scope == "reader" && !g.BlocksInputChecks) &&
            c.Gaps.Select(g => g.Span).Distinct().Count() == 2 && c.ObservedExecutions == 1 && c.EvaluatedExecutions == 1),
            "reader gaps remain distinct and adjacent to the evaluated input checks");

        var lostSql = newSql with
        {
            InventoryComplete = false, Documents = [],
            Gaps = [new("database", "control-unavailable-sql", newSql.Directory, "Supply the selected SQL input.")]
        };
        var partial = Cells(proposed: lostSql);
        Check(new[] { partial[1], partial[3] }.All(c => c.Assessment == incomplete && c.ObservedExecutions == 1 &&
            c.EvaluatedExecutions == 0 && c.Counts == new MatrixCounts(0, 0, 0, 0, 0) &&
            c.Gaps.Any(g => g.Layer == "database" && g.Code == "control-unavailable-sql")),
            "missing database evidence blocks only cells selecting it without inventing check results");
        Check(partial[0].Assessment == compatible && Findings(partial[2]).Single() is
            { Certainty: "Confirmed", Attribution: "Attribution unresolved", Change: null },
            "missing proposed SQL history leaves a selected-old-SQL finding intact");

        var withGap = Change(newApp, method => method with
        {
            Gaps = [.. method.Gaps, new(method.Declaration, "unsupported-control-flow")]
        });
        var mixed = Cells(after: withGap);
        Check(mixed[2] is { Assessment: "Confirmed mismatch", InputCheckCoverageIncomplete: true, Counts.Confirmed: 1 } &&
            mixed[2].Gaps.Any(g => g.BlocksInputChecks), "confirmed mismatch retains precedence alongside a blocking gap");
        Check(mixed[3] is { Assessment: incomplete, Counts.Compatible: 2, Counts.Unresolved: 0 } &&
            mixed[3].Gaps.Any(g => g.BlocksInputChecks), "two compatible checks cannot erase an independent blocking gap");

        var noSites = Cells(after: Change(newApp, method => method with { Executions = [], Reads = [], Gaps = [] }));
        Check(noSites[2] is { Assessment: "No applicable evidence", ObservedExecutions: 0, EvaluatedExecutions: 0 },
            "verified zero executions has no applicable evidence");
        var text = Cells(after: Change(newApp, method => method with
        {
            Executions = [method.Executions.Single() with { CommandType = new("Constant", "Text") }]
        }));
        Check(text[2] is { Assessment: "No applicable evidence", ObservedExecutions: 1, EvaluatedExecutions: 0, Counts.NotApplicable: 1 },
            "proved inapplicability is separate from a compatible result");
        var uncertainValue = Change(newApp, method =>
        {
            var call = method.Executions.Single();
            var parameters = call.Parameters!.Value;
            return method with { Executions = [call with { Parameters = [parameters[0], parameters[1] with { Value = new("Unknown") }] }] };
        });
        var uncertain = Cells(after: uncertainValue);
        Check(uncertain[2] is { Assessment: "Potential mismatch", Counts.Potential: 1 } &&
            uncertain[3] is { Assessment: incomplete, Counts.Unresolved: 1, Counts.Compatible: 1 },
            "value uncertainty preserves potential and unresolved outcomes independently");

        var unchangedManifest = manifest with { New = manifest.Old with { Role = "new" } };
        // The R01 host pins app and DB to a revision per release. Use the same old selection for both roles in this control.
        var unchanged = ReleaseMatrix.Assemble(unchangedManifest, oldApp,
            oldApp with { Role = "new" },
            oldSql, oldSql with { Role = "new" }).Cells;
        Check(unchanged.Select(c => c.Slot).Distinct().Count() == 4 && unchanged.All(c =>
            c.Database.Commit == oldSql.Commit && c.Application.Commit == oldApp.Commit && c.Assessment == compatible),
            "identical commits still occupy four independently labeled slots");

        var baselineMismatch = Change(oldApp, method => method with
        {
            Executions = [method.Executions.Single() with
            {
                Parameters = [.. method.Executions.Single().Parameters!.Value,
                    new("control-extra", new("Constant", "@Control"), new("Constant", "Input"), new("Constant"), [])]
            }]
        });
        Check(Findings(Cells(before: baselineMismatch)[0]).Single() is
            { Certainty: "Confirmed", Attribution: "Existing baseline mismatch", Change: null },
            "confirmed baseline exposure retains its distinct attribution");

        Console.WriteLine($"{passed} assertions passed");
    }

    private static IEnumerable<InputCheck> Findings(MatrixCell cell) => cell.Documents.SelectMany(d => d.Methods)
        .SelectMany(m => m.Executions).SelectMany(e => e.Checks);
}
