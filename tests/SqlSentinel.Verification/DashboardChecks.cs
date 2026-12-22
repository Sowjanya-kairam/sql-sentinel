using System.Text;
using System.Text.Json;
using Microsoft.CodeAnalysis.Text;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class DashboardChecks
{
    internal static async Task Run(string repository, string output)
    {
        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidDataException(message);
        }

        const string secret = "T15_SYNTHETIC_SECRET_774";
        const string markup = "<script>alert(1)</script>";
        string cs = $$"""
            class Example
            {
                string Run<T>() => $"{{markup}} {{secret}} {9}";
                string Flag() => "{{secret}}"; // {{secret}}
            }
            """;
        string sql = $$"""
            /* {{secret}} */
            SELECT N'{{markup}} {{secret}}', 'plain', 234567, -12.34, 8e4, 0x7AB9, $21.2, NULL;
            -- {{secret}}
            """;
        foreach (var (raw, isSql, structural, markers) in new[]
        {
            (cs, false, "Run<T>", new[] { secret, markup, "{9}" }),
            (sql, true, "SELECT", new[] { secret, markup, "plain", "234567", "12.34", "8e4", "7AB9", "21.2" })
        })
        {
            var source = SourceText.From(raw);
            var range = Anchor.From(source, new(0, source.Length));
            var excerpt = DashboardEvidence.Excerpt(source, range, DashboardEvidence.Hidden(source, sql: isSql));
            Require(excerpt.Contains(structural) && excerpt.Contains("[redacted]") && markers.All(marker => !excerpt.Contains(marker)),
                "A synthetic scalar or comment survived excerpt redaction: " + excerpt);
            Require(DashboardEvidence.ValidRange(source, range) &&
                !DashboardEvidence.ValidRange(source, range with { EndColumn = range.EndColumn + 1 }) &&
                !DashboardEvidence.ValidRange(source, range with { Offset = int.MaxValue }), "Invalid source range accepted.");
        }
        var utf16 = SourceText.From("a😀\r\nb");
        Require(!DashboardEvidence.ValidRange(utf16, Anchor.From(utf16, new(2, 1))) &&
            !DashboardEvidence.ValidRange(utf16, Anchor.From(utf16, new(4, 1))), "Accepted split surrogate or CRLF.");
        Console.WriteLine("PASS bounded source ranges and C#/SQL literal, interpolation and comment redaction");

        var profile = TrustedProfile.Load();
        var old = new Selection(profile.Revisions["old"].Commit, TrustedProfile.App, TrustedProfile.Target,
            "sql/procedures/", TrustedProfile.Solution);
        var proposed = old with { Selector = profile.Revisions["new"].Commit, Procedures = "sql/missing-procedures/" };
        using var session = SnapshotReader.Acquire(repository, TrustedProfile.R01Key, old, proposed);
        string json = Path.Combine(output, "missing-proposed-sql.json");
        string html = Path.Combine(output, "missing-proposed-sql.html");
        Require(await DashboardReport.Run(session, json, html, default) == 1, "Missing SQL did not retain a partial report.");
        Console.WriteLine("PASS production export retains supported pairing with unavailable proposed SQL");

        var pair = await RulePair.Run(session, "new", "old", "T05.1", default);
        var document = pair.Documents.Single(item => item.Methods.Any(method => method.Checks.Any(check => check.Certainty == "Confirmed")));
        var finding = document.Methods.SelectMany(method => method.Checks).First(check => check.Certainty == "Confirmed");
        var sources = new DashboardEvidence(session, profile);
        var rangeToCheck = finding.Application[0].Span;
        var verified = sources.Resolve("C# application", "new", pair.Application.Commit, document.Source, rangeToCheck);
        Require(verified.Verification == "Verified" &&
            sources.Resolve("C# application", "new", pair.Application.Commit, document.Source,
                rangeToCheck with { EndLine = -1 }).Verification != "Verified" &&
            sources.Resolve("C# application", "new", pair.BaselineApplication.Commit, document.Source, rangeToCheck)
                .Verification != "Verified", "Wrong range or revision verified.");

        var mixed = pair with { Documents = [document with
        {
            Methods = document.Methods.Select(method => method with
            {
                State = method.State with
                {
                    Gaps = [new(method.State.Declaration, "unsupported-control-flow")]
                }
            }).ToArray()
        }] };
        var mixedCell = DashboardReport.BuildCell("App-first", mixed, sources, []);
        Require(mixedCell.Assessment == "Confirmed mismatch" && mixedCell.CoverageIncomplete && mixedCell.GapIds.Length > 0,
            "A coverage gap hid the confirmed result or the result hid the gap.");
        var empty = DashboardReport.BuildCell("App-first", pair with { Documents = [] }, sources, []);
        Require(empty.Assessment == "No applicable evidence" && !empty.CoverageIncomplete &&
            DashboardReport.Guidance(empty).Guidance.Contains("Establish the inventory"), "Zero sites implied compatibility.");
        Console.WriteLine("PASS confirmed-plus-gap precedence and zero applicable sites");

        string file = Path.Combine(session.DirectoryPath, "new", document.Source.Path);
        string unavailable = file + ".saved";
        File.Move(file, unavailable);
        var missingSource = new DashboardEvidence(session, profile);
        Require(missingSource.Resolve("C# application", "new", pair.Application.Commit, document.Source, rangeToCheck)
            .Verification != "Verified" && missingSource.Excerpts.Count == 0, "Missing source rendered an excerpt.");
        byte[] changed = File.ReadAllBytes(unavailable);
        changed[0] ^= 1;
        File.WriteAllBytes(file, changed);
        var changedSource = new DashboardEvidence(session, profile);
        try
        {
            DashboardReport.BuildCell("App-first", pair, changedSource, []);
            throw new InvalidOperationException("A changed source supported an emitted cell.");
        }
        catch (InvalidDataException)
        {
            Require(!changedSource.Excerpts.Keys.Any(anchor => anchor.Path == document.Source.Path),
                "Changed source rendered an excerpt.");
        }
        Console.WriteLine("PASS unavailable source, wrong revisions and invalid ranges withhold excerpts; same-size mutation blocks the confirmed cell");

        using var parsed = JsonDocument.Parse(File.ReadAllBytes(json));
        var core = parsed.RootElement.GetProperty("Core").Deserialize<DashboardCore>()!;
        foreach (var template in new[] { core, core with { Status = "Completed for scoped checks" } })
        {
            var cell = template.Cells.Single(item => item.Findings.Any(check => check.Certainty == "Confirmed"));
            var check = cell.Findings.First(check => check.Certainty == "Confirmed");
            var appAnchor = check.Evidence.First(anchor => anchor.Layer == "C# application");
            var injected = appAnchor with { Path = "src/&" + markup };
            var escaped = check with { Reason = markup, Evidence = [injected] };
            var replacement = cell with { Findings = [escaped] };
            var isolated = template with { Cells = template.Cells.Select(item => item == cell ? replacement : item).ToArray(), Gaps = [],
                Replay = template.Replay + " " + markup };
            isolated = isolated with { Cells = isolated.Cells.Select(item => item with { GapIds = [] }).ToArray() };
            var htmlText = Encoding.UTF8.GetString(DashboardHtml.Render(isolated, "digest",
                new Dictionary<DashboardAnchor, string> { [injected] = "Run<T>()" }));
            Require(!htmlText.Contains(markup) && htmlText.Contains("src/&amp;&lt;script&gt;") &&
                htmlText.Contains("Run&lt;T&gt;()") && htmlText.Contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                "HTML contained executable markup or lost the encoded data.");
        }
        Console.WriteLine("PASS markup is inert in excerpt, path, diagnostic and replay fields for completed and partial views");
    }
}
