using System.Text;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class ReportChecks
{
    internal static async Task Run(string repository, string output)
    {
        const string marker = "T09_SYNTHETIC_SECRET_91A";
        const string privatePath = "/T09_SYNTHETIC_PRIVATE_529/config";
        var profile = TrustedProfile.Load();
        var old = new Selection(profile.Revisions["old"].Commit, TrustedProfile.App, TrustedProfile.Target,
            "sql/procedures/", TrustedProfile.Solution);
        var proposed = old with { Selector = profile.Revisions["new"].Commit };

        var canonical = CanonicalJson.Encode(new Dictionary<string, object> { ["é"] = "<非>\n\t\"\\", ["Z"] = -17 });
        if (Encoding.UTF8.GetString(canonical) != "{\"Z\":-17,\"é\":\"<非>\\u000a\\u0009\\\"\\\\\"}")
            throw new InvalidDataException("Canonical Unicode, escapes, keys or integer formatting differ.");
        Console.WriteLine("PASS canonical ordering, Unicode and escapes");

        foreach (bool missingSql in new[] { false, true })
        {
            var selection = missingSql ? proposed with { Procedures = "sql/missing-procedures/" } : proposed;
            using var session = SnapshotReader.Acquire(repository, "orderflow-r01", old, selection);
            var (matrix, left, right) = await ReleaseMatrix.RunWithBinding(session, default);
            var expected = R01Report.Encode(session.Manifest, matrix, left, right);
            var injected = matrix with
            {
                OldSql = matrix.OldSql with { Documents = matrix.OldSql.Documents.Select(document => document with
                {
                    Procedures = document.Procedures.Select(procedure => procedure with
                    {
                        Parameters = procedure.Parameters.Select(parameter => parameter with { DefaultSql = marker }).ToArray()
                    }).ToArray()
                }).ToArray() },
                Cells = matrix.Cells.Select(cell => cell with { Documents = cell.Documents.Select(document => document with
                {
                    Methods = document.Methods.Select(method => method with
                    {
                        Executions = method.Executions.Select(execution => execution with
                        {
                            Snapshot = execution.Snapshot with { Text = new StateFact("Constant", marker, "string") }
                        }).ToArray()
                    }).ToArray()
                }).ToArray() }).ToArray()
            };
            var diagnostic = right with
            {
                WorkspaceDiagnostics = [privatePath + " " + marker],
                Servicing = right.Servicing! with { OriginalUtf8 = marker, EffectiveUtf8 = privatePath }
            };
            if (!expected.SequenceEqual(R01Report.Encode(session.Manifest, injected, left, diagnostic)))
                throw new InvalidDataException("A raw diagnostic, private path, SDK body or literal affected the report.");
            Console.WriteLine("PASS excluded synthetic sensitive fields with " + (missingSql ? "missing proposed SQL" : "complete inputs"));

            if (missingSql)
            {
                string path = R01Report.ValidateDestination(repository, Path.Combine(output, "missing-proposed-sql.json"));
                if (await R01Report.Run(session, path, default) != 1 || !expected.SequenceEqual(File.ReadAllBytes(path)))
                    throw new InvalidDataException("Incomplete report did not retain the deterministic partial result.");
                Console.WriteLine("PASS incomplete report retained with exit 1");
            }
        }
    }
}
