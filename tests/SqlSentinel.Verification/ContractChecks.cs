using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class ContractChecks
{
    private const string ProcedurePath = "sql/procedures/billing.ReadInvoice.sql";

    internal static void OrderFlow(byte[] output, JsonElement pins, Func<string, string, byte[]> readBlob,
        Action<bool, string> check)
    {
        using var json = JsonDocument.Parse(output);
        var report = json.RootElement;
        check(report.GetProperty("RepositoryKey").GetString() == "orderflow-r01" &&
            report.GetProperty("ObjectFormat").GetString() == "sha1" &&
            report.GetProperty("Parser").GetString() == "ScriptDom 180.154.0 / TSql180Parser / initialQuotedIdentifiers=true",
            "R01 repository, object format and parser identity");
        foreach (string role in new[] { "old", "new" })
        {
            bool old = role == "old";
            var side = report.GetProperty(old ? "Old" : "New").Deserialize<SqlRevision>()!;
            var expected = pins.GetProperty(role);
            string commit = expected.GetProperty("commit").GetString()!;
            var identity = expected.GetProperty("files").GetProperty(ProcedurePath);
            byte[] bytes = readBlob(commit, ProcedurePath);
            var document = side.Documents.Single();
            check(side.Role == role && side.Commit == commit && side.Tree == expected.GetProperty("tree").GetString() &&
                side.Directory == "sql/procedures/" && side.InventoryComplete && !side.HasUnresolved &&
                document.Encoding == "UTF-8" && document.BomLength == 0 && document.Source.Path == ProcedurePath &&
                document.Source.Mode == identity.GetProperty("mode").GetString() &&
                document.Source.Blob == identity.GetProperty("blob").GetString() &&
                document.Source.Sha256 == identity.GetProperty("sha256").GetString() &&
                document.Source.Sha256 == Digest(bytes) && document.Source.Length == bytes.Length,
                role + " commit, tree, selected path, encoding, mode, blob and raw digest");
            string text = Encoding.UTF8.GetString(bytes);
            var proc = document.Procedures.Single();
            check(proc.Form == "CREATE" && proc.Schema == "billing" && proc.Name == "ReadInvoice" &&
                proc.NameSql == "billing.ReadInvoice" && proc.DefinitionStatus == "Unique", role + " qualified effective definition");
            At(text, proc.Declaration, 0, text.TrimEnd('\n', '\r').Length, check, role + " enclosing procedure");
            Label(text, proc.NameSpan, "billing.ReadInvoice", check, role + " qualified name");
            At(text, proc.SchemaSpan!, 17, 7, check, role + " schema token");
            Label(text, proc.ProcedureNameSpan, "ReadInvoice", check, role + " procedure name token");
            check(proc.Parameters.Length == (old ? 1 : 2), role + " parameter count");
            Parameter(proc.Parameters[0], 1, "@InvoiceId int", "@InvoiceId", false);
            if (!old)
                Parameter(proc.Parameters[1], 2, "@CustomerId int = NULL", "@CustomerId", true);
            check(proc.Projection.Status == "Extracted" && proc.Projection.Columns.Select(c => c.Name)
                .SequenceEqual(new[] { "InvoiceId", "CustomerId" }), role + " explicit projection in source order");
            string select = old
                ? """
                  SELECT InvoiceId AS InvoiceId, CustomerId AS CustomerId
                      FROM billing.Invoices
                      WHERE InvoiceId = @InvoiceId;
                  """
                : """
                  SELECT InvoiceId AS InvoiceId, CustomerId AS CustomerId
                      FROM billing.Invoices
                      WHERE InvoiceId = @InvoiceId
                        AND (@CustomerId IS NULL OR CustomerId = @CustomerId);
                  """;
            Label(text, proc.Projection.Span!, select, check, role + " SELECT statement");
            foreach (var (column, i) in proc.Projection.Columns.Select((c, index) => (c, index)))
            {
                string label = i == 0 ? "InvoiceId" : "CustomerId";
                string element = label + " AS " + label;
                check(column.Ordinal == i + 1, role + " result ordinal " + label);
                Label(text, column.Element, element, check, role + " result element " + label);
                At(text, column.Alias, text.IndexOf(element, StringComparison.Ordinal) + label.Length + 4,
                    label.Length, check, role + " result alias token " + label);
            }

            void Parameter(SqlParameter p, int ordinal, string declaration, string name, bool optional)
            {
                check(p.Ordinal == ordinal && p.Name == name && p.DeclaredType == "int" && p.BuiltInType == "Int" &&
                    p.TypeArguments.Length == 0 && !p.Output && p.Modifier == "None" && p.ModifierSql == null &&
                    p.Requirement == (optional ? "Optional" : "Required") &&
                    p.DefaultKind == (optional ? "ExplicitNull" : "Absent") && p.DefaultSql == (optional ? "NULL" : null),
                    role + " declaration fields " + name);
                int offset = text.IndexOf(declaration, StringComparison.Ordinal);
                Label(text, p.Declaration, declaration, check, role + " declaration span " + name);
                At(text, p.NameSpan, offset, name.Length, check, role + " variable token " + name);
                At(text, p.TypeSpan, offset + name.Length + 1, 3, check, role + " type token " + name);
                if (optional)
                    At(text, p.DefaultSpan!, offset + declaration.Length - 4, 4, check, role + " explicit NULL token");
                else
                    check(p.DefaultSpan == null, role + " omitted default has no span");
            }
        }
    }

    internal static void Controls(string parent, Action<bool, string> check)
    {
        // Projection labels are taken from the unchanged U-003B fixture expectations.
        (string File, string Expected)[] fixtures =
        [
            ("reference", "InvoiceId,CustomerId"), ("required-added", "InvoiceId,CustomerId"),
            ("parameter-removed", "InvoiceId,CustomerId"), ("optional-added", "InvoiceId,CustomerId"),
            ("column-removed", "InvoiceId"), ("column-reordered", "CustomerId,InvoiceId"),
            ("declarations", "Invoice Id"), ("wildcard", "!wildcard"), ("dynamic", "!execution"),
            ("conditional", "!conditional-body"), ("multiple", "!multiple-projections"),
            ("assignment", "X"), ("assignment-only", ""), ("duplicate", "!duplicate-alias"),
            ("unaliased", "!missing-explicit-identifier-alias"), ("into", ""), ("early", "!unsupported-body"),
            ("alter", "X"), ("create-or-alter", "X"), ("nocount-on", "X"), ("nocount-off", "!unsupported-body"),
            ("nocount-combined", "!unsupported-body"), ("other-set", "!unsupported-body"), ("malformed", "parse-error")
        ];
        foreach (var (name, expected) in fixtures)
        {
            byte[] bytes = File.ReadAllBytes(Path.Combine(parent, "experiments/scriptdom/fixtures", name + ".sql"));
            var side = Extract((name, bytes));
            var doc = side.Documents.Single();
            if (expected == "parse-error")
            {
                check(!side.InventoryComplete && doc.Procedures.Length == 0 &&
                    doc.Gaps.All(g => g.Code == expected && g.ParserCode > 0 && g.Span != null) && doc.Gaps.Length != 0,
                    "malformed SQL keeps file-scoped parser diagnostics and suppresses declarations");
                continue;
            }
            var declaration = doc.Procedures[0];
            var projection = declaration.Projection;
            if (expected.StartsWith('!'))
                check(projection.Status == "Unresolved" && projection.Gap?.Code == expected[1..] &&
                    projection.Columns.Length == 0 && projection.Gap.Span != null && declaration.Parameters[0].Requirement == "Required",
                    name + " projection gap preserves the independent required parameter");
            else if (expected.Length == 0)
                check(projection.Status == "None" && projection.Columns.Length == 0 && projection.Gap == null,
                    name + " has no supported caller result producer");
            else
                check(projection.Status == "Extracted" && string.Join(',', projection.Columns.Select(c => c.Name)) == expected,
                    name + " ordered explicit result names");
            if (name == "alter")
                check(declaration.Form == "ALTER" && declaration.NameSql == "[billing].[Probe]", "ALTER retains bracketed spelling");
            if (name == "create-or-alter")
                check(declaration.Form == "CREATE OR ALTER" && declaration.Schema == null &&
                    declaration.Gaps.Single().Code == "missing-schema" && declaration.DefinitionStatus == "Unresolved",
                    "CREATE OR ALTER with omitted schema has no inferred dbo");
            if (name == "reference")
                check(declaration.Parameters is [ { Requirement: "Required", DefaultKind: "Absent" },
                    { Requirement: "Optional", DefaultKind: "ExplicitNull", DeclaredLength: "40" },
                    { Modifier: "Output", ModifierSql: "OUTPUT", Output: true, Requirement: "Unresolved", Precision: "12", Scale: "2" } ],
                    "required input, explicit NULL and OUTPUT preserve separate fields");
            if (name == "declarations")
            {
                check(doc.Procedures.Length == 2 && doc.Procedures[1].Schema == null &&
                    declaration.Gaps.Single().Code == "ambiguous-definition", "unqualified candidate blocks a matching qualified name");
                check(declaration.Parameters is [ { DeclaredLength: "MAX", DefaultSql: "N'O''Brien'" },
                    { Precision: "12", Scale: "2", DefaultSql: "-1.25", Requirement: "Optional" },
                    { Precision: null, Scale: null, TypeArguments.Length: 0 }, { ModifierSql: "OUT", Output: true } ],
                    "MAX, raw Unicode literal, signed numeric default and absent type arguments");
            }
        }

        var left = Text("CREATE PROC billing.Probe AS SELECT 1 AS X;");
        var right = Text("ALTER PROC audit.Probe AS SELECT 2 AS X;");
        var unique = Extract(("z/one.sql", left), ("a/one.SQL", right));
        check(unique.Documents.Select(d => d.Source.Path).SequenceEqual(new[] { "a/one.SQL", "z/one.sql" }) &&
            unique.Documents.All(d => d.Procedures.Single().DefinitionStatus == "Unique"),
            "same basename in distinct paths and same procedure name in distinct schemas");
        var together = Extract(("both.sql", Text("CREATE PROC billing.Probe AS SELECT 1 AS X;\nGO\nALTER PROC audit.Probe AS SELECT 2 AS X;")));
        check(together.Documents.Single().Procedures.Select(p => p.Schema).SequenceEqual(new[] { "billing", "audit" }) &&
            together.Documents.Single().Procedures.All(p => p.DefinitionStatus == "Unique"), "distinct declarations in one file remain distinct");
        foreach (string name in new[] { "billing.Probe", "Billing.PROBE" })
        {
            var competing = Extract(("a.sql", left), ("b.sql", Text($"ALTER PROC {name} AS SELECT 2 AS X;")), ("c.sql", right));
            check(competing.Documents.Take(2).All(d => d.Procedures.Single().Gaps.Single().Code == "ambiguous-definition") &&
                competing.Documents[2].Procedures.Single().DefinitionStatus == "Unique",
                name + " competing effective definitions do not shadow other explicit schemas");
        }
        foreach (var (source, code) in new[]
        {
            ("CREATE PROC billing.Bad AS SELECT 1 AS ;", "parse-error"),
            ("DROP PROCEDURE billing.Probe;", "unsupported-statement"),
            ("CREATE PROC billing.Other WITH RECOMPILE AS SELECT 1 AS X;", "unsupported-procedure")
        })
        {
            var incomplete = Extract(("ok.sql", left), ("unknown.sql", Text(source)));
            check(!incomplete.InventoryComplete && incomplete.Documents[1].Gaps.Any(g => g.Code == code) &&
                incomplete.Documents[0].Procedures.Single().Gaps.Single().Code == "uniqueness-unverified" &&
                incomplete.Documents[0].Procedures.Single().Projection.Status == "Extracted",
                code + " blocks uniqueness across files and retains observed syntax");
        }

        var union = Extract(("union.sql", Text("CREATE PROC dbo.P AS SELECT 1 AS X UNION ALL SELECT 2 AS X;")))
            .Documents.Single().Procedures.Single();
        check(union.Projection.Gap?.Code == "unsupported-query" && union.Projection.Columns.Length == 0,
            "set operations leave the result shape unresolved");

        var collision = Extract(("param.sql", Text("CREATE PROC dbo.P @x INT, @X INT, @Rows dbo.Items READONLY AS SELECT 1 AS X;")))
            .Documents.Single().Procedures.Single();
        check(collision.Parameters.Take(2).All(p => p.Gaps.Single().Code == "ambiguous-parameter-name") &&
            collision.Parameters[2] is { ModifierSql: "READONLY", Requirement: "Unresolved", Output: false, DeclaredType: "dbo.Items" },
            "competing parameter names and READONLY remain unresolved with declaration evidence");

        var emptyInput = Extract(("empty.sql", []));
        check(emptyInput.HasUnresolved && emptyInput.Documents.Single().Gaps.Single().Code == "no-declaration",
            "empty SQL cannot establish an effective definition");
        var unsupportedDefault = Extract(("default.sql", Text("CREATE PROC dbo.P @p DECIMAL = 1E2 AS SELECT 1 AS X;")))
            .Documents.Single().Procedures.Single().Parameters.Single();
        check(unsupportedDefault is { DefaultKind: "UnsupportedExpression", DefaultSql: "1E2", Requirement: "Unresolved" } &&
            unsupportedDefault.Gaps.Single().Code == "unsupported-default", "present unsupported default remains distinct from omission");

        const string mixed = "-- résumé 😀\r\nCREATE PROC dbo.Mixed\r\t@Value nvarchar(MAX) = N'😀'\nAS\r\n\tSELECT N'😀' AS [Étiquette];\r";
        foreach (var (encoding, name) in new (Encoding, string)[]
        {
            (new UTF8Encoding(false), "UTF-8"), (new UTF8Encoding(true), "UTF-8"),
            (Encoding.Unicode, "UTF-16LE"), (Encoding.BigEndianUnicode, "UTF-16BE")
        })
        {
            byte[] bytes = [.. encoding.GetPreamble(), .. encoding.GetBytes(mixed)];
            var doc = Extract(("mixed.sql", bytes)).Documents.Single();
            check(doc.Encoding == name && doc.BomLength == encoding.GetPreamble().Length &&
                doc.Source.Sha256 == Digest(bytes) && doc.Gaps.Length == 0, name + " raw BOM and digest");
            var proc = doc.Procedures.Single();
            Label(mixed, proc.NameSpan, "dbo.Mixed", check, name + " mixed newline qualified name");
            Label(mixed, proc.Parameters.Single().DefaultSpan!, "N'😀'", check, name + " default UTF-16 span");
            Label(mixed, proc.Projection.Columns.Single().Alias, "[Étiquette]", check, name + " alias after astral character");
        }
        foreach (byte[] bytes in new byte[][] { [0xc3], [0xff, 0xfe, 0x00, 0xd8], [0xff, 0xfe, 0, 0] })
        {
            var bad = Extract(("bad.sql", bytes));
            check(bad.Documents.Single().Gaps.Single().Code == "source-encoding" && bad.HasUnresolved,
                "invalid UTF-8, invalid UTF-16 or unsupported BOM leaves a file gap " + Convert.ToHexString(bytes));
        }
    }

    internal static void Acquisition(string repo, string key, Selection old, Selection proposed, Action<bool, string> check)
    {
        var missing = old with { Procedures = "sql/missing/" };
        using var partial = SnapshotReader.Acquire(repo, key, missing, proposed);
        var blocked = SqlSnapshot.Extract(partial, partial.Manifest.Old);
        var unaffected = SqlSnapshot.Extract(partial, partial.Manifest.New);
        check(blocked.Gaps.Any(g => g.Code == "missing-directory") && blocked.HasUnresolved && !unaffected.HasUnresolved,
            "missing selected directory affects only its own revision");
        var unrelated = old with { Framework = "net9.0" };
        using var noApp = SnapshotReader.Acquire(repo, key, unrelated, proposed);
        check(noApp.Manifest.Old.Gaps.Any(g => g.Scope == "application") &&
            !SqlSnapshot.Extract(noApp, noApp.Manifest.Old).HasUnresolved, "independently acquired SQL survives an application-only gap");

        using var pair = SnapshotReader.Acquire(repo, key, old, proposed);
        string file = Path.Combine(pair.DirectoryPath, "old", ProcedurePath);
        byte[] original = File.ReadAllBytes(file);
        File.SetAttributes(file, FileAttributes.Normal);
        byte[] altered = [.. original];
        altered[0] = (byte)'c';
        File.WriteAllBytes(file, altered);
        var side = SqlSnapshot.Extract(pair, pair.Manifest.Old);
        check(side.Documents.Single() is { Procedures.Length: 0 } doc && doc.Gaps.Single().Code == "source-integrity" &&
            side.HasUnresolved, "same-length altered source is refused before parsing");
        File.Delete(file);
        side = SqlSnapshot.Extract(pair, pair.Manifest.Old);
        check(side.Documents.Single().Gaps.Single().Code == "source-unavailable" && side.HasUnresolved &&
            !SqlSnapshot.Extract(pair, pair.Manifest.New).HasUnresolved, "missing materialized SQL leaves the other revision usable");
    }

    internal static SqlRevision Extract(params (string Path, byte[] Bytes)[] files)
    {
        var inventory = files.Select(f => new SourceFile(f.Path, "100644", "synthetic-control",
            f.Bytes.Length, Digest(f.Bytes), "procedure", null)).ToArray();
        return SqlContractExtractor.Extract(new("old", new("control", "control", "net10.0", "sql/"),
            "synthetic-commit", "synthetic-tree", inventory, []), file => files.Single(f => f.Path == file.Path).Bytes);
    }

    private static byte[] Text(string source) => Encoding.UTF8.GetBytes(source);
    private static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static void Label(string source, Anchor actual, string expected, Action<bool, string> check, string scenario)
    {
        At(source, actual, source.IndexOf(expected, StringComparison.Ordinal), expected.Length, check, scenario);
    }

    private static void At(string source, Anchor actual, int offset, int length, Action<bool, string> check, string scenario)
    {
        check(offset >= 0 && actual.Offset == offset && actual.Length == length &&
            (actual.Line, actual.Column) == Position(offset) &&
            (actual.EndLine, actual.EndColumn) == Position(offset + length), scenario);
        (int, int) Position(int point)
        {
            string[] prefixes = Regex.Split(source[..point], "\\r\\n|\\r|\\n");
            return (prefixes.Length, prefixes[^1].Length + 1);
        }
    }
}
