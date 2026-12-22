using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.MSBuild;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class BindingChecks
{
    private const string Provider = "Microsoft.Data.SqlClient";
    private const string Identity = Provider + ", Version=7.0.0.0, Culture=neutral, PublicKeyToken=23ec7fc2d6eaa4a5";
    private const string ReadInvoice = "OrderFlow.Data.InvoiceStore.ReadInvoice(Microsoft.Data.SqlClient.SqlConnection)";

    internal static void Verify(BindingResult side, Func<string, string> read, Action<bool, string> check)
    {
        string role = side.Role;
        var data = side.Projects[0];
        var app = side.Projects[1];
        check(side.Gaps.Length == 0 && side.WorkspaceDiagnostics.Length == 0 && side.Projects.Length == 2 &&
            app.Project == "src/OrderFlow.App/OrderFlow.App.csproj" && data.Project == "src/OrderFlow.Data/OrderFlow.Data.csproj" &&
            app.ProjectReferences.SequenceEqual([data.Assembly]) && data.ProjectReferences.Length == 0, role + " actual App to Data graph");
        foreach (var project in side.Projects)
        {
            string label = role + " " + project.Project;
            check(project.Framework == "net10.0" && project.Language == "CSharp14" && project.Nullable == "Enable" &&
                project.Optimization == "Debug" && project.Platform == "AnyCpu" &&
                project.Output == (project == data ? "DynamicallyLinkedLibrary" : "ConsoleApplication") &&
                project.Defines.Contains("NET10_0") && project.Defines.Contains("DEBUG") && project.Defines.Contains("TRACE") &&
                project.Sources.Length == 3 && project.Document == (project == data ?
                    "src/OrderFlow.Data/InvoiceStore.cs" : "src/OrderFlow.App/Program.cs"), label + " source and compiler settings");
            var provider = project.Metadata.Single(r => r.Assembly == Identity);
            check(provider.File.Path == "packages/microsoft.data.sqlclient/7.1.2/ref/net9.0/Microsoft.Data.SqlClient.dll" &&
                provider.File.Sha256 == "36423c91a14c2197cbbe2dc877ac688c15c0c6cf79d962309602dc077aba7039" &&
                project.Metadata.Length == 183, label + " T01 provider asset and metadata");
            check(project.Diagnostics.Length == 0 && project.WarningProbe.Length > 0 &&
                project.WarningProbe.All(d => d.Id == "CS1701" && d.Severity == "Warning"),
                label + " clean default emit, visible CS1701 count " + project.WarningProbe.Length);
        }
        var cross = app.Sites.Single(s => s.Signature == ReadInvoice);
        check(cross.Assembly == data.Assembly && cross.Span.Line == 13 && cross.Disposition == "non-provider" &&
            read(app.Document).Substring(cross.Span.Offset, cross.Span.Length) == "new InvoiceStore().ReadInvoice(connection)",
            role + " App call binds to Data");
        var text = read(data.Document);
        var sites = data.Sites.Where(s => s.Disposition == "provider").ToArray();
        void Site(int line, string expression, string signature)
        {
            int offset = text.IndexOf(expression, StringComparison.Ordinal);
            int column = offset - text.LastIndexOf('\n', offset);
            check(offset >= 0 && text[..offset].Count(c => c == '\n') + 1 == line && sites.Any(s =>
                s.Span == new Anchor(offset, expression.Length, line, column, line, column + expression.Length) &&
                s.Signature == Provider + "." + signature && s.Assembly == Identity && s.Method == ReadInvoice &&
                text.Substring(s.Declaration.Offset, s.Declaration.Length) == "ReadInvoice"),
                $"{role} line {line} {expression}");
        }
        Site(10, "new SqlCommand(\"billing.ReadInvoice\", connection)", "SqlCommand.SqlCommand(string, Microsoft.Data.SqlClient.SqlConnection)");
        Site(11, "command.CommandType", "SqlCommand.CommandType");
        void Parameter(int line, string local, string parameter)
        {
            Site(line, $"new SqlParameter(\"{parameter}\", SqlDbType.Int)", "SqlParameter.SqlParameter(string, System.Data.SqlDbType)");
            Site(line + 1, local + ".Value", "SqlParameter.Value");
            Site(line + 2, $"command.Parameters.Add({local})", "SqlParameterCollection.Add(Microsoft.Data.SqlClient.SqlParameter)");
        }
        Parameter(13, "invoiceId", "@InvoiceId");
        if (role == "new") Parameter(17, "customerId", "@CustomerId");
        int execution = role == "new" ? 21 : 17;
        Site(execution, "command.ExecuteReader()", "SqlCommand.ExecuteReader()");
        Site(execution + 1, "reader.GetOrdinal(\"InvoiceId\")", "SqlDataReader.GetOrdinal(string)");
        Site(execution + 2, "reader.GetOrdinal(\"CustomerId\")", "SqlDataReader.GetOrdinal(string)");
        Site(execution + 4, "reader.Read()", "SqlDataReader.Read()");
        Site(execution + 5, "reader.GetInt32(invoiceIdOrdinal)", "SqlDataReader.GetInt32(int)");
        Site(execution + 5, "reader.GetInt32(customerIdOrdinal)", "SqlDataReader.GetInt32(int)");
        check(sites.Length == (role == "new" ? 16 : 12) &&
            sites.Where(s => s.Signature == Provider + ".SqlCommand.Parameters").Select(s => s.Span.Line)
                .SequenceEqual(role == "new" ? [15, 19] : new[] { 15 }), role + " complete provider site inventory");
    }

    internal static async Task Negatives(string repo, Selection old, Selection proposed, Action<bool, string> check, string? servicing)
    {
        old = old with { Solution = "OrderFlow.sln" };
        proposed = proposed with { Solution = "OrderFlow.sln" };
        using var invalid = SnapshotReader.Acquire(repo, "orderflow-r01", old with { Framework = "net9.0" },
            proposed with { Project = "src/Missing/Missing.csproj" });
        foreach (var side in new[] { invalid.Manifest.Old, invalid.Manifest.New })
        {
            var result = await BindingSupervisor.Bind(invalid, side, default, servicing: servicing);
            check(result.Gaps.Single().Code == "profile-denied" && side.Gaps.Any(g =>
                g.Code == (side.Role == "old" ? "target-unavailable" : "solution-member")), side.Role + " preflight refusal");
        }
        using var pair = SnapshotReader.Acquire(repo, "orderflow-r01", old, proposed);
        var baseline = pair.Manifest.Old;
        var controls = await BindingSupervisor.Bind(pair, baseline, default, typeof(BindingChecks).Assembly.Location, servicing: servicing);
        check(controls.Gaps.Length == 0, "real compilation controls passed: missing SqlClient, missing Data, local lookalike, ambiguous overload, absent workspace project");
        var cancelled = await BindingSupervisor.Bind(pair, baseline, new CancellationToken(true), servicing: servicing);
        check(cancelled.Gaps.Single().Code == "cancelled", "cancelled before launch");
        var timeout = await BindingSupervisor.Bind(pair, baseline, default, seconds: 1, servicing: servicing);
        check(timeout.Gaps.Single().Code == "timeout", "active worker deadline and cleanup");
        string file = Path.Combine(pair.DirectoryPath, "old", "src/OrderFlow.Data/InvoiceStore.cs");
        File.SetAttributes(file, FileAttributes.Normal);
        File.AppendAllText(file, " ");
        var tampered = await BindingSupervisor.Bind(pair, baseline, default, servicing: servicing);
        check(tampered.Gaps.Single().Code == "snapshot-integrity", "changed scratch bytes refused before evaluation");
    }

    // Only the verification executable applies these perturbations, after loading the real approved graph.
    internal static void Controls(CSharpCompilation compilation, SyntaxTree source, PortableExecutableReference provider)
    {
        if (compilation.AssemblyName == "OrderFlow.App")
        {
            var missingData = compilation.RemoveReferences(compilation.References.OfType<CompilationReference>().Single());
            RequireGap(missingData, source, provider, "new InvoiceStore().ReadInvoice(connection)");
            return;
        }
        RequireGap(compilation.RemoveReferences(provider), source, null, "command.ExecuteReader()");
        using var workspace = MSBuildWorkspace.Create();
        try
        {
            workspace.OpenProjectAsync(Path.GetFullPath("source/missing.csproj")).GetAwaiter().GetResult();
            throw new InvalidDataException();
        }
        catch (FileNotFoundException) when (workspace.CurrentSolution.ProjectIds.Count == 0) { }

        // Q3 LocalOrdinal pattern and a deliberately ambiguous call, confined to an in-memory test document.
        var tree = CSharpSyntaxTree.ParseText("""
            namespace OrderFlow.Data;
            internal sealed class SqlDataReader
            {
                public int GetOrdinal(string name) => name.Length;
                public int GetOrdinal(int[] values) => values.Length;
                int LocalOrdinal(SqlDataReader reader) => reader.GetOrdinal("InvoiceId");
                int Ambiguous(SqlDataReader reader) => reader.GetOrdinal(null);
            }
            """, (CSharpParseOptions)source.Options);
        var changed = compilation.ReplaceSyntaxTree(source, tree);
        var sites = SemanticBinding.Inspect(changed, tree, provider);
        if (!sites.Any(s => s.Signature == "OrderFlow.Data.SqlDataReader.GetOrdinal(string)" && s.Disposition == "non-provider")
            || sites.Any(s => s.Disposition == "provider") || !sites.Any(s => s.Disposition == "ambiguous") ||
            !changed.GetDiagnostics().Any(d => d.Id == "CS0121")) throw new InvalidDataException();
    }

    private static void RequireGap(CSharpCompilation compilation, SyntaxTree tree, PortableExecutableReference? provider, string call)
    {
        var sites = SemanticBinding.Inspect(compilation, tree, provider);
        if (!SemanticBinding.Gaps(tree.FilePath, sites).Any(g => g.Scope == "site" && g.Code == "unresolved" &&
            g.Subject == $"{tree.FilePath}@{tree.GetText().ToString().IndexOf(call, StringComparison.Ordinal)}") ||
            !compilation.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error) ||
            !sites.Any(s => s.Disposition == "unresolved" && tree.GetText().ToString().Substring(s.Span.Offset, s.Span.Length) == call))
            throw new InvalidDataException();
    }
}
