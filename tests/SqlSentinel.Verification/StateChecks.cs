using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class StateChecks
{
    // Surface a labeled failure through the verification worker's normal failure record.
    internal static async Task<int> RunWorker()
    {
        string? failure = null;
        using var buffer = new StringWriter();
        var output = Console.Out;
        int code;
        Console.SetOut(buffer);
        try
        {
            code = await BindingWorker.Run((compilation, tree, provider) =>
            {
                try { Controls(compilation, tree, provider); }
                catch (Exception ex) { failure = ex.Message; throw; }
            });
        }
        finally { Console.SetOut(output); }
        var result = JsonSerializer.Deserialize<BindingResult>(buffer.ToString())!;
        if (failure != null && result.Gaps.Length != 0)
            result.Gaps[0] = result.Gaps[0] with { Subject = failure };
        Console.WriteLine(JsonSerializer.Serialize(result));
        return code;
    }

    internal static void OrderFlow(byte[] bytes, JsonElement pins, Func<string, string, byte[]> blob, Action<bool, string> check)
    {
        using var report = JsonDocument.Parse(bytes);
        foreach (var role in new[] { "Old", "New" })
        {
            bool old = role == "Old";
            var bound = report.RootElement.GetProperty(role).Deserialize<BindingResult>()!;
            var pin = pins.GetProperty(role.ToLowerInvariant());
            string path = "src/OrderFlow.Data/InvoiceStore.cs";
            var expected = pin.GetProperty("files").GetProperty(path);
            var actual = bound.Projects.Single(p => p.Document == path);
            var commit = pin.GetProperty("commit").GetString()!;
            byte[] original = blob(commit, path);
            string text = Encoding.UTF8.GetString(original);
            var inventory = report.RootElement.GetProperty("Manifest").GetProperty(role).GetProperty("Files")
                .EnumerateArray().Single(f => f.GetProperty("Path").GetString() == path);
            string digest = Convert.ToHexStringLower(SHA256.HashData(original));
            check(bound.Commit == commit && bound.Tree == pin.GetProperty("tree").GetString() &&
                inventory.GetProperty("Blob").GetString() == expected.GetProperty("blob").GetString() &&
                inventory.GetProperty("Sha256").GetString() == digest && digest == expected.GetProperty("sha256").GetString() &&
                actual.Sources.Single(s => s.Path == path).Sha256 == digest && bound.Servicing?.Qualification == "T05.1",
                role + " commit, tree, source blob, raw digest and servicing qualification");
            check(bound.Projects.Single(p => p.Project == TrustedProfile.App).ExecutionState?.Length == 0,
                role + " fully bound App has zero direct provider executions");
            var method = actual.ExecutionState!.Single();
            var e = method.Executions.Single();
            check(method.Method == "OrderFlow.Data.InvoiceStore.ReadInvoice(Microsoft.Data.SqlClient.SqlConnection)" &&
                Slice(method.Declaration) == "ReadInvoice", role + " enclosing method");
            check(e.Provider == "Microsoft.Data.SqlClient, Version=7.0.0.0, Culture=neutral, PublicKeyToken=23ec7fc2d6eaa4a5" &&
                e.Api == "M:Microsoft.Data.SqlClient.SqlCommand.ExecuteReader" && !e.InvocationOnly && e.Reasons.Length == 0 &&
                e.CommandType.Data == "StoredProcedure" && e.Text.Data == "billing.ReadInvoice" && e.Procedure == e.Text.Data,
                role + " exact parameterless provider execution and procedure");
            CheckSite(e.Site, "command.ExecuteReader()", old ? 17 : 21);
            check(Slice(e.ReceiverDeclaration!) == "command" && e.CommandId ==
                text.IndexOf("new SqlCommand(", StringComparison.Ordinal).ToString(), role + " receiver declaration and allocation");
            check(e.Evidence.Any(s => Slice(s) == "command.CommandType = CommandType.StoredProcedure"), role + " CommandType cause");
            string[] names = old ? ["InvoiceId"] : ["InvoiceId", "CustomerId"];
            var parameters = e.Parameters!.Value;
            check(parameters.Select(p => p.Name.Data).SequenceEqual(names.Select(n => "@" + n)), role + " exact ordered membership");
            for (int i = 0; i < names.Length; i++)
            {
                var p = parameters[i];
                var n = names[i];
                string variable = i == 0 ? "invoiceId" : "customerId";
                string allocation = $"new SqlParameter(\"@{n}\", SqlDbType.Int)";
                check(p.Id == text.IndexOf(allocation, StringComparison.Ordinal).ToString() && p.Direction.Data == "Input" &&
                    p.Value is { Kind: "Constant", Type: "int", Data: null }, role + " distinct ordinary input " + n);
                CheckSite(p.Evidence.Single(s => Slice(s) == allocation), allocation, i == 0 ? 13 : 17);
                string assignment = variable + ".Value = " + (i == 0 ? "42" : "7");
                CheckSite(p.Evidence.Single(s => Slice(s) == assignment), assignment, i == 0 ? 14 : 18);
                string attachment = "command.Parameters.Add(" + variable + ")";
                CheckSite(p.Evidence.Single(s => Slice(s) == attachment), attachment, i == 0 ? 15 : 19);
            }
            var reads = method.Reads.Where(r => r.Kind == "GetOrdinal").ToArray();
            check(reads.Select(r => r.Key).SequenceEqual(new[] { "InvoiceId", "CustomerId" }) &&
                reads.All(r => r.ExecutionId == e.Site.Id && r.ReaderId == "reader:" + e.Site.Id && r.Reason == null),
                role + " two named accesses belong to this execution");
            for (int i = 0; i < reads.Length; i++)
                CheckSite(reads[i].Site, $"reader.GetOrdinal(\"{reads[i].Key}\")", (old ? 18 : 22) + i);
            check(method.Reads.Count(r => r.Reason == "outside-sequential-path" && r.ExecutionId == null) == 2 &&
                method.Gaps.Length == 2, role + " conditional terminal getters retain two scoped gaps");

            string Slice(StateSite site) => text.Substring(site.Span.Offset, site.Span.Length);
            void CheckSite(StateSite site, string label, int line)
            {
                string physical = text.Split('\n')[line - 1];
                int column = physical.IndexOf(label, StringComparison.Ordinal) + 1;
                check(column > 0 && Slice(site) == label && site.Span.Offset == text.IndexOf(label, StringComparison.Ordinal) &&
                    site.Span.Line == line && site.Span.EndLine == line && site.Span.Column == column &&
                    site.Span.EndColumn == column + label.Length, role + " physical anchor " + label);
            }
        }
    }

    private static void Controls(CSharpCompilation compilation, SyntaxTree original, PortableExecutableReference provider)
    {
        if (compilation.AssemblyName != "OrderFlow.Data") return;
        // Edit only an in-memory copy of this revision's already bound source.
        var pinnedSource = original.GetText().ToString();
        const string execution = "command.ExecuteReader();";
        int afterExecution = pinnedSource.IndexOf(execution, StringComparison.Ordinal);
        Require(afterExecution >= 0, "pinned execution marker");
        bool hasFilter = pinnedSource.Contains("new SqlParameter(\"@CustomerId\"", StringComparison.Ordinal);
        var edited = pinnedSource.Insert(afterExecution + execution.Length,
            "\n        invoiceId.ParameterName = \"@Later\"; invoiceId.Value = 0; command.Parameters.Clear(); command.CommandText = \"billing.Later\";");
        var mutated = CSharpSyntaxTree.ParseText(edited, (CSharpParseOptions)original.Options, original.FilePath);
        var altered = compilation.ReplaceSyntaxTree(original, mutated);
        Require(!altered.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error), "post-execution mutation compiles");
        var snapshot = ExecutionRecovery.Inspect(altered, mutated, provider).Single().Executions.Single();
        Require(snapshot.Procedure == "billing.ReadInvoice" && snapshot.Parameters is { } frozen &&
            frozen.Select(p => p.Name.Data).SequenceEqual(hasFilter ? ["@InvoiceId", "@CustomerId"] : ["@InvoiceId"]) &&
            frozen.Select(p => p.CapturedValue?.Data).SequenceEqual(hasFilter ? ["42", "7"] : ["42"]),
            "post-execution name, value, membership and command mutation preserves pinned snapshot");

        const string code = """
            using Microsoft.Data.SqlClient;
            using System.Data;
            using System.Threading.Tasks;
            class Control
            {
                static void Escape(object arg) { }
                static void Sequence()
                {
                    var c = new SqlCommand("billing.One") { CommandType = CommandType.StoredProcedure };
                    var other = new SqlCommand("billing.Two");
                    other.CommandType = CommandType.StoredProcedure;
                    var alias = c;
                    var unused = new SqlParameter("@Never", SqlDbType.Int);
                    var p = new SqlParameter("@Before", SqlDbType.Int);
                    var q = p;
                    q.Value = 1;
                    alias.Parameters.Add(p);
                    alias.ExecuteNonQuery();
                    q.ParameterName = "@After";
                    q.Direction = ParameterDirection.InputOutput;
                    q.Value = System.DBNull.Value;
                    c.ExecuteScalar();
                    c.Parameters.Remove(p);
                    c.ExecuteNonQuery();
                    alias = other;
                    var member = alias.Parameters.AddWithValue("@Independent", 2);
                    var reader = alias.ExecuteReader();
                    var r = reader;
                    int ordinal = r.GetOrdinal("Column");
                    _ = reader.GetInt32(ordinal);
                    _ = r["Direct"];
                    r.Close();
                    _ = reader["Closed"];
                }
                static void Opaque()
                {
                    var c = new SqlCommand("billing.One");
                    c.CommandType = CommandType.StoredProcedure;
                    Escape(c);
                    c.ExecuteReader();
                }
                static void Flow(bool flag)
                {
                    var c = new SqlCommand("billing.One");
                    c.CommandType = CommandType.StoredProcedure;
                    if (flag) c.Parameters.AddWithValue("@Maybe", 1);
                    else c.CommandText = "billing.Other";
                    c.ExecuteScalar();
                }
                static void BranchAliases(bool flag)
                {
                    var first = new SqlCommand("billing.First");
                    var second = new SqlCommand("billing.Second");
                    var selected = flag ? first : second;
                    selected.ExecuteNonQuery();
                }
                static void Loop(SqlCommand c, bool run)
                {
                    while (run) c.ExecuteNonQuery();
                }
                static void Incoming(SqlCommand c, SqlParameter p, SqlDataReader unrelated)
                {
                    c.Parameters.Add(p);
                    c.ExecuteScalar();
                    _ = unrelated["Detached"];
                }
                static void RuntimeNames(string text, string name)
                {
                    var c = new SqlCommand(text);
                    c.CommandType = CommandType.StoredProcedure;
                    c.Parameters.AddWithValue(name, 3);
                    c.ExecuteReader();
                }
                static async Task AsyncCalls()
                {
                    var c = new SqlCommand("billing.One");
                    c.CommandType = CommandType.StoredProcedure;
                    _ = await c.ExecuteNonQueryAsync();
                    var pending = c.ExecuteReaderAsync();
                    var reader = await pending;
                    _ = reader["Later"];
                    _ = c.ExecuteScalarAsync();
                }
                static void CompetingOwners()
                {
                    var first = new SqlCommand("billing.First");
                    var second = new SqlCommand("billing.Second");
                    var p = new SqlParameter("@First", SqlDbType.Int);
                    first.Parameters.Add(p);
                    second.Parameters.Add(p);
                    second.ExecuteScalar();
                    first.ExecuteNonQuery();
                }
                static void DifferentReaders()
                {
                    var c = new SqlCommand("billing.One");
                    c.CommandType = CommandType.StoredProcedure;
                    var r = c.ExecuteReader();
                    var position = r.GetOrdinal("First");
                    var another = c.ExecuteReader();
                    _ = another.GetInt32(position);
                }
                class Lookalike { public int ExecuteScalar() => 1; }
                static int Fake() => new Lookalike().ExecuteScalar();
            }
            """;
        string source = "// control 😀\r\n" + code.Replace("alias.ExecuteNonQuery();", "/* 😀 */ alias.ExecuteNonQuery();", StringComparison.Ordinal);
        var tree = CSharpSyntaxTree.ParseText(source, (CSharpParseOptions)original.Options, "control.cs");
        var changed = compilation.ReplaceSyntaxTree(original, tree);
        Require(!changed.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error), "control graph compilation");
        var methods = ExecutionRecovery.Inspect(changed, tree, provider);
        MethodState Method(string name) => methods.Single(m => m.Method.StartsWith("Control." + name + "(", StringComparison.Ordinal));
        var seq = Method("Sequence");
        var calls = seq.Executions;
        Require(calls.Length == 4 && calls[0].Procedure == "billing.One" && calls[3].Procedure == "billing.Two" &&
            calls[0].CommandId == calls[2].CommandId && calls[0].CommandId != calls[3].CommandId, "command identity and reassignment");
        var before = calls[0].Parameters!.Value.Single();
        var after = calls[1].Parameters!.Value.Single();
        Require(before.Id == after.Id && before.Name.Data == "@Before" && before.Direction.Data == "Input" &&
            before.Value.Kind == "Constant" && before.CapturedValue?.Data == "1" &&
            after.CapturedValue?.Kind == "DbNull" && after.Name.Data == "@After" && after.Direction.Data == "InputOutput" &&
            after.Value.Kind == "DbNull" && before.Evidence.Length < after.Evidence.Length, "frozen snapshot across alias mutations");
        Require(calls[2].Parameters!.Value.Length == 0 && calls[3].Parameters!.Value.Single().Name.Data == "@Independent",
            "remove, unattached parameter and independent collection");
        string label = "alias.ExecuteNonQuery()";
        int offset = source.IndexOf(label, StringComparison.Ordinal);
        string[] prefix = source[..offset].Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Require(calls[0].Site.Span == new Anchor(offset, label.Length, prefix.Length, prefix[^1].Length + 1,
            prefix.Length, prefix[^1].Length + 1 + label.Length), "mixed newlines and UTF-16 after astral character");
        Require(seq.Reads.Length == 4 && seq.Reads[0].Kind == "GetOrdinal" && seq.Reads[1].Kind == "NameDerived" &&
            seq.Reads[1].OriginLookup == seq.Reads[0].Site && seq.Reads[1].ExecutionId == calls[3].Site.Id &&
            seq.Reads[2] is { Kind: "Named", Key: "Direct" } && seq.Reads[3].ExecutionId == null,
            "lookup provenance, named indexer and lifetime through aliases");
        var escaped = Method("Opaque");
        Require(escaped.Executions.Single().Parameters == null && escaped.Executions[0].Reasons.Contains("opaque-call") &&
            escaped.Gaps.Any(g => source.Substring(g.Site.Span.Offset, g.Site.Span.Length) == "c"), "located opaque argument");
        foreach (string name in new[] { "Flow", "Loop", "BranchAliases" })
            Require(Method(name).Executions.Single() is { Parameters: null, Procedure: null } uncertain &&
                uncertain.Reasons.Contains("outside-sequential-path"), "path-dependent state " + name);
        var incoming = Method("Incoming");
        Require(incoming.Executions.Single().Parameters == null && incoming.Executions[0].CommandId == null &&
            incoming.Reads.Single().ExecutionId == null, "incoming command, parameter and unrelated reader");
        var runtime = Method("RuntimeNames").Executions.Single();
        Require(runtime.Procedure == null && runtime.Reasons.Contains("unknown-command-text") &&
            runtime.Reasons.Contains("unknown-parameter-name"), "unknown text and parameter name");
        var asyncCalls = Method("AsyncCalls");
        Require(asyncCalls.Executions.Length == 3 && asyncCalls.Executions[0].Procedure == "billing.One" &&
            !asyncCalls.Executions[0].InvocationOnly && asyncCalls.Executions.Skip(1).All(e => e.InvocationOnly &&
            e.Parameters == null && e.Reasons.Contains("async-execution-not-directly-awaited")) &&
            asyncCalls.Reads.Single().ExecutionId == null, "direct await, stored task and discarded invocation");
        Require(Method("CompetingOwners").Executions is { Length: 2 } owners &&
            owners.All(e => e.Parameters == null && e.Membership == "Ambiguous"), "competing attachment invalidates both owners");
        Require(Method("DifferentReaders").Reads[1] is { Kind: "Unknown", Key: null },
            "ordinal provenance cannot cross executions");
        Require(!methods.Any(m => m.Method.Contains(".Fake(", StringComparison.Ordinal)), "local provider lookalike excluded");
        var missing = ExecutionRecovery.Inspect(changed.RemoveReferences(provider), tree, null);
        Require(missing.All(m => m.Executions.Length == 0) && missing.Any(m => m.Gaps.Any(g => g.Reason == "missing-provider-reference")),
            "missing provider authority leaves gap");
    }

    private static void Require(bool condition, string scenario)
    {
        if (!condition) throw new InvalidDataException(scenario);
    }
}
