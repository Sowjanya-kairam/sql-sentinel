using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace SqlSentinel.Analysis;

// Origin IDs and evidence ranges are local to the enclosing revision, project and source document.
public sealed record StateSite(Anchor Span)
{
    public string Id => Span.Offset.ToString(System.Globalization.CultureInfo.InvariantCulture);
    internal static StateSite Of(SyntaxNode node) => From(node.SyntaxTree, node.Span);
    internal static StateSite From(SyntaxTree tree, Microsoft.CodeAnalysis.Text.TextSpan span) =>
        new(Anchor.From(tree.GetText(), span));
}

public sealed record StateFact(string Kind, string? Data = null, string? Type = null, string? Origin = null)
{
    internal static readonly StateFact Unknown = new("Unknown");
    internal static StateFact Constant(string value, string type = "string") => new("Constant", value, type);
}

public sealed record AttachedParameter(string Id, StateFact Name, StateFact Direction, StateFact Value,
    ImmutableArray<StateSite> Evidence)
{
    // Keep the exact frozen scalar available inside analysis. Export only its state, type and source anchors.
    [System.Text.Json.Serialization.JsonIgnore]
    public StateFact? CapturedValue { get; init; }
}
public sealed record ExecutionSnapshot(StateSite Site, string Provider, string Api, string? CommandId,
    StateSite? ReceiverDeclaration, StateFact Text, StateFact CommandType, string? Procedure,
    ImmutableArray<AttachedParameter>? Parameters, ImmutableArray<string> Reasons,
    ImmutableArray<StateSite> Evidence, bool InvocationOnly)
{
    public string Membership => Parameters.HasValue ? "Known" :
        Reasons.Contains("ambiguous-attachment") ? "Ambiguous" : "Unknown";
    public string Status => InvocationOnly ? "InvocationOnly" : Reasons.Length == 0 ? "Supported" : "Unresolved";
}
public sealed record ReaderAccess(StateSite Site, string? ReaderId, string? ExecutionId, string Kind,
    string? Key, string? Reason, StateSite? OriginLookup = null);
public sealed record StateGap(StateSite Site, string Reason)
{
    public string Certainty => "Unresolved";
    public string Resolution => Reason switch
    {
        "missing-provider-reference" or "compilation-errors" => "Restore the verified reference graph and repeat semantic binding.",
        "outside-sequential-path" or "unsupported-control-flow" => "Establish the command or reader state on every path reaching this site.",
        _ => "Verify the affected object identity, ownership and mutations at this site."
    };
}
public sealed record MethodState(string Method, StateSite Declaration, ExecutionSnapshot[] Executions,
    ReaderAccess[] Reads, StateGap[] Gaps)
{
    public IEnumerable<StateSite> AllSites()
    {
        yield return Declaration;
        foreach (var e in Executions)
        {
            yield return e.Site;
            if (e.ReceiverDeclaration != null) yield return e.ReceiverDeclaration;
            foreach (var site in e.Evidence) yield return site;
            foreach (var p in e.Parameters ?? [])
                foreach (var site in p.Evidence) yield return site;
        }
        foreach (var read in Reads)
        {
            yield return read.Site;
            if (read.OriginLookup != null) yield return read.OriginLookup;
        }
        foreach (var gap in Gaps) yield return gap.Site;
    }
}

internal sealed class ProviderSymbols(CSharpCompilation compilation, IAssemblySymbol? assembly)
{
    internal bool Client(ITypeSymbol? actual, string name) => assembly != null &&
        assembly.Name is "Microsoft.Data.SqlClient" or "System.Data.SqlClient" &&
        Same(actual, assembly.GetTypeByMetadataName(assembly.Name + "." + name));

    internal bool IsDbNull(ITypeSymbol type) => Same(type, compilation.GetTypeByMetadataName("System.DBNull"));

    private static bool Same(ISymbol? actual, ISymbol? expected) =>
        expected != null && SymbolEqualityComparer.Default.Equals(actual, expected);

    private bool Bound(IMethodSymbol method, ITypeSymbol? receiver, string baseName) =>
        !method.IsExtensionMethod && (Same(method.ContainingType, receiver) ||
        Same(method.ContainingType, compilation.GetTypeByMetadataName("System.Data.Common." + baseName)));

    internal bool Execution(IInvocationOperation call) => Client(call.Instance?.Type, "SqlCommand") &&
        Bound(call.TargetMethod, call.Instance?.Type, "DbCommand") && call.TargetMethod.Name is
        "ExecuteReader" or "ExecuteReaderAsync" or "ExecuteScalar" or "ExecuteScalarAsync" or "ExecuteNonQuery" or "ExecuteNonQueryAsync";

    internal bool ReaderAccess(IOperation? op) => op switch
    {
        IPropertyReferenceOperation p => p.Property.IsIndexer && Client(p.Instance?.Type, "SqlDataReader") &&
            Same(p.Property.ContainingType, p.Instance?.Type),
        IInvocationOperation c => Client(c.Instance?.Type, "SqlDataReader") &&
            Bound(c.TargetMethod, c.Instance?.Type, "DbDataReader") && c.TargetMethod.Name is "GetOrdinal" or "GetInt32" or "GetString",
        _ => false
    };
}

public static class ExecutionRecovery
{
    internal static string[] ExecutionFormGaps(IInvocationOperation call)
    {
        List<string> reasons = [];
        if (call.TargetMethod.Parameters.Length != 0) reasons.Add("unsupported-execution-overload");
        if (call.TargetMethod.Name.EndsWith("Async", StringComparison.Ordinal) && call.Parent is not IAwaitOperation)
            reasons.Add("async-execution-not-directly-awaited");
        return reasons.ToArray();
    }

    internal static StateSite? ReceiverDeclaration(IInvocationOperation call)
    {
        ISymbol? symbol = call.Instance switch
        {
            ILocalReferenceOperation local => local.Local,
            IParameterReferenceOperation parameter => parameter.Parameter,
            _ => null
        };
        var location = symbol?.Locations.FirstOrDefault(l => l.SourceTree == call.Syntax.SyntaxTree);
        return location == null ? null : StateSite.From(call.Syntax.SyntaxTree, location.SourceSpan);
    }

    public static MethodState[] Inspect(CSharpCompilation compilation, SyntaxTree source, PortableExecutableReference? reference,
        bool fourRules = false)
    {
        var assembly = reference == null ? null : compilation.GetAssemblyOrModuleSymbol(reference) as IAssemblySymbol;
        var providers = new ProviderSymbols(compilation, assembly);
        var model = compilation.GetSemanticModel(source);
        bool errors = compilation.GetDiagnostics().Any(d => d.Severity == DiagnosticSeverity.Error);
        var result = new List<MethodState>();
        foreach (var method in source.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>())
        {
            var declaration = StateSite.From(source, method.Identifier.Span);
            bool CollectionCall(IOperation op) => fourRules && op is IInvocationOperation mutation &&
                providers.Client(mutation.TargetMethod.ContainingType, "SqlParameterCollection");
            var visitedCollections = new HashSet<StateSite>();
            var operations = method.DescendantNodes().Where(n => n is InvocationExpressionSyntax or ElementAccessExpressionSyntax)
                .Select(n => model.GetOperation(n)).OfType<IOperation>()
                .Where(op => op is IInvocationOperation inv && providers.Execution(inv) || providers.ReaderAccess(op) || CollectionCall(op)).ToArray();
            List<ExecutionSnapshot> executions = [];
            List<ReaderAccess> reads = [];
            List<StateGap> gaps = [];
            string? reason = assembly == null ? "missing-provider-reference" : errors ? "compilation-errors" : null;
            if (reason == null && operations.Length == 0) continue;
            if (reason == null)
            {
                // Explicit exception regions and nested executables have independent entry paths.
                bool unsupported = method.DescendantNodes().Any(n => n is TryStatementSyntax or GotoStatementSyntax or
                    LocalFunctionStatementSyntax or AnonymousFunctionExpressionSyntax or UsingStatementSyntax);
                var cfg = unsupported ? null : ControlFlowGraph.Create(method, model);
                if (cfg == null || cfg.Blocks.Length > 256 || method.DescendantNodes().Take(4097).Count() > 4096)
                    reason = unsupported ? "unsupported-control-flow" : "cfg-unavailable-or-limit";
                else
                {
                    var machine = new ExecutionMachine(providers, executions, reads, gaps);
                    void Evaluate(IOperation op)
                    {
                        machine.Eval(op);
                        if (fourRules)
                            foreach (var mutation in op.DescendantsAndSelf().Where(CollectionCall))
                                visitedCollections.Add(StateSite.Of(mutation.Syntax));
                    }
                    var visited = new HashSet<int>();
                    for (var block = cfg.Blocks[0]; block != null; block = block.FallThroughSuccessor?.Destination)
                    {
                        if (!block.IsReachable || block.Predecessors.Length > 1 || !visited.Add(block.Ordinal))
                            break;
                        foreach (var op in block.Operations) Evaluate(op);
                        if (block.BranchValue != null) Evaluate(block.BranchValue);
                        // On a successful bound Read(), the immediate single-entry arm inherits the
                        // prefix state. Stop before any join, cleanup or subsequent control transfer.
                        if (fourRules && block.BranchValue is IInvocationOperation advance &&
                            advance.TargetMethod.Name == "Read" && !advance.TargetMethod.IsExtensionMethod &&
                            advance.Arguments.Length == 0 && providers.Client(advance.TargetMethod.ContainingType, "SqlDataReader"))
                        {
                            var edge = block.ConditionKind switch
                            {
                                ControlFlowConditionKind.WhenTrue => block.ConditionalSuccessor,
                                ControlFlowConditionKind.WhenFalse => block.FallThroughSuccessor,
                                _ => null
                            };
                            if (edge?.Destination is { IsReachable: true, Predecessors.Length: 1 } arm &&
                                arm.Ordinal > block.Ordinal && edge.FinallyRegions.IsEmpty)
                            {
                                var expression = arm.Operations.Length == 0 ? arm.BranchValue :
                                    arm.Operations.Length == 1 && arm.BranchValue == null ? arm.Operations[0] : null;
                                if (expression is IFlowCaptureOperation capture) expression = capture.Value;
                                while (expression is IConversionOperation conversion) expression = conversion.Operand;
                                if (expression is IObjectCreationOperation { Initializer: null } creation)
                                {
                                    // C# evaluates arguments in source order before entering the constructor.
                                    // An escape or mutation in an earlier argument affects every later read.
                                    foreach (var argument in creation.Arguments) Evaluate(argument.Value);
                                }
                                else if (providers.ReaderAccess(expression)) Evaluate(expression!);
                            }
                        }
                        if (block.ConditionKind != ControlFlowConditionKind.None ||
                            block.FallThroughSuccessor?.FinallyRegions.Length > 0) break;
                    }
                    reason = "outside-sequential-path";
                }
            }
            if (reason != "outside-sequential-path") gaps.Add(new(declaration, reason));
            foreach (var op in operations)
            {
                var site = StateSite.Of(op.Syntax);
                if (op is IInvocationOperation call && providers.Execution(call) && !executions.Any(e => e.Site == site))
                {
                    var form = ExecutionFormGaps(call);
                    executions.Add(new(site, call.Instance!.Type!.ContainingAssembly.Identity.ToString(),
                        call.TargetMethod.GetDocumentationCommentId()!, null, ReceiverDeclaration(call), StateFact.Unknown,
                        StateFact.Unknown, null, null, [reason, .. form], [], form.Length != 0));
                    gaps.Add(new(site, reason));
                }
                if (CollectionCall(op) && !visitedCollections.Contains(site)) gaps.Add(new(site, reason));
                if (providers.ReaderAccess(op) && !reads.Any(r => r.Site == site))
                {
                    reads.Add(new(site, null, null, "Unknown", null, reason));
                    gaps.Add(new(site, reason));
                }
            }
            result.Add(new(model.GetDeclaredSymbol(method)!.ToDisplayString(), declaration,
                executions.OrderBy(e => e.Site.Span.Offset).ToArray(), reads.OrderBy(r => r.Site.Span.Offset).ToArray(),
                gaps.Distinct().OrderBy(g => g.Site.Span.Offset).ThenBy(g => g.Reason, StringComparer.Ordinal).ToArray()));
        }
        foreach (var node in source.GetRoot().DescendantNodes().Where(n =>
            n is InvocationExpressionSyntax or ElementAccessExpressionSyntax &&
            !n.Ancestors().OfType<MethodDeclarationSyntax>().Any()))
        {
            var op = model.GetOperation(node);
            var site = StateSite.Of(node);
            if (op is IInvocationOperation call && providers.Execution(call))
                result.Add(new("<unsupported executable scope>", site,
                    [new(site, call.Instance!.Type!.ContainingAssembly.Identity.ToString(), call.TargetMethod.GetDocumentationCommentId()!,
                        null, ReceiverDeclaration(call), StateFact.Unknown, StateFact.Unknown, null, null,
                        ["unsupported-executable-scope", .. ExecutionFormGaps(call)], [], ExecutionFormGaps(call).Length != 0)],
                    [], [new(site, "unsupported-executable-scope")]));
            else if (providers.ReaderAccess(op))
                result.Add(new("<unsupported executable scope>", site, [],
                    [new(site, null, null, "Unknown", null, "unsupported-executable-scope")], [new(site, "unsupported-executable-scope")]));
        }
        return result.ToArray();
    }
}
