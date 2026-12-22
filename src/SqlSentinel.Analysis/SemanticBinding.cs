using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

namespace SqlSentinel.Analysis;

public sealed record Anchor(int Offset, int Length, int Line, int Column, int EndLine, int EndColumn)
{
    public static Anchor From(SourceText text, TextSpan span)
    {
        var start = text.Lines.GetLinePosition(span.Start);
        var end = text.Lines.GetLinePosition(span.End);
        return new(span.Start, span.Length, start.Line + 1, start.Character + 1, end.Line + 1, end.Character + 1);
    }
}

public sealed record OperationSite(string Kind, Anchor Span, string Method, Anchor Declaration,
    string? ReceiverKind, string? ReceiverType, Anchor? ReceiverDeclaration,
    string? Signature, string? Assembly, string Disposition, Anchor[] Arguments);

public sealed record CompilerIssue(string Phase, string Id, string Severity, string? Document, Anchor? Span);

public static class SemanticBinding
{
    public static IEnumerable<InputGap> Gaps(string document, OperationSite[] sites) =>
        sites.Where(s => s.Disposition is "unresolved" or "ambiguous").Select(s =>
            new InputGap("site", s.Disposition, $"{document}@{s.Span.Offset}", "Resolve the actual symbol and overload."));

    // Provider authority comes from the project's verified compile asset.
    public static OperationSite[] Inspect(CSharpCompilation compilation, SyntaxTree tree,
        PortableExecutableReference? provider)
    {
        var assembly = provider == null ? null : compilation.GetAssemblyOrModuleSymbol(provider) as IAssemblySymbol;
        var model = compilation.GetSemanticModel(tree);
        var text = tree.GetText();
        Anchor? Declaration(ISymbol? symbol)
        {
            var location = symbol?.Locations.FirstOrDefault(l => l.SourceTree == tree);
            return location == null ? null : Anchor.From(text, location.SourceSpan);
        }
        var sites = new List<OperationSite>();
        foreach (var node in tree.GetRoot().DescendantNodes())
        {
            if (node is not (InvocationExpressionSyntax or ObjectCreationExpressionSyntax or MemberAccessExpressionSyntax))
                continue;
            var info = model.GetSymbolInfo(node);
            var symbol = info.Symbol;
            if (node is MemberAccessExpressionSyntax && symbol is not IPropertySymbol &&
                (node.Parent as AssignmentExpressionSyntax)?.Left != node) continue;
            var method = node.Ancestors().OfType<MethodDeclarationSyntax>().First();
            var member = node is InvocationExpressionSyntax call ? call.Expression as MemberAccessExpressionSyntax
                : node as MemberAccessExpressionSyntax;
            var receiver = member?.Expression;
            var owner = receiver == null ? null : model.GetSymbolInfo(receiver).Symbol;
            var type = receiver == null ? null : model.GetTypeInfo(receiver).Type;
            var declaringType = symbol?.ContainingType;
            bool verified = assembly != null && declaringType != null &&
                SymbolEqualityComparer.Default.Equals(assembly, symbol!.ContainingAssembly) &&
                SymbolEqualityComparer.Default.Equals(declaringType, assembly.GetTypeByMetadataName(
                    declaringType.ContainingNamespace + "." + declaringType.MetadataName));
            var disposition = symbol == null ? (info.CandidateReason == CandidateReason.Ambiguous ||
                info.CandidateSymbols.Length > 1 ? "ambiguous" : "unresolved") :
                verified ? "provider" : "non-provider";
            var arguments = node switch
            {
                InvocationExpressionSyntax invocation => invocation.ArgumentList.Arguments,
                ObjectCreationExpressionSyntax creation => creation.ArgumentList!.Arguments,
                _ => default
            };
            sites.Add(new(node.Kind().ToString(), Anchor.From(text, node.Span),
                model.GetDeclaredSymbol(method)!.ToDisplayString(), Anchor.From(text, method.Identifier.Span),
                owner?.Kind.ToString(), type?.ToDisplayString(), Declaration(owner),
                symbol?.ToDisplayString(), symbol?.ContainingAssembly?.Identity.ToString(), disposition,
                arguments.Select(a => Anchor.From(text, a.Span)).ToArray()));
        }
        return sites.ToArray();
    }
}
