using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;
using Microsoft.SqlServer.TransactSql.ScriptDom;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed class DashboardEvidence(SnapshotSession session, TrustedProfile profile)
{
    private sealed record ReviewedSource(SourceText Text, TextSpan[] Hidden);
    private readonly Dictionary<(string Role, SourceFile File), ReviewedSource?> reviewed = [];
    private readonly Dictionary<DashboardAnchor, string> excerpts = [];

    internal IReadOnlyDictionary<DashboardAnchor, string> Excerpts => excerpts;
    internal RevisionInventory Side(string role) => role == "old" ? session.Manifest.Old : session.Manifest.New;

    internal DashboardAnchor Resolve(string layer, string role, string? commit, SourceFile file, Anchor range)
    {
        var side = Side(role);
        string? verifiedExcerpt = null;
        if (commit != null && side.Commit == commit && side.Files.Contains(file) &&
            session.Manifest.ObjectFormat == "sha1" && profile.Revisions.TryGetValue(role, out var pin) &&
            pin.Commit == commit && pin.Tree == side.Tree)
        {
            if (!reviewed.TryGetValue((role, file), out var source))
            {
                source = Read(role, file, pin);
                reviewed.Add((role, file), source);
            }
            if (source != null && ValidRange(source.Text, range))
                verifiedExcerpt = Excerpt(source.Text, range, source.Hidden);
        }
        var anchor = new DashboardAnchor(layer, role, commit ?? "", file.Path, file.Blob, file.Sha256, range,
            verifiedExcerpt == null ? "Unavailable or invalid source evidence" : "Verified");
        if (verifiedExcerpt is { Length: > 0 }) excerpts.TryAdd(anchor, verifiedExcerpt);
        return anchor;
    }

    private ReviewedSource? Read(string role, SourceFile file, ApprovedRevision pin)
    {
        bool sql = file.Role == "procedure" && file.Path.EndsWith(".sql", StringComparison.Ordinal);
        bool cs = file.Role == "project-input" && file.Path.EndsWith(".cs", StringComparison.Ordinal);
        if (cs && (!pin.Files.TryGetValue(file.Path, out string? expected) || expected != file.Sha256)) return null;
        if (sql && profile.Consolidated is { } consolidated &&
            (!consolidated.Revisions[role].Files.TryGetValue(file.Path, out var entry) ||
             entry != new ConsolidatedFile(file.Mode, file.Blob, file.Length, file.Sha256))) return null;
        if (!sql && !cs) return null;

        try
        {
            using var stream = File.OpenRead(Path.Combine(session.DirectoryPath, role, file.Path));
            if (!stream.CanSeek || stream.Length != file.Length) return null;
            var bytes = new byte[file.Length];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1 || TrustedProfile.Digest(bytes) != file.Sha256) return null;
            using var reader = new StreamReader(new MemoryStream(bytes), new UTF8Encoding(false, true));
            var text = SourceText.From(reader.ReadToEnd());
            return new(text, Hidden(text, sql));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException)
        {
            return null;
        }
    }

    internal static bool ValidRange(SourceText text, Anchor range)
    {
        bool Boundary(int index) => index == 0 || index == text.Length ||
            !(text[index - 1] == '\r' && text[index] == '\n') &&
            !(char.IsHighSurrogate(text[index - 1]) && char.IsLowSurrogate(text[index]));
        return range.Offset >= 0 && range.Offset <= text.Length && range.Length >= 0 &&
            range.Length <= text.Length - range.Offset && Boundary(range.Offset) && Boundary(range.Offset + range.Length) &&
            range == Anchor.From(text, new TextSpan(range.Offset, range.Length));
    }

    // Retain structural source tokens. Hide scalar literals, comments, directives and unrecognized text.
    internal static TextSpan[] Hidden(SourceText text, bool sql)
    {
        if (sql)
        {
            var tokens = new TSql180Parser(initialQuotedIdentifiers: true).GetTokenStream(new StringReader(text.ToString()), out var errors);
            if (errors.Count > 0) return [new(0, text.Length)];
            return tokens.Where(token => !string.IsNullOrEmpty(token.Text) &&
                    (token.TokenType.ToString() is "Integer" or "Numeric" or "Real" or "Money" or "HexLiteral" or
                     "AsciiStringLiteral" or "UnicodeStringLiteral" or "AsciiStringOrQuotedIdentifier" or
                     "SingleLineComment" or "MultilineComment" or "Null" or "OdbcInitiator"))
                .Select(token => new TextSpan(token.Offset, token.Text.Length)).ToArray();
        }

        var root = CSharpSyntaxTree.ParseText(text).GetRoot();
        if (root.ContainsDiagnostics) return [new(0, text.Length)];
        return root.DescendantNodes().Where(node => node is InterpolatedStringExpressionSyntax)
            .Select(node => node.Span)
            .Concat(root.DescendantTokens().Where(token => token.Parent is LiteralExpressionSyntax).Select(token => token.Span))
            .Concat(root.DescendantTrivia().Where(trivia =>
                !trivia.IsKind(SyntaxKind.WhitespaceTrivia) && !trivia.IsKind(SyntaxKind.EndOfLineTrivia)).Select(trivia => trivia.Span))
            .ToArray();
    }

    internal static string Excerpt(SourceText text, Anchor range, TextSpan[] hidden)
    {
        const int limit = 280;
        if (range.Length == 0) return "";
        int start = range.Offset, end = start + Math.Min(range.Length, limit);
        if (end < text.Length && char.IsHighSurrogate(text[end - 1])) end--;
        var result = new StringBuilder();
        int current = start;
        foreach (var span in hidden.Where(span => span.Start < end && span.End > start).OrderBy(span => span.Start))
        {
            if (span.End <= current) continue;
            if (span.Start > current) result.Append(text.ToString(TextSpan.FromBounds(current, span.Start)));
            result.Append("[redacted]");
            current = Math.Min(end, span.End);
        }
        result.Append(text.ToString(TextSpan.FromBounds(current, end)));
        if (end < start + range.Length) result.Append(" …");
        return result.ToString();
    }
}
