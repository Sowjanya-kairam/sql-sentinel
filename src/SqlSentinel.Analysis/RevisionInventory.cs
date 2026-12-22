namespace SqlSentinel.Analysis;

// File identity is qualified by the enclosing logical repository, object format and commit.
public sealed record SourceFile(string Path, string Mode, string Blob, int Length, string Sha256, string Role, string? Project);
public sealed record InputGap(string Scope, string Code, string Subject, string Resolution)
{
    public string Certainty => "Unresolved";
}
public sealed record Selection(string Selector, string Project, string Framework, string Procedures, string? Solution = null);
public sealed record RevisionInventory(string Role, Selection Selection, string? Commit, string? Tree,
    IReadOnlyList<SourceFile> Files, IReadOnlyList<InputGap> Gaps);
public sealed record Acquisition(string RepositoryKey, string? ObjectFormat,
    RevisionInventory Old, RevisionInventory New);
