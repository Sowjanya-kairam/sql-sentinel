namespace SqlSentinel.Analysis;

public sealed record SqlGap(string Scope, string Code, string Resolution, Anchor? Span = null, int? ParserCode = null)
{
    public string Certainty => "Unresolved";
}

public sealed record SqlParameter(int Ordinal, string Name, string DeclaredType, string? BuiltInType,
    string[] TypeArguments, string? DeclaredLength, string? Precision, string? Scale,
    string DefaultKind, string? DefaultSql, string Modifier, string? ModifierSql, bool Varying, bool Output,
    string Requirement, Anchor Declaration, Anchor NameSpan, Anchor TypeSpan, Anchor? DefaultSpan, SqlGap[] Gaps);

public sealed record SqlColumn(int Ordinal, string Name, Anchor Element, Anchor Alias);
public sealed record SqlProjection(string Status, Anchor? Span, SqlColumn[] Columns, SqlGap? Gap = null);

public sealed record SqlProcedure(string Form, string? Schema, string Name, string NameSql,
    Anchor Declaration, Anchor NameSpan, Anchor? SchemaSpan, Anchor ProcedureNameSpan,
    string DefinitionStatus, SqlGap[] Gaps, SqlParameter[] Parameters, SqlProjection Projection);

public sealed record SqlDocument(SourceFile Source, string? Encoding, int? BomLength,
    SqlProcedure[] Procedures, SqlGap[] Gaps);

public sealed record SqlRevision(string Role, string? Commit, string? Tree, string Directory,
    bool InventoryComplete, SqlDocument[] Documents, InputGap[] Gaps)
{
    public bool HasUnresolved => !InventoryComplete || Documents.Any(document => document.Procedures.Any(procedure =>
        procedure.Gaps.Length != 0 || procedure.Projection.Gap != null || procedure.Parameters.Any(p => p.Gaps.Length != 0)));
}
