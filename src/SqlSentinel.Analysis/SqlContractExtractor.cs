using System.Security.Cryptography;
using System.Text;
using Microsoft.SqlServer.TransactSql.ScriptDom;

namespace SqlSentinel.Analysis;

public static class SqlContractExtractor
{
    public const string Parser = "ScriptDom 180.154.0 / TSql180Parser / initialQuotedIdentifiers=true";

    public static SqlRevision Extract(RevisionInventory revision, Func<SourceFile, byte[]?> readSource,
        CancellationToken cancellation = default)
    {
        var gaps = revision.Gaps.Where(g => g.Scope is "database" or "revision").ToList();
        var documents = new List<SqlDocument>();
        foreach (var file in revision.Files.Where(f => f.Role == "procedure").OrderBy(f => f.Path, StringComparer.Ordinal))
        {
            cancellation.ThrowIfCancellationRequested();
            documents.Add(ReadDocument(file, readSource));
        }

        bool complete = revision.Commit != null && revision.Tree != null && gaps.Count == 0 &&
            documents.Count > 0 && documents.All(d => d.Gaps.Length == 0);
        if (documents.Sum(d => d.Procedures.Length) == 0 && gaps.Count == 0)
            gaps.Add(new("database", "no-procedure-definitions", revision.Selection.Procedures,
                "Supply full, schema-qualified effective definitions."));
        if (!complete)
            gaps.Add(new("database", "incomplete-definition-inventory", revision.Selection.Procedures,
                "Resolve unavailable files or declarations before establishing effective-definition uniqueness."));

        var candidates = documents.SelectMany(d => d.Procedures).ToLookup(p => p.Name, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < documents.Count; i++)
        {
            var document = documents[i];
            documents[i] = document with
            {
                Procedures = document.Procedures.Select(p => Classify(p, candidates[p.Name], complete)).ToArray()
            };
        }

        return new(revision.Role, revision.Commit, revision.Tree, revision.Selection.Procedures,
            complete, documents.ToArray(), gaps.ToArray());
    }

    private static SqlProcedure Classify(SqlProcedure candidate, IEnumerable<SqlProcedure> sameName, bool complete)
    {
        var gaps = new List<SqlGap>();
        if (candidate.Schema == null)
            gaps.Add(new("definition", "missing-schema", "Supply an explicitly qualified effective definition.", candidate.NameSpan));
        else if (!Simple(candidate.Schema) || !Simple(candidate.Name))
            gaps.Add(new("definition", "unsupported-identity", "Use simple parsed schema and procedure identifiers.", candidate.NameSpan));

        if (candidate.Schema != null && sameName.Count(p => p.Schema == null ||
            string.Equals(p.Schema, candidate.Schema, StringComparison.OrdinalIgnoreCase)) > 1)
            gaps.Add(new("definition", "ambiguous-definition", "Resolve competing declarations in the effective directory.", candidate.NameSpan));
        if (!complete)
            gaps.Add(new("definition", "uniqueness-unverified", "Resolve the revision inventory gaps.", candidate.NameSpan));
        return candidate with { DefinitionStatus = gaps.Count == 0 ? "Unique" : "Unresolved", Gaps = gaps.ToArray() };
    }

    private static SqlDocument ReadDocument(SourceFile file, Func<SourceFile, byte[]?> readSource)
    {
        byte[]? bytes;
        try
        {
            bytes = readSource(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Failure("source-unavailable", "Reacquire the selected SQL from the pinned revision.");
        }
        if (bytes == null || bytes.Length != file.Length || Convert.ToHexStringLower(SHA256.HashData(bytes)) != file.Sha256)
            return Failure("source-integrity", "Reacquire the original Git bytes and verify the raw digest.");

        SqlSource source;
        try
        {
            source = SqlSource.Decode(bytes);
        }
        catch (DecoderFallbackException)
        {
            return Failure("source-encoding", "Supply strict UTF-8 or BOM-marked UTF-16.");
        }

        var script = (TSqlScript)new TSql180Parser(initialQuotedIdentifiers: true)
            .Parse(new StringReader(source.Text), out var errors);
        if (errors.Count != 0)
            return new(file, source.EncodingName, source.BomLength, [], errors.OrderBy(e => e.Offset).ThenBy(e => e.Number)
                .Select(e => new SqlGap("file", "parse-error", "Correct the SQL before using declarations from this file.",
                    source.Point(e.Offset), e.Number)).ToArray());

        var procedures = new List<SqlProcedure>();
        var gaps = new List<SqlGap>();
        try
        {
            foreach (var statement in script.Batches.SelectMany(b => b.Statements))
            {
                if (statement is not (CreateProcedureStatement or AlterProcedureStatement or CreateOrAlterProcedureStatement)
                    || statement is not ProcedureStatementBody proc)
                {
                    gaps.Add(new("file", "unsupported-statement", "Select effective procedure declarations without other top-level SQL.",
                        Span(source, statement)));
                    continue;
                }
                var name = proc.ProcedureReference.Name;
                if (name.Identifiers.Count is < 1 or > 2 || proc.ProcedureReference.Number != null ||
                    proc.StatementList == null || proc.IsForReplication || proc.Options.Count != 0)
                {
                    gaps.Add(new("file", "unsupported-procedure", "Supply an ordinary one- or two-part T-SQL procedure definition.",
                        Span(source, proc)));
                    continue;
                }
                procedures.Add(ReadProcedure(source, proc, name));
            }
        }
        catch (InvalidDataException)
        {
            return new(file, source.EncodingName, source.BomLength, [],
                [new("file", "source-range", "Review the parser offsets against the original decoded source.")]);
        }
        if (procedures.Count == 0 && gaps.Count == 0)
            gaps.Add(new("file", "no-declaration", "Supply a full effective procedure declaration."));
        return new(file, source.EncodingName, source.BomLength, procedures.ToArray(), gaps.ToArray());

        SqlDocument Failure(string code, string resolution) => new(file, null, null, [], [new("file", code, resolution)]);
    }

    private static SqlProcedure ReadProcedure(SqlSource source, ProcedureStatementBody proc, SchemaObjectName name)
    {
        var conflicts = proc.Parameters.GroupBy(p => p.VariableName.Value, StringComparer.OrdinalIgnoreCase)
            .Where(group => group.Count() > 1).Select(group => group.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var parameters = proc.Parameters.Select((p, i) => ReadParameter(source, p, i + 1,
            conflicts.Contains(p.VariableName.Value))).ToArray();
        string form = proc switch
        {
            CreateProcedureStatement => "CREATE",
            AlterProcedureStatement => "ALTER",
            _ => "CREATE OR ALTER"
        };
        return new(form, name.SchemaIdentifier?.Value, name.BaseIdentifier.Value, Slice(source, name),
            Span(source, proc), Span(source, name), name.SchemaIdentifier is { } schema ? Span(source, schema) : null,
            Span(source, name.BaseIdentifier), "Unresolved", [], parameters, ReadProjection(source, proc.StatementList.Statements));
    }

    private static SqlParameter ReadParameter(SqlSource source, ProcedureParameter parameter, int ordinal, bool competing)
    {
        var type = parameter.DataType;
        var builtin = (type as SqlDataTypeReference)?.SqlDataTypeOption;
        string[] args = type is ParameterizedDataTypeReference parameterized
            ? parameterized.Parameters.Select(item => Slice(source, item)).ToArray() : [];
        string? length = null, precision = null, scale = null;
        switch (builtin)
        {
            case SqlDataTypeOption.Char or SqlDataTypeOption.VarChar or SqlDataTypeOption.NChar or SqlDataTypeOption.NVarChar
                or SqlDataTypeOption.Binary or SqlDataTypeOption.VarBinary:
                length = args.FirstOrDefault();
                break;
            case SqlDataTypeOption.Decimal or SqlDataTypeOption.Numeric:
                precision = args.FirstOrDefault();
                scale = args.ElementAtOrDefault(1);
                break;
            case SqlDataTypeOption.Float:
                precision = args.FirstOrDefault();
                break;
            case SqlDataTypeOption.Time or SqlDataTypeOption.DateTime2 or SqlDataTypeOption.DateTimeOffset:
                scale = args.FirstOrDefault();
                break;
        }

        var declaration = Span(source, parameter);
        string name = parameter.VariableName.Value;
        string defaultKind = parameter.Value switch
        {
            null => "Absent",
            NullLiteral => "ExplicitNull",
            IntegerLiteral or NumericLiteral or StringLiteral => "Literal",
            UnaryExpression { UnaryExpressionType: UnaryExpressionType.Positive or UnaryExpressionType.Negative,
                Expression: IntegerLiteral or NumericLiteral } => "Literal",
            _ => "UnsupportedExpression"
        };
        var gaps = new List<SqlGap>();
        if (!name.StartsWith('@') || !Simple(name[1..]))
            gaps.Add(new("parameter", "unsupported-parameter-name", "Use a simple ASCII parameter name.", Span(source, parameter.VariableName)));
        if (competing)
            gaps.Add(new("parameter", "ambiguous-parameter-name", "Resolve exact or case-competing parameter declarations.", declaration));
        if (builtin is not (SqlDataTypeOption.Bit or SqlDataTypeOption.TinyInt or SqlDataTypeOption.SmallInt or
            SqlDataTypeOption.Int or SqlDataTypeOption.BigInt or SqlDataTypeOption.Decimal or SqlDataTypeOption.Numeric or
            SqlDataTypeOption.NVarChar or SqlDataTypeOption.VarChar or SqlDataTypeOption.NChar or SqlDataTypeOption.Char))
            gaps.Add(new("parameter", "unsupported-parameter-type", "Use a qualified ordinary input scalar type.", Span(source, type)));
        if (parameter.Modifier != ParameterModifier.None || parameter.IsVarying)
            gaps.Add(new("parameter", "unsupported-parameter-modifier", "Confirm direction and modifier semantics independently.", declaration));
        if (defaultKind == "UnsupportedExpression" && parameter.Value is { } expression)
            gaps.Add(new("parameter", "unsupported-default", "Confirm the effect of this default independently.", Span(source, expression)));

        string? modifierSql = parameter.Modifier == ParameterModifier.None ? null :
            parameter.ScriptTokenStream[parameter.LastTokenIndex].Text;
        return new(ordinal, name, Slice(source, type), builtin?.ToString(), args, length, precision, scale,
            defaultKind, parameter.Value == null ? null : Slice(source, parameter.Value), parameter.Modifier.ToString(),
            modifierSql, parameter.IsVarying, parameter.Modifier == ParameterModifier.Output,
            gaps.Count > 0 ? "Unresolved" : defaultKind == "Absent" ? "Required" : "Optional", declaration,
            Span(source, parameter.VariableName), Span(source, type), parameter.Value == null ? null : Span(source, parameter.Value),
            gaps.ToArray());
    }

    private static SqlProjection ReadProjection(SqlSource source, IEnumerable<TSqlStatement> statements)
    {
        SelectStatement? projection = null;
        foreach (var statement in Flatten(statements))
        {
            if (statement is DeclareVariableStatement or SetVariableStatement or
                PredicateSetStatement { Options: SetOptions.NoCount, IsOn: true })
                continue;
            if (statement is not SelectStatement select)
                return Unresolved(statement switch
                {
                    ExecuteStatement => "execution",
                    IfStatement or WhileStatement or TryCatchStatement => "conditional-body",
                    _ => "unsupported-body"
                }, statement);
            if (select.QueryExpression is not QuerySpecification query || query.ForClause != null || select.ComputeClauses.Count != 0)
                return Unresolved("unsupported-query", select);
            if (select.Into != null || query.SelectElements.All(e => e is SelectSetVariable))
                continue;
            if (projection != null)
                return Unresolved("multiple-projections", select);
            projection = select;
        }
        if (projection == null) return new("None", null, []);

        var columns = new List<SqlColumn>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in ((QuerySpecification)projection.QueryExpression).SelectElements)
        {
            if (item is SelectStarExpression) return Unresolved("wildcard", item);
            if (item is not SelectScalarExpression scalar) return Unresolved("unsupported-select-element", item);
            if (scalar.ColumnName?.Identifier is not { } alias || string.IsNullOrEmpty(alias.Value))
                return Unresolved("missing-explicit-identifier-alias", item);
            if (!names.Add(alias.Value)) return Unresolved("duplicate-alias", item);
            columns.Add(new(columns.Count + 1, alias.Value, Span(source, item), Span(source, alias)));
        }
        return new("Extracted", Span(source, projection), columns.ToArray());

        SqlProjection Unresolved(string code, TSqlFragment fragment)
        {
            var span = Span(source, fragment);
            return new("Unresolved", span, [],
                new("projection", code, "Supply one unconditional SELECT with unique explicit identifier aliases.", span));
        }
    }

    private static IEnumerable<TSqlStatement> Flatten(IEnumerable<TSqlStatement> statements)
    {
        foreach (var statement in statements)
        {
            if (statement is BeginEndBlockStatement block)
            {
                foreach (var child in Flatten(block.StatementList.Statements))
                    yield return child;
            }
            else
                yield return statement;
        }
    }

    private static bool Simple(string value) => value.Length > 0 && (value[0] == '_' || char.IsAsciiLetter(value[0])) &&
        value.All(c => c == '_' || char.IsAsciiLetterOrDigit(c));

    private static Anchor Span(SqlSource source, TSqlFragment node) => source.Span(node.StartOffset, node.FragmentLength);
    private static string Slice(SqlSource source, TSqlFragment node)
    {
        var span = Span(source, node);
        return source.Text.Substring(span.Offset, span.Length);
    }
}
