using System.Globalization;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace SqlSentinel.Analysis;

internal sealed class ExecutionMachine(ProviderSymbols providers, List<ExecutionSnapshot> snapshots, List<ReaderAccess> reads, List<StateGap> gaps)
{
    private sealed class Command
    {
        public StateFact Text = StateFact.Constant("");
        public StateFact Mode = StateFact.Constant("Text", "CommandType");
        public List<string> Members = [];
        public List<StateSite> Evidence = [];
        public string? Gap;
    }
    private sealed class Parameter
    {
        public StateFact Name = StateFact.Unknown;
        public StateFact Direction = StateFact.Constant("Input", "ParameterDirection");
        public StateFact Value = new("Unset");
        public bool PendingReaderOutput;
        public bool OwnershipUnknown;
        public List<StateSite> Evidence = [];
        public string? Gap;
    }
    private sealed class Reader(string command, string execution)
    {
        public readonly string Command = command;
        public readonly string Execution = execution;
        public string? Gap;
    }
    private readonly Dictionary<ISymbol, StateFact> variables = new(SymbolEqualityComparer.Default);
    private readonly Dictionary<CaptureId, StateFact> captures = [];
    private readonly Dictionary<string, Command> commands = [];
    private readonly Dictionary<string, Parameter> parameters = [];
    private readonly Dictionary<string, Reader> readers = [];
    private readonly Dictionary<string, StateSite> ordinalLookups = [];
    private StateSite? unsafeSite;
    private string? unsafeOperation;

    public StateFact Eval(IOperation? op)
    {
        if (op is null) return StateFact.Unknown;
        var site = StateSite.Of(op.Syntax);
        if (op.ConstantValue.HasValue)
        {
            if (op.ConstantValue.Value is not { } constant) return new("Null");
            if (op.Type?.TypeKind == TypeKind.Enum && op.Type is INamedTypeSymbol enumeration)
            {
                var member = enumeration.GetMembers().OfType<IFieldSymbol>()
                    .FirstOrDefault(f => f.HasConstantValue && Equals(f.ConstantValue, constant));
                return member is null ? StateFact.Unknown : StateFact.Constant(member.Name, enumeration.Name);
            }
            return StateFact.Constant(Convert.ToString(constant, CultureInfo.InvariantCulture)!, op.Type?.ToDisplayString() ?? "");
        }
        switch (op)
        {
            case IExpressionStatementOperation statement: return Eval(statement.Operation);
            case IAwaitOperation awaited: return Eval(awaited.Operation);
            case IConversionOperation conversion when conversion.IsImplicit && conversion.OperatorMethod is null:
                var operand = Eval(conversion.Operand);
                return conversion.Conversion.IsIdentity || conversion.Conversion.IsReference ||
                    conversion.Type?.SpecialType == SpecialType.System_Object ? operand : StateFact.Unknown;
            case ILocalReferenceOperation local: return variables.GetValueOrDefault(local.Local, StateFact.Unknown);
            case IParameterReferenceOperation input:
                if (variables.TryGetValue(input.Parameter, out var current)) return current;
                var declaration = StateSite.From(op.Syntax.SyntaxTree, input.Parameter.Locations[0].SourceSpan);
                var id = "incoming:" + declaration.Id;
                if (providers.Client(input.Type, "SqlParameter"))
                {
                    parameters[id] = new() { Direction = StateFact.Unknown, Value = StateFact.Unknown,
                        OwnershipUnknown = true, Gap = "incoming-parameter", Evidence = [declaration] };
                    return variables[input.Parameter] = new("Parameter", id);
                }
                if (providers.Client(input.Type, "SqlDataReader"))
                {
                    readers[id] = new("", "") { Gap = "incoming-reader" };
                    return variables[input.Parameter] = new("Reader", id);
                }
                if (providers.Client(input.Type, "SqlCommand") || providers.Client(input.Type, "SqlParameterCollection"))
                {
                    commands[id] = new() { Gap = "incoming-command" };
                    return variables[input.Parameter] = new(input.Type!.Name == "SqlCommand" ? "Command" : "Collection", id);
                }
                return StateFact.Unknown;
            case IFlowCaptureOperation capture: return captures[capture.Id] = Eval(capture.Value);
            case IFlowCaptureReferenceOperation capture: return captures.GetValueOrDefault(capture.Id, StateFact.Unknown);
            case ISimpleAssignmentOperation assignment: return Assign(assignment, site);
            case IObjectCreationOperation creation: return New(creation, site);
            case IInvocationOperation call: return Call(call, site);
            case IPropertyReferenceOperation property:
                var receiver = Eval(property.Instance);
                if (receiver.Kind == "Command" && property.Property.Name == "Parameters" &&
                    providers.Client(property.Type, "SqlParameterCollection")) return new("Collection", receiver.Data);
                if (providers.ReaderAccess(property))
                    return Read(receiver, Eval(property.Arguments.Single().Value), "Indexer", site);
                foreach (var arg in property.Arguments) Eval(arg.Value);
                Barrier("unsupported-property", site);
                return StateFact.Unknown;
            case IFieldReferenceOperation field when field.Field.Name == "Value" &&
                field.Field.ContainingType.ToDisplayString() == "System.DBNull" && field.Field.IsStatic && providers.IsDbNull(field.Field.ContainingType):
                return new("DbNull");
            case IDiscardOperation: return StateFact.Unknown;
        }
        // Walk children so that nested sites are still reported. Discard all precision first.
        Barrier("unsupported-operation:" + op.Kind, site);
        foreach (var child in op.ChildOperations) Eval(child);
        return StateFact.Unknown;
    }

    private StateFact Assign(ISimpleAssignmentOperation assignment, StateSite site)
    {
        var target = assignment.Target;
        if (target is not (ILocalReferenceOperation or IParameterReferenceOperation or IDiscardOperation
            or IPropertyReferenceOperation { Arguments.Length: 0 }))
        {
            Barrier("unsupported-assignment", site);
            Eval(target);
            Eval(assignment.Value);
            return StateFact.Unknown;
        }
        var receiver = target is IPropertyReferenceOperation property ? Eval(property.Instance) : StateFact.Unknown;
        var value = Eval(assignment.Value);
        switch (target)
        {
            case ILocalReferenceOperation local: return variables[local.Local] = value;
            case IParameterReferenceOperation p: return variables[p.Parameter] = value;
            case IDiscardOperation: return value;
            case IPropertyReferenceOperation prop when receiver.Kind == "Command":
                var command = commands[receiver.Data!];
                command.Evidence.Add(site);
                if (prop.Property.Name == "CommandText") command.Text = value;
                else if (prop.Property.Name == "CommandType") command.Mode = value;
                else Invalidate(receiver, "unsupported-command-mutation", site);
                return value;
            case IPropertyReferenceOperation prop when receiver.Kind == "Parameter":
                var parameter = parameters[receiver.Data!];
                parameter.Evidence.Add(site);
                if (prop.Property.Name == "ParameterName") parameter.Name = value;
                else if (prop.Property.Name == "Direction") parameter.Direction = value;
                else if (prop.Property.Name == "Value") parameter.Value = parameter.PendingReaderOutput ? StateFact.Unknown : Scalar(value);
                else Invalidate(receiver, "unsupported-parameter-mutation", site);
                return value;
            default:
                Barrier("unsupported-assignment", site);
                return StateFact.Unknown;
        }
    }

    private static StateFact Scalar(StateFact value) =>
        value.Kind is "Constant" or "Null" or "DbNull" or "Unknown" ? value : StateFact.Unknown;

    private StateFact New(IObjectCreationOperation creation, StateSite site)
    {
        var args = Arguments(creation.Arguments);
        if (providers.Client(creation.Type, "SqlCommand"))
        {
            var cmd = new Command { Evidence = [site] };
            commands[site.Id] = cmd;
            if (args.TryGetValue(0, out var text)) cmd.Text = text;
            if (creation.Arguments.Length > 2 || creation.Initializer is not null)
                cmd.Gap = "unsupported-constructor";
            return new("Command", site.Id);
        }
        if (providers.Client(creation.Type, "SqlParameter"))
        {
            var p = new Parameter { Name = args.GetValueOrDefault(0, StateFact.Unknown), Evidence = [site] };
            parameters[site.Id] = p;
            if (creation.Arguments.Length == 2 &&
                creation.Constructor!.Parameters[1].Type.SpecialType == SpecialType.System_Object)
                p.Value = Scalar(args[1]);
            else if (creation.Arguments.Length != 0 && !(creation.Arguments.Length == 2 &&
                creation.Constructor!.Parameters[1].Type.ToDisplayString() == "System.Data.SqlDbType"))
                p.Gap = "unsupported-constructor";
            if (creation.Initializer is not null) p.Gap = "initializer-not-lowered";
            return new("Parameter", site.Id);
        }
        Barrier("unsupported-constructor", site);
        return StateFact.Unknown;
    }

    private Dictionary<int, StateFact> Arguments(IEnumerable<IArgumentOperation> arguments)
    {
        Dictionary<int, StateFact> result = [];
        foreach (var arg in arguments)
        {
            var value = Eval(arg.Value);
            if (arg.Parameter is { } p) result[p.Ordinal] = value;
        }
        return result;
    }

    private StateFact Call(IInvocationOperation call, StateSite site)
    {
        var receiver = Eval(call.Instance);
        var args = Arguments(call.Arguments);
        var method = call.TargetMethod;
        if (providers.Execution(call))
            return Execute(call, receiver, site);
        if (receiver.Kind == "Collection" && providers.Client(method.ContainingType, "SqlParameterCollection"))
            return Collection(receiver, method, args, site);
        if (providers.ReaderAccess(call) && args.Count == 1)
            return Read(receiver, args[0], method.Name, site);
        if (receiver.Kind == "Reader" && providers.Client(call.Instance?.Type, "SqlDataReader") &&
            method.Name == "Read" && !method.IsExtensionMethod && args.Count == 0) return StateFact.Unknown;
        if (receiver.Kind == "Reader" && method.Name is "NextResult" or "NextResultAsync")
        {
            readers[receiver.Data!].Gap = "result-set-transition";
            gaps.Add(new(site, "result-set-transition"));
            return StateFact.Unknown;
        }
        bool affected = false;
        foreach (var arg in call.Arguments)
        {
            if (arg.Parameter is not { } p) continue;
            affected |= Invalidate(args[p.Ordinal], "opaque-call", StateSite.Of(arg.Syntax));
            if (p.RefKind != RefKind.None) Barrier("opaque-by-reference-call", site);
        }
        affected |= Invalidate(receiver, "opaque-call", site);
        if (!affected) Barrier("unmodeled-call", site);
        return StateFact.Unknown;
    }

    private StateFact Collection(StateFact receiver, IMethodSymbol method, Dictionary<int, StateFact> args, StateSite site)
    {
        var cmd = commands[receiver.Data!];
        cmd.Evidence.Add(site);
        if (IsIncoming(receiver))
        {
            // The collection may belong to any incoming command. Its membership and effects are unknown.
            Invalidate(receiver, "incoming-collection-mutation", site);
            foreach (var arg in args.Values) Invalidate(arg, "incoming-collection-mutation", site);
            return StateFact.Unknown;
        }
        var first = args.GetValueOrDefault(0, StateFact.Unknown);
        var second = args.GetValueOrDefault(1, StateFact.Unknown);
        switch (method.Name)
        {
            case "AddWithValue" when args.Count == 2:
            case "Add" when args.Count == 2 && method.Parameters[1].Type.ToDisplayString() == "System.Data.SqlDbType":
                parameters[site.Id] = new() { Name = first, Value = method.Name == "Add" ? new("Unset") : Scalar(second),
                    Gap = cmd.Gap, Evidence = [site] };
                cmd.Members.Add(site.Id);
                return new("Parameter", site.Id);
            case "Add" when args.Count == 1 && first.Kind == "Parameter" && providers.Client(method.Parameters[0].Type, "SqlParameter"):
                if (parameters[first.Data!].OwnershipUnknown)
                {
                    Invalidate(receiver, "unknown-parameter-ownership", site);
                    return StateFact.Unknown;
                }
                if (commands.Values.Any(c => c.Members.Contains(first.Data!)) || cmd.Gap is not null)
                {
                    Invalidate(first, "ambiguous-attachment", site);
                    Invalidate(receiver, "ambiguous-attachment", site);
                    return StateFact.Unknown;
                }
                cmd.Members.Add(first.Data!);
                parameters[first.Data!].Evidence.Add(site);
                return first;
            case "Clear":
                cmd.Members.Clear();
                return StateFact.Unknown;
            case "Remove" when args.Count == 1 && first.Kind == "Parameter" && cmd.Members.Remove(first.Data!):
                return StateFact.Unknown;
            case "RemoveAt" when args.Count == 1:
                if (first.Type == "int" && int.TryParse(first.Data, out var index) && index >= 0 && index < cmd.Members.Count)
                {
                    cmd.Members.RemoveAt(index);
                    return StateFact.Unknown;
                }
                Invalidate(receiver, "unsupported-removal", site);
                return StateFact.Unknown;
            default:
                Invalidate(receiver, "unsupported-collection-mutation", site);
                foreach (var arg in args.Values) Invalidate(arg, "unsupported-collection-mutation", site);
                return StateFact.Unknown;
        }
    }

    private StateFact Execute(IInvocationOperation call, StateFact handle, StateSite site)
    {
        var cmd = handle.Kind == "Command" ? commands[handle.Data!] : null;
        var formGaps = ExecutionRecovery.ExecutionFormGaps(call);
        bool invocationOnly = formGaps.Length != 0;
        var stateGap = unsafeOperation ?? cmd?.Gap ?? (cmd is null ? "unknown-command" : null);
        List<string> reasons = [.. formGaps];
        if (stateGap is not null) reasons.Add(stateGap);
        ImmutableArray<AttachedParameter>? members = null;
        StateFact text = StateFact.Unknown, mode = StateFact.Unknown;
        if (!invocationOnly && stateGap is null)
        {
            text = cmd!.Text;
            mode = cmd.Mode;
            if (text.Kind != "Constant" || string.IsNullOrEmpty(text.Data)) reasons.Add("unknown-command-text");
            if (mode.Data == "StoredProcedure" && text.Kind == "Constant" && !Qualified(text.Data)) reasons.Add("unsupported-procedure-name");
            if (mode.Data != "StoredProcedure") reasons.Add(mode.Data == "Text" ? "text-command" : "unknown-command-type");
            members = cmd.Members.Select(id =>
            {
                var p = parameters[id];
                if (p.Gap is not null) reasons.Add(p.Gap);
                if (p.Value.Kind == "Unknown") reasons.Add("unknown-parameter-value");
                if (p.Name.Kind != "Constant" || string.IsNullOrEmpty(p.Name.Data)) reasons.Add("unknown-parameter-name");
                if (p.Direction.Kind != "Constant") reasons.Add("unknown-direction");
                return new AttachedParameter(id, p.Gap is null ? p.Name : StateFact.Unknown,
                    p.Gap is null ? p.Direction : StateFact.Unknown, p.Gap is null ? p.Value with { Data = null } : StateFact.Unknown, [.. p.Evidence])
                { CapturedValue = p.Gap is null ? p.Value : StateFact.Unknown };
            }).ToImmutableArray();
        }
        snapshots.Add(new(site, call.Instance!.Type!.ContainingAssembly.Identity.ToString(), call.TargetMethod.GetDocumentationCommentId()!,
            cmd is null || unsafeOperation is not null || IsIncoming(handle) ? null : handle.Data, ExecutionRecovery.ReceiverDeclaration(call),
            Qualified(text.Data) ? text : text with { Data = null }, mode, mode.Data == "StoredProcedure" && text.Kind == "Constant" && Qualified(text.Data) ? text.Data : null,
            members, [.. reasons.Distinct()], [.. (cmd?.Evidence ?? []), .. (unsafeSite is null ? Array.Empty<StateSite>() : [unsafeSite])], invocationOnly));
        if (cmd is not null)
            foreach (var id in cmd.Members.Where(id => parameters[id].Direction.Data != "Input"))
            {
                parameters[id].Value = StateFact.Unknown;
                parameters[id].PendingReaderOutput |= call.TargetMethod.Name.StartsWith("ExecuteReader", StringComparison.Ordinal);
                parameters[id].Evidence.Add(site);
            }
        if (formGaps.Contains("async-execution-not-directly-awaited"))
            Barrier("async-execution-not-directly-awaited", site);
        if (!invocationOnly && call.TargetMethod.Name.StartsWith("ExecuteReader", StringComparison.Ordinal))
        {
            var readerId = "reader:" + site.Id;
            readers[readerId] = new(handle.Data ?? "", site.Id) { Gap = stateGap };
            return new("Reader", readerId);
        }
        return StateFact.Unknown;
    }

    private static bool Qualified(string? name) => name?.Split('.') is [var schema, var procedure] &&
        Simple(schema) && Simple(procedure);

    private static bool Simple(string name) => name.Length > 0 && (name[0] == '_' || char.IsAsciiLetter(name[0])) &&
        name.All(c => c == '_' || char.IsAsciiLetterOrDigit(c));

    private static bool IsIncoming(StateFact handle) => handle.Data?.StartsWith("incoming:", StringComparison.Ordinal) == true;

    private StateFact Read(StateFact handle, StateFact key, string operation, StateSite site)
    {
        var reader = handle.Kind == "Reader" ? readers[handle.Data!] : null;
        var gap = unsafeOperation ?? reader?.Gap ?? (reader is null ? "unknown-reader" : null);
        string kind = "Unknown";
        if (gap is null)
        {
            kind = (operation, key.Kind, key.Type) switch
            {
                ("Indexer", "Constant", "string") => "Named",
                ("GetOrdinal", "Constant", "string") => "GetOrdinal",
                (_, "Constant", "int") => "Ordinal",
                (_, "DerivedOrdinal", _) when key.Type == handle.Data => "NameDerived",
                _ => "Unknown"
            };
        }
        reads.Add(new(site, reader is null ? null : handle.Data, gap is null ? reader!.Execution : null,
            kind, kind == "Unknown" ? null : key.Data, gap ?? (kind == "Unknown" ? "unresolved-ordinal-or-name" : null),
            kind == "NameDerived" && key.Origin != null ? ordinalLookups[key.Origin] : null));
        if (kind != "GetOrdinal") return StateFact.Unknown;
        ordinalLookups[site.Id] = site;
        return new("DerivedOrdinal", key.Data, handle.Data, site.Id);
    }

    private bool Invalidate(StateFact value, string reason, StateSite site)
    {
        var id = value.Data;
        if (id is null || value.Kind is not ("Command" or "Collection" or "Parameter" or "Reader")) return false;
        gaps.Add(new(site, reason));
        if (value.Kind == "Reader") readers[id].Gap = reason;
        if (value.Kind == "Parameter")
        {
            parameters[id].Gap = reason;
            parameters[id].OwnershipUnknown = true;
            parameters[id].Evidence.Add(site);
        }
        var owners = value.Kind switch
        {
            "Parameter" => commands.Where(pair => pair.Value.Members.Contains(id)).Select(pair => pair.Key),
            "Reader" => [readers[id].Command],
            _ => new[] { id }
        };
        foreach (var owner in owners)
        {
            if (!commands.TryGetValue(owner, out var cmd)) continue;
            cmd.Gap ??= reason;
            cmd.Evidence.Add(site);
            foreach (var member in cmd.Members)
            {
                parameters[member].Gap ??= reason;
                parameters[member].OwnershipUnknown = true;
            }
            foreach (var reader in readers.Values.Where(r => r.Command == owner)) reader.Gap ??= reason;
        }
        return true;
    }

    private void Barrier(string reason, StateSite site)
    {
        unsafeOperation ??= reason;
        gaps.Add(new(site, reason));
        unsafeSite ??= site;
    }
}
