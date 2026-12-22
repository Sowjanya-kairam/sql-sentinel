using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record InputExecution(ExecutionSnapshot Snapshot, InputCheck[] Checks);
internal sealed record InputMethod(string Method, StateSite Declaration, ReaderAccess[] Reads, StateGap[] Gaps,
    InputExecution[] Executions);
internal sealed record InputDocument(string Project, string Framework, SourceFile Source, InputMethod[] Methods);

internal static class InputPair
{
    internal static InputDocument[] Evaluate(RevisionInventory app, BindingResult binding, SqlRevision oldSql,
        SqlRevision newSql, string databaseRole, bool databaseAvailable = true) =>
        binding.Projects.Select(project => new InputDocument(project.Project, project.Framework,
            app.Files.Single(file => file.Path == project.Document),
            project.ExecutionState!.Select(method => new InputMethod(method.Method, method.Declaration,
                method.Reads, method.Gaps, method.Executions.Select(call => new InputExecution(call,
                    databaseAvailable && binding.Gaps.Length == 0
                        ? OptionalInputCheck.Evaluate(oldSql, newSql, databaseRole, app.Role, call)
                        : [])).ToArray())).ToArray())).ToArray();
}
