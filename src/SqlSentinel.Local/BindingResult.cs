using System.Text.Json.Serialization;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record Asset(string Path, string Sha256);
internal sealed record ReferenceAsset(Asset File, string Assembly, string[] Aliases, bool EmbedInteropTypes);
internal sealed record BoundProject(string Project, string Assembly, string Framework, string[] ProjectReferences,
    string Language, string[] Defines, string Nullable, string Output, string Optimization, string Platform,
    int WarningLevel, string Cs1701Policy, Asset[] Sources, Asset[] Configs, Asset[] Analyzers,
    ReferenceAsset[] Metadata, string Document, OperationSite[] Sites, CompilerIssue[] Diagnostics,
    CompilerIssue[] WarningProbe)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public MethodState[]? ExecutionState { get; init; }
}
internal sealed record BindingResult(string Role, string? Commit, string? Tree, string Profile,
    Asset[] Tools, BoundProject[] Projects, string[] WorkspaceDiagnostics, InputGap[] Gaps)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public SdkProvenance? Servicing { get; init; }

    internal static BindingResult Failure(RevisionInventory side, string code, string subject, string profile = TrustedProfile.Id) =>
        new(side.Role, side.Commit, side.Tree, profile, [], [], [],
            [new("application", code, subject, profile == TrustedProfile.Id
                ? "Verify the selected R01 graph, qualified tools and offline assets, then repeat binding."
                : "Verify the pinned consolidated selections, qualified tools and offline assets, then repeat binding.")]);
}
