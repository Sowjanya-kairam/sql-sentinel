using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.CodeAnalysis.Text;
using SqlSentinel.Analysis;

namespace SqlSentinel.Web.Impact;

public sealed record ImpactProcedure(string Id, string Explanation)
{
    internal string FilePath => $"sql/procedures/{Id}.sql";
}

public sealed record ImpactSample(string Id, string Procedure, string Label, string Explanation);

internal sealed record CapturedMethod(MethodState State);
internal sealed record CapturedDocument(string Project, string Framework, SourceFile Source, CapturedMethod[] Methods);
internal sealed record CapturedFacts(string Profile, string RuleSet, RevisionInventory Application, CapturedDocument[] Documents,
    string Rc1Candidate, string BaselineCaptureSha256, string DbFirstCaptureSha256);

internal sealed class ImpactCatalog
{
    // Pin the separately generated projection of the original RC1 output.
    internal const string FactsSha256 = "646e8a96fef532d898f3191b69d9e3fa8e227f7ce9fd0cd9c574f80b12a27d67";
    internal const int UploadLimit = 64 * 1024;
    internal static readonly UTF8Encoding Utf8 = new(false, true);
    internal static readonly IReadOnlyList<ImpactProcedure> Procedures = Array.AsReadOnly(new[]
    {
        new ImpactProcedure("billing.ReadInvoice", "Named result columns and optional inputs"),
        new ImpactProcedure("sales.ReadOrder", "Required inputs"),
        new ImpactProcedure("sales.ReadOrderStatus", "Removed inputs")
    });
    internal static readonly IReadOnlyList<ImpactSample> Samples = Array.AsReadOnly(new[]
    {
        new ImpactSample("add-required-input", "sales.ReadOrder", "SP-001 · Add required input", "The caller omits the new @CustomerId input."),
        new ImpactSample("remove-input", "sales.ReadOrderStatus", "SP-002 · Remove supplied input", "The caller still supplies @IncludeCancelled."),
        new ImpactSample("add-optional-input", "billing.ReadInvoice", "SP-004 · Add optional input", "The existing caller can omit @CustomerId."),
        new ImpactSample("remove-named-column", "billing.ReadInvoice", "SP-008 · Remove named column", "The caller still looks up CustomerId.")
    });

    private readonly Dictionary<SourceFile, byte[]> sources;
    internal CapturedFacts Facts { get; }

    internal ImpactCatalog(string root)
    {
        using var data = Resource("Impact.ImpactFacts.json");
        using var buffer = new MemoryStream();
        data.CopyTo(buffer);
        var bytes = buffer.ToArray();
        if (Digest(bytes) != FactsSha256)
            throw new InvalidDataException("The qualified fact bundle fingerprint did not match.");
        Facts = JsonSerializer.Deserialize<CapturedFacts>(bytes) ?? throw new InvalidDataException();
        var profile = OrderFlowProfile.All[0];
        if (Facts.Profile != "orderflow-consolidated-linux-v1" || Facts.RuleSet != "structural-rules-v1" ||
            Facts.Application.Role != "old" || Facts.Application.Commit != profile.Baseline.Commit ||
            Facts.Application.Tree != profile.Baseline.Tree || Facts.Application.Gaps.Count != 0)
            throw new InvalidDataException("The captured inputs are outside the qualified Consolidated baseline.");

        var files = Facts.Application.Files.Where(file => file.Role == "procedure").ToArray();
        if (!files.Select(file => file.Path).Order(StringComparer.Ordinal)
                .SequenceEqual(Procedures.Select(procedure => procedure.FilePath).Order(StringComparer.Ordinal)) ||
            Facts.Documents.Any(document => !Facts.Application.Files.Contains(document.Source)))
            throw new InvalidDataException("The captured source inventory is inconsistent.");

        string baseline = Path.Combine(root, "rc1/reference/orderflow-consolidated");
        sources = [];
        foreach (var file in files.Concat(Facts.Documents.Select(document => document.Source)).Distinct())
        {
            // Only pinned paths from the verified fact bundle reach this read.
            var path = Path.Combine(baseline, "old", file.Path);
            if (!File.Exists(path) && file.Role == "project-input")
                path = Path.Combine(baseline, "common", file.Path);
            var info = new FileInfo(path);
            if (!info.Exists || info.Length != file.Length || info.LinkTarget != null)
                throw new InvalidDataException("A qualified source is unavailable.");
            var source = File.ReadAllBytes(path);
            if (source.Length != file.Length || Digest(source) != file.Sha256)
                throw new InvalidDataException("A qualified source fingerprint did not match.");
            sources.Add(file, source);
        }
    }

    internal SourceFile OriginalFile(ImpactProcedure procedure) =>
        Facts.Application.Files.Single(file => file.Role == "procedure" && file.Path == procedure.FilePath);

    internal byte[] Read(SourceFile file) => sources[file];

    internal static Stream Resource(string name) =>
        typeof(ImpactCatalog).Assembly.GetManifestResourceStream("SqlSentinel.Web." + name)
        ?? throw new InvalidDataException("An impact checker resource is unavailable.");

    internal static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    internal static string Decode(byte[] bytes) =>
        Utf8.GetString(bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? bytes.AsSpan(3) : bytes);

    internal static SourceText Text(byte[] bytes) => SourceText.From(Decode(bytes));

    internal static bool ValidRange(SourceText text, Anchor range)
    {
        bool Boundary(int index) => index == 0 || index == text.Length ||
            !(text[index - 1] == '\r' && text[index] == '\n') &&
            !(char.IsHighSurrogate(text[index - 1]) && char.IsLowSurrogate(text[index]));

        return range.Offset >= 0 && range.Offset <= text.Length && range.Length >= 0 &&
            range.Length <= text.Length - range.Offset && Boundary(range.Offset) && Boundary(range.Offset + range.Length) &&
            Anchor.From(text, new TextSpan(range.Offset, range.Length)) == range;
    }
}
