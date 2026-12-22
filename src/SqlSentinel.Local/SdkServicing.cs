using System.Text;
using System.Text.Json;
using static SqlSentinel.Local.TrustedProfile;

namespace SqlSentinel.Local;

internal sealed record SdkProvenance(string Qualification, string EvidenceSha256, string BindingSha256, string Reason,
    string RequestedSdk, string EffectiveSdk, string Runtime, string MSBuild,
    string OriginalUtf8, string OriginalSha256, string EffectiveUtf8, string EffectiveSha256);

internal sealed record SdkServicing(string Qualification, string EvidenceSha256, string BindingSha256,
    string RequestedSdk, string EffectiveSdk, string Runtime, string MSBuild, string OriginalSha256,
    string EffectiveSha256, Dictionary<string, string> Tools)
{
    // Pin the distributed extract of T05.1 production.json independently of the operator's selection.
    private const string ReceiptHash = "b221a9087d7458c1e532c490d70d0e5eb6286e13a93c9b7d35065f21a555c9fe";
    internal const string ReceiptName = "OrderFlowServicing.json";

    internal static SdkServicing Load(string authorization)
    {
        string path = Path.Combine(AppContext.BaseDirectory, ReceiptName);
        if (authorization != "T05.1" || !File.Exists(path) || new FileInfo(path).Length > 4096)
            throw new InvalidDataException();
        return VerifyReceipt(File.ReadAllBytes(path));
    }

    internal static SdkServicing VerifyReceipt(byte[]? bytes)
    {
        if (bytes == null) throw new InvalidDataException();
        // Only the distributed JSON receipt permits Git checkout line-ending conversion.
        string receipt = Encoding.UTF8.GetString(bytes).Replace("\r\n", "\n", StringComparison.Ordinal);
        if (Digest(Encoding.UTF8.GetBytes(receipt)) != ReceiptHash) throw new InvalidDataException();
        return JsonSerializer.Deserialize<SdkServicing>(receipt, JsonSerializerOptions.Web)!;
    }

    internal bool QualifiedTools(string runtime) =>
        runtime == Runtime && Tools.Count == 6 && Tools.All(pair =>
            Hash(Path.Combine(DotnetRoot, pair.Key)) == pair.Value);

    internal bool MatchesResolver(string sdk, string msbuild) => sdk == EffectiveSdk && msbuild == MSBuild;

    internal SdkProvenance Select(byte[] original)
    {
        if (Digest(original) != OriginalSha256 || RequestedSdk != "10.0.115" || EffectiveSdk != "10.0.116")
            throw new InvalidDataException();
        string frozen = Encoding.UTF8.GetString(original);
        string effective = frozen.Replace(RequestedSdk, EffectiveSdk, StringComparison.Ordinal);
        if (Digest(Encoding.UTF8.GetBytes(effective)) != EffectiveSha256) throw new InvalidDataException();
        return new(Qualification, EvidenceSha256, BindingSha256, "Explicitly authorized OrderFlow R01 security servicing",
            RequestedSdk, EffectiveSdk, Runtime, MSBuild, frozen, OriginalSha256, effective, EffectiveSha256);
    }
}
