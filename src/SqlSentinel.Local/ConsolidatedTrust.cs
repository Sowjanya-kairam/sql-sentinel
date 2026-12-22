using System.Text;
using System.Text.Json;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record ConsolidatedFile(string Mode, string Blob, int Length, string Sha256);
internal sealed record ConsolidatedRevision(string Commit, string Tree, Dictionary<string, ConsolidatedFile> Files);
internal sealed record ConsolidatedSelection(string Solution, string Project, string ReferencedProject, string Framework, string Procedures);
internal sealed record ExactToolchain(string Sdk, string Runtime, string MsBuild, string RollForward, Dictionary<string, string> Tools)
{
    internal bool MatchesResolver(string sdk, string msbuild) => sdk == Sdk && msbuild == MsBuild;
}
internal sealed record ArchiveInventory(string Sha256);

internal sealed record ConsolidatedTrust(string Profile, string RepositoryKey, string ObjectFormat, ConsolidatedSelection Selection,
    ExactToolchain ExactToolchain, ArchiveInventory PackageArchives, Dictionary<string, ConsolidatedRevision> Revisions)
{
    internal const string Key = "orderflow-consolidated";

    internal static ConsolidatedTrust Load(byte[] archives)
    {
        using var stream = typeof(ConsolidatedTrust).Assembly.GetManifestResourceStream("SqlSentinel.Local.ConsolidatedTrust.json");
        var trust = JsonSerializer.Deserialize<ConsolidatedTrust>(stream!, JsonSerializerOptions.Web)!;
        string normalized = Encoding.UTF8.GetString(archives).Replace("\r\n", "\n", StringComparison.Ordinal);
        if (TrustedProfile.Digest(Encoding.UTF8.GetBytes(normalized)) != trust.PackageArchives.Sha256 ||
            trust.RepositoryKey != Key || trust.ObjectFormat != "sha1" || trust.Selection.Solution != TrustedProfile.Solution ||
            trust.Selection.Project != TrustedProfile.App || trust.Selection.ReferencedProject != TrustedProfile.Data ||
            trust.Selection.Framework != TrustedProfile.Target || trust.ExactToolchain.RollForward != "disable")
            throw new InvalidDataException();
        return trust;
    }

    internal static bool IsProjectInput(string path) =>
        path is "global.json" or TrustedProfile.Solution || path.StartsWith("src/", StringComparison.Ordinal);

    internal bool Admits(RevisionInventory side)
    {
        if (side.Selection.Procedures != Selection.Procedures || side.Gaps.Count != 0) return false;
        var selected = Revisions[side.Role].Files.Where(pair => IsProjectInput(pair.Key) ||
            pair.Key.StartsWith(Selection.Procedures, StringComparison.Ordinal)).OrderBy(pair => pair.Key, StringComparer.Ordinal);
        return selected.SequenceEqual(side.Files.Select(file => new KeyValuePair<string, ConsolidatedFile>(file.Path,
            new(file.Mode, file.Blob, file.Length, file.Sha256)))) &&
            side.Files.All(file => (file.Role == "procedure") == file.Path.StartsWith(Selection.Procedures, StringComparison.Ordinal));
    }

    internal bool SqlBytesMatch(string directory, RevisionInventory side)
    {
        foreach (var file in side.Files.Where(file => file.Role == "procedure"))
        {
            var path = Path.Combine(directory, side.Role, file.Path);
            var info = new FileInfo(path);
            if (!info.Exists || info.Length != file.Length || TrustedProfile.Hash(path) != file.Sha256)
                return false;
        }
        return true;
    }
}
