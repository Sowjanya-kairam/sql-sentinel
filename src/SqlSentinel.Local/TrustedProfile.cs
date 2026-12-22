using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

internal sealed record WorkRequest(string RepositoryKey, RevisionInventory Side, Dictionary<string, byte[]> Inputs, string ArchiveRoot, string? Servicing, bool Recover, bool FourRules = false);
internal sealed record ApprovedRevision(string Commit, string Tree, Dictionary<string, string> Files);
internal sealed record TrustedProfile(Dictionary<string, ApprovedRevision> Revisions, Dictionary<string, string> Archives,
    Dictionary<string, string> Tools)
{
    internal const string Id = "orderflow-r01-linux-v1";
    internal const string R01Key = "orderflow-r01";
    internal ConsolidatedTrust? Consolidated { get; init; }
    internal string ProfileId => Consolidated?.Profile ?? Id;
    internal string Sdk => Path.Combine(DotnetRoot, "sdk", Consolidated?.ExactToolchain.Sdk ?? "10.0.115");
    internal const string App = "src/OrderFlow.App/OrderFlow.App.csproj";
    internal const string Data = "src/OrderFlow.Data/OrderFlow.Data.csproj";
    internal static readonly string DotnetRoot = Path.GetFullPath("../../..", System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory());
    internal static readonly string Dotnet = Path.Combine(DotnetRoot, "dotnet");
    internal const string Solution = "OrderFlow.sln";
    internal const string Target = "net10.0";
    internal static TrustedProfile Load() => Load(R01Key)!;

    internal static TrustedProfile? Load(string repositoryKey)
    {
        if (repositoryKey is not (R01Key or ConsolidatedTrust.Key)) return null;
        using var stream = typeof(TrustedProfile).Assembly.GetManifestResourceStream("SqlSentinel.Local.OrderFlowProfile.json");
        using var buffer = new MemoryStream();
        stream!.CopyTo(buffer);
        byte[] bytes = buffer.ToArray();
        var r01 = JsonSerializer.Deserialize<TrustedProfile>(bytes, JsonSerializerOptions.Web)!;
        if (repositoryKey == R01Key) return r01;
        var trust = ConsolidatedTrust.Load(bytes);
        return new(trust.Revisions.ToDictionary(pair => pair.Key, pair => new ApprovedRevision(pair.Value.Commit,
            pair.Value.Tree, pair.Value.Files.Where(file => ConsolidatedTrust.IsProjectInput(file.Key))
                .ToDictionary(file => file.Key, file => file.Value.Sha256))), r01.Archives, trust.ExactToolchain.Tools)
        {
            Consolidated = trust
        };
    }
    internal static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    internal static string Hash(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    internal bool QualifiedTools() => Environment.Version.ToString() == (Consolidated?.ExactToolchain.Runtime ?? "10.0.15") &&
        (Consolidated == null || Tools.Count == 6) &&
        Tools.All(pair => Hash(Path.Combine(DotnetRoot, pair.Key)) == pair.Value);

    internal bool Admits(RevisionInventory side)
    {
        if (!Revisions.TryGetValue(side.Role, out var pin) || side.Commit != pin.Commit || side.Tree != pin.Tree ||
            side.Selection.Project != App || side.Selection.Framework != Target || side.Selection.Solution != Solution ||
            side.Gaps.Any(g => g.Scope != "database")) return false;
        if (Consolidated != null) return Consolidated.Admits(side);
        var files = side.Files.Where(f => f.Role != "procedure").ToArray();
        return files.Length == pin.Files.Count && pin.Files.All(pair =>
            files.Any(f => f.Path == pair.Key && f.Mode == "100644" && f.Sha256 == pair.Value));
    }

    internal void Materialize(WorkRequest request, SdkProvenance? selection)
    {
        if (!Admits(request.Side)) throw new InvalidDataException();
        foreach (var (path, digest) in Revisions[request.Side.Role].Files)
        {
            var bytes = request.Inputs[path];
            if (Digest(bytes) != digest) throw new InvalidDataException();
            if (path == "global.json" && selection != null)
                bytes = System.Text.Encoding.UTF8.GetBytes(selection.EffectiveUtf8);
            var file = Path.Combine("source", path);
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            using (var output = File.Open(file, FileMode.CreateNew)) output.Write(bytes);
            File.SetAttributes(file, FileAttributes.ReadOnly);
        }
        foreach (var name in new[] { "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props",
            "Directory.Build.rsp", "MSBuild.rsp", "Directory.Solution.props", "Directory.Solution.targets", ".editorconfig" })
            if (File.Exists("/tmp/" + name) || File.Exists("/" + name)) throw new InvalidDataException();
    }

    internal static Dictionary<string, string> Packages()
    {
        using var json = JsonDocument.Parse(File.ReadAllBytes("source/src/OrderFlow.Data/packages.lock.json"));
        return json.RootElement.GetProperty("dependencies").GetProperty(Target).EnumerateObject().ToDictionary(
            p => p.Name + "/" + p.Value.GetProperty("resolved").GetString(), p => p.Value.GetProperty("contentHash").GetString()!);
    }

    internal void PrepareFeed(string cache)
    {
        Directory.CreateDirectory("feed");
        var mappings = new List<string>();
        foreach (string identity in Packages().Keys)
        {
            string key = identity.ToLowerInvariant();
            string name = key.Replace('/', '.') + ".nupkg";
            string path = Path.Combine(cache, key, name);
            if (new FileInfo(path).Length > 64 * 1024 * 1024) throw new InvalidDataException();
            byte[] bytes = File.ReadAllBytes(path);
            if (Convert.ToBase64String(SHA512.HashData(bytes)) != Archives[name]) throw new InvalidDataException();
            File.WriteAllBytes("feed/" + name, bytes);
            File.SetAttributes("feed/" + name, FileAttributes.ReadOnly);
            mappings.Add($"<package pattern=\"{identity.Split('/')[0]}\"/>");
        }
        File.WriteAllText("NuGet.Config", $"""
            <configuration>
              <packageSources><clear/><add key="verified" value="{Path.GetFullPath("feed")}"/></packageSources>
              <packageSourceMapping><packageSource key="verified">{string.Concat(mappings)}</packageSource></packageSourceMapping>
            </configuration>
            """);
    }

    internal static HashSet<string> VerifyAssets(string project)
    {
        var expected = Packages();
        using var doc = JsonDocument.Parse(File.ReadAllBytes($"artifacts/obj/{project}/project.assets.json"));
        var root = doc.RootElement;
        var target = root.GetProperty("targets").GetProperty(Target);
        var libraries = root.GetProperty("libraries").EnumerateObject()
            .Where(p => p.Value.GetProperty("type").GetString() == "package").ToArray();
        if (libraries.Length != expected.Count) throw new InvalidDataException();
        var references = new HashSet<string>();
        foreach (var library in libraries)
        {
            string id = library.Name;
            if (library.Value.GetProperty("sha512").GetString() != expected[id]) throw new InvalidDataException();
            var entry = target.GetProperty(id);
            if (!entry.TryGetProperty("compile", out var compile)) continue;
            using var archive = ZipFile.OpenRead("feed/" + id.ToLowerInvariant().Replace('/', '.') + ".nupkg");
            foreach (var asset in compile.EnumerateObject().Where(a => a.Name.EndsWith(".dll", StringComparison.Ordinal)))
            {
                string file = Path.GetFullPath(Path.Combine("packages", id.ToLowerInvariant(), asset.Name));
                using var stream = archive.GetEntry(asset.Name)!.Open();
                if (Hash(file) != Convert.ToHexStringLower(SHA256.HashData(stream))) throw new InvalidDataException();
                references.Add(file);
            }
        }
        return references;
    }
}
