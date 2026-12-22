using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using SqlSentinel.Analysis;

namespace SqlSentinel.Local;

public sealed class SnapshotSession : IDisposable
{
    public Acquisition Manifest { get; }
    public string DirectoryPath { get; }

    internal SnapshotSession(string path, Acquisition manifest) => (DirectoryPath, Manifest) = (path, manifest);
    public void Dispose() => Directory.Delete(DirectoryPath, true);
}

public static class SnapshotReader
{
    private sealed record Entry(string Mode, string Type, string Id);
    private static readonly StringComparison Exact = StringComparison.Ordinal;

    private static void CheckPath(string path)
    {
        if (path.Length > 1024 || path.Split('/').Any(p => p.Length is 0 or > 200 ||
            p is "." or ".." || p.EndsWith('.') || p.EndsWith(' ') ||
            p.Equals(".git", StringComparison.OrdinalIgnoreCase) ||
            p.Any(c => char.IsControl(c) || "<>:\"\\|?*".Contains(c)) ||
            Regex.IsMatch(p, @"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)))
            throw new InputError("unsafe-path", "Select an unambiguous relative Git path inside the repository.");
    }

    public static SnapshotSession Acquire(string repository, string key, Selection old, Selection proposed,
        CancellationToken cancellation = default)
    {
        cancellation.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(key)) throw new ArgumentException("Supply a logical repository key.");
        string temp = Path.TrimEndingDirectorySeparator(Path.GetTempPath());
        for (var ancestor = new DirectoryInfo(temp); ancestor != null; ancestor = ancestor.Parent)
            if (!ancestor.Exists || ancestor.LinkTarget != null)
                throw new ArgumentException("Select an ordinary temporary directory without linked ancestors.");
        string relative = Path.GetRelativePath(Path.GetFullPath(repository), temp);
        if (relative != ".." && !relative.StartsWith("../", Exact))
            throw new ArgumentException("The temporary workspace must be outside the source repository.");
        var scratch = Directory.CreateTempSubdirectory("sql-sentinel-input-");
        try
        {
            GitStore? store = null;
            InputError? repositoryError = Guard(() => store = new GitStore(repository, cancellation));
            var resolved = new Dictionary<string, (string? Commit, InputError? Error)>(StringComparer.Ordinal);
            foreach (var selector in new[] { old.Selector, proposed.Selector }.Distinct(StringComparer.Ordinal))
            {
                string? id = null;
                var error = repositoryError ?? Guard(() => id = store!.Resolve(selector));
                resolved.Add(selector, (id, error));
            }
            RevisionInventory Load(string role, Selection selection)
            {
                var (commit, error) = resolved[selection.Selector];
                List<InputGap> gaps = [];
                List<SourceFile> files = [];
                string? tree = null;
                if (error == null)
                {
                    error = Guard(() => {
                        tree = store!.Text("rev-parse", commit + "^{tree}");
                        ReadSide(store, tree, selection, Path.Combine(scratch.FullName, role), files, gaps);
                    });
                }
                if (error != null)
                    gaps.Add(new("revision", error.Code, selection.Selector, error.Message));
                return new(role, selection, commit, tree, files.OrderBy(f => f.Path, StringComparer.Ordinal).ToArray(), gaps);
            }
            return new(scratch.FullName, new(key, store?.Format, Load("old", old), Load("new", proposed)));
        }
        catch { scratch.Delete(true); throw; }
    }

    private static InputError? Guard(Action action)
    {
        try { action(); return null; }
        catch (InputError error) { return error; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException
            or System.Xml.XmlException or System.ComponentModel.Win32Exception or ArgumentException)
        {
            return new("input-unavailable", "Check repository access, path encoding, project declaration and Git installation.");
        }
    }

    internal static void ReadSide(GitStore store, string tree, Selection selection, string root,
        List<SourceFile> files, List<InputGap> gaps)
    {
        var entries = new SortedDictionary<string, Entry>(StringComparer.Ordinal);
        var spellings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var collisions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var listing = GitStore.Utf8.GetString(store.Read(2_000_000, "ls-tree", "-r", "-t", "-z", "--full-tree", tree));
        foreach (var row in listing.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            int tab = row.IndexOf('\t');
            var path = row[(tab + 1)..];
            if (!spellings.Add(path)) collisions.Add(path);
            var fields = row[..tab].Split(' ');
            entries.Add(path, new(fields[0], fields[1], fields[2]));
            if (entries.Count > 4096) throw new InputError("inventory-limit", "Select a smaller trusted fixture.");
        }
        Directory.CreateDirectory(root);
        var loaded = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        int remaining = 32 * 1024 * 1024;
        var checkedAttributes = new HashSet<string>(StringComparer.Ordinal);
        void CheckSelectedPath(string path)
        {
            CheckPath(path);
            for (string? part = path; part != null; part = Path.GetDirectoryName(part))
            {
                if (collisions.Contains(part))
                    throw new InputError("path-collision", $"Resolve competing path spellings at {part}.");
                string attributes = Path.Combine(part, ".gitattributes");
                if (!checkedAttributes.Contains(attributes) && entries.TryGetValue(attributes, out var attr))
                {
                    if (attr.Mode != "100644" || GitStore.Utf8.GetString(store.Blob(attr.Id, 16384)).Split('\n')
                        .Any(l => l.Trim() is not ("" or "* -text") && !l.TrimStart().StartsWith('#')))
                        throw new InputError("unsupported-attributes", $"Review filter and LFS attributes at {attributes}.");
                    checkedAttributes.Add(attributes);
                }
            }
        }
        byte[] Copy(string path, string fileRole, string? owner = null)
        {
            CheckSelectedPath(path);
            if (loaded.TryGetValue(path, out var existing)) return existing;
            if (!entries.TryGetValue(path, out var entry)) throw new InputError("missing-file", $"Supply the committed file {path}.");
            if (entry.Type != "blob" || entry.Mode is not ("100644" or "100755"))
                throw new InputError("unsupported-entry", $"Supply regular committed bytes for {path}.");
            var bytes = store.Blob(entry.Id, Math.Min(remaining, 4 * 1024 * 1024));
            if (bytes.AsSpan().StartsWith("version https://git-lfs.github.com/spec/v1"u8))
                throw new InputError("lfs-pointer", $"Supply ordinary committed source for {path}.");
            if (path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".sql", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<byte> raw = bytes;
                try
                {
                    if (raw.StartsWith(Encoding.UTF32.Preamble) || raw.StartsWith(new byte[] {0, 0, 0xfe, 0xff}))
                        throw new DecoderFallbackException();
                    if (raw.StartsWith(Encoding.Unicode.Preamble) || raw.StartsWith(Encoding.BigEndianUnicode.Preamble))
                        new UnicodeEncoding(raw[0] == 0xfe, true, true).GetCharCount(raw[2..]);
                    else GitStore.Utf8.GetCharCount(raw);
                }
                catch (DecoderFallbackException)
                {
                    throw new InputError("source-encoding", $"Supply unambiguous UTF-8 or BOM-marked UTF-16 source for {path}.");
                }
            }
            remaining -= bytes.Length;
            var target = Path.Combine(root, path);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            using (var stream = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                stream.Write(bytes);
            File.SetAttributes(target, FileAttributes.ReadOnly);
            var digest = SHA256.HashData(bytes);
            if (!SHA256.HashData(File.ReadAllBytes(target)).SequenceEqual(digest))
                throw new InputError("copy-integrity", $"Check temporary storage for {path}.");
            files.Add(new(path, entry.Mode, entry.Id, bytes.Length, Convert.ToHexStringLower(digest), fileRole, owner));
            loaded.Add(path, bytes);
            return bytes;
        }
        void Scope(string scope, string subject, Action read)
        {
            var error = Guard(read);
            if (error != null) gaps.Add(new(scope, error.Code, subject, error.Message));
        }
        Scope("database", selection.Procedures, () => {
            string procedures = selection.Procedures.EndsWith('/') ? selection.Procedures[..^1] : selection.Procedures;
            CheckSelectedPath(procedures);
            if (!entries.TryGetValue(procedures, out var dir) || dir.Type != "tree")
                throw new InputError("missing-directory", "Select a committed effective procedure directory.");
            var sql = entries.Where(e => e.Key.StartsWith(procedures + "/", Exact) &&
                (e.Key.EndsWith(".sql", StringComparison.OrdinalIgnoreCase) || e.Value.Mode is "160000" or "120000")).ToArray();
            if (sql.Length == 0) throw new InputError("empty-procedures", "Supply committed effective SQL files.");
            foreach (var item in sql) Copy(item.Key, "procedure");
        });
        Scope("application", selection.Project, () => {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            void Project(string path)
            {
                CheckPath(path);
                if (!path.EndsWith(".csproj", Exact)) throw new InputError("project-format", "Select an SDK-style C# project.");
                if (!seen.Add(path)) return;
                if (!path.Contains('/')) throw new InputError("unsupported-project-root", "Select a project in a dedicated subtree.");
                using var reader = System.Xml.XmlReader.Create(new MemoryStream(Copy(path, "project", path)),
                    new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit });
                var xml = XElement.Load(reader);
                if (xml.Name != "Project" || (string?)xml.Attribute("Sdk") != "Microsoft.NET.Sdk" ||
                    xml.DescendantsAndSelf().Attributes("Condition").Any() ||
                    xml.Elements().Any(e => e.Name != "ItemGroup" && e.Name != "PropertyGroup") ||
                    xml.Elements("ItemGroup").Elements().Any(e => e.Name != "PackageReference" && e.Name != "ProjectReference") ||
                    xml.Elements("PropertyGroup").Elements().Any(e => e.Name.LocalName is not
                        ("TargetFramework" or "Nullable" or "RestorePackagesWithLockFile" or "OutputType")))
                    throw new InputError("unsupported-project", $"Provide a simple unconditional SDK project for {path}.");
                var targets = xml.Elements("PropertyGroup").Elements("TargetFramework").Select(e => e.Value).ToArray();
                if (!targets.SequenceEqual(new[] {selection.Framework}))
                    throw new InputError("target-unavailable", $"Check the declared target framework for {path}.");
                string dir = Path.GetDirectoryName(path)!;
                for (string? ancestor = dir; ancestor != null; ancestor = Path.GetDirectoryName(ancestor))
                {
                    foreach (var name in new[] {"global.json", "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "NuGet.Config"})
                    {
                        string config = Path.Combine(ancestor, name);
                        if (!entries.ContainsKey(config)) continue;
                        Copy(config, "configuration");
                        if (name.StartsWith("Directory.", Exact))
                            throw new InputError("unsupported-import", $"Review project inputs from {config} before claiming closure.");
                    }
                }
                foreach (var item in entries.Where(e => e.Value.Type != "tree" &&
                    (dir.Length == 0 || e.Key.StartsWith(dir + "/", Exact)))) Copy(item.Key, "project-input", path);
                foreach (var reference in xml.Elements("ItemGroup").Elements("ProjectReference"))
                {
                    if (reference.HasElements || reference.Attributes().Any(a => a.Name != "Include"))
                        throw new InputError("unsupported-reference", $"Review project reference metadata in {path}.");
                    var include = (string?)reference.Attribute("Include") ?? "";
                    if (include.Length == 0 || include.StartsWith('/') || include.Contains('$') || include.Contains(';'))
                        throw new InputError("unsupported-reference", $"Provide a literal local ProjectReference in {path}.");
                    var parts = dir.Split('/', StringSplitOptions.RemoveEmptyEntries).ToList();
                    foreach (var part in include.Split('/'))
                    {
                        if (part == ".." && parts.Count > 0) parts.RemoveAt(parts.Count - 1);
                        else if (part != ".") { CheckPath(part); parts.Add(part); }
                    }
                    Project(string.Join('/', parts));
                }
            }
            if (selection.Solution is string solution)
            {
                CheckPath(solution);
                if (!solution.EndsWith(".sln", Exact))
                    throw new InputError("solution-format", "Select a classic solution and an explicit C# member project.");
                string text = GitStore.Utf8.GetString(Copy(solution, "solution")).TrimStart('\uFEFF');
                string directory = Path.GetDirectoryName(solution)!;
                var members = Regex.Matches(text, """^Project\("\{[0-9a-fA-F-]+\}"\) = "[^"]+", "([^"]+)", "\{[0-9a-fA-F-]+\}"\r?$""",
                    RegexOptions.Multiline).Select(m => Path.Combine(directory, m.Groups[1].Value.Replace('\\', '/')));
                if (members.Count(p => p == selection.Project) != 1)
                    throw new InputError("solution-member", "Select an explicit unique project entry in the solution.");
            }
            Project(selection.Project);
        });
    }
}
