using System.Text.Json;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

internal static class ConsolidatedChecks
{
    internal static async Task Run(string repository, string trustPath, string sqlOutput)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(trustPath));
        var trust = document.RootElement;
        var pins = trust.GetProperty("revisions");
        var selected = trust.GetProperty("selection");
        string key = Field(trust, "repositoryKey");
        var old = new Selection(Field(pins.GetProperty("old"), "commit"), Field(selected, "project"),
            Field(selected, "framework"), Field(selected, "procedures"), Field(selected, "solution"));
        var proposed = old with { Selector = Field(pins.GetProperty("new"), "commit") };
        int passed = 0;
        void Check(bool condition, string label)
        {
            if (!condition) throw new InvalidDataException(label);
            Console.WriteLine("PASS " + label);
            passed++;
        }

        using var pair = SnapshotReader.Acquire(repository, key, old, proposed);
        Check(pair.Manifest.RepositoryKey == key && pair.Manifest.ObjectFormat == Field(trust, "objectFormat"),
            "consolidated repository identity");
        List<SqlRevision> revisions = [];
        foreach (var side in new[] { pair.Manifest.Old, pair.Manifest.New })
        {
            var pin = pins.GetProperty(side.Role);
            Check(side.Commit == Field(pin, "commit") && side.Tree == Field(pin, "tree") &&
                side.Selection == (side.Role == "old" ? old : proposed) && side.Gaps.Count == 0, side.Role + " selection");
            var selectedFiles = pin.GetProperty("files").EnumerateObject().Where(f =>
                f.Name == "global.json" || f.Name == "OrderFlow.sln" || f.Name.StartsWith("src/", StringComparison.Ordinal) ||
                f.Name.StartsWith("sql/procedures/", StringComparison.Ordinal)).ToArray();
            Check(side.Files.Select(f => f.Path).SequenceEqual(selectedFiles.Select(f => f.Name)), side.Role + " selected paths");
            foreach (var (file, label) in side.Files.Zip(selectedFiles))
            {
                var bytes = File.ReadAllBytes(Path.Combine(pair.DirectoryPath, side.Role, file.Path));
                Check(file.Mode == Field(label.Value, "mode") && file.Blob == Field(label.Value, "blob") &&
                    file.Length == label.Value.GetProperty("length").GetInt32() && file.Length == bytes.Length &&
                    file.Sha256 == Field(label.Value, "sha256") && TrustedProfile.Digest(bytes) == file.Sha256,
                    side.Role + " selected bytes " + file.Path);
            }

            var sql = SqlSnapshot.Extract(pair, side);
            Check(sql.Commit == side.Commit && sql.Tree == side.Tree && sql.InventoryComplete && !sql.HasUnresolved &&
                sql.Documents.Length == 3, side.Role + " effective SQL extraction");
            revisions.Add(sql);

            await Denied(pair, side, "qualification-denied", "R01 servicing", "T05.1");
            await Denied(pair, side with { Commit = new string('0', 40) }, "profile-denied", "unapproved commit");
            await Denied(pair, side with { Tree = new string('0', 40) }, "profile-denied", "unapproved tree");
            await Denied(pair, side with { Role = side.Role == "old" ? "new" : "old" },
                "profile-denied", "swapped revision role");
            await Denied(pair, side with { Selection = side.Selection with { Procedures = "sql/missing/" } },
                "profile-denied", "unapproved SQL selection");
            await Denied(pair, side with { Selection = side.Selection with { Framework = "net9.0" } },
                "profile-denied", "unapproved framework");
            await Denied(pair, side with { Selection = side.Selection with { Solution = null } },
                "profile-denied", "unapproved solution");
            await Denied(pair, side with { Selection = side.Selection with { Project = TrustedProfile.Data } },
                "profile-denied", "unapproved project");
            await Denied(pair, side with { Files = side.Files.Skip(1).ToArray() },
                "profile-denied", "incomplete selected inventory");
            foreach (var file in side.Files.Where(f => f.Path is "global.json" or "sql/procedures/billing.ReadInvoice.sql"))
            {
                var changedIdentity = side.Files.Select(f => f == file ? f with { Blob = new string('0', 40) } : f).ToArray();
                await Denied(pair, side with { Files = changedIdentity }, "profile-denied", "changed blob for " + file.Path);
            }
        }

        using var mislabeled = SnapshotReader.Acquire(repository, "orderflow-r01", old, proposed);
        foreach (var side in new[] { mislabeled.Manifest.Old, mislabeled.Manifest.New })
            await Denied(mislabeled, side, "profile-denied", "mislabeled consolidated revision", "T05.1");
        using var external = SnapshotReader.Acquire(repository, "external", old, proposed);
        await Denied(external, external.Manifest.Old, "profile-denied", "unknown repository key");
        using var realMismatch = SnapshotReader.Acquire(repository, key, old with { Selector = proposed.Selector }, proposed);
        await Denied(realMismatch, realMismatch.Manifest.Old, "profile-denied", "wrong pinned Git revision for old role");

        var profile = TrustedProfile.Load(key)!;
        var toolchain = profile.Consolidated!.ExactToolchain;
        Check(!toolchain.MatchesResolver("10.0.117", toolchain.MsBuild) &&
            !toolchain.MatchesResolver(toolchain.Sdk, "18.0.38.57011"), "reject unpinned SDK and MSBuild");
        var changedTools = new Dictionary<string, string>(profile.Tools) { ["dotnet"] = new string('0', 64) };
        Check(!(profile with { Tools = changedTools }).QualifiedTools(), "reject altered exact tool fingerprint");

        foreach (var path in new[] { "global.json", "src/OrderFlow.Data/InvoiceStore.cs" })
        {
            string file = Path.Combine(pair.DirectoryPath, "old", path);
            byte[] original = File.ReadAllBytes(file);
            File.SetAttributes(file, FileAttributes.Normal);
            File.AppendAllText(file, " ");
            await Denied(pair, pair.Manifest.Old, "snapshot-integrity", "altered snapshot " + path);
            File.WriteAllBytes(file, original);
            File.SetAttributes(file, FileAttributes.ReadOnly);
        }

        var changed = pair.Manifest.New.Files.First(f => f.Role == "procedure");
        string snapshot = Path.Combine(pair.DirectoryPath, "new", changed.Path);
        File.SetAttributes(snapshot, FileAttributes.Normal);
        File.AppendAllText(snapshot, " ");
        var altered = SqlSnapshot.Extract(pair, pair.Manifest.New);
        Check(altered.Documents.Single(d => d.Source.Path == changed.Path).Procedures.Length == 0 &&
            altered.Documents.Single(d => d.Source.Path == changed.Path).Gaps.Any(g => g.Code == "source-integrity") &&
            altered.Documents.Count(d => d.Procedures.Length == 1) == 2, "altered SQL snapshot has a scoped integrity gap");
        await Denied(pair, pair.Manifest.New, "snapshot-integrity", "altered procedure snapshot");

        using var output = File.Open(sqlOutput, FileMode.CreateNew);
        JsonSerializer.Serialize(output, revisions);
        Console.WriteLine($"{passed} consolidated acquisition and preflight assertions passed");

        async Task Denied(SnapshotSession session, RevisionInventory side, string code, string label, string? servicing = null)
        {
            var bound = await BindingSupervisor.Bind(session, side, default, servicing: servicing);
            Check(bound.Gaps.Single().Code == code && bound.Projects.Length == 0 &&
                bound.Tools.Length == 0 && bound.Servicing == null,
                $"{session.Manifest.RepositoryKey} {side.Role} rejects {label} ({code})");
        }
    }

    private static string Field(JsonElement obj, string name) => obj.GetProperty(name).GetString()!;
}
