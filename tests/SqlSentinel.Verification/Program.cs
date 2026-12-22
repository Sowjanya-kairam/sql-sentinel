using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SqlSentinel.Analysis;
using SqlSentinel.Local;

if (args is ["--structural-rules" or "--structural-matrix-evidence"])
{
    StructuralRuleChecks.Run(matrixEvidence: args[0] == "--structural-matrix-evidence");
    return;
}
if (args is ["--consolidated-inputs", var consolidatedRepository, var proposedTrust, var sqlOutput])
{
    await ConsolidatedChecks.Run(consolidatedRepository, proposedTrust, sqlOutput);
    return;
}
if (args is ["--dashboard-controls", var dashboardRepository, var dashboardDirectory])
{
    await DashboardChecks.Run(dashboardRepository, dashboardDirectory);
    return;
}
if (args is ["--r01-report-controls", var reportRepository, var reportDirectory])
{
    await ReportChecks.Run(reportRepository, reportDirectory);
    return;
}
if (args is ["--release-matrix"])
{
    MatrixChecks.Run();
    return;
}
if (args is ["--optional-inputs"])
{
    OptionalInputChecks.Run();
    return;
}
if (args is ["state-verification-worker"])
{
    Environment.ExitCode = await StateChecks.RunWorker();
    return;
}
if (args is ["binding-worker"])
{
    Environment.ExitCode = await BindingWorker.Run(BindingChecks.Controls);
    return;
}
string? servicing = args is ["--binding", "--sdk-servicing", "T05.1"] ? "T05.1" : null;
bool binding = args is ["--binding"] || servicing != null;
bool sqlContracts = args is ["--sql-contracts"];
bool recovery = args is ["--execution-state", "--sdk-servicing", "T05.1"];
if (binding || sqlContracts || recovery) args = [];
string parent = Path.GetFullPath(args.Length == 0 ? "." : args[0]);
using var pins = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(parent, "evidence/implementation/T01/pinned-revisions.json")));
var manifest = pins.RootElement;
string Field(JsonElement value, string key) => value.GetProperty(key).GetString()!;
var scratch = Directory.CreateTempSubdirectory("t03-verification-");
string repo = Path.Combine(scratch.FullName, "OrderFlow é");
Directory.CreateDirectory(repo);
int passed = 0;
void Check(bool condition, string scenario)
{
    if (!condition) throw new Exception(scenario);
    passed++;
    Console.WriteLine("PASS " + scenario);
}
(byte[] Output, string Error, int Exit) Run(string program, string[] arguments, byte[]? input = null)
{
    var start = new ProcessStartInfo(program) { WorkingDirectory = repo, RedirectStandardInput = true,
        RedirectStandardOutput = true, RedirectStandardError = true };
    start.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
    start.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
    start.Environment["GIT_OPTIONAL_LOCKS"] = "0";
    foreach (string argument in arguments) start.ArgumentList.Add(argument);
    using var p = Process.Start(start)!;
    if (input != null) p.StandardInput.BaseStream.Write(input);
    p.StandardInput.Close();
    var error = p.StandardError.ReadToEndAsync();
    using var output = new MemoryStream();
    p.StandardOutput.BaseStream.CopyTo(output);
    p.WaitForExit();
    return (output.ToArray(), error.Result, p.ExitCode);
}
byte[] Git(string[] arguments, byte[]? input = null)
{
    var result = Run("/usr/bin/git", arguments, input);
    if (result.Exit != 0) throw new Exception(result.Error);
    return result.Output;
}
string GitText(params string[] arguments) => Encoding.UTF8.GetString(Git(arguments)).TrimEnd('\n');
string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
var old = new Selection(Field(manifest.GetProperty("old"), "commit"), Field(manifest, "applicationProject"),
    Field(manifest, "targetFramework"), Field(manifest, "effectiveSqlDirectory"));
var proposed = old with { Selector = Field(manifest.GetProperty("new"), "commit") };
var key = Field(manifest, "logicalRepositoryKey");
string State()
{
    // Includes HEAD, branch refs, index bytes, tracked worktree files and untracked files.
    var state = new StringBuilder(GitText("show-ref", "--head"));
    state.Append(GitText("symbolic-ref", "HEAD"));
    state.Append(Hash(File.ReadAllBytes(Path.Combine(repo, ".git/index"))));
    foreach (var name in Directory.EnumerateFiles(repo, "*", SearchOption.AllDirectories)
        .Select(p => Path.GetRelativePath(repo, p)).Where(p => !p.StartsWith(".git/")).Order(StringComparer.Ordinal))
        state.Append(name).Append(Hash(File.ReadAllBytes(Path.Combine(repo, name))));
    return state.ToString();
}
string Cli(Selection left, Selection right, int expectedExit)
{
    var dll = Path.Combine(AppContext.BaseDirectory, "SqlSentinel.Local.dll");
    var result = Run(TrustedProfile.Dotnet, [dll, "ingest", repo, key, left.Selector, right.Selector,
        left.Project, left.Framework, left.Procedures, right.Project, right.Framework, right.Procedures]);
    Check(result.Exit == expectedExit && result.Error.Length == 0, "fresh CLI exit " + expectedExit);
    return Encoding.UTF8.GetString(result.Output);
}
try
{
    var bundle = Path.Combine(parent, manifest.GetProperty("bundle").GetProperty("path").GetString()!);
    Check(Hash(File.ReadAllBytes(bundle)) == Field(manifest.GetProperty("bundle"), "sha256"), "approved bundle digest");
    Git(["init", "--template=", "--initial-branch=workspace"]);
    Git(["fetch", "--no-tags", bundle, "refs/heads/main:refs/heads/main"]);
    Git(["checkout", "-q", "main"]);
    string cleanState = State();
    if (recovery)
    {
        byte[] Recover()
        {
            var result = Run(TrustedProfile.Dotnet,
                [typeof(SnapshotReader).Assembly.Location, "recover-r01", repo, "--sdk-servicing", "T05.1"]);
            Check(result.Exit == 0 && result.Error.Length == 0, "serviced production recovery exit 0");
            return result.Output;
        }
        byte[] first = Recover();
        StateChecks.OrderFlow(first, manifest, (commit, path) => Git(["cat-file", "blob", commit + ":" + path]), Check);
        Check(first.SequenceEqual(Recover()), "fresh process and workers byte-identical " + Hash(first));
        using var pair = SnapshotReader.Acquire(repo, key, old with { Solution = "OrderFlow.sln" },
            proposed with { Solution = "OrderFlow.sln" });
        foreach (var side in new[] { pair.Manifest.Old, pair.Manifest.New })
        {
            var controls = await BindingSupervisor.Bind(pair, side, default, typeof(StateChecks).Assembly.Location,
                servicing: "T05.1", recover: true);
            Check(controls.Gaps.Length == 0, side.Role + " bound compilation controls: " +
                (controls.Gaps.FirstOrDefault()?.Subject ?? "frozen pinned state, aliases, flow, escape, async, reader provenance and spans"));
        }
        Check(cleanState == State(), "recovery preserved source, refs, index and untracked state");
        Console.WriteLine($"{passed} assertions passed");
        return;
    }
    if (sqlContracts)
    {
        string[] command = [typeof(SnapshotReader).Assembly.Location, "extract-r01", repo];
        byte[] Extract()
        {
            var result = Run(TrustedProfile.Dotnet, command);
            Check(result.Exit == 0 && result.Error.Length == 0, "fresh extract-r01 exit 0");
            return result.Output;
        }
        var first = Extract();
        ContractChecks.OrderFlow(first, manifest, (commit, path) => Git(["cat-file", "blob", commit + ":" + path]), Check);
        Check(first.SequenceEqual(Extract()), "byte-identical fresh-process SQL JSON " + Hash(first));
        ContractChecks.Controls(parent, Check);
        ContractChecks.Acquisition(repo, key, old, proposed, Check);
        Check(cleanState == State(), "SQL acquisition preserved source, HEAD, refs, index and status");
        Console.WriteLine($"{passed} assertions passed");
        return;
    }
    if (binding)
    {
        string[] command = [typeof(SnapshotReader).Assembly.Location, "bind-r01", repo];
        if (servicing != null)
        {
            var denied = Run(TrustedProfile.Dotnet, command);
            using var failure = JsonDocument.Parse(denied.Output);
            Check(denied.Exit == 1 && new[] { "Old", "New" }.All(slot =>
                failure.RootElement.GetProperty(slot).GetProperty("Gaps")[0].GetProperty("Code").GetString() == "toolchain-failed"),
                "system SDK rejected without explicit servicing authorization");
            command = [.. command, "--sdk-servicing", servicing];
        }
        byte[] Bind()
        {
            var result = Run(TrustedProfile.Dotnet, command);
            Check(result.Exit == 0 && result.Error.Length == 0, "fresh bind-r01 exit 0");
            return result.Output;
        }
        var first = Bind();
        using var report = JsonDocument.Parse(first);
        foreach (string role in new[] { "old", "new" })
        {
            string slot = role == "old" ? "Old" : "New";
            var side = report.RootElement.GetProperty(slot).Deserialize<BindingResult>()!;
            var inventory = report.RootElement.GetProperty("Manifest").GetProperty(slot).Deserialize<RevisionInventory>()!;
            var expected = manifest.GetProperty(role);
            Check(side.Commit == Field(expected, "commit") && side.Tree == Field(expected, "tree") &&
                inventory.Commit == side.Commit && inventory.Tree == side.Tree && inventory.Selection.Solution == "OrderFlow.sln" &&
                inventory.Selection.Project == old.Project && inventory.Gaps.Count == 0 && inventory.Files.All(f =>
                    f.Sha256 == Field(expected.GetProperty("files").GetProperty(f.Path), "sha256") &&
                    f.Blob == Field(expected.GetProperty("files").GetProperty(f.Path), "blob")), role + " T01 identities through T03");
            if (servicing != null)
                ServicingChecks.Verify(side, Git(["cat-file", "blob", side.Commit + ":global.json"]), Check);
            BindingChecks.Verify(side, path => GitText("cat-file", "blob", side.Commit + ":" + path), Check);
        }
        Check(cleanState == State() && GitText("status", "--porcelain").Length == 0, "clean repository preserved");
        Git(["update-ref", "refs/heads/main", old.Selector, proposed.Selector]);
        File.WriteAllText(Path.Combine(repo, old.Project), "dirty checkout");
        File.WriteAllText(Path.Combine(repo, "untracked.txt"), "preserve this");
        string before = State();
        string status = GitText("status", "--porcelain");
        Check(GitText("diff", "--cached", "--name-only").Split('\n').Length == 2, "pre-existing two-path index difference");
        Check(first.SequenceEqual(Bind()), "fresh workers and scratch roots, byte-identical JSON " + Hash(first));
        await BindingChecks.Negatives(repo, old, proposed, Check, servicing);
        if (servicing != null) await ServicingChecks.Negatives(repo, old, proposed, Check);
        Check(before == State() && GitText("status", "--porcelain") == status, "dirty source, HEAD, refs, index and status preserved");
        Console.WriteLine($"{passed} assertions passed");
        return;
    }
    string VerifyPair()
    {
        using var session = SnapshotReader.Acquire(repo, key, old, proposed);
        foreach (var side in new[] { session.Manifest.Old, session.Manifest.New })
        {
            var oracle = manifest.GetProperty(side.Role);
            foreach (var gap in side.Gaps) Console.Error.WriteLine(gap);
            Check(side.Commit == Field(oracle, "commit") && side.Tree == Field(oracle, "tree") &&
                side.Gaps.Count == 0, side.Role + " pinned commit and tree without gaps");
            var expected = oracle.GetProperty("files").EnumerateObject().Where(f =>
                f.Name.StartsWith("src/") || f.Name.StartsWith("sql/procedures/") || f.Name == "global.json")
                .OrderBy(f => f.Name, StringComparer.Ordinal).ToArray();
            Check(side.Files.Select(f => f.Path).SequenceEqual(expected.Select(f => f.Name)), side.Role + " selected inventory and ordering");
            foreach (var (file, label) in side.Files.Zip(expected))
            {
                var payload = File.ReadAllBytes(Path.Combine(session.DirectoryPath, side.Role, file.Path));
                Check(payload.SequenceEqual(Git(["cat-file", "blob", side.Commit + ":" + file.Path])) &&
                    file.Length == payload.Length && file.Blob == Field(label.Value,"blob") &&
                    file.Mode == Field(label.Value, "mode") && file.Sha256 == Hash(payload) &&
                    file.Sha256 == Field(label.Value, "sha256"), side.Role + " raw bytes and provenance " + file.Path);
            }
        }
        return JsonSerializer.Serialize(session.Manifest);
    }
    string clean = VerifyPair();
    using (var selected = SnapshotReader.Acquire(repo, key, old with { Solution = "OrderFlow.sln" }, proposed))
    {
        var file = selected.Manifest.Old.Files.Single(f => f.Path == "OrderFlow.sln");
        Check(selected.Manifest.Old.Gaps.Count == 0 && file.Sha256 == Field(manifest.GetProperty("old")
            .GetProperty("files").GetProperty("OrderFlow.sln"), "sha256"), "explicit solution membership and pinned solution bytes");
    }
    Check(cleanState == State(), "clean source, HEAD, refs and index preserved");
    // Move only the disposable ref. The existing index now differs from HEAD.
    Git(["update-ref", "refs/heads/main", old.Selector, proposed.Selector]);
    Check(GitText("diff", "--cached", "--name-only").Split('\n').Length == 2, "pre-existing two-path index delta");
    File.WriteAllText(Path.Combine(repo, old.Project), "dirty checkout");
    File.WriteAllText(Path.Combine(repo, "untracked.txt"), "retain me");
    string dirty = State();
    Check(VerifyPair() == clean, "materialization independent of dirty checkout");
    Check(Cli(old, proposed, 0).TrimEnd() == clean && Cli(old, proposed, 0).TrimEnd() == clean,
        "two fresh process manifests equal the clean inventory");
    foreach (var (input, scope, code) in new[] {
        (old with {Selector = "refs/heads/missing"}, "revision", "git-read"),
        (old with {Selector = "HEAD~1"}, "revision", "revision-invalid"),
        (old with {Project = "src/missing.csproj"}, "application", "missing-file"),
        (old with {Project = "../outside.csproj"}, "application", "unsafe-path"),
        (old with {Procedures = "sql/missing"}, "database", "missing-directory"),
        (old with {Framework = "net11.0"}, "application", "target-unavailable") })
    {
        using var output = JsonDocument.Parse(Cli(input, proposed, 1));
        var left = output.RootElement.GetProperty("Old");
        Check(left.GetProperty("Gaps").EnumerateArray().Any(g => Field(g,"Scope") == scope && Field(g,"Code") == code)
            && output.RootElement.GetProperty("New").GetProperty("Gaps").GetArrayLength() == 0, "scoped failure " + code);
    }
    try
    {
        using var cancelled = SnapshotReader.Acquire(repo, key, old, proposed, new CancellationToken(true));
        throw new Exception("Expected cancellation");
    }
    catch (OperationCanceledException) { Check(dirty == State(), "cancelled request preserved source, refs and index"); }
    Check(dirty == State(), "dirty source, HEAD, refs and index preserved across success and failure");
    using (var missing = SnapshotReader.Acquire(Path.Combine(repo, "unknown"), key, old, proposed))
        Check(missing.Manifest.Old.Commit == null && missing.Manifest.New.Gaps.Count == 1, "missing repository");
    var store = new GitStore(repo);
    Git(["update-ref", "refs/heads/moving", old.Selector]);
    var frozen = store.Resolve("refs/heads/moving");
    Git(["update-ref", "refs/heads/moving", proposed.Selector]);
    Check(frozen == old.Selector && store.Resolve("refs/heads/moving") == proposed.Selector &&
        store.Text("rev-parse", frozen + "^{tree}") == Field(manifest.GetProperty("old"),"tree"), "moved selector retains frozen identity");

    // Synthetic tree objects only. No new commit or index changes.
    string Object(string[] cmd, byte[] bytes) => Encoding.ASCII.GetString(Git(cmd, bytes)).TrimEnd();
    var mixed = Encoding.UTF8.GetBytes("first\r\nsecond\n");
    string blob = Object(["hash-object", "-w", "--stdin"], mixed);
    string Tree(string rows) => Object(["mktree"], Encoding.UTF8.GetBytes(rows));
    foreach (var (mode, name, content, expectedGap) in new[] {
        ("100644", "é space.sql", blob, ""),
        ("120000", "link.sql", blob, "unsupported-entry"),
        ("160000", "submodule", frozen, "unsupported-entry"),
        ("100644", "invalid-utf8.sql", Object(["hash-object","-w","--stdin"], [0xff]), "source-encoding"),
        ("100644", "bad:name.sql", blob, "unsafe-path"),
        ("100644", "pointer.sql", Object(["hash-object","-w","--stdin"], "version https://git-lfs.github.com/spec/v1\n"u8.ToArray()), "lfs-pointer") })
    {
        string subtree = Tree($"{mode} {(mode == "160000" ? "commit" : "blob")} {content}\t{name}\n");
        string tree = Tree($"040000 tree {subtree}\tsql\n");
        List<SourceFile> files = [];
        List<InputGap> gaps = [];
        string dest = Path.Combine(scratch.FullName, Guid.NewGuid().ToString());
        try { SnapshotReader.ReadSide(store, tree, old with {Procedures = "sql"}, dest, files, gaps); }
        catch (InputError e) { gaps.Add(new("revision",e.Code,name,e.Message)); }
        Check(expectedGap.Length == 0
            ? File.ReadAllBytes(Path.Combine(dest, "sql", name)).SequenceEqual(mixed)
            : gaps.Any(g => g.Code == expectedGap), "tree control " + name);
    }
    string competing = Tree($"100644 blob {blob}\tA.sql\n100644 blob {blob}\ta.sql\n");
    List<InputGap> collisions = [];
    SnapshotReader.ReadSide(store, Tree($"040000 tree {competing}\tsql\n"), old with { Procedures = "sql" },
        Path.Combine(scratch.FullName, "collision"), [], collisions);
    Check(collisions.Any(g => g.Scope == "database" && g.Code == "path-collision"), "case-competing source paths");
    // Linked object stores are unsupported even when both commit IDs exist.
    File.WriteAllText(Path.Combine(repo, ".git/objects/info/alternates"), "/unavailable\n");
    using var alternate = SnapshotReader.Acquire(repo, key, old, proposed);
    Check(alternate.Manifest.New.Gaps.Any(g => g.Code == "repository-layout"), "alternate object store refused");
    Console.WriteLine($"{passed} assertions passed");
}
finally { scratch.Delete(true); }
