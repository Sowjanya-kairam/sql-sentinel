using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.Build.Locator;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.MSBuild;
using SqlSentinel.Analysis;
using static SqlSentinel.Local.TrustedProfile;

namespace SqlSentinel.Local;

internal static class BindingWorker
{
    internal delegate void Control(CSharpCompilation compilation, SyntaxTree source, PortableExecutableReference provider);

    internal static async Task<int> Run(Control? verify = null)
    {
        Offline.Enforce();
        var directory = new DirectoryInfo(Environment.CurrentDirectory);
        if (directory.Parent?.FullName != "/tmp" || !directory.Name.StartsWith("sql-sentinel-bind-", StringComparison.Ordinal)
            || directory.EnumerateFileSystemInfos().Any() || Environment.GetEnvironmentVariable("NUGET_PACKAGES") != Path.GetFullPath("packages"))
            return 2;
        var request = JsonSerializer.Deserialize<WorkRequest>(await BindingSupervisor.Bounded(Console.In, 200000))!;
        string phase = "profile";
        BindingResult result;
        string identity = Id;
        try
        {
            var profile = Load(request.RepositoryKey) ?? throw new InvalidDataException();
            identity = profile.ProfileId;
            if (!profile.Admits(request.Side)) throw new InvalidDataException();
            phase = "qualification";
            if (profile.Consolidated != null && request.Servicing != null) throw new InvalidDataException();
            var policy = request.Servicing == null ? null : SdkServicing.Load(request.Servicing);
            phase = "toolchain";
            bool qualified = policy == null ? profile.QualifiedTools() :
                policy.QualifiedTools(Environment.Version.ToString());
            if (!qualified) throw new InvalidDataException();
            phase = "profile";
            var selection = policy?.Select(request.Inputs["global.json"]);
            profile.Materialize(request, selection);
            Seal("source");
            phase = "offline-feed";
            profile.PrepareFeed(request.ArchiveRoot);
            Seal("feed");
            phase = "sdk";
            string sdk = policy == null ? profile.Sdk : Path.Combine(DotnetRoot, "sdk", policy.EffectiveSdk);
            string resolved = await Dotnet("--version");
            if (resolved != Path.GetFileName(sdk)) throw new InvalidDataException();
            if (policy != null && !policy.MatchesResolver(resolved, await Dotnet("msbuild", "-nologo", "-version")))
                throw new InvalidDataException();
            if (profile.Consolidated is { ExactToolchain: var exact } &&
                !exact.MatchesResolver(resolved, await Dotnet("msbuild", "-nologo", "-version")))
                throw new InvalidDataException();
            phase = "restore";
            string artifacts = Path.GetFullPath("artifacts");
            await Dotnet("restore", TrustedProfile.Solution, "--locked-mode", "--configfile", Path.GetFullPath("NuGet.Config"),
                "--no-http-cache", "--disable-build-servers", "--artifacts-path", artifacts,
                "-p:NuGetAudit=false", "-p:RestoreFallbackFolders=", "-m:1");
            Seal("packages");
            phase = "assets";
            var assets = new Dictionary<string, HashSet<string>>();
            foreach (var name in new[] { "OrderFlow.App", "OrderFlow.Data" }) assets.Add(name, VerifyAssets(name));
            phase = "compiler-capture";
            File.WriteAllText("capture.targets", """
                <Project>
                  <Target Name="CaptureCompilerInputs" AfterTargets="CoreCompile" Condition="'@(CscCommandLineArgs)' != ''">
                    <WriteLinesToFile File="$(IntermediateOutputPath)compiler.txt" Lines="@(CscCommandLineArgs)" Overwrite="true"/>
                  </Target>
                </Project>
                """);
            await Dotnet("build", TrustedProfile.Solution, "--no-restore", "--disable-build-servers", "--artifacts-path", artifacts,
                "-c", "Debug", "-m:1", "-p:ProvideCommandLineArgs=true", "-p:UseSharedCompilation=false",
                "-p:CustomAfterMicrosoftCommonTargets=" + Path.GetFullPath("capture.targets"));
            phase = "locator";
            if (!MSBuildLocator.CanRegister || AppDomain.CurrentDomain.GetAssemblies().Any(a =>
                a.GetName().Name is "Microsoft.Build" or "Microsoft.Build.Framework" or "Microsoft.Build.Utilities.Core" or "Microsoft.Build.Tasks.Core"))
                throw new InvalidDataException();
            MSBuildLocator.RegisterInstance(MSBuildLocator.QueryVisualStudioInstances().Single(s => s.MSBuildPath == sdk));
            phase = "workspace";
            result = await Inspect(request.Side, assets, sdk, identity, verify, request.Recover, request.FourRules, value => phase = value);
            result = result with { Servicing = selection };
            phase = "source-recheck";
            foreach (var pair in profile.Revisions[request.Side.Role].Files)
            {
                string expected = pair.Key == "global.json" && selection != null ? selection.EffectiveSha256 : pair.Value;
                if (Hash("source/" + pair.Key) != expected || Digest(request.Inputs[pair.Key]) != pair.Value)
                    throw new InvalidDataException();
            }
        }
        catch (Exception ex)
        {
            result = BindingResult.Failure(request.Side, phase + "-failed", ex.GetType().Name, identity);
        }
        Console.WriteLine(JsonSerializer.Serialize(result));
        return result.Gaps.Length == 0 ? 0 : 1;
    }

    private static void Seal(string root)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            File.SetUnixFileMode(file, UnixFileMode.UserRead);
        foreach (var dir in Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories).Append(root))
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
    }

    private static async Task<string> Dotnet(params string[] args)
    {
        var start = new ProcessStartInfo(TrustedProfile.Dotnet) { WorkingDirectory = "source", RedirectStandardOutput = true,
            RedirectStandardError = true, RedirectStandardInput = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var child = Process.Start(start)!;
        child.StandardInput.Close();
        var output = BindingSupervisor.Bounded(child.StandardOutput, 65536);
        var error = BindingSupervisor.Bounded(child.StandardError, 65536);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        try { await child.WaitForExitAsync(timeout.Token); }
        finally { if (!child.HasExited) child.Kill(true); }
        string log = await output;
        if (child.ExitCode != 0 || (await error).Length != 0 || log.Contains(": warning ", StringComparison.Ordinal))
            throw new InvalidDataException();
        return log.Trim();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<BindingResult> Inspect(RevisionInventory side, Dictionary<string, HashSet<string>> assets,
        string sdk, string identity, Control? verify, bool recover, bool fourRules, Action<string> phase)
    {
        var framework = Assembly.Load("Microsoft.Build.Framework");
        if (Path.GetDirectoryName(framework.Location) != sdk) throw new InvalidDataException();
        var tools = new[] { framework.Location, sdk + "/MSBuild.dll", sdk + "/Roslyn/bincore/csc.dll",
            typeof(MSBuildLocator).Assembly.Location, typeof(MSBuildWorkspace).Assembly.Location,
            typeof(CSharpCompilation).Assembly.Location, typeof(SemanticBinding).Assembly.Location,
            typeof(BindingWorker).Assembly.Location, Path.Combine(AppContext.BaseDirectory,
                "BuildHost-netcore/Microsoft.CodeAnalysis.Workspaces.MSBuild.BuildHost.dll") }
            .Select(p => new Asset(Path.GetFileName(p) + "@" + AssemblyName.GetAssemblyName(p).Version, Hash(p))).ToArray();
        using var workspace = MSBuildWorkspace.Create(new Dictionary<string, string> {
            ["Configuration"] = "Debug", ["TargetFramework"] = Target, ["ArtifactsPath"] = Path.GetFullPath("artifacts")
        });
        workspace.LoadMetadataForReferencedProjects = false;
        var messages = new ConcurrentQueue<string>();
        using var listener = workspace.RegisterWorkspaceFailedHandler(e => messages.Enqueue(e.Diagnostic.Kind.ToString()));
        var app = await workspace.OpenProjectAsync(Path.GetFullPath("source/" + App));
        phase("project-graph");
        var data = workspace.CurrentSolution.Projects.Single(p => p.FilePath == Path.GetFullPath("source/" + Data));
        if (workspace.CurrentSolution.ProjectIds.Count != 2 || app.ProjectReferences.Single().ProjectId != data.Id ||
            data.ProjectReferences.Any()) throw new InvalidDataException();
        List<InputGap> gaps = [];
        List<BoundProject> projects = [];
        foreach (var project in new[] { data, app })
        {
            phase("compilation-" + project.Name);
            var compilation = (CSharpCompilation)(await project.GetCompilationAsync())!;
            var bound = CompilerInventory.Read(project, compilation, assets[project.Name], sdk, verify, recover, fourRules);
            projects.Add(bound);
            gaps.AddRange(SemanticBinding.Gaps(bound.Document, bound.Sites));
            if (bound.Diagnostics.Concat(bound.WarningProbe).Any(d => d.Severity == "Error"))
                gaps.Add(new("project", "compiler-errors", bound.Project, "Resolve compiler errors and repeat binding."));
        }
        if (!messages.IsEmpty) gaps.Add(new("application", "workspace-diagnostics", App, "Review the project load and imports."));
        return new(side.Role, side.Commit, side.Tree, identity, tools, projects.ToArray(), messages.Order().ToArray(), gaps.ToArray());
    }
}
